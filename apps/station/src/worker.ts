/**
 * BadTower Station Worker: the mailbox and verifiable blind-room relay's
 * public edge. It terminates TLS, verifies the station admission credential
 * in constant time, and routes:
 * - `cordinary.mailbox.v1` WebSocket listener on `/v1/mailbox`
 * - `cordinary.room.v1` verifiable blind-room listener & Pactium HTTP
 *   endpoints on `/v1/rooms/<roomId64Hex>`
 * - Native protocol-neutral mailbox contract on `/v1/native/…`
 * - Revocation on `/v1/revoke`
 * - Aggregate cost meters on `/v1/metrics`
 * - Liveness on `/healthz`
 *
 * No request reaches a Durable Object before verification, and every
 * failure answers a bare status with the shared security headers.
 */
import {
  MAX_HTTP_BODY_BYTES,
  METRICS,
  REVOKE_BODY_BYTES,
  SlidingBurstLimiter,
  StationCredentials,
  emptyNoStore,
  handleNativeRequest,
  parseTrustedProxies,
  readBoundedBody,
  resolveClientIp,
  resolvePlan,
  secureResponse,
  toHex,
  type Operation,
  type PlanName,
} from "@badtower/station-core";
import { isMailboxUpgrade, isRoomUpgrade } from "@badtower/plugin-cordinary";

export { Mailbox } from "./mailbox";
export { BlindRoom } from "./room";

const BIND_NOT_AFTER_HEADER = "x-badtower-bind-not-after";
const ROOM_ROUTE = /^\/v1\/rooms\/([0-9a-f]{64})(?:\/(config|epochs|commits|snapshots|sync|revoke|blobs\/(cid:sha256:[0-9a-f]{64})))?$/;
const MAX_ROOM_CONFIG_JSON_BYTES = MAX_HTTP_BODY_BYTES;
const MAX_ROOM_COMMIT_JSON_BYTES = MAX_HTTP_BODY_BYTES;
const MAX_ROOM_SNAPSHOT_JSON_BYTES = MAX_HTTP_BODY_BYTES;

const IP_BURST_LIMITER = new SlidingBurstLimiter({ maxRequests: 120, windowMs: 10_000 });
const AUTH_FAIL_LIMITER = new SlidingBurstLimiter({ maxRequests: 20, windowMs: 60_000 });
const TOKEN_BURST_LIMITER = new SlidingBurstLimiter({ maxRequests: 60, windowMs: 10_000 });

let cachedStationKey: string | null = null;
let cachedMetricsKey: string | undefined = undefined;
let credentials: StationCredentials | null = null;

function admission(env: Env): StationCredentials {
  if (
    credentials === null ||
    cachedStationKey !== env.BADTOWER_STATION_KEY ||
    cachedMetricsKey !== env.BADTOWER_METRICS_KEY
  ) {
    cachedStationKey = env.BADTOWER_STATION_KEY;
    cachedMetricsKey = env.BADTOWER_METRICS_KEY;
    credentials = new StationCredentials(
      env.BADTOWER_STATION_KEY,
      env.BADTOWER_METRICS_KEY,
    );
  }
  return credentials;
}

function rateLimited(retryAfterSeconds: number): Response {
  return secureResponse(null, {
    status: 429,
    headers: { "Retry-After": String(retryAfterSeconds) },
  });
}

function authFailure(clientIp: string): Response {
  const limited = AUTH_FAIL_LIMITER.consume("auth-fail", clientIp);
  if (!limited.allowed) return rateLimited(limited.retryAfterSeconds);
  return emptyNoStore(401);
}

function checkTokenBurst(authHeader: string | null): Response | null {
  if (authHeader === null || authHeader.length === 0) return null;
  const check = TOKEN_BURST_LIMITER.consume("token", authHeader);
  return check.allowed ? null : rateLimited(check.retryAfterSeconds);
}

function clientIpFor(request: Request, env: Env, runtimePeerIp?: string): string {
  const extra = env as Partial<{
    BADTOWER_TRUSTED_PROXIES: string;
    BADTOWER_TRUST_CF_CONNECTING_IP: string;
  }>;
  const trustedProxies = parseTrustedProxies(extra.BADTOWER_TRUSTED_PROXIES);
  const trustCfHeader = extra.BADTOWER_TRUST_CF_CONNECTING_IP === "true";
  return resolveClientIp(request, {
    ...(runtimePeerIp !== undefined ? { peerIp: runtimePeerIp } : {}),
    trustedProxies,
    trustCfHeader,
  });
}

function upgradeRequest(request: Request, notAfter: number): Request {
  const headers = new Headers(request.headers);
  headers.delete(BIND_NOT_AFTER_HEADER);
  headers.set(BIND_NOT_AFTER_HEADER, String(notAfter));
  return new Request(request.url, { method: request.method, headers });
}

type JsonReadResult =
  | { readonly kind: "ok"; readonly text: string }
  | { readonly kind: "too-large" }
  | { readonly kind: "bad-request" };

async function readJsonText(request: Request, maxBytes: number): Promise<JsonReadResult> {
  const contentType = request.headers.get("Content-Type") ?? "";
  if (!contentType.startsWith("application/json")) return { kind: "bad-request" };
  const read = await readBoundedBody(request, maxBytes);
  if (read.kind === "too-large") return { kind: "too-large" };
  if (read.kind !== "ok") return { kind: "bad-request" };
  return { kind: "ok", text: new TextDecoder().decode(read.bytes) };
}

function rawJsonResponse(bodyJson: string, status = 200): Response {
  if (bodyJson.length === 0) return emptyNoStore(status);
  return secureResponse(bodyJson, {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

/** The closed operation label every inbound request is metered under. */
function operationFor(method: string, pathname: string): Operation {
  if (method === "GET" && pathname === "/healthz") return "healthz";
  if (method === "GET" && pathname === "/v1/mailbox") return "mailbox_ws";
  if (method === "POST" && pathname === "/v1/revoke") return "revoke";
  if (method === "GET" && pathname === "/v1/metrics") return "metrics";
  const room = ROOM_ROUTE.exec(pathname);
  if (room !== null) {
    const action = room[2];
    if (action === undefined && method === "GET") return "room_ws";
    if (action === "config" && method === "POST") return "room_config";
    if (action === "epochs" && method === "POST") return "room_epoch";
    if (action === "commits" && method === "POST") return "room_commit";
    if (action === "snapshots" && method === "POST") return "room_snapshot";
    if (action === "sync" && method === "GET") return "room_sync";
    if (action !== undefined && action.startsWith("blobs/") && method === "GET") return "room_blob";
    if (action === "revoke" && method === "POST") return "room_revoke";
    return "other";
  }
  const native = /^\/v1\/native\/(\w+)$/.exec(pathname)?.[1];
  if (
    native === "reserve" ||
    native === "submit" ||
    native === "claim" ||
    native === "settle" ||
    native === "capacity" ||
    native === "version"
  ) {
    return native;
  }
  return "other";
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    let plan: PlanName;
    try {
      // A plan/capacity combination the platform cannot honor fails
      // closed at the edge, not silently inside a mailbox.
      plan = resolvePlan(env).name;
    } catch {
      return secureResponse("station misconfigured\n", {
        status: 500,
        headers: { "Content-Type": "text/plain" },
      });
    }
    METRICS.workerRequest(operationFor(request.method, url.pathname), plan);
    const allowPlaintext = String(env.BADTOWER_ALLOW_PLAINTEXT);
    if (url.protocol !== "https:" && allowPlaintext !== "true") {
      return emptyNoStore(403);
    }
    const clientIp = clientIpFor(request, env);
    const ipLimit = IP_BURST_LIMITER.consume("ip", clientIp);
    if (!ipLimit.allowed) {
      return rateLimited(ipLimit.retryAfterSeconds);
    }
    if (request.method === "GET" && url.pathname === "/healthz") {
      return secureResponse("ok\n", { headers: { "Content-Type": "text/plain" } });
    }
    const authHeader = request.headers.get("Authorization");
    const tokenLimitResp = checkTokenBurst(authHeader);
    if (tokenLimitResp !== null) {
      return tokenLimitResp;
    }
    if (request.method === "GET" && url.pathname === "/v1/metrics") {
      if (!admission(env).verifyMetrics(authHeader)) {
        return authFailure(clientIp);
      }
      return secureResponse(METRICS.export(plan), {
        headers: { "Content-Type": "text/plain; version=0.0.4" },
      });
    }
    if (request.method === "GET" && url.pathname === "/v1/mailbox") {
      if (!isMailboxUpgrade(request)) return emptyNoStore(400);
      const seen = await admission(env).verifyBearer(authHeader);
      if (seen.kind === "bad") return authFailure(clientIp);
      const stub = env.MAILBOX.getByName(toHex(seen.mailboxId));
      const res = await stub.fetch(upgradeRequest(request, seen.notAfter));
      return res.status === 101 ? res : emptyNoStore(res.status);
    }
    const roomMatch = ROOM_ROUTE.exec(url.pathname);
    if (roomMatch !== null) {
      const roomIdHex = roomMatch[1]!;
      const action = roomMatch[2];
      const blobCid = roomMatch[3];
      if (action === "revoke" && request.method === "POST") {
        // Strictly admin key only — metrics key MUST NEVER authorize revoke (A-P0-01).
        if (!admission(env).verifyAdmin(authHeader)) {
          return authFailure(clientIp);
        }
        await env.BLIND_ROOM.getByName(roomIdHex).revoke();
        return emptyNoStore(204);
      }
      if (action === undefined && request.method === "GET") {
        if (!isRoomUpgrade(request)) return emptyNoStore(400);
        const seen = await admission(env).verifyBearer(authHeader, { enforceExpiry: true });
        if (seen.kind === "bad") return authFailure(clientIp);
        const upgrade = new Request(request);
        upgrade.headers.set("X-BadTower-Room-Caller", toHex(seen.mailboxId));
        const res = await env.BLIND_ROOM.getByName(roomIdHex).fetch(upgrade);
        return res.status === 101 ? res : emptyNoStore(res.status);
      }
      const stub = env.BLIND_ROOM.getByName(roomIdHex);
      if (action === "config" && request.method === "POST") {
        const isAdmin = admission(env).verifyAdmin(authHeader);
        const seen = isAdmin
          ? null
          : await admission(env).verifyBearer(authHeader, { enforceExpiry: true });
        if (!isAdmin && seen?.kind === "bad") return authFailure(clientIp);
        const body = await readJsonText(request, MAX_ROOM_CONFIG_JSON_BYTES);
        if (body.kind === "too-large") return emptyNoStore(413);
        if (body.kind !== "ok") return emptyNoStore(400);
        const callerMailboxHex = seen?.kind === "ok" ? toHex(seen.mailboxId) : undefined;
        const result = await stub.configureRoomJson(body.text, callerMailboxHex, isAdmin);
        return rawJsonResponse(result.bodyJson, result.status);
      }
      const seen = await admission(env).verifyBearer(authHeader, { enforceExpiry: true });
      if (seen.kind === "bad") return authFailure(clientIp);
      if (action === "epochs" && request.method === "POST") {
        const body = await readJsonText(request, MAX_ROOM_CONFIG_JSON_BYTES);
        if (body.kind === "too-large") return emptyNoStore(413);
        if (body.kind !== "ok") return emptyNoStore(400);
        const result = await stub.advanceEpochJson(body.text);
        return rawJsonResponse(result.bodyJson, result.status);
      }
      if (action === "commits" && request.method === "POST") {
        const body = await readJsonText(request, MAX_ROOM_COMMIT_JSON_BYTES);
        if (body.kind === "too-large") return emptyNoStore(413);
        if (body.kind !== "ok") return emptyNoStore(400);
        const result = await stub.appendPactiumCommitJson(body.text);
        return rawJsonResponse(result.bodyJson, result.status);
      }
      if (action === "snapshots" && request.method === "POST") {
        const body = await readJsonText(request, MAX_ROOM_SNAPSHOT_JSON_BYTES);
        if (body.kind === "too-large") return emptyNoStore(413);
        if (body.kind !== "ok") return emptyNoStore(400);
        const result = await stub.commitPactiumSnapshotJson(body.text);
        return rawJsonResponse(result.bodyJson, result.status);
      }
      if (action === "sync" && request.method === "GET") {
        const bodyJson = await stub.syncStateJson();
        return rawJsonResponse(bodyJson, 200);
      }
      if (blobCid !== undefined && request.method === "GET") {
        const bytes = await stub.getBlobBytes(blobCid);
        if (bytes === null) return emptyNoStore(404);
        return secureResponse(bytes, {
          status: 200,
          headers: { "Content-Type": "application/octet-stream" },
        });
      }
      return emptyNoStore(404);
    }
    if (request.method === "POST" && url.pathname === "/v1/revoke") {
      if (request.headers.get("Content-Type") !== "application/octet-stream") {
        return emptyNoStore(400);
      }
      const body = await readBoundedBody(request, MAX_HTTP_BODY_BYTES);
      if (body.kind === "too-large") return emptyNoStore(413);
      if (body.kind !== "ok" || body.bytes.length !== REVOKE_BODY_BYTES) {
        return authFailure(clientIp);
      }
      const mailboxId = await admission(env).verifyRevocation(body.bytes);
      if (mailboxId === null) return authFailure(clientIp);
      await env.MAILBOX.getByName(toHex(mailboxId)).revoke();
      return emptyNoStore(204);
    }
    if (url.pathname.startsWith("/v1/native/")) {
      const seen = await admission(env).verifyBearer(authHeader);
      if (seen.kind === "bad") return authFailure(clientIp);
      const res = await handleNativeRequest(request, seen, (mailboxId) =>
        env.MAILBOX.getByName(toHex(mailboxId)));
      return res ?? emptyNoStore(404);
    }
    return emptyNoStore(404);
  },
} satisfies ExportedHandler<Env>;
