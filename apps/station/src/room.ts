/**
 * The composed `BlindRoom` Durable Object: one verifiable blind room per
 * 32-byte room id, backed by `BlindRoomStore` (`@badtower/station-core`) on
 * Cloudflare Durable Object `SqlStorage` and driven by the `cordinary.room.v1`
 * hibernatable WebSocket listener (`@badtower/plugin-cordinary`).
 *
 * The station possesses ZERO decryption keys and ZERO plaintext: it verifies
 * epoch blind write tokens, causal Hash-DAG parent linkage, ML-DSA-87 quorum
 * signatures, and `(prevStateRoot, deltaMerkleRoot, nextStateRoot)` snapshot
 * consistency proofs at the edge.
 */
import { DurableObject } from "cloudflare:workers";
import {
  METRICS,
  normalizeQuorumPolicyFromEnvelope,
  validSnapshotProof,
  validSnapshotDeltas,
  validBlindCommit,
  createDurableObjectBlindRoomStore,
  hexToBytes,
  resolvePlan,
  type BlindRoomConfigInput,
  type BlindRoomStore,
  type Operation,
  type PlanName,
  type StoreMeter,
} from "@badtower/station-core";
import {
  CORDINARY_ROOM_TOKEN_DOMAIN,
  CordinaryRoom,
} from "@badtower/plugin-cordinary";
import {
  decodeStrictStandardBase64,
  type BlindCommit,
  type SnapshotDeltaEntry,
  type SnapshotProof,
} from "pactium";

export interface RoomRpcJsonResult {
  readonly ok: boolean;
  readonly status: number;
  readonly bodyJson: string;
}

interface RoomConfigRequest {
  readonly epoch?: number;
  readonly stateRootHex?: string;
  readonly writeTokenKeyHex?: string;
  readonly epochAuthKeyHex?: string;
  readonly quorumPolicy?: BlindRoomConfigInput["quorumPolicy"];
  readonly snapshotPolicy?: BlindRoomConfigInput["snapshotPolicy"];
  readonly maxPayloadBytes?: number;
  readonly requireEpochBlindToken?: boolean;
  readonly requireQuorumOnEpochAdvance?: boolean;
  readonly mode?: "patch" | "replace";
  readonly configEnvelope?: unknown;
}

function parseOptionalHex32(name: string, hex: string | undefined): Uint8Array | undefined {
  if (hex === undefined) return undefined;
  const decoded = hexToBytes(hex);
  if (decoded === null || decoded.length !== 32) {
    throw new Error(`invalid ${name}`);
  }
  return decoded;
}

export class BlindRoom extends DurableObject<Env> {
  private readonly store: BlindRoomStore;
  private readonly room: CordinaryRoom;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    resolvePlan(env);
    const meter: StoreMeter = {
      rowsRead: (operation, count) =>
        METRICS.rowsRead(operation, count, this.planName()),
      rowsWritten: (operation, count) =>
        METRICS.rowsWritten(operation, count, this.planName()),
      observeStorage: (bytes) =>
        METRICS.observeStorage(this.ctx.id.toString(), bytes),
    };
    this.store = createDurableObjectBlindRoomStore(ctx, {
      capacityBytes: () => resolvePlan(this.env).mailboxCapacityBytes,
      meter,
      binaryTokenDomain: CORDINARY_ROOM_TOKEN_DOMAIN,
      enforceReplayWindow: true,
    });
    this.room = new CordinaryRoom({
      ctx,
      store: this.store,
      roomId: () => this.roomId(),
    });
  }

  private planName(): PlanName {
    return resolvePlan(this.env).name;
  }

  private async timed<T>(operation: Operation, fn: () => Promise<T> | T): Promise<T> {
    const started = Date.now();
    METRICS.doRequest(operation, this.planName());
    try {
      return await fn();
    } finally {
      METRICS.doActiveMs(operation, this.planName(), Date.now() - started);
    }
  }

  private roomId(): Uint8Array {
    const id = hexToBytes(this.ctx.id.name ?? "");
    if (id === null || id.length !== 32) throw new Error("room id mismatch");
    return id;
  }

  override async fetch(request: Request): Promise<Response> {
    const caller = request.headers.get("X-BadTower-Room-Caller");
    if (!caller || !/^[0-9a-f]{32}$/u.test(caller)) return new Response(null, { status: 403 });
    return this.timed("room_ws", () => this.room.accept(caller));
  }

  override async webSocketMessage(
    ws: WebSocket,
    message: string | ArrayBuffer,
  ): Promise<void> {
    const started = Date.now();
    METRICS.wsMessageIn(this.planName());
    try {
      await this.room.onMessage(ws, message);
    } finally {
      METRICS.doActiveMs("room_ws", this.planName(), Date.now() - started);
    }
  }

  async configureRoomJson(
    bodyJson: string,
    callerMailboxIdHex?: string,
    isOperatorAdmin = false,
  ): Promise<RoomRpcJsonResult> {
    return this.timed("room_config", async () => {
      let input: RoomConfigRequest;
      try {
        const parsed = JSON.parse(bodyJson);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return {
            ok: false,
            status: 400,
            bodyJson: JSON.stringify({ ok: false, error: "room config body must be a JSON object" }),
          };
        }
        const quorum = parsed.quorumPolicy === undefined ? undefined : normalizeQuorumPolicyFromEnvelope(parsed.quorumPolicy);
        const snapshot = parsed.snapshotPolicy;
        const positive = (n: unknown) => typeof n === "number" && Number.isSafeInteger(n) && n > 0;
        if (quorum === null || (parsed.epoch !== undefined && (!Number.isSafeInteger(parsed.epoch) || parsed.epoch < 0))
          || (parsed.mode !== undefined && parsed.mode !== "patch" && parsed.mode !== "replace")
          || (parsed.maxPayloadBytes !== undefined && !positive(parsed.maxPayloadBytes))
          || [parsed.requireEpochBlindToken, parsed.requireQuorumOnEpochAdvance].some(v => v !== undefined && typeof v !== "boolean")
          || [parsed.stateRootHex, parsed.writeTokenKeyHex, parsed.epochAuthKeyHex].some(v => v !== undefined && typeof v !== "string")
          || (snapshot !== undefined && (!snapshot || typeof snapshot !== "object" || Array.isArray(snapshot)
            || (snapshot.maxDeltasBeforeCompaction !== undefined && !positive(snapshot.maxDeltasBeforeCompaction))
            || [snapshot.enabled, snapshot.requireConsistencyProof, snapshot.requireQuorumSignature, snapshot.pruneIntermediateDeltas]
              .some(v => v !== undefined && typeof v !== "boolean")))) {
          return { ok: false, status: 400, bodyJson: JSON.stringify({ ok: false, error: "invalid room configuration" }) };
        }
        if (quorum) parsed.quorumPolicy = quorum;
        input = parsed;
      } catch {
        return {
          ok: false,
          status: 400,
          bodyJson: JSON.stringify({ ok: false, error: "invalid JSON body" }),
        };
      }
      try {
        const stateRoot = parseOptionalHex32("stateRootHex", input.stateRootHex);
        const writeTokenKey = parseOptionalHex32("writeTokenKeyHex", input.writeTokenKeyHex);
        const epochAuthKey = parseOptionalHex32("epochAuthKeyHex", input.epochAuthKeyHex);
        const info = await this.store.configure({
          roomId: this.roomId(),
          ...(input.epoch !== undefined ? { epoch: input.epoch } : {}),
          ...(stateRoot !== undefined ? { stateRoot } : {}),
          ...(writeTokenKey !== undefined ? { writeTokenKey } : {}),
          ...(epochAuthKey !== undefined ? { epochAuthKey } : {}),
          ...(input.quorumPolicy !== undefined ? { quorumPolicy: input.quorumPolicy } : {}),
          ...(input.snapshotPolicy !== undefined ? { snapshotPolicy: input.snapshotPolicy } : {}),
          ...(input.maxPayloadBytes !== undefined ? { maxPayloadBytes: input.maxPayloadBytes } : {}),
          ...(input.requireEpochBlindToken !== undefined
            ? { requireEpochBlindToken: input.requireEpochBlindToken }
            : {}),
          ...(input.requireQuorumOnEpochAdvance !== undefined
            ? { requireQuorumOnEpochAdvance: input.requireQuorumOnEpochAdvance }
            : {}),
          ...(input.mode === "replace" ? { replacePolicy: true } : {}),
          ...(input.configEnvelope !== undefined ? { configEnvelope: input.configEnvelope } : {}),
          ...(callerMailboxIdHex !== undefined ? { callerMailboxIdHex } : {}),
          isOperatorAdmin,
        });
        return { ok: true, status: 200, bodyJson: JSON.stringify(info) };
      } catch (err) {
        const message = err instanceof Error ? err.message : "room configuration rejected";
        const status =
          message.includes("revoked") || message.includes("unauthorized") || message.includes("forbidden")
            ? 403
            : 400;
        return {
          ok: false,
          status,
          bodyJson: JSON.stringify({ ok: false, error: message }),
        };
      }
    });
  }

  async advanceEpochJson(bodyJson: string): Promise<RoomRpcJsonResult> {
    return this.timed("room_epoch", async () => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(bodyJson);
      } catch {
        return {
          ok: false,
          status: 400,
          bodyJson: JSON.stringify({ ok: false, error: "invalid JSON body" }),
        };
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return {
          ok: false,
          status: 400,
          bodyJson: JSON.stringify({ ok: false, error: "epoch transition body must be a JSON object" }),
        };
      }
      const rec = parsed as Record<string, unknown>;
      // R4-P0-01: Never treat a wrapper body carrying private/control fields as
      // a bare public envelope — require an explicit `rec.envelope` object.
      if (rec["envelope"] === undefined) {
        if (
          "nextWriteTokenKeyHex" in rec ||
          "writeTokenKeyHex" in rec ||
          "epochAuthKeyHex" in rec ||
          "prevEpoch" in rec ||
          "nextEpoch" in rec ||
          "payloadCid" in rec ||
          "keyBundleCid" in rec
        ) {
          return {
            ok: false,
            status: 400,
            bodyJson: JSON.stringify({
              ok: false,
              failure: "invalid-request",
              error: "epoch transition body with private/control fields must provide explicit envelope object",
            }),
          };
        }
      }
      const envelope = rec["envelope"] ?? rec;
      const outcome = await this.store.advanceEpoch({
        envelope,
        ...(typeof rec["nextWriteTokenKeyHex"] === "string"
          ? { nextWriteTokenKeyHex: rec["nextWriteTokenKeyHex"] }
          : {}),
        ...(typeof rec["prevEpoch"] === "number" ? { prevEpoch: rec["prevEpoch"] } : {}),
        ...(typeof rec["nextEpoch"] === "number" ? { nextEpoch: rec["nextEpoch"] } : {}),
        ...(typeof rec["payloadCid"] === "string" ? { payloadCid: rec["payloadCid"] } : {}),
        ...(typeof rec["keyBundleCid"] === "string" ? { keyBundleCid: rec["keyBundleCid"] } : {}),
        ...(typeof rec["epochAuthKeyHex"] === "string" ? { epochAuthKeyHex: rec["epochAuthKeyHex"] } : {}),
      });
      if (!outcome.ok) {
        const status = outcome.failure === "epoch-mismatch" ? 409 : 403;
        return {
          ok: false,
          status,
          bodyJson: JSON.stringify({ ok: false, failure: outcome.failure, error: outcome.reason }),
        };
      }
      return {
        ok: true,
        status: 200,
        bodyJson: JSON.stringify({
          ok: true,
          info: outcome.info,
          ...(outcome.transition !== undefined ? { transition: outcome.transition } : {}),
        }),
      };
    });
  }

  async getBlobBytes(cid: string): Promise<Uint8Array | null> {
    return this.timed("room_blob", () => this.store.getBlob(cid));
  }

  async appendPactiumCommitJson(bodyJson: string): Promise<RoomRpcJsonResult> {
    return this.timed("room_commit", async () => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(bodyJson);
      } catch {
        return { ok: false, status: 400, bodyJson: "" };
      }
      if (
        !parsed ||
        typeof parsed !== "object" ||
        Array.isArray(parsed) ||
        typeof (parsed as Record<string, unknown>)["ciphertextBase64"] !== "string"
      ) {
        return { ok: false, status: 400, bodyJson: "" };
      }
      const input = parsed as { commit: BlindCommit; ciphertextBase64: string };
      if (!validBlindCommit(input.commit)) return { ok: false, status: 400, bodyJson: "" };
      const bytes = decodeStrictStandardBase64(input.ciphertextBase64);
      if (bytes === null) {
        return {
          ok: false,
          status: 422,
          bodyJson: JSON.stringify({
            ok: false,
            failures: [
              {
                protocol: "pactium.v1",
                layer: "blind-room",
                code: "invalid_ciphertext_base64",
                severity: "error",
              },
            ],
          }),
        };
      }
      const result = await this.store.appendPactiumCommit({
        commit: input.commit,
        ciphertext: bytes,
      });
      return {
        ok: result.ok,
        status: result.ok ? 200 : 422,
        bodyJson: JSON.stringify(result),
      };
    });
  }

  async commitPactiumSnapshotJson(bodyJson: string): Promise<RoomRpcJsonResult> {
    return this.timed("room_snapshot", async () => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(bodyJson);
      } catch {
        return { ok: false, status: 400, bodyJson: "" };
      }
      if (
        !parsed ||
        typeof parsed !== "object" ||
        Array.isArray(parsed) ||
        typeof (parsed as Record<string, unknown>)["snapshotCiphertextBase64"] !== "string"
      ) {
        return { ok: false, status: 400, bodyJson: "" };
      }
      const input = parsed as {
        proof: SnapshotProof;
        snapshotCiphertextBase64: string;
        deltas?: readonly SnapshotDeltaEntry[];
        expectedPrevStateRoot?: string;
      };
      if (!validSnapshotProof(input.proof) || (input.deltas !== undefined && !validSnapshotDeltas(input.deltas))
        || (input.expectedPrevStateRoot !== undefined && typeof input.expectedPrevStateRoot !== "string")) {
        return { ok: false, status: 400, bodyJson: "" };
      }
      const bytes = decodeStrictStandardBase64(input.snapshotCiphertextBase64);
      if (bytes === null) {
        return {
          ok: false,
          status: 422,
          bodyJson: JSON.stringify({
            ok: false,
            failures: [
              {
                protocol: "pactium.v1",
                layer: "blind-room",
                code: "invalid_snapshot_base64",
                severity: "error",
              },
            ],
          }),
        };
      }
      const result = await this.store.commitPactiumSnapshot({
        proof: input.proof,
        snapshotCiphertext: bytes,
        ...(input.deltas !== undefined ? { deltas: input.deltas } : {}),
        ...(input.expectedPrevStateRoot !== undefined
          ? { expectedPrevStateRoot: input.expectedPrevStateRoot }
          : {}),
      });
      return {
        ok: result.ok,
        status: result.ok ? 200 : 422,
        bodyJson: JSON.stringify(result),
      };
    });
  }

  async syncStateJson(): Promise<string> {
    return this.timed("room_sync", async () => {
      const [
        info,
        heads,
        commits,
        latestSnapshot,
        binaryEvents,
        latestBinarySnapshot,
        snapshotHeaderChain,
        epochTransitions,
      ] = await Promise.all([
        this.store.info(),
        this.store.getPactiumHeads(),
        this.store.listPactiumHeadCommits(),
        this.store.getLatestPactiumSnapshot(),
        this.store.listBinaryEventsSummary(),
        this.store.getLatestBinarySnapshotMeta(),
        this.store.getSnapshotHeaderChain(),
        this.store.listEpochTransitions(),
      ]);
      return JSON.stringify({
        info,
        heads,
        commits,
        latestSnapshot,
        binaryHeads: info.headHashesHex,
        binaryEvents,
        latestBinarySnapshot,
        snapshotHeaderChain,
        epochTransitions,
      });
    });
  }

  async revoke(): Promise<void> {
    return this.timed("room_revoke", async () => {
      await this.store.revoke(this.roomId());
      this.room.revoked();
    });
  }
}
