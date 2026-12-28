import { env, SELF } from "cloudflare:test";
import { createHmac, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import worker from "../apps/station/src/worker";
import { MAX_HTTP_BODY_BYTES } from "@badtower/station-core";

function mintBearer(notAfterSec = Math.floor(Date.now() / 1000) + 3600): string {
  const mailboxId = randomBytes(16);
  const notAfter = Buffer.alloc(8);
  notAfter.writeBigUInt64BE(BigInt(notAfterSec));
  const stationKey = Buffer.from(env.BADTOWER_STATION_KEY, "base64url");
  const mac = createHmac("sha256", stationKey)
    .update(Buffer.concat([Buffer.from("btm1"), mailboxId, notAfter]))
    .digest();
  return `btm1.${Buffer.concat([mailboxId, notAfter, mac]).toString("base64url")}`;
}

function oversizedChunkedStream(totalBytes: number, chunkSize = 64 * 1024): {
  stream: ReadableStream<Uint8Array>;
  bytesPulled: () => number;
} {
  let pulled = 0;
  let remaining = totalBytes;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (remaining <= 0) {
        controller.close();
        return;
      }
      const next = Math.min(chunkSize, remaining);
      remaining -= next;
      pulled += next;
      controller.enqueue(new Uint8Array(next).fill(0x61));
    },
  });
  return { stream, bytesPulled: () => pulled };
}

describe("BadTower Worker security hardening (#2 authz_defaults & #3 secret_handling)", () => {
  const roomIdHex = "ab".repeat(32);

  it("enforces unauthenticated default-deny across room, metrics, native, and revoke endpoints", async () => {
    const routes: Array<{ method: string; path: string; body?: string; contentType?: string }> = [
      { method: "POST", path: `/v1/rooms/${roomIdHex}/config`, body: "{}", contentType: "application/json" },
      { method: "POST", path: `/v1/rooms/${roomIdHex}/epochs`, body: "{}", contentType: "application/json" },
      { method: "POST", path: `/v1/rooms/${roomIdHex}/commits`, body: "{}", contentType: "application/json" },
      { method: "POST", path: `/v1/rooms/${roomIdHex}/snapshots`, body: "{}", contentType: "application/json" },
      { method: "GET", path: `/v1/rooms/${roomIdHex}/sync` },
      { method: "POST", path: `/v1/rooms/${roomIdHex}/revoke` },
      { method: "GET", path: "/v1/metrics" },
      { method: "GET", path: "/v1/native/version" },
      { method: "POST", path: "/v1/revoke", body: "bad", contentType: "application/octet-stream" },
    ];
    for (const r of routes) {
      const headers = new Headers();
      if (r.contentType !== undefined) headers.set("Content-Type", r.contentType);
      const res = await SELF.fetch(`https://station.test${r.path}`, {
        method: r.method,
        headers,
        ...(r.body !== undefined ? { body: r.body } : {}),
      });
      expect(res.status, `${r.method} ${r.path}`).toBe(401);
      expect(res.headers.get("Cache-Control")).toBe("no-store");
    }
  });

  it("returns minimal ok on /healthz with zero internal metadata", async () => {
    const res = await SELF.fetch("https://station.test/healthz");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("ok\n");
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(res.headers.get("Cache-Control")).toBe("no-store");
  });

  it("rejects >1 MiB chunked/streamed room snapshot body with 413 before full buffering", async () => {
    const token = mintBearer();
    const { stream, bytesPulled } = oversizedChunkedStream(MAX_HTTP_BODY_BYTES + 1024 * 1024);
    const req = new Request(`https://station.test/v1/rooms/${roomIdHex}/snapshots`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
        "X-BadTower-Peer-IP": "198.51.100.20",
      },
      body: stream,
      // @ts-expect-error -- workerd Request supports duplex stream bodies at runtime.
      duplex: "half",
    });
    const res = await worker.fetch(req, env);
    expect(res.status).toBe(413);
    // Aborted as soon as streamed bytes exceeded 1 MiB, well before 2 MiB was pulled.
    expect(bytesPulled()).toBeLessThan(MAX_HTTP_BODY_BYTES + 256 * 1024);
  });

  it("rejects >1 MiB Content-Length declared body with 413 immediately", async () => {
    const token = mintBearer();
    const req = new Request(`https://station.test/v1/rooms/${roomIdHex}/commits`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
        "Content-Length": String(MAX_HTTP_BODY_BYTES + 1),
        "X-BadTower-Peer-IP": "198.51.100.21",
      },
      body: "{}",
    });
    const res = await worker.fetch(req, env);
    expect(res.status).toBe(413);
  });

  it("applies key rotation immediately without stale cached credentials or secret echo", async () => {
    const rotatedKey = Buffer.from(randomBytes(32)).toString("base64url");
    const rotatedMetrics = Buffer.from(randomBytes(32)).toString("base64url");
    const rotatedEnv = {
      ...env,
      BADTOWER_STATION_KEY: rotatedKey,
      BADTOWER_METRICS_KEY: rotatedMetrics,
    };
    const oldMetricsRes = await worker.fetch(
      new Request("https://station.test/v1/metrics", {
        headers: {
          Authorization: `Bearer ${env.BADTOWER_METRICS_KEY}`,
          "X-BadTower-Peer-IP": "198.51.100.30",
        },
      }),
      rotatedEnv,
    );
    expect(oldMetricsRes.status).toBe(401);
    const oldBody = await oldMetricsRes.text();
    expect(oldBody.includes(rotatedKey)).toBe(false);
    expect(oldBody.includes(rotatedMetrics)).toBe(false);

    const newMetricsRes = await worker.fetch(
      new Request("https://station.test/v1/metrics", {
        headers: {
          Authorization: `Bearer ${rotatedMetrics}`,
          "X-BadTower-Peer-IP": "198.51.100.30",
        },
      }),
      rotatedEnv,
    );
    expect(newMetricsRes.status).toBe(200);
    const metricsBody = await newMetricsRes.text();
    expect(metricsBody.includes(rotatedKey)).toBe(false);
    expect(metricsBody.includes(rotatedMetrics)).toBe(false);
  });

  it("enforces per-IP auth-failure rate limit and ignores spoofed CF-Connecting-IP from direct peers", async () => {
    let saw429 = false;
    for (let i = 0; i < 25; i += 1) {
      const res = await worker.fetch(
        new Request("https://station.test/v1/metrics", {
          headers: {
            Authorization: `Bearer invalid-token-${i}`,
            "X-BadTower-Peer-IP": "203.0.113.77",
            // Spoofing a new CF-Connecting-IP every request MUST NOT bypass per-IP limiting.
            "CF-Connecting-IP": `198.51.100.${i + 1}`,
          },
        }),
        env,
      );
      if (res.status === 429) {
        saw429 = true;
        expect(res.headers.get("Retry-After")).toBeTruthy();
        break;
      }
      expect(res.status).toBe(401);
    }
    expect(saw429).toBe(true);
  });

  it("enforces per-token burst rate limit across distinct IPs", async () => {
    const sharedToken = mintBearer();
    let saw429 = false;
    for (let i = 0; i < 70; i += 1) {
      const res = await worker.fetch(
        new Request("https://station.test/v1/native/version", {
          headers: {
            Authorization: `Bearer ${sharedToken}`,
            "X-BadTower-Peer-IP": `198.51.100.${100 + i}`,
          },
        }),
        env,
      );
      if (res.status === 429) {
        saw429 = true;
        expect(res.headers.get("Retry-After")).toBeTruthy();
        break;
      }
    }
    expect(saw429).toBe(true);
  });
});
