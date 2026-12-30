import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  PACTIUM_CRYPTO_SUITE,
  bytesToHex,
  createBlindCommitmentPolicy,
  generateMlDsa87KeyPair,
  sha256Bytes,
  signEnvelope,
  utf8Encode,
  encodeStandardBase64,
  type SnapshotProof,
} from "pactium";
import {
  BlindRoomStore,
  ENVELOPE_DOMAIN_EPOCH_TRANSITION,
  SlidingBurstLimiter,
  createMemoryStoragePort,
  prepareChronologicalSnapshotPolicy,
  resolveClientIp,
} from "@badtower/station-core";
import { createNodeSqliteStoragePort } from "@badtower/station-core/node-sqlite";
import {
  CordinaryMailbox,
  SUBPROTOCOL,
  encodeClientFrame,
} from "@badtower/plugin-cordinary";
import { MailboxStore } from "@badtower/station-core";

describe("BadTower core security hardening & convergence regressions", () => {
  it("retains full configured signer membership during chronological snapshot window check (08a3741)", () => {
    const k1 = generateMlDsa87KeyPair();
    const k2 = generateMlDsa87KeyPair();
    const policy = createBlindCommitmentPolicy({
      policyId: "test-chrono",
      quorumPolicy: {
        mode: "single",
        minSigners: 1,
        eligibleSigners: [
          {
            keyId: "k1",
            alg: "ml-dsa-87",
            pubkey: encodeStandardBase64(k1.publicKey),
            revokedAt: "2026-06-01T00:00:00.000Z",
          },
          {
            keyId: "k2",
            alg: "ml-dsa-87",
            pubkey: encodeStandardBase64(k2.publicKey),
            validFrom: "2026-01-01T00:00:00Z",
          },
        ],
      },
      snapshotPolicy: { requireQuorumSignature: true },
    });
    const fakeProof = {
      protocol: "pactium.v1",
      kind: "pactium.snapshot-proof",
      prevLedgerHead: { ledgerId: "r", size: 0, rootHash: "sha256:" + "0".repeat(64) },
      nextLedgerHead: { ledgerId: "r", size: 0, rootHash: "sha256:" + "0".repeat(64) },
      deltaProofs: [],
      consistencyProof: {
        protocol: "pactium.v1",
        proofType: "ledger.consistency.audit-path",
        firstSize: 0,
        secondSize: 0,
        firstRootHash: "sha256:" + "0".repeat(64),
        secondRootHash: "sha256:" + "0".repeat(64),
        consistencyPath: [],
      },
      checkpoint: {
        protocol: "pactium.v1",
        kind: "pactium.snapshot-checkpoint",
        ledgerId: "r",
        epoch: 0,
        prevStateRoot: "sha256:" + "0".repeat(64),
        deltaMerkleRoot: "sha256:" + "0".repeat(64),
        nextStateRoot: "sha256:" + "0".repeat(64),
        snapshotCid: "cid:sha256:" + "0".repeat(64),
        snapshotBytes: 0,
        createdAt: "2026-06-01T07:59:59+08:00",
        signatures: [{ keyId: "k1", alg: "ml-dsa-87", pubkey: "", sig: "" }],
      },
    } as unknown as SnapshotProof;
    const okRes = prepareChronologicalSnapshotPolicy(fakeProof, policy);
    expect(okRes.ok).toBe(true);
    if (okRes.ok) {
      // Both configured signers are retained even though only k1 signed.
      expect(okRes.policy.quorumPolicy.eligibleSigners.map((s) => s.keyId)).toEqual(["k1", "k2"]);
    }

    const revokedProof = {
      ...fakeProof,
      checkpoint: {
        ...fakeProof.checkpoint,
        createdAt: "2026-06-01T08:00:00+08:00",
      },
    } as SnapshotProof;
    const badRes = prepareChronologicalSnapshotPolicy(revokedProof, policy);
    expect(badRes.ok).toBe(false);
    if (!badRes.ok) {
      expect(badRes.failure.code).toBe("signer_revoked");
    }
  });

  it("isolates HELLO supersession when another stale socket has a corrupt attachment (2bcc1e6)", async () => {
    const sockets: unknown[] = [];
    const closedCodes: Array<{ ws: unknown; code: number }> = [];
    const corruptSocket = {
      deserializeAttachment: () => {
        throw new Error("corrupt attachment");
      },
      send: () => {},
      close: (code: number) => closedCodes.push({ ws: corruptSocket, code }),
    };
    const sent: Uint8Array[] = [];
    let liveAtt: unknown = {
      state: "challenged",
      nonce: new Uint8Array(32).fill(7),
      notAfter: Math.floor(Date.now() / 1000) + 3600,
    };
    const liveSocket = {
      deserializeAttachment: () => liveAtt,
      serializeAttachment: (next: unknown) => {
        liveAtt = next;
      },
      send: (buf: Uint8Array) => sent.push(buf),
      close: (code: number) => closedCodes.push({ ws: liveSocket, code }),
    };
    sockets.push(corruptSocket, liveSocket);

    const tables = new Map<string, Array<Record<string, unknown>>>();
    const fakeCtx = {
      getWebSockets: () => sockets as WebSocket[],
      storage: {
        transactionSync: <T,>(fn: () => T) => fn(),
        sql: {
          databaseSize: 0,
          exec: (query: string, ...params: unknown[]) => {
            if (query.startsWith("INSERT INTO meta")) {
              tables.set("meta", [{ id: 0, subject: new Uint8Array(params[0] as ArrayBuffer), revoked: 0, via: params[1] }]);
            }
            return {
              toArray: () => {
                if (query.includes("FROM meta")) return tables.get("meta") ?? [];
                return [];
              },
            };
          },
        },
      },
    } as unknown as DurableObjectState;

    const store = new MailboxStore(fakeCtx, { capacityBytes: () => 1_000_000 });
    const mailbox = new CordinaryMailbox({
      ctx: fakeCtx,
      store,
      mailboxId: () => new Uint8Array(16).fill(1),
      submitTo: async () => ({ outcome: "accepted" }),
    });
    const kp = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
    if (!("publicKey" in kp && "privateKey" in kp)) {
      throw new Error("expected Ed25519 CryptoKeyPair");
    }
    const rawPubBytes = await crypto.subtle.exportKey("raw", kp.publicKey);
    if (!(rawPubBytes instanceof ArrayBuffer)) {
      throw new Error("expected raw ArrayBuffer");
    }
    const rawPub = new Uint8Array(rawPubBytes);
    const nonce = new Uint8Array(32).fill(7);
    const context = utf8Encode("cordinary-mailbox-hello-v1");
    const payload = new Uint8Array(context.length + nonce.length);
    payload.set(context, 0);
    payload.set(nonce, context.length);
    const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", kp.privateKey, payload));

    const hello = encodeClientFrame({ kind: "hello", deviceKey: rawPub, signature: sig });
    const helloCopy = new Uint8Array(hello.byteLength);
    helloCopy.set(hello);
    await mailbox.onMessage(liveSocket as unknown as WebSocket, helloCopy.buffer);

    expect(closedCodes.some((c) => c.ws === corruptSocket && c.code === 1008)).toBe(true);
    expect(closedCodes.some((c) => c.ws === liveSocket)).toBe(false);
    expect(sent.length).toBeGreaterThanOrEqual(1);
    expect(SUBPROTOCOL).toBe("cordinary.mailbox.v1");
  });

  it("rejects epochAuthKeyHex in public envelopes, stale replay timestamps, and duplicate nonces", async () => {
    const k1 = generateMlDsa87KeyPair();
    const roomId = new Uint8Array(32).fill(0x22);
    const roomIdHex = bytesToHex(roomId);
    const wtk0 = randomBytes(32);
    const wtk1 = randomBytes(32);
    let nowMs = Date.parse("2026-12-28T00:00:00.000Z");
    const store = new BlindRoomStore({
      storage: createMemoryStoragePort(),
      capacityBytes: () => 5_000_000,
      enforceReplayWindow: true,
      maxClockSkewMs: 300_000,
      nowMs: () => nowMs,
    });
    await store.configure({
      roomId,
      epoch: 0,
      writeTokenKey: wtk0,
      quorumPolicy: {
        mode: "single",
        minSigners: 1,
        eligibleSigners: [{ keyId: "s1", alg: "ml-dsa-87", pubkey: encodeStandardBase64(k1.publicKey) }],
      },
    });

    // 1. Secret redaction: epochAuthKeyHex MUST be rejected inside signed public envelope.
    const leakedEnv = signEnvelope({
      domain: ENVELOPE_DOMAIN_EPOCH_TRANSITION,
      core: {
        v: 1,
        cryptoSuite: PACTIUM_CRYPTO_SUITE,
        roomId: roomIdHex,
        prevEpoch: 0,
        nextEpoch: 1,
        nextWriteTokenKeyHash: `sha256:${bytesToHex(sha256Bytes(wtk1))}`,
        epochAuthKeyHex: "aa".repeat(32),
        issuedAt: "2026-12-28T00:00:00.000Z",
      },
      signers: [{ keyId: "s1", publicKey: k1.publicKey, secretKey: k1.secretKey }],
    });
    const leakedRes = await store.advanceEpoch({
      envelope: leakedEnv,
      nextWriteTokenKeyHex: bytesToHex(wtk1),
    });
    expect(leakedRes.ok).toBe(false);

    // 2. Anti-replay timestamp skew window rejection (>5 min old).
    const staleEnv = signEnvelope({
      domain: ENVELOPE_DOMAIN_EPOCH_TRANSITION,
      core: {
        v: 1,
        cryptoSuite: PACTIUM_CRYPTO_SUITE,
        roomId: roomIdHex,
        prevEpoch: 0,
        nextEpoch: 1,
        nextWriteTokenKeyHash: `sha256:${bytesToHex(sha256Bytes(wtk1))}`,
        issuedAt: "2026-12-27T23:50:00.000Z",
        nonce: "nonce-1",
      },
      signers: [{ keyId: "s1", publicKey: k1.publicKey, secretKey: k1.secretKey }],
    });
    const staleRes = await store.advanceEpoch({
      envelope: staleEnv,
      nextWriteTokenKeyHex: bytesToHex(wtk1),
    });
    expect(staleRes.ok).toBe(false);
    if (!staleRes.ok) {
      expect(staleRes.reason).toContain("anti-replay");
    }

    // 3. Valid transition succeeds; replayed nonce on next epoch transition fails!
    const freshEnv = signEnvelope({
      domain: ENVELOPE_DOMAIN_EPOCH_TRANSITION,
      core: {
        v: 1,
        cryptoSuite: PACTIUM_CRYPTO_SUITE,
        roomId: roomIdHex,
        prevEpoch: 0,
        nextEpoch: 1,
        nextWriteTokenKeyHash: `sha256:${bytesToHex(sha256Bytes(wtk1))}`,
        issuedAt: "2026-12-28T00:00:30.000Z",
        nonce: "nonce-unique-1",
      },
      signers: [{ keyId: "s1", publicKey: k1.publicKey, secretKey: k1.secretKey }],
    });
    const okRes = await store.advanceEpoch({
      envelope: freshEnv,
      nextWriteTokenKeyHex: bytesToHex(wtk1),
    });
    expect(okRes.ok).toBe(true);

    const wtk2 = randomBytes(32);
    const replayNonceEnv = signEnvelope({
      domain: ENVELOPE_DOMAIN_EPOCH_TRANSITION,
      core: {
        v: 1,
        cryptoSuite: PACTIUM_CRYPTO_SUITE,
        roomId: roomIdHex,
        prevEpoch: 1,
        nextEpoch: 2,
        nextWriteTokenKeyHash: `sha256:${bytesToHex(sha256Bytes(wtk2))}`,
        issuedAt: "2026-12-28T00:01:00.000Z",
        nonce: "nonce-unique-1",
      },
      signers: [{ keyId: "s1", publicKey: k1.publicKey, secretKey: k1.secretKey }],
    });
    const replayRes = await store.advanceEpoch({
      envelope: replayNonceEnv,
      nextWriteTokenKeyHex: bytesToHex(wtk2),
    });
    expect(replayRes.ok).toBe(false);
    if (!replayRes.ok) {
      expect(replayRes.reason).toContain("replayed envelope nonce");
    }
  });

  it("enforces bounded-memory overflow bucketing and trusted-proxy-only CF-Connecting-IP resolution", () => {
    const limiter = new SlidingBurstLimiter({ maxRequests: 2, windowMs: 10_000, maxKeys: 16 });
    let overflowBlocked = 0;
    for (let i = 0; i < 40; i += 1) {
      const res = limiter.consume("ip", `203.0.113.${i}`, 1_000);
      if (!res.allowed) overflowBlocked += 1;
    }
    expect(limiter.size()).toBeLessThanOrEqual(16);
    expect(overflowBlocked).toBeGreaterThan(0);
    // An already-tracked blocked key cannot be evicted by spraying fresh keys.
    expect(limiter.consume("ip", "203.0.113.0", 1_000).allowed).toBe(true);
    expect(limiter.consume("ip", "203.0.113.0", 1_000).allowed).toBe(false);

    const spoofReq = new Request("https://station.test/healthz", {
      headers: { "CF-Connecting-IP": "198.51.100.9" },
    });
    expect(resolveClientIp(spoofReq, { peerIp: "203.0.113.5" })).toBe("203.0.113.5");
    expect(resolveClientIp(spoofReq, { peerIp: "127.0.0.1" })).toBe("198.51.100.9");
    expect(
      resolveClientIp(spoofReq, {
        peerIp: "10.0.0.2",
        trustedProxies: new Set(["10.0.0.2"]),
      }),
    ).toBe("198.51.100.9");
    expect(resolveClientIp(spoofReq)).toBe("direct");
  });

  it("loads secrets from *_FILE paths without echoing secret values in container-entrypoint.sh", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-secret-file-"));
    try {
      const stationVal = Buffer.from(randomBytes(32)).toString("base64url");
      const metricsVal = Buffer.from(randomBytes(32)).toString("base64url");
      const stationFile = path.join(dir, "station.key");
      const metricsFile = path.join(dir, "metrics.key");
      const capnpOut = path.join(dir, "runtime");
      const fakeWorkerd = path.join(dir, "fake-workerd.sh");
      fs.writeFileSync(stationFile, `${stationVal}\n`, { mode: 0o600 });
      fs.writeFileSync(metricsFile, `${metricsVal}\n`, { mode: 0o600 });
      fs.writeFileSync(fakeWorkerd, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
      fs.writeFileSync(path.join(dir, "worker.js"), "export default {};\n");
      fs.writeFileSync(path.join(dir, "server.key"), "k\n");
      fs.writeFileSync(path.join(dir, "server.crt"), "c\n");

      const out = execFileSync(
        "sh",
        [path.resolve("scripts/container-entrypoint.sh")],
        {
          encoding: "utf8",
          env: {
            ...process.env,
            BADTOWER_VARS_FILE: path.join(dir, "missing.vars"),
            BADTOWER_STATION_KEY_FILE: stationFile,
            BADTOWER_METRICS_KEY_FILE: metricsFile,
            BADTOWER_STATE_DIR: path.join(dir, "state"),
            BADTOWER_WORKER_BUNDLE: path.join(dir, "worker.js"),
            BADTOWER_TLS_KEY: path.join(dir, "server.key"),
            BADTOWER_TLS_CERT: path.join(dir, "server.crt"),
            BADTOWER_WORKERD_BIN: fakeWorkerd,
            TMPDIR: capnpOut,
          },
        },
      );
      expect(out.includes(stationVal)).toBe(false);
      expect(out.includes(metricsVal)).toBe(false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rolls back memory storage blocks and objects when withWriteLock throws", async () => {
    const port = createMemoryStoragePort();
    await port.initialize();
    await port.putProtocolObject("scope", "k", { v: 1 });
    const baseBlock = await port.putBlock(utf8Encode("base"), { kind: "test" });

    let tempCid = "";
    await expect(
      port.withWriteLock!(async () => {
        await port.putProtocolObject("scope", "k", { v: 2 });
        await port.putProtocolObject("scope", "temp", { v: 99 });
        const tempBlock = await port.putBlock(utf8Encode("temp"), { kind: "test" });
        tempCid = String(tempBlock["cid"]);
        throw new Error("abort tx");
      }),
    ).rejects.toThrow("abort tx");

    expect(await port.getProtocolObject("scope", "k")).toEqual({ v: 1 });
    expect(await port.getProtocolObject("scope", "temp")).toBeNull();
    expect(await port.hasBlock(String(baseBlock["cid"]))).toBe(true);
    expect(await port.hasBlock(tempCid)).toBe(false);
  });

  it("serializes external node-sqlite reads and writes behind an active aborting transaction", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bt-sqlite-iso-"));
    const port = createNodeSqliteStoragePort({ dataDir: dir });
    try {
      await port.initialize();
      await port.putProtocolObject("iso", "shared", "initial");

      let releaseTx!: () => void;
      const txEntered = new Promise<void>((resolve) => {
        void port
          .withWriteLock!(async () => {
            await port.putProtocolObject("iso", "shared", "dirty");
            resolve();
            await new Promise<void>((r) => {
              releaseTx = r;
            });
            throw new Error("rollback tx");
          })
          .catch(() => {});
      });

      await txEntered;
      const externalReadPromise = port.getProtocolObject("iso", "shared");
      const externalWritePromise = port.putProtocolObject("iso", "independent", "committed");
      releaseTx();

      expect(await externalReadPromise).toBe("initial");
      await externalWritePromise;
      expect(await port.getProtocolObject("iso", "shared")).toBe("initial");
      expect(await port.getProtocolObject("iso", "independent")).toBe("committed");
    } finally {
      await port.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
