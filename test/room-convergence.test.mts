import { describe, expect, it } from "vitest";
import { bytesToHex, cidForBytes, createBlindCommit, sha256Bytes, utf8Encode } from "pactium";
import {
  BlindRoomStore, computeBinaryDagEventHash, computeBinaryMerkleRoot, computeBinaryNextStateRoot,
  createMemoryStoragePort, type BlindRoomStoragePort,
} from "@badtower/station-core";
import { createNodeSqliteStoragePort } from "@badtower/station-core/node-sqlite";

const roomId = new Uint8Array(32).fill(7);
const otherRoom = roomId.slice();
otherRoom[31] = 8;
const id = bytesToHex(roomId);
const zero = new Uint8Array(32);
const blindToken = new Uint8Array(32).fill(1);
const payload = utf8Encode("opaque");
const payloadCid = sha256Bytes(payload);
const event = { epoch: 0, blindToken, parentHashes: [], encryptedEvent: payload, payloadCid };
const sync = { knownHeads: [], fromEpoch: 0, limit: 16 };
const open = (storage: BlindRoomStoragePort) =>
  new BlindRoomStore({ storage, capacityBytes: () => 1_000_000 });

function snapshot() {
  const encryptedSnapshot = utf8Encode("snapshot");
  const snapshotCid = sha256Bytes(encryptedSnapshot);
  const deltaMerkleRoot = computeBinaryMerkleRoot([payloadCid]);
  const nextStateRoot = computeBinaryNextStateRoot(zero, deltaMerkleRoot, snapshotCid);
  const pactiumProofJson = utf8Encode(JSON.stringify({
    prevStateRoot: bytesToHex(zero), deltaMerkleRoot: bytesToHex(deltaMerkleRoot),
    nextStateRoot: bytesToHex(nextStateRoot), snapshotCid: bytesToHex(snapshotCid),
    deltaCids: [bytesToHex(payloadCid)],
  }));
  return { epoch: 0, blindToken, prevStateRoot: zero, deltaMerkleRoot, nextStateRoot,
    snapshotCid, encryptedSnapshot, pactiumProofJson };
}

describe("room DAG and wire projections", () => {
  it("uses one sequence and ledger across both entrances and protects shared content through compaction", async () => {
    const storage = createNodeSqliteStoragePort({ inMemory: true });
    const room = open(storage);
    try {
      await room.configure({ roomId });
      const first = await room.appendBinaryEvent(event);
      if (!first.ok) throw new Error(first.reason);
      const [parent] = await room.listPactiumCommits();
      expect(parent?.seq).toBe(0);
      const fields = { epoch: 0, seq: 1, parentHashes: [parent!.commitHash],
        payloadCid: cidForBytes(payload), payloadBytes: payload.length, stateRoot: "sha256:" + bytesToHex(zero) };
      const wrong = createBlindCommit({ ...fields, ledgerId: bytesToHex(otherRoom) });
      expect((await room.appendPactiumCommit({ commit: wrong, ciphertext: payload })).ok).toBe(false);
      await expect(room.configure({ roomId: otherRoom })).rejects.toThrow(/mismatch/);
      await expect(room.revoke(otherRoom)).rejects.toThrow(/mismatch/);
      const commit = createBlindCommit({ ...fields, ledgerId: id });
      const result = await room.appendPactiumCommit({ commit, ciphertext: payload });
      expect(result.ledgerHead).toMatchObject({ size: 2, ledgerId: id });
      expect((await room.appendPactiumCommit({ commit, ciphertext: payload })).ledgerHead?.size).toBe(2);
      const secondHash = computeBinaryDagEventHash(0, 2, [first.event.eventHash], payloadCid);
      const page = await room.syncBinary({ ...sync, limit: 1 });
      expect(page.headHashes).toEqual([first.event.eventHash]);
      const next = await room.syncBinary({ ...sync, knownHeads: page.headHashes });
      expect(next.events.map(e => e.eventHash)).toEqual([secondHash]);
      expect(next.headHashes).toEqual([secondHash]);
      expect(await room.info()).toMatchObject({ nextSeq: 3, eventCount: 2, headHashesHex: [bytesToHex(secondHash)] });
      expect(await room.storageStats()).toEqual({ eventCount: 2, trackedBlobBytes: payload.length });
      expect(await room.commitBinarySnapshot(snapshot())).toMatchObject({ ok: true, prunedEvents: 1 });
      const anchored = await room.getPactiumHeads();
      expect(await room.verifyPactiumDagConsistency({ trustedHeadHashes: anchored }))
        .toMatchObject({ ok: true, heads: anchored });
      expect(await room.getBlob(commit.payloadCid)).toEqual(payload);
      expect((await room.syncBinary(sync)).events.map(e => e.deliverySequence)).toEqual([2]);
      const last = await room.appendBinaryEvent({ ...event, parentHashes: [secondHash, snapshot().snapshotCid] });
      expect(last).toMatchObject({ ok: true, event: { deliverySequence: 3 } });
      expect((await room.verifyPactiumDagConsistency()).ok).toBe(true);
      expect(await room.getPactiumHeads()).toEqual([(await room.listPactiumCommits()).at(-1)!.commitHash]);
      await storage.putProtocolObject("blind-room", "replay-nonces", ["nonce"]);
      await storage.putProtocolObject("core:snapshot", id + ":historic", {});
      await storage.putProtocolObject("core:dag-compaction", id, {});
      await room.revoke(roomId);
      for (const scope of ["core:snapshot", "core:dag-compaction", "core:dag-meta", "core:dag-commit:" + id,
        "blind-room:wire", "blind-room:seq", ...["head", "meta", "entry", "node"].map(part => "ledger:" + id + ":" + part)]) {
        expect(await storage.listProtocolObjectKeys?.(scope)).toEqual([]);
      }
      expect(await storage.listProtocolObjectKeys?.("blind-room")).toEqual(["meta"]);
      expect(await room.getBlob(commit.payloadCid)).toBeNull();
    } finally {
      await room.close();
    }
  });

  it("migrates unindexed binary rows once without changing their delivery hashes", async () => {
    const storage = createMemoryStoragePort();
    const hash = computeBinaryDagEventHash(0, 1, [], payloadCid);
    const old = { roomIdHex: id, initialized: true, revoked: false, epoch: 0, stateRootHex: bytesToHex(zero),
      nextSeq: 2, headHashesHex: [bytesToHex(hash)], writeTokenKeyHex: null, epochAuthKeyHex: null,
      policy: null, trackedBlobBytes: payload.length };
    await storage.putProtocolObject("blind-room", "meta", old);
    await storage.putBlock(payload, { kind: "blind-room-event" });
    await storage.putProtocolObject("blind-room", "event:" + bytesToHex(hash), {
      eventHashHex: bytesToHex(hash), epoch: 0, deliverySequence: 1, parentHashesHex: [],
      payloadCidHex: bytesToHex(payloadCid), blobCid: cidForBytes(payload), stateRootHex: bytesToHex(zero),
    });
    for (const room of [open(storage), open(storage)]) {
      expect((await room.syncBinary(sync)).events.map(e => e.eventHash)).toEqual([hash]);
      expect(await room.listPactiumCommits()).toHaveLength(1);
      expect(await storage.getProtocolObject("ledger:" + id + ":meta", "state")).toMatchObject({ size: 1 });
      expect(await storage.getProtocolObject("blind-room", "meta")).not.toHaveProperty("nextSeq");
    }
  });

  it("rolls back snapshot resources and frontier when publication fails", async () => {
    const storage = createMemoryStoragePort();
    const room = open({ ...storage, async putProtocolObject(scope, key, value) {
      if (scope === "core:snapshot" && key.endsWith(":latest")) throw new Error("publication interrupted");
      return storage.putProtocolObject(scope, key, value);
    } });
    await room.configure({ roomId });
    await room.appendBinaryEvent(event);
    const before = await room.info();
    await expect(room.commitBinarySnapshot(snapshot())).rejects.toThrow("publication interrupted");
    expect(await room.info()).toEqual(before);
    expect(await room.getBlob(cidForBytes(snapshot().encryptedSnapshot))).toBeNull();
    expect(await room.getBlob(cidForBytes(payload))).toEqual(payload);
  });

  it("serializes competing writes and records a binary epoch transition exactly once", async () => {
    const storage = createMemoryStoragePort();
    const room = open(storage);
    await room.configure({ roomId });
    const attempts = await Promise.all([room, open(storage)].map(store => store.appendBinaryEvent({ ...event, epoch: 1 })));
    expect(attempts.filter(a => a.ok)).toHaveLength(1);
    expect(await room.listEpochTransitions()).toMatchObject([{ prevEpoch: 0, nextEpoch: 1 }]);
    expect(await room.info()).toMatchObject({ epoch: 1, nextSeq: 2, eventCount: 1 });
    expect((await room.verifyPactiumDagConsistency()).ok).toBe(true);
  });
});
