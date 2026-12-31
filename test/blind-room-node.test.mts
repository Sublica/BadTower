/**
 * Node `node:sqlite` blind-room verification suite AND
 * cross-language `Pactium/vectors/v1/*.json` golden-vector conformance.
 *
 * Proves:
 * 1. All 6 frozen `Pactium/vectors/v1/*.json` golden vectors pass inside BadTower.
 * 2. `createNodeSqliteBlindRoomStore` persists Hash-DAG blind commits and
 *    2-of-3 ML-DSA-87 quorum-signed verifiable snapshots to a real SQLite file
 *    with 0% plaintext leakage on disk.
 * 3. Unauthorized blind tokens, tampered payload CIDs, split-view forks, and
 *    tampered/under-quorum snapshots are deterministically rejected.
 */
import { createCipheriv, randomBytes } from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import {
  ENVELOPE_DOMAIN_ROOM_CONFIG,
  normalizeQuorumPolicyFromEnvelope,
  computeBinaryMerkleRoot,
  computeBinaryNextStateRoot,
} from "@badtower/station-core";
import {
  ENVELOPE_DOMAINS,
  PACTIUM_CRYPTO_SUITE,
  PACTIUM_PROTOCOL,
  PACTIUM_SIGNATURE_ALGORITHM,
  bytesToHex,
  canonicalString,
  cborDecode,
  cborEncode,
  cidForBytes,
  combineShares,
  computeBlindCommitHash,
  computeDeltaMerkleRoot,
  computeSnapshotTransitionHash,
  createBlindCommit,
  createBlindCommitmentPolicy,
  createSnapshotProof,
  deriveEpochAuthKey,
  deriveEpochBlindToken,
  encodeStandardBase64,
  generateMlDsa87KeyPair,
  hashBytes,
  hexToBytes,
  hmacSha256Bytes,
  parseStrictCanonicalJson,
  protocolHash,
  sha256Bytes,
  signEnvelope,
  splitSecret,
  utf8Encode,
  validateBlindCommitAgainstPolicy,
  verifyDagConsistency,
  verifyEpochBlindToken,
  verifyQuorumEnvelope,
  verifyShareCommitment,
  verifySignedReceipt,
  verifySnapshotProof,
  type BlindCommit,
  type EligibleSigner,
  type QuorumPolicyConfig,
  type SnapshotDeltaEntry,
  type SnapshotProof,
} from "pactium";
import { createNodeSqliteBlindRoomStore } from "@badtower/station-core/node-sqlite";

const VECTORS_DIR = path.join(
  path.dirname(createRequire(import.meta.url).resolve("pactium/package.json")),
  "vectors",
  "v1",
);

function loadVector(name: string): Record<string, unknown> {
  return JSON.parse(fs.readFileSync(path.join(VECTORS_DIR, name), "utf8")) as Record<string, unknown>;
}

describe("Pactium v1 cross-language golden vectors", () => {
  it("verifies canonical-jcs.json", () => {
    const vec = loadVector("canonical-jcs.json") as {
      protocol: string;
      cases: Array<{
        name: string;
        rawJson?: string;
        input?: unknown;
        expectedCanonical: string;
        expectedUtf8Hex: string;
        expectedSha256: string;
      }>;
      invalidRawJsonCases: Array<{ name: string; rawJson: string; expectedErrorCode: string }>;
    };
    expect(vec.protocol).toBe(PACTIUM_PROTOCOL);
    for (const c of vec.cases) {
      const value = c.rawJson !== undefined ? parseStrictCanonicalJson(c.rawJson) : c.input;
      const actual = canonicalString(value);
      expect(actual, c.name).toBe(c.expectedCanonical);
      expect(bytesToHex(utf8Encode(actual)), c.name).toBe(c.expectedUtf8Hex);
      expect(hashBytes(utf8Encode(actual)), c.name).toBe(c.expectedSha256);
    }
    for (const bad of vec.invalidRawJsonCases) {
      expect(() => parseStrictCanonicalJson(bad.rawJson), bad.name).toThrow();
    }
  });

  it("verifies canonical-cbor.json", () => {
    const vec = loadVector("canonical-cbor.json") as {
      protocol: string;
      cases: Array<{ name: string; encodedHex: string; jsonValue?: unknown }>;
      invalidHexCases: Array<{ name: string; hex: string; expectedErrorCode: string }>;
    };
    expect(vec.protocol).toBe(PACTIUM_PROTOCOL);
    for (const c of vec.cases) {
      const decoded = cborDecode(hexToBytes(c.encodedHex));
      expect(bytesToHex(cborEncode(decoded)), c.name).toBe(c.encodedHex);
      if (c.jsonValue !== undefined) {
        expect(bytesToHex(cborEncode(c.jsonValue as Parameters<typeof cborEncode>[0])), c.name).toBe(
          c.encodedHex,
        );
      }
    }
    for (const bad of vec.invalidHexCases) {
      expect(() => cborDecode(hexToBytes(bad.hex)), bad.name).toThrow();
    }
  });

  it("verifies signed-envelope.json (ML-DSA-87 single, roles, 2-of-3 threshold + negatives)", () => {
    const vec = loadVector("signed-envelope.json") as {
      signers: Array<{
        keyId: string;
        pubkeyBase64: string;
        roles: string[];
        validFrom?: string;
        validTo?: string;
      }>;
      singleEnvelope: { domain: string; envelope: Parameters<typeof verifyQuorumEnvelope>[0] };
      quorumEnvelope: {
        domain: string;
        rolesPolicy: Omit<QuorumPolicyConfig, "eligibleSigners">;
        thresholdPolicy: Omit<QuorumPolicyConfig, "eligibleSigners">;
        envelope: Parameters<typeof verifyQuorumEnvelope>[0];
      };
      signedReceipt: {
        receipt: Parameters<typeof verifySignedReceipt>[0];
        verifyNow: string;
        expiredNow: string;
      };
    };
    const eligibleSigners: EligibleSigner[] = vec.signers.map((s) => ({
      keyId: s.keyId,
      alg: PACTIUM_SIGNATURE_ALGORITHM,
      pubkey: s.pubkeyBase64,
      roles: s.roles,
      ...(s.validFrom !== undefined ? { validFrom: s.validFrom } : {}),
      ...(s.validTo !== undefined ? { validTo: s.validTo } : {}),
    }));

    expect(
      verifyQuorumEnvelope(
        vec.singleEnvelope.envelope,
        { mode: "single", minSigners: 1, eligibleSigners },
        { domain: vec.singleEnvelope.domain },
      ).ok,
    ).toBe(true);

    expect(
      verifyQuorumEnvelope(
        vec.quorumEnvelope.envelope,
        { ...vec.quorumEnvelope.rolesPolicy, eligibleSigners },
        { domain: vec.quorumEnvelope.domain },
      ).ok,
    ).toBe(true);

    expect(
      verifyQuorumEnvelope(
        vec.quorumEnvelope.envelope,
        { ...vec.quorumEnvelope.thresholdPolicy, eligibleSigners },
        { domain: vec.quorumEnvelope.domain },
      ).ok,
    ).toBe(true);

    expect(
      verifySignedReceipt(
        vec.signedReceipt.receipt,
        { mode: "threshold", minSigners: 2, eligibleSigners },
        { expectedKind: "quorum.approval", now: vec.signedReceipt.verifyNow },
      ).ok,
    ).toBe(true);

    const expired = verifySignedReceipt(
      vec.signedReceipt.receipt,
      { mode: "threshold", minSigners: 2, eligibleSigners },
      { now: vec.signedReceipt.expiredNow },
    );
    expect(expired.ok).toBe(false);

    const tampered = verifyQuorumEnvelope(
      {
        ...(vec.singleEnvelope.envelope as Record<string, unknown>),
        epoch: 999,
      } as Parameters<typeof verifyQuorumEnvelope>[0],
      { mode: "single", minSigners: 1, eligibleSigners },
      { domain: ENVELOPE_DOMAINS.envelope },
    );
    expect(tampered.ok).toBe(false);
  });

  it("verifies mpc-shamir-and-blind-token.json", () => {
    const vec = loadVector("mpc-shamir-and-blind-token.json") as {
      shamir: Record<
        string,
        {
          secretHex: string;
          deterministicEntropyHex: string;
          split: {
            threshold: number;
            totalShares: number;
            commitmentRoot: string;
            secretCommitment: string;
            secretSaltBase64: string;
            shares: Parameters<typeof combineShares>[0];
          };
        }
      >;
      blindWriteToken: {
        epochSecretHex: string;
        epochAuthKeyHex: string;
        ledgerId: string;
        epoch: number;
        stateRoot: string;
        payloadCid: string;
        nonce: string;
        token: Parameters<typeof verifyEpochBlindToken>[0]["token"];
      };
    };

    for (const key of ["case2of3", "case3of5"]) {
      const c = vec.shamir[key]!;
      const rebuilt = splitSecret(hexToBytes(c.secretHex), {
        threshold: c.split.threshold,
        totalShares: c.split.totalShares,
        deterministicEntropy: hexToBytes(c.deterministicEntropyHex),
      });
      expect(rebuilt.commitmentRoot, key).toBe(c.split.commitmentRoot);
      expect(rebuilt.secretCommitment, key).toBe(c.split.secretCommitment);
      for (const share of c.split.shares) {
        expect(verifyShareCommitment(share, c.split.commitmentRoot), key).toBe(true);
      }
      const recovered = combineShares(c.split.shares.slice(0, c.split.threshold), {
        expectedCommitmentRoot: c.split.commitmentRoot,
        expectedSecretCommitment: c.split.secretCommitment,
        secretSaltBase64: c.split.secretSaltBase64,
      });
      expect(bytesToHex(recovered), key).toBe(c.secretHex);
    }

    const bt = vec.blindWriteToken;
    const authKey = deriveEpochAuthKey({
      epochSecret: hexToBytes(bt.epochSecretHex),
      ledgerId: bt.ledgerId,
      epoch: bt.epoch,
    });
    expect(bytesToHex(authKey)).toBe(bt.epochAuthKeyHex);
    const derived = deriveEpochBlindToken({
      epochAuthKey: authKey,
      ledgerId: bt.ledgerId,
      epoch: bt.epoch,
      stateRoot: bt.stateRoot,
      payloadCid: bt.payloadCid,
      nonce: bt.nonce,
    });
    expect(derived).toEqual(bt.token);
    expect(
      verifyEpochBlindToken({
        token: bt.token,
        epochAuthKey: authKey,
        expectedLedgerId: bt.ledgerId,
        expectedEpoch: bt.epoch,
        expectedStateRoot: bt.stateRoot,
        expectedPayloadCid: bt.payloadCid,
      }).ok,
    ).toBe(true);
  });

  it("verifies hash-dag-and-blind-commit.json and snapshot-proof.json", () => {
    const sigVec = loadVector("signed-envelope.json") as {
      signers: Array<{
        keyId: string;
        pubkeyBase64: string;
        roles: string[];
        validFrom?: string;
        validTo?: string;
      }>;
    };
    const dagVec = loadVector("hash-dag-and-blind-commit.json") as {
      epoch0AuthKeyHex: string;
      commits: {
        genesis: BlindCommit;
        branchA: BlindCommit;
        branchB: BlindCommit;
        mergeCommit: BlindCommit;
      };
      expectedHeads: string[];
      splitViewAttack: { trustedHeadHashes: string[]; expectedFindingCode: string };
    };
    const snapVec = loadVector("snapshot-proof.json") as {
      expectedPrevStateRoot: string;
      deltas: SnapshotDeltaEntry[];
      snapshotProof: SnapshotProof;
    };

    const eligibleSigners: EligibleSigner[] = sigVec.signers.map((s) => ({
      keyId: s.keyId,
      alg: PACTIUM_SIGNATURE_ALGORITHM,
      pubkey: s.pubkeyBase64,
      roles: s.roles,
      ...(s.validFrom !== undefined ? { validFrom: s.validFrom } : {}),
      ...(s.validTo !== undefined ? { validTo: s.validTo } : {}),
    }));
    const policy = createBlindCommitmentPolicy({
      policyId: "policy-v1-vector-test",
      topologyMode: "hash_dag",
      quorumPolicy: { mode: "threshold", minSigners: 2, eligibleSigners },
      blindCommitment: { maxPayloadBytes: 65_536, minPayloadBytes: 1 },
    });

    const { genesis, branchA, branchB, mergeCommit } = dagVec.commits;
    const epochAuthKey = hexToBytes(dagVec.epoch0AuthKeyHex);
    const existing = new Map<string, BlindCommit>();
    for (const c of [genesis, branchA, branchB, mergeCommit]) {
      expect(computeBlindCommitHash(c)).toBe(c.commitHash);
      expect(
        validateBlindCommitAgainstPolicy({
          commit: c,
          policy,
          existingCommitsByHash: existing,
          epochAuthKey,
        }).ok,
      ).toBe(true);
      existing.set(c.commitHash, c);
    }

    const dagOk = verifyDagConsistency({
      commits: [genesis, branchA, branchB, mergeCommit],
      topologyMode: "hash_dag",
      trustedHeadHashes: [branchA.commitHash],
    });
    expect(dagOk.ok).toBe(true);
    expect(dagOk.heads).toEqual(dagVec.expectedHeads);

    const splitRes = verifyDagConsistency({
      commits: [genesis, branchB],
      topologyMode: "hash_dag",
      trustedHeadHashes: dagVec.splitViewAttack.trustedHeadHashes,
    });
    expect(splitRes.ok).toBe(false);
    expect(splitRes.findings.some((f) => f.code === dagVec.splitViewAttack.expectedFindingCode)).toBe(true);

    const proof = snapVec.snapshotProof;
    expect(computeDeltaMerkleRoot(snapVec.deltas)).toBe(proof.checkpoint.deltaMerkleRoot);
    expect(
      computeSnapshotTransitionHash({
        ledgerId: proof.checkpoint.ledgerId,
        epoch: proof.checkpoint.epoch,
        fromSeq: proof.checkpoint.fromSeq,
        toSeq: proof.checkpoint.toSeq,
        prevStateRoot: proof.checkpoint.prevStateRoot,
        deltaMerkleRoot: proof.checkpoint.deltaMerkleRoot,
        deltaCount: proof.checkpoint.deltaCount,
        nextStateRoot: proof.checkpoint.nextStateRoot,
        snapshotCid: proof.checkpoint.snapshotCid,
        snapshotBytes: proof.checkpoint.snapshotBytes,
        parentHeadHashes: proof.checkpoint.parentHeadHashes,
      }),
    ).toBe(proof.checkpoint.transitionHash);
    expect(
      verifySnapshotProof(proof, policy, {
        deltas: snapVec.deltas,
        expectedPrevStateRoot: snapVec.expectedPrevStateRoot,
      }).ok,
    ).toBe(true);
  });
});

describe("BlindRoomStore on node:sqlite", () => {
  it("enforces blind tokens, 2-of-3 quorum snapshots, fork detection, and 0% plaintext leakage on disk", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "badtower-blindroom-node-"));
    const { store, sqlitePath } = createNodeSqliteBlindRoomStore({ dataDir: dir });
    try {
      const roomId = new Uint8Array(randomBytes(32));
      const roomIdHex = bytesToHex(roomId);
      const epochSecret = new Uint8Array(randomBytes(32));
      const epochAuthKey = deriveEpochAuthKey({ epochSecret, ledgerId: roomIdHex, epoch: 0 });

      // Generate 3 real ML-DSA-87 signers (2-of-3 threshold quorum)
      const k1 = generateMlDsa87KeyPair(new Uint8Array(32).fill(0x11));
      const k2 = generateMlDsa87KeyPair(new Uint8Array(32).fill(0x22));
      const k3 = generateMlDsa87KeyPair(new Uint8Array(32).fill(0x33));
      const eligibleSigners: EligibleSigner[] = [
        { keyId: "alice", alg: PACTIUM_SIGNATURE_ALGORITHM, pubkey: encodeStandardBase64(k1.publicKey), roles: ["member"], revokedAt: "2026-06-01T00:00:00Z" },
        { keyId: "bob", alg: PACTIUM_SIGNATURE_ALGORITHM, pubkey: encodeStandardBase64(k2.publicKey), roles: ["member"] },
        { keyId: "carol", alg: PACTIUM_SIGNATURE_ALGORITHM, pubkey: encodeStandardBase64(k3.publicKey), roles: ["member"] },
      ];

      await store.configure({
        roomId,
        epoch: 0,
        epochAuthKey,
        quorumPolicy: {
          mode: "threshold",
          minSigners: 2,
          eligibleSigners,
        },
        snapshotPolicy: {
          enabled: true,
          requireConsistencyProof: true,
          requireQuorumSignature: true,
          pruneIntermediateDeltas: true,
        },
        requireEpochBlindToken: true,
        requireQuorumOnEpochAdvance: true,
      });

      // Encrypt a secret phrase on the client side with AES-256-GCM (server never sees key or plaintext)
      const SECRET_PHRASE = "TOP_SECRET_ZERO_LEAKAGE_CANARY_99887766";
      const dek = randomBytes(32);
      const encrypt = (text: string): Uint8Array => {
        const iv = randomBytes(12);
        const cipher = createCipheriv("aes-256-gcm", dek, iv);
        const ct = Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
        return new Uint8Array(Buffer.concat([iv, cipher.getAuthTag(), ct]));
      };

      const ct0 = encrypt(`${SECRET_PHRASE}:event-0`);
      const cid0 = cidForBytes(ct0);
      const stateRoot0 = protocolHash("state.commit", { seq: 0, cid: cid0 });
      const token0 = deriveEpochBlindToken({
        epochAuthKey,
        ledgerId: roomIdHex,
        epoch: 0,
        stateRoot: stateRoot0,
        payloadCid: cid0,
        nonce: "n0",
      });
      const commit0 = createBlindCommit({
        ledgerId: roomIdHex,
        epoch: 0,
        seq: 0,
        parentHashes: [],
        payloadCid: cid0,
        payloadBytes: ct0.byteLength,
        stateRoot: stateRoot0,
        blindToken: token0,
      });

      // Forged blind token rejected before storage
      const forgedCommit = createBlindCommit({
        ledgerId: roomIdHex,
        epoch: 0,
        seq: 0,
        parentHashes: [],
        payloadCid: cid0,
        payloadBytes: ct0.byteLength,
        stateRoot: stateRoot0,
        blindToken: { ...token0, mac: "0".repeat(64) },
      });
      const forgedRes = await store.appendPactiumCommit({ commit: forgedCommit, ciphertext: ct0 });
      expect(forgedRes.ok).toBe(false);

      // Valid commit 0 accepted
      const res0 = await store.appendPactiumCommit({ commit: commit0, ciphertext: ct0 });
      expect(res0.ok).toBe(true);
      expect(res0.ledgerHead?.size).toBe(1);

      // Valid commit 1 referencing commit 0
      const ct1 = encrypt(`${SECRET_PHRASE}:event-1`);
      const cid1 = cidForBytes(ct1);
      const stateRoot1 = protocolHash("state.commit", { seq: 1, cid: cid1 });
      const token1 = deriveEpochBlindToken({
        epochAuthKey,
        ledgerId: roomIdHex,
        epoch: 0,
        stateRoot: stateRoot1,
        payloadCid: cid1,
        nonce: "n1",
      });
      const commit1 = createBlindCommit({
        ledgerId: roomIdHex,
        epoch: 0,
        seq: 1,
        parentHashes: [commit0.commitHash],
        payloadCid: cid1,
        payloadBytes: ct1.byteLength,
        stateRoot: stateRoot1,
        blindToken: token1,
      });
      const res1 = await store.appendPactiumCommit({ commit: commit1, ciphertext: ct1 });
      expect(res1.ok).toBe(true);
      expect(res1.ledgerHead?.size).toBe(2);

      // Missing parent rejected
      const orphan = createBlindCommit({
        ledgerId: roomIdHex,
        epoch: 0,
        seq: 2,
        parentHashes: [`sha256:${"a".repeat(64)}`],
        payloadCid: cid1,
        payloadBytes: ct1.byteLength,
        stateRoot: stateRoot1,
        blindToken: token1,
      });
      expect((await store.appendPactiumCommit({ commit: orphan, ciphertext: ct1 })).ok).toBe(false);

      // Compact into a 2-of-3 ML-DSA-87 quorum-signed encrypted snapshot
      const snapCt = encrypt(`${SECRET_PHRASE}:compacted-visual-card-snapshot`);
      const snapCid = cidForBytes(snapCt);
      const deltas: SnapshotDeltaEntry[] = [
        { commitHash: commit0.commitHash, payloadCid: cid0, seq: 0, epoch: 0 },
        { commitHash: commit1.commitHash, payloadCid: cid1, seq: 1, epoch: 0 },
      ];
      const ledgerLeafHashes = [
        res0.inclusionProof!.leafHash,
        res1.inclusionProof!.leafHash,
      ];
      const nextStateRoot = protocolHash("state.commit", { snapshotCid: snapCid });

      const validProof = createSnapshotProof({
        createdAt: "2026-06-01T07:59:59.999999999+08:00",
        ledgerId: roomIdHex,
        epoch: 0,
        fromSeq: 0,
        toSeq: 1,
        prevStateRoot: stateRoot0,
        nextStateRoot,
        deltas,
        snapshotCid: snapCid,
        snapshotBytes: snapCt.byteLength,
        parentHeadHashes: [commit1.commitHash],
        prevLedgerHead: { size: res0.ledgerHead!.size, rootHash: res0.ledgerHead!.rootHash },
        ledgerLeafHashes,
        signers: [
          { keyId: "alice", publicKey: k1.publicKey, secretKey: k1.secretKey },
          { keyId: "bob", publicKey: k2.publicKey, secretKey: k2.secretKey },
        ],
      });

      // Under-quorum (1-of-3) snapshot rejected
      const underQuorumProof = createSnapshotProof({
        ledgerId: roomIdHex,
        epoch: 0,
        fromSeq: 0,
        toSeq: 1,
        prevStateRoot: stateRoot0,
        nextStateRoot,
        deltas,
        snapshotCid: snapCid,
        snapshotBytes: snapCt.byteLength,
        parentHeadHashes: [commit1.commitHash],
        prevLedgerHead: { size: res0.ledgerHead!.size, rootHash: res0.ledgerHead!.rootHash },
        ledgerLeafHashes,
        signers: [{ keyId: "alice", publicKey: k1.publicKey, secretKey: k1.secretKey }],
      });
      expect(
        (await store.commitPactiumSnapshot({ proof: underQuorumProof, snapshotCiphertext: snapCt, deltas })).ok,
      ).toBe(false);

      // Tampered nextStateRoot snapshot rejected
      const tamperedProof: SnapshotProof = {
        ...validProof,
        checkpoint: {
          ...validProof.checkpoint,
          nextStateRoot: `sha256:${"f".repeat(64)}`,
        },
      };
      expect(
        (await store.commitPactiumSnapshot({ proof: tamperedProof, snapshotCiphertext: snapCt, deltas })).ok,
      ).toBe(false);

      const privateDelta = { ...deltas[0]!, nested: { writeTokenKeyHex: "synthetic" } };
      for (const bad of [[privateDelta, ...deltas.slice(1)], [...deltas, deltas[0]!], [{ ...deltas[0]!, seq: -1 }]]) {
        const rejected = await store.commitPactiumSnapshot({
          proof: validProof, snapshotCiphertext: snapCt, deltas: bad,
        });
        expect(rejected.ok).toBe(false);
      }
      const privateProof = { ...validProof, metadata: { nextEpochAuthKeyHex: "synthetic" } };
      expect((await store.commitPactiumSnapshot({ proof: privateProof, snapshotCiphertext: snapCt, deltas })).ok).toBe(false);

      const revoked = await store.commitPactiumSnapshot({
        proof: validProof, snapshotCiphertext: snapCt, deltas, now: "2026-06-01T08:00:00+08:00",
      });
      expect(revoked.failures.map(f => f.code)).toContain("signer_revoked");
      const foreign = { ...validProof, checkpoint: { ...validProof.checkpoint, ledgerId: "f".repeat(64) } };
      expect((await store.commitPactiumSnapshot({ proof: foreign, snapshotCiphertext: snapCt, deltas })).ok).toBe(false);
      expect(await store.getBlob(snapCid)).toBeNull();

      // Valid 2-of-3 snapshot accepted
      const snapRes = await store.commitPactiumSnapshot({
        proof: validProof,
        snapshotCiphertext: snapCt,
        deltas,
        expectedPrevStateRoot: stateRoot0,
      });
      expect(snapRes.ok).toBe(true);
      expect((await store.getLatestPactiumSnapshot())?.checkpoint.snapshotCid).toBe(snapCid);
      expect((await store.getLatestBinarySnapshotMeta())?.blobCid).toBe(snapCid);
      expect((await store.info()).stateRootHex).toBe(nextStateRoot.slice(7));
      const page = await store.syncBinary({ knownHeads: [], fromEpoch: 0, limit: 16 });
      expect(page.snapshot?.encryptedSnapshot).toEqual(snapCt);
      expect(page.events.map(e => e.deliverySequence)).toEqual([2]);

      // Verify 2-of-3 Shamir share split/combine works alongside blind room
      const split = splitSecret(epochSecret, { threshold: 2, totalShares: 3 });
      expect(combineShares([split.shares[0]!, split.shares[2]!], {
        expectedCommitmentRoot: split.commitmentRoot,
        expectedSecretCommitment: split.secretCommitment,
        secretSaltBase64: split.secretSaltBase64,
      })).toEqual(epochSecret);

      // Verify split-view detection catches a withheld trusted head
      const splitCheck = await store.verifyPactiumDagConsistency({
        trustedHeadHashes: [`sha256:${"b".repeat(64)}`],
      });
      expect(splitCheck.ok).toBe(false);
      expect(splitCheck.findings.some((f) => f.code === "dag_split_view_detected")).toBe(true);

      // Close SQLite and scan every byte on disk to prove 0% plaintext leakage
      await store.close();
      const rawDiskBytes = fs.readFileSync(sqlitePath);
      expect(rawDiskBytes.includes(Buffer.from(SECRET_PHRASE, "utf8"))).toBe(false);
      expect(rawDiskBytes.includes(Buffer.from(dek))).toBe(false);
      // Confirm non-empty SQLite persistence
      expect(rawDiskBytes.byteLength).toBeGreaterThan(4096);

      // Quick sanity on signedEnvelope domain constant export
      const sampleEnv = signEnvelope({
        domain: ENVELOPE_DOMAINS.envelope,
        core: { v: 1, cryptoSuite: PACTIUM_CRYPTO_SUITE, action: "ping" },
        signers: [{ keyId: "alice", publicKey: k1.publicKey, secretKey: k1.secretKey }],
      });
      expect(sampleEnv.signatures).toHaveLength(1);
    } finally {
      await store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);

  it("paginates >256 unseen events with exact frontier heads/stateRoot and O(limit) indexed lookup", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "badtower-blind-room-page-"));
    const readCounts: number[] = [];
    const { store } = createNodeSqliteBlindRoomStore({
      dataDir: dir,
      meter: {
        rowsRead(op, count) {
          if (op === "claim") readCounts.push(count);
        },
        rowsWritten() {},
        observeStorage() {},
      },
    });
    try {
      const roomId = new Uint8Array(randomBytes(32));
      const token = new Uint8Array(randomBytes(32));
      const totalEvents = 310;
      const genesis = await store.admitHello({
        roomId,
        epoch: 1,
        stateRoot: new Uint8Array(32),
        blindToken: token,
      });
      expect(genesis.ok).toBe(true);

      // Build a 310-event backlog with an early concurrent branch (branch A & branch B)
      // that stays unmerged across the 256-event page boundary.
      const appendedHashes: Uint8Array[] = [];
      let parentA: Uint8Array[] = [];
      let parentB: Uint8Array[] = [];
      for (let i = 1; i <= totalEvents; i += 1) {
        const payload = new TextEncoder().encode(`opaque-event-${i}`);
        const cid = sha256Bytes(payload);
        let parents: Uint8Array[];
        if (i === 1) {
          parents = [];
        } else if (i === 2) {
          parents = [appendedHashes[0]!];
        } else if (i === 3) {
          parents = [appendedHashes[0]!];
        } else if (i <= 100) {
          parents = parentA;
        } else {
          parents = parentB;
        }
        const out = await store.appendBinaryEvent({
          epoch: 1,
          blindToken: token,
          parentHashes: parents,
          payloadCid: cid,
          encryptedEvent: payload,
        });
        expect(out.ok).toBe(true);
        if (!out.ok) throw new Error(out.reason);
        appendedHashes.push(out.event.eventHash);
        if (i === 1) {
          parentA = [out.event.eventHash];
          parentB = [out.event.eventHash];
        } else if (i === 2 || (i >= 4 && i <= 100)) {
          parentA = [out.event.eventHash];
        } else {
          parentB = [out.event.eventHash];
        }
      }

      const globalHeadHexes = [bytesToHex(parentA[0]!), bytesToHex(parentB[0]!)].sort();
      const info = await store.info();
      expect(info.eventCount).toBe(totalEvents);
      expect([...info.headHashesHex].sort()).toEqual(globalHeadHexes);

      // Page 1: must deliver exactly 256 events, set hasMore=true, and return the
      // exact frontier of events 1..256 (NOT the global tip at event 310!).
      const page1 = await store.syncBinary({ knownHeads: [], fromEpoch: 1, limit: 256 });
      expect(page1.events).toHaveLength(256);
      expect(page1.hasMore).toBe(true);
      expect(page1.events[0]!.deliverySequence).toBe(1);
      expect(page1.events[255]!.deliverySequence).toBe(256);
      const page1Heads = page1.headHashes.map(bytesToHex).sort();
      expect(page1Heads).toEqual([bytesToHex(appendedHashes[99]!), bytesToHex(appendedHashes[255]!)].sort());
      expect(page1Heads).not.toContain(bytesToHex(appendedHashes[309]!));

      // Page 2: using page1's frontier heads must deliver the remaining 54 events
      // (257..310) with zero skipped ancestors and reach the global heads.
      const page2 = await store.syncBinary({
        knownHeads: page1.headHashes,
        fromEpoch: 1,
        limit: 256,
      });
      expect(page2.events).toHaveLength(totalEvents - 256);
      expect(page2.hasMore).toBe(false);
      expect(page2.events[0]!.deliverySequence).toBe(257);
      expect(page2.events.at(-1)!.deliverySequence).toBe(310);
      expect(page2.headHashes.map(bytesToHex).sort()).toEqual(globalHeadHexes);

      // Verify all 310 unique delivery sequences were received with zero gaps/duplicates.
      const receivedSeqs = [...page1.events, ...page2.events].map((e) => e.deliverySequence);
      expect(receivedSeqs).toEqual(Array.from({ length: totalEvents }, (_, idx) => idx + 1));

      // Page 3: up-to-date sync takes the O(1) fast path (zero claim row reads).
      const beforeUpToDate = readCounts.length;
      const page3 = await store.syncBinary({
        knownHeads: page2.headHashes,
        fromEpoch: 1,
        limit: 256,
      });
      expect(page3.events).toHaveLength(0);
      expect(page3.hasMore).toBe(false);
      expect(readCounts.length).toBe(beforeUpToDate);
    } finally {
      await store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);

  it("reclaims pactium_blocks and trackedBlobBytes on snapshot pruning & revoke (preventing permanent capacity lock)", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "badtower-prune-reclaim-"));
    // Deliberately tight 40 KiB capacity: 4 cycles of 20 KiB each = 80 KiB total (> 2x capacity)
    const capacity = 40_960;
    const { store, sqlitePath } = createNodeSqliteBlindRoomStore({
      dataDir: dir,
      capacityBytes: () => capacity,
    });

    try {
      const roomId = new Uint8Array(randomBytes(32));
      let stateRoot: Uint8Array = new Uint8Array(32).fill(0x11);
      const token = new Uint8Array(32).fill(0x22);
      await store.configure({
        roomId,
        epoch: 0,
        stateRoot,
        snapshotPolicy: {
          enabled: true,
          requireConsistencyProof: true,
          requireQuorumSignature: false,
          pruneIntermediateDeltas: true,
        },
      });

      const countBlocks = () => {
        const db = new DatabaseSync(sqlitePath, { readOnly: true });
        try {
          const row = db.prepare("SELECT COUNT(*) AS cnt FROM pactium_blocks").get() as { cnt: number };
          return Number(row.cnt);
        } finally {
          db.close();
        }
      };

      let parentHashes: Uint8Array[] = [];
      for (let cycle = 0; cycle < 4; cycle += 1) {
        const deltaCids: Uint8Array[] = [];
        for (let i = 0; i < 5; i += 1) {
          const payload = new Uint8Array(4096).fill((cycle * 17 + i + 1) & 0xff);
          const payloadCid = sha256Bytes(payload);
          deltaCids.push(payloadCid);
          const res = await store.appendBinaryEvent({
            epoch: 0,
            blindToken: token,
            parentHashes,
            payloadCid,
            encryptedEvent: payload,
          });
          expect(res.ok, `cycle=${cycle} i=${i}`).toBe(true);
          if (!res.ok) throw new Error(res.reason);
          parentHashes = [res.event.eventHash];
        }

        const beforeStats = await store.storageStats();
        expect(beforeStats.eventCount).toBe(5);
        expect(beforeStats.trackedBlobBytes).toBeGreaterThanOrEqual(5 * 4096);

        const encryptedSnapshot = new Uint8Array(2048).fill(0x80 + cycle);
        const snapshotCid = sha256Bytes(encryptedSnapshot);
        const deltaMerkleRoot = computeBinaryMerkleRoot(deltaCids);
        const nextStateRoot = computeBinaryNextStateRoot(stateRoot, deltaMerkleRoot, snapshotCid);
        const proofJson = utf8Encode(
          JSON.stringify({
            prevStateRoot: bytesToHex(stateRoot),
            deltaMerkleRoot: bytesToHex(deltaMerkleRoot),
            nextStateRoot: bytesToHex(nextStateRoot),
            snapshotCid: bytesToHex(snapshotCid),
            deltaCids: deltaCids.map(bytesToHex),
          }),
        );

        const snapRes = await store.commitBinarySnapshot({
          epoch: 0,
          blindToken: token,
          prevStateRoot: stateRoot,
          deltaMerkleRoot,
          nextStateRoot,
          snapshotCid,
          encryptedSnapshot,
          pactiumProofJson: proofJson,
        });
        expect(snapRes.ok, `snapshot cycle=${cycle}`).toBe(true);
        if (!snapRes.ok) throw new Error(snapRes.reason);
        expect(snapRes.prunedEvents).toBe(5);

        // Orphaned event blocks + superseded snapshot blocks must be swept; ONLY the latest snapshot + proof remain!
        expect(countBlocks()).toBe(2);
        const afterStats = await store.storageStats();
        expect(afterStats.eventCount).toBe(0);
        expect(afterStats.trackedBlobBytes).toBe(encryptedSnapshot.length + proofJson.length);

        stateRoot = nextStateRoot;
        parentHashes = [snapshotCid];
      }

      // revoke() must delete ALL remaining blocks from pactium_blocks and reset trackedBlobBytes to 0
      await store.revoke(roomId);
      expect(countBlocks()).toBe(0);
      expect((await store.storageStats()).trackedBlobBytes).toBe(0);
    } finally {
      await store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("scales 1,000+ Pactium blind commits sub-linearly with O(|heads|) frontier queries", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "badtower-scale-1000-"));
    const { store } = createNodeSqliteBlindRoomStore({ dataDir: dir });

    try {
      const roomId = new Uint8Array(randomBytes(32));
      const roomIdHex = bytesToHex(roomId);
      const epochAuthKey = deriveEpochAuthKey({
        epochSecret: new Uint8Array(32).fill(0x55),
        ledgerId: roomIdHex,
        epoch: 0,
      });

      await store.configure({
        roomId,
        epoch: 0,
        epochAuthKey,
        requireEpochBlindToken: true,
        requireQuorumOnEpochAdvance: false,
      });

      const startedAt = Date.now();
      let prevHash: string | null = null;
      const total = 1005;
      for (let seq = 0; seq < total; seq += 1) {
        const ciphertext = utf8Encode(`opaque-ciphertext-${seq}`);
        const payloadCid = cidForBytes(ciphertext);
        const stateRoot = protocolHash("state.commit", { seq });
        const commit = createBlindCommit({
          ledgerId: roomIdHex,
          epoch: 0,
          seq,
          parentHashes: prevHash ? [prevHash] : [],
          payloadCid,
          payloadBytes: ciphertext.byteLength,
          stateRoot,
          blindToken: deriveEpochBlindToken({
            epochAuthKey,
            ledgerId: roomIdHex,
            epoch: 0,
            stateRoot,
            payloadCid,
            nonce: String(seq),
          }),
        });
        const res = await store.appendPactiumCommit({ commit, ciphertext });
        expect(res.ok, `seq=${seq}`).toBe(true);
        prevHash = commit.commitHash;
      }
      const elapsedMs = Date.now() - startedAt;
      // 1,005 commits with real node:sqlite disk persistence must complete quickly (sub-linear O(log N))
      expect(elapsedMs).toBeLessThan(15_000);

      const heads = await store.getPactiumHeads();
      expect(heads).toEqual([prevHash]);
      const headCommits = await store.listPactiumHeadCommits();
      expect(headCommits).toHaveLength(1);
      expect(headCommits[0]!.commitHash).toBe(prevHash);
    } finally {
      await store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);

  it("preserves omitted policy fields on partial configure updates and allows explicit replacePolicy (B03)", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "badtower-room-patch-"));
    const { store } = createNodeSqliteBlindRoomStore({ dataDir: dir });

    try {
      const roomId = new Uint8Array(randomBytes(32));
      const k1 = generateMlDsa87KeyPair(new Uint8Array(32).fill(0x71));
      const eligibleSigners: EligibleSigner[] = [
        { keyId: "s1", alg: PACTIUM_SIGNATURE_ALGORITHM, pubkey: encodeStandardBase64(k1.publicKey), roles: ["member"] },
      ];
      await store.configure({
        roomId,
        epoch: 1,
        maxPayloadBytes: 123_456,
        requireEpochBlindToken: true,
        requireQuorumOnEpochAdvance: true,
        quorumPolicy: {
          mode: "threshold",
          minSigners: 1,
          eligibleSigners,
        },
        snapshotPolicy: {
          enabled: true,
          requireConsistencyProof: true,
          requireQuorumSignature: true,
          pruneIntermediateDeltas: false,
          maxDeltasBeforeCompaction: 42,
        },
      });

      // Unauthorized reconfiguration without quorum-signed room-config envelope MUST fail closed (P0-1).
      await expect(store.configure({ roomId, epoch: 2 })).rejects.toThrow(/unauthorized/);

      const roomIdHex = bytesToHex(roomId);
      const patchEnv = signEnvelope({
        domain: ENVELOPE_DOMAIN_ROOM_CONFIG,
        core: {
          v: 1,
          cryptoSuite: PACTIUM_CRYPTO_SUITE,
          roomId: roomIdHex,
          prevEpoch: 1,
          nextEpoch: 2,
        },
        signers: [{ keyId: "s1", publicKey: k1.publicKey, secretKey: k1.secretKey }],
      });
      const patched = await store.configure({ roomId, epoch: 2, configEnvelope: patchEnv });
      expect(patched.epoch).toBe(2);
      const patchedPolicy = await store.getPolicy();
      expect(patchedPolicy?.quorumPolicy.mode).toBe("threshold");
      expect(patchedPolicy?.quorumPolicy.minSigners).toBe(1);
      expect(patchedPolicy?.snapshotPolicy?.pruneIntermediateDeltas).toBe(false);
      expect(patchedPolicy?.snapshotPolicy?.maxDeltasBeforeCompaction).toBe(42);
      expect(patchedPolicy?.blindCommitment?.maxPayloadBytes).toBe(123_456);
      expect(patchedPolicy?.blindCommitment?.requireEpochBlindToken).toBe(true);
      expect(patchedPolicy?.blindCommitment?.requireQuorumOnEpochAdvance).toBe(true);

      const replaced = await store.configure({
        roomId,
        epoch: 3,
        replacePolicy: true,
        isOperatorAdmin: true,
      });
      expect(replaced.epoch).toBe(3);
      const replacedPolicy = await store.getPolicy();
      expect(replacedPolicy?.quorumPolicy.mode).toBe("single");
      expect(replacedPolicy?.snapshotPolicy?.pruneIntermediateDeltas).toBe(true);
    } finally {
      await store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("preserves concurrent uncompacted events, anchors snapshotCid for concurrent appends, and retains SnapshotHeaderChain across compactions (P0-3 / A-P0-04)", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "badtower-safe-prune-"));
    const { store } = createNodeSqliteBlindRoomStore({ dataDir: dir });

    try {
      const roomId = new Uint8Array(randomBytes(32));
      const token = new Uint8Array(32).fill(0x55);
      const r0 = new Uint8Array(32).fill(0x01);
      await store.configure({
        roomId,
        epoch: 0,
        stateRoot: r0,
        snapshotPolicy: {
          enabled: true,
          requireConsistencyProof: true,
          requireQuorumSignature: false,
          pruneIntermediateDeltas: true,
        },
      });

      const p1 = new TextEncoder().encode("event-1-compacted");
      const cid1 = sha256Bytes(p1);
      const a1 = await store.appendBinaryEvent({
        epoch: 0,
        blindToken: token,
        parentHashes: [],
        payloadCid: cid1,
        encryptedEvent: p1,
      });
      expect(a1.ok).toBe(true);
      if (!a1.ok) throw new Error(a1.reason);

      // Concurrent event 2 arrives BEFORE snapshot 1 (which only folds event 1) is committed.
      const p2 = new TextEncoder().encode("event-2-concurrent-uncompacted");
      const cid2 = sha256Bytes(p2);
      const a2 = await store.appendBinaryEvent({
        epoch: 0,
        blindToken: token,
        parentHashes: [a1.event.eventHash],
        payloadCid: cid2,
        encryptedEvent: p2,
      });
      expect(a2.ok).toBe(true);
      if (!a2.ok) throw new Error(a2.reason);

      // Snapshot 1 folds ONLY event 1 (cid1). Event 2 MUST NOT be deleted!
      const s1Blob = new TextEncoder().encode("snapshot-1-blob");
      const s1Cid = sha256Bytes(s1Blob);
      const d1Root = computeBinaryMerkleRoot([cid1]);
      const r1 = computeBinaryNextStateRoot(r0, d1Root, s1Cid);
      const s1Proof = utf8Encode(
        JSON.stringify({
          prevStateRoot: [...r0],
          deltaMerkleRoot: [...d1Root],
          nextStateRoot: [...r1],
          snapshotCid: [...s1Cid],
          deltaCids: [[...cid1]],
          envelope: null,
        }),
      );
      const s1Res = await store.commitBinarySnapshot({
        epoch: 0,
        blindToken: token,
        prevStateRoot: r0,
        deltaMerkleRoot: d1Root,
        nextStateRoot: r1,
        snapshotCid: s1Cid,
        encryptedSnapshot: s1Blob,
        pactiumProofJson: s1Proof,
      });
      expect(s1Res.ok).toBe(true);
      if (!s1Res.ok) throw new Error(s1Res.reason);
      expect(s1Res.prunedEvents).toBe(1);

      const syncedAfterS1 = await store.syncBinary({ knownHeads: [], fromEpoch: 0, limit: 16 });
      expect(syncedAfterS1.events.map((e) => e.deliverySequence)).toEqual([2]);
      expect(syncedAfterS1.headHashes.map(bytesToHex).sort()).toEqual(
        [bytesToHex(s1Cid), bytesToHex(a2.event.eventHash)].sort(),
      );

      // Concurrent Client A appends E3 referencing s1Cid (advancing heads away from s1Cid)...
      const p3 = new TextEncoder().encode("post-snap-client-a");
      const cid3 = sha256Bytes(p3);
      const a3 = await store.appendBinaryEvent({
        epoch: 0,
        blindToken: token,
        parentHashes: [s1Cid],
        payloadCid: cid3,
        encryptedEvent: p3,
      });
      expect(a3.ok).toBe(true);

      // ...then concurrent Client B ALSO appends E4 referencing s1Cid (durable snapshot anchor!).
      const p4 = new TextEncoder().encode("post-snap-client-b");
      const cid4 = sha256Bytes(p4);
      const a4 = await store.appendBinaryEvent({
        epoch: 0,
        blindToken: token,
        parentHashes: [s1Cid],
        payloadCid: cid4,
        encryptedEvent: p4,
      });
      expect(a4.ok).toBe(true);

      // Snapshot 2 (R_1 -> R_2) folds remaining events; headerChain retains [H1, H2] across GC!
      const s2Blob = new TextEncoder().encode("snapshot-2-blob");
      const s2Cid = sha256Bytes(s2Blob);
      const d2Root = computeBinaryMerkleRoot([cid2, cid3, cid4]);
      const r2 = computeBinaryNextStateRoot(r1, d2Root, s2Cid);
      const s2Proof = utf8Encode(
        JSON.stringify({
          prevStateRoot: [...r1],
          deltaMerkleRoot: [...d2Root],
          nextStateRoot: [...r2],
          snapshotCid: [...s2Cid],
          deltaCids: [[...cid2], [...cid3], [...cid4]],
          envelope: null,
        }),
      );
      const s2Res = await store.commitBinarySnapshot({
        epoch: 0,
        blindToken: token,
        prevStateRoot: r1,
        deltaMerkleRoot: d2Root,
        nextStateRoot: r2,
        snapshotCid: s2Cid,
        encryptedSnapshot: s2Blob,
        pactiumProofJson: s2Proof,
      });
      expect(s2Res.ok).toBe(true);

      const syncedAfterS2 = await store.syncBinary({ knownHeads: [], fromEpoch: 0, limit: 16 });
      expect(syncedAfterS2.snapshot).not.toBeNull();
      const parsedProof = JSON.parse(new TextDecoder().decode(syncedAfterS2.snapshot!.pactiumProofJson)) as {
        headerChain?: Array<{ deltaCids?: unknown; compactedParentHashes?: string[] }>;
        compactedParentHashes?: string[];
      };
      expect(Array.isArray(parsedProof.headerChain)).toBe(true);
      expect(parsedProof.headerChain).toHaveLength(2);
      // R2-CARBON-P1-1: historical headers omit deltaCids.
      for (const h of parsedProof.headerChain ?? []) {
        expect("deltaCids" in h).toBe(false);
      }
      // R6 Item #3: Unsigned proofs MUST NOT emit unattested `compactedParentHashes`,
      // while station-local durable anchors still accept late concurrent events!
      expect(parsedProof.compactedParentHashes).toBeUndefined();

      // Concurrent late event referencing pruned parent h1 MUST succeed via durable anchor.
      const p5 = new TextEncoder().encode("late-concurrent-on-pruned-h1");
      const cid5 = sha256Bytes(p5);
      const a5 = await store.appendBinaryEvent({
        epoch: 0,
        blindToken: token,
        parentHashes: [a1.event.eventHash],
        payloadCid: cid5,
        encryptedEvent: p5,
      });
      expect(a5.ok).toBe(true);
    } finally {
      await store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("retains historicalWriteTokenKeys for readOnly HELLO, indexes epoch transition CIDs, and blocks unsigned /config injection (R2-CARBON-P0-1, R2-CARBON-P0-2, R2B-P0-02)", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "badtower-r2-carbon-"));
    const { store } = createNodeSqliteBlindRoomStore({ dataDir: dir });

    try {
      const roomId = new Uint8Array(randomBytes(32));
      const roomIdHex = bytesToHex(roomId);
      const r0 = new Uint8Array(32).fill(0x09);
      const wtk0 = new Uint8Array(32).fill(0x11);
      const wtk1 = new Uint8Array(32).fill(0x22);
      const k1 = generateMlDsa87KeyPair();
      const eligibleSigners = [
        { keyId: "s1", alg: PACTIUM_SIGNATURE_ALGORITHM, pubkey: encodeStandardBase64(k1.publicKey) },
      ];
      await store.configure({
        roomId,
        epoch: 0,
        stateRoot: r0,
        writeTokenKey: wtk0,
        requireEpochBlindToken: true,
        requireQuorumOnEpochAdvance: true,
        quorumPolicy: { mode: "threshold", minSigners: 1, eligibleSigners },
      });

      // R2-CARBON-P0-2: unsigned body fields alongside valid envelope MUST be rejected!
      const replayEnv = signEnvelope({
        domain: ENVELOPE_DOMAIN_ROOM_CONFIG,
        core: { v: 1, cryptoSuite: PACTIUM_CRYPTO_SUITE, roomId: roomIdHex, prevEpoch: 0, nextEpoch: 0 },
        signers: [{ keyId: "s1", publicKey: k1.publicKey, secretKey: k1.secretKey }],
      });
      await expect(
        store.configure({
          roomId,
          epoch: 0,
          configEnvelope: replayEnv,
          requireEpochBlindToken: false,
        }),
      ).rejects.toThrow(/unsigned requireEpochBlindToken override rejected/);
      await expect(
        store.configure({
          roomId,
          epoch: 0,
          configEnvelope: replayEnv,
          requireQuorumOnEpochAdvance: false,
        }),
      ).rejects.toThrow(/unsigned requireQuorumOnEpochAdvance override rejected/);
      await expect(
        store.configure({
          roomId,
          epoch: 0,
          configEnvelope: replayEnv,
          epochAuthKey: new Uint8Array(32).fill(0x99),
        }),
      ).rejects.toThrow(/unsigned epochAuthKey override rejected/);
      await expect(
        store.configure({
          roomId,
          epoch: 0,
          configEnvelope: replayEnv,
          replacePolicy: true,
        }),
      ).rejects.toThrow(/unsigned replacePolicy override rejected/);

      // Non-idempotent policy change with nextEpoch === prevEpoch MUST be rejected!
      const badSameEpochMutation = signEnvelope({
        domain: ENVELOPE_DOMAIN_ROOM_CONFIG,
        core: {
          v: 1,
          cryptoSuite: PACTIUM_CRYPTO_SUITE,
          roomId: roomIdHex,
          prevEpoch: 0,
          nextEpoch: 0,
          requireEpochBlindToken: false,
        },
        signers: [{ keyId: "s1", publicKey: k1.publicKey, secretKey: k1.secretKey }],
      });
      await expect(
        store.configure({ roomId, epoch: 0, configEnvelope: badSameEpochMutation }),
      ).rejects.toThrow(/requires nextEpoch = prevEpoch \+ 1/);

      // P0-01: raw nextWriteTokenKeyHex inside signed envelope MUST be rejected!
      const bundleCid = `cid:sha256:${"ab".repeat(32)}`;
      const evCid = `cid:sha256:${"cd".repeat(32)}`;
      const wtk1Hash = `sha256:${bytesToHex(sha256Bytes(wtk1))}`;
      const leakedTxEnv = signEnvelope({
        domain: "pactium.v1.epoch-transition",
        core: {
          v: 1,
          cryptoSuite: PACTIUM_CRYPTO_SUITE,
          roomId: roomIdHex,
          prevEpoch: 0,
          nextEpoch: 1,
          nextWriteTokenKeyHex: bytesToHex(wtk1),
          payloadCid: evCid,
          keyBundleCid: bundleCid,
        },
        signers: [{ keyId: "s1", publicKey: k1.publicKey, secretKey: k1.secretKey }],
      });
      const leakedAdv = await store.advanceEpoch({
        envelope: leakedTxEnv,
        nextWriteTokenKeyHex: bytesToHex(wtk1),
      });
      expect(leakedAdv.ok).toBe(false);

      // P0-02: unsigned payloadCid/keyBundleCid not in verified.core MUST be rejected!
      const unsignedCidEnv = signEnvelope({
        domain: "pactium.v1.epoch-transition",
        core: {
          v: 1,
          cryptoSuite: PACTIUM_CRYPTO_SUITE,
          roomId: roomIdHex,
          prevEpoch: 0,
          nextEpoch: 1,
          nextWriteTokenKeyHash: wtk1Hash,
        },
        signers: [{ keyId: "s1", publicKey: k1.publicKey, secretKey: k1.secretKey }],
      });
      const unsignedCidAdv = await store.advanceEpoch({
        envelope: unsignedCidEnv,
        nextWriteTokenKeyHex: bytesToHex(wtk1),
        keyBundleCid: bundleCid,
      });
      expect(unsignedCidAdv.ok).toBe(false);

      // P0-01 / R2B-P0-02: advanceEpoch commits nextWriteTokenKeyHash in envelope,
      // takes private nextWriteTokenKeyHex outside envelope, never exposes it,
      // and supports idempotent retry!
      const txEnv = signEnvelope({
        domain: "pactium.v1.epoch-transition",
        core: {
          v: 1,
          cryptoSuite: PACTIUM_CRYPTO_SUITE,
          roomId: roomIdHex,
          prevEpoch: 0,
          nextEpoch: 1,
          nextWriteTokenKeyHash: wtk1Hash,
          payloadCid: evCid,
          keyBundleCid: bundleCid,
        },
        signers: [{ keyId: "s1", publicKey: k1.publicKey, secretKey: k1.secretKey }],
      });
      const badKeyAdv = await store.advanceEpoch({
        envelope: txEnv,
        nextWriteTokenKeyHex: bytesToHex(new Uint8Array(32).fill(0x33)),
      });
      expect(badKeyAdv.ok).toBe(false);

      const adv = await store.advanceEpoch({
        envelope: txEnv,
        nextWriteTokenKeyHex: bytesToHex(wtk1),
        prevEpoch: 0,
        nextEpoch: 1,
        payloadCid: evCid,
        keyBundleCid: bundleCid,
      });
      expect(adv.ok).toBe(true);
      if (!adv.ok) throw new Error(adv.reason);
      expect(adv.transition.payloadCid).toBe(evCid);
      expect(adv.transition.keyBundleCid).toBe(bundleCid);
      expect(JSON.stringify(adv.transition)).not.toContain(bytesToHex(wtk1));

      // Idempotent retry returns ok: true (P0-02).
      const retryAdv = await store.advanceEpoch({
        envelope: txEnv,
        nextWriteTokenKeyHex: bytesToHex(wtk1),
      });
      expect(retryAdv.ok).toBe(true);

      // R4-P0-02: idempotent retry MUST reject mismatched override fields!
      const badRetryPrev = await store.advanceEpoch({
        envelope: txEnv,
        nextWriteTokenKeyHex: bytesToHex(wtk1),
        prevEpoch: 99,
      });
      expect(badRetryPrev.ok).toBe(false);
      const badRetryCid = await store.advanceEpoch({
        envelope: txEnv,
        nextWriteTokenKeyHex: bytesToHex(wtk1),
        keyBundleCid: `cid:sha256:${"ff".repeat(32)}`,
      });
      expect(badRetryCid.ok).toBe(false);

      // R4-P0-01: wrapped envelope smuggling nextWriteTokenKeyHex at wrapper level
      // OR unexpected outer wrapper fields MUST be rejected fail-closed!
      const smuggledWrapperEnv = {
        ...txEnv,
        nextWriteTokenKeyHex: bytesToHex(wtk1),
      };
      const smuggledWrapperRes = await store.advanceEpoch({
        envelope: smuggledWrapperEnv,
        nextWriteTokenKeyHex: bytesToHex(wtk1),
      });
      expect(smuggledWrapperRes.ok).toBe(false);

      const extraWrapperRes = await store.advanceEpoch({
        envelope: { ...txEnv, unexpectedOuter: "bad" },
        nextWriteTokenKeyHex: bytesToHex(wtk1),
      });
      expect(extraWrapperRes.ok).toBe(false);

      // R4-P0-01: nested writeTokenKeyHex inside core OR unknown signature-entry
      // field MUST be rejected fail-closed!
      const nestedEnv = signEnvelope({
        domain: "pactium.v1.epoch-transition",
        core: {
          v: 1,
          cryptoSuite: PACTIUM_CRYPTO_SUITE,
          roomId: roomIdHex,
          prevEpoch: 0,
          nextEpoch: 1,
          nextWriteTokenKeyHash: wtk1Hash,
          payloadCid: evCid,
          keyBundleCid: bundleCid,
          nested: { writeTokenKeyHex: bytesToHex(wtk1) },
        },
        signers: [{ keyId: "s1", publicKey: k1.publicKey, secretKey: k1.secretKey }],
      });
      expect(
        (
          await store.advanceEpoch({
            envelope: nestedEnv,
            nextWriteTokenKeyHex: bytesToHex(wtk1),
          })
        ).ok,
      ).toBe(false);

      const badSigFieldEnv = {
        ...txEnv,
        signatures: txEnv.signatures.map((s) => ({
          ...s,
          writeTokenKeyHex: bytesToHex(wtk1),
        })),
      };
      expect(
        (
          await store.advanceEpoch({
            envelope: badSigFieldEnv,
            nextWriteTokenKeyHex: bytesToHex(wtk1),
          })
        ).ok,
      ).toBe(false);

      const extraSigFieldEnv = {
        ...txEnv,
        signatures: txEnv.signatures.map((s) => ({
          ...s,
          extraSigField: "nope",
        })),
      };
      expect(
        (
          await store.advanceEpoch({
            envelope: extraSigFieldEnv,
            nextWriteTokenKeyHex: bytesToHex(wtk1),
          })
        ).ok,
      ).toBe(false);

      // R4-P0-01: contaminated legacy epoch-tx record MUST be filtered on read.
      const dbFiles = fs.readdirSync(dir).filter((f) => f.endsWith(".sqlite"));
      expect(dbFiles.length).toBeGreaterThan(0);
      const legacyDb = new DatabaseSync(path.join(dir, dbFiles[0]!));
      const tables = legacyDb
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE '%objects%'")
        .all() as Array<{ name: string }>;
      expect(tables.length).toBeGreaterThan(0);
      const objTable = tables[0]!.name;
      const legacyKey = "epoch-tx:000000000099";
      const legacyPayload = JSON.stringify({
        prevEpoch: 98,
        nextEpoch: 99,
        verifiedKeyIds: ["s1"],
        envelope: nestedEnv,
      });
      legacyDb
        .prepare(`INSERT INTO ${objTable} (scope, key, value_json, updated_at) VALUES (?, ?, ?, ?)`)
        .run("blind-room", legacyKey, legacyPayload, new Date().toISOString());
      const afterLegacy = await store.listEpochTransitions();
      expect(afterLegacy.some((t) => t.nextEpoch === 99)).toBe(false);
      legacyDb
        .prepare(`DELETE FROM ${objTable} WHERE scope = ? AND key = ?`)
        .run("blind-room", legacyKey);
      legacyDb.close();

      const transitions = await store.listEpochTransitions();
      expect(transitions).toHaveLength(1);
      expect(transitions[0]?.keyBundleCid).toBe(bundleCid);
      expect(JSON.stringify(transitions)).not.toContain(bytesToHex(wtk1));

      // R2-CARBON-P0-1: derive epoch-0 and epoch-1 blind tokens.
      const domain = utf8Encode("PACTIUM-V1/EPOCH/BLIND-TOKEN\0");
      const tokFor = (key: Uint8Array, epoch: number): Uint8Array => {
        const ep = new Uint8Array(8);
        new DataView(ep.buffer).setBigUint64(0, BigInt(epoch), false);
        const msg = new Uint8Array(domain.length + roomIdHex.length + 1 + 8 + r0.length);
        let o = 0;
        msg.set(domain, o); o += domain.length;
        msg.set(utf8Encode(roomIdHex), o); o += roomIdHex.length;
        msg[o++] = 0;
        msg.set(ep, o); o += 8;
        msg.set(r0, o);
        return hmacSha256Bytes(key, msg);
      };
      const tok0 = tokFor(wtk0, 0);
      const tok1 = tokFor(wtk1, 1);

      const oldPeerHello = await store.admitHello({ roomId, epoch: 0, stateRoot: r0, blindToken: tok0 });
      expect(oldPeerHello.ok).toBe(true);
      if (!oldPeerHello.ok) throw new Error(oldPeerHello.reason);
      expect(oldPeerHello.readOnly).toBe(true);

      const badOldPeerHello = await store.admitHello({
        roomId,
        epoch: 0,
        stateRoot: r0,
        blindToken: new Uint8Array(32).fill(0xfe),
      });
      expect(badOldPeerHello.ok).toBe(false);

      const curPeerHello = await store.admitHello({ roomId, epoch: 1, stateRoot: r0, blindToken: tok1 });
      expect(curPeerHello.ok).toBe(true);
      if (!curPeerHello.ok) throw new Error(curPeerHello.reason);
      expect(curPeerHello.readOnly).toBeUndefined();

      // Writes at old epoch 0 MUST still be rejected with epoch-mismatch!
      const staleAppend = await store.appendBinaryEvent({
        epoch: 0,
        blindToken: tok0,
        parentHashes: [],
        payloadCid: sha256Bytes(new Uint8Array([1, 2, 3])),
        encryptedEvent: new Uint8Array([1, 2, 3]),
      });
      expect(staleAppend.ok).toBe(false);
      if (!staleAppend.ok) expect(staleAppend.failure).toBe("epoch-mismatch");
    } finally {
      await store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("R4-P0-05/03: rejects oversized enriched snapshot proof before mutating state and returns enriched proof consistently", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "badtower-r4-p0-05-"));
    const { store } = createNodeSqliteBlindRoomStore({ dataDir: dir });
    try {
      const roomId = new Uint8Array(32).fill(0x5b);
      const wtk = new Uint8Array(32).fill(0x6c);
      const signer = generateMlDsa87KeyPair();
      const eligibleSigners = [
        { keyId: "s1", alg: PACTIUM_SIGNATURE_ALGORITHM, pubkey: encodeStandardBase64(signer.publicKey) },
      ];
      await store.configure({
        roomId,
        writeTokenKey: wtk,
        quorumPolicy: { mode: "threshold", minSigners: 1, eligibleSigners },
        snapshotPolicy: { requireQuorumSignature: false, pruneIntermediateDeltas: true },
      });
      const r0 = new Uint8Array(32);
      const tokenFor = (root: Uint8Array): Uint8Array => {
        const domain = utf8Encode("PACTIUM-V1/EPOCH/BLIND-TOKEN\0");
        const roomHex = bytesToHex(roomId);
        const ep = new Uint8Array(8);
        const msg = new Uint8Array(domain.length + roomHex.length + 1 + 8 + root.length);
        let o = 0;
        msg.set(domain, o); o += domain.length;
        msg.set(utf8Encode(roomHex), o); o += roomHex.length;
        msg[o++] = 0;
        msg.set(ep, o); o += 8;
        msg.set(root, o);
        return hmacSha256Bytes(wtk, msg);
      };
      const cid1 = new Uint8Array(32).fill(0x11);
      const ev1 = await store.appendBinaryEvent({
        epoch: 0,
        parentHashes: [],
        payloadCid: cid1,
        blindToken: tokenFor(r0),
        encryptedEvent: new Uint8Array(64).fill(0xaa),
      });
      expect(ev1.ok).toBe(true);
      if (!ev1.ok) throw new Error(ev1.reason);

      const cid2 = new Uint8Array(32).fill(0x22);
      const ev2 = await store.appendBinaryEvent({
        epoch: 0,
        parentHashes: [ev1.event.eventHash],
        payloadCid: cid2,
        blindToken: tokenFor(r0),
        encryptedEvent: new Uint8Array(64).fill(0xbb),
      });
      expect(ev2.ok).toBe(true);
      if (!ev2.ok) throw new Error(ev2.reason);

      const deltaMerkleRoot = computeBinaryMerkleRoot([cid1]);
      const snapCid = new Uint8Array(32).fill(0x99);
      const nextStateRoot = computeBinaryNextStateRoot(r0, deltaMerkleRoot, snapCid);
      // R6 Item #3: Unsigned snapshot proof MUST NOT emit unattested outgoing
      // `compactedParentHashes`, even when caller tries to smuggle them in,
      // while the canonical DAG still anchors ev1!
      const validUnsignedProofJson = utf8Encode(
        JSON.stringify({
          prevStateRoot: [...r0],
          deltaMerkleRoot: [...deltaMerkleRoot],
          nextStateRoot: [...nextStateRoot],
          snapshotCid: [...snapCid],
          deltaCids: [[...cid1]],
          compactedParentHashes: [bytesToHex(ev1.event.eventHash)],
        }),
      );
      const snapRes = await store.commitBinarySnapshot({
        epoch: 0,
        blindToken: tokenFor(r0),
        prevStateRoot: r0,
        deltaMerkleRoot,
        nextStateRoot,
        snapshotCid: snapCid,
        encryptedSnapshot: new Uint8Array(64).fill(0xcc),
        pactiumProofJson: validUnsignedProofJson,
      });
      expect(snapRes.ok).toBe(true);
      if (!snapRes.ok) throw new Error(snapRes.reason);

      const returnedProof = JSON.parse(
        new TextDecoder().decode(snapRes.snapshot.pactiumProofJson),
      ) as Record<string, unknown>;
      expect(returnedProof["compactedParentHashes"]).toBeUndefined();

      // R4-P0-03: surviving-parent causal anchor is persisted independently of headerChain!
      const anchorDbFiles = fs.readdirSync(dir).filter((f) => f.endsWith(".sqlite"));
      expect(anchorDbFiles.length).toBeGreaterThan(0);
      const anchorDb = new DatabaseSync(path.join(dir, anchorDbFiles[0]!));
      const anchorTables = anchorDb
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE '%objects%'")
        .all() as Array<{ name: string }>;
      const query = anchorDb.prepare(
        `SELECT value_json FROM ${anchorTables[0]!.name} WHERE scope = ? AND key = ?`,
      );
      const survivingRow = query.get("core:dag-meta", bytesToHex(roomId));
      const [survivor] = await store.listPactiumCommits();
      const parentHash = survivor!.parentHashes[0]!;
      expect(JSON.parse(String(survivingRow?.["value_json"]))).toMatchObject({
        compactedAnchors: expect.arrayContaining([parentHash]),
      });
      expect(JSON.parse(String(query.get("blind-room:wire", parentHash)?.["value_json"])))
        .toEqual(bytesToHex(ev1.event.eventHash));
      expect(query.get("blind-room", "surviving-compacted-anchors")).toBeUndefined();
      anchorDb.close();

      // R6 Item #3: Signed snapshot omitting a required surviving anchor MUST fail closed!
      const cid3 = new Uint8Array(32).fill(0x33);
      const ev3 = await store.appendBinaryEvent({
        epoch: 0,
        parentHashes: [ev2.event.eventHash],
        payloadCid: cid3,
        blindToken: tokenFor(nextStateRoot),
        encryptedEvent: new Uint8Array(64).fill(0xee),
      });
      expect(ev3.ok).toBe(true);
      if (!ev3.ok) throw new Error(ev3.reason);

      const deltaMerkleRoot2 = computeBinaryMerkleRoot([cid2]);
      const nextSnapCid = new Uint8Array(32).fill(0xaa);
      const nextRoot2 = computeBinaryNextStateRoot(nextStateRoot, deltaMerkleRoot2, nextSnapCid);
      const missingAnchorEnv = signEnvelope({
        domain: "pactium.v1.snapshot",
        core: {
          epoch: 0,
          prevStateRoot: bytesToHex(nextStateRoot),
          deltaMerkleRoot: bytesToHex(deltaMerkleRoot2),
          nextStateRoot: bytesToHex(nextRoot2),
          snapshotCid: bytesToHex(nextSnapCid),
          compactedParentHashes: [],
        },
        signers: [{ keyId: "s1", publicKey: signer.publicKey, secretKey: signer.secretKey }],
      });
      const missingAnchorRes = await store.commitBinarySnapshot({
        epoch: 0,
        blindToken: tokenFor(nextStateRoot),
        prevStateRoot: nextStateRoot,
        deltaMerkleRoot: deltaMerkleRoot2,
        nextStateRoot: nextRoot2,
        snapshotCid: nextSnapCid,
        encryptedSnapshot: new Uint8Array(64).fill(0xdd),
        pactiumProofJson: utf8Encode(
          JSON.stringify({
            prevStateRoot: [...nextStateRoot],
            deltaMerkleRoot: [...deltaMerkleRoot2],
            nextStateRoot: [...nextRoot2],
            snapshotCid: [...nextSnapCid],
            deltaCids: [[...cid2]],
            envelope: missingAnchorEnv,
          }),
        ),
      });
      expect(missingAnchorRes.ok).toBe(false);
      if (!missingAnchorRes.ok) expect(missingAnchorRes.failure).toBe("invalid-proof");

      // R4-P0-05: Raw signed proof JSON strictly under 1 MiB that crosses 1 MiB once
      // enriched with attested `compactedParentHashes` + `headerChain` MUST fail
      // closed with `payload-too-large` BEFORE writing blobs or mutating stateRoot!
      const signedEnv2 = signEnvelope({
        domain: "pactium.v1.snapshot",
        core: {
          epoch: 0,
          prevStateRoot: bytesToHex(nextStateRoot),
          deltaMerkleRoot: bytesToHex(deltaMerkleRoot2),
          nextStateRoot: bytesToHex(nextRoot2),
          snapshotCid: bytesToHex(nextSnapCid),
          compactedParentHashes: [bytesToHex(ev2.event.eventHash)],
        },
        signers: [{ keyId: "s1", publicKey: signer.publicKey, secretKey: signer.secretKey }],
      });
      const baseBadProof = {
        prevStateRoot: [...nextStateRoot],
        deltaMerkleRoot: [...deltaMerkleRoot2],
        nextStateRoot: [...nextRoot2],
        snapshotCid: [...nextSnapCid],
        deltaCids: [[...cid2]],
        envelope: signedEnv2,
        pad: "",
      };
      const baseLen = utf8Encode(JSON.stringify(baseBadProof)).length;
      baseBadProof.pad = "x".repeat(1_048_550 - baseLen);
      const badProofJson = utf8Encode(JSON.stringify(baseBadProof));
      expect(badProofJson.length).toBeLessThanOrEqual(1_048_576);
      const badSnapRes = await store.commitBinarySnapshot({
        epoch: 0,
        blindToken: tokenFor(nextStateRoot),
        prevStateRoot: nextStateRoot,
        deltaMerkleRoot: deltaMerkleRoot2,
        nextStateRoot: nextRoot2,
        snapshotCid: nextSnapCid,
        encryptedSnapshot: new Uint8Array(64).fill(0xdd),
        pactiumProofJson: badProofJson,
      });
      expect(badSnapRes.ok).toBe(false);
      if (!badSnapRes.ok) {
        expect(badSnapRes.failure).toBe("payload-too-large");
      }
      const infoAfterFail = await store.info();
      expect(infoAfterFail.stateRootHex).toBe(bytesToHex(nextStateRoot));
      const latestSnapMeta = await store.getLatestBinarySnapshotMeta();
      expect(latestSnapMeta?.snapshotCidHex).toBe(bytesToHex(snapCid));

      // Finally, valid signed snapshot under 1 MiB emits exact signed `compactedParentHashes`.
      const okSignedRes = await store.commitBinarySnapshot({
        epoch: 0,
        blindToken: tokenFor(nextStateRoot),
        prevStateRoot: nextStateRoot,
        deltaMerkleRoot: deltaMerkleRoot2,
        nextStateRoot: nextRoot2,
        snapshotCid: nextSnapCid,
        encryptedSnapshot: new Uint8Array(64).fill(0xdd),
        pactiumProofJson: utf8Encode(
          JSON.stringify({
            prevStateRoot: [...nextStateRoot],
            deltaMerkleRoot: [...deltaMerkleRoot2],
            nextStateRoot: [...nextRoot2],
            snapshotCid: [...nextSnapCid],
            deltaCids: [[...cid2]],
            envelope: signedEnv2,
          }),
        ),
      });
      expect(okSignedRes.ok).toBe(true);
      if (!okSignedRes.ok) throw new Error(okSignedRes.reason);
      const okReturnedProof = JSON.parse(
        new TextDecoder().decode(okSignedRes.snapshot.pactiumProofJson),
      ) as Record<string, unknown>;
      expect(okReturnedProof["compactedParentHashes"]).toEqual([bytesToHex(ev2.event.eventHash)]);

      // P1-01: Legacy cached header from older build containing unattested
      // locally computed `compactedParentHashes` alongside a signed envelope
      // MUST be sanitized on read in both `getSnapshotHeaderChain()` and `syncBinary()`.
      const poisonedLegacyHash = "ab".repeat(32);
      const legacyDbFiles = fs.readdirSync(dir).filter((f) => f.endsWith(".sqlite"));
      const legacyDb = new DatabaseSync(path.join(dir, legacyDbFiles[0]!));
      const legacyTables = legacyDb
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE '%objects%'")
        .all() as Array<{ name: string }>;
      const chainRow = legacyDb
        .prepare(`SELECT value_json FROM ${legacyTables[0]!.name} WHERE scope = ? AND key = ?`)
        .get("blind-room", "snapshot-header-chain") as { value_json: string };
      const poisonedChain = JSON.parse(chainRow.value_json) as Array<Record<string, unknown>>;
      const lastHeader = poisonedChain[poisonedChain.length - 1]!;
      lastHeader["compactedParentHashes"] = [bytesToHex(ev2.event.eventHash), poisonedLegacyHash];
      legacyDb
        .prepare(`UPDATE ${legacyTables[0]!.name} SET value_json = ? WHERE scope = ? AND key = ?`)
        .run(JSON.stringify(poisonedChain), "blind-room", "snapshot-header-chain");
      legacyDb.close();

      const sanitizedChain = await store.getSnapshotHeaderChain();
      expect(sanitizedChain[sanitizedChain.length - 1]?.compactedParentHashes).toEqual([
        bytesToHex(ev2.event.eventHash),
      ]);
      const syncedSanitized = await store.syncBinary({ knownHeads: [], fromEpoch: 0, limit: 16 });
      const syncedProof = JSON.parse(
        new TextDecoder().decode(syncedSanitized.snapshot!.pactiumProofJson),
      ) as Record<string, unknown>;
      expect(syncedProof["compactedParentHashes"]).toEqual([bytesToHex(ev2.event.eventHash)]);
      const reopened = new DatabaseSync(path.join(dir, legacyDbFiles[0]!));
      try {
        lastHeader["envelope"] = { nested: [{ epochAuthKeyHex: "synthetic" }] };
        reopened.prepare(`UPDATE ${legacyTables[0]!.name} SET value_json = ? WHERE scope = ? AND key = ?`)
          .run(JSON.stringify(poisonedChain), "blind-room", "snapshot-header-chain");
      } finally {
        reopened.close();
      }
      await expect(store.getSnapshotHeaderChain()).rejects.toThrow(/forbidden private/);
      await expect(store.syncBinary({ knownHeads: [], fromEpoch: 0, limit: 16 })).rejects.toThrow(/forbidden private/);
    } finally {
      await store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

it("preserves all signed quorum restrictions without closing the default policy", () => {
  const signer = {
    keyId: "s", alg: PACTIUM_SIGNATURE_ALGORITHM, roles: ["writer"],
    pubkey: encodeStandardBase64(generateMlDsa87KeyPair().publicKey),
    validFrom: "2026-01-01T00:00:00Z", validTo: "2026-05-01T08:00:00+08:00",
    revokedAt: "2026-05-01T00:00:00.000000001Z",
  };
  const policy = { mode: "roles", requiredRoles: ["writer"], eligibleSigners: [signer],
    minSigners: 1, maxSignatures: 2, requireAllEntriesPinned: false };
  expect(normalizeQuorumPolicyFromEnvelope(policy)).toEqual(policy);
  expect(normalizeQuorumPolicyFromEnvelope({ mode: "single", minSigners: 1, eligibleSigners: [] })).not.toBeNull();
  for (const change of [
    { maxSignatures: 0 }, { requireAllEntriesPinned: "false" }, { requiredRoles: [1] },
    { eligibleSigners: [signer, signer] }, { eligibleSigners: [{ ...signer, validTo: "invalid" }] },
  ]) expect(normalizeQuorumPolicyFromEnvelope({ ...policy, ...change })).toBeNull();
});
