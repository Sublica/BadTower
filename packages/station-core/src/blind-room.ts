/**
 * Protocol-neutral verifiable blind-room store powered by parameterized
 * `Pactium` (`blind_commitment` + `hash_dag` + `epoch_blind_token` +
 * `t-of-n` quorum + `snapshotPolicy`).
 *
 * The station possesses ZERO decryption keys and ZERO plaintext:
 * - Encrypted event and snapshot payloads are stored as opaque binary
 *   blocks in `PactiumStoragePort` (`do-sqlite` on Cloudflare Durable
 *   Objects or `node-sqlite` on self-hosted Node/Docker containers).
 * - Writes are gated at the edge by epoch blind write tokens, causal
 *   Hash-DAG parent checks, and ML-DSA-87 quorum signatures.
 * - Compacted encrypted snapshots are admitted only after verifying
 *   `(prevStateRoot, deltaMerkleRoot, nextStateRoot)` consistency proofs
 *   and quorum signatures.
 */
import {
  ENVELOPE_DOMAINS,
  ENVELOPE_VERSION_V1,
  PACTIUM_CRYPTO_SUITE,
  PACTIUM_SIGNATURE_ALGORITHM,
  bytesToHex,
  canonicalString,
  cidForBytes,
  concatBytes,
  constantTimeBytesEqual,
  createBlindCommit,
  createBlindCommitmentPolicy,
  decodeStrictStandardBase64,
  encodeStandardBase64,
  hexToBytes,
  hmacSha256Bytes,
  parseStrictCanonicalJson,
  sha256Bytes,
  utf8Decode,
  utf8Encode,
  verifyMlDsa87,
  verifyQuorumEnvelope,
  verifySnapshotProof,
  type BlindCommit,
  type DagConsistencyResult,
  type EligibleSigner,
  type LedgerInclusionProof,
  type PactiumLedgerHead,
  type PactiumVerificationFailure,
  type ProofPolicyConfig,
  type QuorumPolicyConfig,
  type SnapshotDeltaEntry,
  type SnapshotPolicyConfig,
  type SnapshotProof,
} from "pactium";
import {
  createBlindRoomPactiumTracker,
  createDurableObjectSqliteStoragePort,
  type BlindRoomPactiumTracker,
  type BlindRoomStoragePort,
  type DurableObjectSqlStorageLike,
  type DurableObjectStorageLike,
} from "./blind-room-storage.js";
import type { StoreMeter } from "./store.js";

export const ROOM_ID_BYTES = 32;
export const MAX_ROOM_PARENTS = 16;
export const MAX_ROOM_EVENT_BYTES = 524_288;
export const MAX_ROOM_SNAPSHOT_BYTES = 2_097_152;
export const MAX_ENVELOPE_SIGNATURES = 64;
export const ZERO_ROOT_32 = new Uint8Array(32);

export const ENVELOPE_DOMAIN_SNAPSHOT_LEGACY = "pactium.snapshot.v1";
export const ENVELOPE_DOMAIN_EPOCH_TRANSITION = "pactium.v1.epoch-transition";
export const ENVELOPE_DOMAIN_ROOM_CONFIG = "pactium.v1.room-config";

const D_DAG_EVENT_HASH = utf8Encode("PACTIUM-V1/DAG/EVENT\0");
const D_SNAPSHOT_NEXT_STATE = utf8Encode("PACTIUM-V1/SNAPSHOT/NEXT-STATE-ROOT\0");
const HEX_64 = /^[0-9a-f]{64}$/u;
const SCOPE = "blind-room";
const SEQ_SCOPE = "blind-room:seq";
const META_KEY = "meta";
const SNAPSHOT_KEY = "latest-snapshot";
const SNAPSHOT_CHAIN_KEY = "snapshot-header-chain";
const EVENT_PREFIX = "event:";
const ANCHOR_PREFIX = "anchor:";
const SURVIVING_ANCHORS_KEY = "surviving-compacted-anchors";
const EPOCH_TX_PREFIX = "epoch-tx:";
const MAX_SNAPSHOT_HEADER_CHAIN = 64;
const MAX_ROOM_ENVELOPE_BYTES = 1_048_576;
const MAX_HISTORICAL_WRITE_TOKEN_KEYS = 32;
const MAX_COMPACTED_PARENT_ANCHORS = 512;
const CID_SHA256_RE = /^cid:sha256:([0-9a-f]{64})$/u;
const SHA256_PREF_RE = /^sha256:([0-9a-f]{64})$/u;
const ZERO_KEY_SHA256_HEX = bytesToHex(sha256Bytes(new Uint8Array(32)));

function normalizeCidString(raw: string): string | null {
  if (CID_SHA256_RE.test(raw)) return raw;
  if (HEX_64.test(raw)) return `cid:sha256:${raw}`;
  return null;
}

function retainHistoricalWriteTokenKey(
  existing: Readonly<Record<string, string>> | undefined,
  prevEpoch: number,
  prevKeyHex: string | null,
): Record<string, string> {
  const next: Record<string, string> = existing ? { ...existing } : {};
  if (prevKeyHex !== null && HEX_64.test(prevKeyHex)) {
    next[String(prevEpoch)] = prevKeyHex;
  }
  const epochs = Object.keys(next)
    .map((k) => Number(k))
    .filter((n) => Number.isInteger(n) && n >= 0)
    .sort((a, b) => a - b);
  while (epochs.length > MAX_HISTORICAL_WRITE_TOKEN_KEYS) {
    const oldest = epochs.shift()!;
    delete next[String(oldest)];
  }
  return next;
}

function padSeq(seq: number): string {
  return String(Math.max(0, Math.floor(seq))).padStart(12, "0");
}

function sameSortedStrings(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export type BlindRoomFailureClass =
  | "invalid-request"
  | "invalid-blind-token"
  | "epoch-mismatch"
  | "fork-or-parent-conflict"
  | "invalid-proof"
  | "payload-too-large"
  | "internal-unavailable";

export interface BlindRoomConfigInput {
  readonly roomId: Uint8Array;
  readonly epoch?: number;
  readonly stateRoot?: Uint8Array;
  /** Optional 32-byte HKDF-derived Pactium epochAuthKey (zero decryption authority). */
  readonly epochAuthKey?: Uint8Array;
  /** Optional 32-byte binary epoch write-token HMAC key (zero decryption authority). */
  readonly writeTokenKey?: Uint8Array;
  /** Optional parameterized Pactium quorum policy (`single` | `roles` | `threshold`). */
  readonly quorumPolicy?: QuorumPolicyConfig;
  /** Optional parameterized Pactium snapshot policy. */
  readonly snapshotPolicy?: Partial<SnapshotPolicyConfig>;
  readonly maxPayloadBytes?: number;
  readonly requireEpochBlindToken?: boolean;
  readonly requireQuorumOnEpochAdvance?: boolean;
  /** Set true to replace the room policy from defaults instead of merging omitted fields. */
  readonly replacePolicy?: boolean;
  /** Optional `pactium.v1.room-config` envelope signed by existing quorum for re-configuration. */
  readonly configEnvelope?: unknown;
  /** Authenticated bearer mailbox id hex (scopes non-quorum genesis ownership). */
  readonly callerMailboxIdHex?: string;
  /** True ONLY when authorized by the station admin key (never metrics or user bearer). */
  readonly isOperatorAdmin?: boolean;
}

export interface SnapshotTransitionHeaderRecord {
  readonly epoch: number;
  readonly prevStateRoot: number[];
  readonly deltaMerkleRoot: number[];
  readonly nextStateRoot: number[];
  readonly snapshotCid: number[];
  readonly deltaCids?: number[][];
  readonly compactedParentHashes?: string[];
  readonly envelope?: unknown;
}

export interface EpochTransitionRecord {
  readonly prevEpoch: number;
  readonly nextEpoch: number;
  readonly payloadCid?: string;
  readonly keyBundleCid?: string;
  readonly verifiedKeyIds: readonly string[];
  readonly envelope: unknown;
}

export interface BinaryRoomEventSummary {
  readonly deliverySequence: number;
  readonly eventHashHex: string;
  readonly epoch: number;
  readonly parentHashesHex: readonly string[];
  readonly payloadCidHex: string;
  readonly blobCid: string;
  readonly stateRootHex: string;
}

export interface StoredBinaryRoomEvent {
  readonly deliverySequence: number;
  readonly eventHash: Uint8Array;
  readonly epoch: number;
  readonly parentHashes: readonly Uint8Array[];
  readonly payloadCid: Uint8Array;
  readonly encryptedEvent: Uint8Array;
  readonly stateRoot: Uint8Array;
  readonly pactiumEnvelopeJson?: Uint8Array;
}

export interface StoredBinaryRoomSnapshot {
  readonly epoch: number;
  readonly prevStateRoot: Uint8Array;
  readonly deltaMerkleRoot: Uint8Array;
  readonly nextStateRoot: Uint8Array;
  readonly snapshotCid: Uint8Array;
  readonly encryptedSnapshot: Uint8Array;
  readonly pactiumProofJson: Uint8Array;
}

export type BinaryAppendOutcome =
  | {
      readonly ok: true;
      readonly event: StoredBinaryRoomEvent;
      readonly heads: readonly Uint8Array[];
      readonly stateRoot: Uint8Array;
    }
  | {
      readonly ok: false;
      readonly failure: BlindRoomFailureClass;
      readonly reason: string;
    };

export type BinarySnapshotOutcome =
  | {
      readonly ok: true;
      readonly snapshot: StoredBinaryRoomSnapshot;
      readonly heads: readonly Uint8Array[];
      readonly stateRoot: Uint8Array;
      readonly prunedEvents: number;
    }
  | {
      readonly ok: false;
      readonly failure: BlindRoomFailureClass;
      readonly reason: string;
    };

export interface BlindRoomInfo {
  readonly initialized: boolean;
  readonly revoked: boolean;
  readonly roomIdHex: string | null;
  readonly epoch: number;
  readonly nextSeq: number;
  readonly stateRootHex: string;
  readonly headHashesHex: readonly string[];
  readonly eventCount: number;
  readonly hasSnapshot: boolean;
  readonly policyId: string | null;
}

interface PersistedEventIndex {
  readonly deliverySequence: number;
  readonly eventHashHex: string;
  readonly epoch: number;
  readonly parentHashesHex: string[];
  readonly payloadCidHex: string;
  readonly blobCid: string;
  readonly blobByteLength?: number;
  readonly stateRootHex: string;
  readonly envelopeBlobCid?: string;
  readonly envelopeByteLength?: number;
  /** True when this event merged/advanced the room to a single tip, so every prior seq is an ancestor. */
  readonly coversAllPrior?: boolean;
}

interface PersistedSnapshotIndex {
  readonly epoch: number;
  readonly prevStateRootHex: string;
  readonly deltaMerkleRootHex: string;
  readonly nextStateRootHex: string;
  readonly snapshotCidHex: string;
  readonly blobCid: string;
  readonly blobByteLength?: number;
  readonly proofBlobCid: string;
  readonly proofByteLength?: number;
}

interface PersistedRoomMeta {
  readonly roomIdHex: string;
  readonly initialized: boolean;
  readonly revoked: boolean;
  readonly epoch: number;
  readonly stateRootHex: string;
  readonly nextSeq: number;
  readonly firstSeq?: number;
  readonly eventCount?: number;
  readonly headHashesHex: string[];
  readonly writeTokenKeyHex: string | null;
  readonly historicalWriteTokenKeys?: Readonly<Record<string, string>>;
  readonly epochAuthKeyHex: string | null;
  readonly ownerMailboxIdHex?: string | null;
  readonly policy: ProofPolicyConfig | null;
  readonly trackedBlobBytes: number;
}

export interface BlindRoomStoreOptions {
  readonly storage: BlindRoomStoragePort;
  readonly capacityBytes: () => number;
  readonly databaseBytes?: () => number;
  readonly meter?: StoreMeter;
  /** Protocol-supplied binary blind-token domain prefix (keeps station-core protocol-neutral). */
  readonly binaryTokenDomain?: Uint8Array;
  /** Enforce anti-replay timestamp skew window when signed envelopes carry issuedAt/createdAt. */
  readonly enforceReplayWindow?: boolean;
  /** Allowed clock skew in ms (default 300_000 ms = 5 minutes). */
  readonly maxClockSkewMs?: number;
  /** Injectable clock for deterministic replay-window tests. */
  readonly nowMs?: () => number;
}

function u64be(value: number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), false);
  return out;
}

function u32be(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value >>> 0, false);
  return out;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    if (a[i]! !== b[i]!) return a[i]! - b[i]!;
  }
  return a.length - b.length;
}

function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.length; i += 1) acc |= bytes[i]!;
  return acc === 0;
}

function largestPowerOfTwoLessThan(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** Binary RFC 6962 SHA-256 Merkle root over 32-byte leaves. */
export function computeBinaryMerkleRoot(leaves: readonly Uint8Array[]): Uint8Array {
  if (leaves.length === 0) return sha256Bytes(new Uint8Array(0));
  const hashed = leaves.map((leaf) => sha256Bytes(concatBytes(new Uint8Array([0x00]), leaf)));
  const reduce = (slice: readonly Uint8Array[]): Uint8Array => {
    if (slice.length === 1) return slice[0]!;
    const k = largestPowerOfTwoLessThan(slice.length);
    const left = reduce(slice.slice(0, k));
    const right = reduce(slice.slice(k));
    return sha256Bytes(concatBytes(new Uint8Array([0x01]), left, right));
  };
  return reduce(hashed);
}

/** Deterministic binary Hash-DAG event hash matching the light-client verifier. */
export function computeBinaryDagEventHash(
  epoch: number,
  sequence: number,
  parentHashes: readonly Uint8Array[],
  payloadCid: Uint8Array,
): Uint8Array {
  const sorted = [...parentHashes].sort(compareBytes);
  return sha256Bytes(
    concatBytes(
      D_DAG_EVENT_HASH,
      u64be(epoch),
      u64be(sequence),
      u32be(sorted.length),
      ...sorted,
      payloadCid,
    ),
  );
}

/** Deterministic binary snapshot nextStateRoot from `(prevStateRoot, deltaMerkleRoot, snapshotCid)`. */
export function computeBinaryNextStateRoot(
  prevStateRoot: Uint8Array,
  deltaMerkleRoot: Uint8Array,
  snapshotCid: Uint8Array,
): Uint8Array {
  return sha256Bytes(
    concatBytes(D_SNAPSHOT_NEXT_STATE, prevStateRoot, deltaMerkleRoot, snapshotCid),
  );
}

function defaultPolicy(
  roomIdHex: string,
  input: Partial<BlindRoomConfigInput> = {},
  existingPolicy?: ProofPolicyConfig,
): ProofPolicyConfig {
  const quorumPolicy: QuorumPolicyConfig =
    input.quorumPolicy !== undefined
      ? input.quorumPolicy
      : existingPolicy?.quorumPolicy !== undefined
        ? existingPolicy.quorumPolicy
        : {
            mode: "single",
            minSigners: 1,
            eligibleSigners: [],
          };
  const hasSigners = quorumPolicy.eligibleSigners.length > 0;
  const maxDeltasBeforeCompaction =
    input.snapshotPolicy?.maxDeltasBeforeCompaction ??
    existingPolicy?.snapshotPolicy?.maxDeltasBeforeCompaction;
  return createBlindCommitmentPolicy({
    policyId: `blind-room:${roomIdHex.slice(0, 16)}`,
    quorumPolicy,
    topologyMode: "hash_dag",
    blindCommitment: {
      maxPayloadBytes:
        input.maxPayloadBytes ??
        existingPolicy?.blindCommitment?.maxPayloadBytes ??
        MAX_ROOM_SNAPSHOT_BYTES,
      requireEpochBlindToken:
        input.requireEpochBlindToken ??
        (input.epochAuthKey !== undefined
          ? true
          : (existingPolicy?.blindCommitment?.requireEpochBlindToken ?? false)),
      requireQuorumOnEpochAdvance:
        input.requireQuorumOnEpochAdvance ??
        (input.quorumPolicy !== undefined
          ? hasSigners
          : (existingPolicy?.blindCommitment?.requireQuorumOnEpochAdvance ?? hasSigners)),
    },
    snapshotPolicy: {
      enabled:
        input.snapshotPolicy?.enabled ??
        existingPolicy?.snapshotPolicy?.enabled ??
        true,
      requireConsistencyProof:
        input.snapshotPolicy?.requireConsistencyProof ??
        existingPolicy?.snapshotPolicy?.requireConsistencyProof ??
        true,
      requireQuorumSignature:
        input.snapshotPolicy?.requireQuorumSignature ??
        (input.quorumPolicy !== undefined
          ? hasSigners
          : (existingPolicy?.snapshotPolicy?.requireQuorumSignature ?? hasSigners)),
      pruneIntermediateDeltas:
        input.snapshotPolicy?.pruneIntermediateDeltas ??
        existingPolicy?.snapshotPolicy?.pruneIntermediateDeltas ??
        true,
      ...(maxDeltasBeforeCompaction !== undefined
        ? { maxDeltasBeforeCompaction }
        : {}),
    },
  });
}

function parseByteArray32(raw: unknown): Uint8Array | null {
  if (raw instanceof Uint8Array && raw.length === 32) return raw;
  if (typeof raw === "string" && HEX_64.test(raw)) return hexToBytes(raw);
  if (Array.isArray(raw) && raw.length === 32) {
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) {
      const n = raw[i];
      if (typeof n !== "number" || !Number.isInteger(n) || n < 0 || n > 255) return null;
      out[i] = n;
    }
    return out;
  }
  return null;
}

function matchesExpectedDomain(
  actual: string,
  expected?: string | readonly string[],
): boolean {
  if (expected === undefined) return true;
  return typeof expected === "string" ? actual === expected : expected.includes(actual);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function isSafeNonNegativeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}
function isIsoTimestamp(value: unknown): value is string {
  return typeof value === "string" && parseStrictRfc3339Nanos(value) !== null;
}

function decodeRoleArray(raw: unknown): readonly string[] | null {
  if (!Array.isArray(raw)) return null;
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") return null;
    out.push(item);
  }
  return out;
}

export function normalizeQuorumPolicyFromEnvelope(raw: unknown): QuorumPolicyConfig | null {
  if (!isPlainObject(raw)) return null;
  const rawSigners = raw["eligibleSigners"];
  if (!Array.isArray(rawSigners) || rawSigners.length > MAX_ENVELOPE_SIGNATURES) {
    return null;
  }
  const minSigners = raw["minSigners"];
  if (
    !isSafeNonNegativeInt(minSigners) ||
    minSigners < 1 ||
    (rawSigners.length > 0 && minSigners > rawSigners.length) ||
    (rawSigners.length === 0 && minSigners > MAX_ENVELOPE_SIGNATURES)
  ) {
    return null;
  }
  const rawMode = raw["mode"];
  let mode: QuorumPolicyConfig["mode"];
  if (rawMode === undefined) {
    mode = minSigners > 1 ? "threshold" : "single";
  } else if (rawMode === "single" || rawMode === "roles" || rawMode === "threshold") {
    mode = rawMode;
  } else {
    return null;
  }
  const maxSignaturesRaw = raw["maxSignatures"];
  if (
    maxSignaturesRaw !== undefined &&
    (!isSafeNonNegativeInt(maxSignaturesRaw) ||
      maxSignaturesRaw < 1 ||
      maxSignaturesRaw > MAX_ENVELOPE_SIGNATURES)
  ) {
    return null;
  }
  const requireAllEntriesPinnedRaw = raw["requireAllEntriesPinned"];
  if (
    requireAllEntriesPinnedRaw !== undefined &&
    typeof requireAllEntriesPinnedRaw !== "boolean"
  ) {
    return null;
  }
  const reqRolesRaw = raw["requiredRoles"];
  let requiredRoles: readonly string[] | undefined;
  if (reqRolesRaw !== undefined) {
    const parsedRoles = decodeRoleArray(reqRolesRaw);
    if (parsedRoles === null) return null;
    requiredRoles = parsedRoles;
  }
  if (mode === "roles" && (requiredRoles === undefined || requiredRoles.length === 0)) {
    return null;
  }
  const seen = new Set<string>();
  const eligibleSigners: EligibleSigner[] = [];
  for (const item of rawSigners) {
    if (!isPlainObject(item)) return null;
    const keyId = item["keyId"];
    if (typeof keyId !== "string" || keyId.length === 0 || seen.has(keyId)) {
      return null;
    }
    seen.add(keyId);
    const algRaw = item["alg"];
    if (algRaw !== undefined && algRaw !== PACTIUM_SIGNATURE_ALGORITHM) {
      return null;
    }
    let pubkeyB64: string | null = null;
    const pubkeyRaw = item["pubkey"];
    const pubkeyHexRaw = item["pubkeyHex"];
    if (pubkeyRaw !== undefined) {
      if (typeof pubkeyRaw !== "string" || pubkeyRaw.length === 0) return null;
      const decoded = decodeStrictStandardBase64(pubkeyRaw);
      if (decoded !== null && decoded.length === 2592) {
        pubkeyB64 = pubkeyRaw;
      }
    } else if (pubkeyHexRaw !== undefined) {
      if (typeof pubkeyHexRaw !== "string" || !/^[0-9a-f]{5184}$/u.test(pubkeyHexRaw)) {
        return null;
      }
      pubkeyB64 = encodeStandardBase64(hexToBytes(pubkeyHexRaw));
    }
    if (pubkeyB64 === null) return null;
    let roles: readonly string[] | undefined;
    const rolesRaw = item["roles"];
    if (rolesRaw !== undefined) {
      const parsedRoles = decodeRoleArray(rolesRaw);
      if (parsedRoles === null) return null;
      roles = parsedRoles;
    }
    const validFrom = item["validFrom"];
    if (validFrom !== undefined && !isIsoTimestamp(validFrom)) return null;
    const validTo = item["validTo"];
    if (validTo !== undefined && !isIsoTimestamp(validTo)) return null;
    const revokedAt = item["revokedAt"];
    if (revokedAt !== undefined && !isIsoTimestamp(revokedAt)) return null;
    eligibleSigners.push({
      keyId,
      alg: PACTIUM_SIGNATURE_ALGORITHM,
      pubkey: pubkeyB64,
      ...(roles !== undefined && roles.length > 0 ? { roles } : {}),
      ...(validFrom !== undefined ? { validFrom } : {}),
      ...(validTo !== undefined ? { validTo } : {}),
      ...(revokedAt !== undefined ? { revokedAt } : {}),
    });
  }
  return {
    mode,
    minSigners,
    eligibleSigners,
    ...(requiredRoles !== undefined && requiredRoles.length > 0 ? { requiredRoles } : {}),
    ...(maxSignaturesRaw !== undefined ? { maxSignatures: maxSignaturesRaw } : {}),
    ...(requireAllEntriesPinnedRaw !== undefined
      ? { requireAllEntriesPinned: requireAllEntriesPinnedRaw }
      : {}),
  };
}

/**
 * Verifies a wrapped-core ML-DSA-87 `SignedEnvelope` (`{ v: 1, cryptoSuite, domain, core, signatures }`)
 * or flat Pactium `SignedEnvelope` using pure-TS `pactium` (`verifyMlDsa87` + strict JCS).
 */
const FORBIDDEN_PUBLIC_ENVELOPE_KEY_FIELDS = new Set([
  "nextWriteTokenKeyHex",
  "writeTokenKeyHex",
  "writeTokenKey",
  "nextWriteTokenKey",
  "epochAuthKeyHex",
  "nextEpochAuthKeyHex",
]);

const ALLOWED_SIGNATURE_ENTRY_KEYS = new Set([
  "alg",
  "keyId",
  "pubkey",
  "sig",
]);

function hasForbiddenPublicEnvelopeKey(raw: unknown, seen = new WeakSet<object>()): boolean {
  if (raw === null || typeof raw !== "object") return false;
  if (seen.has(raw)) return false;
  seen.add(raw);
  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (hasForbiddenPublicEnvelopeKey(item, seen)) return true;
    }
    return false;
  }
  const obj = raw as Record<string, unknown>;
  for (const [key, value] of Object.entries(obj)) {
    if (FORBIDDEN_PUBLIC_ENVELOPE_KEY_FIELDS.has(key)) return true;
    if (hasForbiddenPublicEnvelopeKey(value, seen)) return true;
  }
  return false;
}

function stripForbiddenKeysDeep(raw: unknown, seen = new WeakSet<object>()): unknown {
  if (raw === null || typeof raw !== "object") return raw;
  if (seen.has(raw)) return raw;
  seen.add(raw);
  if (Array.isArray(raw)) {
    return raw.map((item) => stripForbiddenKeysDeep(item, seen));
  }
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (!FORBIDDEN_PUBLIC_ENVELOPE_KEY_FIELDS.has(k)) {
      clean[k] = stripForbiddenKeysDeep(v, seen);
    }
  }
  return clean;
}

function validateSignatureEntryKeys(raw: unknown): string | null {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return null;
  const sigs = (raw as Record<string, unknown>)["signatures"];
  if (!Array.isArray(sigs)) return null;
  for (const entry of sigs) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      return "malformed signature entry";
    }
    for (const field of Object.keys(entry as Record<string, unknown>)) {
      if (!ALLOWED_SIGNATURE_ENTRY_KEYS.has(field)) {
        return `unexpected signature entry field ${field}`;
      }
    }
  }
  return null;
}

function sanitizeSignatureEntries(raw: unknown): unknown {
  if (!Array.isArray(raw)) return raw;
  return raw.map((entry) => {
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
      return entry;
    }
    const clean: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(entry as Record<string, unknown>)) {
      if (ALLOWED_SIGNATURE_ENTRY_KEYS.has(k)) {
        clean[k] = v;
      }
    }
    return clean;
  });
}

/**
 * Projects a parsed envelope onto its strict public shape (`R4-P0-01`),
 * recursively stripping any unexpected wrapper fields, unknown signature-entry
 * keys, or legacy raw write-token key fields.
 */
function sanitizePublicEnvelope(raw: unknown): unknown {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return raw;
  const obj = raw as Record<string, unknown>;
  if (
    "core" in obj &&
    isPlainObject(obj["core"])
  ) {
    return {
      v: obj["v"],
      cryptoSuite: obj["cryptoSuite"],
      domain: obj["domain"],
      core: stripForbiddenKeysDeep(obj["core"]),
      signatures: sanitizeSignatureEntries(obj["signatures"]),
    };
  }
  const cleanFlat = stripForbiddenKeysDeep(obj) as Record<string, unknown>;
  if ("signatures" in cleanFlat) {
    cleanFlat["signatures"] = sanitizeSignatureEntries(cleanFlat["signatures"]);
  }
  return cleanFlat;
}

function sanitizeEpochTransitionRecord(rec: EpochTransitionRecord): EpochTransitionRecord {
  return {
    ...rec,
    envelope: sanitizePublicEnvelope(rec.envelope),
  };
}

const ZERO_HASH_HEX_64 = "0".repeat(64);

function parseSignedCompactedAnchors(
  core: Record<string, unknown>,
): { ok: true; hasField: boolean; anchors: string[] } | { ok: false; reason: string } {
  if (!("compactedParentHashes" in core)) {
    return { ok: true, hasField: false, anchors: [] };
  }
  const raw = core["compactedParentHashes"];
  if (!Array.isArray(raw)) {
    return { ok: false, reason: "signed compactedParentHashes must be an array" };
  }
  const out = new Set<string>();
  for (const item of raw) {
    if (typeof item !== "string") {
      return { ok: false, reason: "signed compactedParentHashes entry must be a hex string" };
    }
    const hex = item.startsWith("sha256:") ? item.slice("sha256:".length) : item;
    if (!HEX_64.test(hex) || hex === ZERO_HASH_HEX_64) {
      return { ok: false, reason: "signed compactedParentHashes contains invalid or zero hash" };
    }
    out.add(hex);
  }
  return { ok: true, hasField: true, anchors: [...out].sort() };
}

function verifiedEnvelopeCompactedAnchors(
  header: SnapshotTransitionHeaderRecord,
  quorumPolicy: QuorumPolicyConfig | null,
): string[] {
  if (header.envelope === null || header.envelope === undefined) return [];
  const verified = verifyWrappedOrFlatEnvelope(
    utf8Encode(JSON.stringify(header.envelope)),
    quorumPolicy,
    [ENVELOPE_DOMAINS.snapshot, ENVELOPE_DOMAIN_SNAPSHOT_LEGACY],
  );
  if (!verified.ok) return [];
  if (
    verified.core["prevStateRoot"] !== bytesToHex(Uint8Array.from(header.prevStateRoot)) ||
    verified.core["deltaMerkleRoot"] !== bytesToHex(Uint8Array.from(header.deltaMerkleRoot)) ||
    verified.core["nextStateRoot"] !== bytesToHex(Uint8Array.from(header.nextStateRoot)) ||
    verified.core["snapshotCid"] !== bytesToHex(Uint8Array.from(header.snapshotCid))
  ) {
    return [];
  }
  if ("epoch" in verified.core && verified.core["epoch"] !== header.epoch) {
    return [];
  }
  const parsed = parseSignedCompactedAnchors(verified.core);
  return parsed.ok && parsed.hasField ? parsed.anchors : [];
}

function assertPublicRecord(value: unknown): asserts value is Record<string, unknown> {
  if (!isPlainObject(value)) throw new Error("invalid stored public record");
  if (hasForbiddenPublicEnvelopeKey(value)) throw new Error("forbidden private key field in stored record");
}

export function validSnapshotDeltas(value: unknown): value is SnapshotDeltaEntry[] {
  return Array.isArray(value) && Array.from(value).every(d => isPlainObject(d)
    && isSafeNonNegativeInt(d["seq"]) && isSafeNonNegativeInt(d["epoch"])
    && typeof d["commitHash"] === "string" && d["commitHash"].startsWith("sha256:") && HEX_64.test(d["commitHash"].slice(7))
    && typeof d["payloadCid"] === "string" && d["payloadCid"].startsWith("cid:sha256:") && HEX_64.test(d["payloadCid"].slice(11)))
    && !hasForbiddenPublicEnvelopeKey(value);
}

export function validSnapshotProof(value: unknown): value is SnapshotProof {
  if (!isPlainObject(value) || value["kind"] !== "pactium.snapshot-proof" || value["protocol"] !== "pactium.v1"
    || !isPlainObject(value["checkpoint"]) || !Array.isArray(value["checkpoint"]["signatures"])
    || !value["checkpoint"]["signatures"].every(isPlainObject) || !isPlainObject(value["prevLedgerHead"])
    || !isPlainObject(value["nextLedgerHead"]) || !isPlainObject(value["ledgerConsistencyProof"])
    || !Array.isArray(value["deltaInclusionProofs"]) || !value["deltaInclusionProofs"].every(isPlainObject)) return false;
  const cp = value["checkpoint"];
  if (!isSafeNonNegativeInt(cp["deltaCount"]) || !isSafeNonNegativeInt(cp["epoch"])
    || !isSafeNonNegativeInt(cp["snapshotBytes"]) || typeof cp["snapshotCid"] !== "string") return false;
  return (value["deltas"] === undefined || validSnapshotDeltas(value["deltas"])) && !hasForbiddenPublicEnvelopeKey(value);
}

export function validBlindCommit(value: unknown): value is BlindCommit {
  return isPlainObject(value) && value["kind"] === "pactium.blind-commit" && value["protocol"] === "pactium.v1"
    && typeof value["commitHash"] === "string" && typeof value["payloadCid"] === "string"
    && isSafeNonNegativeInt(value["payloadBytes"]) && isSafeNonNegativeInt(value["epoch"]) && isSafeNonNegativeInt(value["seq"])
    && Array.isArray(value["parentHashes"]) && value["parentHashes"].every(hash => typeof hash === "string")
    && !hasForbiddenPublicEnvelopeKey(value);
}

function sanitizeHeaderRecord(
  header: SnapshotTransitionHeaderRecord,
  quorumPolicy: QuorumPolicyConfig | null,
): SnapshotTransitionHeaderRecord {
  assertPublicRecord(header);
  const verifiedAnchors = verifiedEnvelopeCompactedAnchors(header, quorumPolicy);
  const { compactedParentHashes: _legacy, ...rest } = header;
  return verifiedAnchors.length > 0
    ? { ...rest, compactedParentHashes: verifiedAnchors }
    : rest;
}

function attestedAnchorsFromChain(
  chainSlice: readonly SnapshotTransitionHeaderRecord[],
  quorumPolicy: QuorumPolicyConfig | null,
): string[] {
  const out = new Set<string>();
  for (const h of chainSlice) {
    for (const parent of verifiedEnvelopeCompactedAnchors(h, quorumPolicy)) {
      out.add(parent);
    }
  }
  return [...out].sort();
}

const STRICT_RFC3339_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|([+-])(\d{2}):(\d{2}))$/u;
const DEFAULT_MAX_ENVELOPE_SKEW_MS = 300_000;
const MAX_SEEN_ENVELOPE_NONCES = 1_024;
const REPLAY_NONCES_KEY = "replay-nonces";

function parseStrictRfc3339Nanos(raw: unknown): bigint | null {
  if (typeof raw !== "string") return null;
  const m = STRICT_RFC3339_RE.exec(raw);
  if (m === null) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const fracRaw = m[7] ?? "";
  if (fracRaw.length > 9) return null;
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    return null;
  }
  const utcMs = Date.UTC(year, month - 1, day, hour, minute, second);
  const check = new Date(utcMs);
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day
  ) {
    return null;
  }
  let offsetMs = 0;
  if (m[8] !== "Z") {
    const sign = m[9] === "-" ? -1 : 1;
    const offH = Number(m[10]);
    const offM = Number(m[11]);
    if (offH > 23 || offM > 59) return null;
    offsetMs = sign * (offH * 60 + offM) * 60_000;
  }
  const nanosPart = BigInt(fracRaw.padEnd(9, "0"));
  return BigInt(utcMs - offsetMs) * 1_000_000n + nanosPart;
}

function checkSignerWindow(
  signer: EligibleSigner,
  at: string | undefined,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  const atNanos = at === undefined ? null : parseStrictRfc3339Nanos(at);
  if (at !== undefined && atNanos === null) {
    return { ok: false, reason: "envelope signing timestamp is not a valid RFC3339 timestamp" };
  }
  if (signer.revokedAt !== undefined) {
    const revokedNanos = parseStrictRfc3339Nanos(signer.revokedAt);
    if (revokedNanos === null || atNanos === null || atNanos >= revokedNanos) {
      return { ok: false, reason: `signer ${signer.keyId} is revoked (revokedAt=${signer.revokedAt})` };
    }
  }
  if (signer.validFrom !== undefined) {
    const validFromNanos = parseStrictRfc3339Nanos(signer.validFrom);
    if (validFromNanos === null || atNanos === null || atNanos < validFromNanos) {
      return { ok: false, reason: `signer ${signer.keyId} is not valid before ${signer.validFrom}` };
    }
  }
  if (signer.validTo !== undefined) {
    const validToNanos = parseStrictRfc3339Nanos(signer.validTo);
    if (validToNanos === null || atNanos === null || atNanos > validToNanos) {
      return { ok: false, reason: `signer ${signer.keyId} expired at ${signer.validTo}` };
    }
  }
  return { ok: true };
}

function stripSignerWindows(signer: EligibleSigner): EligibleSigner {
  const copy: {
    keyId: string;
    alg: EligibleSigner["alg"];
    pubkey: string;
    roles?: readonly string[];
  } = {
    keyId: signer.keyId,
    alg: signer.alg,
    pubkey: signer.pubkey,
  };
  if (signer.roles !== undefined) copy.roles = signer.roles;
  return copy;
}

/**
 * Validates snapshot quorum signer validity/revocation windows chronologically
 * using strict RFC3339 nanosecond comparison while retaining full configured
 * signer membership (`08a3741`) so `requireAllEntriesPinned=false` semantics stay intact.
 */
export function prepareChronologicalSnapshotPolicy(
  proof: SnapshotProof,
  policy: ProofPolicyConfig,
  now?: string,
):
  | { readonly ok: true; readonly policy: ProofPolicyConfig }
  | { readonly ok: false; readonly failure: PactiumVerificationFailure } {
  if (!policy.snapshotPolicy.requireQuorumSignature) {
    return { ok: true, policy };
  }
  const hasWindow = policy.quorumPolicy.eligibleSigners.some(
    (s) => s.revokedAt !== undefined || s.validFrom !== undefined || s.validTo !== undefined,
  );
  if (!hasWindow) {
    return { ok: true, policy };
  }
  const at = now ?? proof.checkpoint.createdAt;
  if (parseStrictRfc3339Nanos(at) === null) {
    return {
      ok: false,
      failure: {
        protocol: "pactium.v1",
        layer: "snapshot",
        code: "invalid_timestamp",
        severity: "error",
        message: "snapshot checkpoint createdAt/now is not a valid RFC3339 timestamp",
      },
    };
  }
  const eligibleByKeyId = new Map<string, EligibleSigner>();
  for (const signer of policy.quorumPolicy.eligibleSigners) {
    eligibleByKeyId.set(signer.keyId, signer);
  }
  for (const entry of proof.checkpoint.signatures) {
    const signer = eligibleByKeyId.get(entry.keyId);
    if (signer === undefined) continue;
    const win = checkSignerWindow(signer, at);
    if (!win.ok) {
      const code = win.reason.includes("revoked")
        ? "signer_revoked"
        : win.reason.includes("not valid before")
          ? "signer_not_yet_valid"
          : "signer_expired";
      return {
        ok: false,
        failure: {
          protocol: "pactium.v1",
          layer: "snapshot",
          code,
          severity: "error",
          message: win.reason,
        },
      };
    }
  }
  return {
    ok: true,
    policy: {
      ...policy,
      quorumPolicy: {
        ...policy.quorumPolicy,
        eligibleSigners: policy.quorumPolicy.eligibleSigners.map(stripSignerWindows),
      },
    },
  };
}

function validateReplayTimestamp(
  core: Readonly<Record<string, unknown>>,
  enforceWindow: boolean,
  nowMs: number,
  maxClockSkewMs: number,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  const rawTs = core["issuedAt"] ?? core["createdAt"];
  if (rawTs === undefined) return { ok: true };
  const tsNanos = parseStrictRfc3339Nanos(rawTs);
  if (tsNanos === null) {
    return { ok: false, reason: "envelope timestamp is not a valid strict RFC3339 timestamp" };
  }
  if (enforceWindow) {
    const nowNanos = BigInt(nowMs) * 1_000_000n;
    const skewNanos = BigInt(maxClockSkewMs) * 1_000_000n;
    const diff = tsNanos >= nowNanos ? tsNanos - nowNanos : nowNanos - tsNanos;
    if (diff > skewNanos) {
      return { ok: false, reason: "envelope timestamp outside anti-replay skew window" };
    }
  }
  return { ok: true };
}

function verifyWrappedOrFlatEnvelope(
  rawJson: Uint8Array,
  quorumPolicy: QuorumPolicyConfig | null,
  expectedDomain?: string | readonly string[],
): { ok: true; core: Record<string, unknown>; domain: string; verifiedKeyIds: string[] } | { ok: false; reason: string } {
  let parsed: unknown;
  try {
    parsed = parseStrictCanonicalJson(utf8Decode(rawJson));
  } catch {
    return { ok: false, reason: "envelope is not strict canonical JSON" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, reason: "envelope must be a JSON object" };
  }
  if (hasForbiddenPublicEnvelopeKey(parsed)) {
    return {
      ok: false,
      reason: "public envelope must not contain raw write-token key fields anywhere inside nested objects",
    };
  }
  const obj = parsed as Record<string, unknown>;
  const sigKeyErr = validateSignatureEntryKeys(obj);
  if (sigKeyErr !== null) {
    return { ok: false, reason: sigKeyErr };
  }

  if (quorumPolicy && !quorumPolicy.eligibleSigners.length) {
    return { ok: false, reason: "quorum policy has empty eligibleSigners" };
  }
  // Path A: Wrapped-core envelope `{ v: 1, cryptoSuite, domain, core, signatures }`
  if (
    "domain" in obj &&
    typeof obj["domain"] === "string" &&
    "core" in obj &&
    isPlainObject(obj["core"])
  ) {
    if (obj["v"] !== ENVELOPE_VERSION_V1 || obj["cryptoSuite"] !== PACTIUM_CRYPTO_SUITE) {
      return { ok: false, reason: "unsupported envelope version or cryptoSuite" };
    }
    if (!matchesExpectedDomain(obj["domain"], expectedDomain)) {
      return { ok: false, reason: `unexpected envelope domain ${obj["domain"]}` };
    }
    if (
      !Array.isArray(obj["signatures"]) ||
      obj["signatures"].length === 0 ||
      obj["signatures"].length > (quorumPolicy?.maxSignatures ?? MAX_ENVELOPE_SIGNATURES)
    ) {
      return { ok: false, reason: `envelope must carry 1..${MAX_ENVELOPE_SIGNATURES} signatures` };
    }
    let signingInput: Uint8Array;
    try {
      const canonical = canonicalString(obj["core"]);
      signingInput = utf8Encode(`${obj["domain"]}\0${canonical}`);
    } catch {
      return { ok: false, reason: "envelope core failed JCS canonicalization" };
    }

    const eligibleByKeyId = new Map<string, EligibleSigner>();
    if (quorumPolicy && quorumPolicy.eligibleSigners.length > 0) {
      for (const s of quorumPolicy.eligibleSigners) eligibleByKeyId.set(s.keyId, s);
    }

    const seen = new Set<string>();
    const verifiedKeyIds: string[] = [];
    const satisfiedRoles = new Set<string>();

    for (const entry of obj["signatures"]) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        return { ok: false, reason: "malformed signature entry" };
      }
      const sigObj = entry as Record<string, unknown>;
      for (const field of Object.keys(sigObj)) {
        if (!ALLOWED_SIGNATURE_ENTRY_KEYS.has(field)) {
          return { ok: false, reason: `unexpected signature entry field ${field}` };
        }
      }
      if (sigObj["alg"] !== PACTIUM_SIGNATURE_ALGORITHM) {
        return { ok: false, reason: "unsupported signature algorithm" };
      }
      if (typeof sigObj["keyId"] !== "string" || sigObj["keyId"].length === 0) {
        return { ok: false, reason: "missing keyId" };
      }
      const pairKey = `${sigObj["alg"]}:${sigObj["keyId"]}`;
      if (seen.has(pairKey)) return { ok: false, reason: "duplicate signer keyId" };
      seen.add(pairKey);

      if (typeof sigObj["sig"] !== "string") return { ok: false, reason: "missing signature bytes" };
      const sigBytes = decodeStrictStandardBase64(sigObj["sig"]);
      if (sigBytes === null) return { ok: false, reason: "invalid base64 signature" };

      let pubBytes: Uint8Array | null = null;
      if (eligibleByKeyId.size > 0) {
        const pinned = eligibleByKeyId.get(sigObj["keyId"]);
        if (!pinned) {
          if (quorumPolicy?.requireAllEntriesPinned === false) continue;
          return { ok: false, reason: `unpinned signer ${sigObj["keyId"]}` };
        }
        const at = obj["core"]["issuedAt"] ?? obj["core"]["createdAt"];
        if (at !== undefined && !isIsoTimestamp(at)) return { ok: false, reason: "invalid envelope timestamp" };
        const window = checkSignerWindow(pinned, at);
        if (!window.ok) return window;
        pubBytes = decodeStrictStandardBase64(pinned.pubkey);
        if (typeof sigObj["pubkey"] === "string") {
          const embedded = decodeStrictStandardBase64(sigObj["pubkey"]);
          if (!embedded || !pubBytes || !constantTimeBytesEqual(embedded, pubBytes)) {
            return { ok: false, reason: "embedded pubkey mismatches pinned signer" };
          }
        }
        for (const r of pinned.roles ?? []) satisfiedRoles.add(r);
      } else if (typeof sigObj["pubkey"] === "string") {
        pubBytes = decodeStrictStandardBase64(sigObj["pubkey"]);
      }
      if (pubBytes === null) return { ok: false, reason: "missing signer public key" };
      if (!verifyMlDsa87(pubBytes, signingInput, sigBytes)) {
        return { ok: false, reason: `ML-DSA-87 verification failed for ${sigObj["keyId"]}` };
      }
      verifiedKeyIds.push(sigObj["keyId"]);
    }

    const minSigners = quorumPolicy?.minSigners ?? 1;
    if (verifiedKeyIds.length < minSigners) {
      return { ok: false, reason: `quorum unmet: ${verifiedKeyIds.length} < ${minSigners}` };
    }
    for (const role of quorumPolicy?.requiredRoles ?? []) {
      if (!satisfiedRoles.has(role)) {
        return { ok: false, reason: `required role ${role} missing` };
      }
    }
    return { ok: true, core: obj["core"] as Record<string, unknown>, domain: obj["domain"], verifiedKeyIds };
  }

  // Path B: Pactium flat SignedEnvelope
  if (quorumPolicy && quorumPolicy.eligibleSigners.length > 0) {
    const at = obj["issuedAt"] ?? obj["createdAt"];
    if (at !== undefined && !isIsoTimestamp(at)) return { ok: false, reason: "invalid envelope timestamp" };
    const domainsToTry: readonly string[] =
      expectedDomain === undefined
        ? [ENVELOPE_DOMAINS.blindCommit]
        : typeof expectedDomain === "string"
          ? [expectedDomain]
          : expectedDomain;
    let lastReason = "flat envelope verification failed";
    for (const dom of domainsToTry) {
      const res = verifyQuorumEnvelope(
        obj as Parameters<typeof verifyQuorumEnvelope>[0],
        quorumPolicy,
        { domain: dom, at },
      );
      if (res.ok) {
        return {
          ok: true,
          core: res.core as Record<string, unknown>,
          domain: dom,
          verifiedKeyIds: res.satisfiedSigners.map((s) => s.keyId),
        };
      }
      lastReason = res.reason;
    }
    return { ok: false, reason: lastReason };
  }
  return { ok: false, reason: "flat envelope requires configured eligibleSigners policy" };
}

export class BlindRoomStore {
  private readonly storage: BlindRoomStoragePort;
  private readonly capacityBytesFn: () => number;
  private readonly databaseBytesFn: (() => number) | undefined;
  private readonly meter: StoreMeter | undefined;
  private readonly binaryTokenDomain: Uint8Array;
  private readonly enforceReplayWindow: boolean;
  private readonly maxClockSkewMs: number;
  private readonly nowMsFn: () => number;
  private pactiumInstance: BlindRoomPactiumTracker | null = null;
  private pactiumPolicyId: string | null = null;

  constructor(options: BlindRoomStoreOptions) {
    this.storage = options.storage;
    this.capacityBytesFn = options.capacityBytes;
    this.databaseBytesFn = options.databaseBytes;
    this.meter = options.meter;
    this.binaryTokenDomain = options.binaryTokenDomain ?? utf8Encode("PACTIUM-V1/EPOCH/BLIND-TOKEN\0");
    this.enforceReplayWindow = options.enforceReplayWindow ?? false;
    this.maxClockSkewMs = options.maxClockSkewMs ?? DEFAULT_MAX_ENVELOPE_SKEW_MS;
    this.nowMsFn = options.nowMs ?? (() => Date.now());
  }

  private async checkAndRecordReplayNonce(
    domain: string,
    core: Readonly<Record<string, unknown>>,
    enforceWindowOverride?: boolean,
  ): Promise<{ readonly ok: true } | { readonly ok: false; readonly reason: string }> {
    const tsCheck = validateReplayTimestamp(
      core,
      enforceWindowOverride ?? this.enforceReplayWindow,
      this.nowMsFn(),
      this.maxClockSkewMs,
    );
    if (!tsCheck.ok) return tsCheck;
    const rawNonce = core["nonce"];
    if (rawNonce === undefined) return { ok: true };
    if (typeof rawNonce !== "string" || rawNonce.length === 0 || rawNonce.length > 128) {
      return { ok: false, reason: "envelope nonce must be a non-empty string <= 128 chars" };
    }
    const digest = bytesToHex(sha256Bytes(utf8Encode(`${domain}\0${rawNonce}`)));
    const existingRaw = await this.storage.getProtocolObject(SCOPE, REPLAY_NONCES_KEY, null);
    const seen = Array.isArray(existingRaw)
      ? existingRaw.filter((entry): entry is string => typeof entry === "string")
      : [];
    if (seen.includes(digest)) {
      return { ok: false, reason: "replayed envelope nonce" };
    }
    seen.push(digest);
    while (seen.length > MAX_SEEN_ENVELOPE_NONCES) {
      seen.shift();
    }
    await this.storage.putProtocolObject(SCOPE, REPLAY_NONCES_KEY, seen);
    return { ok: true };
  }

  private async ensureStorage(): Promise<void> {
    await this.storage.initialize();
  }

  private async loadMeta(): Promise<PersistedRoomMeta | null> {
    await this.ensureStorage();
    const raw = await this.storage.getProtocolObject(SCOPE, META_KEY, null);
    this.meter?.rowsRead("meta", raw === null ? 0 : 1);
    return raw as PersistedRoomMeta | null;
  }

  private async saveMeta(meta: PersistedRoomMeta): Promise<void> {
    await this.storage.putProtocolObject(SCOPE, META_KEY, meta);
    this.meter?.rowsWritten("meta", 1);
    this.observeStorage(meta.trackedBlobBytes);
  }

  private observeStorage(trackedBytes: number): void {
    const measured = this.databaseBytesFn ? this.databaseBytesFn() : trackedBytes;
    this.meter?.observeStorage(measured);
  }

  private capacityBytes(): number {
    const value = this.capacityBytesFn();
    return Number.isFinite(value) && value > 0 ? Math.floor(value) : 1_000_000_000;
  }

  private checkCapacity(meta: PersistedRoomMeta, additionalBytes: number): boolean {
    const cap = this.capacityBytes();
    if (this.databaseBytesFn) {
      return this.databaseBytesFn() + additionalBytes <= cap;
    }
    return meta.trackedBlobBytes + additionalBytes <= cap;
  }

  private pactiumFor(meta: PersistedRoomMeta): BlindRoomPactiumTracker {
    const policy = meta.policy ?? defaultPolicy(meta.roomIdHex);
    if (this.pactiumInstance === null || this.pactiumPolicyId !== policy.policyId) {
      this.pactiumInstance = createBlindRoomPactiumTracker({ storage: this.storage, policy });
      this.pactiumPolicyId = policy.policyId;
    }
    return this.pactiumInstance;
  }

  private verifyBinaryTokenWithKey(
    roomIdHex: string,
    writeTokenKeyHex: string | null,
    epoch: number,
    stateRoot: Uint8Array,
    candidate: Uint8Array,
  ): boolean {
    if (candidate.length !== 32 || isAllZero(candidate)) return false;
    if (writeTokenKeyHex === null) return true;
    const key = hexToBytes(writeTokenKeyHex);
    const input = concatBytes(
      this.binaryTokenDomain,
      utf8Encode(roomIdHex),
      new Uint8Array([0]),
      u64be(epoch),
      stateRoot,
    );
    const expected = hmacSha256Bytes(key, input);
    return constantTimeBytesEqual(expected, candidate);
  }

  private verifyBinaryToken(
    meta: PersistedRoomMeta,
    epoch: number,
    stateRoot: Uint8Array,
    candidate: Uint8Array,
  ): boolean {
    return this.verifyBinaryTokenWithKey(
      meta.roomIdHex,
      meta.writeTokenKeyHex,
      epoch,
      stateRoot,
      candidate,
    );
  }

  /**
   * Configure or initialize a blind room with parameterized Pactium policy
   * (`blind_commitment` + `hash_dag` + `t-of-n` quorum + `snapshotPolicy`)
   * and optional one-way epoch write-auth keys (ZERO decryption keys).
   *
   * Re-configuring an already-initialized room with an active `quorumPolicy`
   * requires a valid `pactium.v1.room-config` envelope signed by the existing
   * quorum (or explicit operator admin key recovery), preventing arbitrary
   * station bearers from hijacking room policy (`Carbon P0-1`).
   */
  async configure(input: BlindRoomConfigInput): Promise<BlindRoomInfo> {
    if (input.roomId.length !== ROOM_ID_BYTES) {
      throw new Error("roomId must be 32 bytes");
    }
    const roomIdHex = bytesToHex(input.roomId);
    const existing = await this.loadMeta();
    if (existing?.revoked) {
      throw new Error("room is revoked");
    }

    let signedEpoch = input.epoch;
    let signedWriteTokenKeyHex =
      input.writeTokenKey !== undefined ? bytesToHex(input.writeTokenKey) : undefined;
    let signedEpochAuthKeyHex =
      input.epochAuthKey !== undefined ? bytesToHex(input.epochAuthKey) : undefined;
    let signedQuorumPolicy = input.quorumPolicy;
    let signedStateRoot = input.stateRoot;
    let signedSnapshotPolicy = input.snapshotPolicy;
    let signedMaxPayloadBytes = input.maxPayloadBytes;
    let signedRequireEpochBlindToken = input.requireEpochBlindToken;
    let signedRequireQuorumOnEpochAdvance = input.requireQuorumOnEpochAdvance;
    let signedReplacePolicy = input.replacePolicy === true;

    if (existing !== null && existing.initialized) {
      const existingQuorum = existing.policy?.quorumPolicy ?? null;
      const hasActiveQuorum = existingQuorum !== null && existingQuorum.eligibleSigners.length > 0;
      if (hasActiveQuorum) {
        if (input.configEnvelope !== undefined) {
          const envBytes =
            input.configEnvelope instanceof Uint8Array
              ? input.configEnvelope
              : utf8Encode(JSON.stringify(input.configEnvelope));
          const verified = verifyWrappedOrFlatEnvelope(
            envBytes,
            existingQuorum,
            ENVELOPE_DOMAIN_ROOM_CONFIG,
          );
          if (!verified.ok) {
            throw new Error(`room reconfiguration unauthorized: ${verified.reason}`);
          }
          const core = verified.core;
          if (core["roomId"] !== roomIdHex) {
            throw new Error("room reconfiguration unauthorized: roomId mismatch");
          }
          if (core["prevEpoch"] !== existing.epoch) {
            throw new Error("room reconfiguration unauthorized: prevEpoch mismatch");
          }
          const nextEp = core["nextEpoch"];
          if (
            typeof nextEp !== "number" ||
            !Number.isInteger(nextEp) ||
            (nextEp !== existing.epoch && nextEp !== existing.epoch + 1)
          ) {
            throw new Error("room reconfiguration unauthorized: invalid nextEpoch");
          }
          if (input.epoch !== undefined && input.epoch !== nextEp) {
            throw new Error("room reconfiguration unauthorized: epoch disagrees with signed envelope");
          }
          // R2-CARBON-P0-2: On quorum-protected rooms (non-admin), derive ALL keys
          // and policy fields strictly from verified.core (or existing.*), NEVER
          // from unsigned HTTP input.* fields!
          if (input.isOperatorAdmin !== true) {
            signedEpoch = nextEp;
            signedWriteTokenKeyHex = undefined;
            signedEpochAuthKeyHex = undefined;
            signedQuorumPolicy = undefined;
            signedStateRoot = undefined;
            signedSnapshotPolicy = undefined;
            signedMaxPayloadBytes = undefined;
            signedRequireEpochBlindToken = undefined;
            signedRequireQuorumOnEpochAdvance = undefined;
            signedReplacePolicy = false;

            const hasMutationInCore =
              core["writeTokenKeyHex"] !== undefined ||
              core["epochAuthKeyHex"] !== undefined ||
              core["quorumPolicy"] !== undefined ||
              core["stateRootHex"] !== undefined ||
              core["snapshotPolicy"] !== undefined ||
              core["maxPayloadBytes"] !== undefined ||
              core["requireEpochBlindToken"] !== undefined ||
              core["requireQuorumOnEpochAdvance"] !== undefined ||
              core["replacePolicy"] === true;
            if (hasMutationInCore && nextEp !== existing.epoch + 1) {
              throw new Error(
                "room reconfiguration unauthorized: non-idempotent policy/key change requires nextEpoch = prevEpoch + 1",
              );
            }
            if (typeof core["writeTokenKeyHex"] === "string") {
              if (!HEX_64.test(core["writeTokenKeyHex"]) || isAllZero(hexToBytes(core["writeTokenKeyHex"]))) {
                throw new Error("room reconfiguration unauthorized: invalid signed writeTokenKeyHex");
              }
              if (input.writeTokenKey !== undefined && bytesToHex(input.writeTokenKey) !== core["writeTokenKeyHex"]) {
                throw new Error("room reconfiguration unauthorized: writeTokenKeyHex disagrees with signed envelope");
              }
              signedWriteTokenKeyHex = core["writeTokenKeyHex"];
            } else if (input.writeTokenKey !== undefined && bytesToHex(input.writeTokenKey) !== existing.writeTokenKeyHex) {
              throw new Error("room reconfiguration unauthorized: unsigned writeTokenKey override rejected");
            }
            if (typeof core["epochAuthKeyHex"] === "string") {
              if (!HEX_64.test(core["epochAuthKeyHex"]) || isAllZero(hexToBytes(core["epochAuthKeyHex"]))) {
                throw new Error("room reconfiguration unauthorized: invalid signed epochAuthKeyHex");
              }
              if (input.epochAuthKey !== undefined && bytesToHex(input.epochAuthKey) !== core["epochAuthKeyHex"]) {
                throw new Error("room reconfiguration unauthorized: epochAuthKeyHex disagrees with signed envelope");
              }
              signedEpochAuthKeyHex = core["epochAuthKeyHex"];
            } else if (input.epochAuthKey !== undefined && bytesToHex(input.epochAuthKey) !== existing.epochAuthKeyHex) {
              throw new Error("room reconfiguration unauthorized: unsigned epochAuthKey override rejected");
            }
            if (core["quorumPolicy"] !== undefined) {
              const parsedQuorum = normalizeQuorumPolicyFromEnvelope(core["quorumPolicy"]);
              if (parsedQuorum === null) {
                throw new Error("room reconfiguration unauthorized: invalid signed quorumPolicy");
              }
              signedQuorumPolicy = parsedQuorum;
            } else if (input.quorumPolicy !== undefined) {
              throw new Error("room reconfiguration unauthorized: unsigned quorumPolicy override rejected");
            }
            if (typeof core["stateRootHex"] === "string" && HEX_64.test(core["stateRootHex"])) {
              signedStateRoot = hexToBytes(core["stateRootHex"]);
            }
            if (typeof core["requireEpochBlindToken"] === "boolean") {
              signedRequireEpochBlindToken = core["requireEpochBlindToken"];
            } else if (
              input.requireEpochBlindToken !== undefined &&
              input.requireEpochBlindToken !== existing.policy?.blindCommitment?.requireEpochBlindToken
            ) {
              throw new Error("room reconfiguration unauthorized: unsigned requireEpochBlindToken override rejected");
            }
            if (typeof core["requireQuorumOnEpochAdvance"] === "boolean") {
              signedRequireQuorumOnEpochAdvance = core["requireQuorumOnEpochAdvance"];
            } else if (
              input.requireQuorumOnEpochAdvance !== undefined &&
              input.requireQuorumOnEpochAdvance !== existing.policy?.blindCommitment?.requireQuorumOnEpochAdvance
            ) {
              throw new Error("room reconfiguration unauthorized: unsigned requireQuorumOnEpochAdvance override rejected");
            }
            if (
              typeof core["maxPayloadBytes"] === "number" &&
              Number.isInteger(core["maxPayloadBytes"]) &&
              core["maxPayloadBytes"] > 0
            ) {
              signedMaxPayloadBytes = core["maxPayloadBytes"];
            } else if (
              input.maxPayloadBytes !== undefined &&
              input.maxPayloadBytes !== existing.policy?.blindCommitment?.maxPayloadBytes
            ) {
              throw new Error("room reconfiguration unauthorized: unsigned maxPayloadBytes override rejected");
            }
            if (core["snapshotPolicy"] && typeof core["snapshotPolicy"] === "object" && !Array.isArray(core["snapshotPolicy"])) {
              signedSnapshotPolicy = core["snapshotPolicy"] as Partial<SnapshotPolicyConfig>;
            } else if (input.snapshotPolicy !== undefined) {
              throw new Error("room reconfiguration unauthorized: unsigned snapshotPolicy override rejected");
            }
            if (core["replacePolicy"] === true) {
              signedReplacePolicy = true;
            } else if (input.replacePolicy === true) {
              throw new Error("room reconfiguration unauthorized: unsigned replacePolicy override rejected");
            }
          } else {
            signedEpoch = nextEp;
            if (typeof core["writeTokenKeyHex"] === "string") {
              if (!HEX_64.test(core["writeTokenKeyHex"]) || isAllZero(hexToBytes(core["writeTokenKeyHex"]))) {
                throw new Error("room reconfiguration unauthorized: invalid signed writeTokenKeyHex");
              }
              if (signedWriteTokenKeyHex !== undefined && signedWriteTokenKeyHex !== core["writeTokenKeyHex"]) {
                throw new Error("room reconfiguration unauthorized: writeTokenKeyHex disagrees with signed envelope");
              }
              signedWriteTokenKeyHex = core["writeTokenKeyHex"];
            }
            if (typeof core["epochAuthKeyHex"] === "string" && HEX_64.test(core["epochAuthKeyHex"])) {
              signedEpochAuthKeyHex = core["epochAuthKeyHex"];
            }
            if (core["quorumPolicy"] !== undefined) {
              const parsedQuorum = normalizeQuorumPolicyFromEnvelope(core["quorumPolicy"]);
              if (parsedQuorum === null) {
                throw new Error("room reconfiguration unauthorized: invalid signed quorumPolicy");
              }
              signedQuorumPolicy = parsedQuorum;
            }
            if (typeof core["stateRootHex"] === "string" && HEX_64.test(core["stateRootHex"])) {
              signedStateRoot = hexToBytes(core["stateRootHex"]);
            }
          }
        } else if (input.isOperatorAdmin !== true) {
          throw new Error(
            "room reconfiguration unauthorized: quorum-signed pactium.v1.room-config envelope required",
          );
        }
      } else if (
        existing.ownerMailboxIdHex &&
        input.callerMailboxIdHex &&
        existing.ownerMailboxIdHex !== input.callerMailboxIdHex &&
        input.isOperatorAdmin !== true
      ) {
        throw new Error("room reconfiguration unauthorized: bearer does not own room");
      }
    }

    const stateRoot =
      signedStateRoot ?? (existing ? hexToBytes(existing.stateRootHex) : ZERO_ROOT_32);
    if (stateRoot.length !== 32) throw new Error("stateRoot must be 32 bytes");
    const policy = defaultPolicy(
      roomIdHex,
      {
        ...(signedQuorumPolicy !== undefined ? { quorumPolicy: signedQuorumPolicy } : {}),
        ...(signedSnapshotPolicy !== undefined ? { snapshotPolicy: signedSnapshotPolicy } : {}),
        ...(signedMaxPayloadBytes !== undefined ? { maxPayloadBytes: signedMaxPayloadBytes } : {}),
        ...(signedRequireEpochBlindToken !== undefined
          ? { requireEpochBlindToken: signedRequireEpochBlindToken }
          : {}),
        ...(signedRequireQuorumOnEpochAdvance !== undefined
          ? { requireQuorumOnEpochAdvance: signedRequireQuorumOnEpochAdvance }
          : {}),
        ...(signedEpochAuthKeyHex !== undefined ? { epochAuthKey: hexToBytes(signedEpochAuthKeyHex) } : {}),
      },
      signedReplacePolicy ? undefined : (existing?.policy ?? undefined),
    );
    const nextEpoch = signedEpoch ?? existing?.epoch ?? 0;
    const nextWriteTokenKeyHex =
      signedWriteTokenKeyHex !== undefined
        ? signedWriteTokenKeyHex
        : (existing?.writeTokenKeyHex ?? null);
    const nextHistoricalWriteTokenKeys =
      existing !== null &&
      nextEpoch > existing.epoch &&
      existing.writeTokenKeyHex !== null &&
      nextWriteTokenKeyHex !== existing.writeTokenKeyHex
        ? retainHistoricalWriteTokenKey(
            existing.historicalWriteTokenKeys,
            existing.epoch,
            existing.writeTokenKeyHex,
          )
        : existing?.historicalWriteTokenKeys;
    const nextMeta: PersistedRoomMeta = {
      roomIdHex,
      initialized: true,
      revoked: false,
      epoch: nextEpoch,
      stateRootHex: bytesToHex(stateRoot),
      nextSeq: existing?.nextSeq ?? 1,
      ...(existing?.firstSeq !== undefined ? { firstSeq: existing.firstSeq } : {}),
      ...(existing?.eventCount !== undefined ? { eventCount: existing.eventCount } : {}),
      headHashesHex: existing?.headHashesHex ?? [],
      writeTokenKeyHex: nextWriteTokenKeyHex,
      ...(nextHistoricalWriteTokenKeys !== undefined
        ? { historicalWriteTokenKeys: nextHistoricalWriteTokenKeys }
        : {}),
      epochAuthKeyHex:
        signedEpochAuthKeyHex !== undefined
          ? signedEpochAuthKeyHex
          : (existing?.epochAuthKeyHex ?? null),
      ownerMailboxIdHex: existing?.ownerMailboxIdHex ?? input.callerMailboxIdHex ?? null,
      policy,
      trackedBlobBytes: existing?.trackedBlobBytes ?? 0,
    };
    await this.saveMeta(nextMeta);
    this.pactiumInstance = createBlindRoomPactiumTracker({ storage: this.storage, policy });
    this.pactiumPolicyId = policy.policyId;
    return this.info();
  }

  /**
   * Atomically advances the room from `epoch` to `epoch + 1` using a
   * `prevEpoch` quorum-signed `pactium.v1.epoch-transition` envelope,
   * rotating `writeTokenKeyHex` and `quorumPolicy.eligibleSigners` so
   * revoked members lose trust immediately and rotated peers never deadlock
   * `ROOM_HELLO` (`Carbon P0-2`).
   */
  async advanceEpoch(input: {
    envelope: unknown;
    nextWriteTokenKeyHex?: string;
    prevEpoch?: number;
    nextEpoch?: number;
    payloadCid?: string;
    keyBundleCid?: string;
    epochAuthKeyHex?: string;
  }): Promise<
    | { ok: true; info: BlindRoomInfo; transition: EpochTransitionRecord }
    | { ok: false; failure: BlindRoomFailureClass; reason: string }
  > {
    const meta = await this.loadMeta();
    if (meta === null || !meta.initialized || meta.revoked) {
      return { ok: false, failure: "invalid-request", reason: "room unavailable" };
    }
    const envBytes =
      input.envelope instanceof Uint8Array
        ? input.envelope
        : utf8Encode(JSON.stringify(input.envelope));
    const parsedEnvelope =
      input.envelope instanceof Uint8Array
        ? parseStrictCanonicalJson(utf8Decode(input.envelope))
        : input.envelope;
    // R4-P0-01: Reject raw write-token keys anywhere in wrapper or core BEFORE
    // checking idempotent retry shortcut or persisting transition records.
    if (hasForbiddenPublicEnvelopeKey(parsedEnvelope)) {
      return {
        ok: false,
        failure: "invalid-proof",
        reason: "epoch transition envelope must commit nextWriteTokenKeyHash, never raw key hex",
      };
    }
    const sigKeyErr = validateSignatureEntryKeys(parsedEnvelope);
    if (sigKeyErr !== null) {
      return {
        ok: false,
        failure: "invalid-proof",
        reason: sigKeyErr,
      };
    }
    const publicEnvelope = sanitizePublicEnvelope(parsedEnvelope);
    if (
      parsedEnvelope !== null &&
      typeof parsedEnvelope === "object" &&
      !Array.isArray(parsedEnvelope) &&
      "core" in (parsedEnvelope as Record<string, unknown>) &&
      Object.keys(parsedEnvelope as Record<string, unknown>).some(
        (k) => k !== "v" && k !== "cryptoSuite" && k !== "domain" && k !== "core" && k !== "signatures",
      )
    ) {
      return {
        ok: false,
        failure: "invalid-proof",
        reason: "epoch transition wrapped envelope contains unexpected outer wrapper fields",
      };
    }
    const isIdempotentRetryCandidate =
      meta.epoch > 0 &&
      publicEnvelope !== null &&
      typeof publicEnvelope === "object" &&
      !Array.isArray(publicEnvelope);
    // P0-02: Allow idempotent retry when meta.epoch already equals nextEpoch
    // and the exact recorded envelope matches — verify ALL override fields
    // match the committed transition BEFORE taking the retry shortcut.
    if (isIdempotentRetryCandidate) {
      const existingTx = (await this.storage.getProtocolObject(
        SCOPE,
        `${EPOCH_TX_PREFIX}${padSeq(meta.epoch)}`,
        null,
      )) as EpochTransitionRecord | null;
      if (existingTx !== null) {
        const sanitizedExisting = sanitizeEpochTransitionRecord(existingTx);
        try {
          if (canonicalString(sanitizedExisting.envelope) === canonicalString(publicEnvelope)) {
            if (
              input.prevEpoch !== undefined &&
              input.prevEpoch !== sanitizedExisting.prevEpoch
            ) {
              return {
                ok: false,
                failure: "epoch-mismatch",
                reason: "prevEpoch disagrees with committed epoch transition",
              };
            }
            if (
              input.nextEpoch !== undefined &&
              input.nextEpoch !== sanitizedExisting.nextEpoch
            ) {
              return {
                ok: false,
                failure: "epoch-mismatch",
                reason: "nextEpoch disagrees with committed epoch transition",
              };
            }
            if (
              input.nextWriteTokenKeyHex !== undefined &&
              input.nextWriteTokenKeyHex !== meta.writeTokenKeyHex
            ) {
              return {
                ok: false,
                failure: "invalid-proof",
                reason: "nextWriteTokenKeyHex disagrees with committed epoch",
              };
            }
            if (input.payloadCid !== undefined) {
              const norm = normalizeCidString(input.payloadCid);
              if (norm === null || norm !== sanitizedExisting.payloadCid) {
                return {
                  ok: false,
                  failure: "invalid-proof",
                  reason: "payloadCid disagrees with committed epoch transition",
                };
              }
            }
            if (input.keyBundleCid !== undefined) {
              const norm = normalizeCidString(input.keyBundleCid);
              if (norm === null || norm !== sanitizedExisting.keyBundleCid) {
                return {
                  ok: false,
                  failure: "invalid-proof",
                  reason: "keyBundleCid disagrees with committed epoch transition",
                };
              }
            }
            if (
              input.epochAuthKeyHex !== undefined &&
              input.epochAuthKeyHex !== meta.epochAuthKeyHex
            ) {
              return {
                ok: false,
                failure: "invalid-proof",
                reason: "epochAuthKeyHex disagrees with committed epoch transition",
              };
            }
            return { ok: true, info: await this.info(), transition: sanitizedExisting };
          }
        } catch {
          // Fall through to full verification.
        }
      }
    }

    const verified = verifyWrappedOrFlatEnvelope(
      envBytes,
      meta.policy?.quorumPolicy ?? null,
      ENVELOPE_DOMAIN_EPOCH_TRANSITION,
    );
    if (!verified.ok) {
      return { ok: false, failure: "invalid-proof", reason: verified.reason };
    }
    const core = verified.core;
    if (core["roomId"] !== meta.roomIdHex) {
      return { ok: false, failure: "invalid-proof", reason: "epoch transition roomId mismatch" };
    }
    if (core["prevEpoch"] !== meta.epoch || core["nextEpoch"] !== meta.epoch + 1) {
      return {
        ok: false,
        failure: "epoch-mismatch",
        reason: `epoch transition must advance strictly from ${meta.epoch} to ${meta.epoch + 1}`,
      };
    }
    if (input.prevEpoch !== undefined && input.prevEpoch !== core["prevEpoch"]) {
      return { ok: false, failure: "epoch-mismatch", reason: "prevEpoch disagrees with signed envelope" };
    }
    if (input.nextEpoch !== undefined && input.nextEpoch !== core["nextEpoch"]) {
      return { ok: false, failure: "epoch-mismatch", reason: "nextEpoch disagrees with signed envelope" };
    }
    // P0-01: Public epoch-transition envelopes MUST commit `nextWriteTokenKeyHash`
    // (sha256:<64-hex>), NEVER raw `nextWriteTokenKeyHex` / `writeTokenKeyHex` / `epochAuthKeyHex`!
    if (
      "nextWriteTokenKeyHex" in core ||
      "writeTokenKeyHex" in core ||
      "nextEpochAuthKeyHex" in core ||
      "epochAuthKeyHex" in core
    ) {
      return {
        ok: false,
        failure: "invalid-proof",
        reason: "epoch transition envelope must never carry raw write-token or epoch auth keys",
      };
    }
    const replayCheck = await this.checkAndRecordReplayNonce(verified.domain, core);
    if (!replayCheck.ok) {
      return { ok: false, failure: "invalid-proof", reason: replayCheck.reason };
    }
    const rawHash = typeof core["nextWriteTokenKeyHash"] === "string" ? core["nextWriteTokenKeyHash"] : null;
    const hashMatch = rawHash !== null ? SHA256_PREF_RE.exec(rawHash) : null;
    if (hashMatch === null || hashMatch[1] === ZERO_KEY_SHA256_HEX) {
      return {
        ok: false,
        failure: "invalid-proof",
        reason: "epoch transition requires valid non-zero nextWriteTokenKeyHash",
      };
    }
    const rawNextWtk = typeof input.nextWriteTokenKeyHex === "string" ? input.nextWriteTokenKeyHex : null;
    if (rawNextWtk === null || !HEX_64.test(rawNextWtk) || isAllZero(hexToBytes(rawNextWtk))) {
      return {
        ok: false,
        failure: "invalid-request",
        reason: "private nextWriteTokenKeyHex field required outside signed envelope",
      };
    }
    const computedHashHex = bytesToHex(sha256Bytes(hexToBytes(rawNextWtk)));
    if (computedHashHex !== hashMatch[1]) {
      return {
        ok: false,
        failure: "invalid-proof",
        reason: "private nextWriteTokenKeyHex hash disagrees with signed nextWriteTokenKeyHash",
      };
    }
    // P0-02: Require payloadCid / keyBundleCid / epochAuthKeyHex to be bound inside
    // verified.core — NO unsigned HTTP body fallbacks!
    let normalizedPayloadCid: string | undefined;
    if (core["payloadCid"] !== undefined) {
      if (typeof core["payloadCid"] !== "string") {
        return { ok: false, failure: "invalid-proof", reason: "invalid payloadCid in epoch transition envelope" };
      }
      const c = normalizeCidString(core["payloadCid"]);
      if (c === null) {
        return { ok: false, failure: "invalid-proof", reason: "malformed payloadCid in epoch transition envelope" };
      }
      normalizedPayloadCid = c;
    }
    if (input.payloadCid !== undefined) {
      const c = normalizeCidString(input.payloadCid);
      if (c === null) {
        return { ok: false, failure: "invalid-request", reason: "malformed payloadCid" };
      }
      if (normalizedPayloadCid === undefined || c !== normalizedPayloadCid) {
        return { ok: false, failure: "invalid-proof", reason: "unsigned payloadCid disagrees with signed envelope" };
      }
    }
    let normalizedKeyBundleCid: string | undefined;
    if (core["keyBundleCid"] !== undefined) {
      if (typeof core["keyBundleCid"] !== "string") {
        return { ok: false, failure: "invalid-proof", reason: "invalid keyBundleCid in epoch transition envelope" };
      }
      const c = normalizeCidString(core["keyBundleCid"]);
      if (c === null) {
        return { ok: false, failure: "invalid-proof", reason: "malformed keyBundleCid in epoch transition envelope" };
      }
      normalizedKeyBundleCid = c;
    }
    if (input.keyBundleCid !== undefined) {
      const c = normalizeCidString(input.keyBundleCid);
      if (c === null) {
        return { ok: false, failure: "invalid-request", reason: "malformed keyBundleCid" };
      }
      if (normalizedKeyBundleCid === undefined || c !== normalizedKeyBundleCid) {
        return { ok: false, failure: "invalid-proof", reason: "unsigned keyBundleCid disagrees with signed envelope" };
      }
    }
    let nextPolicy = meta.policy;
    const rawNextQuorum = core["nextQuorumPolicy"] ?? core["quorumPolicy"];
    if (rawNextQuorum !== undefined) {
      const normalized = normalizeQuorumPolicyFromEnvelope(rawNextQuorum);
      if (normalized === null) {
        return {
          ok: false,
          failure: "invalid-proof",
          reason: "invalid nextQuorumPolicy in epoch transition envelope",
        };
      }
      nextPolicy = defaultPolicy(meta.roomIdHex, { quorumPolicy: normalized }, meta.policy ?? undefined);
    }
    let nextEpochAuthKeyHex = meta.epochAuthKeyHex;
    const rawSignedEak =
      typeof core["nextEpochAuthKeyHex"] === "string"
        ? core["nextEpochAuthKeyHex"]
        : typeof core["epochAuthKeyHex"] === "string"
          ? core["epochAuthKeyHex"]
          : undefined;
    if (rawSignedEak !== undefined) {
      if (!HEX_64.test(rawSignedEak)) {
        return { ok: false, failure: "invalid-proof", reason: "invalid epochAuthKeyHex in signed envelope" };
      }
      if (input.epochAuthKeyHex !== undefined && input.epochAuthKeyHex !== rawSignedEak) {
        return { ok: false, failure: "invalid-proof", reason: "epochAuthKeyHex disagrees with signed envelope" };
      }
      nextEpochAuthKeyHex = rawSignedEak;
    } else if (input.epochAuthKeyHex !== undefined && input.epochAuthKeyHex !== meta.epochAuthKeyHex) {
      return { ok: false, failure: "invalid-proof", reason: "unsigned epochAuthKeyHex override rejected" };
    }

    const nextEpoch = meta.epoch + 1;
    const nextHistoricalWriteTokenKeys = retainHistoricalWriteTokenKey(
      meta.historicalWriteTokenKeys,
      meta.epoch,
      meta.writeTokenKeyHex,
    );
    const transition: EpochTransitionRecord = {
      prevEpoch: meta.epoch,
      nextEpoch,
      ...(normalizedPayloadCid !== undefined ? { payloadCid: normalizedPayloadCid } : {}),
      ...(normalizedKeyBundleCid !== undefined ? { keyBundleCid: normalizedKeyBundleCid } : {}),
      verifiedKeyIds: verified.verifiedKeyIds,
      envelope: publicEnvelope,
    };
    await this.storage.putProtocolObject(
      SCOPE,
      `${EPOCH_TX_PREFIX}${padSeq(nextEpoch)}`,
      transition,
    );
    this.meter?.rowsWritten("epoch", 1);

    const updatedMeta: PersistedRoomMeta = {
      ...meta,
      epoch: nextEpoch,
      writeTokenKeyHex: rawNextWtk,
      historicalWriteTokenKeys: nextHistoricalWriteTokenKeys,
      epochAuthKeyHex: nextEpochAuthKeyHex,
      policy: nextPolicy,
    };
    await this.saveMeta(updatedMeta);
    if (nextPolicy !== null) {
      this.pactiumInstance = createBlindRoomPactiumTracker({ storage: this.storage, policy: nextPolicy });
      this.pactiumPolicyId = nextPolicy.policyId;
    }
    return { ok: true, info: await this.info(), transition };
  }

  /**
   * Admit a client's binary `HELLO` on this room. NEVER overwrites or
   * downgrades an already-configured room; when a `writeTokenKey` is
   * configured, strictly verifies epoch and HMAC-SHA256. Surviving peers
   * still at a retained prior epoch are admitted `readOnly` so they can
   * sync the `EpochKeyBundle` without `1008` lockout (`R2-CARBON-P0-1`).
   */
  async admitHello(input: {
    roomId: Uint8Array;
    epoch: number;
    stateRoot: Uint8Array;
    blindToken: Uint8Array;
    callerMailboxIdHex?: string;
  }): Promise<
    | { ok: true; epoch: number; headHashes: Uint8Array[]; stateRoot: Uint8Array; readOnly?: boolean }
    | { ok: false; failure: BlindRoomFailureClass; reason: string }
  > {
    if (input.roomId.length !== ROOM_ID_BYTES || input.stateRoot.length !== 32 || input.blindToken.length !== 32) {
      return { ok: false, failure: "invalid-request", reason: "invalid field sizes" };
    }
    if (isAllZero(input.blindToken)) {
      return { ok: false, failure: "invalid-blind-token", reason: "blind token cannot be zero" };
    }
    const roomIdHex = bytesToHex(input.roomId);
    let meta = await this.loadMeta();
    if (meta?.revoked) {
      return { ok: false, failure: "invalid-request", reason: "room revoked" };
    }
    let readOnly = false;
    if (meta === null) {
      const policy = defaultPolicy(roomIdHex);
      meta = {
        roomIdHex,
        initialized: true,
        revoked: false,
        epoch: input.epoch,
        stateRootHex: bytesToHex(input.stateRoot),
        nextSeq: 1,
        headHashesHex: [],
        writeTokenKeyHex: null,
        epochAuthKeyHex: null,
        ownerMailboxIdHex: input.callerMailboxIdHex ?? null,
        policy,
        trackedBlobBytes: 0,
      };
      await this.saveMeta(meta);
    } else {
      if (meta.roomIdHex !== roomIdHex) {
        return { ok: false, failure: "invalid-request", reason: "room id mismatch" };
      }
      if (meta.writeTokenKeyHex !== null && input.epoch !== meta.epoch) {
        if (input.epoch > meta.epoch) {
          return {
            ok: false,
            failure: "epoch-mismatch",
            reason: `hello epoch ${input.epoch} > configured epoch ${meta.epoch}`,
          };
        }
        const historicalKey = meta.historicalWriteTokenKeys?.[String(input.epoch)] ?? null;
        if (historicalKey === null) {
          return {
            ok: false,
            failure: "epoch-mismatch",
            reason: `hello epoch ${input.epoch} != configured epoch ${meta.epoch} (no retained historical key)`,
          };
        }
        if (
          !this.verifyBinaryTokenWithKey(
            meta.roomIdHex,
            historicalKey,
            input.epoch,
            input.stateRoot,
            input.blindToken,
          )
        ) {
          return {
            ok: false,
            failure: "invalid-blind-token",
            reason: "historical blind write token verification failed",
          };
        }
        readOnly = true;
      } else if (!this.verifyBinaryToken(meta, input.epoch, input.stateRoot, input.blindToken)) {
        return { ok: false, failure: "invalid-blind-token", reason: "blind write token verification failed" };
      }
    }
    return {
      ok: true,
      epoch: meta.epoch,
      headHashes: meta.headHashesHex.map(hexToBytes),
      stateRoot: hexToBytes(meta.stateRootHex),
      ...(readOnly ? { readOnly: true } : {}),
    };
  }

  /**
   * Append one opaque encrypted room event through the binary Hash-DAG lane.
   * Verifies epoch, blind write token, parent linkage (including durable
   * snapshot anchors), claim-bound ML-DSA-87 quorum envelopes, capacity, and
   * stores encrypted bytes opaquely in `PactiumStoragePort`.
   */
  async appendBinaryEvent(input: {
    epoch: number;
    blindToken: Uint8Array;
    parentHashes: readonly Uint8Array[];
    payloadCid: Uint8Array;
    encryptedEvent: Uint8Array;
    pactiumEnvelopeJson?: Uint8Array;
  }): Promise<BinaryAppendOutcome> {
    if (
      input.blindToken.length !== 32 ||
      input.payloadCid.length !== 32 ||
      input.parentHashes.length > MAX_ROOM_PARENTS ||
      input.encryptedEvent.length === 0
    ) {
      return { ok: false, failure: "invalid-request", reason: "invalid append frame fields" };
    }
    if (input.encryptedEvent.length > MAX_ROOM_EVENT_BYTES) {
      return { ok: false, failure: "payload-too-large", reason: "encrypted event exceeds 524288 bytes" };
    }
    const meta = await this.loadMeta();
    if (meta === null || !meta.initialized || meta.revoked) {
      return { ok: false, failure: "invalid-request", reason: "room unavailable" };
    }

    const currentStateRoot = hexToBytes(meta.stateRootHex);
    const epochAdvanced = input.epoch > meta.epoch;
    if (input.epoch < meta.epoch) {
      return { ok: false, failure: "epoch-mismatch", reason: `epoch ${input.epoch} < current ${meta.epoch}` };
    }
    if (epochAdvanced && input.epoch !== meta.epoch + 1) {
      return {
        ok: false,
        failure: "epoch-mismatch",
        reason: `epoch advance must be strictly monotonic (${meta.epoch} -> ${meta.epoch + 1})`,
      };
    }

    const payloadCidHex = bytesToHex(input.payloadCid);
    const incomingSortedParents = [...new Set(input.parentHashes.map(bytesToHex))].sort();

    let nextWriteTokenKeyHex = meta.writeTokenKeyHex;
    let nextEpochAuthKeyHex = meta.epochAuthKeyHex;
    let nextPolicy = meta.policy;

    if (epochAdvanced) {
      const requireQuorum =
        (meta.policy?.blindCommitment?.requireQuorumOnEpochAdvance ?? true) ||
        (meta.policy?.quorumPolicy?.eligibleSigners.length ?? 0) > 0 ||
        meta.writeTokenKeyHex !== null;
      if (requireQuorum && input.pactiumEnvelopeJson === undefined) {
        return {
          ok: false,
          failure: "invalid-proof",
          reason: "epoch advance requires pactium.v1.epoch-transition quorum envelope",
        };
      }
      if (input.pactiumEnvelopeJson !== undefined) {
        const verified = verifyWrappedOrFlatEnvelope(
          input.pactiumEnvelopeJson,
          meta.policy?.quorumPolicy ?? null,
          ENVELOPE_DOMAIN_EPOCH_TRANSITION,
        );
        if (!verified.ok) {
          return { ok: false, failure: "invalid-proof", reason: verified.reason };
        }
        const core = verified.core;
        if (core["roomId"] !== meta.roomIdHex) {
          return { ok: false, failure: "invalid-proof", reason: "epoch transition roomId mismatch" };
        }
        if (core["prevEpoch"] !== meta.epoch || core["nextEpoch"] !== input.epoch) {
          return { ok: false, failure: "invalid-proof", reason: "epoch transition prevEpoch/nextEpoch mismatch" };
        }
        if (core["payloadCid"] !== undefined) {
          const expectedCid = String(core["payloadCid"]).replace(/^cid:sha256:/, "");
          if (expectedCid !== payloadCidHex) {
            return { ok: false, failure: "invalid-proof", reason: "epoch transition payloadCid mismatch" };
          }
        }
        if (Array.isArray(core["parentHashes"])) {
          const coreParents = core["parentHashes"]
            .map((h) => String(h).replace(/^sha256:/, ""))
            .sort();
          if (!sameSortedStrings(coreParents, incomingSortedParents)) {
            return { ok: false, failure: "invalid-proof", reason: "epoch transition parentHashes mismatch" };
          }
        }
        if (
          "nextWriteTokenKeyHex" in core ||
          "writeTokenKeyHex" in core ||
          "nextEpochAuthKeyHex" in core ||
          "epochAuthKeyHex" in core
        ) {
          return {
            ok: false,
            failure: "invalid-proof",
            reason: "epoch transition envelope must never carry raw write-token or epoch auth keys",
          };
        }
        const replayCheck = await this.checkAndRecordReplayNonce(verified.domain, core);
        if (!replayCheck.ok) {
          return { ok: false, failure: "invalid-proof", reason: replayCheck.reason };
        }
        if (core["nextWriteTokenKeyHash"] !== undefined) {
          return {
            ok: false,
            failure: "epoch-mismatch",
            reason: "advance epoch via POST /v1/rooms/:id/epochs before appending rotated events",
          };
        }
        if (meta.writeTokenKeyHex !== null) {
          return {
            ok: false,
            failure: "invalid-proof",
            reason: "epoch transition must commit nextWriteTokenKeyHash via POST /v1/rooms/:id/epochs",
          };
        }
        const rawNextEak =
          typeof core["nextEpochAuthKeyHex"] === "string"
            ? core["nextEpochAuthKeyHex"]
            : typeof core["epochAuthKeyHex"] === "string"
              ? core["epochAuthKeyHex"]
              : null;
        if (rawNextEak !== null && HEX_64.test(rawNextEak)) {
          nextEpochAuthKeyHex = rawNextEak;
        }
        const rawNextQuorum = core["nextQuorumPolicy"] ?? core["quorumPolicy"];
        if (rawNextQuorum !== undefined) {
          const normalized = normalizeQuorumPolicyFromEnvelope(rawNextQuorum);
          if (normalized === null) {
            return { ok: false, failure: "invalid-proof", reason: "invalid rotated nextQuorumPolicy" };
          }
          nextPolicy = defaultPolicy(
            meta.roomIdHex,
            { quorumPolicy: normalized },
            meta.policy ?? undefined,
          );
        }
      }

      // Accept blind token derived from either prevEpoch writeTokenKey or the
      // quorum-authorized nextWriteTokenKey for the transition frame.
      const prevTokenOk = this.verifyBinaryTokenWithKey(
        meta.roomIdHex,
        meta.writeTokenKeyHex,
        meta.epoch,
        currentStateRoot,
        input.blindToken,
      );
      const nextTokenOk = this.verifyBinaryTokenWithKey(
        meta.roomIdHex,
        nextWriteTokenKeyHex,
        input.epoch,
        currentStateRoot,
        input.blindToken,
      );
      if (!prevTokenOk && !nextTokenOk) {
        return { ok: false, failure: "invalid-blind-token", reason: "invalid epoch transition blind write token" };
      }
    } else {
      if (!this.verifyBinaryToken(meta, input.epoch, currentStateRoot, input.blindToken)) {
        return { ok: false, failure: "invalid-blind-token", reason: "invalid epoch blind write token" };
      }
      if (input.pactiumEnvelopeJson !== undefined) {
        const verified = verifyWrappedOrFlatEnvelope(
          input.pactiumEnvelopeJson,
          meta.policy?.quorumPolicy ?? null,
          [ENVELOPE_DOMAINS.blindCommit, ENVELOPE_DOMAINS.envelope],
        );
        if (!verified.ok) {
          return { ok: false, failure: "invalid-proof", reason: verified.reason };
        }
        if (verified.core["roomId"] !== undefined && verified.core["roomId"] !== meta.roomIdHex) {
          return { ok: false, failure: "invalid-proof", reason: "envelope roomId mismatch" };
        }
        if (verified.core["epoch"] !== undefined && verified.core["epoch"] !== input.epoch) {
          return { ok: false, failure: "invalid-proof", reason: "envelope epoch mismatch" };
        }
        if (verified.core["payloadCid"] !== undefined) {
          const expectedCid = String(verified.core["payloadCid"]).replace(/^cid:sha256:/, "");
          if (expectedCid !== payloadCidHex) {
            return { ok: false, failure: "invalid-proof", reason: "envelope payloadCid mismatch" };
          }
        }
      }
    }

    // Verify causal Hash-DAG parent linkage via O(1) indexed hash & anchor lookup.
    const parentSet = new Set<string>();
    const currentEventCount = meta.eventCount ?? (meta.nextSeq > 1 ? 1 : 0);
    const hasExistingEvents = currentEventCount > 0 || meta.headHashesHex.length > 0;
    if (hasExistingEvents && input.parentHashes.length === 0) {
      return {
        ok: false,
        failure: "fork-or-parent-conflict",
        reason: "non-genesis event must reference existing parent hashes",
      };
    }
    for (const parent of input.parentHashes) {
      if (parent.length !== 32) {
        return { ok: false, failure: "invalid-request", reason: "parent hash must be 32 bytes" };
      }
      const hex = bytesToHex(parent);
      if (parentSet.has(hex)) {
        return { ok: false, failure: "fork-or-parent-conflict", reason: "duplicate parent hash" };
      }
      parentSet.add(hex);
      const existsInHeads = meta.headHashesHex.includes(hex);
      if (!existsInHeads) {
        const existsInEvents = (await this.getEventIndexByHash(hex)) !== null;
        const existsInAnchors = existsInEvents || (await this.hasAnchor(hex));
        if (!existsInAnchors) {
          return {
            ok: false,
            failure: "fork-or-parent-conflict",
            reason: `missing parent ${hex}`,
          };
        }
      }
    }

    const addedBytes = input.encryptedEvent.length + (input.pactiumEnvelopeJson?.length ?? 0);
    if (!this.checkCapacity(meta, addedBytes)) {
      return { ok: false, failure: "payload-too-large", reason: "room capacity exceeded" };
    }

    const deliverySequence = meta.nextSeq;
    const eventHash = computeBinaryDagEventHash(
      input.epoch,
      deliverySequence,
      input.parentHashes,
      input.payloadCid,
    );
    const eventHashHex = bytesToHex(eventHash);

    const blobRecord = await this.storage.putBlock(input.encryptedEvent, {
      kind: "blind-room-event",
    });
    const blobCid = String(blobRecord["cid"]);
    let envelopeBlobCid: string | undefined;
    if (input.pactiumEnvelopeJson !== undefined) {
      const envRec = await this.storage.putBlock(input.pactiumEnvelopeJson, {
        kind: "blind-room-envelope",
      });
      envelopeBlobCid = String(envRec["cid"]);
    }

    const updatedHeads = meta.headHashesHex.filter((h) => !parentSet.has(h));
    if (!updatedHeads.includes(eventHashHex)) updatedHeads.push(eventHashHex);
    updatedHeads.sort();

    const sortedParentHex = [...parentSet].sort();
    const eventIndex: PersistedEventIndex = {
      deliverySequence,
      eventHashHex,
      epoch: input.epoch,
      parentHashesHex: sortedParentHex,
      payloadCidHex: bytesToHex(input.payloadCid),
      blobCid,
      blobByteLength: input.encryptedEvent.length,
      stateRootHex: meta.stateRootHex,
      coversAllPrior: updatedHeads.length === 1,
      ...(envelopeBlobCid !== undefined
        ? { envelopeBlobCid, envelopeByteLength: input.pactiumEnvelopeJson?.length ?? 0 }
        : {}),
    };
    await this.storage.putProtocolObject(SCOPE, `${EVENT_PREFIX}${eventHashHex}`, eventIndex);
    await this.storage.putProtocolObject(SEQ_SCOPE, padSeq(deliverySequence), eventHashHex);
    this.meter?.rowsWritten("submit", 2);

    const priorCount = meta.eventCount ?? (meta.nextSeq > 1 ? (await this.listEventKeys()).length - 1 : 0);
    const nextFirstSeq = priorCount === 0 ? deliverySequence : (meta.firstSeq ?? 1);
    const nextHistoricalWriteTokenKeys =
      epochAdvanced && meta.writeTokenKeyHex !== null && nextWriteTokenKeyHex !== meta.writeTokenKeyHex
        ? retainHistoricalWriteTokenKey(
            meta.historicalWriteTokenKeys,
            meta.epoch,
            meta.writeTokenKeyHex,
          )
        : meta.historicalWriteTokenKeys;
    const updatedMeta: PersistedRoomMeta = {
      ...meta,
      epoch: input.epoch,
      nextSeq: deliverySequence + 1,
      firstSeq: nextFirstSeq,
      eventCount: Math.max(0, priorCount) + 1,
      headHashesHex: updatedHeads,
      writeTokenKeyHex: nextWriteTokenKeyHex,
      ...(nextHistoricalWriteTokenKeys !== undefined
        ? { historicalWriteTokenKeys: nextHistoricalWriteTokenKeys }
        : {}),
      epochAuthKeyHex: nextEpochAuthKeyHex,
      policy: nextPolicy,
      trackedBlobBytes: meta.trackedBlobBytes + addedBytes,
    };
    await this.saveMeta(updatedMeta);
    if (nextPolicy !== null && nextPolicy !== meta.policy) {
      this.pactiumInstance = createBlindRoomPactiumTracker({ storage: this.storage, policy: nextPolicy });
      this.pactiumPolicyId = nextPolicy.policyId;
    }

    return {
      ok: true,
      event: {
        deliverySequence,
        eventHash,
        epoch: input.epoch,
        parentHashes: sortedParentHex.map(hexToBytes),
        payloadCid: input.payloadCid.slice(),
        encryptedEvent: input.encryptedEvent.slice(),
        stateRoot: currentStateRoot,
        ...(input.pactiumEnvelopeJson !== undefined
          ? { pactiumEnvelopeJson: input.pactiumEnvelopeJson.slice() }
          : {}),
      },
      heads: updatedHeads.map(hexToBytes),
      stateRoot: currentStateRoot,
    };
  }

  /**
   * Commit a compacted encrypted snapshot through the binary room lane.
   * Verifies `(prevStateRoot, deltaMerkleRoot, nextStateRoot)` consistency
   * proof (either binary `SnapshotConsistencyProof` or Pactium `SnapshotProof`)
   * and ML-DSA-87 quorum signatures before updating state root or pruning deltas.
   */
  async commitBinarySnapshot(input: {
    epoch: number;
    blindToken: Uint8Array;
    prevStateRoot: Uint8Array;
    deltaMerkleRoot: Uint8Array;
    nextStateRoot: Uint8Array;
    snapshotCid: Uint8Array;
    encryptedSnapshot: Uint8Array;
    pactiumProofJson: Uint8Array;
  }): Promise<BinarySnapshotOutcome> {
    if (
      input.blindToken.length !== 32 ||
      input.prevStateRoot.length !== 32 ||
      input.deltaMerkleRoot.length !== 32 ||
      input.nextStateRoot.length !== 32 ||
      input.snapshotCid.length !== 32 ||
      input.encryptedSnapshot.length === 0 ||
      input.pactiumProofJson.length === 0
    ) {
      return { ok: false, failure: "invalid-request", reason: "invalid snapshot commit fields" };
    }
    if (input.encryptedSnapshot.length > MAX_ROOM_SNAPSHOT_BYTES) {
      return { ok: false, failure: "payload-too-large", reason: "encrypted snapshot exceeds 2 MiB" };
    }
    const meta = await this.loadMeta();
    if (meta === null || !meta.initialized || meta.revoked) {
      return { ok: false, failure: "invalid-request", reason: "room unavailable" };
    }
    if (input.epoch !== meta.epoch) {
      return { ok: false, failure: "epoch-mismatch", reason: `snapshot epoch ${input.epoch} != ${meta.epoch}` };
    }
    const currentStateRoot = hexToBytes(meta.stateRootHex);
    if (!constantTimeBytesEqual(input.prevStateRoot, currentStateRoot)) {
      return { ok: false, failure: "fork-or-parent-conflict", reason: "prevStateRoot mismatches current room stateRoot" };
    }
    if (!this.verifyBinaryToken(meta, input.epoch, input.prevStateRoot, input.blindToken)) {
      return { ok: false, failure: "invalid-blind-token", reason: "invalid snapshot blind write token" };
    }

    let proofObj: unknown;
    try {
      proofObj = parseStrictCanonicalJson(utf8Decode(input.pactiumProofJson));
    } catch {
      return { ok: false, failure: "invalid-proof", reason: "snapshot proof is not valid canonical JSON" };
    }
    if (!proofObj || typeof proofObj !== "object" || Array.isArray(proofObj)) {
      return { ok: false, failure: "invalid-proof", reason: "snapshot proof must be a JSON object" };
    }
    if (hasForbiddenPublicEnvelopeKey(proofObj)) return { ok: false, failure: "invalid-proof", reason: "forbidden private key field" };
    const rec = proofObj as Record<string, unknown>;

    const shouldPrune = meta.policy?.snapshotPolicy.pruneIntermediateDeltas ?? true;
    const prevSnapIndex = (await this.storage.getProtocolObject(
      SCOPE,
      SNAPSHOT_KEY,
      null,
    )) as PersistedSnapshotIndex | null;

    const addedBytes = input.encryptedSnapshot.length + input.pactiumProofJson.length;
    if (!shouldPrune && !this.checkCapacity(meta, addedBytes)) {
      return { ok: false, failure: "payload-too-large", reason: "room capacity exceeded" };
    }
    if (shouldPrune && addedBytes > this.capacityBytes()) {
      return { ok: false, failure: "payload-too-large", reason: "room capacity exceeded" };
    }

    const coveredPayloadCids = new Set<string>();
    let headerEnvelope: unknown = undefined;
    let signedCompactedAnchors: string[] | null = null;
    const deltas = rec["deltas"];
    const fullProof = validSnapshotProof(rec) && validSnapshotDeltas(deltas)
      && rec.checkpoint.deltaCount === deltas.length ? { proof: rec, deltas } : null;
    if (rec["kind"] === "pactium.snapshot-proof" && !fullProof) {
      return { ok: false, failure: "invalid-proof", reason: "invalid snapshot proof or deltas" };
    }

    // R4-P0-05: Perform ALL read-only proof verification BEFORE writing any
    // blobs, calling `pactium.commitSnapshot()`, or mutating room metadata.
    if (fullProof) {
      const cp = rec["checkpoint"] as Record<string, unknown> | undefined;
      if (!cp || typeof cp !== "object" || Array.isArray(cp)) {
        return { ok: false, failure: "invalid-proof", reason: "missing snapshot proof checkpoint" };
      }
      if (
        cp["epoch"] !== input.epoch ||
        cp["prevStateRoot"] !== `sha256:${bytesToHex(input.prevStateRoot)}` ||
        cp["deltaMerkleRoot"] !== `sha256:${bytesToHex(input.deltaMerkleRoot)}` ||
        cp["nextStateRoot"] !== `sha256:${bytesToHex(input.nextStateRoot)}` ||
        cp["snapshotCid"] !== `cid:sha256:${bytesToHex(input.snapshotCid)}`
      ) {
        return { ok: false, failure: "invalid-proof", reason: "snapshot proof checkpoint disagrees with frame fields" };
      }
      const policy = meta.policy ?? defaultPolicy(meta.roomIdHex);
      const windowPrepared = prepareChronologicalSnapshotPolicy(
        fullProof.proof,
        policy,
      );
      if (!windowPrepared.ok) {
        return {
          ok: false,
          failure: "invalid-proof",
          reason: windowPrepared.failure.code,
        };
      }
      const preVerify = verifySnapshotProof(
        fullProof.proof,
        windowPrepared.policy,
        {
          expectedPrevStateRoot: `sha256:${meta.stateRootHex}`,
          deltas: fullProof.deltas,
        },
      );
      if (!preVerify.ok) {
        return {
          ok: false,
          failure: "invalid-proof",
          reason: preVerify.failures.map((f) => f.code).join(", ") || "pactium snapshot proof rejected",
        };
      }
      for (const d of fullProof.deltas) {
        coveredPayloadCids.add(d.payloadCid.slice(11));
      }
    } else {
      // Binary SnapshotConsistencyProof verification
      const pPrev = parseByteArray32(rec["prevStateRoot"]);
      const pDelta = parseByteArray32(rec["deltaMerkleRoot"]);
      const pNext = parseByteArray32(rec["nextStateRoot"]);
      const pCid = parseByteArray32(rec["snapshotCid"]);
      if (!pPrev || !pDelta || !pNext || !pCid) {
        return { ok: false, failure: "invalid-proof", reason: "malformed snapshot proof roots" };
      }
      if (
        !constantTimeBytesEqual(pPrev, input.prevStateRoot) ||
        !constantTimeBytesEqual(pDelta, input.deltaMerkleRoot) ||
        !constantTimeBytesEqual(pNext, input.nextStateRoot) ||
        !constantTimeBytesEqual(pCid, input.snapshotCid)
      ) {
        return { ok: false, failure: "invalid-proof", reason: "snapshot proof roots disagree with frame fields" };
      }
      if (!Array.isArray(rec["deltaCids"])) {
        return { ok: false, failure: "invalid-proof", reason: "missing deltaCids array" };
      }
      const deltaCids: Uint8Array[] = [];
      for (const item of rec["deltaCids"]) {
        const cid = parseByteArray32(item);
        if (!cid) return { ok: false, failure: "invalid-proof", reason: "invalid deltaCid entry" };
        deltaCids.push(cid);
        coveredPayloadCids.add(bytesToHex(cid));
      }
      const computedDeltaRoot = computeBinaryMerkleRoot(deltaCids);
      if (!constantTimeBytesEqual(computedDeltaRoot, input.deltaMerkleRoot)) {
        return { ok: false, failure: "invalid-proof", reason: "deltaMerkleRoot mismatch" };
      }
      const computedNextRoot = computeBinaryNextStateRoot(
        input.prevStateRoot,
        input.deltaMerkleRoot,
        input.snapshotCid,
      );
      if (!constantTimeBytesEqual(computedNextRoot, input.nextStateRoot)) {
        return { ok: false, failure: "invalid-proof", reason: "nextStateRoot consistency mismatch" };
      }

      const requireSig = meta.policy?.snapshotPolicy.requireQuorumSignature ?? false;
      if (rec["envelope"] !== null && rec["envelope"] !== undefined) {
        const envBytes = utf8Encode(JSON.stringify(rec["envelope"]));
        const verified = verifyWrappedOrFlatEnvelope(
          envBytes,
          meta.policy?.quorumPolicy ?? null,
          [ENVELOPE_DOMAINS.snapshot, ENVELOPE_DOMAIN_SNAPSHOT_LEGACY],
        );
        if (!verified.ok) {
          return { ok: false, failure: "invalid-proof", reason: verified.reason };
        }
        const expectedPrevHex = bytesToHex(input.prevStateRoot);
        const expectedDeltaHex = bytesToHex(input.deltaMerkleRoot);
        const expectedNextHex = bytesToHex(input.nextStateRoot);
        const expectedCidHex = bytesToHex(input.snapshotCid);
        if (
          verified.core["prevStateRoot"] !== expectedPrevHex ||
          verified.core["deltaMerkleRoot"] !== expectedDeltaHex ||
          verified.core["nextStateRoot"] !== expectedNextHex ||
          verified.core["snapshotCid"] !== expectedCidHex
        ) {
          return { ok: false, failure: "invalid-proof", reason: "snapshot envelope core mismatches proof roots" };
        }
        const parsedAnchors = parseSignedCompactedAnchors(verified.core);
        if (!parsedAnchors.ok) {
          return { ok: false, failure: "invalid-proof", reason: parsedAnchors.reason };
        }
        if (parsedAnchors.hasField) {
          signedCompactedAnchors = parsedAnchors.anchors;
        }
        headerEnvelope = rec["envelope"];
      } else if (requireSig) {
        return { ok: false, failure: "invalid-proof", reason: "snapshot quorum signature required by policy" };
      }
    }

    const snapshotHeadHex = bytesToHex(input.snapshotCid);

    // Safe causal pruning plan (Astra A-P0-04 + Carbon P0-3 + R2B-P0-04 + R4-P0-05):
    // Classify covered vs remaining events FIRST without writing anchors or deleting
    // anything, preflight the COMPLETE final enriched proof JSON (proof + bounded
    // headerChain + compactedParentHashes <= MAX_ROOM_ENVELOPE_BYTES), commit
    // Pactium + blobs + anchors + headerChain + latest-snapshot + meta ONLY AFTER
    // preflight succeeds, and ONLY THEN delete covered delta keys and run GC!
    let reclaimedTrackedBytes = 0;
    const retainBlockCids = new Set<string>();
    const remainingEvents: PersistedEventIndex[] = [];
    const prunedEventIndices: PersistedEventIndex[] = [];
    const toDeleteEventKeys: Array<{ key: string; seq: number }> = [];

    const eventKeys = await this.listEventKeys();
    for (const key of eventKeys) {
      const idx = (await this.storage.getProtocolObject(
        SCOPE,
        key,
        null,
      )) as PersistedEventIndex | null;
      if (idx === null) continue;
      const isCovered = shouldPrune && coveredPayloadCids.has(idx.payloadCidHex);
      if (isCovered) {
        prunedEventIndices.push(idx);
        reclaimedTrackedBytes +=
          idx.blobByteLength ??
          Number((await this.storage.getBlock(idx.blobCid))?.["byteLength"] ?? 0);
        if (idx.envelopeBlobCid !== undefined) {
          reclaimedTrackedBytes +=
            idx.envelopeByteLength ??
            Number((await this.storage.getBlock(idx.envelopeBlobCid))?.["byteLength"] ?? 0);
        }
        toDeleteEventKeys.push({ key, seq: idx.deliverySequence });
      } else {
        retainBlockCids.add(idx.blobCid);
        if (idx.envelopeBlobCid !== undefined) retainBlockCids.add(idx.envelopeBlobCid);
        remainingEvents.push(idx);
      }
    }

    // Preserve concurrent uncompacted branch tips alongside `snapshotHeadHex`.
    const referencedByRemaining = new Set<string>();
    let minRemainingSeq = meta.nextSeq;
    for (const ev of remainingEvents) {
      if (ev.deliverySequence < minRemainingSeq) minRemainingSeq = ev.deliverySequence;
      for (const p of ev.parentHashesHex) referencedByRemaining.add(p);
    }

    // R4-P0-03: Maintain durable surviving-parent causal anchors independently
    // of the 64-entry `headerChain` eviction window.
    const existingSurvivingRaw = await this.storage.getProtocolObject(
      SCOPE,
      SURVIVING_ANCHORS_KEY,
      null,
    );
    const existingSurvivingAnchors = Array.isArray(existingSurvivingRaw)
      ? existingSurvivingRaw.filter((h): h is string => typeof h === "string" && HEX_64.test(h))
      : [];
    const nextSurvivingAnchorsSet = new Set<string>();
    for (const anchorHash of existingSurvivingAnchors) {
      if (referencedByRemaining.has(anchorHash)) {
        nextSurvivingAnchorsSet.add(anchorHash);
      }
    }

    // Always retain 100% of pruned parents referenced by surviving events (P0-03)
    // in station-local durable anchors; keep unattested local anchors strictly
    // separate from cryptographically attested outgoing `compactedParentHashes`
    // (R4-P0-03 / Round-6 Item #3).
    const referencedByPruned = new Set<string>();
    for (const ev of prunedEventIndices) {
      for (const p of ev.parentHashesHex) referencedByPruned.add(p);
    }
    const localCompactedParentSet = new Set<string>();
    const requiredSurvivingAnchors: string[] = [];
    for (const ev of prunedEventIndices) {
      if (referencedByRemaining.has(ev.eventHashHex)) {
        requiredSurvivingAnchors.push(ev.eventHashHex);
        localCompactedParentSet.add(ev.eventHashHex);
        nextSurvivingAnchorsSet.add(ev.eventHashHex);
      }
    }
    if (signedCompactedAnchors !== null) {
      const signedSet = new Set(signedCompactedAnchors);
      for (const reqHash of requiredSurvivingAnchors) {
        if (!signedSet.has(reqHash)) {
          return {
            ok: false,
            failure: "invalid-proof",
            reason: "signed compactedParentHashes omits required surviving parent anchor",
          };
        }
      }
    }
    for (const ev of prunedEventIndices) {
      if (!referencedByPruned.has(ev.eventHashHex)) {
        localCompactedParentSet.add(ev.eventHashHex);
      }
    }
    for (const ev of prunedEventIndices) {
      if (localCompactedParentSet.size >= MAX_COMPACTED_PARENT_ANCHORS) break;
      localCompactedParentSet.add(ev.eventHashHex);
    }
    const compactedParentHashes = [...localCompactedParentSet].sort();
    const attestedCompactedParentHashes = signedCompactedAnchors ?? [];
    const nextSurvivingAnchors = [...nextSurvivingAnchorsSet].sort();

    // Append lightweight signed SnapshotTransitionHeader (omitting `deltaCids`,
    // capped to MAX_SNAPSHOT_HEADER_CHAIN = 64) and preflight serialized byte
    // size BEFORE mutating any state, writing blobs, or deleting deltas (R4-P0-05).
    const quorumPolicy = meta.policy?.quorumPolicy ?? null;
    const existingChain = await this.getSnapshotHeaderChain();
    const newHeader: SnapshotTransitionHeaderRecord = {
      epoch: input.epoch,
      prevStateRoot: [...input.prevStateRoot],
      deltaMerkleRoot: [...input.deltaMerkleRoot],
      nextStateRoot: [...input.nextStateRoot],
      snapshotCid: [...input.snapshotCid],
      ...(attestedCompactedParentHashes.length > 0
        ? { compactedParentHashes: attestedCompactedParentHashes }
        : {}),
      ...(headerEnvelope !== undefined ? { envelope: headerEnvelope } : {}),
    };
    const nextChain = [...existingChain, newHeader].slice(-MAX_SNAPSHOT_HEADER_CHAIN);
    // Compute outgoing compactedParentHashes strictly from verified signed
    // envelopes inside `chainSlice` so neither unsigned proofs, legacy cached
    // headers, nor evicted headers ever emit unattested anchors, while
    // `anchor:<hash>` + `SURVIVING_ANCHORS_KEY` stay durable on station.
    const buildFinalEnrichedProof = (chainSlice: readonly SnapshotTransitionHeaderRecord[]): Uint8Array => {
      const enriched: Record<string, unknown> = { ...rec };
      const sortedAnchors = attestedAnchorsFromChain(chainSlice, quorumPolicy);
      if (chainSlice.length > 1) {
        enriched["headerChain"] = chainSlice;
      } else {
        delete enriched["headerChain"];
      }
      if (sortedAnchors.length > 0) {
        enriched["compactedParentHashes"] = sortedAnchors;
      } else {
        delete enriched["compactedParentHashes"];
      }
      return utf8Encode(JSON.stringify(enriched));
    };
    while (
      nextChain.length > 1 &&
      buildFinalEnrichedProof(nextChain).length > MAX_ROOM_ENVELOPE_BYTES
    ) {
      nextChain.shift();
    }
    const finalEnrichedBytes = buildFinalEnrichedProof(nextChain);
    if (finalEnrichedBytes.length > MAX_ROOM_ENVELOPE_BYTES) {
      return {
        ok: false,
        failure: "payload-too-large",
        reason: "final enriched snapshot proof (proof + headerChain + anchors) exceeds 1 MiB canonical JSON bound",
      };
    }

    // R4-P0-05: Only commit Pactium state and persist blobs AFTER full proof
    // verification, enrichment, and 1 MiB size preflight succeed.
    if (fullProof) {
      const res = await this.pactiumFor(meta).commitSnapshot({
        proof: fullProof.proof,
        deltas: fullProof.deltas,
        expectedPrevStateRoot: `sha256:${meta.stateRootHex}`,
      });
      if (!res.ok) {
        return {
          ok: false,
          failure: "invalid-proof",
          reason: res.failures.map((f) => f.code).join(", ") || "pactium snapshot proof rejected",
        };
      }
    }

    const snapBlob = await this.storage.putBlock(input.encryptedSnapshot, {
      kind: "blind-room-snapshot",
    });
    const proofBlob = await this.storage.putBlock(input.pactiumProofJson, {
      kind: "blind-room-snapshot-proof",
    });
    const snapBlobCid = String(snapBlob["cid"]);
    const proofBlobCid = String(proofBlob["cid"]);

    const snapIndex: PersistedSnapshotIndex = {
      epoch: input.epoch,
      prevStateRootHex: bytesToHex(input.prevStateRoot),
      deltaMerkleRootHex: bytesToHex(input.deltaMerkleRoot),
      nextStateRootHex: bytesToHex(input.nextStateRoot),
      snapshotCidHex: snapshotHeadHex,
      blobCid: snapBlobCid,
      blobByteLength: input.encryptedSnapshot.length,
      proofBlobCid: proofBlobCid,
      proofByteLength: input.pactiumProofJson.length,
    };
    retainBlockCids.add(snapIndex.blobCid);
    retainBlockCids.add(snapIndex.proofBlobCid);
    if (prevSnapIndex !== null) {
      if (prevSnapIndex.blobCid !== snapIndex.blobCid) {
        reclaimedTrackedBytes +=
          prevSnapIndex.blobByteLength ??
          Number((await this.storage.getBlock(prevSnapIndex.blobCid))?.["byteLength"] ?? 0);
      }
      if (prevSnapIndex.proofBlobCid !== snapIndex.proofBlobCid) {
        reclaimedTrackedBytes +=
          prevSnapIndex.proofByteLength ??
          Number((await this.storage.getBlock(prevSnapIndex.proofBlobCid))?.["byteLength"] ?? 0);
      }
    }

    const nextHeadSet = new Set<string>([snapshotHeadHex]);
    for (const ev of remainingEvents) {
      if (!referencedByRemaining.has(ev.eventHashHex)) {
        nextHeadSet.add(ev.eventHashHex);
      }
    }
    const nextHeadsHex = [...nextHeadSet].sort();
    const nextTrackedBlobBytes =
      Math.max(0, meta.trackedBlobBytes - reclaimedTrackedBytes) + addedBytes;
    const updatedMeta: PersistedRoomMeta = {
      ...meta,
      stateRootHex: bytesToHex(input.nextStateRoot),
      headHashesHex: nextHeadsHex,
      firstSeq: remainingEvents.length > 0 ? minRemainingSeq : meta.nextSeq,
      eventCount: remainingEvents.length,
      trackedBlobBytes: nextTrackedBlobBytes,
    };

    // Publish durable snapshot anchor + compacted parent anchors + surviving
    // anchor index, headerChain, latest-snapshot, and updated meta.
    await this.storage.putProtocolObject(SCOPE, `${ANCHOR_PREFIX}${snapshotHeadHex}`, {
      epoch: input.epoch,
      nextStateRootHex: snapIndex.nextStateRootHex,
    });
    const anchorsToEnsure = new Set<string>([...compactedParentHashes, ...nextSurvivingAnchors]);
    for (const anchorHash of anchorsToEnsure) {
      await this.storage.putProtocolObject(SCOPE, `${ANCHOR_PREFIX}${anchorHash}`, {
        epoch: input.epoch,
        nextStateRootHex: snapIndex.nextStateRootHex,
      });
    }
    await this.storage.putProtocolObject(SCOPE, SURVIVING_ANCHORS_KEY, nextSurvivingAnchors);
    await this.storage.putProtocolObject(SCOPE, SNAPSHOT_CHAIN_KEY, nextChain);
    await this.storage.putProtocolObject(SCOPE, SNAPSHOT_KEY, snapIndex);
    await this.saveMeta(updatedMeta);
    this.meter?.rowsWritten("submit", 5 + anchorsToEnsure.size);

    // Delete covered delta keys & run GC ONLY AFTER durable snapshot publication.
    let prunedEvents = 0;
    if (this.storage.deleteProtocolObject) {
      for (const del of toDeleteEventKeys) {
        await this.storage.deleteProtocolObject(SCOPE, del.key);
        await this.storage.deleteProtocolObject(SEQ_SCOPE, padSeq(del.seq));
        prunedEvents += 1;
      }
    }
    if (this.storage.collectGarbage) {
      await this.storage.collectGarbage({
        roots: [...retainBlockCids],
        sweepKinds: [
          "blind-room-event",
          "blind-room-envelope",
          "blind-room-snapshot",
          "blind-room-snapshot-proof",
        ],
        dryRun: false,
      });
    }
    if (this.storage.reclaimDatabasePages) {
      await this.storage.reclaimDatabasePages();
    }

    return {
      ok: true,
      snapshot: {
        epoch: input.epoch,
        prevStateRoot: input.prevStateRoot.slice(),
        deltaMerkleRoot: input.deltaMerkleRoot.slice(),
        nextStateRoot: input.nextStateRoot.slice(),
        snapshotCid: input.snapshotCid.slice(),
        encryptedSnapshot: input.encryptedSnapshot.slice(),
        pactiumProofJson: finalEnrichedBytes.slice(),
      },
      heads: nextHeadsHex.map(hexToBytes),
      stateRoot: input.nextStateRoot.slice(),
      prunedEvents,
    };
  }

  /**
   * Sync missing causal events and latest verified snapshot after `knownHeads`.
   *
   * Uses indexed sequence & hash lookups (`O(limit)` for linear/merged backlogs)
   * and returns the exact causal frontier (`headHashes` / `stateRoot`) of the
   * delivered page whenever `hasMore` is true so a syncing client never persists
   * unreceived future heads or skips ancestors when >256 unseen events exist.
   */
  async syncBinary(input: {
    knownHeads: readonly Uint8Array[];
    fromEpoch: number;
    limit: number;
  }): Promise<{
    snapshot: StoredBinaryRoomSnapshot | null;
    events: StoredBinaryRoomEvent[];
    headHashes: Uint8Array[];
    stateRoot: Uint8Array;
    hasMore: boolean;
  }> {
    const meta = await this.loadMeta();
    if (meta === null || !meta.initialized || meta.revoked) {
      return { snapshot: null, events: [], headHashes: [], stateRoot: ZERO_ROOT_32, hasMore: false };
    }

    let snapshot: StoredBinaryRoomSnapshot | null = null;
    const snapIndex = (await this.storage.getProtocolObject(
      SCOPE,
      SNAPSHOT_KEY,
      null,
    )) as PersistedSnapshotIndex | null;
    if (snapIndex !== null && snapIndex.epoch >= input.fromEpoch) {
      const snapBlock = await this.storage.getBlock(snapIndex.blobCid);
      const proofBlock = await this.storage.getBlock(snapIndex.proofBlobCid);
      if (snapBlock?.bytes && proofBlock?.bytes) {
        let proofBytes = proofBlock.bytes;
        const quorumPolicy = meta.policy?.quorumPolicy ?? null;
        const headerChain = await this.getSnapshotHeaderChain();
        const trimmedChain = headerChain.slice(-MAX_SNAPSHOT_HEADER_CHAIN);
        const compactedParentHashes = attestedAnchorsFromChain(trimmedChain, quorumPolicy);
        const parsedProof: unknown = JSON.parse(utf8Decode(proofBlock.bytes));
        assertPublicRecord(parsedProof);
        if (!parsedProof || typeof parsedProof !== "object" || Array.isArray(parsedProof)) {
          throw new Error("corrupt snapshot proof JSON during sync enrichment");
        }
        const shouldRewriteProof =
          trimmedChain.length > 1 ||
          compactedParentHashes.length > 0 ||
          "headerChain" in parsedProof ||
          "compactedParentHashes" in parsedProof;
        if (shouldRewriteProof) {
          const enriched: Record<string, unknown> = { ...parsedProof };
          // R4-P0-05: Always replace station-owned enrichment fields (`headerChain`
          // and `compactedParentHashes`) with canonical attested station state —
          // never allow caller-supplied `headerChain` or unattested anchors out.
          let activeChain = trimmedChain;
          const applyChain = (slice: readonly SnapshotTransitionHeaderRecord[]): Uint8Array => {
            if (slice.length > 1) {
              enriched["headerChain"] = slice;
            } else {
              delete enriched["headerChain"];
            }
            const anchors = attestedAnchorsFromChain(slice, quorumPolicy);
            if (anchors.length > 0) {
              enriched["compactedParentHashes"] = anchors;
            } else {
              delete enriched["compactedParentHashes"];
            }
            return utf8Encode(JSON.stringify(enriched));
          };
          let encoded = applyChain(activeChain);
          while (encoded.length > MAX_ROOM_ENVELOPE_BYTES && activeChain.length > 1) {
            activeChain = activeChain.slice(1);
            encoded = applyChain(activeChain);
          }
          if (encoded.length > MAX_ROOM_ENVELOPE_BYTES) {
            throw new Error("enriched snapshot proof exceeds 1 MiB bound during sync");
          }
          proofBytes = encoded;
        }
        snapshot = {
          epoch: snapIndex.epoch,
          prevStateRoot: hexToBytes(snapIndex.prevStateRootHex),
          deltaMerkleRoot: hexToBytes(snapIndex.deltaMerkleRootHex),
          nextStateRoot: hexToBytes(snapIndex.nextStateRootHex),
          snapshotCid: hexToBytes(snapIndex.snapshotCidHex),
          encryptedSnapshot: snapBlock.bytes,
          pactiumProofJson: proofBytes,
        };
      }
    }

    const knownHeadsHex = [...new Set(input.knownHeads.map(bytesToHex))].sort();
    const sortedMetaHeads = [...meta.headHashesHex].sort();

    // O(1) fast path: room has no unpruned events or client already holds all current heads.
    const firstSeq = meta.firstSeq ?? 1;
    const hasUnprunedEvents = meta.nextSeq > firstSeq && (meta.eventCount ?? 1) > 0;
    if (
      !hasUnprunedEvents ||
      (sortedMetaHeads.length > 0 && sameSortedStrings(knownHeadsHex, sortedMetaHeads))
    ) {
      return {
        snapshot,
        events: [],
        headHashes: meta.headHashesHex.map(hexToBytes),
        stateRoot: hexToBytes(meta.stateRootHex),
        hasMore: false,
      };
    }

    const pageLimit = Math.max(0, Math.min(256, Math.floor(input.limit)));
    const known = new Set<string>();
    const nodeCache = new Map<string, PersistedEventIndex>();
    let rowsRead = 0;

    const loadByHash = async (hashHex: string): Promise<PersistedEventIndex | null> => {
      const cached = nodeCache.get(hashHex);
      if (cached !== undefined) return cached;
      const loaded = await this.getEventIndexByHash(hashHex);
      rowsRead += 1;
      if (loaded !== null) nodeCache.set(hashHex, loaded);
      return loaded;
    };

    // Walk ancestors of knownHeads using O(1) hash PK lookups, stopping any branch
    // once it reaches a single-tip merge/linear event (`coversAllPrior === true`),
    // since every sequence <= floorSeq is guaranteed to be a causal ancestor of knownHeads.
    let floorSeq = firstSeq - 1;
    let highestKnownSeq = -1;
    let highestKnownStateRootHex: string | null = null;
    const pendingWalk: string[] = [];
    for (const h of knownHeadsHex) {
      known.add(h);
      const node = await loadByHash(h);
      if (node !== null) {
        if (node.deliverySequence > highestKnownSeq) {
          highestKnownSeq = node.deliverySequence;
          highestKnownStateRootHex = node.stateRootHex;
        }
        if (node.coversAllPrior) {
          if (node.deliverySequence > floorSeq) floorSeq = node.deliverySequence;
        } else {
          pendingWalk.push(h);
        }
      }
    }
    while (pendingWalk.length > 0) {
      const h = pendingWalk.pop()!;
      const node = await loadByHash(h);
      if (node === null || node.deliverySequence <= floorSeq) continue;
      if (node.coversAllPrior) {
        if (node.deliverySequence > floorSeq) floorSeq = node.deliverySequence;
        continue;
      }
      for (const p of node.parentHashesHex) {
        if (known.has(p)) continue;
        known.add(p);
        const parentNode = await loadByHash(p);
        if (parentNode === null || parentNode.deliverySequence <= floorSeq) continue;
        if (parentNode.coversAllPrior) {
          if (parentNode.deliverySequence > floorSeq) floorSeq = parentNode.deliverySequence;
        } else {
          pendingWalk.push(p);
        }
      }
    }

    // Indexed sequence range scan starting at `max(firstSeq, floorSeq + 1)` — stops
    // immediately after collecting `pageLimit + 1` missing events.
    const startSeq = Math.max(firstSeq, floorSeq + 1);
    const missingCandidates: PersistedEventIndex[] = [];
    let sawMissingSeqIndex = false;
    for (let seq = startSeq; seq < meta.nextSeq; seq += 1) {
      const hashHex = (await this.storage.getProtocolObject(
        SEQ_SCOPE,
        padSeq(seq),
        null,
      )) as string | null;
      rowsRead += 1;
      if (hashHex === null) {
        sawMissingSeqIndex = true;
        continue;
      }
      if (known.has(hashHex)) continue;
      const idx = await loadByHash(hashHex);
      if (idx === null || idx.epoch < input.fromEpoch) continue;
      missingCandidates.push(idx);
      if (missingCandidates.length > pageLimit) break;
    }

    // Backwards-compatible fallback if an older pre-index database lacked SEQ_SCOPE rows.
    if (sawMissingSeqIndex && missingCandidates.length <= pageLimit) {
      const keys = await this.listEventKeys();
      const byHash = new Map<string, PersistedEventIndex>();
      for (const key of keys) {
        const idx = (await this.storage.getProtocolObject(SCOPE, key, null)) as PersistedEventIndex | null;
        rowsRead += 1;
        if (idx !== null) byHash.set(idx.eventHashHex, idx);
      }
      const fallbackQueue = [...knownHeadsHex];
      while (fallbackQueue.length > 0) {
        const h = fallbackQueue.pop()!;
        const node = byHash.get(h);
        if (node) {
          for (const p of node.parentHashesHex) {
            if (!known.has(p)) {
              known.add(p);
              fallbackQueue.push(p);
            }
          }
        }
      }
      missingCandidates.length = 0;
      const sortedFallback = [...byHash.values()]
        .filter((e) => e.epoch >= input.fromEpoch && !known.has(e.eventHashHex))
        .sort((a, b) => a.deliverySequence - b.deliverySequence);
      for (let i = 0; i < sortedFallback.length && i <= pageLimit; i += 1) {
        missingCandidates.push(sortedFallback[i]!);
      }
    }

    this.meter?.rowsRead("claim", rowsRead);

    let hasMore = missingCandidates.length > pageLimit;
    let delivered = hasMore ? missingCandidates.slice(0, pageLimit) : missingCandidates;

    let responseHeadHashes: Uint8Array[];
    let responseStateRoot: Uint8Array;

    if (!hasMore) {
      responseHeadHashes = meta.headHashesHex.map(hexToBytes);
      responseStateRoot = hexToBytes(meta.stateRootHex);
    } else {
      // Compute the exact causal frontier of `known ∪ delivered` in topological order so
      // clients never record unreceived future heads. Also keep frontier <= MAX_ROOM_PARENTS
      // so the resulting ROOM_SYNC_DONE frame is always wire-valid.
      const frontier = new Set<string>(
        knownHeadsHex.length > 0
          ? knownHeadsHex
          : snapshot !== null && snapIndex !== null
            ? [snapIndex.snapshotCidHex]
            : [],
      );
      const boundedDelivered: PersistedEventIndex[] = [];
      for (const idx of delivered) {
        const nextFrontier = new Set(frontier);
        for (const p of idx.parentHashesHex) nextFrontier.delete(p);
        nextFrontier.add(idx.eventHashHex);
        if (nextFrontier.size > MAX_ROOM_PARENTS && boundedDelivered.length > 0) {
          hasMore = true;
          break;
        }
        frontier.clear();
        for (const h of nextFrontier) frontier.add(h);
        boundedDelivered.push(idx);
      }
      delivered = boundedDelivered;
      const frontierHex = [...frontier].sort().slice(0, MAX_ROOM_PARENTS);
      responseHeadHashes = frontierHex.map(hexToBytes);
      const lastDelivered = delivered.at(-1);
      if (lastDelivered !== undefined) {
        responseStateRoot = hexToBytes(lastDelivered.stateRootHex);
      } else if (snapshot !== null) {
        responseStateRoot = snapshot.nextStateRoot;
      } else if (highestKnownStateRootHex !== null) {
        responseStateRoot = hexToBytes(highestKnownStateRootHex);
      } else {
        responseStateRoot = ZERO_ROOT_32;
      }
    }

    const events: StoredBinaryRoomEvent[] = [];
    for (const idx of delivered) {
      const blob = await this.storage.getBlock(idx.blobCid);
      if (!blob?.bytes) continue;
      const envBlob = idx.envelopeBlobCid
        ? await this.storage.getBlock(idx.envelopeBlobCid)
        : null;
      if (idx.envelopeBlobCid) {
        if (!envBlob?.bytes) throw new Error("missing stored event envelope");
        assertPublicRecord(JSON.parse(utf8Decode(envBlob.bytes)));
      }
      events.push({
        deliverySequence: idx.deliverySequence,
        eventHash: hexToBytes(idx.eventHashHex),
        epoch: idx.epoch,
        parentHashes: idx.parentHashesHex.map(hexToBytes),
        payloadCid: hexToBytes(idx.payloadCidHex),
        encryptedEvent: blob.bytes,
        stateRoot: hexToBytes(idx.stateRootHex),
        ...(envBlob?.bytes ? { pactiumEnvelopeJson: envBlob.bytes } : {}),
      });
    }

    return {
      snapshot,
      events,
      headHashes: responseHeadHashes,
      stateRoot: responseStateRoot,
      hasMore,
    };
  }

  /**
   * Append a Pactium v1 `BlindCommit` + opaque encrypted payload blob directly
   * through `PactiumCore` (verifies `blindToken`, Hash-DAG parents, byte-size
   * bounds, and ML-DSA-87 quorum signatures).
   */
  async appendPactiumCommit(input: {
    commit: BlindCommit;
    ciphertext: Uint8Array;
    epochAuthKey?: Uint8Array;
  }): Promise<{
    ok: boolean;
    commit: BlindCommit;
    ledgerHead?: PactiumLedgerHead;
    inclusionProof?: LedgerInclusionProof;
    heads: readonly string[];
    failures: readonly PactiumVerificationFailure[];
  }> {
    const meta = await this.loadMeta();
    if (meta === null || !meta.initialized || meta.revoked) {
      return {
        ok: false,
        commit: input.commit,
        heads: [],
        failures: [{ protocol: "pactium.v1", layer: "blind-room", code: "room_unavailable", severity: "error" }],
      };
    }
    if (!validBlindCommit(input.commit)) throw new Error("invalid public commit");
    const actualCid = cidForBytes(input.ciphertext);
    if (actualCid !== input.commit.payloadCid || input.ciphertext.byteLength !== input.commit.payloadBytes) {
      return {
        ok: false,
        commit: input.commit,
        heads: [],
        failures: [
          {
            protocol: "pactium.v1",
            layer: "blind-room",
            code: "blind_commit_payload_cid_mismatch",
            severity: "error",
            message: "Encrypted blob CID or byte length disagrees with BlindCommit.",
          },
        ],
      };
    }
    const pactium = this.pactiumFor(meta);
    const authKey = input.epochAuthKey ?? (meta.epochAuthKeyHex ? hexToBytes(meta.epochAuthKeyHex) : undefined);
    // Validate commit inside the serialized write lock BEFORE persisting the
    // ciphertext blob, and re-read/update room metadata inside that same lock
    // to eliminate lost updates under concurrent appends.
    const res = await pactium.appendBlindCommit({
      commit: input.commit,
      ...(authKey !== undefined ? { epochAuthKey: authKey } : {}),
      onBeforeCommit: async () => {
        const freshMeta = await this.loadMeta();
        if (freshMeta === null || !freshMeta.initialized || freshMeta.revoked) {
          return [{ protocol: "pactium.v1", layer: "blind-room", code: "room_unavailable", severity: "error" }];
        }
        if (!this.checkCapacity(freshMeta, input.ciphertext.byteLength)) {
          return [{ protocol: "pactium.v1", layer: "blind-room", code: "room_capacity_exceeded", severity: "error" }];
        }
        await this.storage.putBlock(input.ciphertext, { kind: "blind-room-pactium-event" });
        return undefined;
      },
      onAfterCommit: async (_result, { existed }) => {
        if (existed) return;
        const freshMeta = await this.loadMeta();
        if (freshMeta === null) return;
        const updatedMeta: PersistedRoomMeta = {
          ...freshMeta,
          epoch: Math.max(freshMeta.epoch, input.commit.epoch),
          nextSeq: Math.max(freshMeta.nextSeq, input.commit.seq + 1),
          trackedBlobBytes: freshMeta.trackedBlobBytes + input.ciphertext.byteLength,
        };
        await this.saveMeta(updatedMeta);
        this.meter?.rowsWritten("submit", 1);
      },
    });
    return res;
  }

  /**
   * Commit a Pactium v1 `SnapshotProof` + opaque encrypted snapshot blob via `PactiumCore`.
   */
  async commitPactiumSnapshot(input: {
    proof: SnapshotProof;
    snapshotCiphertext: Uint8Array;
    deltas?: readonly SnapshotDeltaEntry[];
    expectedPrevStateRoot?: string;
    now?: string;
  }): Promise<{
    ok: boolean;
    prunedCommitHashes: readonly string[];
    failures: readonly PactiumVerificationFailure[];
  }> {
    const meta = await this.loadMeta();
    if (meta === null || !meta.initialized || meta.revoked) {
      return {
        ok: false,
        prunedCommitHashes: [],
        failures: [{ protocol: "pactium.v1", layer: "blind-room", code: "room_unavailable", severity: "error" }],
      };
    }
    if (!validSnapshotProof(input.proof) || (input.deltas !== undefined && (!validSnapshotDeltas(input.deltas) || input.deltas.length !== input.proof.checkpoint.deltaCount))) {
      return { ok: false, prunedCommitHashes: [], failures: [{ protocol: "pactium.v1", layer: "snapshot", code: "invalid_snapshot", severity: "error" }] };
    }
    const actualCid = cidForBytes(input.snapshotCiphertext);
    if (
      actualCid !== input.proof.checkpoint.snapshotCid ||
      input.snapshotCiphertext.byteLength !== input.proof.checkpoint.snapshotBytes
    ) {
      return {
        ok: false,
        prunedCommitHashes: [],
        failures: [
          {
            protocol: "pactium.v1",
            layer: "blind-room",
            code: "snapshot_blob_cid_mismatch",
            severity: "error",
            message: "Encrypted snapshot blob CID or size disagrees with SnapshotProof.",
          },
        ],
      };
    }
    const pactium = this.pactiumFor(meta);
    const activePolicy = meta.policy ?? defaultPolicy(meta.roomIdHex);
    const windowPrepared = prepareChronologicalSnapshotPolicy(
      input.proof,
      activePolicy,
      input.now,
    );
    if (!windowPrepared.ok) {
      return {
        ok: false,
        prunedCommitHashes: [],
        failures: [windowPrepared.failure],
      };
    }
    const prevSnapshot = await pactium.getLatestSnapshot(meta.roomIdHex);
    const shouldPrune = activePolicy.snapshotPolicy.pruneIntermediateDeltas;
    if (!shouldPrune && !this.checkCapacity(meta, input.snapshotCiphertext.byteLength)) {
      return {
        ok: false,
        prunedCommitHashes: [],
        failures: [{ protocol: "pactium.v1", layer: "blind-room", code: "room_capacity_exceeded", severity: "error" }],
      };
    }
    if (shouldPrune && input.snapshotCiphertext.byteLength > this.capacityBytes()) {
      return {
        ok: false,
        prunedCommitHashes: [],
        failures: [{ protocol: "pactium.v1", layer: "blind-room", code: "room_capacity_exceeded", severity: "error" }],
      };
    }
    const commitsBefore = shouldPrune ? await pactium.listDagCommits(meta.roomIdHex) : [];
    const bytesByHash = new Map<string, number>();
    for (const c of commitsBefore) bytesByHash.set(c.commitHash, c.payloadBytes);

    // Pre-verify snapshot proof with chronologically-validated signer windows
    // (retaining full configured signer membership per 08a3741) BEFORE writing blob.
    const precheckPactium = createBlindRoomPactiumTracker({
      storage: this.storage,
      policy: windowPrepared.policy,
    });
    const preVerify = verifySnapshotProof(input.proof, windowPrepared.policy, {
      ...(input.deltas !== undefined ? { deltas: input.deltas } : {}),
      ...(input.expectedPrevStateRoot !== undefined
        ? { expectedPrevStateRoot: input.expectedPrevStateRoot }
        : {}),
      ...(input.now !== undefined ? { now: input.now } : {}),
    });
    if (!preVerify.ok) {
      return {
        ok: false,
        prunedCommitHashes: [],
        failures: preVerify.failures,
      };
    }

    // Persist snapshot ciphertext blob BEFORE committing Pactium snapshot state (Astra A-P0-07).
    const snapBlock = await this.storage.putBlock(input.snapshotCiphertext, {
      kind: "blind-room-pactium-snapshot",
    });
    const res = await precheckPactium.commitSnapshot({
      proof: input.proof,
      ...(input.deltas !== undefined ? { deltas: input.deltas } : {}),
      ...(input.expectedPrevStateRoot !== undefined
        ? { expectedPrevStateRoot: input.expectedPrevStateRoot }
        : {}),
      ...(input.now !== undefined ? { now: input.now } : {}),
    });
    if (!res.ok) return res;
    this.meter?.rowsWritten("submit", 1);

    let reclaimedTrackedBytes = 0;
    if (
      prevSnapshot !== null &&
      prevSnapshot.checkpoint.snapshotCid !== input.proof.checkpoint.snapshotCid
    ) {
      reclaimedTrackedBytes += prevSnapshot.checkpoint.snapshotBytes;
    }
    if (res.prunedCommitHashes.length > 0) {
      for (const hash of res.prunedCommitHashes) {
        reclaimedTrackedBytes += bytesByHash.get(hash) ?? 0;
      }
    }
    if (
      (res.prunedCommitHashes.length > 0 || prevSnapshot !== null) &&
      this.storage.collectGarbage
    ) {
      const remainingCommits = await pactium.listDagCommits(meta.roomIdHex);
      const retainCids = new Set<string>([String(snapBlock["cid"])]);
      for (const c of remainingCommits) retainCids.add(c.payloadCid);
      await this.storage.collectGarbage({
        roots: [...retainCids],
        sweepKinds: ["blind-room-pactium-event", "blind-room-pactium-snapshot"],
        dryRun: false,
      });
      if (this.storage.reclaimDatabasePages) {
        await this.storage.reclaimDatabasePages();
      }
    }

    const updatedMeta: PersistedRoomMeta = {
      ...meta,
      trackedBlobBytes:
        Math.max(0, meta.trackedBlobBytes - reclaimedTrackedBytes) +
        input.snapshotCiphertext.byteLength,
    };
    await this.saveMeta(updatedMeta);
    return res;
  }

  async verifyPactiumDagConsistency(input: {
    trustedHeadHashes?: readonly string[];
    expectedEpochRoots?: Readonly<Record<string, string>>;
  } = {}): Promise<DagConsistencyResult> {
    const meta = await this.loadMeta();
    if (meta === null) {
      return { ok: true, topologyMode: "hash_dag", heads: [], findings: [] };
    }
    return this.pactiumFor(meta).verifyDagConsistency({
      ledgerId: meta.roomIdHex,
      ...(input.trustedHeadHashes !== undefined ? { trustedHeadHashes: input.trustedHeadHashes } : {}),
      ...(input.expectedEpochRoots !== undefined ? { expectedEpochRoots: input.expectedEpochRoots } : {}),
    });
  }

  async getBlob(cid: string): Promise<Uint8Array | null> {
    await this.ensureStorage();
    const block = await this.storage.getBlock(cid);
    if (block?.bytes && (block["kind"] === "blind-room-snapshot-proof" || block["kind"] === "blind-room-envelope")) {
      assertPublicRecord(JSON.parse(utf8Decode(block.bytes)));
    }
    return block?.bytes ?? null;
  }

  async getPactiumHeads(): Promise<readonly string[]> {
    const meta = await this.loadMeta();
    if (meta === null) return [];
    return this.pactiumFor(meta).getDagHeads(meta.roomIdHex);
  }

  /**
   * Returns only the active frontier `BlindCommit` records referenced by
   * `getDagHeads()` in O(|heads|) reads (never scanning full commit history).
   */
  async listPactiumHeadCommits(): Promise<readonly BlindCommit[]> {
    const meta = await this.loadMeta();
    if (meta === null) return [];
    const pactium = this.pactiumFor(meta);
    const heads = await pactium.getDagHeads(meta.roomIdHex);
    const out: BlindCommit[] = [];
    for (const hash of heads) {
      const commit = await pactium.getDagCommit(meta.roomIdHex, hash);
      if (commit !== null) { assertPublicRecord(commit); out.push(commit); }
    }
    return out;
  }

  async storageStats(): Promise<{ readonly trackedBlobBytes: number; readonly eventCount: number }> {
    const meta = await this.loadMeta();
    if (meta === null) return { trackedBlobBytes: 0, eventCount: 0 };
    const eventCount = meta.eventCount ?? (await this.listEventKeys()).length;
    return { trackedBlobBytes: meta.trackedBlobBytes, eventCount };
  }

  async listPactiumCommits(): Promise<readonly BlindCommit[]> {
    const meta = await this.loadMeta();
    if (meta === null) return [];
    const commits = await this.pactiumFor(meta).listDagCommits(meta.roomIdHex);
    commits.forEach(assertPublicRecord);
    return commits;
  }

  async getLatestPactiumSnapshot(): Promise<SnapshotProof | null> {
    const meta = await this.loadMeta();
    if (meta === null) return null;
    const proof = await this.pactiumFor(meta).getLatestSnapshot(meta.roomIdHex);
    if (proof !== null) {
      assertPublicRecord(proof);
      if (!validSnapshotProof(proof)) throw new Error("invalid stored snapshot proof");
    }
    return proof;
  }

  async getPolicy(): Promise<ProofPolicyConfig | null> {
    const meta = await this.loadMeta();
    return meta?.policy ?? null;
  }

  async getSnapshotHeaderChain(): Promise<readonly SnapshotTransitionHeaderRecord[]> {
    const meta = await this.loadMeta();
    const quorumPolicy = meta?.policy?.quorumPolicy ?? null;
    const raw = await this.storage.getProtocolObject(SCOPE, SNAPSHOT_CHAIN_KEY, null);
    if (!Array.isArray(raw)) return [];
    return (raw as SnapshotTransitionHeaderRecord[]).map((h) =>
      sanitizeHeaderRecord(h, quorumPolicy),
    );
  }

  async listEpochTransitions(): Promise<readonly EpochTransitionRecord[]> {
    await this.ensureStorage();
    const keys = await this.listEpochTransitionKeys();
    const out: EpochTransitionRecord[] = [];
    for (const key of keys) {
      const rec = (await this.storage.getProtocolObject(
        SCOPE,
        key,
        null,
      )) as EpochTransitionRecord | null;
      if (rec !== null && !hasForbiddenPublicEnvelopeKey(rec.envelope)) {
        out.push(sanitizeEpochTransitionRecord(rec));
      }
    }
    out.sort((a, b) => a.nextEpoch - b.nextEpoch);
    return out;
  }

  async listBinaryEventsSummary(): Promise<readonly BinaryRoomEventSummary[]> {
    const meta = await this.loadMeta();
    if (meta === null) return [];
    const keys = await this.listEventKeys();
    const out: BinaryRoomEventSummary[] = [];
    for (const key of keys) {
      const idx = (await this.storage.getProtocolObject(
        SCOPE,
        key,
        null,
      )) as PersistedEventIndex | null;
      if (idx !== null) {
        out.push({
          deliverySequence: idx.deliverySequence,
          eventHashHex: idx.eventHashHex,
          epoch: idx.epoch,
          parentHashesHex: idx.parentHashesHex,
          payloadCidHex: idx.payloadCidHex,
          blobCid: idx.blobCid,
          stateRootHex: idx.stateRootHex,
        });
      }
    }
    out.sort((a, b) => a.deliverySequence - b.deliverySequence);
    return out;
  }

  async getLatestBinarySnapshotMeta(): Promise<PersistedSnapshotIndex | null> {
    await this.ensureStorage();
    return (await this.storage.getProtocolObject(
      SCOPE,
      SNAPSHOT_KEY,
      null,
    )) as PersistedSnapshotIndex | null;
  }

  async info(): Promise<BlindRoomInfo> {
    const meta = await this.loadMeta();
    if (meta === null) {
      return {
        initialized: false,
        revoked: false,
        roomIdHex: null,
        epoch: 0,
        nextSeq: 0,
        stateRootHex: bytesToHex(ZERO_ROOT_32),
        headHashesHex: [],
        eventCount: 0,
        hasSnapshot: false,
        policyId: null,
      };
    }
    const eventCount = meta.eventCount ?? (await this.listEventKeys()).length;
    const snap = await this.storage.getProtocolObject(SCOPE, SNAPSHOT_KEY, null);
    return {
      initialized: meta.initialized,
      revoked: meta.revoked,
      roomIdHex: meta.roomIdHex,
      epoch: meta.epoch,
      nextSeq: meta.nextSeq,
      stateRootHex: meta.stateRootHex,
      headHashesHex: meta.headHashesHex,
      eventCount,
      hasSnapshot: snap !== null,
      policyId: meta.policy?.policyId ?? null,
    };
  }

  async revoke(roomId?: Uint8Array): Promise<void> {
    const existing = await this.loadMeta();
    const roomIdHex = existing?.roomIdHex ?? (roomId ? bytesToHex(roomId) : bytesToHex(ZERO_ROOT_32));
    const keys = await this.listEventKeys();
    for (const key of keys) {
      if (this.storage.deleteProtocolObject) {
        await this.storage.deleteProtocolObject(SCOPE, key);
      }
    }
    const anchorKeys = await this.listAnchorKeys();
    for (const anchorKey of anchorKeys) {
      if (this.storage.deleteProtocolObject) {
        await this.storage.deleteProtocolObject(SCOPE, anchorKey);
      }
    }
    const epochTxKeys = await this.listEpochTransitionKeys();
    for (const epochTxKey of epochTxKeys) {
      if (this.storage.deleteProtocolObject) {
        await this.storage.deleteProtocolObject(SCOPE, epochTxKey);
      }
    }
    const seqKeys = await this.listSeqKeys();
    for (const seqKey of seqKeys) {
      if (this.storage.deleteProtocolObject) {
        await this.storage.deleteProtocolObject(SEQ_SCOPE, seqKey);
      }
    }
    if (this.storage.deleteProtocolObject) {
      await this.storage.deleteProtocolObject(SCOPE, SNAPSHOT_KEY);
      await this.storage.deleteProtocolObject(SCOPE, SNAPSHOT_CHAIN_KEY);
      await this.storage.deleteProtocolObject(SCOPE, SURVIVING_ANCHORS_KEY);
      if (existing !== null && this.storage.listProtocolObjectKeys) {
        const dagScope = `core:dag-commit:${existing.roomIdHex}`;
        const dagKeys = await this.storage.listProtocolObjectKeys(dagScope);
        for (const dagKey of dagKeys) {
          await this.storage.deleteProtocolObject(dagScope, dagKey);
        }
        await this.storage.deleteProtocolObject("core:dag-meta", existing.roomIdHex);
        await this.storage.deleteProtocolObject("core:snapshot", `${existing.roomIdHex}:latest`);
      }
    }
    if (this.storage.collectGarbage) {
      await this.storage.collectGarbage({
        roots: [],
        sweepKinds: [
          "blind-room-event",
          "blind-room-envelope",
          "blind-room-snapshot",
          "blind-room-snapshot-proof",
          "blind-room-pactium-event",
          "blind-room-pactium-snapshot",
        ],
        dryRun: false,
      });
    }
    if (this.storage.reclaimDatabasePages) {
      await this.storage.reclaimDatabasePages();
    }
    await this.saveMeta({
      roomIdHex,
      initialized: false,
      revoked: true,
      epoch: existing?.epoch ?? 0,
      stateRootHex: bytesToHex(ZERO_ROOT_32),
      nextSeq: 1,
      firstSeq: 1,
      eventCount: 0,
      headHashesHex: [],
      writeTokenKeyHex: null,
      epochAuthKeyHex: null,
      ownerMailboxIdHex: null,
      policy: null,
      trackedBlobBytes: 0,
    });
    this.meter?.rowsWritten("revoke", keys.length + seqKeys.length + anchorKeys.length + 1);
  }

  async close(): Promise<void> {
    await this.storage.close();
  }

  private async hasAnchor(hashHex: string): Promise<boolean> {
    return (await this.storage.getProtocolObject(SCOPE, `${ANCHOR_PREFIX}${hashHex}`, null)) !== null;
  }

  private async listAnchorKeys(): Promise<string[]> {
    if (!this.storage.listProtocolObjectKeys) return [];
    const all = await this.storage.listProtocolObjectKeys(SCOPE);
    return all.filter((k) => k.startsWith(ANCHOR_PREFIX));
  }

  private async listEpochTransitionKeys(): Promise<string[]> {
    if (!this.storage.listProtocolObjectKeys) return [];
    const all = await this.storage.listProtocolObjectKeys(SCOPE);
    return all.filter((k) => k.startsWith(EPOCH_TX_PREFIX));
  }

  private async getEventIndexByHash(hashHex: string): Promise<PersistedEventIndex | null> {
    return (await this.storage.getProtocolObject(
      SCOPE,
      `${EVENT_PREFIX}${hashHex}`,
      null,
    )) as PersistedEventIndex | null;
  }

  private async listEventKeys(): Promise<string[]> {
    if (!this.storage.listProtocolObjectKeys) return [];
    const all = await this.storage.listProtocolObjectKeys(SCOPE);
    return all.filter((k) => k.startsWith(EVENT_PREFIX));
  }

  private async listSeqKeys(): Promise<string[]> {
    if (!this.storage.listProtocolObjectKeys) return [];
    return this.storage.listProtocolObjectKeys(SEQ_SCOPE);
  }
}

export interface BlindRoomDurableObjectStateLike {
  readonly storage: DurableObjectStorageLike & {
    readonly sql: DurableObjectSqlStorageLike & {
      readonly databaseSize: number;
    };
  };
}

/**
 * Factory creating a `BlindRoomStore` backed by Cloudflare Durable Objects
 * `SqlStorage` via `@badtower/station-core` storage (zero `node:*` imports,
 * preserves WebSocket Hibernation).
 */
export function createDurableObjectBlindRoomStore(
  ctx: BlindRoomDurableObjectStateLike,
  options: {
    capacityBytes: () => number;
    meter?: StoreMeter;
    binaryTokenDomain?: Uint8Array;
    tablePrefix?: string;
    enforceReplayWindow?: boolean;
    maxClockSkewMs?: number;
    nowMs?: () => number;
  },
): BlindRoomStore {
  const storage = createDurableObjectSqliteStoragePort(ctx.storage, {
    ...(options.tablePrefix !== undefined ? { tablePrefix: options.tablePrefix } : {}),
  });
  return new BlindRoomStore({
    storage,
    capacityBytes: options.capacityBytes,
    databaseBytes: () => ctx.storage.sql.databaseSize,
    ...(options.meter !== undefined ? { meter: options.meter } : {}),
    ...(options.binaryTokenDomain !== undefined
      ? { binaryTokenDomain: options.binaryTokenDomain }
      : {}),
    ...(options.enforceReplayWindow !== undefined
      ? { enforceReplayWindow: options.enforceReplayWindow }
      : {}),
    ...(options.maxClockSkewMs !== undefined
      ? { maxClockSkewMs: options.maxClockSkewMs }
      : {}),
    ...(options.nowMs !== undefined ? { nowMs: options.nowMs } : {}),
  });
}

export { createBlindCommit };
