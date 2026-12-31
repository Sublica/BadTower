/**
 * Station-owned zero-`node:*` storage ports (`memory` and Cloudflare Durable
 * Objects `SqlStorage`) and blind-room Hash-DAG + O(log N) Merkle frontier
 * tracker backed by pure zero-I/O `pactium`.
 */
import {
  PACTIUM_PROTOCOL,
  PACTIUM_SCHEMA_VERSION,
  canonicalDecode,
  canonicalEncode,
  cidForBytes,
  createCompactRange,
  createId,
  createStructuredFactPolicy,
  createSubtreeConsistencyProof,
  createSubtreeInclusionProof,
  createVerificationFailure,
  decodeStrictStandardBase64,
  emptyTreeHash,
  ledgerLeafHash,
  normalizeCanonicalValue,
  planDagCausalCompaction,
  validateBlindCommitAgainstPolicy,
  validateProofPolicyConfig,
  verifyDagConsistency as verifyDagGraph,
  verifyLedgerConsistencyProof,
  verifySnapshotProof,
  type BlindCommit,
  type DagConsistencyResult,
  type LedgerInclusionProof,
  type PactiumCanonicalValue,
  type PactiumLedgerHead,
  type PactiumRecord,
  type PactiumVerificationFailure,
  type ProofPolicyConfig,
  type SnapshotDeltaEntry,
  type SnapshotProof,
} from "pactium";

export interface BlindRoomStoragePort {
  readonly protocol: string;
  readonly schema: string;
  readonly dataDir: string;
  readonly inMemory: boolean;
  readonly storageBackend: string;
  readonly atomicTransactions?: boolean;
  initialize(): Promise<void>;
  close(): Promise<void>;
  putBlock(value: unknown, options?: PactiumRecord): Promise<PactiumRecord>;
  getBlock(cid: string): Promise<(PactiumRecord & { bytes?: Uint8Array }) | null>;
  hasBlock(cid: string): Promise<boolean>;
  putProtocolObject(scope: string, key: string, value: unknown): Promise<PactiumCanonicalValue>;
  getProtocolObject(scope: string, key: string, fallback?: unknown): Promise<unknown>;
  deleteProtocolObject?(scope: string, key: string): Promise<void>;
  listProtocolObjectKeys?(scope: string): Promise<string[]>;
  collectGarbage?(options?: {
    roots?: string[];
    retain?: string[];
    sweepKinds?: string[];
    allowUnrestrictedSweep?: boolean;
    createdBefore?: string;
    dryRun?: boolean;
  }): Promise<PactiumRecord>;
  reclaimDatabasePages?(options?: { pages?: number }): Promise<PactiumRecord>;
  withWriteLock?<T>(task: () => T | Promise<T>): Promise<T>;
}

export type DurableObjectSqlValue = ArrayBuffer | string | number | null;

export interface DurableObjectSqlCursor<
  T extends Record<string, DurableObjectSqlValue> = Record<string, DurableObjectSqlValue>,
> extends Iterable<T> {
  toArray(): T[];
  one?(): T;
}

export interface DurableObjectSqlStorageLike {
  exec<T extends Record<string, DurableObjectSqlValue> = Record<string, DurableObjectSqlValue>>(
    query: string,
    ...bindings: unknown[]
  ): DurableObjectSqlCursor<T>;
}

export interface DurableObjectStorageLike {
  sql: DurableObjectSqlStorageLike;
  transactionSync?<T>(closure: () => T): T;
}

export interface DurableObjectSqliteStorageOptions {
  readonly tablePrefix?: string;
  readonly dataDir?: string;
}

export interface DurableObjectSqliteStoragePort extends BlindRoomStoragePort {
  runTransactionSync<T>(closure: () => T): T;
  putBlockSync(value: unknown, options?: PactiumRecord): PactiumRecord;
  putProtocolObjectSync(scope: string, key: string, value: unknown): PactiumCanonicalValue;
  getProtocolObjectSync(scope: string, key: string, fallback?: unknown): unknown;
  deleteProtocolObjectSync(scope: string, key: string): void;
}

const IDENTIFIER_PATTERN = /^[a-zA-Z_][a-zA-Z0-9_]{0,31}$/u;
const HEX_64 = /^[0-9a-f]{64}$/u;

function nowIso(): string {
  return new Date().toISOString();
}

function asArray<T = unknown>(value: unknown): T[] {
  return Array.isArray(value) ? (value as T[]) : [];
}

function asRecord(value: unknown): PactiumRecord {
  if (!value || typeof value !== "object" || Array.isArray(value)) return {};
  return value as PactiumRecord;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function compareUtf16(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function isValidHexHash(hash: unknown): hash is string {
  return typeof hash === "string" && HEX_64.test(hash.replace(/^sha256:/u, ""));
}

export function parseBlockRefs(text: string): string[] {
  const refs: unknown = JSON.parse(text);
  if (!Array.isArray(refs) || !refs.every((ref) => typeof ref === "string" && ref.length > 0)) {
    throw new Error("Corrupt block refs_json: expected an array of reference strings.");
  }
  return refs;
}

interface StoredMemoryBlock {
  cid: string;
  kind: string;
  codec: string;
  refs: string[];
  createdAt: string;
  byteLength: number;
  bytes: Uint8Array;
  isRaw: boolean;
}

function cloneCanonical(value: unknown): unknown {
  if (value === null || value === undefined || typeof value !== "object") return value;
  if (value instanceof Uint8Array) return value.slice();
  return canonicalDecode(canonicalEncode(value));
}

export function createMemoryStoragePort(
  options: { readonly dataDir?: string | undefined } = {},
): BlindRoomStoragePort {
  const blocks = new Map<string, StoredMemoryBlock>();
  const objects = new Map<string, Map<string, PactiumCanonicalValue>>();
  let closed = false;
  let lockTail: Promise<void> = Promise.resolve();

  function assertOpen(): void {
    if (closed) {
      const error = new Error("Blind-room memory storage is closed.") as Error & { code?: string };
      error.code = "PACTIUM_STORAGE_CLOSED";
      throw error;
    }
  }

  function scopeMap(scope: string, create: boolean): Map<string, PactiumCanonicalValue> | null {
    let map = objects.get(scope);
    if (!map && create) {
      map = new Map<string, PactiumCanonicalValue>();
      objects.set(scope, map);
    }
    return map ?? null;
  }

  return {
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    dataDir: options.dataDir ?? ":memory:",
    inMemory: true,
    storageBackend: "memory",
    atomicTransactions: true,

    async initialize(): Promise<void> {
      assertOpen();
    },

    async close(): Promise<void> {
      closed = true;
    },

    async putBlock(value: unknown, opts: PactiumRecord = {}): Promise<PactiumRecord> {
      assertOpen();
      const isRaw = value instanceof Uint8Array;
      const bytes = isRaw ? value.slice() : canonicalEncode(value);
      const cid = cidForBytes(bytes);
      const refs = [...new Set(asArray<string>(opts["refs"]).map(String).filter(Boolean))].sort();
      const existing = blocks.get(cid);
      if (existing) {
        return {
          cid: existing.cid,
          kind: existing.kind,
          codec: existing.codec,
          refs: [...existing.refs],
          byteLength: existing.byteLength,
          createdAt: existing.createdAt,
          existed: true,
        };
      }
      const record: StoredMemoryBlock = {
        cid,
        kind: String(opts["kind"] || (isRaw ? "raw" : "canonical")),
        codec: String(opts["codec"] || (isRaw ? "raw-bytes" : "pactium-jcs")),
        refs,
        createdAt: typeof opts["createdAt"] === "string" ? opts["createdAt"] : nowIso(),
        byteLength: bytes.byteLength,
        bytes,
        isRaw,
      };
      blocks.set(cid, record);
      return {
        cid: record.cid,
        kind: record.kind,
        codec: record.codec,
        refs: [...record.refs],
        byteLength: record.byteLength,
        createdAt: record.createdAt,
        existed: false,
      };
    },

    async getBlock(cid: string): Promise<(PactiumRecord & { bytes?: Uint8Array }) | null> {
      assertOpen();
      const record = blocks.get(cid);
      if (!record) return null;
      return {
        cid: record.cid,
        kind: record.kind,
        codec: record.codec,
        refs: [...record.refs],
        byteLength: record.byteLength,
        createdAt: record.createdAt,
        bytes: record.bytes.slice(),
        value: record.isRaw ? undefined : canonicalDecode(record.bytes),
      };
    },

    async hasBlock(cid: string): Promise<boolean> {
      assertOpen();
      return blocks.has(cid);
    },

    async putProtocolObject(
      scope: string,
      key: string,
      value: unknown,
    ): Promise<PactiumCanonicalValue> {
      assertOpen();
      const normalized = normalizeCanonicalValue(value);
      scopeMap(scope, true)!.set(key, normalized);
      return normalizeCanonicalValue(normalized);
    },

    async getProtocolObject(scope: string, key: string, fallback: unknown = null): Promise<unknown> {
      assertOpen();
      const map = scopeMap(scope, false);
      if (!map || !map.has(key)) return fallback;
      return cloneCanonical(map.get(key));
    },

    async deleteProtocolObject(scope: string, key: string): Promise<void> {
      assertOpen();
      scopeMap(scope, false)?.delete(key);
    },

    async listProtocolObjectKeys(scope: string): Promise<string[]> {
      assertOpen();
      const map = scopeMap(scope, false);
      return map ? [...map.keys()].sort() : [];
    },

    async collectGarbage(opts = {}): Promise<PactiumRecord> {
      assertOpen();
      const roots = [...asArray<string>(opts.roots), ...asArray<string>(opts.retain)].filter(Boolean);
      const reachable = new Set<string>();
      const queue = [...roots];
      while (queue.length > 0) {
        const cid = queue.shift()!;
        if (reachable.has(cid)) continue;
        const block = blocks.get(cid);
        if (!block) continue;
        reachable.add(cid);
        for (const ref of block.refs) {
          if (!reachable.has(ref)) queue.push(ref);
        }
      }
      const allowUnrestricted = opts.allowUnrestrictedSweep === true;
      const hasExplicitSweepKinds = Array.isArray(opts.sweepKinds);
      const sweepKinds = hasExplicitSweepKinds ? new Set(opts.sweepKinds) : null;
      const dryRun = opts.dryRun !== false;
      if ((!hasExplicitSweepKinds && !allowUnrestricted) || (hasExplicitSweepKinds && sweepKinds!.size === 0)) {
        return { dryRun, reachableCount: reachable.size, sweptCount: 0, sweptCids: [] };
      }
      const swept: string[] = [];
      for (const [cid, rec] of blocks.entries()) {
        if (reachable.has(cid)) continue;
        if (sweepKinds && !sweepKinds.has(rec.kind)) continue;
        if (opts.createdBefore && rec.createdAt >= opts.createdBefore) continue;
        swept.push(cid);
        if (!dryRun) blocks.delete(cid);
      }
      return { dryRun, reachableCount: reachable.size, sweptCount: swept.length, sweptCids: swept };
    },

    async reclaimDatabasePages(): Promise<PactiumRecord> {
      assertOpen();
      return { reclaimed: 0, supported: false };
    },

    async withWriteLock<T>(task: () => T | Promise<T>): Promise<T> {
      assertOpen();
      let release!: () => void;
      const next = new Promise<void>((resolve) => {
        release = resolve;
      });
      const prev = lockTail;
      lockTail = prev.then(() => next);
      await prev;
      const blocksSnapshot = new Map<string, StoredMemoryBlock>();
      for (const [cid, rec] of blocks.entries()) {
        blocksSnapshot.set(cid, { ...rec, refs: [...rec.refs], bytes: rec.bytes.slice() });
      }
      const objectsSnapshot = new Map<string, Map<string, PactiumCanonicalValue>>();
      for (const [scope, map] of objects.entries()) {
        const clonedScope = new Map<string, PactiumCanonicalValue>();
        for (const [k, v] of map.entries()) {
          clonedScope.set(k, canonicalDecode(canonicalEncode(v)));
        }
        objectsSnapshot.set(scope, clonedScope);
      }
      try {
        return await task();
      } catch (err) {
        blocks.clear();
        for (const [cid, rec] of blocksSnapshot.entries()) {
          blocks.set(cid, rec);
        }
        objects.clear();
        for (const [scope, map] of objectsSnapshot.entries()) {
          objects.set(scope, map);
        }
        throw err;
      } finally {
        release();
      }
    },
  };
}

function resolveSqlTarget(target: DurableObjectSqlStorageLike | DurableObjectStorageLike): {
  sql: DurableObjectSqlStorageLike;
  transactionSync?: (<T>(closure: () => T) => T) | undefined;
} {
  if ("sql" in target && target.sql && typeof target.sql.exec === "function") {
    return {
      sql: target.sql,
      transactionSync:
        typeof target.transactionSync === "function"
          ? target.transactionSync.bind(target)
          : undefined,
    };
  }
  if ("exec" in target && typeof target.exec === "function") {
    return { sql: target };
  }
  throw new TypeError("Expected a Cloudflare Durable Objects SqlStorage or DurableObjectStorage instance.");
}

function toBytesFromSqlValue(raw: unknown): Uint8Array {
  if (raw instanceof Uint8Array) return raw.slice();
  if (raw instanceof ArrayBuffer) return new Uint8Array(raw).slice();
  if (ArrayBuffer.isView(raw)) {
    return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength).slice();
  }
  if (typeof raw === "string") {
    const decoded = decodeStrictStandardBase64(raw);
    if (decoded) return decoded;
  }
  throw new Error("Unexpected SQLite blob representation in Durable Object SqlStorage.");
}

export function createDurableObjectSqliteStoragePort(
  target: DurableObjectSqlStorageLike | DurableObjectStorageLike,
  options: DurableObjectSqliteStorageOptions = {},
): DurableObjectSqliteStoragePort {
  const { sql, transactionSync } = resolveSqlTarget(target);
  const prefix = options.tablePrefix ?? "pactium";
  if (!IDENTIFIER_PATTERN.test(prefix)) {
    throw new TypeError(`Invalid tablePrefix: ${prefix}`);
  }
  const blocksTable = `${prefix}_blocks`;
  const objectsTable = `${prefix}_objects`;
  const metaTable = `${prefix}_meta`;

  let initialized = false;
  let hasLegacyB64Col = false;
  let closed = false;
  let lockTail: Promise<void> = Promise.resolve();

  function assertOpen(): void {
    if (closed) {
      const error = new Error("Durable Object SQLite storage is closed.") as Error & {
        code?: string;
      };
      error.code = "PACTIUM_STORAGE_CLOSED";
      throw error;
    }
  }

  function ensureSchemaSync(): void {
    assertOpen();
    if (initialized) return;
    sql.exec(`CREATE TABLE IF NOT EXISTS ${metaTable} (key TEXT PRIMARY KEY, value TEXT NOT NULL)`);
    sql.exec(
      `CREATE TABLE IF NOT EXISTS ${blocksTable} (
        cid TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        codec TEXT NOT NULL,
        refs_json TEXT NOT NULL,
        byte_length INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        is_raw INTEGER NOT NULL,
        payload BLOB NOT NULL
      )`,
    );
    const cols = sql
      .exec<{ name: string }>(`SELECT name FROM pragma_table_info('${blocksTable}')`)
      .toArray()
      .map((c) => c.name);
    const hasPayloadCol = cols.includes("payload");
    hasLegacyB64Col = cols.includes("payload_b64");
    if (!hasPayloadCol) {
      sql.exec(`ALTER TABLE ${blocksTable} ADD COLUMN payload BLOB`);
    }
    sql.exec(`CREATE INDEX IF NOT EXISTS ${blocksTable}_kind_idx ON ${blocksTable}(kind)`);
    sql.exec(
      `CREATE TABLE IF NOT EXISTS ${objectsTable} (
        scope TEXT NOT NULL,
        key TEXT NOT NULL,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (scope, key)
      )`,
    );
    const metaRows = sql
      .exec<{ value: string }>(`SELECT value FROM ${metaTable} WHERE key = ?`, "schema")
      .toArray();
    if (metaRows.length === 0) {
      sql.exec(`INSERT INTO ${metaTable} (key, value) VALUES (?, ?)`, "protocol", PACTIUM_PROTOCOL);
      sql.exec(`INSERT INTO ${metaTable} (key, value) VALUES (?, ?)`, "schema", PACTIUM_SCHEMA_VERSION);
    } else if (metaRows[0]?.value !== PACTIUM_SCHEMA_VERSION) {
      throw new Error(
        `Schema mismatch in Durable Object SqlStorage: expected ${PACTIUM_SCHEMA_VERSION}, got ${metaRows[0]?.value}.`,
      );
    }
    initialized = true;
  }

  function runTransactionSync<T>(closure: () => T): T {
    ensureSchemaSync();
    if (transactionSync) {
      return transactionSync(closure);
    }
    return closure();
  }

  function putBlockSync(value: unknown, opts: PactiumRecord = {}): PactiumRecord {
    ensureSchemaSync();
    const isRaw = value instanceof Uint8Array;
    const bytes = isRaw ? value : canonicalEncode(value);
    const cid = cidForBytes(bytes);
    const existing = sql
      .exec<{
        cid: string;
        kind: string;
        codec: string;
        refs_json: string;
        byte_length: number;
        created_at: string;
      }>(
        `SELECT cid, kind, codec, refs_json, byte_length, created_at FROM ${blocksTable} WHERE cid = ?`,
        cid,
      )
      .toArray();
    if (existing.length > 0) {
      const row = existing[0]!;
      return {
        cid: row.cid,
        kind: row.kind,
        codec: row.codec,
        refs: parseBlockRefs(row.refs_json),
        byteLength: Number(row.byte_length),
        createdAt: row.created_at,
        existed: true,
      };
    }
    const refs = [...new Set(asArray<string>(opts["refs"]).map(String).filter(Boolean))].sort();
    const kind = String(opts["kind"] || (isRaw ? "raw" : "canonical"));
    const codec = String(opts["codec"] || (isRaw ? "raw-bytes" : "pactium-jcs"));
    const createdAt = typeof opts["createdAt"] === "string" ? opts["createdAt"] : nowIso();
    const payloadBlob = bytes.slice();
    if (hasLegacyB64Col) {
      sql.exec(
        `INSERT INTO ${blocksTable} (cid, kind, codec, refs_json, byte_length, created_at, is_raw, payload, payload_b64)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        cid,
        kind,
        codec,
        JSON.stringify(refs),
        bytes.byteLength,
        createdAt,
        isRaw ? 1 : 0,
        payloadBlob,
        "",
      );
    } else {
      sql.exec(
        `INSERT INTO ${blocksTable} (cid, kind, codec, refs_json, byte_length, created_at, is_raw, payload)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        cid,
        kind,
        codec,
        JSON.stringify(refs),
        bytes.byteLength,
        createdAt,
        isRaw ? 1 : 0,
        payloadBlob,
      );
    }
    return {
      cid,
      kind,
      codec,
      refs,
      byteLength: bytes.byteLength,
      createdAt,
      existed: false,
    };
  }

  function putProtocolObjectSync(
    scope: string,
    key: string,
    value: unknown,
  ): PactiumCanonicalValue {
    ensureSchemaSync();
    const normalized = normalizeCanonicalValue(value);
    const encoded = new TextDecoder().decode(canonicalEncode(normalized));
    sql.exec(
      `INSERT INTO ${objectsTable} (scope, key, value_json, updated_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(scope, key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`,
      scope,
      key,
      encoded,
      nowIso(),
    );
    return canonicalDecode(encoded);
  }

  function getProtocolObjectSync(scope: string, key: string, fallback: unknown = null): unknown {
    ensureSchemaSync();
    const rows = sql
      .exec<{ value_json: string }>(
        `SELECT value_json FROM ${objectsTable} WHERE scope = ? AND key = ?`,
        scope,
        key,
      )
      .toArray();
    if (rows.length === 0) return fallback;
    return canonicalDecode(rows[0]!.value_json);
  }

  function deleteProtocolObjectSync(scope: string, key: string): void {
    ensureSchemaSync();
    sql.exec(`DELETE FROM ${objectsTable} WHERE scope = ? AND key = ?`, scope, key);
  }

  return {
    protocol: PACTIUM_PROTOCOL,
    schema: PACTIUM_SCHEMA_VERSION,
    dataDir: options.dataDir ?? "do-sqlite://durable-object",
    inMemory: false,
    storageBackend: "do-sqlite",
    atomicTransactions: true,

    runTransactionSync,
    putBlockSync,
    putProtocolObjectSync,
    getProtocolObjectSync,
    deleteProtocolObjectSync,

    async initialize(): Promise<void> {
      ensureSchemaSync();
    },

    async close(): Promise<void> {
      closed = true;
    },

    async putBlock(value: unknown, opts: PactiumRecord = {}): Promise<PactiumRecord> {
      return putBlockSync(value, opts);
    },

    async getBlock(cid: string): Promise<(PactiumRecord & { bytes?: Uint8Array }) | null> {
      ensureSchemaSync();
      const selectCols = hasLegacyB64Col
        ? "cid, kind, codec, refs_json, byte_length, created_at, is_raw, payload, payload_b64"
        : "cid, kind, codec, refs_json, byte_length, created_at, is_raw, payload";
      const rows = sql
        .exec<{
          cid: string;
          kind: string;
          codec: string;
          refs_json: string;
          byte_length: number;
          created_at: string;
          is_raw: number;
          payload: ArrayBuffer | string | null;
          payload_b64: string | null;
        }>(`SELECT ${selectCols} FROM ${blocksTable} WHERE cid = ?`, cid)
        .toArray();
      if (rows.length === 0) return null;
      const row = rows[0]!;
      const rawPayload =
        row.payload !== null && row.payload !== undefined ? row.payload : row.payload_b64;
      const bytes = toBytesFromSqlValue(rawPayload);
      const isRaw = Number(row.is_raw) === 1;
      return {
        cid: row.cid,
        kind: row.kind,
        codec: row.codec,
        refs: parseBlockRefs(row.refs_json),
        byteLength: Number(row.byte_length),
        createdAt: row.created_at,
        bytes,
        value: isRaw ? undefined : canonicalDecode(bytes),
      };
    },

    async hasBlock(cid: string): Promise<boolean> {
      ensureSchemaSync();
      const rows = sql
        .exec<{ cid: string }>(`SELECT cid FROM ${blocksTable} WHERE cid = ?`, cid)
        .toArray();
      return rows.length > 0;
    },

    async putProtocolObject(
      scope: string,
      key: string,
      value: unknown,
    ): Promise<PactiumCanonicalValue> {
      return putProtocolObjectSync(scope, key, value);
    },

    async getProtocolObject(scope: string, key: string, fallback: unknown = null): Promise<unknown> {
      return getProtocolObjectSync(scope, key, fallback);
    },

    async deleteProtocolObject(scope: string, key: string): Promise<void> {
      ensureSchemaSync();
      sql.exec(`DELETE FROM ${objectsTable} WHERE scope = ? AND key = ?`, scope, key);
    },

    async listProtocolObjectKeys(scope: string): Promise<string[]> {
      ensureSchemaSync();
      const rows = sql
        .exec<{ key: string }>(
          `SELECT key FROM ${objectsTable} WHERE scope = ? ORDER BY key ASC`,
          scope,
        )
        .toArray();
      return rows.map((r) => r.key);
    },

    async collectGarbage(opts = {}): Promise<PactiumRecord> {
      ensureSchemaSync();
      const dryRun = opts.dryRun !== false;
      const allowUnrestricted = opts.allowUnrestrictedSweep === true;
      const hasExplicitSweepKinds = Array.isArray(opts.sweepKinds);
      const sweepKinds = hasExplicitSweepKinds ? new Set(opts.sweepKinds) : null;

      const executeSweep = (): PactiumRecord => {
        const roots = [...asArray<string>(opts.roots), ...asArray<string>(opts.retain)].filter(Boolean);
        const reachable = new Set<string>();
        const queue = [...roots];
        while (queue.length > 0) {
          const cid = queue.shift()!;
          if (reachable.has(cid)) continue;
          const rows = sql
            .exec<{ refs_json: string }>(`SELECT refs_json FROM ${blocksTable} WHERE cid = ?`, cid)
            .toArray();
          if (rows.length === 0) continue;
          reachable.add(cid);
          for (const ref of parseBlockRefs(rows[0]!.refs_json)) {
            if (!reachable.has(ref)) queue.push(ref);
          }
        }
        if ((!hasExplicitSweepKinds && !allowUnrestricted) || (hasExplicitSweepKinds && sweepKinds!.size === 0)) {
          return { dryRun, reachableCount: reachable.size, sweptCount: 0, sweptCids: [] };
        }
        const allRows = sql
          .exec<{ cid: string; kind: string; created_at: string; refs_json: string }>(
            `SELECT cid, kind, created_at, refs_json FROM ${blocksTable}`,
          )
          .toArray();
        const swept: string[] = [];
        for (const row of allRows) parseBlockRefs(row.refs_json);
        for (const row of allRows) {
          if (reachable.has(row.cid)) continue;
          if (sweepKinds && !sweepKinds.has(row.kind)) continue;
          if (opts.createdBefore && row.created_at >= opts.createdBefore) continue;
          swept.push(row.cid);
          if (!dryRun) {
            sql.exec(`DELETE FROM ${blocksTable} WHERE cid = ?`, row.cid);
          }
        }
        return { dryRun, reachableCount: reachable.size, sweptCount: swept.length, sweptCids: swept };
      };

      return dryRun ? executeSweep() : runTransactionSync(executeSweep);
    },

    async reclaimDatabasePages(): Promise<PactiumRecord> {
      ensureSchemaSync();
      return { reclaimed: 0, supported: false };
    },

    async withWriteLock<T>(task: () => T | Promise<T>): Promise<T> {
      ensureSchemaSync();
      let release!: () => void;
      const next = new Promise<void>((resolve) => {
        release = resolve;
      });
      const prev = lockTail;
      lockTail = prev.then(() => next);
      await prev;
      try {
        return await task();
      } finally {
        release();
      }
    },
  };
}

/* -------------------------------------------------------------------------- */
/* Blind-Room Hash-DAG & O(log N) Merkle Frontier Tracker                     */
/* -------------------------------------------------------------------------- */

const SCOPE_DAG_COMMIT = "core:dag-commit";
const SCOPE_DAG_META = "core:dag-meta";
const SCOPE_DAG_COMPACTION = "core:dag-compaction";
const SCOPE_DAG_CHILD = "core:dag-child";

export interface PersistedDagMeta {
  readonly commitCount: number;
  readonly heads: readonly string[];
  readonly compactedAnchors: readonly string[];
  readonly nextSeq: number;
  readonly firstSeq: number;
  readonly initialized: true;
}

export const EMPTY_DAG: PersistedDagMeta = {
  commitCount: 0, heads: [], compactedAnchors: [], nextSeq: 1, firstSeq: 1, initialized: true,
};

export type SnapshotCheck = {
  proof: SnapshotProof;
  deltas?: readonly SnapshotDeltaEntry[];
  expectedPrevStateRoot?: string;
  now?: string;
};

// All room mutations take the storage lock once. Memory and Node already
// roll back on throw. DO SQLite needs one synchronous publication boundary.
export async function roomTransaction<T>(
  storage: BlindRoomStoragePort,
  task: (port: BlindRoomStoragePort) => Promise<T>,
): Promise<T> {
  await storage.initialize();
  async function run(): Promise<T> {
    if (!isSyncStorage(storage)) return task(storage);
    const sql = storage;
    const pending = new Map<string, Map<string, PactiumCanonicalValue | undefined>>();
    const writes: Array<() => void> = [];
    const cleanup: Array<() => Promise<unknown>> = [];
    const stagedBlocks = new Set<string>();
    function stage(scope: string, key: string, value: PactiumCanonicalValue | undefined): void {
      let changes = pending.get(scope);
      if (!changes) {
        changes = new Map();
        pending.set(scope, changes);
      }
      changes.set(key, value);
      writes.push(() => {
        if (value === undefined) sql.deleteProtocolObjectSync(scope, key);
        else sql.putProtocolObjectSync(scope, key, value);
      });
    }
    const result = await task({
      ...sql,
      async putBlock(value, opts) {
        const bytes = value instanceof Uint8Array ? value : canonicalEncode(value);
        const cid = cidForBytes(bytes);
        const existed = stagedBlocks.has(cid) || await sql.hasBlock(cid);
        if (!existed) {
          stagedBlocks.add(cid);
          writes.push(() => { sql.putBlockSync(value, opts); });
        }
        return { cid, byteLength: bytes.length, existed };
      },
      async putProtocolObject(scope, key, value) {
        const normalized = normalizeCanonicalValue(value);
        stage(scope, key, normalized);
        return normalized;
      },
      async deleteProtocolObject(scope, key) { stage(scope, key, undefined); },
      async getProtocolObject(scope, key, fallback = null) {
        const changes = pending.get(scope);
        if (!changes?.has(key)) return sql.getProtocolObjectSync(scope, key, fallback);
        const value = changes.get(key);
        return value === undefined ? fallback : value;
      },
      async listProtocolObjectKeys(scope) {
        const keys = new Set(await sql.listProtocolObjectKeys?.(scope));
        for (const [key, value] of pending.get(scope) ?? []) {
          if (value === undefined) keys.delete(key);
          else keys.add(key);
        }
        return [...keys].sort();
      },
      async collectGarbage(opts) {
        if (sql.collectGarbage) cleanup.push(() => sql.collectGarbage!(opts));
        return {};
      },
    });
    sql.runTransactionSync(() => { for (const write of writes) write(); });
    for (const sweep of cleanup) await sweep();
    return result;
  }
  return storage.withWriteLock ? storage.withWriteLock(run) : run();
}

function isSyncStorage(storage: BlindRoomStoragePort): storage is DurableObjectSqliteStoragePort {
  return "runTransactionSync" in storage && typeof storage.runTransactionSync === "function"
    && "putBlockSync" in storage && typeof storage.putBlockSync === "function"
    && "putProtocolObjectSync" in storage && typeof storage.putProtocolObjectSync === "function"
    && "getProtocolObjectSync" in storage && typeof storage.getProtocolObjectSync === "function"
    && "deleteProtocolObjectSync" in storage && typeof storage.deleteProtocolObjectSync === "function";
}

export interface BlindRoomPactiumTracker {
  readonly policy: ProofPolicyConfig;
  getDagMeta(): Promise<PersistedDagMeta>;
  appendBlindCommit(input: {
    binary?: boolean;
    commit: BlindCommit;
    epochAuthKey?: Uint8Array;
    onBeforeCommit?: () => Promise<readonly PactiumVerificationFailure[] | void>;
    onAfterCommit?: (result: {
      ok: boolean;
      commit: BlindCommit;
      ledgerHead?: PactiumLedgerHead;
      inclusionProof?: LedgerInclusionProof;
      heads: readonly string[];
      failures: readonly PactiumVerificationFailure[];
    }, info: { readonly existed: boolean }) => Promise<void>;
  }): Promise<{
    ok: boolean;
    commit: BlindCommit;
    ledgerHead?: PactiumLedgerHead;
    inclusionProof?: LedgerInclusionProof;
    heads: readonly string[];
    failures: readonly PactiumVerificationFailure[];
  }>;
  getDagCommit(ledgerId: string, commitHash: string): Promise<BlindCommit | null>;
  getDagHeads(ledgerId: string): Promise<readonly string[]>;
  listDagCommits(ledgerId: string): Promise<readonly BlindCommit[]>;
  verifyDagConsistency(input: {
    ledgerId: string;
    trustedHeadHashes?: readonly string[];
    expectedEpochRoots?: Readonly<Record<string, string>>;
  }): Promise<DagConsistencyResult>;
  checkSnapshot(input: SnapshotCheck): Promise<{
    ok: boolean;
    prunedCommitHashes: readonly string[];
    failures: readonly PactiumVerificationFailure[];
  }>;
}

export function createBlindRoomPactiumTracker(options: {
  readonly storage: BlindRoomStoragePort;
  readonly roomIdHex: string;
  readonly policy?: ProofPolicyConfig | undefined;
}): BlindRoomPactiumTracker {
  const storage = options.storage;
  const policy = options.policy
    ? validateProofPolicyConfig(options.policy)
    : createStructuredFactPolicy();
  const ledgerKey = options.roomIdHex;
  const SCOPE_META = `ledger:${ledgerKey}:meta`;
  const SCOPE_ENTRY = `ledger:${ledgerKey}:entry`;
  const SCOPE_NODE = `ledger:${ledgerKey}:node`;
  const SCOPE_HEAD = `ledger:${ledgerKey}:head`;

  const missing = Symbol("absent");

  async function readLedgerMetadata() {
    const raw = await storage.getProtocolObject(SCOPE_META, "state", missing);
    const meta = raw === missing ? { size: 0, rootHash: emptyTreeHash() } : raw;
    if (!isPlainObject(meta)) throw new Error("Corrupt ledger metadata.");
    const size = meta["size"];
    const rootHash = meta["rootHash"];
    if (typeof size !== "number" || !Number.isSafeInteger(size) || size < 0) {
      throw new Error("Corrupt ledger metadata: invalid size.");
    }
    if (!isValidHexHash(rootHash) || (size === 0 && rootHash !== emptyTreeHash())) {
      throw new Error("Corrupt ledger metadata: invalid rootHash.");
    }
    const stored = meta["compactRange"];
    let range: ReturnType<typeof createCompactRange>;
    if (stored !== undefined) {
      if (!isPlainObject(stored) || !Array.isArray(stored["hashes"])) {
        throw new Error("Corrupt ledger frontier: invalid compactRange.");
      }
      if (
        typeof stored["size"] !== "number" ||
        !Number.isSafeInteger(stored["size"]) ||
        stored["size"] !== size
      ) {
        throw new Error(
          `Corrupt ledger frontier: size mismatch (frontier=${String(stored["size"])}, ledger=${size}).`,
        );
      }
      const hashes = stored["hashes"] as string[];
      if (size === 0 && hashes.length !== 0) {
        throw new Error("Corrupt ledger frontier: non-empty frontier for empty ledger.");
      }
      range = size === 0 ? createCompactRange() : createCompactRange({ size, hashes });
    } else if (size === 0) {
      range = createCompactRange();
    } else {
      // Legacy ledger recovery: replay persisted leaf hashes in index order.
      range = createCompactRange();
      for (let i = 0; i < size; i += 1) {
        const entry = await storage.getProtocolObject(SCOPE_ENTRY, String(i), null);
        if (!isPlainObject(entry) || !isValidHexHash(entry["leafHash"])) {
          throw new Error(`Corrupt legacy ledger: missing or invalid leafHash at index ${i}.`);
        }
        range.append(entry["leafHash"]);
      }
    }
    if (range.rootHash() !== rootHash) {
      throw new Error("Corrupt ledger frontier: rootHash mismatch.");
    }
    return { meta, size, rootHash, range };
  }

  function ledgerHead({ meta, size, rootHash }: Awaited<ReturnType<typeof readLedgerMetadata>>): PactiumLedgerHead {
    return {
      protocol: PACTIUM_PROTOCOL,
      schema: PACTIUM_SCHEMA_VERSION,
      ledgerId: ledgerKey,
      size,
      rootHash,
      root: rootHash,
      headId: typeof meta["headId"] === "string" ? meta["headId"] : "",
      previousHeadId: typeof meta["previousHeadId"] === "string" ? meta["previousHeadId"] : "",
      createdAt: typeof meta["createdAt"] === "string" ? meta["createdAt"] : "",
    };
  }

  async function getSubtreeHash(level: number, index: number): Promise<string | null> {
    if (level === 0) {
      const entry = await storage.getProtocolObject(SCOPE_ENTRY, String(index), null);
      if (!isPlainObject(entry) || typeof entry["leafHash"] !== "string") return null;
      return entry["leafHash"];
    }
    const stored = await storage.getProtocolObject(SCOPE_NODE, `${level}:${index}`, null);
    return typeof stored === "string" ? stored : null;
  }

  async function appendLedgerFact(
    fact: PactiumRecord,
    timestamp: string,
  ): Promise<{ head: PactiumLedgerHead; inclusionProof: LedgerInclusionProof }> {
    const metadata = await readLedgerMetadata();
    const previousHead = ledgerHead(metadata);
    const { range } = metadata;
    const index = range.size;
    const leafPayload = normalizeCanonicalValue({
      protocol: PACTIUM_PROTOCOL,
      ledgerId: ledgerKey,
      index,
      timestamp,
      ...fact,
    });
    const leafHash = ledgerLeafHash(leafPayload);
    const eventId = createId("ledger_event", { ledgerId: ledgerKey, index, leafHash });
    await storage.putProtocolObject(SCOPE_ENTRY, String(index), {
      index,
      eventId,
      leafHash,
      leaf: leafPayload,
      createdAt: timestamp,
    });
    const completed = range.append(leafHash);
    for (const node of completed) {
      if (node.level > 0) {
        await storage.putProtocolObject(SCOPE_NODE, `${node.level}:${node.index}`, node.hash);
      }
    }
    const nextSize = range.size;
    const nextRootHash = range.rootHash();
    const headId = createId("ledger_head", {
      ledgerId: ledgerKey,
      size: nextSize,
      rootHash: nextRootHash,
      previousHeadId: previousHead.headId || "",
    });
    const nextHead: PactiumLedgerHead = {
      protocol: PACTIUM_PROTOCOL,
      schema: PACTIUM_SCHEMA_VERSION,
      ledgerId: ledgerKey,
      size: nextSize,
      rootHash: nextRootHash,
      root: nextRootHash,
      headId,
      previousHeadId: previousHead.headId || "",
      createdAt: timestamp,
    };
    await storage.putProtocolObject(SCOPE_HEAD, headId, nextHead);
    await storage.putProtocolObject(SCOPE_META, "state", {
      ...nextHead,
      compactRange: range.snapshot(),
    });
    const inclusionProof = await createSubtreeInclusionProof({
      treeSize: nextSize,
      index,
      expectedRootHash: nextRootHash,
      getSubtreeHash,
    });
    return { head: nextHead, inclusionProof };
  }

  async function loadDagCommitsMap(ledgerId: string): Promise<Map<string, BlindCommit>> {
    const scope = `${SCOPE_DAG_COMMIT}:${ledgerId}`;
    const keys = storage.listProtocolObjectKeys ? await storage.listProtocolObjectKeys(scope) : [];
    const map = new Map<string, BlindCommit>();
    for (const key of keys) {
      const raw = await storage.getProtocolObject(scope, key, null);
      if (raw && typeof raw === "object") {
        const commit = raw as BlindCommit;
        map.set(commit.commitHash, commit);
      }
    }
    return map;
  }

  async function loadCompactionAnchors(ledgerId: string): Promise<string[]> {
    const raw = await storage.getProtocolObject(SCOPE_DAG_COMPACTION, ledgerId, null);
    if (raw && typeof raw === "object") {
      const rec = asRecord(raw);
      if (Array.isArray(rec["compactedAnchors"])) {
        return [...new Set(rec["compactedAnchors"].map(String))].sort(compareUtf16);
      }
    }
    return [];
  }

  async function loadDagMeta(ledgerId: string): Promise<PersistedDagMeta> {
    const raw = await storage.getProtocolObject(SCOPE_DAG_META, ledgerId, null);
    if (isPlainObject(raw) && raw["initialized"] === true && Array.isArray(raw["heads"])
      && typeof raw["nextSeq"] === "number" && typeof raw["firstSeq"] === "number"
      && typeof raw["commitCount"] === "number" && Array.isArray(raw["compactedAnchors"])) {
      return {
        initialized: true,
        heads: raw["heads"].map(String),
        compactedAnchors: raw["compactedAnchors"].map(String),
        nextSeq: raw["nextSeq"],
        firstSeq: raw["firstSeq"],
        commitCount: raw["commitCount"],
      };
    }
    const legacy = asRecord(raw);
    const compactedAnchors = new Set(await loadCompactionAnchors(ledgerId));
    for (const hash of asArray(legacy["compactedAnchors"])) compactedAnchors.add(String(hash));
    const commits = [...(await loadDagCommitsMap(ledgerId)).values()];
    const status = verifyDagGraph({
      commits, topologyMode: policy.topologyMode, compactedAncestorHashes: compactedAnchors,
    });
    let nextSeq = 1;
    let firstSeq = Number.MAX_SAFE_INTEGER;
    for (const commit of commits) {
      nextSeq = Math.max(nextSeq, commit.seq + 2);
      firstSeq = Math.min(firstSeq, commit.seq + 1);
    }
    return {
      initialized: true, commitCount: commits.length, heads: status.heads,
      compactedAnchors: [...compactedAnchors], nextSeq, firstSeq: Math.min(firstSeq, nextSeq),
    };
  }

  return {
    policy,

    getDagMeta: () => loadDagMeta(ledgerKey),

    async appendBlindCommit(input: {
      binary?: boolean;
      commit: BlindCommit;
      epochAuthKey?: Uint8Array;
      onBeforeCommit?: () => Promise<readonly PactiumVerificationFailure[] | void>;
      onAfterCommit?: (result: {
        ok: boolean;
        commit: BlindCommit;
        ledgerHead?: PactiumLedgerHead;
        inclusionProof?: LedgerInclusionProof;
        heads: readonly string[];
        failures: readonly PactiumVerificationFailure[];
      }, info: { readonly existed: boolean }) => Promise<void>;
    }) {
      type AppendResult = {
        ok: boolean;
        commit: BlindCommit;
        ledgerHead?: PactiumLedgerHead;
        inclusionProof?: LedgerInclusionProof;
        heads: readonly string[];
        failures: readonly PactiumVerificationFailure[];
      };
      const { commit, epochAuthKey } = input;
      const ledgerId = ledgerKey;
      if (commit.ledgerId !== ledgerId) throw new Error("commit room id mismatch");
      const dagMeta = await loadDagMeta(ledgerId);
      const commitScope = `${SCOPE_DAG_COMMIT}:${ledgerId}`;

      const lookupMap = new Map<string, BlindCommit>();
      const selfRaw =
        commit && typeof commit.commitHash === "string" && commit.commitHash
          ? await storage.getProtocolObject(commitScope, commit.commitHash, null)
          : null;
      const alreadyExists = Boolean(selfRaw && typeof selfRaw === "object");
      if (alreadyExists) {
        const selfCommit = selfRaw as BlindCommit;
        lookupMap.set(selfCommit.commitHash, selfCommit);
      }

      const declaredParents = Array.isArray(commit?.parentHashes) ? commit.parentHashes : [];
      for (const parentHash of declaredParents) {
        if (typeof parentHash !== "string" || !parentHash || lookupMap.has(parentHash)) continue;
        const parentRaw = await storage.getProtocolObject(commitScope, parentHash, null);
        if (parentRaw && typeof parentRaw === "object") {
          const parentCommit = parentRaw as BlindCommit;
          lookupMap.set(parentCommit.commitHash, parentCommit);
        }
      }

      let linearChildHash: string | null = null;
      if (policy.topologyMode === "linear" && declaredParents.length === 1) {
        const childRaw = await storage.getProtocolObject(
          SCOPE_DAG_CHILD,
          `${ledgerId}:${declaredParents[0]!}`,
          null,
        );
        if (typeof childRaw === "string" && childRaw) {
          linearChildHash = childRaw;
        }
      }

      const validation = validateBlindCommitAgainstPolicy({
        commit,
        // Binary tokens and epoch envelopes were verified against their
        // original wire bytes. Never reinterpret them as Pactium credentials.
        policy: input.binary && policy.blindCommitment ? {
          ...policy,
          blindCommitment: { ...policy.blindCommitment, requireEpochBlindToken: false, requireQuorumOnEpochAdvance: false },
        } : policy,
        existingCommitsByHash: lookupMap,
        existingCommitCount: dagMeta.commitCount,
        existingChildForParent:
          policy.topologyMode === "linear"
            ? (parentHash) => (declaredParents[0] === parentHash ? linearChildHash : null)
            : undefined,
        epochAuthKey,
      });
      const anchors = new Set(dagMeta.compactedAnchors);
      const initialAnchor = "sha256:" + ledgerKey;
      if (input.binary && declaredParents.includes(initialAnchor)) anchors.add(initialAnchor);
      const failures = validation.failures.filter((failure) =>
        !(failure.code === "dag_missing_parent" && failure.evidenceRef !== undefined
          && anchors.has(failure.evidenceRef)));
      if (failures.length > 0) {
        return {
          ok: false,
          commit,
          heads: Object.freeze([...dagMeta.heads]),
          failures,
        };
      }

      if (!alreadyExists) {
        if (input.onBeforeCommit) {
          const abortFailures = await input.onBeforeCommit();
          if (abortFailures && abortFailures.length > 0) {
            return {
              ok: false,
              commit,
              heads: Object.freeze([...dagMeta.heads]),
              failures: abortFailures,
            };
          }
        }
        await storage.putProtocolObject(commitScope, commit.commitHash, commit);
        const parentSet = new Set(commit.parentHashes);
        const nextHeads = dagMeta.heads.filter((h) => !parentSet.has(h));
        if (!nextHeads.includes(commit.commitHash)) {
          nextHeads.push(commit.commitHash);
        }
        nextHeads.sort(compareUtf16);
        const updatedMeta: PersistedDagMeta = {
          commitCount: dagMeta.commitCount + 1,
          nextSeq: Math.max(dagMeta.nextSeq, commit.seq + 2),
          firstSeq: dagMeta.commitCount === 0 ? commit.seq + 1 : Math.min(dagMeta.firstSeq, commit.seq + 1),
          heads: nextHeads,
          compactedAnchors: [...anchors],
          initialized: true,
        };
        await storage.putProtocolObject(SCOPE_DAG_META, ledgerId, updatedMeta);
        if (policy.topologyMode === "linear" && commit.parentHashes.length === 1) {
          await storage.putProtocolObject(
            SCOPE_DAG_CHILD,
            `${ledgerId}:${commit.parentHashes[0]!}`,
            commit.commitHash,
          );
        }

        const appendResult = await appendLedgerFact(
          {
            factType: "blind.commit",
            ledgerId,
            commitHash: commit.commitHash,
            payloadCid: commit.payloadCid,
            epoch: commit.epoch,
            seq: commit.seq,
            stateRoot: commit.stateRoot,
          },
          commit.createdAt,
        );
        const okResult: AppendResult = {
          ok: true,
          commit,
          ledgerHead: appendResult.head,
          inclusionProof: appendResult.inclusionProof,
          heads: Object.freeze(nextHeads),
          failures: [],
        };
        if (input.onAfterCommit) {
          await input.onAfterCommit(okResult, { existed: false });
        }
        return okResult;
      }

      const currentHead = ledgerHead(await readLedgerMetadata());
      const existingResult: AppendResult = {
        ok: true,
        commit,
        ledgerHead: currentHead,
        heads: Object.freeze([...dagMeta.heads]),
        failures: [],
      };
      if (input.onAfterCommit) {
        await input.onAfterCommit(existingResult, { existed: true });
      }
      return existingResult;
    },

    async getDagCommit(ledgerId: string, commitHash: string): Promise<BlindCommit | null> {
      await storage.initialize();
      const raw = await storage.getProtocolObject(`${SCOPE_DAG_COMMIT}:${ledgerId}`, commitHash, null);
      return raw ? (raw as BlindCommit) : null;
    },

    async listDagCommits(ledgerId: string): Promise<readonly BlindCommit[]> {
      await storage.initialize();
      const map = await loadDagCommitsMap(ledgerId);
      return [...map.values()].sort((a, b) => a.seq - b.seq || a.commitHash.localeCompare(b.commitHash));
    },

    async getDagHeads(ledgerId: string): Promise<readonly string[]> {
      await storage.initialize();
      const dagMeta = await loadDagMeta(ledgerId);
      return Object.freeze([...dagMeta.heads]);
    },

    async verifyDagConsistency(input: {
      ledgerId: string;
      trustedHeadHashes?: readonly string[];
      expectedEpochRoots?: Readonly<Record<string, string>>;
    }): Promise<DagConsistencyResult> {
      const commits = await this.listDagCommits(input.ledgerId);
      const dagMeta = await loadDagMeta(input.ledgerId);
      return verifyDagGraph({
        commits,
        topologyMode: policy.topologyMode,
        trustedHeadHashes: input.trustedHeadHashes,
        expectedEpochRoots: input.expectedEpochRoots,
        compactedAncestorHashes: dagMeta.compactedAnchors,
      });
    },

    async checkSnapshot(input) {
      if (input.proof.checkpoint.ledgerId !== ledgerKey) throw new Error("snapshot room id mismatch");
      const verification = verifySnapshotProof(input.proof, policy, {
        expectedPrevStateRoot: input.expectedPrevStateRoot,
        deltas: input.deltas,
        now: input.now,
      });
      if (!verification.ok) {
        return {
          ok: false,
          prunedCommitHashes: [] as string[],
          failures: verification.failures,
        };
      }

      if (policy.snapshotPolicy.requireConsistencyProof) {
        const liveHead = ledgerHead(await readLedgerMetadata());
        const claimedNext = input.proof.nextLedgerHead;
        let ledgerAnchored = false;
        if (claimedNext && Number.isSafeInteger(claimedNext.size) && claimedNext.size >= 0) {
          if (claimedNext.size === liveHead.size) {
            ledgerAnchored = claimedNext.rootHash === liveHead.rootHash;
          } else if (claimedNext.size === 0) {
            ledgerAnchored = claimedNext.rootHash === emptyTreeHash();
          } else if (claimedNext.size < liveHead.size) {
            const liveConsistency = await createSubtreeConsistencyProof({
              firstSize: claimedNext.size,
              secondSize: liveHead.size,
              expectedSecondRootHash: liveHead.rootHash,
              getSubtreeHash,
            });
            ledgerAnchored = verifyLedgerConsistencyProof({
              oldHead: claimedNext,
              newHead: liveHead,
              proof: liveConsistency,
            });
          }
        }
        if (!ledgerAnchored) {
          return {
            ok: false,
            prunedCommitHashes: [] as string[],
            failures: [
              createVerificationFailure({
                layer: "snapshot",
                code: "snapshot_ledger_head_mismatch",
                message: `SnapshotProof.nextLedgerHead (size=${claimedNext?.size}) is not anchored in the live transparency log (size=${liveHead.size}).`,
              }),
            ],
          };
        }
      }

      const cp = input.proof.checkpoint;
      let prunedCommitHashes: readonly string[] = [];

      if (policy.snapshotPolicy.pruneIntermediateDeltas && storage.deleteProtocolObject) {
        const dagMeta = await loadDagMeta(cp.ledgerId);
        const commitsMap = await loadDagCommitsMap(cp.ledgerId);
        const plan = planDagCausalCompaction({
          commits: [...commitsMap.values()],
          topologyMode: policy.topologyMode,
          fromSeq: cp.fromSeq,
          toSeq: cp.toSeq,
          parentHeadHashes: cp.parentHeadHashes,
          deltas: input.deltas,
          priorCompactedAnchors: dagMeta.compactedAnchors,
        });
        if (!plan.ok) {
          return {
            ok: false,
            prunedCommitHashes: [],
            failures: plan.failures,
          };
        }
        prunedCommitHashes = plan.prunedCommitHashes;
      }

      return { ok: true, prunedCommitHashes, failures: [] };
    },

  };
}
