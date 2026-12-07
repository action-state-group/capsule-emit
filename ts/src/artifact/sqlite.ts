// SQLite artifact backend on better-sqlite3. It mirrors the MySQL backend's
// contract: immutable records, byte-identical retry admission, and fail-closed
// reads that verify signer and original digests. The same database file may
// also hold a cll-ts SQLite log in separate tables.
import type { Database } from "better-sqlite3";

import {
  ArtifactError,
  CAPSULE,
  StoreConfig,
  classOf,
  storageChecksum,
  type Artifact,
  type Record,
  type RecordClass,
  type RetentionState,
  type StoreOptions,
  type TxStore,
} from "./record.js";
import {
  normalizePaths,
  type IndexStore,
  type Page,
  type Query,
} from "./lookup.js";
import { SQLITE_INDEX_SCHEMA, SqlIndex, type SqlTx } from "./lookup-sql.js";

const ID_PATTERN = /^[0-9a-f]{64}$/u;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS capsule_store_capsules (
 namespace TEXT NOT NULL,
 capsule_id TEXT NOT NULL,
 capsule_bytes BLOB NOT NULL,
 producer_envelope BLOB NOT NULL,
 record_sha256 TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
 record_class TEXT NOT NULL DEFAULT 'capsule',
 PRIMARY KEY (namespace, capsule_id)
);
CREATE TABLE IF NOT EXISTS capsule_store_artifacts (
 namespace TEXT NOT NULL,
 capsule_id TEXT NOT NULL,
 name TEXT NOT NULL,
 digest_field TEXT NOT NULL,
 content_bytes BLOB NULL,
 content_sha256 TEXT NOT NULL,
 retention_state TEXT NOT NULL CHECK (retention_state IN ('present','purged','never_retained')),
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
 purged_at TEXT NULL,
 PRIMARY KEY (namespace, capsule_id, name),
 FOREIGN KEY (namespace, capsule_id) REFERENCES capsule_store_capsules (namespace, capsule_id),
 CHECK (
   (retention_state = 'present' AND content_bytes IS NOT NULL AND length(content_sha256) = 64 AND purged_at IS NULL)
   OR (retention_state = 'purged' AND content_bytes IS NULL AND length(content_sha256) = 64 AND purged_at IS NOT NULL)
   OR (retention_state = 'never_retained' AND content_bytes IS NULL AND content_sha256 = '' AND purged_at IS NULL)
 )
);
`;

const DIALECT = {
  tablesExist: `SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name IN ('capsule_store_index_paths','capsule_store_index_records','capsule_store_index')`,
  lockShared: "",
  lockUpdate: "",
  insertIgnore: "INSERT OR IGNORE INTO",
};

const CLASS_COLUMN_EXISTS = `SELECT COUNT(*) AS n FROM pragma_table_info('capsule_store_capsules') WHERE name='record_class'`;
const ADD_CLASS_COLUMN = `ALTER TABLE capsule_store_capsules ADD COLUMN record_class TEXT NOT NULL DEFAULT 'capsule'`;

// Asked every time, on the caller's handle: SQLite DDL can be rolled back, so
// a column once seen may be gone again.
function hasClassColumn(db: Database): boolean {
  const row = db.prepare(CLASS_COLUMN_EXISTS).get() as { n: number | bigint };
  return Number(row.n) > 0;
}

function sqlTx(db: Database): SqlTx {
  return {
    all: async (sql, params) =>
      db.prepare(sql).all(...params) as { [column: string]: unknown }[],
    run: async (sql, params) => {
      const result = db.prepare(sql).run(...params);
      return {
        changes: result.changes,
        lastId: BigInt(result.lastInsertRowid),
      };
    },
  };
}

interface CapsuleRow {
  capsule_bytes: Buffer;
  producer_envelope: Buffer;
  record_sha256: string;
  record_class?: unknown;
}

interface ArtifactRow {
  name: string;
  digest_field: string;
  content_bytes: Buffer | null;
  content_sha256: string;
  retention_state: string;
}

function toBytes(value: Buffer): Uint8Array {
  return new Uint8Array(value);
}

function isDatabase(value: unknown): value is Database {
  return typeof (value as { prepare?: unknown }).prepare === "function";
}

function isConstraint(error: unknown): boolean {
  return String((error as { code?: string }).code).startsWith(
    "SQLITE_CONSTRAINT",
  );
}

/**
 * An application-importable SDK, independent of CLI profiles and CLL log IDs.
 * The caller owns the better-sqlite3 handle (opened with `PRAGMA
 * foreign_keys=ON` and at most one in-flight transaction) and the trusted
 * keys. A namespace isolates a collection; it must not implicitly be a log ID.
 */
export class SqliteArtifactStore implements TxStore<Database>, IndexStore {
  private readonly config: StoreConfig;
  private readonly lookup: SqlIndex;

  public constructor(
    private readonly db: Database,
    public readonly namespace: string,
    trusted: readonly Uint8Array[],
    options?: StoreOptions,
  ) {
    this.config = new StoreConfig(namespace, trusted, options);
    // The index runs its statements on this store's own handle.
    this.lookup = new SqlIndex(namespace, DIALECT, async () =>
      hasClassColumn(db),
    );
  }

  /** Creates v1 tables. Run explicitly during provisioning; no existing data is altered. */
  public async init(): Promise<void> {
    this.db.exec(SCHEMA + SQLITE_INDEX_SCHEMA);
  }

  /**
   * Adds the `record_class` column to a database provisioned before it existed;
   * does nothing once it is there. Run during provisioning.
   */
  public async migrate(): Promise<void> {
    if (hasClassColumn(this.db)) return;
    try {
      this.db.exec(ADD_CLASS_COLUMN);
    } catch (error) {
      // Another process migrated first.
      if (!String(error).includes("duplicate column name")) throw error;
    }
  }

  /** Persists an immutable record atomically, accepting byte-identical retries. */
  public async put(record: Record): Promise<void> {
    this.db.exec("BEGIN");
    try {
      await this.putTx(this.db, record);
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  /**
   * Runs the immutable-insert logic on `tx`, a better-sqlite3 handle with an
   * open transaction, without managing the transaction. The caller MUST roll
   * the whole transaction back on error; this method never commits. Await this
   * operation before committing; better-sqlite3 transaction callbacks cannot
   * own an async operation.
   */
  public async putTx(tx: Database, record: Record): Promise<void>;
  /** @deprecated Pass the transaction's handle: `putTx(db, record)`. */
  public async putTx(record: Record): Promise<void>;
  public async putTx(first: Database | Record, second?: Record): Promise<void> {
    const [tx, record] = isDatabase(first) ? [first, second] : [this.db, first];
    if (record === undefined) throw new ArtifactError("invalid", "record");
    const prepared = await this.config.admit(record);
    const hash = storageChecksum(prepared);
    // A capsule record takes the column's default, so it is written the same
    // way before and after migrate.
    const classed = classOf(prepared) !== CAPSULE;
    if (classed && !hasClassColumn(tx))
      throw new Error(
        "capsule_store_capsules has no record_class column: run migrate()",
      );
    try {
      tx.prepare(
        `INSERT INTO capsule_store_capsules
           (namespace,capsule_id,capsule_bytes,producer_envelope,record_sha256${classed ? ",record_class" : ""}) VALUES(?,?,?,?,?${classed ? ",?" : ""})`,
      ).run(
        this.namespace,
        prepared.capsuleId,
        Buffer.from(prepared.capsule),
        Buffer.from(prepared.producerEnvelope),
        hash,
        ...(classed ? [prepared.class] : []),
      );
    } catch (error) {
      if (!isConstraint(error)) throw error;
      const existing = await this.read(tx, prepared.capsuleId);
      if (storageChecksum(existing) !== hash)
        throw new ArtifactError("conflict", "immutable record conflict");
      for (const a of existing.artifacts)
        if (a.state === "purged")
          throw new ArtifactError("purged", "originals were purged");
      return;
    }
    const insert = tx.prepare(
      `INSERT INTO capsule_store_artifacts
       (namespace,capsule_id,name,digest_field,content_bytes,content_sha256,retention_state) VALUES(?,?,?,?,?,?,?)`,
    );
    for (const a of prepared.artifacts)
      insert.run(
        this.namespace,
        prepared.capsuleId,
        a.name,
        a.binding ?? "",
        a.content === undefined ? null : Buffer.from(a.content),
        a.contentSha256 ?? "",
        a.state,
      );
    await this.lookup.admit(
      sqlTx(tx),
      prepared.capsuleId,
      prepared.capsule,
      prepared.class,
    );
  }

  /** Loads a coherent snapshot and verifies authenticity and original digests. */
  public async get(id: string): Promise<Record> {
    if (!ID_PATTERN.test(id)) throw new ArtifactError("invalid", "capsule id");
    this.db.exec("BEGIN");
    try {
      const record = await this.read(this.db, id);
      this.db.exec("COMMIT");
      return record;
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  /**
   * Reads on `tx`, a better-sqlite3 handle with a caller-managed transaction.
   * `lock` is accepted for the shared {@link TxStore} signature and changes
   * nothing: SQLite already serializes writers.
   */
  public async getTx(tx: Database, id: string, lock?: boolean): Promise<Record>;
  /** @deprecated Pass the transaction's handle: `getTx(db, id)`. */
  public async getTx(id: string): Promise<Record>;
  public async getTx(
    first: Database | string,
    second?: string,
    _lock?: boolean,
  ): Promise<Record> {
    if (typeof first === "string") return this.read(this.db, first);
    return this.read(first, second ?? "");
  }

  private async read(tx: Database, id: string): Promise<Record> {
    if (!ID_PATTERN.test(id)) throw new ArtifactError("invalid", "capsule id");
    const classColumn = hasClassColumn(tx) ? ",record_class" : "";
    const capsule = tx
      .prepare(
        `SELECT capsule_bytes,producer_envelope,record_sha256${classColumn} FROM capsule_store_capsules WHERE namespace=? AND capsule_id=?`,
      )
      .get(this.namespace, id) as CapsuleRow | undefined;
    if (capsule === undefined)
      throw new ArtifactError("not_found", "capsule not found");
    const rows = tx
      .prepare(
        `SELECT name,digest_field,content_bytes,content_sha256,retention_state FROM capsule_store_artifacts WHERE namespace=? AND capsule_id=? ORDER BY name`,
      )
      .all(this.namespace, id) as ArtifactRow[];
    const artifacts: Artifact[] = rows.map((row) => ({
      name: row.name,
      binding: row.digest_field as Artifact["binding"],
      content:
        row.content_bytes === null ? undefined : toBytes(row.content_bytes),
      contentSha256: row.content_sha256,
      state: row.retention_state as RetentionState,
    }));
    const record: Record = {
      capsuleId: id,
      capsule: toBytes(capsule.capsule_bytes),
      producerEnvelope: toBytes(capsule.producer_envelope),
      artifacts,
    };
    const stored = classColumn === "" ? CAPSULE : capsule.record_class;
    if (typeof stored !== "string")
      throw new ArtifactError("corrupt", "record_class is not text");
    if (stored !== CAPSULE) record.class = stored as RecordClass;
    if (storageChecksum(record) !== capsule.record_sha256)
      throw new ArtifactError("corrupt", "stored record integrity failure");
    await this.config.verify(record);
    return record;
  }

  /**
   * Deletes business originals, retaining the exact Capsule/envelope, inventory
   * and tombstones. Erasure requires only namespace-scoped existence, not
   * integrity or signer verification.
   */
  public async purge(id: string): Promise<void> {
    if (!ID_PATTERN.test(id)) throw new ArtifactError("invalid", "capsule id");
    this.db.exec("BEGIN");
    try {
      const existing = this.db
        .prepare(
          `SELECT capsule_id FROM capsule_store_capsules WHERE namespace=? AND capsule_id=?`,
        )
        .get(this.namespace, id) as { capsule_id: string } | undefined;
      if (existing === undefined)
        throw new ArtifactError("not_found", "capsule not found");
      this.db
        .prepare(
          `UPDATE capsule_store_artifacts SET content_bytes=NULL, retention_state='purged', purged_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE namespace=? AND capsule_id=? AND retention_state='present'`,
        )
        .run(this.namespace, id);
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  /**
   * Provisions the tables as `init` does, then declares index paths for the
   * namespace and indexes its stored records. The same set again does
   * nothing; a different set is `conflict`.
   */
  public async initIndex(paths: readonly string[]): Promise<void> {
    normalizePaths(paths);
    await this.init();
    await this.inTx((tx) => this.lookup.declare(tx, paths));
  }

  /** Replaces the namespace's declared index paths and rebuilds its index. */
  public async reindex(paths: readonly string[]): Promise<void> {
    normalizePaths(paths);
    await this.init();
    await this.inTx((tx) => this.lookup.reindex(tx, paths));
  }

  /** Returns one page of IDs matching the query, in admission order. */
  public async find(query?: Query): Promise<Page> {
    return this.inTx((tx) => this.lookup.find(tx, query));
  }

  private async inTx<T>(run: (tx: SqlTx) => Promise<T>): Promise<T> {
    this.db.exec("BEGIN");
    try {
      const result = await run(sqlTx(this.db));
      this.db.exec("COMMIT");
      return result;
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }
}
