// MySQL artifact backend on mysql2 (MySQL 8.4/InnoDB). It mirrors the SQLite
// backend's contract: immutable records, byte-identical retry admission, and
// fail-closed reads that verify signer and original digests. The caller owns
// the pool, credentials, TLS, and trusted keys. Configure max_allowed_packet to
// at least twice the store's maxRecordBytes.
import type {
  Pool,
  PoolConnection,
  ResultSetHeader,
  RowDataPacket,
} from "mysql2/promise";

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
import { MYSQL_INDEX_SCHEMA, SqlIndex, type SqlTx } from "./lookup-sql.js";

const ID_PATTERN = /^[0-9a-f]{64}$/u;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS capsule_store_capsules (
 namespace VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 capsule_id CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 capsule_bytes LONGBLOB NOT NULL,
 producer_envelope BLOB NOT NULL,
 record_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 record_class VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'capsule',
 PRIMARY KEY (namespace, capsule_id)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS capsule_store_artifacts (
 namespace VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 capsule_id CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 name VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 digest_field VARCHAR(96) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 content_bytes LONGBLOB NULL,
 content_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 retention_state ENUM('present', 'purged', 'never_retained') NOT NULL,
 created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 purged_at DATETIME(6) NULL,
 PRIMARY KEY (namespace, capsule_id, name),
 CONSTRAINT capsule_store_artifacts_parent FOREIGN KEY (namespace, capsule_id)
   REFERENCES capsule_store_capsules (namespace, capsule_id),
 CONSTRAINT capsule_store_artifacts_content CHECK (
   (retention_state = 'present' AND content_bytes IS NOT NULL AND CHAR_LENGTH(content_sha256) = 64 AND purged_at IS NULL)
   OR (retention_state = 'purged' AND content_bytes IS NULL AND CHAR_LENGTH(content_sha256) = 64 AND purged_at IS NOT NULL)
   OR (retention_state = 'never_retained' AND content_bytes IS NULL AND content_sha256 = '' AND purged_at IS NULL)
 )
) ENGINE=InnoDB;
`;

const DIALECT = {
  tablesExist:
    "SELECT COUNT(*) AS n FROM information_schema.tables WHERE table_schema=DATABASE()" +
    " AND table_name IN ('capsule_store_index_paths','capsule_store_index_records','capsule_store_index')",
  lockShared: " FOR SHARE",
  lockUpdate: " FOR UPDATE",
  insertIgnore: "INSERT IGNORE INTO",
};

const CLASS_COLUMN_EXISTS =
  "SELECT COUNT(*) AS n FROM information_schema.columns WHERE table_schema=DATABASE()" +
  " AND table_name='capsule_store_capsules' AND column_name='record_class'";
const ADD_CLASS_COLUMN =
  "ALTER TABLE capsule_store_capsules ADD COLUMN record_class " +
  "VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'capsule'";

// mysql2 formats a bigint parameter inconsistently across versions; integers
// past 2^53 are not stored here, so pass them as decimal strings.
function sqlTx(connection: PoolConnection): SqlTx {
  const bind = (params: readonly unknown[]): unknown[] =>
    params.map((p) => (typeof p === "bigint" ? p.toString() : p));
  return {
    all: async (sql, params) => {
      const [rows] = await connection.query<RowDataPacket[]>(sql, bind(params));
      return rows;
    },
    run: async (sql, params) => {
      const [result] = await connection.query<ResultSetHeader>(
        sql,
        bind(params),
      );
      return {
        changes: result.affectedRows,
        lastId: BigInt(result.insertId),
      };
    },
  };
}

const DUPLICATE_COLUMN = 1060;
const DUPLICATE_KEY = 1062;
const DEADLOCK = 1213;

function errno(error: unknown): number | undefined {
  return (error as { errno?: number }).errno;
}

function sleep(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function toBytes(value: Buffer): Uint8Array {
  return new Uint8Array(value);
}

/**
 * An application-importable SDK, independent of CLI profiles and CLL log IDs.
 * A namespace isolates a collection; it must not implicitly be a log ID.
 */
export class MysqlArtifactStore implements TxStore<PoolConnection>, IndexStore {
  private readonly config: StoreConfig;
  private readonly lookup: SqlIndex;
  // Set once the record_class column is seen; MySQL DDL commits, so it stays.
  private classColumn = false;

  public constructor(
    private readonly pool: Pool,
    public readonly namespace: string,
    trusted: readonly Uint8Array[],
    options?: StoreOptions,
  ) {
    this.config = new StoreConfig(namespace, trusted, options);
    this.lookup = new SqlIndex(namespace, DIALECT, (tx) =>
      this.hasClassColumn(tx),
    );
  }

  private async hasClassColumn(tx: SqlTx): Promise<boolean> {
    if (this.classColumn) return true;
    const [row] = await tx.all(CLASS_COLUMN_EXISTS, []);
    this.classColumn = Number(row?.n) > 0;
    return this.classColumn;
  }

  /**
   * Creates v1 tables. Run explicitly during provisioning, never within an
   * application transaction: MySQL DDL implicitly commits.
   */
  public async init(): Promise<void> {
    for (const statement of (SCHEMA + MYSQL_INDEX_SCHEMA).split(";")) {
      if (statement.trim() === "") continue;
      await this.pool.query(statement);
    }
  }

  /**
   * Adds the `record_class` column to a database provisioned before it existed;
   * does nothing once it is there. Run during provisioning, never within an
   * application transaction: MySQL DDL implicitly commits.
   */
  public async migrate(): Promise<void> {
    const connection = await this.pool.getConnection();
    try {
      if (await this.hasClassColumn(sqlTx(connection))) return;
      await connection.query(ADD_CLASS_COLUMN);
    } catch (error) {
      // Another process migrated first.
      if (errno(error) !== DUPLICATE_COLUMN) throw error;
    } finally {
      connection.release();
    }
  }

  /** Persists an immutable record atomically, accepting byte-identical retries. */
  public async put(record: Record): Promise<void> {
    for (let attempt = 0; ; attempt += 1) {
      const connection = await this.pool.getConnection();
      try {
        await connection.beginTransaction();
        await this.putTx(connection, record);
        await connection.commit();
        return;
      } catch (error) {
        await connection.rollback();
        if (errno(error) !== DEADLOCK || attempt >= 4) throw error;
      } finally {
        connection.release();
      }
      // Deadlock: the connection is already released above, so we do not hold
      // a pool slot while waiting. Mirror Go retryDeadlock: exponential backoff
      // before replaying our own fully rolled-back transaction on a fresh
      // connection.
      await sleep((1 << attempt) * 10);
    }
  }

  /**
   * Joins a caller-owned transaction on this store's database. The caller MUST
   * roll the whole transaction back on error; this method never commits.
   */
  public async putTx(
    connection: PoolConnection,
    record: Record,
  ): Promise<void> {
    const prepared = await this.config.admit(record);
    const hash = storageChecksum(prepared);
    // A capsule record takes the column's default, so it is written the same
    // way before and after migrate.
    const classed = classOf(prepared) !== CAPSULE;
    if (classed && !(await this.hasClassColumn(sqlTx(connection))))
      throw new Error(
        "capsule_store_capsules has no record_class column: run migrate()",
      );
    try {
      await connection.query(
        `INSERT INTO capsule_store_capsules
         (namespace,capsule_id,capsule_bytes,producer_envelope,record_sha256${classed ? ",record_class" : ""},created_at) VALUES(?,?,?,?,?${classed ? ",?" : ""},UTC_TIMESTAMP(6))`,
        [
          this.namespace,
          prepared.capsuleId,
          Buffer.from(prepared.capsule),
          Buffer.from(prepared.producerEnvelope),
          hash,
          ...(classed ? [prepared.class] : []),
        ],
      );
    } catch (error) {
      if (errno(error) !== DUPLICATE_KEY) throw error;
      // The failed INSERT left a shared lock on the record. Reading it FOR UPDATE
      // would upgrade that lock, and identical puts upgrading together deadlock.
      const existing = await this.read(
        connection,
        prepared.capsuleId,
        DIALECT.lockShared,
      );
      if (storageChecksum(existing) !== hash)
        throw new ArtifactError("conflict", "immutable record conflict");
      for (const a of existing.artifacts)
        if (a.state === "purged")
          throw new ArtifactError("purged", "originals were purged");
      return;
    }
    for (const a of prepared.artifacts)
      await connection.query(
        `INSERT INTO capsule_store_artifacts
         (namespace,capsule_id,name,digest_field,content_bytes,content_sha256,retention_state,created_at) VALUES(?,?,?,?,?,?,?,UTC_TIMESTAMP(6))`,
        [
          this.namespace,
          prepared.capsuleId,
          a.name,
          a.binding ?? "",
          a.content === undefined ? null : Buffer.from(a.content),
          a.contentSha256 ?? "",
          a.state,
        ],
      );
    await this.lookup.admit(
      sqlTx(connection),
      prepared.capsuleId,
      prepared.capsule,
      prepared.class,
    );
  }

  /** Loads a coherent snapshot and verifies authenticity and original digests. */
  public async get(id: string): Promise<Record> {
    if (!ID_PATTERN.test(id)) throw new ArtifactError("invalid", "capsule id");
    const connection = await this.pool.getConnection();
    try {
      await connection.beginTransaction();
      const record = await this.read(connection, id, "");
      await connection.commit();
      return record;
    } catch (error) {
      await connection.rollback();
      throw error;
    } finally {
      connection.release();
    }
  }

  /** Reads within a caller transaction, optionally locking the parent row. */
  public async getTx(
    connection: PoolConnection,
    id: string,
    lock = false,
  ): Promise<Record> {
    return this.read(connection, id, lock ? DIALECT.lockUpdate : "");
  }

  private async read(
    connection: PoolConnection,
    id: string,
    lock: string,
  ): Promise<Record> {
    if (!ID_PATTERN.test(id)) throw new ArtifactError("invalid", "capsule id");
    const classColumn = (await this.hasClassColumn(sqlTx(connection)))
      ? ",record_class"
      : "";
    const [capsuleRows] = await connection.query<RowDataPacket[]>(
      `SELECT capsule_bytes,producer_envelope,record_sha256${classColumn} FROM capsule_store_capsules WHERE namespace=? AND capsule_id=?${lock}`,
      [this.namespace, id],
    );
    const capsule = capsuleRows[0];
    if (capsule === undefined)
      throw new ArtifactError("not_found", "capsule not found");
    const [rows] = await connection.query<RowDataPacket[]>(
      `SELECT name,digest_field,content_bytes,content_sha256,retention_state FROM capsule_store_artifacts WHERE namespace=? AND capsule_id=? ORDER BY name${lock}`,
      [this.namespace, id],
    );
    const artifacts: Artifact[] = rows.map((row) => ({
      name: row.name as string,
      binding: row.digest_field as Artifact["binding"],
      content:
        row.content_bytes === null
          ? undefined
          : toBytes(row.content_bytes as Buffer),
      contentSha256: row.content_sha256 as string,
      state: row.retention_state as RetentionState,
    }));
    const record: Record = {
      capsuleId: id,
      capsule: toBytes(capsule.capsule_bytes as Buffer),
      producerEnvelope: toBytes(capsule.producer_envelope as Buffer),
      artifacts,
    };
    const stored: unknown = classColumn === "" ? CAPSULE : capsule.record_class;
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
    const connection = await this.pool.getConnection();
    try {
      await connection.beginTransaction();
      const [rows] = await connection.query<RowDataPacket[]>(
        `SELECT capsule_id FROM capsule_store_capsules WHERE namespace=? AND capsule_id=? FOR UPDATE`,
        [this.namespace, id],
      );
      if (rows[0] === undefined)
        throw new ArtifactError("not_found", "capsule not found");
      await connection.query(
        `UPDATE capsule_store_artifacts SET content_bytes=NULL,retention_state='purged',purged_at=UTC_TIMESTAMP(6) WHERE namespace=? AND capsule_id=? AND retention_state='present'`,
        [this.namespace, id],
      );
      await connection.commit();
    } catch (error) {
      await connection.rollback();
      throw error;
    } finally {
      connection.release();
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

  // Runs one transaction, retrying a deadlock like put.
  private async inTx<T>(run: (tx: SqlTx) => Promise<T>): Promise<T> {
    for (let attempt = 0; ; attempt += 1) {
      const connection = await this.pool.getConnection();
      try {
        await connection.beginTransaction();
        const result = await run(sqlTx(connection));
        await connection.commit();
        return result;
      } catch (error) {
        await connection.rollback();
        if (errno(error) !== DEADLOCK || attempt >= 4) throw error;
      } finally {
        connection.release();
      }
      await sleep((1 << attempt) * 10);
    }
  }
}
