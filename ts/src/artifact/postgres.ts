// PostgreSQL artifact backend on `pg`. Same tables, rows and locks as the Go,
// Python and Rust PostgreSQL stores. The caller owns the pool, credentials,
// TLS, and trusted keys.
//
// `putTx` and `getTx` take a client of that database inside a transaction the
// caller began (or the one a CLL PostgreSQL transaction hands out). A client
// outside a transaction is refused, and `putTx` requires READ COMMITTED.
import type { Pool, PoolClient } from "pg";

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
import { SqlIndex, type SqlTx } from "./lookup-sql.js";

const ID_PATTERN = /^[0-9a-f]{64}$/u;

// The text of go/artifact/postgres/schema.sql.
export const POSTGRES_SCHEMA = `CREATE TABLE IF NOT EXISTS capsule_store_capsules (
 namespace VARCHAR(64) COLLATE "C" NOT NULL,
 capsule_id VARCHAR(64) COLLATE "C" NOT NULL,
 capsule_bytes BYTEA NOT NULL,
 producer_envelope BYTEA NOT NULL,
 record_sha256 VARCHAR(64) COLLATE "C" NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 record_class VARCHAR(32) COLLATE "C" NOT NULL DEFAULT 'capsule',
 PRIMARY KEY (namespace, capsule_id)
);

CREATE TABLE IF NOT EXISTS capsule_store_artifacts (
 namespace VARCHAR(64) COLLATE "C" NOT NULL,
 capsule_id VARCHAR(64) COLLATE "C" NOT NULL,
 name VARCHAR(64) COLLATE "C" NOT NULL,
 digest_field VARCHAR(96) COLLATE "C" NOT NULL,
 content_bytes BYTEA NULL,
 content_sha256 VARCHAR(64) COLLATE "C" NOT NULL,
 retention_state TEXT NOT NULL CHECK (retention_state IN ('present', 'purged', 'never_retained')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 purged_at TIMESTAMPTZ NULL,
 PRIMARY KEY (namespace, capsule_id, name),
 CONSTRAINT capsule_store_artifacts_parent FOREIGN KEY (namespace, capsule_id)
   REFERENCES capsule_store_capsules (namespace, capsule_id),
 CONSTRAINT capsule_store_artifacts_content CHECK (
   (retention_state = 'present' AND content_bytes IS NOT NULL AND length(content_sha256) = 64 AND purged_at IS NULL)
   OR (retention_state = 'purged' AND content_bytes IS NULL AND length(content_sha256) = 64 AND purged_at IS NOT NULL)
   OR (retention_state = 'never_retained' AND content_bytes IS NULL AND content_sha256 = '' AND purged_at IS NULL)
 )
);

CREATE TABLE IF NOT EXISTS capsule_store_index_paths (
 namespace VARCHAR(64) COLLATE "C" NOT NULL,
 paths TEXT COLLATE "C" NOT NULL,
 PRIMARY KEY (namespace)
);

CREATE TABLE IF NOT EXISTS capsule_store_index_records (
 seq BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 namespace VARCHAR(64) COLLATE "C" NOT NULL,
 capsule_id VARCHAR(64) COLLATE "C" NOT NULL,
 ts BIGINT NULL,
 CONSTRAINT capsule_store_index_records_id UNIQUE (namespace, capsule_id)
);
CREATE INDEX IF NOT EXISTS capsule_store_index_records_ts ON capsule_store_index_records (namespace, ts);

CREATE TABLE IF NOT EXISTS capsule_store_index (
 namespace VARCHAR(64) COLLATE "C" NOT NULL,
 path VARCHAR(255) COLLATE "C" NOT NULL,
 value_sha256 VARCHAR(64) COLLATE "C" NOT NULL,
 seq BIGINT NOT NULL,
 PRIMARY KEY (namespace, path, value_sha256, seq)
)
`;

const DIALECT = {
  tablesExist:
    // The tables the statements use, wherever search_path resolves them.
    "SELECT COUNT(to_regclass(name::text)) AS n FROM unnest(" +
    "ARRAY['capsule_store_index_paths','capsule_store_index_records','capsule_store_index']) AS name",
  lockShared: " FOR SHARE",
  lockUpdate: " FOR UPDATE",
  insertIgnore: "INSERT INTO",
  insertReturningSeq: true,
};

// The table the statements use, wherever search_path resolves it.
const CLASS_COLUMN_EXISTS =
  "SELECT COUNT(*) AS n FROM pg_attribute WHERE attrelid=to_regclass('capsule_store_capsules')" +
  " AND attname='record_class' AND NOT attisdropped";
const ADD_CLASS_COLUMN =
  "ALTER TABLE capsule_store_capsules ADD COLUMN IF NOT EXISTS record_class " +
  `VARCHAR(32) COLLATE "C" NOT NULL DEFAULT 'capsule'`;

// The five tables, in schema order: the two record tables, then the three index
// tables. For those search_path resolves, wherever that is: how many are record
// tables, how many index tables, how many schemas hold them, and how many are in
// the schema that CREATE TABLE writes to.
const RESOLVED_TABLES =
  "SELECT COUNT(*) FILTER (WHERE t.i<=2) AS records, COUNT(*) FILTER (WHERE t.i>2) AS indexes," +
  " COUNT(DISTINCT c.relnamespace) AS schemas," +
  " COUNT(*) FILTER (WHERE n.nspname=pg_catalog.current_schema()) AS current" +
  " FROM pg_catalog.unnest(ARRAY['capsule_store_capsules','capsule_store_artifacts'," +
  "'capsule_store_index_paths','capsule_store_index_records','capsule_store_index'])" +
  " WITH ORDINALITY AS t(name,i)" +
  " JOIN pg_catalog.pg_class c ON c.oid=pg_catalog.to_regclass(t.name::text)" +
  " JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace";

// The schema text init has to run on this client, "" for none; a layout it must
// not add to is `invalid`.
async function missingTables(client: PoolClient): Promise<string> {
  const { rows } = await client.query<{
    records: string;
    indexes: string;
    schemas: string;
    current: string;
  }>(RESOLVED_TABLES);
  const records = Number(rows[0]?.records);
  const indexes = Number(rows[0]?.indexes);
  if (records === 0 && indexes === 0) return POSTGRES_SCHEMA;
  if (records === 2 && indexes === 3 && Number(rows[0]?.schemas) === 1)
    return "";
  if (records === 2 && indexes === 0 && Number(rows[0]?.current) === 2)
    // After the two record tables.
    return POSTGRES_SCHEMA.split(";").slice(2).join(";");
  throw new ArtifactError(
    "invalid",
    "search_path resolves only some of the artifact tables, finds them in more than one schema, or finds the record tables behind another schema; provision them explicitly",
  );
}

const READ_COMMITTED = "BEGIN ISOLATION LEVEL READ COMMITTED";
const SNAPSHOT = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";
const MAX_RETRIES = 4;
const RETRYABLE: ReadonlySet<unknown> = new Set(["40001", "40P01"]);
// No transaction block, or a failed one.
const NOT_IN_TRANSACTION: ReadonlySet<unknown> = new Set(["25P01", "25P02"]);

function sqlState(error: unknown): unknown {
  return (error as { code?: unknown }).code;
}

function sleep(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

// None of this backend's statements holds a literal question mark.
function rebind(sql: string): string {
  let n = 0;
  return sql.replace(/\?/gu, () => `$${(n += 1)}`);
}

function sqlTx(client: PoolClient): SqlTx {
  const query = (sql: string, params: readonly unknown[]) =>
    client.query<{ [column: string]: unknown }>(
      rebind(sql),
      params.map((p) => (typeof p === "bigint" ? p.toString() : p)),
    );
  return {
    all: async (sql, params) => (await query(sql, params)).rows,
    run: async (sql, params) => ({
      changes: (await query(sql, params)).rowCount ?? 0,
      lastId: 0n, // the index insert returns its own number
    }),
  };
}

function toBytes(value: Buffer): Uint8Array {
  return new Uint8Array(value);
}

/**
 * Refuses a client outside a transaction block or in a failed one: each
 * statement would commit on its own, releasing every lock and splitting a put
 * in parts. A savepoint fails in both cases; it is released at once.
 */
async function requireTransaction(client: PoolClient): Promise<void> {
  try {
    await client.query(
      "SAVEPOINT capsule_store_probe; RELEASE SAVEPOINT capsule_store_probe",
    );
  } catch (error) {
    if (!NOT_IN_TRANSACTION.has(sqlState(error))) throw error;
    throw new ArtifactError(
      "invalid",
      "the client is not inside an open transaction",
    );
  }
}

/**
 * An application-importable SDK, independent of CLI profiles and CLL log IDs.
 * A namespace isolates a collection; it must not implicitly be a log ID.
 */
export class PostgresArtifactStore implements TxStore<PoolClient>, IndexStore {
  private readonly config: StoreConfig;
  private readonly lookup: SqlIndex;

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

  // Asked every time: PostgreSQL DDL can be rolled back.
  private async hasClassColumn(tx: SqlTx): Promise<boolean> {
    const [row] = await tx.all(CLASS_COLUMN_EXISTS, []);
    return Number(row?.n) > 0;
  }

  /**
   * Creates the tables that do not exist yet, all or none. Run during
   * provisioning.
   *
   * A new table goes to the first schema of `search_path`, where it would hide
   * one of the same name in a later schema. So this creates all five tables
   * when `search_path` resolves none, the three index tables when it resolves
   * only the two record tables and both are in the first schema, and nothing
   * when it resolves all five in one schema. Anything else is `invalid`:
   * provision those tables explicitly.
   */
  public async init(): Promise<void> {
    await this.transaction(READ_COMMITTED, async (client) => {
      // Held to commit, so that no other init is halfway through creating.
      await client.query(
        "SELECT pg_advisory_xact_lock(hashtextextended('capsule_store_init',0))",
      );
      const statements = await missingTables(client);
      if (statements !== "") await client.query(statements);
    });
  }

  // An index declaration under the namespace's exclusive lock. The tables may
  // have changed since init committed, and the pool may hand it another client,
  // so it runs only if all five still resolve in one schema.
  private async declaring(
    run: (client: PoolClient) => Promise<void>,
  ): Promise<void> {
    await this.retrying(async (client) => {
      await this.lockIndex(client, false);
      if ((await missingTables(client)) !== "")
        throw new ArtifactError(
          "invalid",
          "the artifact tables changed during provisioning; provision them explicitly",
        );
      await run(client);
    });
  }

  /**
   * Adds the `record_class` column to a database provisioned before it existed;
   * does nothing once it is there. Run during provisioning.
   */
  public async migrate(): Promise<void> {
    await this.transaction(READ_COMMITTED, async (client) => {
      await client.query(ADD_CLASS_COLUMN);
    });
  }

  // One transaction of the store's own, on a client of the pool. A client that
  // cannot roll back is destroyed rather than returned to the pool.
  private async transaction<T>(
    begin: string,
    run: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    const client = await this.pool.connect();
    // A connection lost while checked out is reported by the next query;
    // without a listener its `error` event ends the process.
    const ignore = (): void => {};
    client.on("error", ignore);
    let destroy = false;
    try {
      await client.query(begin);
      const result = await run(client);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch {
        destroy = true; // the first error is the one to report
      }
      throw error;
    } finally {
      client.removeListener("error", ignore);
      client.release(destroy);
    }
  }

  // Replays the store's own, fully rolled-back transaction after a deadlock or
  // serialization failure; putTx never retries the caller's.
  private async retrying<T>(
    run: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    for (let attempt = 0; ; attempt += 1) {
      try {
        return await this.transaction(READ_COMMITTED, run);
      } catch (error) {
        if (!RETRYABLE.has(sqlState(error)) || attempt >= MAX_RETRIES)
          throw error;
      }
      await sleep((1 << attempt) * 10);
    }
  }

  // Orders writes against index declaration for the namespace until the
  // transaction ends: a PostgreSQL locking read does not see, or wait for,
  // another transaction's uncommitted row.
  private async lockIndex(client: PoolClient, shared: boolean): Promise<void> {
    const name = shared
      ? "pg_advisory_xact_lock_shared"
      : "pg_advisory_xact_lock";
    await client.query(
      `SELECT ${name}(hashtextextended('capsule_store_index:' || $1::text, 0))`,
      [this.namespace],
    );
  }

  /** Persists an immutable record atomically, accepting byte-identical retries. */
  public async put(record: Record): Promise<void> {
    await this.retrying((client) => this.putTx(client, record));
  }

  /**
   * Joins a caller-owned READ COMMITTED transaction on this store's database.
   * The caller MUST roll the whole transaction back on error; this method never
   * commits.
   */
  public async putTx(client: PoolClient, record: Record): Promise<void> {
    const prepared = await this.config.admit(record);
    const hash = storageChecksum(prepared);
    await requireTransaction(client);
    // A REPEATABLE READ snapshot could predate an index declaration that
    // committed before the insert.
    const { rows } = await client.query(
      "SELECT current_setting('transaction_isolation') AS level",
    );
    const level = String((rows[0] as { level: unknown }).level);
    if (level !== "read committed")
      throw new ArtifactError(
        "invalid",
        `putTx requires a READ COMMITTED transaction, got ${level}`,
      );
    await this.lockIndex(client, true);
    // A capsule record takes the column's default, so it is written the same
    // way before and after migrate.
    const classed = classOf(prepared) !== CAPSULE;
    if (classed && !(await this.hasClassColumn(sqlTx(client))))
      throw new Error(
        "capsule_store_capsules has no record_class column: run migrate()",
      );
    // A failed statement aborts a PostgreSQL transaction, so a duplicate is
    // detected with ON CONFLICT DO NOTHING.
    const inserted = await client.query(
      `INSERT INTO capsule_store_capsules
       (namespace,capsule_id,capsule_bytes,producer_envelope,record_sha256${classed ? ",record_class" : ""}) VALUES($1,$2,$3,$4,$5${classed ? ",$6" : ""})
       ON CONFLICT (namespace,capsule_id) DO NOTHING`,
      [
        this.namespace,
        prepared.capsuleId,
        Buffer.from(prepared.capsule),
        Buffer.from(prepared.producerEnvelope),
        hash,
        ...(classed ? [prepared.class] : []),
      ],
    );
    if (inserted.rowCount === 0) {
      const existing = await this.read(
        client,
        prepared.capsuleId,
        DIALECT.lockUpdate,
      );
      if (storageChecksum(existing) !== hash)
        throw new ArtifactError("conflict", "immutable record conflict");
      for (const a of existing.artifacts)
        if (a.state === "purged")
          throw new ArtifactError("purged", "originals were purged");
      return;
    }
    for (const a of prepared.artifacts)
      await client.query(
        `INSERT INTO capsule_store_artifacts
         (namespace,capsule_id,name,digest_field,content_bytes,content_sha256,retention_state) VALUES($1,$2,$3,$4,$5,$6,$7)`,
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
      sqlTx(client),
      prepared.capsuleId,
      prepared.capsule,
      prepared.class,
    );
  }
  /** Loads a coherent snapshot and verifies authenticity and original digests. */
  public async get(id: string): Promise<Record> {
    if (!ID_PATTERN.test(id)) throw new ArtifactError("invalid", "capsule id");
    return this.transaction(SNAPSHOT, (client) => this.read(client, id, ""));
  }

  /** Reads within a caller transaction, optionally locking the parent row. */
  public async getTx(
    client: PoolClient,
    id: string,
    lock = false,
  ): Promise<Record> {
    await requireTransaction(client);
    return this.read(client, id, lock ? DIALECT.lockUpdate : "");
  }

  private async read(
    client: PoolClient,
    id: string,
    lock: string,
  ): Promise<Record> {
    if (!ID_PATTERN.test(id)) throw new ArtifactError("invalid", "capsule id");
    const classColumn = (await this.hasClassColumn(sqlTx(client)))
      ? ",record_class"
      : "";
    const { rows: capsuleRows } = await client.query(
      `SELECT capsule_bytes,producer_envelope,record_sha256${classColumn} FROM capsule_store_capsules WHERE namespace=$1 AND capsule_id=$2${lock}`,
      [this.namespace, id],
    );
    const capsule = capsuleRows[0];
    if (capsule === undefined)
      throw new ArtifactError("not_found", "capsule not found");
    const { rows } = await client.query(
      `SELECT name,digest_field,content_bytes,content_sha256,retention_state FROM capsule_store_artifacts WHERE namespace=$1 AND capsule_id=$2 ORDER BY name${lock}`,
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
    await this.transaction(READ_COMMITTED, async (client) => {
      const { rows } = await client.query(
        `SELECT capsule_id FROM capsule_store_capsules WHERE namespace=$1 AND capsule_id=$2 FOR UPDATE`,
        [this.namespace, id],
      );
      if (rows[0] === undefined)
        throw new ArtifactError("not_found", "capsule not found");
      await client.query(
        `UPDATE capsule_store_artifacts SET content_bytes=NULL,retention_state='purged',purged_at=now() WHERE namespace=$1 AND capsule_id=$2 AND retention_state='present'`,
        [this.namespace, id],
      );
    });
  }

  /**
   * Provisions the tables as `init` does, then declares index paths for the
   * namespace and indexes its stored records. The same set again does
   * nothing; a different set is `conflict`.
   */
  public async initIndex(paths: readonly string[]): Promise<void> {
    normalizePaths(paths);
    await this.init();
    await this.declaring((client) => this.lookup.declare(sqlTx(client), paths));
  }

  /** Replaces the namespace's declared index paths and rebuilds its index. */
  public async reindex(paths: readonly string[]): Promise<void> {
    normalizePaths(paths);
    await this.init();
    await this.declaring((client) => this.lookup.reindex(sqlTx(client), paths));
  }

  /** Returns one page of IDs matching the query, in admission order. */
  public async find(query?: Query): Promise<Page> {
    return this.transaction(SNAPSHOT, (client) =>
      this.lookup.find(sqlTx(client), query),
    );
  }
}
