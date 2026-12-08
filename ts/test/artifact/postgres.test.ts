// Every PostgreSQL test, over one server: conformance, record classes,
// migrate(), caller transactions and locking. Opt-in with
// ARTIFACT_POSTGRES_TEST=1, which needs Docker, unless ARTIFACT_POSTGRES_URL
// names a server to use (as a user that may create databases, such as
// postgresql://postgres@127.0.0.1:5432).
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";

import { PostgreSqlContainer } from "@testcontainers/postgresql";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { runArtifactConformance } from "../../src/artifact/conformance.js";
import {
  ENTRY,
  type Record,
  type StoreOptions,
} from "../../src/artifact/index.js";
import {
  POSTGRES_SCHEMA,
  PostgresArtifactStore,
} from "../../src/artifact/postgres.js";
import {
  BOTH,
  boundary,
  checkChangedColumn,
  checkMigration,
  checkRollback,
  MIB,
  sizedEntry,
  TRUSTED,
} from "./classes-fixture.js";

const enabled = process.env.ARTIFACT_POSTGRES_TEST === "1";

it("uses the Go backend's DDL", () => {
  expect(POSTGRES_SCHEMA).toBe(
    readFileSync(
      new URL("../../../go/artifact/postgres/schema.sql", import.meta.url),
      "utf8",
    ),
  );
});

describe.skipIf(!enabled)("postgres", () => {
  let container: Awaited<ReturnType<PostgreSqlContainer["start"]>> | undefined;
  let server: string;
  let admin: pg.Pool;
  const pools: pg.Pool[] = [];
  const databases: string[] = [];
  // Names this run's databases apart from another run's on the same server.
  const run = randomBytes(6).toString("hex");

  beforeAll(async () => {
    const external = process.env.ARTIFACT_POSTGRES_URL;
    if (external === undefined) {
      container = await new PostgreSqlContainer("postgres:17").start();
      server = `postgresql://${container.getUsername()}:${container.getPassword()}@${container.getHost()}:${container.getPort()}`;
    } else server = external.replace(/\/$/u, "");
    admin = new pg.Pool({ connectionString: `${server}/postgres` });
  }, 180_000);
  afterAll(async () => {
    for (const pool of pools) await pool.end();
    for (const name of databases) await admin.query(`DROP DATABASE ${name}`);
    await admin?.end();
    await container?.stop();
  }, 60_000);

  // A new, empty database of this run's own.
  async function database(options = ""): Promise<pg.Pool> {
    const name = `capsule_ts_${run}_${databases.length}`;
    await admin.query(`DROP DATABASE IF EXISTS ${name}`);
    await admin.query(`CREATE DATABASE ${name}`);
    databases.push(name);
    const pool = new pg.Pool({
      connectionString: `${server}/${name}`,
      ...(options === "" ? {} : { options }),
    });
    pools.push(pool);
    return pool;
  }

  async function open(
    options?: StoreOptions,
    pool?: pg.Pool,
  ): Promise<PostgresArtifactStore> {
    const store = new PostgresArtifactStore(
      pool ?? (await database()),
      "conformance",
      [TRUSTED],
      options,
    );
    await store.init();
    return store;
  }

  // Runs run on a client inside a transaction that begin opens.
  async function inTransaction(
    pool: pg.Pool,
    run: (client: pg.PoolClient) => Promise<void>,
    end = "ROLLBACK",
    begin = "BEGIN",
  ): Promise<void> {
    const client = await pool.connect();
    try {
      await client.query(begin);
      await run(client);
      await client.query(end);
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  async function count(pool: pg.Pool, table: string): Promise<number> {
    const { rows } = await pool.query(`SELECT count(*) AS n FROM ${table}`);
    return Number(rows[0]?.n);
  }

  async function lockWaiter(pool: pg.Pool): Promise<void> {
    await expect
      .poll(
        async () => {
          const { rows } = await pool.query(
            "SELECT count(*) AS n FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'",
          );
          return Number(rows[0]?.n);
        },
        { timeout: 30_000, interval: 50 },
      )
      .toBeGreaterThan(0);
  }

  it("passes every conformance case", async () => {
    const pool = await database();
    const outcomes = await runArtifactConformance({
      newBacking: async () => {
        await new PostgresArtifactStore(pool, "conformance", [TRUSTED]).init();
        for (const table of [
          "capsule_store_artifacts",
          "capsule_store_capsules",
          "capsule_store_index",
          "capsule_store_index_records",
          "capsule_store_index_paths",
        ])
          await pool.query(`DELETE FROM ${table}`);
        return pool;
      },
      open: (p: pg.Pool, ns, keys, options) =>
        new PostgresArtifactStore(p, ns, keys, options),
      durable: true,
      sharedBacking: true,
      index: true,
      durableIndex: true,
      recordClasses: true,
    });
    expect(outcomes.filter((o) => o.status !== "pass")).toEqual([]);
  }, 120_000);

  it("limits a record to the default and the configured size", async () => {
    await boundary(await open({ admit: [ENTRY] }), 8 * MIB);
    await boundary(
      await open({ admit: [ENTRY], maxRecordBytes: 9 * MIB }),
      9 * MIB,
    );
  }, 120_000);

  it("reads a changed record_class column as corrupt", async () => {
    const pool = await database();
    await checkChangedColumn(await open(BOTH, pool), async (id, value) => {
      await pool.query(
        "UPDATE capsule_store_capsules SET record_class=$1 WHERE capsule_id=$2",
        [value, id],
      );
    });
  });

  it("rolls a transaction's class records back whole", async () => {
    const pool = await database();
    await checkRollback<pg.PoolClient>(
      await open(BOTH, pool),
      (run) => inTransaction(pool, run),
      () => count(pool, "capsule_store_index_records"),
    );
  });

  it("migrates a database provisioned before record classes", async () => {
    const pool = await database();
    await open(undefined, pool);
    await pool.query(
      "ALTER TABLE capsule_store_capsules DROP COLUMN record_class",
    );
    await checkMigration({
      open: (options) =>
        new PostgresArtifactStore(pool, "conformance", [TRUSTED], options),
      columns: async () => {
        const { fields } = await pool.query(
          "SELECT * FROM capsule_store_capsules WHERE false",
        );
        return fields.map((f) => f.name);
      },
      checksums: async () => {
        const { rows } = await pool.query(
          "SELECT capsule_id || ' ' || record_sha256 AS line FROM capsule_store_capsules ORDER BY capsule_id",
        );
        return rows.map((r) => String(r.line));
      },
    });
  });

  // The same ID with other bytes: a conflicting put.
  function conflicting(record: Record): Record {
    return { ...record, capsule: new Uint8Array([...record.capsule, 1]) };
  }

  it("commits an identical record and rolls a different one back whole", async () => {
    const pool = await database();
    const store = await open(BOTH, pool);
    await pool.query("CREATE TABLE business (note TEXT NOT NULL)");
    const record = sizedEntry(4);
    await store.put(record);
    const note = "INSERT INTO business VALUES ('x')";
    await inTransaction(
      pool,
      async (client) => {
        await client.query(note);
        await store.putTx(client, record);
      },
      "COMMIT",
    );
    expect(await count(pool, "business")).toBe(1);
    const before = await store.get(record.capsuleId);
    await expect(
      inTransaction(
        pool,
        async (client) => {
          await client.query(note);
          await store.putTx(client, conflicting(record));
        },
        "COMMIT",
      ),
    ).rejects.toMatchObject({ code: "conflict" });
    expect(await count(pool, "business")).toBe(1);
    expect(await store.get(record.capsuleId)).toEqual(before);
  });

  it("refuses a client without a usable READ COMMITTED transaction", async () => {
    const pool = await database();
    const store = await open(BOTH, pool);
    const record = sizedEntry(1);
    const invalid = { code: "invalid" };
    const client = await pool.connect();
    try {
      await expect(store.putTx(client, record)).rejects.toMatchObject(invalid);
      await expect(
        store.getTx(client, record.capsuleId, true),
      ).rejects.toMatchObject(invalid);
      await client.query("BEGIN");
      await client.query("SELECT 1/0").catch(() => {});
      await expect(store.putTx(client, record)).rejects.toMatchObject(invalid);
      await expect(store.getTx(client, record.capsuleId)).rejects.toMatchObject(
        invalid,
      );
      await client.query("ROLLBACK");
      for (const level of ["REPEATABLE READ", "SERIALIZABLE"]) {
        await client.query(`BEGIN ISOLATION LEVEL ${level}`);
        await expect(store.putTx(client, record)).rejects.toMatchObject(
          invalid,
        );
        await client.query("ROLLBACK");
      }
    } finally {
      client.release();
    }
    await expect(store.get(record.capsuleId)).rejects.toMatchObject({
      code: "not_found",
    });
  });

  it("sets its own isolation level whatever the default", async () => {
    const pool = await database(
      "-c default_transaction_isolation=serializable",
    );
    const store = await open(BOTH, pool);
    const record = sizedEntry(1);
    await store.put(record);
    await store.initIndex(["operator"]);
    expect((await store.get(record.capsuleId)).capsuleId).toBe(
      record.capsuleId,
    );
  });

  it.each(["COMMIT", "ROLLBACK"])(
    "makes a second writer wait for the first's %s",
    async (end) => {
      const pool = await database();
      const store = await open(BOTH, pool);
      const record = sizedEntry(2);
      let waiter: Promise<void> | undefined;
      await inTransaction(
        pool,
        async (client) => {
          await store.putTx(client, record);
          waiter = store.put(record);
          waiter.catch(() => {}); // awaited below
          await lockWaiter(pool);
        },
        end,
      );
      await waiter;
      expect((await store.get(record.capsuleId)).capsuleId).toBe(
        record.capsuleId,
      );
    },
  );

  it("holds off a purge and a declaration until the transaction ends", async () => {
    const pool = await database();
    const store = await open(BOTH, pool);
    const record = sizedEntry(3);
    await store.put(record);
    let blocked: Promise<void> | undefined;
    await inTransaction(
      pool,
      async (client) => {
        await store.getTx(client, record.capsuleId, true);
        blocked = store.purge(record.capsuleId);
        blocked.catch(() => {});
        await lockWaiter(pool);
      },
      "COMMIT",
    );
    await blocked;
    const other = { ...sizedEntry(5), capsuleId: "f".repeat(64) };
    await inTransaction(
      pool,
      async (client) => {
        await store.putTx(client, other);
        blocked = store.initIndex(["operator"]);
        blocked.catch(() => {});
        await lockWaiter(pool);
      },
      "COMMIT",
    );
    await blocked;
    expect((await store.find()).ids).toContain(other.capsuleId);
  });

  it("finds the index tables where search_path resolves them", async () => {
    const pool = await database();
    await (await open(BOTH, pool)).initIndex(["operator"]);
    await pool.query("CREATE SCHEMA first");
    const later = new pg.Pool({
      ...pool.options,
      options: "-c search_path=first,public",
    });
    pools.push(later);
    const store = new PostgresArtifactStore(
      later,
      "conformance",
      [TRUSTED],
      BOTH,
    );
    const record = sizedEntry(2);
    await store.put(record);
    // As after an interrupted or earlier provisioning.
    await pool.query("DROP TABLE public.capsule_store_index");
    await store.initIndex(["operator"]);
    await store.reindex(["operator"]);
    expect((await store.find()).ids).toContain(record.capsuleId);
    const { rows } = await pool.query(
      "SELECT count(*) AS n FROM pg_tables WHERE schemaname='first'",
    );
    expect(Number(rows[0]?.n)).toBe(0);
  });

  it("destroys a client that cannot roll back", async () => {
    const pool = await database();
    const store = await open(BOTH, pool);
    const record = sizedEntry(1);
    await inTransaction(
      pool,
      async (client) => {
        await store.putTx(client, record);
        const put = store.put(record);
        const refused = expect(put).rejects.toBeInstanceOf(Error);
        await lockWaiter(pool);
        // Only the waiter in this test's own database.
        await pool.query(
          "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE wait_event_type='Lock' AND datname=current_database()",
        );
        await refused;
      },
      "COMMIT",
    );
    // The pool hands out working clients afterwards.
    await store.put(record);
  });
});
