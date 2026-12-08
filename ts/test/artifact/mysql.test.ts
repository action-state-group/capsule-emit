// Every MySQL test, over one server: conformance, record classes and
// migrate(). Opt-in with ARTIFACT_MYSQL_TEST=1, which needs Docker, unless
// ARTIFACT_MYSQL_URL names a server to use (as a user that may create
// databases and has PROCESS, such as mysql://root@127.0.0.1:3306).
import type { MySqlContainer } from "@testcontainers/mysql";
import mysql from "mysql2/promise";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { runArtifactConformance } from "../../src/artifact/conformance.js";
import { ENTRY, type StoreOptions } from "../../src/artifact/index.js";
import { MysqlArtifactStore } from "../../src/artifact/mysql.js";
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
import { tearDown } from "./diagnose.js";
import { RecordedMySqlContainer } from "./mysql-container.js";

const enabled = process.env.ARTIFACT_MYSQL_TEST === "1";

describe.skipIf(!enabled)("mysql", () => {
  let container: Awaited<ReturnType<MySqlContainer["start"]>> | undefined;
  let source: RecordedMySqlContainer | undefined;
  let failed = false;
  let server: string;
  let admin: mysql.Pool;
  const pools: mysql.Pool[] = [];
  const databases: string[] = [];

  beforeAll(async () => {
    const external = process.env.ARTIFACT_MYSQL_URL;
    if (external === undefined) {
      // scripts/check.sh names the file a failed container is recorded in.
      source = new RecordedMySqlContainer(
        "mysql:8.4",
        process.env.ARTIFACT_MYSQL_DIAGNOSTICS,
      );
      container = await source
        .withRootPassword("capsule-password")
        // Small, as the other test servers are: the suite runs beside them.
        .withCommand([
          "--performance-schema=OFF",
          "--innodb-buffer-pool-size=32M",
        ])
        .start();
      server = `mysql://root:capsule-password@${container.getHost()}:${container.getPort()}`;
    } else server = external.replace(/\/$/u, "");
    admin = mysql.createPool(server);
  }, 180_000);
  afterEach(({ task }) => {
    if (task.result?.state === "fail") failed = true;
  });
  afterAll(
    () =>
      tearDown(
        failed,
        async (why) => source?.recordFailure(why),
        async () => {
          for (const pool of pools) await pool.end();
          for (const name of databases)
            await admin.query(`DROP DATABASE ${name}`);
          await admin?.end();
        },
        async () => container?.stop(),
      ),
    60_000,
  );

  // A new, empty database of this run's own.
  async function database(): Promise<mysql.Pool> {
    const name = `capsule_ts_${process.pid}_${databases.length}`;
    await admin.query(`DROP DATABASE IF EXISTS ${name}`);
    await admin.query(`CREATE DATABASE ${name}`);
    databases.push(name);
    const pool = mysql.createPool(`${server}/${name}`);
    pools.push(pool);
    return pool;
  }

  async function open(
    options?: StoreOptions,
    pool?: mysql.Pool,
  ): Promise<MysqlArtifactStore> {
    const store = new MysqlArtifactStore(
      pool ?? (await database()),
      "conformance",
      [TRUSTED],
      options,
    );
    await store.init();
    return store;
  }

  it("passes every conformance case", async () => {
    const pool = await database();
    const outcomes = await runArtifactConformance({
      newBacking: async () => {
        await new MysqlArtifactStore(pool, "conformance", [TRUSTED]).init();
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
      open: (p: mysql.Pool, ns, keys, options) =>
        new MysqlArtifactStore(p, ns, keys, options),
      durable: true,
      sharedBacking: true,
      index: true,
      durableIndex: true,
      recordClasses: true,
    });
    expect(outcomes.filter((o) => o.status !== "pass")).toEqual([]);
  }, 120_000);

  it("limits a record to 8 MiB by default", async () => {
    await boundary(await open({ admit: [ENTRY] }), 8 * MIB);
  }, 120_000);

  // Above the default, and twice it is below MySQL's default
  // max_allowed_packet of 64 MiB.
  it("limits a record to the configured size", async () => {
    await boundary(
      await open({ admit: [ENTRY], maxRecordBytes: 9 * MIB }),
      9 * MIB,
    );
  }, 120_000);

  it("stores empty bytes as zero-length blobs, not NULL", async () => {
    const pool = await database();
    await (await open(BOTH, pool)).put(sizedEntry(0));
    const [rows] = await pool.query<mysql.RowDataPacket[]>(
      "SELECT LENGTH(capsule_bytes) AS c, LENGTH(producer_envelope) AS e FROM capsule_store_capsules",
    );
    expect(rows).toEqual([{ c: 0, e: 0 }]);
  });

  it("reads a changed record_class column as corrupt", async () => {
    const pool = await database();
    await checkChangedColumn(await open(BOTH, pool), async (id, value) => {
      await pool.query(
        "UPDATE capsule_store_capsules SET record_class=? WHERE capsule_id=?",
        [value, id],
      );
    });
  });

  it("rolls a transaction's class records back whole", async () => {
    const pool = await database();
    await checkRollback<mysql.PoolConnection>(
      await open(BOTH, pool),
      async (run) => {
        const connection = await pool.getConnection();
        try {
          await connection.beginTransaction();
          await run(connection);
          await connection.rollback();
        } finally {
          connection.release();
        }
      },
      async () => {
        const [rows] = await pool.query<mysql.RowDataPacket[]>(
          "SELECT count(*) AS n FROM capsule_store_index_records",
        );
        return Number(rows[0]?.n);
      },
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
        new MysqlArtifactStore(pool, "conformance", [TRUSTED], options),
      columns: async () => {
        const [, fields] = await pool.query(
          "SELECT * FROM capsule_store_capsules WHERE 1=0",
        );
        return fields.map((f) => f.name);
      },
      checksums: async () => {
        const [rows] = await pool.query<mysql.RowDataPacket[]>(
          "SELECT CONCAT(capsule_id,' ',record_sha256) AS line FROM capsule_store_capsules ORDER BY capsule_id",
        );
        return rows.map((r) => String(r.line));
      },
    });
  });

  // Lock waits are counted server-wide, so these tests name a namespace of
  // this run's own.
  function ownStore(pool: mysql.Pool): MysqlArtifactStore {
    return new MysqlArtifactStore(
      pool,
      `ts-locks-${process.pid}-${Date.now()}`,
      [TRUSTED],
      BOTH,
    );
  }

  // Waits until n statements naming namespace are blocked on a row lock.
  async function lockWaits(namespace: string, n: number): Promise<void> {
    await expect
      .poll(
        async () => {
          const [rows] = await admin.query<mysql.RowDataPacket[]>(
            "SELECT COUNT(*) AS n FROM information_schema.innodb_trx WHERE trx_state='LOCK WAIT' AND trx_query LIKE ?",
            [`%${namespace}%`],
          );
          return Number(rows[0]?.n);
        },
        { timeout: 30_000, interval: 150 },
      )
      .toBe(n);
  }

  // Identical puts queued behind an uncommitted first insert all see the
  // duplicate key at once when it commits.
  it("admits every identical put queued behind an insert", async () => {
    const writers = 8; // each holds a connection; the pool has 10
    const pool = await database();
    await open(BOTH, pool);
    const store = ownStore(pool);
    for (let round = 0; round < 3; round += 1) {
      const record = sizedEntry(1);
      await pool.query("DELETE FROM capsule_store_capsules");
      const connection = await pool.getConnection();
      try {
        await connection.beginTransaction();
        await store.putTx(connection, record);
        const puts = Promise.all(
          Array.from({ length: writers }, () => store.put(record)),
        );
        puts.catch(() => {}); // awaited below, unless the lock wait fails
        await lockWaits(store.namespace, writers);
        await connection.commit();
        await puts;
      } finally {
        await connection.rollback(); // releases the writers if the round failed
        connection.release();
      }
    }
  }, 120_000);

  it("holds off a purge after a duplicate putTx", async () => {
    const pool = await database();
    await open(BOTH, pool);
    const store = ownStore(pool);
    const record = sizedEntry(1);
    const connection = await pool.getConnection();
    try {
      await connection.query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ");
      await connection.beginTransaction();
      await connection.query("SELECT COUNT(*) FROM capsule_store_capsules");
      await store.put(record);
      await store.putTx(connection, record);
      // Another duplicate does not wait for this transaction.
      let timer: NodeJS.Timeout | undefined;
      await Promise.race([
        store.put(record),
        new Promise<never>((_, reject) => {
          timer = setTimeout(
            () => reject(new Error("a duplicate put waited for a lock")),
            10_000,
          );
        }),
      ]).finally(() => clearTimeout(timer));
      const purged = store.purge(record.capsuleId);
      purged.catch(() => {}); // awaited below, unless the lock wait fails
      await lockWaits(store.namespace, 1);
      await connection.commit();
      await purged;
    } finally {
      await connection.rollback();
      connection.release();
    }
  }, 60_000);
});
