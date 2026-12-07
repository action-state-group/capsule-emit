// Record classes, the construction options and migrate() on the backends that
// need no server; mysql.test.ts covers MySQL.
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import Database from "better-sqlite3";
import { describe, expect, it } from "vitest";

import { decodeStrictJson, asJsonObject } from "../../src/aac/index.js";
import {
  conformanceVectors,
  diffRecords,
  vectorRecord,
} from "../../src/artifact/conformance.js";
import {
  CAPSULE,
  DEFAULT_MAX_RECORD_BYTES,
  ENTRY,
  MAX_RECORD_BYTES_CEILING,
  storageChecksum,
  UNSIGNED_CAPSULE,
  verify,
  type Record,
  type RecordClass,
  type Store,
  type StoreOptions,
} from "../../src/artifact/index.js";
import {
  decodeRecord,
  encodeRecord,
  JsonlArtifactStore,
} from "../../src/artifact/jsonl.js";
import { MemoryArtifactStore } from "../../src/artifact/memory.js";
import { SqliteArtifactStore } from "../../src/artifact/sqlite.js";
import { verifyEnvelope } from "../../src/envelope.js";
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

const EMPTY = new Uint8Array();

function path(name: string): string {
  return join(mkdtempSync(join(tmpdir(), "artifact-classes-")), name);
}

function database(file = ":memory:"): Database.Database {
  const db = new Database(file);
  db.pragma("foreign_keys = ON");
  return db;
}

async function sqlite(
  options?: StoreOptions,
  db = database(),
): Promise<SqliteArtifactStore> {
  const store = new SqliteArtifactStore(db, "conformance", [TRUSTED], options);
  await store.init();
  return store;
}

const BACKENDS: [string, (options: StoreOptions) => Promise<Store>][] = [
  ["memory", async (o) => new MemoryArtifactStore("conformance", [TRUSTED], o)],
  [
    "jsonl",
    async (o) => {
      const store = new JsonlArtifactStore(
        path("a.jsonl"),
        "conformance",
        [TRUSTED],
        o,
      );
      await store.init();
      return store;
    },
  ],
  ["sqlite", (o) => sqlite(o)],
];

type Choice = (typeof conformanceVectors.class_choice)[number];

// A COSE_Sign1 here is tag 18 around a four-element array: bytes d2 84. The
// vectors' other signatures are not hex or not that item.
async function envelopeValidity(v: Choice): Promise<string> {
  if (v.signature === undefined && v.key_id === undefined) return "absent";
  const signature = v.signature ?? "";
  if (!/^d284(?:[0-9a-f]{2})+$/u.test(signature)) return "undecodable";
  const result = await verifyEnvelope(
    v.capsule_id,
    new Uint8Array(Buffer.from(signature, "hex")),
  );
  return result.ok &&
    result.publicKey !== undefined &&
    Buffer.from(result.publicKey).toString("hex") === v.key_id
    ? "verified"
    : "failed";
}

// Content is checked before the envelope, so a `capsule` record without one
// that fails on the envelope has passed the content check.
async function contentValidity(v: Choice): Promise<string> {
  const body: Record = {
    capsuleId: v.capsule_id,
    capsule: new Uint8Array(Buffer.from(v.body, "base64")),
    producerEnvelope: EMPTY,
    artifacts: [],
  };
  const unsigned = await verify({ ...body, class: UNSIGNED_CAPSULE }, [], BOTH)
    .then(() => true)
    .catch(() => false);
  if (unsigned) return "capsule";
  const message = await verify(body, []).then(
    () => "",
    (error: Error) => error.message,
  );
  if (!message.startsWith("envelope:")) return "invalid";
  const decoded = asJsonObject(decodeStrictJson(body.capsule));
  return decoded?.record_type === "padding" ? "padding" : "capsule";
}

describe("class_choice vectors", () => {
  it.each(conformanceVectors.class_choice)("$name", async (v) => {
    if (v.writer === "capsule") {
      expect(await envelopeValidity(v)).toBe(v.envelope);
      expect(await contentValidity(v)).toBe(v.content);
    }
    if (v.expect === "refused") {
      expect(v.envelope).toBe("failed");
      return;
    }
    const record: Record = {
      capsuleId: v.capsule_id,
      class: v.expect as RecordClass,
      capsule: new Uint8Array(Buffer.from(v.body, "base64")),
      producerEnvelope:
        v.expect === CAPSULE
          ? new Uint8Array(Buffer.from(v.signature ?? "", "hex"))
          : EMPTY,
      artifacts: [],
    };
    const store = new MemoryArtifactStore("conformance", [TRUSTED], BOTH);
    await store.put(record);
    const got = await store.get(v.capsule_id);
    expect(got.class ?? CAPSULE).toBe(v.expect);
  });
});

describe("verify options", () => {
  it("refuses other classes unless admitted", async () => {
    const entry = vectorRecord("class.entry");
    const unsigned = vectorRecord("class.unsigned");
    for (const record of [entry, unsigned])
      await expect(verify(record, [TRUSTED])).rejects.toMatchObject({
        code: "unsupported",
      });
    expect(await verify(entry, [TRUSTED], { admit: [ENTRY] })).toEqual(
      new Map(),
    );
    const checks = await verify(unsigned, [TRUSTED], {
      admit: new Set([UNSIGNED_CAPSULE]),
    });
    expect(checks.get("payload")?.verified).toBe(true);
  });

  it("accepts any signer only when told to", async () => {
    const untrusted = vectorRecord("untrusted");
    for (const keys of [[TRUSTED], []])
      await expect(verify(untrusted, keys)).rejects.toMatchObject({
        code: "untrusted_signer",
      });
    await verify(untrusted, [], { anySigner: true });
  });

  it("validates its options as a constructor does", async () => {
    const entry = vectorRecord("class.entry");
    await expect(
      verify(entry, [TRUSTED], { anySigner: true, admit: [ENTRY] }),
    ).rejects.toMatchObject({ code: "invalid" }); // pinned keys are never ignored
    for (const admit of ["entry", null, ["unknown"]])
      await expect(
        verify(entry, [TRUSTED], { admit } as unknown as StoreOptions),
      ).rejects.toMatchObject({ code: "invalid" });
  });

  it("an empty class is unknown, not the default", async () => {
    const record = { ...vectorRecord("empty"), class: "" as RecordClass };
    await expect(verify(record, [TRUSTED], BOTH)).rejects.toMatchObject({
      code: "invalid",
    });
    const store = new MemoryArtifactStore("conformance", [TRUSTED], BOTH);
    await expect(store.put(record)).rejects.toMatchObject({ code: "invalid" });
  });
});

describe("construction options", () => {
  it.each<[string, unknown]>([
    ["admit null", { admit: null }],
    ["admit number", { admit: 1 }],
    ["admit string", { admit: "entry" }],
    ["admit of a number", { admit: [1] }],
    ["admit with an uncallable iterator", { admit: { [Symbol.iterator]: 0 } }],
    ["anySigner number", { anySigner: 1 }],
    ["anySigner null", { anySigner: null }],
    ["maxRecordBytes boolean", { maxRecordBytes: true }],
    ["maxRecordBytes fraction", { maxRecordBytes: 8.5 }],
    ["maxRecordBytes negative", { maxRecordBytes: -1 }],
    ["maxRecordBytes string", { maxRecordBytes: "8" }],
    ["maxRecordBytes NaN", { maxRecordBytes: Number.NaN }],
    ["maxRecordBytes null", { maxRecordBytes: null }],
  ])("%s is invalid", (_name, options) => {
    expect(
      () =>
        new MemoryArtifactStore(
          "conformance",
          [TRUSTED],
          options as StoreOptions,
        ),
    ).toThrow(expect.objectContaining({ code: "invalid" }));
  });

  it("allows up to 256 MiB, defaulting to 8 MiB", () => {
    expect(DEFAULT_MAX_RECORD_BYTES).toBe(8 * MIB);
    expect(MAX_RECORD_BYTES_CEILING).toBe(256 * MIB);
  });
});

describe.each(BACKENDS)("%s record classes", (_name, open) => {
  it("never infers a class from content", async () => {
    const store = await open(BOTH);
    const damaged = vectorRecord("empty.capsule_tampered");
    await expect(store.put(damaged)).rejects.toMatchObject({ code: "invalid" });
    await expect(store.get(damaged.capsuleId)).rejects.toMatchObject({
      code: "not_found",
    });
    // Capsule bytes stored as an entry come back as an entry.
    const empty = vectorRecord("empty");
    await store.put({ ...empty, class: ENTRY, producerEnvelope: EMPTY });
    expect((await store.get(empty.capsuleId)).class).toBe(ENTRY);
  });

  it("keeps an entry of zero bytes", async () => {
    const store = await open(BOTH);
    await store.put(sizedEntry(0));
    expect(diffRecords(sizedEntry(0), await store.get("e".repeat(64)))).toBe(
      "",
    );
  });
});

// A parsed line, loosely typed so a test can put anything in it.
type Wire = { [member: string]: unknown } & {
  artifacts: { [member: string]: unknown }[];
};

describe("JSONL decoding", () => {
  const line = encodeRecord(vectorRecord("basic.stored"));
  const decoded = (change: (wire: Wire) => void): (() => Record) => {
    const wire = JSON.parse(line) as Wire;
    change(wire);
    return () => decodeRecord(JSON.stringify(wire));
  };
  const corrupt = expect.objectContaining({ code: "corrupt" });

  it.each(["QQ", "QQ=", "QUJD=", "QUJD====", "QQ==QQ==", "QQ-_", " QUJD", "="])(
    "rejects the base64 %j",
    (bad) => {
      for (const change of [
        (w: Wire) => (w.capsule = bad),
        (w: Wire) => (w.producer_envelope = bad),
        (w: Wire) => (w.artifacts[0]!.content = bad),
      ])
        expect(decoded(change)).toThrow(corrupt);
    },
  );

  it.each(["", "QQ==", "QUI=", "QUJD", "QR==", "+/+/"])(
    "accepts the base64 %j",
    (good) => {
      expect(decoded((w) => (w.capsule = good))().capsule).toEqual(
        new Uint8Array(Buffer.from(good, "base64")),
      );
    },
  );

  it("rejects a member that is not a string", () => {
    for (const bad of [null, 1, ["x"]]) {
      for (const member of ["name", "state", "binding", "content_sha256"])
        expect(
          decoded((w) => (w.artifacts[0]![member] = bad)),
          `${member} ${JSON.stringify(bad)}`,
        ).toThrow(corrupt);
      expect(decoded((w) => (w.artifacts[0]!.content = bad))).toThrow(corrupt);
      for (const member of ["capsule_id", "capsule", "producer_envelope"])
        expect(decoded((w) => (w[member] = bad))).toThrow(corrupt);
    }
  });
});

describe("class encodings", () => {
  it("a class record's checksum differs from the classless one", () => {
    for (const name of [
      "class.entry",
      "class.entry.json",
      "class.unsigned.stored",
    ]) {
      const record = vectorRecord(name);
      expect(storageChecksum(record), name).not.toBe(
        storageChecksum({ ...record, class: undefined }),
      );
      expect(storageChecksum({ ...record, class: CAPSULE })).toBe(
        storageChecksum({ ...record, class: undefined }),
      );
    }
  });

  it("JSONL puts class after capsule_id and omits capsule", () => {
    const record = vectorRecord("class.entry");
    const line = encodeRecord(record);
    expect(
      line.startsWith(
        `{"capsule_id":"${record.capsuleId}","class":"entry","capsule":`,
      ),
    ).toBe(true);
    const empty = vectorRecord("empty");
    expect(encodeRecord({ ...empty, class: CAPSULE })).toBe(
      encodeRecord(empty),
    );
    const explicit = encodeRecord(empty).replace(
      ',"capsule":',
      ',"class":"capsule","capsule":',
    );
    expect(decodeRecord(explicit)).not.toHaveProperty("class");
  });

  it("a JSONL class that is not a string is corrupt, an unknown one invalid", async () => {
    const record = vectorRecord("class.entry");
    const line = encodeRecord(record);
    const withClass = (value: string): string =>
      line.replace('"class":"entry"', `"class":${value}`);
    for (const bad of ["null", "1", '["entry"]'])
      expect(() => decodeRecord(withClass(bad))).toThrow(
        expect.objectContaining({ code: "corrupt" }),
      );
    for (const unknown of ['""', '"archived"']) {
      const file = path("a.jsonl");
      writeFileSync(file, `${withClass(unknown)}\n`);
      const store = new JsonlArtifactStore(file, "ns", [TRUSTED], BOTH);
      await expect(store.get(record.capsuleId)).rejects.toMatchObject({
        code: "invalid",
      });
    }
  });
});

// Above the default limit. ARTIFACT_LARGE_TEST=1 runs the ceiling itself, which
// alone shows that the codec and checksum can serialize the largest record, but
// needs gigabytes of memory.
const LARGE =
  process.env.ARTIFACT_LARGE_TEST === "1" ? MAX_RECORD_BYTES_CEILING : 24 * MIB;

describe("large JSONL records", () => {
  it("are reopened, read and kept through a purge by a default store", async () => {
    const file = path("large.jsonl");
    const writer = new JsonlArtifactStore(file, "conformance", [TRUSTED], {
      admit: [ENTRY],
      maxRecordBytes: LARGE,
    });
    await writer.init();
    const large = sizedEntry(LARGE);
    const basic = vectorRecord("basic");
    await writer.put(large);
    await writer.put(basic);
    const largeLine = Buffer.from(`${encodeRecord(large)}\n`);

    const reader = new JsonlArtifactStore(file, "conformance", [TRUSTED], {
      admit: [ENTRY],
    });
    const read = await reader.get(large.capsuleId);
    expect(Buffer.from(read.capsule).equals(large.capsule)).toBe(true);
    await reader.purge(basic.capsuleId);
    expect(
      diffRecords(
        vectorRecord("basic.purged"),
        await reader.get(basic.capsuleId),
      ),
    ).toBe("");
    expect(
      readFileSync(file).subarray(0, largeLine.length).equals(largeLine),
    ).toBe(true);
    await reader.put(basic).then(
      () => expect.unreachable("a purged record was put again"),
      (error: unknown) => expect(error).toMatchObject({ code: "purged" }),
    );
    await expect(reader.put(large)).rejects.toMatchObject({ code: "invalid" });
  }, 120_000);

  it("keeps a torn last line longer than one read through a purge", async () => {
    const file = path("torn.jsonl");
    const store = new JsonlArtifactStore(file, "conformance", [TRUSTED]);
    await store.init();
    const basic = vectorRecord("basic");
    await store.put(basic);
    const torn = "x".repeat(200_000);
    writeFileSync(file, torn, { flag: "a" });
    const reopened = new JsonlArtifactStore(file, "conformance", [TRUSTED]);
    await reopened.purge(basic.capsuleId);
    expect(readFileSync(file, "utf8").endsWith(`\n${torn}`)).toBe(true);
    await reopened.get(basic.capsuleId);
  });
});

describe("SQLite record classes", () => {
  it("limits a record to 8 MiB by default", async () => {
    await boundary(await sqlite({ admit: [ENTRY] }), 8 * MIB);
  }, 60_000);

  it("limits a record to the configured size", async () => {
    await boundary(
      await sqlite({ admit: [ENTRY], maxRecordBytes: 24 * MIB }),
      24 * MIB,
    );
  }, 60_000);

  it("stores empty bytes as zero-length blobs, not NULL", async () => {
    const db = database();
    const store = await sqlite(BOTH, db);
    await store.put(sizedEntry(0));
    expect(
      db
        .prepare(
          "SELECT typeof(capsule_bytes) AS c, typeof(producer_envelope) AS e, length(producer_envelope) AS n FROM capsule_store_capsules",
        )
        .get(),
    ).toEqual({ c: "blob", e: "blob", n: 0 });
  });

  it("reads a changed record_class column as corrupt", async () => {
    const db = database();
    await checkChangedColumn(await sqlite(BOTH, db), async (id, value) => {
      db.prepare(
        "UPDATE capsule_store_capsules SET record_class=? WHERE capsule_id=?",
      ).run(value, id);
    });
  });

  it("rolls a transaction's class records back whole", async () => {
    const db = database();
    await checkRollback<Database.Database>(
      await sqlite(BOTH, db),
      async (run) => {
        db.exec("BEGIN");
        await run(db);
        db.exec("ROLLBACK");
      },
      async () =>
        (
          db
            .prepare("SELECT count(*) AS n FROM capsule_store_index_records")
            .get() as { n: number }
        ).n,
    );
  });

  it("migrates a database provisioned before record classes", async () => {
    const file = path("old.db");
    const db = database(file);
    await sqlite(undefined, db);
    db.exec("ALTER TABLE capsule_store_capsules DROP COLUMN record_class");
    const handles = [db];
    await checkMigration({
      open: (options) => {
        const handle = database(file);
        handles.push(handle);
        return new SqliteArtifactStore(
          handle,
          "conformance",
          [TRUSTED],
          options,
        );
      },
      columns: async () =>
        (
          db.pragma("table_info(capsule_store_capsules)") as { name: string }[]
        ).map((c) => c.name),
      checksums: async () =>
        (
          db
            .prepare(
              "SELECT capsule_id || ' ' || record_sha256 AS row FROM capsule_store_capsules ORDER BY capsule_id",
            )
            .all() as { row: string }[]
        ).map((r) => r.row),
    });
    for (const handle of handles) handle.close();
  });

  it("stays readable after a migration is rolled back", async () => {
    const db = database();
    const store = await sqlite({ admit: [ENTRY] }, db);
    db.exec("ALTER TABLE capsule_store_capsules DROP COLUMN record_class");
    const basic = vectorRecord("basic");
    await store.put(basic);
    db.exec("BEGIN");
    await store.migrate();
    await store.getTx(db, basic.capsuleId);
    db.exec("ROLLBACK");
    await store.get(basic.capsuleId);
    await expect(store.put(vectorRecord("class.entry"))).rejects.toThrow(
      /run migrate\(\)/u,
    );
  });
});
