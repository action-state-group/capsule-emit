// Shared by the record class tests of every backend.
import { expect } from "vitest";

import {
  conformanceVectors,
  diffRecords,
  vectorRecord,
} from "../../src/artifact/conformance.js";
import {
  ENTRY,
  storageChecksum,
  UNSIGNED_CAPSULE,
  type Record,
  type Store,
  type StoreOptions,
  type TxStore,
} from "../../src/artifact/index.js";
import type { IndexStore } from "../../src/artifact/lookup.js";

export const MIB = 1024 * 1024;

export const TRUSTED = new Uint8Array(
  Buffer.from(conformanceVectors.keys.trusted ?? "", "hex"),
);

export const BOTH: StoreOptions = { admit: [UNSIGNED_CAPSULE, ENTRY] };

/** A signed capsule record whose capsule, envelope and one original total `size` bytes. */
export function sized(size: number): Record {
  const base = vectorRecord("empty");
  const content = new Uint8Array(
    size - base.capsule.length - base.producerEnvelope.length,
  ).fill(7);
  base.artifacts = [{ name: "blob", state: "present", content }];
  return base;
}

export function sizedEntry(size: number): Record {
  return {
    capsuleId: "e".repeat(64),
    class: ENTRY,
    capsule: new Uint8Array(size).fill(9),
    producerEnvelope: new Uint8Array(),
    artifacts: [],
  };
}

/** `store` admits `entry` and holds records of exactly `limit` bytes, no more. */
export async function boundary(store: Store, limit: number): Promise<void> {
  for (const make of [sized, sizedEntry]) {
    const over = make(limit + 1);
    await expect(store.put(over)).rejects.toMatchObject({ code: "invalid" });
    await expect(store.get(over.capsuleId)).rejects.toMatchObject({
      code: "not_found",
    });
    const exact = make(limit);
    await store.put(exact);
    const stored = await store.get(exact.capsuleId);
    expect(Buffer.from(stored.capsule).equals(exact.capsule)).toBe(true);
    expect(stored.artifacts.map((a) => a.content?.length)).toEqual(
      exact.artifacts.map((a) => a.content?.length),
    );
    await store.put(exact); // an identical retry at the limit
  }
}

/** One SQL database provisioned as it was before `record_class`. */
export interface OldDatabase {
  /** Opens another store over the same database. */
  open(
    options?: StoreOptions,
  ): Store & IndexStore & { migrate(): Promise<void> };
  columns(): Promise<string[]>;
  checksums(): Promise<string[]>;
}

/** Use before, then migration of, a database that lacks the column. */
export async function checkMigration(old: OldDatabase): Promise<void> {
  const store = old.open({ admit: [ENTRY] });
  await store.init();
  expect(await old.columns()).not.toContain("record_class"); // init alters nothing
  const basic = vectorRecord("basic");
  const stored = vectorRecord("basic.stored");
  const entry = vectorRecord("class.entry");

  // Unmigrated, capsule records work as before and another class does not.
  await store.put(basic);
  await store.put(basic);
  expect(diffRecords(stored, await store.get(basic.capsuleId))).toBe("");
  await store.initIndex(["operator"]);
  await store.reindex(["operator"]);
  const refused = await store.put(entry).then(
    () => undefined,
    (error: unknown) => error,
  );
  expect(String(refused)).toMatch(/run migrate\(\)/u);
  expect(refused).not.toHaveProperty("code", "invalid");
  expect((refused as Error).name).toBe("Error"); // a backend error
  await expect(store.get(entry.capsuleId)).rejects.toMatchObject({
    code: "not_found",
  });
  // Open, and used, before the migration.
  const other = old.open();
  await other.get(basic.capsuleId);
  const before = await old.checksums();
  expect(before).toEqual([`${basic.capsuleId} ${storageChecksum(stored)}`]);

  await store.migrate();
  await store.migrate(); // idempotent
  await other.migrate();
  expect((await old.columns()).at(-1)).toBe("record_class");
  expect(await old.checksums()).toEqual(before);
  expect(diffRecords(stored, await store.get(basic.capsuleId))).toBe("");
  await store.put(entry);
  expect((await store.get(entry.capsuleId)).class).toBe(ENTRY);
  await expect(other.get(entry.capsuleId)).rejects.toMatchObject({
    code: "unsupported",
  });
  await other.reindex(["operator"]);
  expect((await other.find()).ids.sort()).toEqual(
    [basic.capsuleId, entry.capsuleId].sort(),
  );
}

/** A changed `record_class` column reads as `corrupt`. `store` admits both. */
export async function checkChangedColumn(
  store: Store,
  setClass: (id: string, recordClass: string) => Promise<void>,
): Promise<void> {
  const capsule = vectorRecord("empty");
  const entry = vectorRecord("class.entry");
  const unsigned = vectorRecord("class.unsigned");
  for (const record of [capsule, entry, unsigned]) await store.put(record);
  for (const [record, changes] of [
    [capsule, ["entry", "unsigned_capsule", "", "archived"]],
    [entry, ["capsule", "unsigned_capsule", ""]],
    [unsigned, ["capsule", "entry", ""]],
  ] as const)
    for (const recordClass of changes) {
      await setClass(record.capsuleId, recordClass);
      await expect(
        store.get(record.capsuleId),
        `${record.class ?? "capsule"} -> ${JSON.stringify(recordClass)}`,
      ).rejects.toMatchObject({ code: "corrupt" });
    }
}

/** `putTx`/`getTx` of class records, rolled back, leave nothing behind. */
export async function checkRollback<Tx>(
  store: TxStore<Tx> & IndexStore,
  inRolledBackTx: (run: (tx: Tx) => Promise<void>) => Promise<void>,
  indexRows: () => Promise<number>,
): Promise<void> {
  await store.initIndex(["operator"]);
  for (const name of ["class.entry", "class.unsigned"]) {
    const record = vectorRecord(name);
    await inRolledBackTx(async (tx) => {
      await store.putTx(tx, record);
      const got = await store.getTx(tx, record.capsuleId, true);
      expect(got.class).toBe(record.class);
    });
    await expect(store.get(record.capsuleId)).rejects.toMatchObject({
      code: "not_found",
    });
    expect(await indexRows()).toBe(0);
  }
  expect((await store.find()).ids).toEqual([]);
}
