# capsule-emit-artifact

An artifact store for Agent Action Capsules: the exact bytes of a sealed
Capsule, one Producer Envelope over its Capsule ID, and the business originals
the Capsule commits to (normally the payload and the agent output), with
retention and purge. It never seals, signs or appends to a CLL log.

The contract is written once for every language in
[`docs/artifact-store.md`](https://github.com/action-state-group/capsule-emit/blob/main/docs/artifact-store.md),
and the Go, TypeScript, Python and Rust stores read each other's JSONL files and
SQL rows.

| Backend | Module | Cargo feature | Transactions |
|---|---|---|---|
| One JSONL file per namespace | `jsonl` | none | no |
| Process memory | `memory` | none | no |
| SQLite (rusqlite, bundled) | `sqlite` | `sqlite` | yes |
| MySQL 8.4 (`mysql` crate) | `mysql` | `mysql` | yes |
| PostgreSQL (`postgres` crate) | `postgres` | `postgres` | yes |

Without features the crate links no database driver. Every backend implements
`Store` (`namespace`, `init`, `put`, `get`, `purge`); the SQL backends also
implement `TxStore` (`put_tx`, `get_tx` with `lock`). The `mysql` feature uses
the `mysql` crate with no TLS; enable one of its TLS features in your own
manifest when the connection needs it.

`PostgresStore::new` takes a `postgres::Client` you connected, so TLS is your
choice; it must be outside any transaction. Its `put_tx` and `get_tx` take a
`Client` inside a transaction block: one you began with `BEGIN`, or the one a CLL
PostgreSQL transaction's `connection()` returns. `put_tx` requires that
transaction to be `READ COMMITTED`.

```rust
use capsule_emit_artifact::{jsonl::JsonlStore, Store};

let store = JsonlStore::new("artifacts.jsonl", "my-namespace", [trusted_public_key])?;
store.init()?; // creates the file once
store.put(&record)?; // verifies the Capsule, envelope signer and bound originals
let stored = store.get(&record.capsule_id)?;
store.purge(&record.capsule_id)?; // erases originals, keeps their commitments
```

By default a store keeps producer-signed `capsule` records of up to 8 MiB. Each backend's
`with_options` constructor takes `StoreOptions` to admit `unsigned_capsule` and
`entry` records, accept any signer or change the size limit
([record classes](https://github.com/action-state-group/capsule-emit/blob/main/docs/artifact-store.md#record-classes)).
Nothing authenticates an `entry`, which is opaque bytes, and an
`unsigned_capsule` names no signer. With `any_signer` the envelope is still
verified, and whether to trust its signer is your decision.
On a SQL database created by an earlier version, run `migrate()` before writing
another class.

```rust
use capsule_emit_artifact::{jsonl::JsonlStore, RecordClass, StoreOptions};

let options = StoreOptions {
    admit: vec![RecordClass::ENTRY],
    ..StoreOptions::default()
};
let store = JsonlStore::with_options("log.jsonl", "my-log", [trusted_public_key], options)?;
```

Every backend also implements the optional index extension, `IndexStore`: a
namespace declares JSON paths into its Capsules with `init_index`, the store
extracts their values when it admits a record, and `find` pages through the
matching Capsule IDs. The SQL backends persist the declaration; `jsonl` and
`memory` keep it in the open store only. `Store::as_index_store` detects the
extension on a `dyn Store`.

```rust
use capsule_emit_artifact::{IndexStore, Query};

store.init_index(&["operator", "fixture.tags"])?;
let mut query = Query::default();
query.r#where.insert("operator".into(), "op-a".into());
let page = store.find(&query)?; // page.ids, then page.next as query.after
```

`conformance::run` runs the shared, language-neutral conformance suite against
any `Store`, including one you write; `conformance::run_limited` runs it for a
store with capability limits, and `conformance::run_record_classes` for a store
with record classes.

capsule-emit's existing ledger (`capsules.jsonl` + `signed-statements/`) is a
`Store` too, in the `capsule-emit` crate (`capsule_emit::legacy_ledger`), which
depends on this one
([`docs/legacy-ledger.md`](https://github.com/action-state-group/capsule-emit/blob/main/docs/legacy-ledger.md)).

`agent-action-capsule` turns on serde_json's `arbitrary_precision` feature,
for this crate and for everything built with it. serde_json then reads `-0`
as the integer 0, as the Go and Python references do, so
agent-action-capsule's verifier accepts it instead of refusing it as a float.

Licensed under Apache-2.0.
