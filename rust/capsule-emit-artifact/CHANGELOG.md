# Changelog

All notable changes to the `capsule-emit-artifact` crate are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this crate uses [Semantic Versioning](https://semver.org/) once it reaches 1.0.

## Unreleased

## 0.0.5

### Fixed

- Concurrent identical `MysqlStore::put`s could return MySQL deadlock error 1213: each held a shared lock from its failed `INSERT` and then read the record `FOR UPDATE`. The duplicate check now reads `FOR SHARE`, so a duplicate `put_tx` takes a shared, not exclusive, lock on the record in the caller's transaction (a lock the transaction already holds stays) ([#670](https://github.com/action-state-group/capsule-evidence/issues/670)).

### Added

- `postgres::PostgresStore` (feature `postgres`): the PostgreSQL backend, with the transaction and index extensions, over the same tables as the Go, TypeScript and Python stores; its `init` creates nothing that would hide a table in a later `search_path` schema ([#694](https://github.com/action-state-group/capsule-evidence/issues/694)) ([#645](https://github.com/action-state-group/capsule-evidence/issues/645)).
- Record classes (`docs/artifact-store.md`, "Record classes"): `RecordClass` (`capsule`, `unsigned_capsule`, `entry`), checked by `check_class`; `StoreOptions` (`admit`, `any_signer`, `max_record_bytes`, 8 MiB by default and 256 MiB at most) through a `with_options` constructor on every backend; and `verify_with`, `prepare_with` and `check_config_with` for a backend of your own. Nothing authenticates an `entry`, an `unsigned_capsule` names no signer, and with `any_signer` the envelope is verified but trusting its signer is the consumer's decision ([#644](https://github.com/action-state-group/capsule-emit/issues/644)).
- `SqliteStore::migrate`, `MysqlStore::migrate` and `PostgresStore::migrate` add the `record_class` column to a database provisioned before it existed. Until then such a database keeps reading and writing `capsule` records, and writing another class is a storage error.
- `conformance::run_record_classes` runs the record class vectors, with `conformance::OpenWithOptions` to pass the construction options. `run`, `run_limited` and `run_with` skip them.

### Changed

- **Breaking:** `Record` gains a `class` field, so a struct literal needs `class: RecordClass::CAPSULE`. A `capsule` record's checksum and JSONL line are unchanged.
- `conformance::diff` compares the class.
- `init_index` and `reindex` in 0.0.4 do not know classes: over a namespace that holds `entry` records, they add the entries' values to the shared index. Upgrade index writers to 0.0.5 before admitting those records, and if an older writer has rebuilt the index, `reindex` with 0.0.5 (`docs/artifact-store.md`, "Libraries that predate record classes").
- A new SQLite, MySQL or PostgreSQL database gets a `record_class` column (default `capsule`) on `capsule_store_capsules`.

## 0.0.4

### Changed

- Requires `agent-action-capsule` 0.11.0 (was 0.10.0). No source change in this crate.

## 0.0.3

### Changed

- Requires `agent-action-capsule` 0.10.0 (was 0.8.0). No source change in this crate.

## 0.0.2

### Changed

- Requires `agent-action-capsule` 0.8.0 (was 0.4.1). No source change in this crate.

### Added

- The optional index extension (`docs/artifact-store.md`, "Optional index
  extension"): the `index` module's `IndexStore` trait (`init_index`,
  `reindex`, `find`), `Query`, `Page` and limits, implemented by every
  backend. `Store::as_index_store` detects it on a `dyn Store`; it defaults
  to `None`. The SQLite and MySQL `SCHEMA` gains three tables
  (`capsule_store_index_paths`, `capsule_store_index_records`,
  `capsule_store_index`); a database provisioned without them keeps
  working and gains them on `init_index`.
- `conformance::run_with` with `conformance::Extensions` declares
  `durable_index`; cases that need `index` run when the store reports it.

## 0.0.1

The first version: the artifact store contract (`docs/artifact-store.md` in
the capsule-emit repository) as the `Store` and `TxStore` traits, with `jsonl`
and `memory` backends and `sqlite` and `mysql` backends behind Cargo features,
and `conformance::run`, the shared conformance suite. It requires
`agent-action-capsule` 0.4.1.

`ArtifactError::Unsupported` reports a store's capability limits, which only
the legacy ledgers have (`docs/legacy-ledger.md`). capsule-emit's legacy
ledger backend is `capsule_emit::legacy_ledger::LegacyLedger` in the
`capsule-emit` crate, which depends on this one. `check_config` and
`decode_strict_json` are public, for a backend of your own. `conformance::run_limited`
with `conformance::Limits` runs the suite for a store with limits, deriving
the `originals` and `purge` capabilities from each case's steps.

Stores admit padding records (`PADDING_RECORD_TYPE`, `is_padding`): checked by
their closed shape instead of AAC Class 1, with a trusted envelope and only
unbound artifacts. `LegacyLedger` stores a padding record through `put` and returns
it from `get`.
