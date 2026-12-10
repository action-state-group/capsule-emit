# Artifact storage

Optional persistence packages for the capsule-emit Go module. Root emit APIs retain their
existing storage-free behavior.

## Storage boundary

- The contract is written once for every language in
  [docs/artifact-store.md](../../docs/artifact-store.md). In Go it is the
  `artifact.Store` interface (`Namespace`/`Init`/`Put`/`Get`/`Purge`); each
  backend keeps its own `New`, because each takes its own storage handle. Five
  backends implement it: `artifact/mysql` (MySQL 8.4/InnoDB), `artifact/postgres`
  (PostgreSQL, through `database/sql`), `artifact/sqlite`
  (modernc, pure-Go, single file), `artifact/jsonl` (a flat JSONL file, single
  writer, no database driver) and `artifact/memory` (process memory, for tests
  and short-lived tools). None is the default; the caller selects one. Each
  stores exact sealed Capsule bytes, a Producer Envelope, and associated
  originals. None seals, appends to CLL, or publishes checkpoints. Only the SQL
  backends implement the optional `artifact.TxStore` (`PutTx`/`GetTx`) for
  joining a caller-owned transaction; detect it with a type assertion.
- Every backend also implements the optional `artifact.IndexStore`
  (`InitIndex`/`Reindex`/`Find`): a namespace declares JSON paths into its
  Capsules, the store extracts their values at `Put`, and `Find` returns the
  matching Capsule IDs in admission order, a page at a time. Admission order
  is not CLL order. The SQL backends persist the declaration; `jsonl` and
  `memory` keep it in the open store.
- The SQL backends hold immutable Capsule/envelope bytes and an inventory checksum
  in `capsule_store_capsules`, and named originals plus purge tombstones in
  `capsule_store_artifacts`. The JSONL backend instead stores one record per line
  (the same `snake_case` wire shape as `artifact.Record`, portable to the
  capsule-emit-ts JSONL store), with an in-memory `capsule_id`-to-offset index built
  on open and no separate inventory checksum, so read-time verification proves the
  retained record's authenticity but not inventory completeness.
- Artifacts normally use `payload` and optional `agent_output`. Explicit digest
  bindings also support effect request/response preimages. The current AAC wire
  name for a payload commitment is `agent_input_digest`; storage does not rename it.
- An attachment with no digest binding is NOT authenticated by the Capsule.
  Exact-byte SHA-256 checksums detect storage corruption, not producer intent.
- Reads verify Capsule identity, Producer Envelope, the configured trusted
  signer, and every retained bound preimage using the upstream JCS algorithm.
  The SQL backends additionally detect inventory tampering via a stored record
  checksum; the JSONL backend has no independent inventory checksum, so an
  otherwise-valid line with an unbound or never-retained entry removed still
  reads. It verifies the retained contents, not inventory completeness.
- Namespace is a storage boundary, not a CLL log ID. Multiple logs can reference
  the same stored Capsule. Separate namespaces require separate reader policy.

## Record classes and options

Every `New` takes options after the trusted keys
([contract](../../docs/artifact-store.md#construction-options)):

```go
store, err := sqlite.New(db, "ledger", nil,
    artifact.AnySigner(),
    artifact.Admit(artifact.ClassUnsignedCapsule, artifact.ClassEntry),
    artifact.MaxRecordBytes(artifact.MaxRecordBytesCeiling))
```

`Record.Class` selects the [record class](../../docs/artifact-store.md#record-classes);
the zero value is a producer-signed capsule. A store that does not admit a
record's class returns `artifact.ErrUnsupported`.

These options give up checks. Nothing authenticates an `entry`: it is opaque
bytes. An `unsigned_capsule` names no signer. With `AnySigner` the envelope is
still verified, and whether to trust its signer is your decision.

## Use from Go

This complete function receives deployment configuration from its caller; it
does not assume a global profile, embed credentials, or connect at import time.
The caller must keep the record's originals separate from the sealed Capsule.

```go
package application

import (
    "context"
    "crypto/ed25519"
    "database/sql"
    "errors"

    "github.com/action-state-group/capsule-emit/go/artifact"
    mysqlstore "github.com/action-state-group/capsule-emit/go/artifact/mysql"
    _ "github.com/go-sql-driver/mysql"
)

func Persist(ctx context.Context, dsn, namespace string,
    trustedKey ed25519.PublicKey, record artifact.Record) (err error) {
    db, err := sql.Open("mysql", dsn)
    if err != nil { return err }
    defer func() { err = errors.Join(err, db.Close()) }()
    store, err := mysqlstore.New(db, namespace, []ed25519.PublicKey{trustedKey})
    if err != nil { return err }
    // Provision tables once during deployment, not inside a business transaction.
    if err = store.Init(ctx); err != nil { return err }
    return store.Put(ctx, record)
}
```

Trusted Ed25519 keys are the constructor's list. For ML-DSA producers add
`artifact.TrustMLDSA(publicKeys...)` (raw ML-DSA-65 or ML-DSA-87 public keys);
the list may then be empty. `artifact.ResolveKeys` supplies keys that only
resolve a signature under `artifact.AnySigner`. A reader of a ledger passes
`artifact.ResolveStoredKeys()` to resolve each ML-DSA record from the public key
stored with it; that key authorizes nothing, so the signer must still be trusted
unless `artifact.AnySigner` is set.

Construct each original as `artifact.Artifact{Name: "payload", Content: original,
Binding: artifact.PayloadDigest, State: artifact.Present}`. An absent output needs
no artifact. Use `NeverRetained` only when non-retention is known, not as a fallback
for a failed lookup. `Purged` is created exclusively by `Purge`.

`PutTx` and `GetTx` join a caller-owned transaction on the same database, allowing
atomic artifact writes and other application-owned SQL writes. Both SQL backends
share the `artifact.TxStore` signature `GetTx(ctx, tx, id, lock)`: on MySQL, `lock`
reads with `FOR UPDATE`; on SQLite it changes nothing, because SQLite already
serializes writers.

```go
if txs, ok := store.(artifact.TxStore); ok {
    err = txs.PutTx(ctx, tx, record)
}
```
 Roll back the
whole transaction on any error. No CLL append belongs inside this SQL transaction
unless its backend explicitly supports that same transaction contract.

`Put` retries an InnoDB deadlock at most four times after the first attempt, with
context-aware bounded backoff. Each attempt owns and rolls back its SQL transaction.
`PutTx` never retries: the caller decides how to replay its entire transaction.

The SQLite backend (`artifact/sqlite`) exposes the identical
`New`/`Init`/`Put`/`PutTx`/`Get`/`GetTx`/`Purge` API and the same immutability,
idempotent-retry, conflict, and fail-closed-read semantics. Open it with the
`sqlite` driver, `PRAGMA foreign_keys=ON`, a `busy_timeout`, and a single open
connection so writes serialize. `busy_timeout` absorbs transient
`SQLITE_BUSY`/`SQLITE_LOCKED` while another connection holds the write lock;
persistent contention surfaces as a retryable error the caller replays, rather
than an internal busy loop (unlike the MySQL backend's InnoDB deadlock retry). It
stores the same two tables in one local file, which may also hold a cll-go SQLite
log in its own tables.

## PostgreSQL

The PostgreSQL backend (`artifact/postgres`) exposes the same
`New`/`Init`/`Put`/`PutTx`/`Get`/`GetTx`/`Purge` and index API, and the same
immutability, idempotent-retry, conflict and fail-closed-read semantics, on the
same two tables (`schema.sql` lists the DDL). It runs on `database/sql` with the
pgx stdlib driver, so `PutTx`/`GetTx` take a `*sql.Tx`, exactly as the other SQL
backends do:

```go
import (
    "database/sql"

    _ "github.com/jackc/pgx/v5/stdlib"

    "github.com/action-state-group/capsule-emit/go/artifact/postgres"
)

db, err := sql.Open("pgx", dsn)            // driver name "pgx"
store, err := postgres.New(db, "gateway", trustedKeys)
err = store.Init(ctx)                       // once, at provisioning
```

Compose an artifact write with your own rows, such as a checkpointed local-log
identity, in one transaction begun on the same `*sql.DB`:

```go
tx, err := db.BeginTx(ctx, nil) // READ COMMITTED, the PostgreSQL default
if err != nil { return err }
defer tx.Rollback()
if err = store.PutTx(ctx, tx, record); err != nil { return err }
if _, err = tx.ExecContext(ctx, `INSERT INTO my_log_identity (capsule_id, head) VALUES ($1, $2)`,
    record.CapsuleID, head); err != nil { return err }
return tx.Commit()
```

Both writes commit or roll back together. Notes that differ from MySQL:

- A native `pgx.Tx` cannot join: begin the transaction through `database/sql`, so
  your own statements run on the same `*sql.Tx`. A pgx pool and a `database/sql`
  handle can share a DSN but not a transaction.
- `PutTx` requires a READ COMMITTED transaction (the default) and returns
  `ErrInvalid` otherwise. It also takes a shared per-namespace advisory lock, held
  until your commit, so that `InitIndex`/`Reindex` (which take it exclusively) and
  an in-flight write never miss each other's rows; PostgreSQL locking reads do not
  see uncommitted rows, so the MySQL backend's row locks do not carry over.
- A failed statement aborts a PostgreSQL transaction. The store therefore detects
  a duplicate record with `ON CONFLICT DO NOTHING` and never relies on catching an
  error; after any `PutTx`/`GetTx` error, roll back the whole transaction.
- `GetTx` with `lock` reads `FOR UPDATE`. Use READ COMMITTED (the default). Under
  REPEATABLE READ, locking a row that changed after your snapshot fails with
  serialization failure `40001`; replay the whole transaction.
- `Put` retries a serialization failure (`40001`) or deadlock (`40P01`) at most
  four times after the first attempt, with context-aware bounded backoff. `PutTx`
  never retries.
- Provision with `Init` at deployment, not inside a business transaction. Only
  `Migrate` alters an existing table.

The JSONL backend (`artifact/jsonl`) exposes the same
`New`/`Init`/`Namespace`/`Put`/`Get`/`Purge` API and the same immutability,
idempotent-retry, conflict, and fail-closed-read semantics, backed by a single
UTF-8 file of one record per line. `New` builds the offset index by scanning the
file, `Put` appends a line, `Get` seeks to the indexed line, and `Purge` rewrites
the file through a temp file and atomic rename, blanking Present originals to
Purged while preserving the inventory and each original's SHA-256. It assumes a
single writer and provides no multi-process file locking, no crash-atomicity
beyond the rename, and no `PutTx`/`GetTx`. The on-disk format is byte-compatible
with the capsule-emit-ts `artifact/jsonl` store in either direction, and the shared
conformance vectors pin its exact lines.

The memory backend (`artifact/memory`) keeps prepared records in a map behind a
mutex. It follows the same contract, persists nothing, and has no `PutTx`/`GetTx`.

## Lifecycle and operations

Writes are immutable and byte-identical retries are idempotent. Changed bytes,
bindings, names, or retention declarations return `ErrConflict`. Reads return
`ErrNotFound` for unknown IDs and fail closed on digest and signature errors (the
SQL backends also fail closed on an inventory-checksum mismatch; JSONL has no such
checksum, per the storage-boundary note above).
`Purge` removes all associated originals while preserving commitments and
tombstones; retries cannot resurrect them. It cannot erase backups or exports.
Purged/never-retained originals are unavailable, not digest-verified.

`Purge` locks and checks the namespace-scoped Capsule row, but deliberately does
not require successful inventory, payload, or signer verification before erasure.
Corrupt records and records whose signer is no longer trusted can still have
their surviving originals removed. This does not repair corruption: `Get` and
`GetTx` continue to fail closed. Database access and namespace authorization must
therefore authorize erasure independently of the configured signer allowlist.

SDK inserts explicitly write UTC `created_at`, matching UTC `purged_at` even on
non-UTC MySQL sessions. Table defaults are unchanged; direct SQL writers must
choose their timestamp policy explicitly.

The limits are 64 artifacts, 65,535 bytes per Producer Envelope (the schema's
`BLOB` bound), and, per record, 8 MiB of Capsule/envelope/original bytes unless
`artifact.MaxRecordBytes` sets another limit (256 MiB at most). Set MySQL
`max_allowed_packet` to at least twice that limit. Retention scheduling,
backup policy, encryption at rest, connection TLS, credentials, and namespace
authorization are deployment responsibilities. Namespace filtering is not a
replacement for DB access control. Metadata/tombstones remain until an explicit
future retention policy removes the collection; no automatic pruning runs.

`Init` creates the current tables in an empty database and does not alter an
existing schema. On a SQL database provisioned before record classes, call the
store's `Migrate` once to add the `record_class` column. Producer key rotation is supported by
configuring an allowlist containing both retained historical and current keys.

No application-specific schema migrations, field-level selective disclosure,
profile management, or CLI commands are included. The root emit package and the
`artifact` package import no storage driver. Importing `artifact/mysql` links the
MySQL driver; importing `artifact/sqlite` links the pure-Go SQLite driver;
`artifact/jsonl` and `artifact/memory` link no driver at all (standard library only). An application
links only the backend it chooses.

## Tests

```sh
go test ./...
```

Every backend runs the shared, language-neutral conformance suite
([test-vectors/artifact-store](../../test-vectors/artifact-store/)) through
`artifacttest.Run`. A backend you write conforms when it passes the same call:

```go
func TestConformance(t *testing.T) {
    artifacttest.Run(t, artifacttest.Harness[*sql.DB]{
        NewBacking: openEmptyDatabase, // fresh storage for each case
        Open: func(t *testing.T, db *sql.DB, ns string, keys []ed25519.PublicKey) (artifact.Store, error) {
            return mystore.New(db, ns, keys)
        },
        Capabilities: artifacttest.Capabilities{Durable: true, SharedBacking: true},
    })
}
```

A backend that implements record classes also sets `OpenWithOptions`, which
passes the options to its constructor; without it those cases are skipped.

`artifacttest` embeds a copy of the vectors; its tests fail if the copy drifts
from the shared file. Regenerate both with `UPDATE_ARTIFACT_VECTORS=1 go test
./artifact/artifacttest/` after an intentional contract change.

Generic MySQL integration tests opt in through `CAPSULE_STORAGE_TEST_DSN` and
accept only TCP `127.0.0.1` and database `capsule_storage_test`. Use a disposable
MySQL 8.4 instance; the tests create namespace-scoped fixtures and intentionally
corrupt their own rows to exercise fail-closed behavior. Without that variable,
MySQL tests skip. The SQLite and JSONL backends need no external server and always
run against a temporary file. Unit tests use testify `assert` and `require`.

Application-specific, one-off migration rehearsal tools are deliberately outside
this repository and are not part of its distribution.
