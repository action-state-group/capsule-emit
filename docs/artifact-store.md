# Artifact store contract

This is the single written contract for capsule-emit's optional artifact store
in every language. Each language's interface cites it, and the shared
conformance suite in [`test-vectors/artifact-store/`](../test-vectors/artifact-store/)
checks it. A backend, built in or written by a user, conforms when it passes that
suite.

An artifact store keeps the exact bytes of a sealed Capsule, one Producer
Envelope over its Capsule ID, and the business originals the Capsule commits to
(normally the payload and the agent output). A store constructed to do so also
keeps records of two other [classes](#record-classes). It never seals, signs, appends to a
CLL log or publishes checkpoints. The CLL log records that a Capsule ID exists;
the artifact store keeps what it was. One Capsule can appear in several logs, so a
namespace is a storage scope, never a CLL log ID.

## Record model

| Field | Type | Meaning |
|---|---|---|
| `capsule_id` | 64 lowercase hex characters | The Capsule ID the record is stored under |
| `capsule` | bytes | The exact sealed Capsule (AAC format 4, `canonicalization_id: "jcs"`), or a padding record (see below) |
| `producer_envelope` | bytes | One COSE_Sign1 Producer Envelope over `capsule_id` |
| `artifacts` | list of artifacts | The declared originals, at most one per name |
| `class` | `capsule` (default), `unsigned_capsule` or `entry` | The record's [class](#record-classes), omitted from encodings when `capsule`. Python names it `record_class` |

The three fields above `class` read as written for a `capsule` record; the other
classes narrow them as [Record classes](#record-classes) says.

Each artifact has:

| Field | Type | Meaning |
|---|---|---|
| `name` | `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` | Unique within the record; normally `payload` or `agent_output` |
| `binding` | one digest field, or empty | The Capsule digest this original must match. Empty means the original is NOT authenticated by the Capsule |
| `content` | bytes, or absent | The original. Present exactly when `state` is `present`; zero-length content is valid and distinct from absent |
| `state` | `present`, `purged`, `never_retained` | Availability, not authenticity |
| `content_sha256` | 64 lowercase hex characters, or empty | SHA-256 of the exact `content` bytes. Required for `present` and `purged`; empty for `never_retained` |

The supported bindings are exactly these AAC format-4 JSON-DIGEST fields:

- `model_attestation.compute_attestation.agent_input_digest` (the payload)
- `model_attestation.compute_attestation.agent_output_digest`
- `effect.request_digest`
- `effect.response_digest`

`content_sha256` detects storage corruption. It is not a producer claim. An
omitted artifact is undeclared, not evidence that it was never retained:
`never_retained` must be declared explicitly. `purged` is created only by
`purge`.

### Padding records

A padding record (Evidence Layer -00, "What a Checkpoint Reveals") is a log
leaf that is not a Capsule: a store appends padding records so that a
checkpoint's size falls on a bucket boundary. It is stored like a Capsule, so a
log that keeps its records here keeps its padding here too. Its `capsule` bytes
decode to a JSON object with `record_type: "padding"` and exactly the members
`capsule_id`, `record_type`, `epistemic_type` and `store_nonce`, the record
agent-action-capsule's padding vectors (`vectors/evidence-layer/padding/`)
define, so `signature` and `key_id` members are not part of its form and make it
`invalid`. Admission checks the decoded members and the recomputed
`capsule_id` (Verification, step 2), not a byte form: like a Capsule, any
strict-JSON serialization of the record is accepted. It carries a Producer Envelope like
a Capsule and may declare only unbound artifacts, because it commits to no
digest.

`get` returns a padding record like any other record. A caller that needs a
Capsule checks `record_type` and treats a padding record as not a Capsule.

### The producer key artifact

The name `producer_public_key` is reserved by the [SQL
ledger](ledger.md#ml-dsa-records): on an ML-DSA `capsule` record, an unbound
artifact under it holds the producer's raw public key, so a reader of the ledger
can resolve the signature. It is a stored contract: a ledger reader keeps
reading that name. A stored key that does not verify the record's envelope makes
the record `invalid`, even if the caller supplies the right key. On any other
record the SQL ledger refuses the name. The key authorizes nothing. A purge
erases it like any original. Other users of an artifact store do not read it. A
ledger reader does: the Python SQL ledger always, and in Go a store (or
`artifact.Verify`) constructed with `artifact.ResolveStoredKeys()`, which also
reports `invalid` for the name on a record of another class, or for a stored key
beside an Ed25519 envelope.

### Record classes

| `class` | Content check on `put` and `get` | Producer Envelope | Artifacts |
|---|---|---|---|
| `capsule` (default) | AAC format 4, Class 1 and the computed Capsule ID, or the padding form | required | as above |
| `unsigned_capsule` | AAC format 4, Class 1 and the computed Capsule ID (not the padding form) | empty | as above |
| `entry` | none: `capsule` holds opaque bytes, kept under the `capsule_id` the caller names | empty | none |

An `entry` record makes no claim at all: nothing authenticates it and nothing
binds its ID to its bytes. It can therefore hold any log entry byte for byte,
including text no strict JSON parser accepts. Whoever reads it parses and
verifies it. An `unsigned_capsule` is well formed and content addressed, but
names no signer.

A store admits `unsigned_capsule` and `entry` only when it is constructed with
`admit`, a set of those two names that is empty by default, so a store that sets
nothing keeps only producer-signed records. A store that does not admit a
record's class reports `unsupported` on `put` and on `get` of it. A class name
the store does not know is `invalid`.

`signature` and `key_id` members inside the `capsule` bytes are outside the
Capsule ID and are never verified, in any class. A record's signer is named only
by its `producer_envelope`.

One `capsule_id` holds one record in a namespace, whatever its class, and the
first write wins. An `entry` is stored under an ID that nothing checks, so one
written at a Capsule's ID makes every later `put` of that Capsule fail. A store
that admits `entry` must therefore take `entry` writes only from writers it
trusts with every ID in the namespace.

The writer picks the class before writing, from what it holds. A store never
infers a class from content and never changes one: a damaged signed Capsule
stays an invalid `capsule`; it does not become an `entry`.

#### How a sealing ledger picks the class

A ledger that records what `seal()` and its companions write picks the class in
this order. (The record class is part of this contract today; the ledger that
applies this order is not yet released.) This is the writer choosing a class
before it writes: the store still never re-classes a record. "With a warning"
means the write succeeds and its caller is told through the language's ordinary
warning channel (in Python, a `RuntimeWarning`).

1. A disclosure, checkpoint stamp or witness backfill writer: `entry`.
2. Signature members (`signature`, `key_id`) that do not hold a COSE_Sign1, as a
   custom `Signer` may produce: `entry`, with a warning. A COSE_Sign1 here is a
   hex `signature` that decodes as one CBOR item, tag 18 around a four-element
   array.
3. A COSE_Sign1 that fails verification, as a Producer Envelope over the
   record's ID or because `key_id` is not its signer: the record is refused.
4. A verified envelope: `capsule` when the content check of `capsule` passes,
   else `entry`, with a warning.
5. No signature members: `unsigned_capsule` when the content check of
   `unsigned_capsule` passes, else `entry`, with a warning.

The conformance vectors' `class_choice` section pins each branch.

#### Checkpoint stamps and witness backfills

Stamps and backfills are `entry` records, so the store checks nothing in them.
Whoever reads them as bookkeeping checks their shape and binding:

- A stamp holds a checkpoint whose entry digest is the record's ID and whose
  signature verifies. Its COSE statement, when present, passes signature
  verification and agrees with the checkpoint on every signed field: size, root,
  `log_id`, key, timestamp and predecessor.
- A backfill's ID is the SHA-256, in lowercase hex, of its body: the object of
  the members `checkpoint_entry_digest` and `witness`, serialized with every
  object's keys sorted by Unicode code point (not by UTF-16 code unit, as JCS
  sorts), `,` and `:` as separators with no whitespace, and every
  character outside U+0020 to U+007E escaped (`\b`, `\f`, `\n`, `\r`, `\t`,
  else `\uxxxx` in lowercase hex, as a surrogate pair above U+FFFF), as are `"`
  and `\` (`\"`, `\\`). This is Python's `json.dumps(body, sort_keys=True,
  separators=(",", ":"))`. A body holds only objects, strings, booleans and
  integers, written in decimal with no fraction or exponent; one with any other
  value is malformed.

A malformed stamp or backfill is reported at its position and skipped. It never
stops the read.

## Operations

Names follow each language's conventions (`Put`/`put`); the argument order and
semantics are the same everywhere.

| Operation | Contract |
|---|---|
| construct `(storage, namespace, trusted_keys, options)` | Validates configuration and writes nothing: no schema changes, no files created. `namespace` must match the artifact-name pattern above; `trusted_keys` must be non-empty (empty with `any_signer`) and each key a raw 32-byte Ed25519 public key (Python also takes ML-DSA-65 and ML-DSA-87 public keys here; Go takes those through `artifact.TrustMLDSA`, and the list may then be empty), else `invalid`. An ML-DSA envelope names its key by thumbprint, so it also needs the key to resolve: a trusted one, or a resolve-only one (`keys=` in Python, `artifact.ResolveKeys` in Go) that authorizes nothing. See [Construction options](#construction-options). A file backend (`jsonl`) may read existing storage to build its index, and reports a read failure as a backend error |
| `namespace` | Returns the namespace the store was constructed with |
| `init()` | Provisions storage (tables, file). Idempotent; never alters existing schema or data. Run during provisioning, not inside an application transaction |
| `migrate()` | SQL backends only: adds what a database provisioned by an earlier version lacks (the `record_class` column). Idempotent. Run during provisioning |
| `put(record)` | Admits an immutable record (see Admission) |
| `get(id)` | Returns the stored record after verifying it (see Reads) |
| `purge(id)` | Erases the originals of a stored record (see Retention and purge) |

Constructors stay per backend, because each takes its own storage handle.

### Construction options

| Option | Default | Meaning |
|---|---|---|
| `admit` | empty | The [record classes](#record-classes) the store admits besides `capsule`: any of `unsigned_capsule` and `entry`. Any other value is `invalid` |
| `any_signer` | off | Accept a Producer Envelope from any signer. The envelope is still verified and still names its signer; whether to trust that signer is the consumer's decision. `trusted_keys` is then empty: giving keys with it is `invalid`, so pinned keys are never silently ignored |
| `max_record_bytes` | 8 MiB | The largest record `put` admits, counting Capsule, envelope and original bytes. 1 to 256 MiB, else `invalid`. It limits admission only: `get` returns a stored record whatever the reading store's limit |
| `artifact.ResolveStoredKeys()` (Go) | off | For a ledger reader: resolve an ML-DSA envelope with the record's [producer key artifact](#the-producer-key-artifact). It authorizes nothing. Python has no flag: its SQL ledger always does this |

### Admission (`put`)

`put` runs these steps in order and stops at the first failure:

1. **Check the class.** An unknown `class` is `invalid`; one the store does
   not admit is `unsupported`.
2. **Prepare.** Copy the caller's buffers. Reject more than 64 artifacts or a
   Producer Envelope over 65,535 bytes (`invalid`). Then check each artifact
   in record order: a `purged` state is rejected (`purged`); for a `present`
   artifact, compute `content_sha256` over its content (none counts as
   zero-length) and reject a different caller-supplied value (`corrupt`). The
   first failing artifact decides the code. Finally reject a record whose
   Capsule, envelope and contents together exceed `max_record_bytes`
   (`invalid`).
3. **Verify** the prepared record with the store's configuration (see
   Verification).
4. **Insert or reconcile.** If no record with this `capsule_id` exists in the
   namespace, store it atomically. If one exists, read it with the same
   fail-closed checks as `get` (an error there is returned), then compare
   storage checksums:
   a different checksum is `conflict`; an equal checksum whose stored record has
   any `purged` artifact is `purged`; otherwise the call is an idempotent retry
   and succeeds without writing.
   So when the ID holds a record of a class this store does not admit, written
   by a store that does, the result is `unsupported`, not `conflict`.

Artifact order is not part of a record: a retry that lists the same artifacts
in another order is the same record.

### Verification

Verification checks a record as its class requires; it is run on every `put` and
every `get`, in this order:

0. The class is known (else `invalid`) and admitted (else `unsupported`). `put`
   has already checked this, as its first step.
1. `capsule_id` matches `^[0-9a-f]{64}$`, else `invalid`. For the classes other
   than `capsule`, `producer_envelope` is empty, else `invalid`. An `entry` has
   no artifacts, else `invalid`, and its verification ends here.
2. `capsule` decodes as strict JSON (UTF-8, no duplicate keys, no trailing
   data), else `invalid`. Then:
   - When the class is `capsule` and it is an object whose `record_type` is
     `padding`, it is a padding
     record: it has no member besides `capsule_id`, `record_type`,
     `epistemic_type` and `store_nonce`; `epistemic_type` is
     `producer_claim`; `store_nonce` is 64 lowercase hex characters; and
     `capsule_id` equals the record's `capsule_id` and the AAC JSON-DIGEST of
     the object without `capsule_id`. Else `invalid`. The format-4 profile
     check and AAC Class 1 do not apply, and a padding record that carries
     `format_version` or `canonicalization_id` fails the member check.
   - Otherwise it is AAC format 4 with `canonicalization_id: "jcs"`, passes
     AAC Class 1 verification, and its computed Capsule ID equals
     `capsule_id`. Else `invalid`.
3. For a `capsule`, `producer_envelope` verifies as an AAC Producer Envelope
   over `capsule_id`, else `invalid`.
4. For a `capsule`, the envelope's signer is one of the trusted keys, else
   `untrusted_signer`. With `any_signer`, every signer passes.
5. For each artifact, in record order:
   - `name` matches the name pattern and is not repeated, else `invalid`.
   - A non-empty `binding` is a supported digest field whose value in the Capsule
     is 64 lowercase hex characters, else `invalid`. A padding record has no
     digest fields, so any binding on it is `invalid`.
   - `present`: `content` is present, else `invalid`; a non-empty
     `content_sha256` equals SHA-256 of `content`, else `corrupt`; with a
     binding, the AAC JSON-DIGEST of `content` (strict JSON, then JCS, then
     SHA-256) equals the committed digest, and content that is not strict JSON
     also fails, else `digest_mismatch`.
   - `purged`: no `content`, and `content_sha256` is 64 lowercase hex characters,
     else `invalid`.
   - `never_retained`: no `content` and an empty `content_sha256`, else
     `invalid`.
   - Any other state is `invalid`. A record that a language's codec cannot
     represent (for example an unknown state in a typed enum) is also `invalid`.

Verification does not check CLL inclusion, external references or business
correctness.

### Reads (`get`)

`get` rejects a malformed `id` (`invalid`, the same pattern as `capsule_id`)
before any I/O, returns `not_found` when the namespace has no such record, and
otherwise returns the record only if it verifies. Reads fail closed: a backend
with a stored inventory checksum (the SQL backends) returns `corrupt` when the
recomputed storage checksum differs, before verification. So a changed class
column is `corrupt`, and an intact record of a class the reading store does not
admit is `unsupported`. `get` never invents a
retention state for an artifact it did not store.

Returned artifacts may come back in any order; compare them by name.

### Retention and purge

`purge(id)` rejects a malformed `id` (`invalid`) and returns `not_found` when the
namespace has no such record. Otherwise it changes every `present` artifact to
`purged`, drops its `content` and keeps its `content_sha256`. `purged` and
`never_retained` artifacts are unchanged. The Capsule, envelope, inventory and
bindings stay, so the storage checksum is unchanged.

- `purge` is idempotent.
- `purge` needs only the record's existence in the namespace. It does not verify
  integrity or the signer, so records that fail verification or the storage
  checksum, and records whose signer is no longer trusted, can still have their
  originals erased. Two `jsonl` exceptions: a line whose `capsule_id` can still
  be read but which no longer decodes as a record cannot be rewritten, so purge
  returns `corrupt`; a line too damaged to yield its `capsule_id` is not indexed
  when the file is opened, so `get` and `purge` report `not_found` and its bytes
  stay in the file until removed by hand. Authorize erasure
  separately from the signer allowlist. `get` keeps failing closed afterwards.
- A purged original cannot come back: a byte-identical `put` after `purge`
  returns `purged`, and a different record returns `conflict`. In a SQL store or
  a Go `jsonl` store, `put` verifies the stored record first, so one that no
  longer verifies (its [producer key](#the-producer-key-artifact) purged and no
  key given) returns `invalid` instead.
- `purge` does not touch CLL entries, backups, replicas or exports.
- Metadata and tombstones stay until a future explicit retention policy removes
  them. No backend prunes automatically.

## Storage checksum

The storage checksum commits the Capsule, envelope and complete artifact
inventory, including each original's SHA-256, and is unchanged by purge. It is
SHA-256 (lowercase hex) over the UTF-8 bytes of this JSON text, with no
whitespace and keys in exactly this order:

```text
{"capsule_id":ID[,"class":CLASS],"capsule":B64,"producer_envelope":B64,"artifacts":[A,...]}
A = {"name":NAME[,"binding":BINDING],"state":STATE[,"content_sha256":HEX]}
```

- `class` is present only for `unsigned_capsule` and `entry`, so a `capsule`
  record's checksum is the same as before classes existed.
- `capsule` and `producer_envelope` are standard base64 with padding.
- `artifacts` is sorted by `name` (byte order) and written as `[]` when empty.
- `content` is never included. A `purged` state is written as `present`.
- `binding` and `content_sha256` are omitted when empty.

Goldens: `ac78a7aa2b9206e55c1932931afa35f3f5bee9ec836724e925c8e5256cf1ddb9`
(the synthetic two-artifact record) and
`33be5d36fbe3fcd89e5ec0a3ac5feb0ea764fa08053c34d0978c99fc2dfb71f4` (the same
record with no artifacts), pinned in the conformance vectors.

## Error codes

| Code | Meaning |
|---|---|
| `invalid` | Malformed input or configuration, or a record that fails authentication |
| `conflict` | A different record already exists under this Capsule ID |
| `not_found` | No record with this ID in the namespace |
| `purged` | The originals were purged (or the caller tried to write a purged state) |
| `digest_mismatch` | A bound original does not match the Capsule's digest |
| `untrusted_signer` | The Producer Envelope's signer is not trusted |
| `corrupt` | A stored or supplied checksum does not match the bytes |
| `unsupported` | The store does not offer this operation: a record class it does not admit, or a declared [capability limit](#capability-limits) |

Each language exposes these codes: Go as sentinel errors (`artifact.ErrInvalid`,
...), TypeScript as `ArtifactError.code`, Python as `ArtifactError.code` on one
subclass per code, Rust as `ArtifactError::code()`. Storage and driver failures
(I/O, lost connections, an uninitialized store) are backend errors outside this
list; a backend must not report them as `not_found`.

## Capability limits

A store may declare that it keeps no originals or does not purge. The only
such stores are the legacy ledger backends ([legacy-ledger.md](legacy-ledger.md)),
which put the ledgers capsule-emit has always written behind this interface.
A limited store validates its arguments first, then refuses with
`unsupported`: `put` of a record that declares an original it cannot keep, and
`purge` of a well-formed ID. It runs the conformance cases that need neither
(see the vectors' README). No built-in backend other than the legacy ledgers
has a limit. The legacy ledgers admit no record class but `capsule`.

The flat ledger's `consequential` flag, which chose when it synced to disk, is
not part of a record in this contract. A ledger over a store reports it as
`true` for every record, and importing an old ledger does not carry it.
Correlation fields that a ledger looks records up by are declared paths of the
[index extension](#optional-index-extension).

## Optional transactional extension

Backends on a database the application also writes to may let `put` and `get`
join a caller-owned transaction, so originals and other application writes
commit atomically:

| Operation | Contract |
|---|---|
| `put_tx(tx, record)` | The `put` steps, inside `tx`. Never commits, never retries, never opens a nested transaction. On any error the caller rolls back the whole transaction |
| `get_tx(tx, id, lock)` | The `get` steps, inside `tx`. With `lock`, the read serializes with concurrent `put_tx` and `purge` on the same record (MySQL and PostgreSQL `FOR UPDATE`; SQLite serializes writers, so `lock` changes nothing there) |

On MySQL, a `put_tx` that finds the identical record already stored holds a
shared lock on it until the transaction ends (`FOR SHARE`), so `purge` waits. Locking
that record exclusively later in the same transaction (`get_tx` with `lock`) can
deadlock with another such transaction; be ready to retry the whole
transaction.

On PostgreSQL a failed statement aborts the whole transaction, so `put_tx`
detects a stored record with `INSERT ... ON CONFLICT DO NOTHING` and then reads
it `FOR UPDATE`. `put_tx` requires a `READ COMMITTED` transaction and reports
`invalid` for any other isolation level: under `REPEATABLE READ` its snapshot
could predate an index declaration. The Python, TypeScript and Rust stores also
report `invalid` for a connection with no open transaction (or a failed one),
where each statement would commit on its own; `get_tx` does too.

Callers detect the extension at run time (a Go type assertion to
`artifact.TxStore`, a TypeScript `TxStore` type guard, a Python `TxStore`
protocol check, a Rust `TxStore` trait bound). Only the SQL backends implement
it. `put` outside a transaction may retry a MySQL deadlock, or a PostgreSQL
deadlock or serialization failure, on its own transaction, at most four times
with bounded backoff; `put_tx` never does. A
CLL append does not belong in the same transaction unless the CLL backend
supports that transaction too.

## Optional index extension

A store may let a namespace look records up by values inside their Capsules,
without reading record bodies. The namespace declares which JSON paths it
indexes; the store extracts their values from the Capsule bytes when it admits
a record, so the index is derived from stored records and never holds anything
they do not. The store learns paths, never what they mean, and has no default
list.

| Operation | Contract |
|---|---|
| `init_index(paths)` | Provisions storage as `init` does, then declares `paths` for the namespace and indexes the records already stored. Declaring the same set again does nothing; a different set is `conflict` |
| `reindex(paths)` | Replaces the declared set, which may differ, and rebuilds the index from the stored records |
| `find(where, since, after, limit)` | Returns one page of matching Capsule IDs and a cursor for the next page (see Find) |

Callers detect the extension at run time, like the transactional one: a Go
type assertion to `artifact.IndexStore`, a TypeScript `isIndexStore` guard, a
Python `IndexStore` protocol check (`capsule_emit.artifact.index`), a Rust
`IndexStore` trait bound. Every built-in backend except the legacy ledgers
implements it.

### Paths and values

- A path is 1 to 8 segments joined by `.`, each segment 1 to 64 characters
  from `A-Z a-z 0-9 _ -`, at most 255 bytes in all. It names object members
  from the Capsule's top level down: `operator`, `fixture.tags`.
- A namespace declares at most 32 paths. The declaration is a set: order does
  not matter, a repeated path is `invalid`, and the empty set is allowed.
- A string value is one index entry. An array contributes one entry per
  distinct string element. Any other value, a missing member, or a non-object
  on the way gives no entry. A padding record is indexed like any record.
- The record's time is its top-level `timestamp` when that is an RFC 3339
  date-time: `YYYY-MM-DDTHH:MM:SS`, an optional `.` and 1 to 9 fraction
  digits, then `Z` or `+HH:MM`/`-HH:MM`, upper case, ASCII digits only, with
  valid calendar values and seconds below 60. It is converted to UTC and
  truncated to microseconds. A record without such a timestamp has no time.
- A record is indexed once, when first admitted. A retry, a purge and a
  failed `put` change nothing in the index.
- An `entry` is never parsed, whether it is indexed when written, when paths are
  first declared or when the index is rebuilt. It has no values and no time, so
  only a query with neither `where` nor `since` returns it.

### Find

- `where` maps declared paths to strings. A record matches when, for every
  pair, the path has an entry equal to the string. A path the namespace did
  not declare is `invalid`. An empty `where` matches every record.
- `since`, when given, is a date-time in the timestamp form above. Only
  records with a time at or after it match; records without a time never do.
  A malformed value is `invalid`.
- `limit` is 1 to 1000 (languages default it to 100); anything else is
  `invalid`.
- Results are in the store's admission order: the order in which records
  first entered the index. That is not the order of any CLL log, so no caller
  may take a first or last record from it. Records indexed by `init_index` or
  `reindex` are ordered by their creation time in SQL and by file order in
  `jsonl`; records stored together may tie.
- `next` is an opaque cursor, empty when no further match exists. Passing it
  as `after` continues after the last returned record. A cursor is valid only
  for the store that returned it and the same query; a malformed one is
  `invalid`. Pages are not a snapshot: a record admitted between two calls
  may or may not appear.
- `find` on a namespace that declared no paths is `invalid`.

### Storage

- **`mysql`, `postgres` and `sqlite`**: `init` also creates three tables, without
  altering the existing two: `capsule_store_index_paths` (`namespace`,
  `paths`: the sorted set as compact JSON), `capsule_store_index_records`
  (`seq`, an auto-increment admission number; `namespace`; `capsule_id`;
  `ts`: the time in UTC microseconds, or NULL) and `capsule_store_index`
  (`namespace`, `path`, `value_sha256`, `seq`). An index row keys on the
  lowercase hex SHA-256 of the value's UTF-8 bytes, so long values fit an
  index key; it is not a disclosure control, since the Capsule row holds the
  same values in clear. `put` and `put_tx` write index rows in the same
  transaction as the record. A database provisioned before these tables
  existed keeps working and has no declaration until `init_index` runs. The
  declaration persists, so every store opened on the namespace indexes its
  writes.
- **`jsonl` and `memory`** keep the declaration and the index in the open
  store only: `init_index` builds them from the stored records, and a store
  opened again has none until it declares again. A `jsonl` line that no
  longer decodes as a record is left out of the index.

The conformance cases that need the extension require the `index`
capability; those that reopen a store and expect its declaration to persist
also require `durable_index` (the SQL backends).

## Consumers

A consumer that reads Capsules from a store checks `record_type`, because `get`
can return a padding record, and `class` when its store admits other classes,
because an `entry` is not authenticated at all. Python's
`capsule_emit.disclose.disclose(..., store=...)` reads the originals it
discloses from any `Store`, only for the Capsule IDs of the Capsules it
discloses, so it never asks for a padding record's ID. It reports a `purged`,
`never_retained`, missing or undeclared original by state instead of dropping
it (see
[checkpoint.md](checkpoint.md#disclose--bundles-conscious-sibling)).

## Built-in backends and shared formats

| Backend | Storage | Transactions |
|---|---|---|
| `jsonl` | One file per namespace, one record per line | No |
| `memory` | Process memory, for tests and short-lived tools | No |
| `mysql` | MySQL 8.4 / InnoDB | Yes |
| `postgres` | PostgreSQL (tested with 17): Go `database/sql` with the pgx stdlib driver, Python psycopg 3, TypeScript `pg`, Rust `postgres` | Yes |
| `sqlite` | One SQLite file, which may also hold a CLL SQLite log in its own tables | Yes |
| legacy ledger | The flat ledger `seal()` writes, with [capability limits](#capability-limits); exempt from interop ([legacy-ledger.md](legacy-ledger.md)) | No |

Data written by any language opens in the others:

- **`jsonl`**: each line is the JSON text of the record, terminated by `\n`, keys
  in the order `capsule_id`, `class` (omitted for `capsule`), `capsule`,
  `producer_envelope`, `artifacts`, and
  per artifact `name`, `binding`, `content`, `state`, `content_sha256`. Bytes
  are standard base64 with padding; `binding` and `content_sha256` are omitted
  when empty; `content` is omitted when absent and written as `""` when
  zero-length; an empty inventory is `[]`. The namespace is not stored per line:
  a file holds one namespace. Readers index complete lines by `capsule_id`,
  last line wins; a torn last line (one without `\n`) is never indexed. Put
  appends one line, first ending a torn last line so the new record is not
  merged into it; purge rewrites the file through a temporary file and an
  atomic rename. Single writer, no locking. The conformance vectors pin exact
  lines.
- **`mysql`, `postgres` and `sqlite`**: the same two tables, `capsule_store_capsules`
  (`namespace`, `capsule_id`, `capsule_bytes`, `producer_envelope`,
  `record_sha256`, `created_at`, `record_class`, which defaults to `capsule`) and `capsule_store_artifacts` (`namespace`,
  `capsule_id`, `name`, `digest_field`, `content_bytes`, `content_sha256`,
  `retention_state`, `created_at`, `purged_at`), with the DDL in
  [`go/artifact/mysql/schema.sql`](../go/artifact/mysql/schema.sql),
  [`go/artifact/postgres/schema.sql`](../go/artifact/postgres/schema.sql) and
  [`go/artifact/sqlite/schema.sql`](../go/artifact/sqlite/schema.sql). An
  unbound artifact stores `digest_field` as `''`; `never_retained` stores
  `content_sha256` as `''`. Writers set `created_at` and `purged_at` in UTC
  (MySQL `UTC_TIMESTAMP(6)`, PostgreSQL `timestamptz` `now()`, SQLite `strftime('%Y-%m-%dT%H:%M:%fZ','now')`).
  `init()` creates `record_class` with a new table; `migrate()` adds it to an
  existing one. A store over a database without it reads and writes `capsule`
  records as before, and refuses to write another class with a backend error.
- **`postgres` provisioning**: an unqualified `CREATE TABLE` writes to the first
  schema of `search_path`, where the new table would hide one of the same name in
  a later schema. So `init` (and `init_index` and `reindex`, which run it) looks
  for the five tables first. When `search_path` resolves none, it creates all of
  them; when it resolves all five in one schema, none; when it resolves only the
  two record tables and both are in the first schema, the three index tables.
  Anything else is `invalid` and nothing is created. Put the tables right by
  hand, all in one schema; `schema.sql` creates empty tables only. A lost record
  or originals table comes back from a backup. The index tables are derived.
  First save every namespace's declared paths from `capsule_store_index_paths`
  (if that table is lost, take them from a backup or your configuration), drop
  what is left of all three, then run `init_index` for each namespace with a
  `search_path` that starts with the schema of the record tables. Concurrent calls are serialized by a
  transaction-scoped advisory lock.
- **`memory`** has no persisted format.

### Libraries that predate record classes

All four languages implement record classes, the construction options and, on
the SQL backends, `migrate()`. A release made before record classes reached its
language, such as the Rust crate `capsule-emit-artifact` 0.0.4, writes and reads
`capsule` records only, with the 8 MiB limit. It reads a SQL row of
another class as `corrupt`, because its checksum has no `class`, and a `jsonl`
line of another class as `invalid`, because the line has no producer envelope.
Neither code means the record was altered: the library is too old for its class.

Its `init_index` and `reindex` do not know classes either: over a namespace that
holds other classes, they parse an `entry` and add its values to the shared
index. Do not run them there. If one has run, `reindex` with a library that
implements record classes.

## Limits and deployment

The limits are 64 artifacts, 65,535 bytes per Producer Envelope and, per record,
`max_record_bytes` of Capsule, envelope and original bytes (8 MiB by default,
256 MiB at most). Set MySQL `max_allowed_packet` to at least twice
`max_record_bytes`. `init()` creates the current schema in an empty database and
alters nothing; upgrades need an explicit `migrate()`. Retention scheduling, backups, encryption at rest,
connection security, credentials and namespace authorization belong to the
deployment; a namespace filter does not replace database access control. To
rotate producer keys, trust both the retained historical keys and the current
ones.

## Conformance suite

[`test-vectors/artifact-store/vectors.json`](../test-vectors/artifact-store/vectors.json)
holds deterministic signed records, codec goldens and operation sequences with
expected results and error codes. Each language ships a runner that takes a
factory for the backend under test:

| Language | Runner |
|---|---|
| Go | `artifacttest.Run(t, artifacttest.Harness{...})` |
| TypeScript | `runArtifactConformance(harness)` from `@action-state-group/capsule-emit/artifact/conformance` |
| Python | `capsule_emit.artifact.conformance.run(harness)` |
| Rust | `capsule_emit_artifact::conformance::run(&harness)` |

All four languages run the suite.

The `artifact-interlock` workflow also runs a cross-language interlock, on pull
requests and pushes to `main` that touch its inputs, nightly, and on manual
runs; `scripts/check.sh --full` runs it locally. For each format, every language
writes the same sequence, every language reads every other language's store, and
the reports, JSONL bytes, SQL rows, StorageChecksums, purge outcomes and error
codes must all agree. A language's backend joins it in the pull request that
adds the backend.

The vectors' README describes the file format, the padding cases, and the
optional capabilities a case may require (`durable`: the backend can be reopened over the same storage;
`shared_backing`: several namespaces can share one storage; `index` and
`durable_index`: see the [index extension](#optional-index-extension);
`record_classes`: see [record classes](#record-classes)).
