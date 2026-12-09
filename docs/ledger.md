# The SQL ledger

`seal()` and the other writers take this ledger ([Writing](#writing)), as do the
read commands and functions ([Reading](#reading)).

An **SQL ledger**, called "the ledger" on this page, is two components on one
SQL database:

- one **CLL log** (a [checkpointed-local-log](https://github.com/action-state-group/checkpointed-local-log)
  backend and a log ID): which 32-byte ids exist, in what order, and the
  checkpoint state;
- one **artifact store** ([artifact-store.md](artifact-store.md), a store and a
  namespace): what each id was.

Nothing else is persisted: the ledger has no tables of its own. Signing keys are
signer configuration, not ledger content; the one exception is the public key an
[ML-DSA record](#ml-dsa-records) keeps beside itself. Each component is used through its
interface; a reader opens the two backends and never reads tables itself.

The Python implementation is `capsule_emit.sql_ledger.SqlLedger`, on SQLite
(the default), MySQL and PostgreSQL. It does not contact a witness. It is
separate from the [store-backed ledger](store-backed-ledger.md), which keeps its
record-first order over any two backends.

It needs checkpointed-local-log 0.10 or later.

The conformance cases are listed in
[`test-vectors/ledger/cases.json`](../test-vectors/ledger/cases.json).

## Name and location

A ledger has one name, used as both the CLL log ID and the artifact store
namespace, so a log is never read against another log's records. A name is 1 to
64 characters of `a-z 0-9 . _ -`, starting with a letter or digit.

| | Directory ledger (SQLite) | Server ledger (MySQL, PostgreSQL) |
|---|---|---|
| Opened with | a directory; the file is `ledger.db` in it | a `mysql://` or `postgres://` (`postgresql://`) URL and the name |
| Stored name | the fixed name `seal` (not the `seal()` call), so a moved directory still opens and reads; its next checkpoint starts a new chain ([Checkpoints](#checkpoints)) | the given name |
| Checkpoint `log_id` | SHA-256 of the directory's resolved path | the name |

A database URL carries credentials: it is never put in an error, a `repr` or a
record. A directory that holds an older ledger (`ledger.jsonl` or
`manifest.json`) is refused.

The two components must be able to share one transaction. A log without a
transaction capability, a store without `put_tx`, a store under another
namespace, a store on another database and a MySQL `capsule_store_*` table that
is not InnoDB are refused. Every MySQL write checks again that the log's
connection is on the database the store reads. On PostgreSQL the log and the
store use one connection, and a standby server or an `UNLOGGED` table is
refused.

**A PostgreSQL URL must reach one logical primary.** Keeping it so is the
operator's responsibility. The ledger checks the server and its tables when it
opens, not on each write. It does not detect a URL that can reach two diverged
copies (each then takes its own appends, so the log forks), or a table altered
under an open ledger. A multi-host URL should set
`target_session_attrs=read-write`, so that it connects to a server that accepts
writes.

The artifact store admits every record class (`capsule`, `unsigned_capsule`,
`entry`) with a 256 MiB record ceiling. `SqlLedger.open(..., trusted=[...])`
admits `capsule` records only from those producer keys (raw Ed25519, ML-DSA-65
or ML-DSA-87 public keys);
without it, any signer whose signature verifies is admitted. The other two
classes carry no signature, so pinned keys do not restrict them. The caller
chooses each record's class. A server ledger needs the driver's extra (`mysql`
or `postgres`). A MySQL deployment sets `max_allowed_packet` to at least twice
its largest record.

Being in the ledger is not verification. An `entry` carries no authenticity and
no binding between its id and its bytes, and an `unsigned_capsule` has no
signature; whoever consumes one parses and verifies it.

## Using it

```python
from capsule_emit.artifact.record import Record
from capsule_emit.signing import LocalKeypairSigner
from capsule_emit.sql_ledger import SqlLedger

# An `entry` record: opaque bytes under the id the caller names.
record = Record("ab" * 32, b"hello", b"", record_class="entry")

# A server ledger takes a name: open("mysql://…", "orders"), open("postgres://…", "orders")
with SqlLedger.open("./sql-ledger") as ledger:
    ledger.append(record)
    ledger.publish_checkpoint(LocalKeypairSigner("checkpoint-key.pem"), force=True)
```

Publishing needs a signer with `key_id`, `sign` and `sign_cose_statement`
(`CheckpointSigner`).

## Operations

| Operation | Result |
|---|---|
| `append(record)` | the position, and whether it was inserted |
| `entries(after, limit)` | each position after `after` with its record |
| `get(id)` | the record; the log is checked for the id first, so a record no entry names is not part of the ledger |
| `count()` | the number of entries |
| `publish_checkpoint(signer, …)` | the checkpoint published, or none |
| `checkpoint_state()` | the log's CLL state |

An entry whose record is missing is an error, not a gap.

## Writing

`seal()`, `log()`, the other producer verbs and adapters, holds, disclosure
records, Evidence Results and `append_to_ledger` write a SQL ledger when
`ledger=` or `CAPSULE_LEDGER` names a directory holding `ledger.db` (create it
with `SqlLedger.open`; a server ledger too, since a write provisions nothing) or
a database URL with `#name`, and when
`./capsule-ledger` is such a directory. Each line becomes one record: a signed
capsule the store authenticates is `capsule`; one that claims no signature is
`unsigned_capsule`; bookkeeping is `entry`, as written. Any other line the
store cannot hold as either is also an `entry`, as written, with a warning: one
whose signature members are not a COSE_Sign1 (a custom `Signer`), a signed or
unsigned line that fails the Capsule checks, or one a reader would not return
exactly as written. A line whose signature is a COSE_Sign1 that fails verification is
refused and nothing is written. A reader gets back the same line. The identical
line again is not written; another line under its id is refused.

### ML-DSA records

An ML-DSA envelope names its key only by thumbprint, so verifying it needs the
public key. The ledger keeps that key with the record, as the unbound artifact
[`producer_public_key`](artifact-store.md#the-producer-key-artifact), and
readers need no key of their own unless the stored key was purged: `verify` reads
such a record as it reads an Ed25519 one, whose envelope carries its key. The key resolves the signature and
authorizes nothing: `trusted=` still decides who is admitted, and a key is used
only when its thumbprint is the envelope's `kid`.

`seal()`, holds and disclosure records take the key from an ML-DSA signer;
`log()` accepts one and signs nothing with it. A
line that already carries an envelope needs it from the caller
(`append_to_ledger(line, ledger, keys=[public_key])`, and `keys=` on
`append_result`); without it, or with another key, the envelope does not verify
and the line is refused. `SqlLedger.open(..., keys=[...])` also resolves a
record whose stored key was purged through the artifact store; without a key
such a record does not read.

An ML-DSA key signs no checkpoint statement, so the write cuts none and reports
`local_sealed`, and `require_witness=True` refuses an ML-DSA signer before
anything is written. **A ledger whose only signer is ML-DSA gets no checkpoint,
and is not witnessed until capsule-emit can cut ML-DSA checkpoints**
([#655](https://github.com/action-state-group/capsule-evidence/issues/655)); a checkpoint
published with an Ed25519 signer covers its records.

A disclosure record is bookkeeping, held as an `entry` with no stored key. Its
signature is checked when it is written, and whoever receives the disclosure
verifies it with the producer's key.

`capsule-emit bundle` and a viewer link's unproven bundle cannot carry an ML-DSA
record yet and say so; `capsule-emit evidence --no-viewer-link` works.

Reading a ledger that holds an ML-DSA `capsule` needs a capsule-emit newer than
0.20.0.

A line a reader would report as unreadable is refused. Hold reserve checks stay
serialized inside one process only: two processes writing one ledger can both
reserve against the same balance. A disclosure needs a checkpoint covering the
records it discloses, so on a ledger with none it is refused.

Hold capsules are signed. A database URL has no key file beside it, so a write
that signs needs `signer=`, `signing_key_path=` or `CAPSULE_SIGNING_KEY_PATH`.

## Checkpoints and witnesses

As on any ledger, a checkpoint is cut only with witnessing on and a witness
configured. After `seal()`, `log()` and the other producer verbs, one is due when
the entries past the last checkpoint, not counting stamps and backfills, reach
the entry cadence, or the oldest of them reaches the age cadence; both are
counted from the ledger, so writers in many processes share them. `push()`
publishes at once. The checkpoint and its stamp entry are committed together.

Unlike a file ledger, a SQL ledger sends a checkpoint only to a witness whose
key is in the witness directory: set `CAPSULE_WITNESS_DIRECTORY` to the path of a
`witnesses.json` file (the repository's own [`witnesses.json`](../witnesses.json),
or yours in the same format). It stores a receipt only when it verifies under
that key. A configured witness without one gets nothing, with a warning.
Delivery and `require_witness=True` ignore a stored receipt that does not verify;
`status` and `bundle` do so when `CAPSULE_WITNESS_DIRECTORY` is set.

On a file ledger, `status` (with `--witness-directory`, else
`CAPSULE_WITNESS_DIRECTORY`) and `bundle` (`CAPSULE_WITNESS_DIRECTORY`) also use the
first receipt that verifies for a witness whose key the directory holds (or none, and
that witness counts as awaiting a stamp), so a later line that does not verify hides
no real one. Without the directory a witness has no key to check against and its
last receipt stands. What a file ledger resends to a witness is unchanged.

Delivery is at least once, each witness in checkpoint order, and the stamp and
backfill entries are its only state. If a process stops after a witness accepted
a checkpoint and before its receipt was appended: a `cll` witness refuses the
resend as one it already holds, so that checkpoint keeps no receipt and the next
one is delivered; `rekor` and `scrapi` accept it again and the receipt is
appended then.

`require_witness=True` publishes at once and returns only when a receipt that
verifies covers the caller's record. It is refused before anything is signed or
written when witnessing is off or stubbed, or no configured witness has a key.
Otherwise it raises `WitnessRequiredError` after 30 seconds at most, with the
record already in the ledger.

## Reading

A directory holding `ledger.db`, or a `mysql://…#name` or `postgres://…#name`
URL (the ledger name after `#`), is accepted wherever a ledger is read: `ledger view`, `ledger show`,
`verify --store`, `status`, `bundle`, `disclose`'s selection, `ledger export`
and the functions behind them. Each read takes the entry count first and reads
up to it. A URL is never echoed.

A record reads as the ledger line it was written from: a capsule with its
`signature` and `key_id` restored from the envelope (an
[ML-DSA](#ml-dsa-records) `key_id` is the key's thumbprint), an `entry` as its
stored bytes. A position that is not a JSON object naming its own id, or a checkpoint
stamp or witness backfill that is malformed or does not bind its content, is
reported by position and stands as an `unreadable_entry`: it keeps its position
and is never a capsule. No `consequential` flag is stored; the scan commands
report `true`.

`bundle` proves against the log's checkpoint. When the chain has published
none, it uses the latest stamp the ledger holds, after the entries rebuild that
stamp's signed root.

**Only a `capsule` is verified evidence.** A record is one of three classes: a
`capsule` (it carries a producer signature that verifies), an
`unsigned_capsule` (it claims none, such as a `log()` entry) or an `entry`
(opaque bytes, or a signature claim that does not verify). A SQL ledger stores
the class; for other ledger forms it is read from the line. `verify` and
`ledger view`, over every ledger form, mark each `unsigned_capsule` and `entry`
"not verified evidence" and count them on a line of their own. One that passes
its checks reports `checks_ok` where another record says `VALID` or `✓` and is
left out of the totals; one that fails stays `INVALID`, in the totals.
In
`ledger view --json` such a record is listed as `{"record_class",
"not_verified_evidence", "checks_ok", "record"}`, the record itself unchanged. A position no
reader can take as a record is counted as an `entry` on that line. An older
ledger therefore reports fewer `VALID` records than before when it holds such
entries; the exit code does not change. A bundle's bytes do not carry the class,
so a bundle reader cannot tell them apart from the bundle alone: its verifier
reports them as unsigned or failing. The `bundle` command prints no
count by class.

`ledger export --jsonl` writes each line as stored and refuses, naming the
position, one that is not a single JSON line; `--raw` writes the bytes as they
are.

`agent-action-capsule verify --store` reads a directory ledger through this
package's ledger loader (entry point `agent_action_capsule.ledger_loaders`): a
position that does not read is refused by position and the rest go on; a ledger
that cannot be read is an error.

## Append

An append is one database transaction on one connection, which the ledger opens
itself:

1. begin: `BEGIN IMMEDIATE` (SQLite), `READ COMMITTED` (MySQL, PostgreSQL);
2. take the log's write lock before any read, and append the id;
3. put the record (`put_tx`);
4. commit.

If the id is already in the log, the identical record succeeds and nothing
changes; a different record is `conflict` and everything rolls back. A record
whose originals have since been purged is `purged` instead, and nothing changes.

**Retry.** A transaction the database aborted (SQLite busy; MySQL deadlock or
lock wait timeout; PostgreSQL serialization failure, deadlock or lock
timeout) is rerun as a whole, at most four times, and then fails with
nothing written. A lost connection is not retried: whether the commit happened
is unknown, so the caller appends the same record again, which yields one entry
either way.

**Reading needs no snapshot across the components.** A reader takes an upper
bound first (`count()`, or a checkpoint's entry count) and reads positions up to
it. Positions are assigned under the log lock and commit in order, an entry and
its record commit together, and neither changes afterwards, so every position up
to the bound is complete. A scan of several pages uses one bound.

| | SQLite | MySQL 8 | PostgreSQL |
|---|---|---|---|
| Writers | serialized per file; a bounded busy wait | serialized per log; different logs in parallel | as MySQL |
| Readers | do not block writers (WAL) | take no locks | take no row locks |
| Hosts | processes on one host | any number of hosts, no local disk | as MySQL |
| Required for durability | `synchronous=FULL` (set by the ledger) | `innodb_flush_log_at_trx_commit=1`, and `sync_binlog=1` with replication (server settings) | `synchronous_commit=on` and `fsync=on` (a session or role must not turn `synchronous_commit` off); with a standby you fail over to, synchronous replication (`synchronous_standby_names`), or a failover can lose committed appends |

The transaction gives atomicity. Surviving a database or host crash is the
engine's, under the settings above.

## Checkpoints

**When due** is computed from the ledger, not from a process's counter: the
uncovered entries that are not bookkeeping number at least `cadence_entries`, or
the oldest of them is older than `cadence_seconds`. `force=True` needs only one
such entry. Bookkeeping is a well-formed checkpoint stamp or witness backfill
whose id matches its content; it is covered by the next checkpoint but never
makes one due, so an idle ledger publishes none.

**Publishing:**

1. fix a bound, and build and sign the checkpoint over it (the JSON checkpoint
   and its COSE statement) outside any lock;
2. in one transaction under the log lock, compare-and-set the CLL checkpoint
   state on the previous checkpoint and append the **stamp**, an `entry` record
   holding both forms. If either fails, neither happens;
3. a writer that loses the compare-and-set reloads. If the winner's checkpoint
   covers what made its own due, it is done; otherwise it builds the next one.

A signer whose key differs from the latest checkpoint's does not publish and
reports it. Under a new checkpoint `log_id` (a moved directory) the next
checkpoint starts a new chain.
