# The `ledger.db` ledger format, version 1

A `ledger.db` ledger is a directory holding one SQLite file, `ledger.db`. This
document is the format: a reader in any language needs it and the two contracts
it cites, and no capsule-emit code.

capsule-emit reads this format. It does not write it yet
([capsule-emit#633](https://github.com/action-state-group/capsule-emit/issues/633)),
and its default ledger is unchanged.

A directory that holds `ledger.db` is read from that file, whatever else it
holds, an older ledger store's `manifest.json` included. No writer appends to
any other file of such a directory.

## The ledger

A ledger is a sequence of entries, each one JSON object on one line (its
**ledger line**) with a 64-hex `capsule_id`. In `ledger.db`:

- each entry is one leaf of a CLL entry log, whose value is the 32 bytes of
  `capsule_id`;
- each leaf's body, the ledger line, is kept in exactly one place: the artifact
  store, or `emit_leaves`.

## Tables

| Tables | Defined by | Used here with |
|---|---|---|
| `cll_meta`, `cll_entries`, `cll_nodes`, `cll_witnesses` | checkpointed-local-log, [`docs/backend-contract.md`](https://github.com/action-state-group/checkpointed-local-log/blob/main/docs/backend-contract.md), "Relational schema" | `log_id` = `ledger` |
| `capsule_store_*` | the [artifact store contract](artifact-store.md), SQLite backend | `namespace` = `ledger` |
| `emit_leaves`, `emit_keys`, `emit_meta` | this document | |

```sql
CREATE TABLE emit_leaves (
  seq INTEGER PRIMARY KEY,
  consequential INTEGER NOT NULL CHECK (consequential IN (0, 1)),
  line BLOB NULL
);
CREATE TABLE emit_keys (
  public_key BLOB PRIMARY KEY CHECK (length(public_key) = 32)
);
CREATE TABLE emit_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
```

**`emit_meta`** has the row `('format_version', '1')`. A reader refuses a file
with no `emit_meta`, no such row, or another value. It ignores other keys.

**`emit_leaves`** has exactly one row per leaf, under the leaf's `seq` in
`cll_entries`. `consequential` is the flag the entry was appended with. `line`
is either the entry's ledger line, as UTF-8 bytes with no newline, or `NULL`:
the body is then the artifact record under the leaf's `capsule_id`.

**`emit_keys`** holds the raw Ed25519 public keys the ledger's records were
written with. It is what a store reader may be configured to trust; a ledger of
unsigned entries only has no row. It is not a trust decision of the verifier's.

## Which place holds a body

A writer puts an entry in the artifact store only when it is a signed capsule or
padding record that the store admits, **and** the line rebuilt from the stored
record (below) equals the ledger line byte for byte. Every other entry keeps its
line in `emit_leaves`, unchanged: unsigned entries, disclosure records,
checkpoint stamps, witness backfills, and any signed capsule the store does not
admit or that does not rebuild.

So a body in `emit_leaves` is not a defect, and says nothing about whether the
entry verifies. A reader grades each line as it would the same line in a ledger
file.

## The ledger line of an artifact record

Take `capsule_bytes`, a JSON object ending in `}`. Before that final `}`,
append:

```
,"signature":"<producer_envelope in lowercase hex>","key_id":"<signer in lowercase hex>"
```

where the signer is the envelope's protected `kid` (COSE header label 4), the
raw 32-byte Ed25519 public key. Nothing else of the bytes changes.

## Reading

- Open the file read only and read each answer inside **one read transaction**,
  so a concurrent write is either wholly in it or not at all. A reader takes no
  writer lock. The file is in WAL mode, so readers work while a writer is live,
  on a local disk.
- Open it read-only as usual first; that works beside a writer and with an
  existing readable `-wal` and `-shm`. On read-only media SQLite cannot open a
  WAL database that has neither. Open it with `immutable=1` then, which takes
  no locks, so **only on a read-only filesystem** (permission bits do not show
  that nothing writes the file, and on Linux a read-only bind mount is not
  such a filesystem: check the superblock options) and **only when no `ledger.db-wal` file
  exists** (with one, committed records would be skipped).
- The entries, in order, are the leaves of `log_id` `ledger` in `seq` order.

Each of these is **corruption**. A reader reports it, for the leaf or for the
whole ledger, and never accepts or skips the leaf:

- the `seq` values are not 1, 2, 3 and so on, or a value is not 32 bytes;
- a leaf with no body: no `emit_leaves` row, or `line` is `NULL` and the store
  has no record under its `capsule_id`;
- an `emit_leaves` row whose `seq` is no leaf;
- a body (a `line`, or an artifact record's capsule) that is not one line
  holding one UTF-8 JSON object, repeats a member name in any object, holds
  `NaN`, `Infinity` or `-Infinity`, or whose `capsule_id` is not the leaf's
  value. A writer never writes such a line;
- an artifact record that fails its
  [storage checksum](artifact-store.md#storage-checksum), or whose envelope does
  not verify over its `capsule_id`, or whose capsule has its own top-level
  `signature` or `key_id` member (the rebuilt line would repeat it);
- an artifact record holding an artifact whose `retention_state` does not match
  its bytes: `present` needs `content_bytes` whose SHA-256 is `content_sha256`;
  `purged` needs no bytes and a 64-hex-digit `content_sha256`;
  `never_retained` needs no bytes and an empty `content_sha256`. The storage
  checksum does not show this.

## Checkpoints and witnesses

Checkpoints and later witness receipts are ledger lines, as in a ledger file,
and so leaves of the log. Each is a JSON object with a `kind`:

- `checkpoint_stamp`: one checkpoint. `v` is `1`; `checkpoint` is the signed
  checkpoint record, whose `witnesses` array holds the receipts obtained when it
  was registered (they are no leaves of their own); `checkpoint_cose`, when
  present, is the checkpoint's COSE_Sign1 statement in hex; `capsule_id` is the
  checkpoint record's entry digest.
- `checkpoint_witness_backfill`: one receipt obtained later. `v` is `1`;
  `checkpoint_entry_digest` is the `capsule_id` of the stamp it belongs to;
  `witness` is the receipt, replacing any the stamp holds for the same `ts_url`;
  `capsule_id` is the lowercase hex SHA-256 of
  `{"checkpoint_entry_digest":...,"witness":...}` as JSON with sorted keys, no
  spaces and non-ASCII characters escaped.

Neither is a record. The `cll_nodes` and `cll_witnesses` tables and the checkpoint in
`cll_meta` are not written; a reader that wants CLL checkpoint state derives it
from the checkpoint-stamp lines.

## Other files in the directory

`lookup_config.json`, when present, names the ledger's correlation fields, as in
a ledger store. A backup needs SQLite's backup: a copy of a live `ledger.db`
without its `-wal` file loses records.
