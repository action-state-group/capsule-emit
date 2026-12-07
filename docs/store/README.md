# Store core notes

These notes came with the store core (`go/store`, `rust/capsule-emit-store`, `python-store`).

- Source comments cite design notes as `docs/design/<n>-*.md` and the SDK guide as
  `docs/GUIDE.md`. Those documents stay in the evidencebook repository
  (`docs/design/` and `docs/GUIDE.md` there), where they are still maintained. The
  imported history is the moved code's and may hold older copies of some of them.
- `PORT-PARITY.md` and `PORT-PARITY.tsv` list where each exported Go name of the store
  package stands in the Rust and Python ports; `go/store/port_parity_test.go` checks the table.
- `ADAPTERS.md` describes the foreign-evidence adapters in `go/store/adapter`.

## Time markers

The book's sealer writes `evidence_time_marker` on every Capsule it seals:
`"rule":1`, plus the markers the record's header carries (a stated placement
time, a Close's count of placed records, a caller-timed reproduction). The
member is part of the capsule id. A capsule without it (sealed before this, by
the caller, or by another producer) tells nothing about its record's time: the
readers report it as not known.

A bundle that suppresses the record header still carries the header of a record
the caller sealed itself, inside that capsule. Set `RefuseInlineHeaders` when
such a header must not leave; otherwise the bundle lists the records in
`InlineHeaders`.

## Cadence pruning

A tree tick holds a copy of each live log's checkpoint statement. A copy is
removed once a newer tick carrying the same checkpoint holds the verified
receipt for it. Every tick's checkpoint and receipt, every stamp tick's leaves
and the receipt and entry tables are kept, so no proof is lost. The rule is
stated in `go/store/cadence_prune.go`.
