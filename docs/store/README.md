# Store core notes

These notes came with the store core (`go/store`, `rust/capsule-emit-store`, `python-store`).

- Source comments cite design notes as `docs/design/<n>-*.md` and the SDK guide as
  `docs/GUIDE.md`. Those documents stay in the evidencebook repository
  (`docs/design/` and `docs/GUIDE.md` there); the commits that wrote them are not part of
  the imported history, which covers only the moved code.
- `PORT-PARITY.md` and `PORT-PARITY.tsv` list where each exported Go name of the store
  package stands in the Rust and Python ports; `go/store/port_parity_test.go` checks the table.
- `ADAPTERS.md` describes the foreign-evidence adapters in `go/store/adapter`.
