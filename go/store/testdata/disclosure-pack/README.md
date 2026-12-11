# Disclosure pack profile v0 vectors

Written by `generate.py` from [the profile](https://github.com/action-state-group/evidencebook/blob/main/docs/disclosure-pack-profile-v0.md),
which evidencebook keeps with its own copy of these vectors. From the repository
root:
`python3 go/store/testdata/disclosure-pack/generate.py go/store/testdata/disclosure-pack`
(needs `cryptography` and `rfc8785`). Expected results are written by hand; only
digests and signatures are computed.

| File | Contents |
|---|---|
| `members.json` | `valid` members (`adoptable: false` marks one a signer refuses although the schema admits it) and `refused` members the schema refuses, `at` naming where |
| `digests.json`, `digests/` | signed `disclosure-policy/0` files with their file and policy digests: one, the same member signed by another key, and one with a member changed |
| `shapes.json` | each earlier `policy` shape, its digest, and what the profile's migration table reads from it (`reads` states only what the table does) |
| `check-cases.json` | `policy_mismatch` cases: what the asker retained, its request, the refusal reason, the evidence it holds (for `policy_declined`, `retained.log_id` and `evidence.checkpoints`; `carriage_authenticated` where the verdict depends on a signed tier, with `included` for a counterparty-only answer refused by `policy_declined` or `not_authorized`), and the expected result |

Here `go/store/disclosure_pack_vectors_test.go` runs all of them, and
`rust/capsule-emit-store/tests/disclosure_pack_vectors.rs` reads the members,
digests and check cases from this directory; Rust has no migration reader, so it
does not read `shapes.json`.
