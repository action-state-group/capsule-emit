# Disclosure pack profile v0 vectors

Written by `generate.py` from [the profile](../../docs/disclosure-pack-profile-v0.md):
`python3 testdata/disclosure-pack/generate.py testdata/disclosure-pack` (needs
`cryptography` and `rfc8785`). Expected results are written by hand; only digests
and signatures are computed.

| File | Contents |
|---|---|
| `members.json` | `valid` members (`adoptable: false` marks one a signer refuses although the schema admits it) and `refused` members the schema refuses, `at` naming where |
| `digests.json`, `digests/` | signed `disclosure-policy/0` files with their file and policy digests: one, the same member signed by another key, and one with a member changed |
| `shapes.json` | each earlier `policy` shape, its digest, and what the profile's migration table reads from it (`reads` states only what the table does) |
| `check-cases.json` | `policy_mismatch` cases: what the asker retained, its request, the refusal reason, the evidence it holds (for `policy_declined`, `retained.log_id` and `evidence.checkpoints`), and the expected result |

`python/tests/test_disclosure_pack_vectors.py` checks the schema against these.
It does not evaluate the migration or the check cases; capsule-evidence's Go and
Rust tests (`disclosure_pack_vectors_test.go`, `disclosure_pack_vectors.rs`) do,
over their own copies.
