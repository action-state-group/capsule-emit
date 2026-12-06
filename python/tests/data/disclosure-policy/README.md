# Disclosure policy file vectors

Non-normative tooling: no specification owns the plain disclosure policy file
(`../../docs/disclosure-policy.md`, schema `../../schemas/disclosure-policy-v1.json`).
A recipient id is a label the producer chooses, not an identity.

Each `input.json` holds one Capsule, the `record` (member name to preimage), the
policy file text as a string, and the `recipient` to build for. Each
`expected.json` holds `ok`, and either `members` (the sorted member names the built
envelope's `disclosures` holds, each equal to the record's preimage) or
`error_code` (the code before the first colon of the refusal; no envelope is built).

The expected results are written by hand in the generator
(`python/scripts/generate_disclosure_policy_vectors.py`), which fails if the
reference disagrees. Python, Go and TypeScript run every case.

The set covers: one Capsule and two recipients, each output holding only that
recipient's members; an empty `disclose` list; a present `null` preimage; an unknown
and an empty recipient; a recipient id and a top-level name repeated in the text; a
member the record lacks; malformed JSON, an unknown key, an unsupported
`format_version`, no recipients, a repeated member, a byte order mark and a lone
surrogate; a member outside the registry; and the DE-2 and DE-3 refusals still running
on the selected members, including which refusal is reported first.
