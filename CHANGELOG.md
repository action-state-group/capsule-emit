# Changelog

All notable changes to `capsule-emit` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project uses
[Semantic Versioning](https://semver.org/) once it reaches 1.0.

## Unreleased

### Changed (python, go, breaking): ML-DSA-65 is the default signing algorithm for new keys

A new signing key (`LocalKeypairSigner` for a missing key file, `produce.generate_signing_identity`) is ML-DSA-65. An existing key file keeps its algorithm, so an Ed25519 key keeps signing Ed25519. ML-DSA checkpoints are now cut and sent to a witness with `Checkpoint-Key`.

capsule-emit writes the public key beside the signing key (`<key>.pub.pem`, public keys only, one per key across `rotate()`), and, for a key file that is not the ledger's own, also beside the ledger's key file, so its ledger readers pick it up either way. A key found there resolves a signature; it does not say who signed.

**Go:** `GenerateSigningIdentity` makes a new ML-DSA-65 signing identity and returns its private key; `Sign` and `Seal` still sign with whatever identity the caller passes, so an Ed25519 identity keeps working.

**Output changes:** `verify` and `bundle` print the key thumbprint and what the signature shows, and a signatures row checked by a key that travels with its record, an Ed25519 key included, shows "–" with the line "signature verifies against a key supplied with the record" instead of a plain pass; the verdict and exit code are unchanged ([#776](https://github.com/action-state-group/capsule-evidence/issues/776)). `evidence` leaves the viewer link out for ML-DSA records and says why; Evidence Request replies and refusals stay Ed25519 only.

**Breaking for library callers:** an ML-DSA record names its key by thumbprint, so `verify_capsule_signature*`, `verify_store_signed`, `verify_record_proof`, `verify_disclosure` and `verify_envelope` need `keys=` (for a ledger, `capsule_emit.keys.ledger_public_keys(path)`), and a counterparty needs the `.pub.pem`.
([#655](https://github.com/action-state-group/capsule-evidence/issues/655))

### Fixed (go/store, rust/capsule-emit-store, breaking): `policy_check` reads `MISMATCH` only where the carriage authenticated a signed asker

A request the asker signed but sent without transport authentication is answered as a stranger's, so an honest refusal of something only a signed tier is answered (`policy_declined`, `not_authorized`, `no_such_subject`) read as a broken promise. A verdict that depends on a signed tier (the pack does not answer the ask to a stranger) is now `NOT_CHECKED` unless `PolicyEvidence.CarriageAuthenticated` (Rust `PolicyLogEvidence.carriage_authenticated`) says the carriage authenticated the request as the asker; with it, a real broken promise still reads `MISMATCH`, and says it rests on the asker's own statement. A counterparty-only answer refused with `not_authorized` now also needs a record naming the asker in the log that answered, as `policy_declined` already did. `derivation_unsupported`, which a responder sends from registration alone, and refusals of what a stranger is answered keep their verdicts. Breaking for a caller that read `MISMATCH` without setting the carriage evidence: Rust `policy_check` without `PolicyLogEvidence` now reads `NOT_CHECKED` for these; set `carriage_authenticated` only when the transport did authenticate the asker. The shared vectors (`go/store/testdata/disclosure-pack/check-cases.json`) cover both directions for each reason.
([#829](https://github.com/action-state-group/capsule-evidence/issues/829))

### Fixed (python): `ledger view` heads a changed record truthfully, and `ledger show` says it fails verification

A ledger whose only record was changed after sealing was headed `(0 record(s))` over a table that listed it. When a listed record is held apart, `ledger view` (and `--chains`) now heads `(N record(s) listed, M held as capsule)`; otherwise the heading stays `(N record(s))`. `ledger show <id>` prints `✗ changed after sealing: this record fails verification` (`✗ this record fails verification` for another cause) before any field of a record that fails verification, and the class line alone for a record held apart. The exit codes are unchanged. `examples/dapr-agents-capsule/README.md` now describes the three-capsule run `demo.py` makes, with no printed link.
([#830](https://github.com/action-state-group/capsule-evidence/issues/830))

### Added (python): `verify_settlements` takes `keys` for ML-DSA legs

`capsule_emit.settlement.verify_settlements(..., keys=[cosekey.Key, ...])` passes candidate keys to agent-action-capsule's settlement check, so an ML-DSA leg verifies instead of reading `envelope_key_unresolved`; a key policy names such a key by `cosekey.thumbprint(key, "sha256").hex()`. It needs agent-action-capsule 0.21.0 or later, and raises `RuntimeError` naming that version with an earlier one; a call without `keys` is unchanged.
([#801](https://github.com/action-state-group/capsule-evidence/issues/801))

### Breaking (python): `verify --bundle` refuses a checkpoint with claims out of order, and says why

A checkpoint whose signature holds but whose claims are not in deterministic CBOR order is refused with its own finding, `checkpoint_claims_not_deterministic`, instead of reading as a bad signature: "Not valid: the signature holds, but the checkpoint's claims are not in deterministic CBOR order, as the format requires. checkpointed-local-log (Rust) 0.2.0 and earlier wrote this order. Nothing here shows the content was changed after signing." The sentence naming checkpointed-local-log appears only for the order that writer used; any other order gets the line without it. Such a file is INVALID with every `checkpointed-local-log` version, including those that accepted it before. capsule-emit decides this itself until `checkpointed-local-log` names the refusal ([checkpointed-local-log#299](https://github.com/action-state-group/checkpointed-local-log/issues/299)), when this local check goes away.
([#828](https://github.com/action-state-group/capsule-evidence/pull/828), [checkpointed-local-log#299](https://github.com/action-state-group/checkpointed-local-log/issues/299))

### Changed (python, breaking): `verify_disclosure` returns only failures in `errors`

`errors` from `verify_disclosure` holds only what made the check fail; it no longer carries notices, so a caller that logged or counted them calls the new `verify_disclosure_detailed(d)`, which returns `(ok, errors, notices)`. `verify_record_proof_detailed` does the same for one record proof; `verify_record_proof` is unchanged. `capsule-emit verify --bundle` on a disclosure file prints `FAIL` lines, then `NOTICE` lines, and its `--json` gains `notices`; exit codes are unchanged. Telling the two apart is checkpointed-local-log 0.12's, which capsule-emit now requires.
([#743](https://github.com/action-state-group/capsule-evidence/issues/743))

### Fixed (go/store, rust/capsule-emit-store): `policy_check` reads a broken promise to a counterparty as `MISMATCH` again where the asker can show it

A `policy_declined` of an answer only a counterparty gets is a `MISMATCH` when the asker shows a record naming it in the log that answered (`PolicyEvidence.Included`; Rust `PolicyLogEvidence` with `policy_check_with_log`) and that the carriage authenticated the request as it (`CarriageAuthenticated`), and no budget could explain the refusal. Without those it stays `NOT_CHECKED`, and the reason says which was not shown. Unlike the inclusion proof, a `MISMATCH` under this rule rests on the asker's own statement that its carriage authenticated the request: no third party can check that, so a result shown to anyone else says so.
([#823](https://github.com/action-state-group/capsule-evidence/issues/823))

### Fixed (go/store): the MCP and A2A manifest lists `standard_history/1` only when it is answered

The manifest ignored a carriage's `SharePolicy` switch and was built once, so it could list a card that was refused. It is now built per call from the policy in force: the disclosure policy the book holds, else the carriage's. `Book.Manifest` follows a held policy too. A host serving an A2A Agent Card calls `AgentCard()` per request to pick up a change.
([#824](https://github.com/action-state-group/capsule-evidence/issues/824))

### Changed (python, breaking): `disclose` refuses a selection that names no record

It used to append a disclosure record of nothing. `--out` is opened before anything is recorded; the ledger record is still appended before the file is written, and if that write then fails, the command exits 1 and names the record the ledger holds.
([#600](https://github.com/action-state-group/capsule-evidence/issues/600))

### Changed (python, breaking): `disclose --out` never overwrites a file

**Breaking:** `--out` refuses a path that already exists (`… choose another name. Nothing was recorded.`) and records nothing. Before, it overwrote any file, the ledger itself included. A pipe, or `/dev/stdout` to a pipe or terminal, still works; to write to a file by redirection use `--json` without `--out`.
([#831](https://github.com/action-state-group/capsule-evidence/issues/831))

### Changed (python): the adopter path says what happened

`ledger view` marks a failed record in words (`✗ changed after sealing`, or `✗ failed verification`); `verify --store` names a failed record by its position and `capsule_id`; `push()` says on stderr why it sent nothing (no witness configured, or witnessing off). The README and start-here install into a virtual environment.
([#611](https://github.com/action-state-group/capsule-evidence/issues/611))

### Added (python): `verify --store` groups records by OTel span

When two verified records name one span, it lists them by trace and span id digest, as `capsule-verify-records` does.
([#651](https://github.com/action-state-group/capsule-evidence/issues/651))

### Changed (rust/capsule-emit-store, breaking): JCS is agent-action-capsule's

The crate's copied serializer is gone. Output is the same, except that a value nested more than 128 levels deep is now refused, as in the other implementations.
([#664](https://github.com/action-state-group/capsule-evidence/issues/664))

### Added (go/store): the responder enforces a host's `disclosure-pack/0` member

Set `ResponderPolicy.Pack` (on a shelf, `ShelfConfig.Responder`) to the member the host's commitment pins. Its tiers decide what is answered, and neither a derivation grant nor a record permission widens it; `standard_history/1` keeps its own switch. Its budgets are counted per requester in memory, charged by who asks and never by what the subject holds, once per recorded answer across a window roll. Its `max_request_bytes` holds on `Respond`, MCP and A2A; the manifest and `Doctor` describe it. `Open` refuses a member that lists a derivation digest or `standard_history/5`, naming them, since this responder computes neither, or a private class it does not know. Without `Pack`, answers are unchanged. A windowed shelf refuses `RefusalPolicySpecific`.
([#789](https://github.com/action-state-group/capsule-evidence/issues/789))

### Changed (go/store, breaking): a member lists `standard_history/5` only for a book that answers it

`ReadEarlierPolicy` listed `standard_history/5` whenever the switch was on. It now does so only when `EarlierDefinitions.StandardHistory` is set; a host whose responder has a standard-history source must set it. `SharePolicy.Pack` and `DisclosurePolicy.Pack` take the same `EarlierDefinitions` as an optional argument, and the holder's switch is kept in the member's `settings`.
([evidencebook#1558](https://github.com/action-state-group/evidencebook/issues/1558))

### Fixed (go/store, rust/capsule-emit-store): `policy_check` no longer reads these honest refusals as `policy_mismatch`; results change

- A derivation over a subject it does not apply to, such as a history card over a `checkpoint_range` or a `record`, now reads `MATCH`: no policy promises that answer. History cards apply to `full_history` and `checkpoints`, `standard_history` and Service History to `full_history`, `exchange_corroboration/1` to `correlation`.
- A refusal of an `exchange` or `correlation` subject that only the asker's own `subject_records` list would show it was entitled to now reads `NOT_CHECKED`: the responder may hold a record of that subject naming someone else ([#822](https://github.com/action-state-group/capsule-evidence/issues/822)). A `record` subject is held as before.
- A signed asker's `policy_declined` of an answer only a counterparty gets, or when either signed tier has a finite budget, now reads `NOT_CHECKED`: a windowed responder may not recognize the asker as a counterparty, or may have counted it in the other signed tier, whatever the asker's evidence shows.

([#820](https://github.com/action-state-group/capsule-evidence/issues/820), [#789](https://github.com/action-state-group/capsule-evidence/issues/789))

### Changed (python, breaking): `ledger view` no longer shows a dispatched effect as `applied`

An effect sealed `dispatched` now reads `dispatched_unconfirmed`, the verifier's word for it; only an effect the verifier reads as confirmed (status `confirmed` with a response digest) reads `applied`, and only such a record is labelled `(confirmed)`. A script that matches `:applied` no longer matches unconfirmed effects. The effect column widens to fit.
([#610](https://github.com/action-state-group/capsule-evidence/issues/610), [#569](https://github.com/action-state-group/capsule-evidence/issues/569))

### Fixed (python): `ledger show` passes over a line whose `capsule_id` is not a string

It raised instead of finding the record asked for. ([#769](https://github.com/action-state-group/capsule-evidence/issues/769))

### Fixed (go/store): `PolicyCheck` no longer reads an honest `policy_declined` as `policy_mismatch`; results change

A `policy_declined` of a listed answer was a `MISMATCH`, although a responder also sends that reason for a pin or freshness floor it cannot meet, a subject it does not hold, and what a derivation's definition requires. It is now a `MISMATCH` only when the request pins a checkpoint the responder signed, that the asker held when it asked, of the log named by the commitment the asker fetched for this ask, and asks for `checkpoints` or a history card; every other one is `NOT_CHECKED`, including some that read `MISMATCH` before. An asker supplies the new `RetainedPolicy.LogID` and `PolicyEvidence.Checkpoints` (`PolicyCheckpointProof`); without them it gets `NOT_CHECKED`. This applies to every member shape, so members without a profile now raise fewer findings: their `policy_declined` needs the same proof. Their other refusal reasons read as before.
([evidencebook#1529](https://github.com/action-state-group/evidencebook/issues/1529), [evidencebook#1559](https://github.com/action-state-group/evidencebook/issues/1559))

### Changed (go/store, the Rust and Python stores): which records a correlation subject names (breaking)

A record now answers `{"correlation": X}` exactly when X is the whole value of its `subject_ref` or of its `correlation.exchange_id` (Evidence Request -01 section 3.1.1); in a Rust shelf the second member is the profile's designated one, the first of `ShelfConfig::correlation_members`. Before, each record was held under one identifier only:

- a record with an `exchange_id` is now also answered under its `subject_ref`;
- a record that only cites a `subject_root` is no longer answered under that root's `subject_id`. For example, a `{"correlation": <case id>}` request to a case book answers only the records that carry the id.

A responder therefore may disclose a record it did not before. Every non-empty `subject_ref` is now a key a requester can ask for, including a per-step value, on a record that used to be reached only through its `exchange_id`. The sharing rules are unchanged: Go answers record bodies only to a counterparty of every record the key names, while the Rust and Python stores' `peers` setting still answers any authenticated requester. Do not put a value in `subject_ref` that should not select the record. The subject convention's admission rules, its index and the subject bundle are unchanged. In the shared vectors, `subject/admission.json`'s `held_under` is now a list. Removed: Python `capsule_emit_store.subject.correlation_of` (use `correlations_of`) and Rust `Subjects::cited_subject_id` (use `subject::correlation_ids`).
([evidencebook#1513](https://github.com/action-state-group/evidencebook/issues/1513))

### Changed (python, breaking): `verify --store` checks the content of bookkeeping lines

A checkpoint stamp, witness backfill or disclosure record could be rewritten under its old id and `verify --store` still passed. It now recomputes each one's id from the stored line. A run that exited 0 can now exit 1, naming the line, when the content does not match the id, a line repeats a JSON member, a padding record does not check out, or a stored line carries a kind only readers make up (`archived_segment`, `unreadable_entry`). The output ends with a `bookkeeping:` count that says which members no id covers. A disclosure record written by 0.15.0 or earlier reads `NOT CHECKED` and does not fail. ([what each id covers](docs/checkpoint.md#what-verify---store-checks-in-a-bookkeeping-line))
([#806](https://github.com/action-state-group/capsule-evidence/issues/806))

### Fixed (python): `build_capsule` refuses a non-string `effect_attestation`

It wrote a record that then failed verification. ([#808](https://github.com/action-state-group/capsule-evidence/issues/808))

### Changed (go/store): the UCP adapter attributes ML-DSA records

A merchant profile whose `config.record_kids` names an ML-DSA-65 or ML-DSA-87 key (an RFC 9964 public JWK, `kty` `AKP`) failed the `ucp.evidence_link.profile` check. The key is now used: a record signed with it is verified and attributed to it. An ML-DSA record no listed key matches reads `NOT_CHECKED`, or `FAIL` when its `key_id` cannot name the key its signature names. A `record_kids` entry that is not a record key, such as an EC key or an ML-DSA entry carrying `priv`, no longer fails the profile; it is passed over and the check's explanation (`-explain`) says why. ([#815](https://github.com/action-state-group/capsule-evidence/issues/815))

**Changed result:** an Ed25519 record whose signature and `key_id` verify, under a key the profile does not name, now reads attribution `NOT_CHECKED` instead of `FAIL`. A gate that stops only on `FAIL`, such as the exit status of `adapt ucp`, no longer stops on it: require attribution `PASS` to accept a record as the merchant's. An empty `record_kids` member now fails the profile; a profile naming only Ed25519 keys accepted it before.
([#818](https://github.com/action-state-group/capsule-evidence/issues/818))

### Added (go/store): `EarlierReading.Pack()`

It writes the `disclosure-pack/0` member that an earlier `policy` member reads as, such as capsulectl's `stranger_safe` and `share_deal_half`. It refuses a reading it could not write in full: holder settings, a stranger budget, or anything under contract.
([evidencebook#1138](https://github.com/action-state-group/evidencebook/issues/1138))

### Changed (python, breaking): `verify --store` fails a ledger its checkpoints contradict

`capsule-emit verify --store` checked records one at a time, so it reported VALID after a record was deleted or two were swapped. It now also compares the ledger with every checkpoint the ledger holds and ends with a `ledger:` line. A run that exited 0 can now exit 1: when records were changed, removed or reordered under a checkpoint, when a checkpoint covers more entries than the ledger holds, or when a checkpoint's signature does not verify. A checkpoint whose signature cannot be checked here is reported as not checked, not as a failure. A ledger with no signed checkpoint reads `INCOMPLETE` and still exits 0. `bundle` refuses a contradicted ledger instead of using an older checkpoint. A passing line does not show that nothing is missing: whoever can delete records can delete a checkpoint too.
([#796](https://github.com/action-state-group/capsule-evidence/issues/796))

### Added (python): `verify --bundle` verifies a disclosure file

It takes the file `disclose --out` writes and exits 0 `VALID` or 1 `INVALID`.
([#742](https://github.com/action-state-group/capsule-evidence/issues/742))

### Fixed (python)

- `verify_disclosure()` now rejects a proof filed under another record's id, disclosed payload fields that differ from the signed `disclosed_fields`, a missing or different capsule copy in an envelope, and a proof or envelope for an id the disclosure does not list. ([#802](https://github.com/action-state-group/capsule-evidence/issues/802))
- `confirms=` of another stream's capsule adds its citation even when a caller's reference of another `type` carries the same digest. ([#794](https://github.com/action-state-group/capsule-evidence/issues/794))
- `seal()` and the other effect-taking calls now refuse an `effect.status` outside `planned`, `dispatched`, `confirmed`, `failed` and `reverted` when the record would fail verification with it. Put your own business status in the sealed payload. `build_capsule` still accepts another status when the record verifies with it, and now refuses a `planned` effect that carries an `effect_attestation`. ([#740](https://github.com/action-state-group/capsule-evidence/issues/740))
- `disclose`'s refusal for a record no checkpoint covers now says how to cover it (from Python, or a one-line `python -c` from the shell). ([#741](https://github.com/action-state-group/capsule-evidence/issues/741))
- `disclose` no longer carries `CAPSULE_WITNESS=stub` stamps, which made the disclosure fail its own verification. It says one was left out, and the disclosure is self-attested where the stub was the only stamp. ([#798](https://github.com/action-state-group/capsule-evidence/issues/798))

### Documentation

- What each witness receipt grade shows: `observed-only` shows existence and time, not that nothing was deleted. ([#800](https://github.com/action-state-group/capsule-evidence/issues/800))
- Which check catches a deleted or reordered record, and what it cannot catch. ([#744](https://github.com/action-state-group/capsule-evidence/issues/744))

### Changed (go/store): a member name in a derivation field path may hold `-`

A declared field such as `statement.model_attestation.compute_attestation.x-mesh-poc-v1.usage` now registers: `-` is allowed after the first character of a name. A holder on an earlier version refuses a definition that declares such a path. The Plan IR's dataset-plan field paths do not allow `-`. The shared vectors (`go/store/testdata/derivation/vectors.json`) are regenerated with a new record and a `mesh-member` definition, so the book's anchor moves from `134b49a8…` to `c7a40c60…` and its tree size from 10 to 11.
([evidencebook#1540](https://github.com/action-state-group/evidencebook/issues/1540))

### Added (go/store): the disclosure pack profile v0 (`disclosure-pack/0`)

`go/store` reads and writes the `policy` member of a signed `disclosure-policy/0` file under the [disclosure pack profile v0](https://github.com/action-state-group/evidencebook/blob/main/docs/disclosure-pack-profile-v0.md). The gate decides what each tier is answered, and the strangers' budget, from the member the sharing switches and a held disclosure policy read as. `PolicyCheck` checks a refusal against the policy retained when the request was made and raises `policy_mismatch`. A member a host supplies is not enforced yet ([#789](https://github.com/action-state-group/capsule-evidence/issues/789)).
([evidencebook#1138](https://github.com/action-state-group/evidencebook/issues/1138))

### Changed (go/store): `history_segments: peers` is read as `counterparties`

Record, exchange and correlation bodies are answered only to a counterparty of every record the subject names. A signed requester that is not that counterparty, previously answered under `peers`, is now refused. `book doctor` says when the setting was narrowed.
([evidencebook#1138](https://github.com/action-state-group/evidencebook/issues/1138))

### Added (go/artifact): `ResolveStoredKeys()` reads a ledger's ML-DSA records

A Go artifact store constructed with `artifact.ResolveStoredKeys()` verifies an ML-DSA record with the public key stored in its `producer_public_key` artifact. The key authorizes nothing: a store with a trusted list reports an unlisted signer as `ErrUntrustedSigner`. The option is off by default.
([#782](https://github.com/action-state-group/capsule-evidence/issues/782))

### Changed (go/otelcollector): the Collector pins a published release set

`go/otelcollector/go.mod` requires the root module version that release set 1 carries, and CI fails when the Collector's pins or its built binaries differ from the set `release-set.pin` names (`scripts/check-release-set.sh`). A later set is adopted by moving `release-set.pin` and `go.mod` together.
([release set format](https://github.com/action-state-group/evidencebook/blob/main/docs/RELEASE-SET.md))

### Added (python): `verify --bundle` takes ML-DSA public keys

`capsule-emit verify --bundle` accepts `--public-key-file` for records signed with ML-DSA-65 or ML-DSA-87. It prints the key's thumbprint and shows the signature row as "–": the signature verifies against the key you supplied, which shows the bytes are unaltered since signing, not who signed them. `bundle` does not build a Bundle of ML-DSA records yet.

Known limitation: Without `--public-key-file`, or with a key that is not the producer's, an ML-DSA record's signature is reported as not verifying. With no key that does not mean a bad signature; pass the producer's public key (PEM).
([#766](https://github.com/action-state-group/capsule-evidence/issues/766))

### Added (go): books with an ML-DSA record identity export Evidence Bundles

A `store` Book or Shelf with a `RecordIdentity` exports Evidence Bundles and builds reports that verify with that identity's public key. A record another ML-DSA key sealed is refused with `ErrUnsupported`, and a book on a SCITT substrate exports no ML-DSA record.
([#773](https://github.com/action-state-group/capsule-evidence/issues/773))

## 0.21.0 — 2026-12-09

0.20.0 was tagged but its PyPI upload failed ([#750](https://github.com/action-state-group/capsule-evidence/issues/750)), so 0.21.0 is the first PyPI release that carries the 0.20.0 changes below.

### Fixed (python): `evidence` no longer counts a record not held as capsule

`capsule-emit evidence` counted an `unsigned_capsule` or `entry` position as VALID. It now lists it marked "not verified evidence", leaves it out of every count and summary, and reads the class a SQL ledger stored. `ledger view` no longer raises on a `capsule_id` that is not a string.
([#761](https://github.com/action-state-group/capsule-evidence/issues/761), [#752](https://github.com/action-state-group/capsule-evidence/issues/752))

### Added (go): record-header links admit the nine Evidence Layer -01 types

The `store` package's record headers admit `amends`, `disputes` and `resolves` beside `cites`, `adjudicates`, `supersedes`, `acknowledges`, `rebuts` and `closes`. The store admits only: it gives the three no meaning and does not check the draft's `resolves` target rule, which is the reader's check.

**Compatibility break:** a released reader that knows six types refuses a header carrying any of the three. The Python store and Rust crate changelogs record the same break, with the Rust `LinkType` changes.
([#758](https://github.com/action-state-group/capsule-evidence/issues/758))

### Added (python): a SQL ledger takes ML-DSA records

`seal()`, holds, disclosure records and `append_result` accept an ML-DSA signer on a SQL ledger, and `log()` accepts one and signs nothing with it. A `capsule` record keeps the producer's public key beside it, so reading it needs no key; the key resolves the signature and authorizes nothing. `verify`, `status`, `ledger view` and `evidence --no-viewer-link` read it; `bundle` and viewer links cannot carry ML-DSA records yet. A disclosure record keeps none: its recipient needs the producer's public key, as before. A signed line you append yourself needs the key (`append_to_ledger(..., keys=)`). A ledger whose only signer is ML-DSA gets no checkpoint and is not witnessed until capsule-emit can cut ML-DSA checkpoints ([#655](https://github.com/action-state-group/capsule-evidence/issues/655)).

**Breaking for readers:** reading a SQL ledger that holds an ML-DSA `capsule` needs a capsule-emit newer than 0.20.0; an older one fails to read the record, with `envelope_key_unresolved`.
([#745](https://github.com/action-state-group/capsule-evidence/issues/745))

### Fixed (python): a SQL ledger refuses every producer signature that does not verify

An ML-DSA envelope that does not verify, including one whose key is not supplied or whose protected header does not decode, is refused; it used to be held as an `entry`. So is a disclosure record with a signature that does not verify.
([#745](https://github.com/action-state-group/capsule-evidence/issues/745))

### Fixed (python): `status` counts only signed capsules as receipts

"receipts sealed", the provenance breakdowns, "witnessed", "awaiting witness", "records awaiting checkpoint" and `--json` `capsule_count*` no longer count unsigned records or `log()` entries. Those are shown on the `record(s) not held as capsule, none verified evidence` line that `verify` and `ledger view` print, and in the new `--json` field `held_apart`. `--json` consumers: these values can be lower than before for the same ledger; the difference is in `held_apart`.
([#716](https://github.com/action-state-group/capsule-evidence/issues/716))

### Fixed (go): a close/v1 Close may carry amends, disputes and resolves links

`store.ReadClose` refused them; it now validates against agent-action-capsule's current close/v1 schema and gives the three no meaning.
([#754](https://github.com/action-state-group/capsule-evidence/issues/754))

### Added (go): a store book can seal its records with ML-DSA, opt-in

`store.Config.RecordIdentity` and `store.ShelfConfig.RecordIdentity` take an ML-DSA-65 or ML-DSA-87 signing identity for Producer Envelopes only. Everything else the book signs stays under `Signer`, and checkpoints stay Ed25519. Such a book cannot export Evidence Bundles or build reports, or be closed for windows, yet; records already sealed with ML-DSA stay unexportable if it is turned off.
([evidencebook#1355](https://github.com/action-state-group/evidencebook/issues/1355))

### Added (go, python): readers verify ML-DSA records with caller-supplied public keys

- Python: `keys=` on the verify calls, record proof, disclosure, `append_result`, the store-backed ledger and the artifact stores; `trusted` lists take ML-DSA keys; `capsule-emit verify --store ... --public-key-file`.
- Go: `VerifyEnvelopeWithKeys`; `artifact.TrustMLDSA` and `artifact.ResolveKeys`; `ProducerKeys` on window-chain and report-coverage options; `capsule-verify-records -public-key-file` takes ML-DSA keys.
- `keys`, `ResolveKeys` and `capsule-emit`'s `--public-key-file` only resolve a signature; `trusted`, `TrustMLDSA`, `VerifyRecordTrustedKeys` and `capsule-verify-records -public-key-file` also trust the key. Evidence Bundles, ML-DSA checkpoint verification and witnessing are not covered.
([#630](https://github.com/action-state-group/capsule-evidence/issues/630))

### Fixed (python): a SQL ledger refuses a signature that fails verification and warns when it holds a line as an entry

A line whose producer signature is a COSE_Sign1 that does not verify is now refused; it used to be stored as an `entry`. A custom signer's output, a line that fails the Capsule checks and one a reader would not return exactly as written are still stored as an `entry`, now with a warning.
([#635](https://github.com/action-state-group/capsule-evidence/issues/635))

### Added (go, python): opt-in ML-DSA-65 and ML-DSA-87 Producer Envelope signing

Ed25519 stays the default, with unchanged bytes. An ML-DSA signer cannot sign checkpoint statements, so its checkpoints are not registered with a witness, and `require_witness=True` refuses such a signer. A reader needs the signer's public key (see the readers entry above).

Both languages sign ML-DSA-65 (-49) and ML-DSA-87 (-50) following agent-action-capsule draft -07: the envelope `kid` of an ML-DSA key is its COSE Key Thumbprint (SHA-256, or SHA-384 for ML-DSA-87 under the CNSA 2.0 profile).

- Go: `NewMLDSA65SigningIdentity`, `NewMLDSA87SigningIdentity`, `SigningIdentity.WithCNSA2`, the accessors `Algorithm`, `PublicKey` and `KeyID`, and `NewSigningIdentity` now accepts external signers of all three algorithms (its public key argument is now `[]byte`: existing calls compile, but a stored function value of the old type does not).
- Python: `new_mldsa65_signing_identity`, `new_mldsa87_signing_identity`, and `LocalKeypairSigner(path, algorithm=..., cnsa2=...)`. `LocalKeypairSigner.rotate` keeps the key's algorithm, and now signs the binding and writes the new key under one lock, switching to it only once it is on disk.
- Python: `scitt-cose>=0.6.0` is now a direct requirement, because ML-DSA envelopes are signed through it.
- Go: the verifier's `citation_purpose` registry now knows `checkpoint_equivocation`, which the agent-action-capsule module this builds on seeds.
([#609](https://github.com/action-state-group/capsule-emit/issues/609))

## 0.20.0 — 2026-12-09

### Fixed (python): a later receipt that does not verify no longer hides a real one in `status` or `bundle` on a file ledger

For a witness whose key is in the witness directory, `status` (`--witness-directory`, else `CAPSULE_WITNESS_DIRECTORY`) and `bundle` (`CAPSULE_WITNESS_DIRECTORY`) use the first receipt that verifies, not the last line for that URL; a witness with no receipt that verifies counts as awaiting a stamp. What the file ledger resends is unchanged.
([#719](https://github.com/action-state-group/capsule-evidence/issues/719))

### Changed (python): `verify` and `ledger view` no longer count unsigned entries as valid capsules

For every ledger form, a record with no producer signature (such as a `log()` entry) or with a signature claim that does not verify is marked "not verified evidence" and counted on its own line; one that passes its checks reports `checks_ok` in place of `VALID` or `✓` and is left out of the `VALID` and record totals. Exit codes are unchanged.
([#635](https://github.com/action-state-group/capsule-evidence/issues/635))

### Added (python): checkpoints and witness delivery on a SQL ledger

`seal()`, `log()` and `push()` publish checkpoints on a SQL ledger, with the cadence counted from the ledger, and `require_witness=True` works there. A SQL ledger sends only to witnesses whose key is in the `witnesses.json` named by the new `CAPSULE_WITNESS_DIRECTORY`. On a SQL ledger with that directory set, `status` and `bundle` skip a witness backfill that does not verify and show the receipt that does. On every ledger layout, the `status` grade now counts any receipt of a checkpoint that verifies, not only the latest per witness. A Rekor witness that answers a resend with "already logged" (HTTP 409) now yields that entry's receipt instead of failing every retry.
([#635](https://github.com/action-state-group/capsule-evidence/issues/635))

### Added (python): the ledger writers take a SQL ledger

- `seal()`, `log()` and the other ledger writers write a SQL ledger (a directory holding `ledger.db`, or a database URL with `#name`). Hold capsules are now signed, in every ledger layout.
([#635](https://github.com/action-state-group/capsule-evidence/issues/635))

### Added (python): the ledger readers take a SQL ledger

`ledger view` and `show`, `verify --store`, `status`, `bundle`, `ledger export` (with a new `--raw`) and the scan commands read a `ledger.db` directory or a `mysql://…#name` ledger. The package registers the `agent_action_capsule.ledger_loaders` entry point.
([#635](https://github.com/action-state-group/capsule-evidence/issues/635))

### Added (python): a ledger that writes a CLL log and an artifact store in one transaction

`capsule_emit.sql_ledger.SqlLedger` keeps a ledger in one SQLite, MySQL or PostgreSQL database (PostgreSQL needs the `postgres` extra): each append writes the CLL entry and its artifact record together, and a checkpoint commits together with its stamp. The contract is [docs/ledger.md](docs/ledger.md), with its conformance cases in `test-vectors/ledger/`. `seal()` and the other ledger writers write it (see the writers entry above). It needs checkpointed-local-log `>=0.10,<0.11`.
([#636](https://github.com/action-state-group/capsule-evidence/issues/636), PostgreSQL [#687](https://github.com/action-state-group/capsule-evidence/issues/687))

### Fixed (go, python, ts, rust): PostgreSQL provisioning no longer hides tables in a later `search_path` schema

`Init`, which `InitIndex` and `Reindex` run, created its tables in the first `search_path` schema even when they already existed in a later one, so the new empty tables hid the stored records. It now creates nothing when `search_path` resolves all five tables in one schema. It creates all five when it resolves none, and the three index tables when it resolves only the two record tables, in the first schema. Any other state, tables split across schemas included, is now refused as `invalid`, including a partly provisioned database that `Init` used to complete ([artifact store contract](docs/artifact-store.md#built-in-backends-and-shared-formats)).
Empty tables an earlier version created in front of the stored ones are not removed.
([#694](https://github.com/action-state-group/capsule-evidence/issues/694))

### Added (python, ts, rust): PostgreSQL artifact stores

The artifact store has a PostgreSQL backend in Python (`capsule_emit.artifact.postgres`, the `postgres` extra), TypeScript (`./artifact/postgres`, optional `pg` and `@types/pg` peers) and Rust (the `capsule-emit-artifact` `postgres` feature), beside Go's. Each reads and writes the same tables and rows as the others. Each joins a caller's `READ COMMITTED` transaction ([artifact store contract](docs/artifact-store.md#optional-transactional-extension)).
([#645](https://github.com/action-state-group/capsule-evidence/issues/645))

### Fixed (go): PostgreSQL index tables in a later `search_path` schema

`artifact/postgres` looked for the index tables only in the first schema, so it admitted records without indexing them. It now looks for the tables `search_path` resolves, as the other three languages do.
Records admitted that way stay unindexed. To index them, run `Reindex`.
([#667](https://github.com/action-state-group/capsule-evidence/issues/667))

### Fixed (go, python, ts): concurrent identical MySQL puts no longer deadlock

When several identical `put`s found the record already stored, each held a shared lock from its failed `INSERT` and then read it `FOR UPDATE`, so they deadlocked one another and could use up the four retries and return MySQL error 1213. The duplicate check now reads `FOR SHARE`. A duplicate `put_tx` therefore takes a shared, not exclusive, lock on the record in the caller's transaction (a lock the transaction already holds stays) ([artifact store contract](docs/artifact-store.md#optional-transactional-extension)). The Rust crate has the same fix.
([#670](https://github.com/action-state-group/capsule-evidence/issues/670))

### Added (python): record classes, any-signer and a record size setting in the artifact store

The [artifact store contract](docs/artifact-store.md#record-classes) gains three record classes: `capsule` (the default, unchanged), `unsigned_capsule` and `entry` (opaque bytes that nothing authenticates). A store admits the new ones only when constructed with `admit`; otherwise it reports `unsupported`. `any_signer` accepts any producer while still verifying the envelope, and `max_record_bytes` sets the record size limit (8 MiB by default, 256 MiB at most). The Python stores implement all of it; Go, TypeScript and Rust follow in [#644](https://github.com/action-state-group/capsule-emit/issues/644). Existing records, checksums and JSONL lines do not change. A SQL database created before this needs one `migrate()` call to hold the new classes; until then it works for `capsule` records as before. New databases get a `record_class` column in every language. Until [#644](https://github.com/action-state-group/capsule-emit/issues/644), a Go, TypeScript or Rust store reports a SQL record of a new class as `corrupt` and a JSONL one as `invalid`: the library is older than the class, and the record was not altered.
([#643](https://github.com/action-state-group/capsule-emit/issues/643))

### Fixed (python): telemetry-sealed OTel records no longer claim a confirmed effect

The Python OTel span exporter and `seal_otlp_file` wrote an `effect` member with status `confirmed` (`failed` for an error span) from a span that had already ended. A span records that an operation ended and its status, not the effect's response, so under the -05 confirmed-effect invariant (section 5.3: no `confirmed` without a `response_digest` over the observed response) the record could not claim it. Both now write no `effect` member and commit the span status only in `agent_output_digest` (`OK` or `ERROR`), as the Go Collector exporter does, and say the record came from telemetry with top-level `provenance: "collector"` (they ranked as `runtime` on dedup before) and `compute_attestation.runtime: "otel"`; the Collector keeps `otel-collector`, which names the Collector component. `seal_otlp_file` keeps its `provenance_mode: backfilled`. Records sealed before this change keep their `effect` member. `CapsuleEmitterBase.emit_capsule` and `emit_capsule` take a new optional `provenance` argument. `test-vectors/otel/check_python.py` now checks each record's `effect`, `provenance`, `runtime` and `agent_output_digest` against fixed expected values with one function (`runtime` per producer), for `seal_otlp_file`, the live exporter and the Collector's own records (`--records`).
([#545](https://github.com/action-state-group/capsule-emit/issues/545))

### Changed (ci, examples, python-store): internal CI installs agent-action-capsule from main

The `disclose --policy` vectors are vendored under `python/tests/data/disclosure-policy`. (`capsulectl disclose` is unchanged: it builds an Evidence Bundle, not an envelope.)

Internal CI now installs agent-action-capsule from main (the commit is printed), and three breaks that exposed are fixed:

- Fixed (examples): the goose demo's escalation now binds to the blocked order ([#602](https://github.com/action-state-group/capsule-emit/issues/602)).
- Tests: the anchor honesty stub serves a verifiable receipt, so the anchor wait test passes on agent-action-capsule main (agent-action-capsule#685) as well as 0.19.0 ([#601](https://github.com/action-state-group/capsule-emit/issues/601)).
- python-store: a ranged checkpoints request is written as `checkpoint_range` with agent-action-capsule 0.19+ (ER -03 section 3.1); on 0.19+ the old `{"checkpoints": [a, b]}` is refused `request_malformed`, so 0.17.x and 0.18.x readers cannot ask a 0.19+ store for a range. With 0.17.x the store keeps the old form and also answers `checkpoint_range` ([#603](https://github.com/action-state-group/capsule-emit/issues/603)).

([#599](https://github.com/action-state-group/capsule-emit/issues/599))

### Added (go, rust, python): the store core moves in from evidencebook, with its history

The producer-side store (record, shelf, book and request answering) is now built here, imported with its commit history: Go package `go/store` (with `go/store/adapter` and its interop programs), crate `rust/capsule-emit-store` (and the interlock crate `rust/capsule-emit-store-interop`) and the Python distribution `python-store` (import name `capsule_emit_store`). None of it imports an engine, deal or report package: the deal profiles, the row-status computation, the engine-running Python facade and the report code stay on the company side. Nothing is released or tagged; the new names are unreleased and change with the rename. The shared vectors live in `go/store/testdata`, and a new check (`scripts/store-interlock.sh`) runs the scripted shelf across Go, Python and Rust. `go/go.mod` moves to `agent-action-capsule/go` v0.25.0 and adds `checkpointed-local-log/go` v0.4.0, which the moved code needs.
([#537](https://github.com/action-state-group/capsule-emit/issues/537))

### Fixed (go): readers check a sealed `org.agentactioncapsule.otel` block before using it

Go `capsuleexporter.BlockProblems` checks a block, and on a sealed record (Go `RecordBlockProblems`) returns the same sorted problem codes: each id must be lowercase hex of its W3C length or a SHA-256 digest, all ids must share one form, `tracestate` must not appear in clear, and semconv and resource attributes must be allow-list rows with the value forms a producer writes. `capsule-verify-records` prints `warn line N <id>: ...` after that record's verdict (`warn line N: ...` when the record did not verify); it does not print the malformed value, and verdicts, totals and exit status are unchanged. Go `VerifyRecord` keeps its `(string, error)` contract. The must-fail vectors are in `test-vectors/otel/malformed`.
([#582](https://github.com/action-state-group/capsule-emit/issues/582))

### Changed (go): the OTel block builders read allow-list tables callers cannot change

In Go, `capsuleexporter.BuildBlock` and `Config.Validate` read unexported tables; `ResourceAttributes` and `SemconvAttributes` are now deprecated detached copies, and changing them has no effect.
([#586](https://github.com/action-state-group/capsule-emit/issues/586))

### Changed (go): `capsule-verify-records` counts records by provenance

`capsule-verify-records` names each record's declared `provenance` on its line and splits its totals by it, so records declaring `collector` are counted apart from records declaring any other provenance.
([#578](https://github.com/action-state-group/capsule-emit/issues/578), [#583](https://github.com/action-state-group/capsule-emit/issues/583))

### Removed (go): the `semconv_source` override

The Collector exporter's `semconv_source` setting is removed. `semconv.source` in the `org.agentactioncapsule.otel` block always names `open-telemetry/semantic-conventions-genai@8c1b98a`, the commit the one allow-list table was drawn from; before, any string, the empty one included, could be written there while the same table classified the span. A Collector configuration that still sets `semconv_source` now fails to load.
([#577](https://github.com/action-state-group/capsule-emit/issues/577))

### Fixed (go, python): shared OTel vectors for an empty span name and the tracestate digest

The shared vectors in `test-vectors/otel` gain these cases, and the Go and Python runners check them.
([#576](https://github.com/action-state-group/capsule-emit/issues/576))

### Changed (go, python): OTel table drift check and shared vectors

A drift check in the Collector component's checks fails when the generated Python module and the table differ. The shared vectors in `test-vectors/otel` gain a case for every table entry class and pin these values.
([#534](https://github.com/action-state-group/capsule-emit/issues/534), [#552](https://github.com/action-state-group/capsule-emit/issues/552), [#553](https://github.com/action-state-group/capsule-emit/issues/553))

### Added (go): an OpenTelemetry Collector exporter that seals effect spans in the tracing pipeline

The `capsule` exporter (module `github.com/action-state-group/capsule-emit/go/otelcollector`, package `capsuleexporter`) classifies each span the Collector hands it and writes one signed Capsule per effect span, with the `org.agentactioncapsule.otel` block at `model_attestation.compute_attestation`, the same path as the Python producer. It is the reference for span classification, the default-deny allow-list and the block; the shared vectors in `test-vectors/otel` pin it, and the Python `seal_otlp_file` runs them in CI. It only observes: it hands signed records to its own writer through a queue bounded by count and bytes, so a slow disk never delays the pipeline, and it never returns an error to it. Records carry `provenance: "collector"` and `runtime: "otel-collector"`, and no `effect` member, since a tap never sees an effect's response. A float attribute is carried as its RFC 8785 decimal string. `examples/otel-collector/run.sh` runs a real Collector over the fixture, verifies each record with the new `capsule-verify-records` command, and compares the records with both Python ports' (`seal_otlp_file` and `CapsuleOTelSpanExporter`); `scripts/check.sh` and the new `OTel Collector component` workflow run it. The Go producer gains `Input.ComputeMembers` for extra `compute_attestation` members. Not released: the block must first be defined in the aac-otel -01 draft. Docs: `docs/extensions/otel-collector.md`.
([#519](https://github.com/action-state-group/capsule-emit/issues/519))

### Fixed (python, examples): the MCP and Goose tests pass on mcp 1.x and 2.x and run in CI

The FastMCP tests imported `mcp.server.fastmcp`, which mcp 2.x renamed to `mcp.server.mcpserver`, so 10 of them failed on a fresh `capsule-emit[mcp]` install; they now import either, as the server already did. The Goose `CAPSULE_ANCHOR=true` test now names an anchor endpoint, which core needs before it anchors (the server passes `anchor=True`; core's own `CAPSULE_ANCHOR` switch takes only `legacy-on`). The extras CI job (main, nightly, dispatch) gains `mcp`, `mcp-1` and `adk` entries, so these tests no longer skip there. `examples/goose-capsule/demo.py --help` prints usage and exits; before, it ran the demo, which anchors live by default. `docs/adapters/goose.md` and `docs/adapters/openai-agents.md` no longer pin mcp below 2.
([#531](https://github.com/action-state-group/capsule-emit/issues/531), [#365](https://github.com/action-state-group/capsule-emit/issues/365))

### Added (rust): a `scrapi+http(s)://` witness entry registers checkpoints with a SCRAPI Transparency Service

`capsule-emit` (Rust) now sends a checkpoint to a SCRAPI service (`POST /entries`) when a witness-list entry is `scrapi+https://host` or `scrapi+http://host`, the same selector the Python package takes; every other entry still goes to a `/checkpoints` witness unchanged. The receipt binds to its checkpoint by SHA-256 of the checkpoint's COSE statement (the leaf a SCRAPI service registers), not by the digest a `/checkpoints` receipt carries, so a SCRAPI receipt is kept in `witness-backfill.jsonl` and read back after a restart; `effective_witnesses_with_cose` is the form that takes the COSE. A store-backed log keys a SCRAPI entry's witness rows `scrapi:https://host`, because `+` is not a CLL identifier character. The Rust crate (0.0.16) requires `checkpointed-local-log` 0.6.2, which carries the `ScrapiClient` it uses. Tested against a local SCRAPI stub only; no real service is contacted.
([#513](https://github.com/action-state-group/capsule-emit/issues/513))

### Fixed (examples): the listener demos render evidence again, and a workflow runs every example

The agno, strands, llamaindex, litellm, openai-agents, adk and langchain (and LangGraph) demos called `capsule-emit evidence` with neither `--base-url` nor `--no-viewer-link`, which the command refuses, so each ended in `DEMO FAILED`; they now pass `--no-viewer-link`. `examples/nanda-tax-audit` seals its auditor's fines as decimal strings, since a JSON float in a digest-bearing field is refused. The new Examples workflow (on main, nightly and on dispatch) runs every demo and example test suite listed in `.github/scripts/examples.sh` in its own fresh install, and `scripts/check.sh` runs the same list.
([#491](https://github.com/action-state-group/capsule-emit/issues/491))

### Removed (examples): `examples/nanda-trust-capsule`

It imported `nest_plugins_reference.trust.agent_receipts`, which is in no published `nest-plugins-reference` release (0.1.0, 0.1.1); upstream moved its trust layer to `src/nandatown/layers/`. No one could install it. `examples/nanda-tax-audit` remains the NANDA composition example and now runs in CI.
([#491](https://github.com/action-state-group/capsule-emit/issues/491))

### Added (examples): the A2A agent card advertises the node's evidence-commitment

`examples/a2a-task-evidence/commitment_entry.py` writes the `capabilities.extensions[]` entry of `evidence-commitment-carriers-v0` section 5.2 and reads it back: it checks the entry's form, fetches `commitment_uri`, compares the digest and verifies the commitment's own signature and staples. The example server adds the entry only with `--commitment` and `--commitment-uri`; the `a2a-task-evidence/v1` extension is unchanged. See `docs/a2a-extension/commitment-entry.md`.
([#410](https://github.com/action-state-group/capsule-emit/issues/410))

### Added (go): `artifact/postgres`, a PostgreSQL `artifact.Store` and `artifact.TxStore`

The new `artifact/postgres` package implements the artifact store contract on PostgreSQL through `database/sql` and the pgx stdlib driver (`github.com/jackc/pgx/v5`, a new module dependency): namespaces, idempotent `Init` and `Put`, fail-closed reads, padding records, original-data purge and the index extension, passing the shared `artifacttest.Run` suite including durable reopen. `PutTx`/`GetTx` take a `*sql.Tx`, so `artifact.TxStore` is unchanged; the package documentation shows an artifact write and an application row committed in one transaction, and why a native `pgx.Tx` cannot join. The shared SQL index code gained placeholder and insert hooks for drivers without `LastInsertId`.
([#454](https://github.com/action-state-group/capsule-emit/issues/454))

### Added (go): `CanonicalizeForDigest` turns decoded JSON numbers into digest-safe values

`emit.CanonicalizeForDigest` is the Go twin of Python's `canonicalize_for_digest`. A float in decoded tool arguments, such as `{"temperature":0.5}`, becomes its RFC 8785 decimal string so `DigestJSON` accepts it; integer tokens stay integers; NaN, infinities, binary64 overflow and integers outside ±(2^53−1) return an error naming the field. `DigestJSON` stays strict. Shared Python/Go vectors in `test-vectors/number-canonicalization` pin the same digest in both languages.
([#428](https://github.com/action-state-group/capsule-emit/issues/428))

## 0.19.0 — 2026-12-06

### Fixed (python): `seal_approval` seals a closure that meets the deferral binding rule, and `list_pending` counts only a bound closure as closing

Changed behavior to check first: after upgrading, a blocked capsule that an earlier release's approval or denial closed (a `supersedes` with a fresh `action_id`) is listed by `list_pending` again. That closure does not meet the deferral binding rule (agent-action-capsule spec -06, section 5.4.4), so a verifier that checks the rule does not count it. Sealing the approval or denial again with `seal_approval` closes it.

- `seal_approval`: an approval or denial over a blocked, deferred, escalated or expired capsule carries the parent's full `action_id`; an approval also carries the `effect.type` and `request_digest` (when present) of the farthest Effect Record up the parent's `supersedes` path (the original request); a denial carries no effect. The parent is found by recomputed `capsule_id`. It raises `ValueError` and seals nothing when the parent is missing or does not recompute, when an approval's path reaches a capsule that is missing or does not recompute (a denial needs only the parent), or when `effect_type=` disagrees with the original request's type. No argument is added.
- `list_pending`: a `supersedes` counts as closing only when this binding holds, and an `escalated` (or `deferred`, `needs_decision`, `hitl_dispatched`) capsule with no valid closure is listed. A `hold.reserve` parent is closed as before, and a legacy `resolves` still closes its item, unchecked, as before.
- `emit_capsule`'s effect takes an optional `request_digest`, written to the Effect Record; existing records are unchanged.
- The `agent-action-capsule` floor stays 0.16.0. No release through 0.19.0 checks the deferral binding, and none accepts a planned Effect Record that carries `request_digest`, so a deferral that commits to a request digest needs a later release. Tested with 0.16.0 installed: it accepts the dispatched effect, with the digest, that an approval writes.

([#604](https://github.com/action-state-group/capsule-emit/issues/604))

### Added (python): `capsule-emit disclose --policy FILE --recipient ID` builds one recipient's envelope from a plain disclosure policy file

`disclose` (CLI, and `capsule_emit.disclose.disclose(policy_text=..., recipient=...)`) reads the plain disclosure policy file agent-action-capsule defines and builds each selected record's Disclosure Envelope for the one recipient named, by agent-action-capsule's `build_disclosure_envelope_from_policy`; nothing is selected or checked here. The recipient id is a label, not an identity, and becomes the disclosure record's `audience`; the completeness statement is `selected` and the fields the policy withholds are recorded as `suppressed_fields`. `--policy` is refused with `--audience`, `--payloads` and `--suppress`; `--reveal` still supplies the originals. An unknown, empty or repeated recipient, a malformed policy, or a named field with no original fails with agent-action-capsule's `policy_*` or `disclosure_*` code, writes nothing and appends no disclosure record. Without `--policy` nothing changes. `--policy` needs an agent-action-capsule release after 0.19.0, because none through 0.19.0 provides `build_disclosure_envelope_from_policy`; on a release without it, `--policy` stops with one error line, exits 1 and writes nothing.

- Fixed (python): `emit_capsule` takes an optional `action_id`, so a `supersedes` over a blocked, deferred, escalated or expired capsule can carry the parent's `action_id` as agent-action-capsule's deferral binding rule requires ([#602](https://github.com/action-state-group/capsule-emit/issues/602)).

([#599](https://github.com/action-state-group/capsule-emit/issues/599))

### Fixed (python): readers check a sealed `org.agentactioncapsule.otel` block before using it

Python `capsule_emit.otel.block.block_problems` checks a block, and on a sealed record (Python's readers) returns the same sorted problem codes: each id must be lowercase hex of its W3C length or a SHA-256 digest, all ids must share one form, `tracestate` must not appear in clear, and semconv and resource attributes must be allow-list rows with the value forms a producer writes. The agentgateway trace join shows a record whose block is malformed, a JSON `null` block included, in the new state `malformed trace context`, with cause `otel_block_malformed`, the row field `block_problems` and summary counts. It no longer stops with exit status 2 on such a record and no longer falls back to the record time for a malformed block; a well-formed planned record can still use its record time. `capsule-emit verify --store` prints a warning naming the record and the problem codes; it does not print the malformed value, and verdicts, totals and exit status are unchanged.
([#582](https://github.com/action-state-group/capsule-emit/issues/582))

### Changed (python): the OTel block builders read allow-list tables callers cannot change

In Python, `capsule_emit.otel.RESOURCE_ATTRS` and `SEMCONV_ATTRS` are now read-only views, and the block builder reads private tables, so assigning into or rebinding the public names no longer changes what a block carries under its `semconv.source`.
([#586](https://github.com/action-state-group/capsule-emit/issues/586))

### Changed (python): `status` and `verify --store` count records by provenance

`capsule-emit status` (text and `--json`) and `capsule-emit verify --store` count backfilled records (`provenance_mode.mode` `"backfilled"`) apart from contemporaneous ones, and show the top-level `provenance` each record declares as its own split; `verify --store` labels each line with both. `status --json` keeps `capsule_count` and adds `capsule_count_by_mode` and `capsule_count_by_provenance`, each summing to it. `capsule_count` and `records_awaiting_checkpoint` used to count padding leaves on a ledger that holds them; padding leaves are now excluded from both and from the new breakdowns.
([#578](https://github.com/action-state-group/capsule-emit/issues/578), [#583](https://github.com/action-state-group/capsule-emit/issues/583))

### Changed (python): the agentgateway trace join counts the exporters' model calls and judges each record on its own block

The agentgateway trace join (`python -m capsule_emit.adapters.agentgateway_join`) counts as model calls exactly the spans the exporters classify as model inference, through the new `capsule_emit.otel.signal.is_model_inference_span`: `embeddings` calls now count, and a span carrying a non-blank `gen_ai.tool.name` does not; `MODEL_OPERATIONS` now equals `GENAI_INFERENCE_OPERATIONS`. "no trace" now means only that a record carries no `org.agentactioncapsule.otel` block. A record whose trace is not in the export reads "trace not in export", and a row with no time at or before the call's start reads "can't place in time" and counts nothing, where an agentgateway outcome on its own row used to count from the response side. Each row is judged on its own block, so a planned record no longer borrows its outcome's. Records that carry the block and were sealed by the Python SDK exporter, `seal_otlp_file` or the Go Collector exporter are now joined too, from the start of the span they were sealed from when that span is in the export (a trace in the export without that span reads "can't place in time"); a record with no `effect` member is labelled with its `action_id` without the trailing UUID and shows "no status in this record". JSON rows gain `effect_member`, and the summary gains the two new states and the `no_request_side_boundary` cause.
([#580](https://github.com/action-state-group/capsule-emit/issues/580), [#581](https://github.com/action-state-group/capsule-emit/issues/581))

### Removed (python): `stamp_reverse_join` and the `aac.capsule_id` span attribute

`capsule_emit.otel.stamp_reverse_join` and `REVERSE_JOIN_ATTRIBUTE` are removed, and no capsule-emit code writes the `aac.capsule_id` span attribute any more. Name a sealed record from its span with `stamp_capsule_reference(span, capsule_id, action_verb=..., decision=...)`, which sets the AAC telemetry-binding profile's `receipt.digest`, `action.verb` and, when the caller has a guard's verdict, `decision`. Unlike `stamp_reverse_join`, it refuses a second, different capsule on a span that already references one.
([#579](https://github.com/action-state-group/capsule-emit/issues/579))

### Removed (python): the `semconv_source` override

The Python `semconv_source=` parameter of `CapsuleOTelSpanExporter`, `seal_otlp_file`, `process_span_facts` and `build_otel_block` is removed, as is `build_otel_block`'s `semconv_table=` parameter. `semconv.source` in the `org.agentactioncapsule.otel` block always names `open-telemetry/semantic-conventions-genai@8c1b98a`, the commit the one allow-list table was drawn from; before, any string, the empty one included, could be written there while the same table classified the span. Python raises `TypeError` for the keyword.
([#577](https://github.com/action-state-group/capsule-emit/issues/577))

### Fixed (python): an OTel span with an empty name, and the tracestate digest, match the Go reference

With `clear_trace_context` on, `CapsuleOTelSpanExporter` and `seal_otlp_file` wrote `span_name: "unknown"` for a span with an empty name; the block now omits `span_name`, as the Go Collector component does (the capsule's action is still named `unknown`). `tracestate_digest` is SHA-256 over the `tracestate` value as received in the Go component and `seal_otlp_file`. The OpenTelemetry Python SDK keeps no raw header, so the SDK exporter and `seal(..., trace_context="current")` digest the SDK's own serialization (`TraceState.to_header()`): the same digest when the header is already in that form, a different one when it carries optional whitespace around its members.
([#576](https://github.com/action-state-group/capsule-emit/issues/576))

### Changed (python): OTel span classification reads the Go reference's table and recognizes only ASCII values

The OTel span classification sets and the attribute allow-list now live in one table owned by the Go Collector component (`go/otelcollector/capsuleexporter/table.go`). The Python port reads a module generated from it, `capsule_emit/_otel_table.py`; the public names in `capsule_emit.otel` are unchanged. The read-only HTTP methods are in that table too, so `capsule_emit.connector` classifies an HTTP call from the generated set instead of its own copy; the module sits outside `capsule_emit.otel`, so importing `capsule_emit.connector` still loads no OTel code. `CapsuleOTelSpanExporter` and `seal_otlp_file`, like the Go component, now trim only ASCII whitespace from `db.operation.name` and `messaging.operation.type` and fold only ASCII case, and a value with any non-ASCII character is not recognized: that rule decides nothing, so a span no later rule decides seals by the fail-safe default. Before, Python trimmed U+001C to U+001F and Unicode spaces and case-mapped Unicode letters, so `"\x1cSELECT"`, `ſelect` (U+017F) and `"\u00a0SELECT"` read as `SELECT` and such a span was not sealed. When the HTTP method decides an OTel span, an `http.request.method` with a non-ASCII character, such as `OPTIONſ`, is now an effect instead of reading as `OPTIONS` (a GenAI inference span with no tool name is still an observation); `capsule_emit.connector.classify_signal_1` keeps its rule for its other callers.
([#534](https://github.com/action-state-group/capsule-emit/issues/534), [#552](https://github.com/action-state-group/capsule-emit/issues/552), [#553](https://github.com/action-state-group/capsule-emit/issues/553))

### Changed (python): GenAI model-inference spans are no longer sealed as effects

`CapsuleOTelSpanExporter` and `seal_otlp_file` classify a span whose `gen_ai.operation.name` is `chat`, `generate_content`, `text_completion` or `embeddings` as an observation and seal nothing for it, even when the span also carries `http.request.method: POST`. Before, such a span sealed an effect record by the fail-safe default, so a model call read as an action done. A span with a non-empty `gen_ai.tool.name` (an `execute_tool` span), the other GenAI operations and a span with no deciding attribute seal as before.
([#516](https://github.com/action-state-group/capsule-emit/issues/516))

### Fixed (python): an OTel span with a float attribute seals instead of failing

A float attribute in the `org.agentactioncapsule.otel` block, also inside an array, is now carried as its RFC 8785 decimal string, so a span with `gen_ai.request.temperature` seals; before, the exporter and `seal_otlp_file` failed to seal it. NaN, infinities and integers outside ±(2^53−1) omit the attribute and the span still seals. `trace_flags` of `00` is omitted, and a `digest_only` row with a non-string value is omitted rather than digested as text. These rules match the Go Collector component, which is the reference, with the Python exporter and `seal_otlp_file` as its ports.
([#519](https://github.com/action-state-group/capsule-emit/issues/519))

### Added (python): span references in the telemetry-binding profile's field names

`capsule_emit.otel.stamp_capsule_reference(span, capsule_id, action_verb=..., decision=...)` sets `receipt.digest`, `action.verb` and `decision` on a live span, as the AAC telemetry-binding profile names them. `action_verb` is required; `decision` is set only when given, and nothing is set when no capsule was sealed. A reference without `decision` is partial: the profile lists it as MUST, so such a span does not conform.
([#517](https://github.com/action-state-group/capsule-emit/issues/517))

### Added (python): `seal(..., trace_context="current")` carries the active span's trace context

The capsule gets the active OpenTelemetry span's `org.agentactioncapsule.otel` block, the same digest-only block `CapsuleOTelSpanExporter` builds for that span. With no active span or without `opentelemetry` installed it seals without the block and raises nothing. Once the seal succeeds, the exporter in the same process does not seal that span again. In the slot form the block goes on the composition only.
([#518](https://github.com/action-state-group/capsule-emit/issues/518))

### Fixed (python): `MCPCapsuleEmitter` reads the client's name and version on mcp 2.x, and the `mcp` extra is `mcp>=1.0,<3`

On mcp 2.x, `MCPCapsuleEmitter` dropped the client's name and version from a tool's `Context`, because 2.x names the field `client_info`; it now reads either. The `mcp` extra is now `mcp>=1.0,<3`, the range the tests run on.
([#531](https://github.com/action-state-group/capsule-emit/issues/531), [#365](https://github.com/action-state-group/capsule-emit/issues/365))

## 0.18.0 — 2026-11-21

### Added (python): `capsule-emit task-request` builds a seal request for one agent task's conversation

`capsule_emit.task_request.task_seal_request` and `capsule-emit task-request` turn one task's messages into a `capsule-seal-request/v1` whose payload is `{case, agent_interaction: {mode, messages}}`, for `capsulectl publish --request`; nothing is sealed unless it is run. By default (`structure`) a message carries only its role, whether it is non-empty, a call ref for each tool call it makes and the call ref a tool message answers (the ordinal of the call id's first appearance, since some servers build ids from the tool name): no text, tool name, argument, id or digest, because a plain hash of a short value can be guessed. `--full-text` seals the text, names, arguments and results for one task, and the record states its `mode`. See `docs/task-record.md`.
([action-state-group/evidencebook-skills#193](https://github.com/action-state-group/evidencebook-skills/issues/193))

## 0.17.0 — 2026-11-17

### Changed (python): depends on `checkpointed-local-log` 0.9

The dependency range moves from `>=0.8,<0.9` to `>=0.9,<0.10`, so capsule-emit installs beside the EvidenceBook Python side on CLL 0.9. With 0.9 a checkpoint's CWT `sub` is the log id, constant per log (CLL -02), instead of `<log_id>#<mmr_size>`; readers still accept the old form, so stored checkpoints keep verifying. A verifier that insists on `<log_id>#<mmr_size>` rejects the checkpoints a node now writes. The witness delivery runners hold a checkpoint until the witness has a receipt for the previous one. The suite passes on Python 3.9 and 3.15.
([#461](https://github.com/action-state-group/capsule-emit/issues/461))

## 0.16.0 — 2026-11-13

### Removed (python): the withdrawn `jcs-n` Capsule ID construction

capsule-emit no longer recomputes a `capsule_id` under `jcs-n` (JCS with `chain` dropped and null and empty members removed), nor reads an absent `canonicalization_id` as `jcs-n`. `compute_capsule_id` and `canonical_capsule_bytes` accept only `jcs`; a `seal()` call that passes `canonicalization_id="jcs-n"` raises `UnsupportedCanonicalizationError`; `KNOWN_ALGORITHMS` drops `jcs-n`, so `verify_canonicalization_id` returns `UNKNOWN_ID` for it and `NON_CONFORMING` for a record with no slot; the legacy ledger refuses such lines, so ledgers holding pre-format-4 lines no longer verify; `VINTAGE_CANONICALIZATION_ID`, `resolve_canonicalization_id` and the legacy-ledger fixture's two `jcs-n` lines are gone. Disclosure records now declare `canonicalization_id: "jcs"`, since they were the one record kind that relied on the absent-id reading; records written before this change are not verifiable. The AAC spec already withdraws `jcs-n`. Maintainer decision: Ethan, 2026-11-13, "放弃" (give up). Ledgers holding pre-format-4 lines can still be read with python/v0.15.0 or earlier.
([#447](https://github.com/action-state-group/capsule-emit/issues/447))

### Fixed (python): `capsule-emit bundle` carries the checkpoint's witness receipts

The bundle's `checkpoint` had no `witnesses`, so a verifier given a witness directory found no receipts even when the ledger held them. `bundle` now adds the receipts the ledger holds for the exact checkpoint the bundle proves against (a ledger store's stamp plus later backfills, or a mesh directory's `checkpoints.jsonl` line); a checkpoint never witnessed gets no member.
([#457](https://github.com/action-state-group/capsule-emit/issues/457))

### Fixed (python): the `inspect-ai` extra caps `agent-client-protocol` below 1.0

`inspect-ai` 0.3.288 imports `acp.helpers`, which `agent-client-protocol` 1.0.0 removed, so `import inspect_ai.agent` failed after a fresh install of the extra. The extra now requires `agent-client-protocol>=0.12.0,<1`; the cap lifts once an `inspect-ai` release supports 1.x.
([#449](https://github.com/action-state-group/capsule-emit/issues/449))

### Added (python): `append_result` and `capsule-emit ledger append-result` append a sealed Evidence Result capsule

A Result is built and sealed by `capsulectl result build`; capsule-emit only appends it (it builds and seals no Result). `append_result(record, ledger)` (`capsule_emit.result`) and `capsule-emit ledger append-result RECORD [--ledger STORE]` take the artifact record `capsulectl result build --capsule-out` writes, check it and append it to a ledger store: the seal and Producer Envelope verify, the `payload` original is an `evidence-result-v0` document bound by the capsule's `agent_input_digest`, and every `acted_on` reference is a record the ledger already holds (append those first). Appending the same Result again writes nothing. A ledger keeps no originals, so the document itself is checked and not stored: the bundle verifies VALID, but a Result page built from it falls back to the generic page until originals are kept (tracked in [#443](https://github.com/action-state-group/capsule-emit/issues/443)). Then `capsule-emit bundle STORE --record RESULT_ID --closure-depth 1 --interval-from 1` writes a bundle rooted on the Result that verifies VALID under strict verification, tested against a Result sealed by capsulectl (`test-vectors/capsulectl-result/`).
([#355](https://github.com/action-state-group/capsule-emit/issues/355))

### Added (python): a store-backed ledger retains a Result's document and `build_store_bundle` carries it, so the Result page renders

`append_result(record, ledger)` now also takes an open store-backed `Ledger` (a CLL entry log and an artifact store: jsonl, memory, sqlite, mysql) and retains the Result's `payload` original beside the capsule, through the new `Ledger.append_record(record)` (it admits a sealed record with its originals; a record with no signed statement needs `require_statements=False`, and a Result is not the head's child, so `linear=False`). `capsule_emit.evidence_bundle.build_store_bundle(log, artifacts, root=..., reveal=[...])` builds an Evidence Bundle from such a ledger and, for each record id named in `reveal`, discloses its retained `payload` as the record's `agent_input`, which is what `capsulectl presentation build --bundle` needs to select the Result page. Nothing is disclosed unless the caller names the record; a default bundle still withholds every original, and the `capsule-emit bundle` command and the flat-ledger path do not change.
([#443](https://github.com/action-state-group/capsule-emit/issues/443))

### Changed (python): a non-string dict key is refused with `NonStringKeyError`

JSON object keys are strings. `seal()` raised a bare `AttributeError` (from the digest layer's key sort) for a dict with an `int`, `float`, `complex`, `None` or tuple key, and `verify_input_digest` raised it too, breaking its never-raises contract. `seal()` now raises `NonStringKeyError` (a `ValueError`, importable from `capsule_emit.pydantic_payload`) naming the path, salted or not; `verify_input_digest` returns NON_CONFORMING; `build_disclosure_envelope` raises `DisclosureError`. The check covers dicts inside dicts, lists and tuples. **Payloads that now raise:** besides the ones that already failed, a payload that holds a tuple or another non-JSON value and also an `int`-keyed dict used to seal through `json.dumps`, which turned the key `1` into `"1"`; it is now refused, and its old digest moves to none. Payloads with string keys keep their digests and already-sealed capsules do not change. Convert every key to a `str` first.
([#439](https://github.com/action-state-group/capsule-emit/issues/439))

### Changed (python): a builtin `complex` is refused like a float

`seal()` used to seal a builtin `complex` as its `repr()` (`"(1+2j)"`) through `default=str`, while a numpy complex was already refused. A complex is two floats, so §5.1's reason for refusing floats applies unchanged. A `complex` (or a subclass) as a value anywhere in a dict, list, tuple, set, frozenset or dataclass, bare or beside a Pydantic model, now raises `FloatInDigestError` naming the path as floats do (`a.b[0]`), salted or not. `verify_input_digest` already returned NON_CONFORMING for such a candidate, and a test now pins it so seal and verify cannot disagree. **Payloads that now raise (their old digests, over `repr()`, move to none):** only payloads that hold a builtin `complex`. Complex-free payloads keep their digests, and already-sealed capsules do not change (write-side refusal). Convert the value to a decimal string, or two decimal strings, first. A complex dict key is refused like any non-string key (see the next entry, [#439](https://github.com/action-state-group/capsule-emit/issues/439)). A Pydantic complex field is not refused when the model sits at the top level or inside a dict, list or tuple: `model_dump(mode="json")` makes it a string before the walk, and a model digests as its dump. A model inside a dataclass or set reaches the walk undumped, and its complex field is refused.
([#437](https://github.com/action-state-group/capsule-emit/issues/437))

### Fixed (python): the float walk no longer runs a metaclass `__getattr__`

The legacy-fallback float walk decided "is a dataclass" with `hasattr`/`dataclasses.fields` on the payload's type, which runs a metaclass `__getattr__`; the walk must run no user code. It now reads `__dataclass_fields__` from the class `__dict__`s along the MRO. A dataclass field shadowed by a data descriptor (a property or a descriptor default) is not read, since reading it runs the descriptor: a float held only there is a known limit, not refused. Other payloads keep their digests. Builtin `complex` was left sealing as its `repr()` here; it is refused in the entry above (#437).
([#435](https://github.com/action-state-group/capsule-emit/issues/435))

### Fixed (python): a float beside a non-JSON value is refused

`seal()` used to seal a float through `repr()` when a non-JSON value (a tuple, `datetime`, set, dataclass or other object) sat in the same `agent_input` / `agent_output`, depending on key order; §5.1 forbids that and `verify_input_digest` could not reproduce the digest. A float anywhere in a dict, list, tuple, set, frozenset, dataclass or Pydantic model within such a payload now raises `FloatInDigestError`, salted or not. Any other object is never inspected and seals exactly as before; a numpy array holding a float is refused by dtype (see the next entry). Float-free payloads digest exactly as before (pinned against the pre-change digests).
([#431](https://github.com/action-state-group/capsule-emit/issues/431))

### Fixed (python): a float held in a numpy array or scalar is refused

`seal()` used to seal a numpy array or scalar with a float or complex dtype (0-d, float16 to longdouble, structured and subarray fields included) through `repr()`, which §5.1 forbids and `verify_input_digest` cannot reproduce. It now raises `FloatInDigestError`, decided by dtype alone: no element is read and no user code runs, so a huge array costs the same as a small one. Float-free payloads digest exactly as before (integer, boolean and string arrays, empty float arrays, object arrays and non-float numpy scalars, pinned against the pre-change digests); only payloads that were already outside §5.1 change, from sealed to refused. Convert the array to a list of decimal strings first. An object-dtype array, or an object field of a structured one, is still not inspected: a known limit.
([#433](https://github.com/action-state-group/capsule-emit/issues/433))

### Added (python): `seal()` accepts Pydantic v2 models

A Pydantic v2 model passed to `seal()` (or inside a dict or list payload) is digested as its
`model_dump(mode="json")`, so no manual serialisation is needed and the digest equals that dump's. The core stays strict
about §5.1: a float field still raises `FloatInDigestError` (its message names the field path and the fix: a `Decimal` or `str` field), custom serializers and field names follow `model_dump(mode="json")`, and a field that is not JSON raises
`capsule_emit.core.PydanticPayloadError` instead of being sealed as `str(value)`. `verify_input_digest` compares a model candidate as its dump. Adapters now dump a model payload the same way before their float-to-string conversion, so a model with a float field seals through an adapter, and a model's digest through an adapter moves from the old `str()` fallback to its JSON dump. Pydantic remains an optional
dependency; v1 models are unchanged.
([#426](https://github.com/action-state-group/capsule-emit/issues/426))

### Added (python): `seal_otlp_file` backfills from an exported OTLP trace file

`capsule_emit.otel.seal_otlp_file` seals the `effect` spans of an OTLP/JSON export through the live exporter's own
classification, allow-list and sealing. Each record is `provenance_mode: backfilled` with `time_rung: self_attested`,
`source_ref` over the trace and span IDs, the span's start as `source_asserted_at`, the file digest as `import_batch`,
the real seal time as `imported_at`, and the span's start and end in `ext.otel.span_time`. A re-run skips spans whose
`source_ref` the ledger already holds. The live exporter is unchanged. Span times are the source's assertion and are not attested; the record's time evidence is its seal time (`imported_at`, plus the witness receipt when witnessing is on). Only live sealing records the time of capture. See [the OTel extension doc](docs/extensions/otel-correlation.md#backfill--sealing-spans-from-an-exported-otlp-trace-file).
(#377)

### Removed (examples): the Goose loop extension

`examples/goose-capsule/loop_server.py` and its tests are gone; the Goose loop reference is EvidenceBook's
[`python/examples/goose`](https://github.com/action-state-group/evidencebook/tree/main/python/examples/goose), so one
remains. The seal-only `examples/goose-capsule/server.py` stays, and ledgers the old extension wrote stay readable with
`capsule-emit verify --store`.
([#400](https://github.com/action-state-group/capsule-emit/issues/400))

## 0.15.0 — 2026-11-01

Python 0.15.0: new records to a flat ledger are refused.

### Changed (Python, breaking): new records to a flat `ledger.jsonl` are refused from 0.15.0

Python 0.15.0 is the `FLAT_WRITES_STOP` release announced in 0.14.0 (capsule-emit#358): `seal()`, `append_to_ledger()`,
holds and every other writer raise `FlatLedgerWriteRefused` for a new record to a flat ledger, whether it was chosen by
argument, by `CAPSULE_LEDGER` or by the old default `./ledger.jsonl`. Reading never stops: `verify --store`,
`ledger view`, `ledger export --jsonl` and the import all still take a flat file, and checkpoint stamps, witness
backfills and disclosure records on an existing flat ledger keep working.

**To migrate**, once per ledger:

```bash
capsule-emit ledger import ledger.jsonl capsule-ledger
```

The import leaves the flat file unchanged and copies the producer key. Then seal with `ledger="capsule-ledger"`, set
`CAPSULE_LEDGER=capsule-ledger`, or leave `ledger=` unset (the default is `./capsule-ledger/`). A ledger that repeats a
`capsule_id` cannot be imported: keep that file for reading and seal new records to a new directory. The refusal
message names the exact command for the ledger it refused.
([#415](https://github.com/action-state-group/capsule-emit/issues/415))

## 0.14.1 — 2026-11-01

Python 0.14.1: the store-backed ledger and the import of a flat Python ledger
into one (#399, #411). The Rust part listed below shipped in `capsule-emit`
0.0.10 (#404).

### Added (Python): the store-backed ledger, as Rust's `Ledger::open_stores`

`capsule_emit.store_backed_ledger.Ledger.open_stores(log, artifacts, indexer)` keeps the ledger in a CLL entry log and
an artifact store, as the Rust crate's `Ledger::open_stores_with_indexer` does: the same record mapping, the same
replay and append checks, `append`, `append_padding`, `pad_to_bucket`, `lookup` and the citation index. The same
appends give byte-identical log values and records in both languages, checked both ways by the fixtures in
`test-vectors/store-backed-ledger/`; checkpoints come from CLL's runner on the same backend. `import_flat` copies a
flat Python ledger's records into one exactly as stored, never re-signed. Checkpoint stamps and witness backfills are
not copied (the flat file keeps them), and a ledger holding a line no store record can keep, such as an unsigned
`log()` entry or a disclosure record, refuses the import before anything is written. `linear=False` and
`require_statements=False` open such a log: a Python flat ledger was never one chain and has no signed statements.
Such a log opens only in Python, since Rust has neither switch.
See `docs/store-backed-ledger.md`.
([#399](https://github.com/action-state-group/capsule-emit/issues/399))

### Changed (Rust): `capsule-emit` moves to checkpointed-local-log 0.4.0 and agent-action-capsule 0.8.0

`Ledger::open_stores_with_indexer` and `CheckpointState::load_log` now take the 0.4.0 store types, so a store-backed
ledger opens on the EvidenceBook shelf's CLL 0.4.0 SQLite backend. `agent-action-capsule` moves to 0.8.0, the release
built on the same CLL (0.7.0 and earlier pin 0.3.1, and mixing the two fails to compile). This is breaking for callers: a program that names either crate must move to the same versions.
No source change was needed in the crate itself; its tests pass unchanged.
([#397](https://github.com/action-state-group/capsule-emit/issues/397))

## 0.14.0 — 2026-10-31

Python 0.14.0, a minor release with one breaking change: the deprecated pre-00
`capsule_emit.evidence_request` is removed (#396); use
`agent_action_capsule.evidence_request`. It also carries `capsule_emit.produce`
(#382), `--period day` (#376), the witness-signed time per witness receipt in
`verify --bundle` (#389), the Goose loop extension and its `loop_ask` tools
(#391, #394), the artifact store index (#381) and the requirement on
`checkpointed-local-log>=0.8,<0.9` (#398, #401). The Rust and TypeScript parts listed
below ship with their own releases.

### Changed (Python): checkpointed-local-log 0.8

The package now requires `checkpointed-local-log>=0.8,<0.9` (was `>=0.7,<0.8`), so it installs beside the
EvidenceBook Python shelf, which uses CLL 0.8's SQLite log and checkpoint runner. The Python tests pass unchanged
on 0.8.0.
([#398](https://github.com/action-state-group/capsule-emit/issues/398))

### Added (Python): `loop_ask` and `loop_ask_reply`, step 07 for the asker

The Goose loop extension seals a `draft-mih-agent-evidence-request-00` request in the asker's book before writing it, and records
the reply: a verified artifact, a signed refusal with its reason, or a recorded absence. Answering requests stays
NOT_CHECKED over stdio.
([#392](https://github.com/action-state-group/capsule-emit/issues/392))

### Removed (Python): the deprecated pre-00 `capsule_emit.evidence_request`

The module, its tests and its README mentions are gone. It spoke the pre-00 evidence request profile (`chain_segment`
subjects, `subject.kind`, map-valued `expected_pin`) and stayed only for capsule-emit-mesh, which is being archived.
Use `agent_action_capsule.evidence_request`, the `draft-mih-agent-evidence-request-00` implementation: it has
`Refusal`, `sign_refusal` and `verify_refusal_offline`. `capsule_emit.chain_segment` stays (the checkpoint-chain
builder and verifier); only its references to the removed responder were dropped.
([#395](https://github.com/action-state-group/capsule-emit/issues/395))

### Added (Python): the Goose loop extension

`examples/goose-capsule/loop_server.py` is a Goose MCP extension with a tool for each loop step whose library
calls existed but had no tool: `loop_book` (02), `loop_admit` (04), `loop_deal_open`, `loop_deal_respond`,
`loop_deal_push` and `loop_deal_reconcile` (05), `loop_settle` and `loop_settle_verify` (06), and `loop_join`
and `loop_probe` (12). Steps 03 and 09 have no tool and are stated as NOT_CHECKED in
`docs/adapters/goose.md`. It moves no money and opens no connection of its own.
([#390](https://github.com/action-state-group/capsule-emit/issues/390))

### Added (Python): the witness-signed time per witness receipt

`capsule-emit verify --bundle` prints, under each witness receipt, the time
the witness signed (`registration_time`) or why none is reported
(`registration_time_reason`: `receipt_not_passed`, `iat_absent`, `iat_invalid`
or `binding_without_iat`), and the `--json` receipts carry both beside the
existing four fields. Both come from agent-action-capsule 0.13.0, now the
minimum; capsule-emit does not parse receipts itself. The time is reported
only from a receipt that passed, and it is what the witness signed: it is not
compared with the checkpoint's timestamp or the current time. A Rekor entry
reads "time not reported": Rekor keeps its own `integratedTime`, which this
check does not read.
([#363](https://github.com/action-state-group/capsule-emit/issues/363))

### Added (Rust): the producing calls Go and TypeScript have

The `capsule-emit` crate has a `produce` module with the Go module's
producing API: `build`, `received`, `carry`, `who`/`can`/`did`/`audit`,
`build_composition`, `digest_json`, `sign`, `seal` (build, sign and return,
writing nothing), `verify_capsule`, `verify_envelope`, `decode_payload`, a
`SigningIdentity` that takes a local Ed25519 key or an external signer, and
the spec constants and wire vocabulary. JSON nesting is capped at 128 levels
(Go: 1000). Its Capsule bytes, Capsule IDs and Producer Envelopes are
identical to Go's: the crate's tests replay
`go/testdata/capsule-emit/format4-interop-v05` and the Go-generated
`go/testdata/produce-cross-check` pack Python also replays, which pins
digests, timestamps and the error text of refused inputs as well. That pack
gained the cases the Rust work needed (non-UTF-8 artifacts, negative zero,
composition of a composition, and 29 more rejections). The existing
`capsule::seal` and the ledger are unchanged.

### Added (all languages): artifact store index and find

The artifact store has an optional index extension (#380). A namespace
declares JSON paths into its Capsules with `init_index(paths)` (Go
`InitIndex`, TypeScript `initIndex`); every backend extracts their values when
it admits a record, and `find(where, since, after, limit)` returns the
matching Capsule IDs in admission order, paged by an opaque cursor, without
reading record bodies. `reindex(paths)` replaces the declaration. The SQL
backends' `init` creates three new tables and leaves the existing two
unchanged. Detect the extension with Go `artifact.IndexStore`, TypeScript
`isIndexStore`, Python `capsule_emit.artifact.index.IndexStore` or the Rust
`IndexStore` trait. See `docs/artifact-store.md`.

### Added (Python): `capsule_emit.produce`, the storage-free producing API (#380)

Python now has the producing calls Go and TypeScript have, in snake_case:
`digest_json`, `build`, `received`, `carry`, `who`/`can`/`did`/`audit`,
`build_composition`, `sign`, `seal`, `verify_envelope`, `verify_capsule`,
`decode_payload`, an Ed25519 signing identity from a key or seed
(`new_ed25519_signing_identity`, `generate_signing_identity`; no
external-signer constructor yet, unlike Go `NewSigningIdentity` and TypeScript
`createSigningIdentity`) and the spec constants, with typed dataclass inputs (`Input`, `SealInput` and their
members). They write nothing: `produce.seal` returns the Capsule ID, the
exact Capsule bytes and the Producer Envelope bytes. For the same inputs the
bytes equal Go's and TypeScript's: the tests replay the shared
`format4-interop-v05` pack and a new Go-generated cross-check
(`go/testdata/produce-cross-check`). The existing `capsule_emit.seal()` and the
rest of the package are unchanged.

### Added (Python): `--period day`

`--period` now accepts `day` besides `week` and `month`, so the unit set is
`{day, week, month}` (#375). `period_bounds("day")` is the current UTC calendar
day, from its first to its last microsecond, inclusive like the other units.

## 0.13.0 — 2026-10-23

Python 0.13.0, a minor release with breaking changes. With no ledger chosen,
`seal()` now writes a ledger store directory, and flat `ledger.jsonl` writing
is deprecated (#358); `append_to_ledger` refuses a line without a `capsule_id`
and does not write a repeated one; and `confirms=` cites another stream's
capsule in `references[]` rather than `chain`. `capsule_emit.verification` is
now agent-action-capsule's verifier (#367). The package requires
`agent-action-capsule>=0.12.0`. The TypeScript and Rust parts of the entries
below are not released yet: they ship with the next
`@action-state-group/capsule-emit` and `capsule-emit` crate releases, and the
crate's release waits on #371.

### Changed (Python): `capsule_emit.verification` is agent-action-capsule's verifier

`capsule_emit.verification.verify_capsule` and `verify_store` are now
`agent_action_capsule.verify` and `verify_store` themselves (#367). The adapter
that replaced AAC's capsule ID check is gone: AAC recomputes the format-4 `jcs`
id, and every other identity profile already fails AAC's check 1 (identity
profile). Verdicts do not change. Findings and one result field do, only for
records that already fail, so no record that verified stops verifying: a record
whose identity profile or `capsule_id` fails check 1 (a vintage `jcs-n` record,
another `format_version` or `canonicalization_id`, a malformed `capsule_id`) no
longer gets a `capsule_id_mismatch` or `capsule_id_uncomputable`, and its
result's `capsule_id` is `None`.

### Changed (Python, breaking): the default ledger is a ledger store directory; flat ledger.jsonl writing is deprecated

With no ledger chosen, `seal()`, `log()`, `received()`, `push()`, the adapters,
the otel processor, the MCP server and agentgateway now write the ledger store
directory `./capsule-ledger/` (checkpointed-local-log's managed `LedgerStore`;
see `docs/legacy-ledger.md`), with its signing key beside it as
`capsule-ledger.signing_key.pem`. `agent-action-capsule verify --store
./capsule-ledger` verifies it: the package now requires
`agent-action-capsule>=0.12.0`, the first release that reads a ledger directory
(agent-action-capsule#372).

Choosing a ledger (`capsule_emit.ledger_layout`): `ledger=` when given, else
`CAPSULE_LEDGER` (which `seal()` now reads too), else the default. A directory
is a store; an existing regular file is a flat ledger; a name that does not
exist becomes a store when it has no `.`, and is refused otherwise.

- **An existing `./ledger.jsonl` keeps working for now.** With no ledger chosen
  and no `./capsule-ledger/`, `seal()` keeps appending to an existing
  `./ledger.jsonl`. New records to any flat ledger emit
  `LedgerDeprecationWarning` (a `FutureWarning`, shown by default) once per
  process per path, naming the command that moves it:
  `capsule-emit ledger import ledger.jsonl ./capsule-ledger`.
- **From capsule-emit 0.15.0, new records to a flat ledger are refused**
  (`FlatLedgerWriteRefused`, with the same import command). Checkpoint stamps,
  witness backfills and disclosure records on an existing flat ledger never
  stop, so `push()` and `disclose` keep working, and reading a flat ledger
  never ends.
- **No new flat ledger is created.** A `ledger=` or `CAPSULE_LEDGER` path ending
  in `.jsonl` that does not exist is refused, naming a store to use instead. A
  caller that passed a fresh `.jsonl` path per run must switch to a directory.
- An import that publishes `./capsule-ledger/` while a `seal()` waits on the old
  default's lock does not lose that record: the call runs again against the new
  default.
- `LegacyLedger()` and `HoldEngine()` with no path open the ledger `seal()`
  would write, and `append_to_ledger()` with no path writes it. The
  LiteLLM listener reads `CAPSULE_EMIT_LEDGER`, then `CAPSULE_LEDGER`, on every
  call. The MCP server's `capsule_verify` and `capsule_ledger` tools read any ledger
  path, including a flat `.jsonl` that `seal()` would refuse to create.

### Added (Python): `capsule-emit ledger import` and `ledger export --jsonl`

`capsule-emit ledger import LEDGER.jsonl DIR` copies a flat ledger into a new
ledger store, whole or not at all. `DIR` must be new: a name without a `.`, or
an empty directory. Every line is copied in order, so the store holds the same
leaves, and each checkpoint the old file recorded covers the same leaf count and
root over the store's prefix. A line that does not parse (a fragment a crashed
write left) was never an entry: it is skipped and reported. A line without a
64-hex `capsule_id`, or a `capsule_id` that repeats (likely repeated hold lines,
which earlier releases wrote), refuses the import and nothing is written; the
message names the lines and, when the old ledger has a key and the new name
has none, prints the command that keeps the producer key. The
old ledger's default producer key is copied beside the store when the store has
none, so sealing to the store keeps the same identity (the report says when
the store already had a different key, or `CAPSULE_SIGNING_KEY_PATH` overrides
it). Imported lines are recorded as non-consequential history in the store's
index, as checkpointed-local-log's own import records them. Witnessing starts a new
log for the store, because a ledger's log id is its path; the old file's witness
receipts still verify against the old file. The source is never modified and
stays readable.

`capsule-emit ledger export --jsonl DIR [-o FILE]` writes a store's entries as
JSON lines, in order and as stored: a reading copy, not a ledger to seal into.
Importing an export gives
the same lines and roots.

### Added (Python): a ledger kept in a ledger store directory

`seal()`, `log()`, `received()`, `push()` and every writer built on them accept a
ledger store directory as `ledger=`: checkpointed-local-log's managed
`LedgerStore` (`manifest.json` plus JSONL segments under `segments/`). An empty
directory becomes one on the first write; capsule-emit marks the stores it
creates (`capsule-emit-store.json`) and writes only to those, reading any other
managed store. The store holds the same lines a flat `ledger.jsonl` holds
(capsules, `log()` entries, checkpoint stamps, witness backfills, disclosure
records, holds), so the leaves, `capsule_id` values and checkpoint roots match
for the same writes, and witnessing, `bundle`, `record_proof`, `status`,
`disclose`, `ledger view`/`show` and `verify --store` work on both. Reads come
from the segments, so they create no files; the scan-query verbs copy a
managed store's entries into an ephemeral store (authenticity, `consequential`
flags and correlation fields kept) instead of opening it.
Each write takes the ledger's writer lock beside the directory
(`<dir>.lock`), runs the store's crash recovery and appends with an
fsync; the first write builds the store in a staging directory and renames it
into place. A store's key and lock derive from its canonical path, so
`<dir>/`, `<dir>` and a symlink to it are one ledger. A store
with an archived segment is listed with a placeholder (later entries show no
leaf number) and refused (`LedgerArchivedError`) for proofs, status, witnessing,
the scan-query verbs and writes. The first write into an existing empty
directory keeps its mode and group; a mount point is refused (keep the ledger in
a directory inside it). This is not the default yet (capsule-emit#358). Requires
`checkpointed-local-log>=0.7,<0.8`, for `LedgerStore.recover()`.

### Changed (Python, breaking): `append_to_ledger` writes each line once

`capsule_emit.ledger.append_to_ledger`, which writes checkpoint stamps, witness
backfills, disclosure records and hold capsules, now goes through the same
check as `seal()`, on flat ledgers too:

- the line needs a 64-hex lowercase `capsule_id`; a line without one raises
  `ledger_store.LedgerWriteError` (earlier releases wrote it);
- an identical line already in the ledger is not written again (it returns
  that line's position); before, a repeated hold or backfill wrote a second
  line;
- a different line under the same `capsule_id` raises
  `ledger_store.LedgerConflictError`;
- any other failure (a corrupt ledger, a store that cannot record the line) is
  `LedgerWriteError`, with the cause chained.

All three errors are `OSError` subclasses, so the best-effort checkpoint-stamp
and witness-backfill writers still never raise into `emit()`.

### Changed (Python, breaking): `confirms=` cites another stream's capsule in `references[]`

`seal(confirms=...)` (and every helper built on it: `seal_approval`,
`seal_adjudication`, the bilateral and settlement sealers, the adapters) writes
`chain.parent_capsule_id` only when the ledger it seals into already holds the
target. Any other target is another stream's record, so the capsule carries no
`chain` and cites it in `references[]` instead:
`{"type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": <capsule_id>,
"citation_purpose": "responds_to"}`, appended to any `references=` the caller
passed unless one already cites that digest. `relation=` is not written for such
a target. Earlier releases wrote a cross-stream `confirms=` as a `chain` link,
which draft-05 reserves for the producer's own same-stream parent; code that
follows `chain.parent_capsule_id` from one organization's capsule to another's
now finds the link in `references[]`, and `verify --store` no longer reports
such a capsule's parent as missing. The stream is the ledger file you pass: a
capsule in an earlier, rotated ledger (or a typo'd id) is now cited rather than
chained, so pass the ledger that holds the parent to keep `chain`.
`docs/chaining.md` describes cross-stream citation and no longer carries the
"under revision" note. Go, TypeScript and Rust take `chain` and `references`
explicitly and are unchanged.

### Added: artifact stores admit padding records

The artifact store contract (`docs/artifact-store.md`) admits padding records
(Evidence Layer -00, "What a Checkpoint Reveals") beside Capsules, in Go,
TypeScript, Python and Rust: a record whose `record_type` is `padding` is
checked by its closed member set, its `store_nonce` and its recomputed
`capsule_id` instead of the format-4 profile and AAC Class 1, still needs a
trusted Producer Envelope, and may declare only unbound artifacts. `get` can
therefore return a padding record; a caller that needs a Capsule checks
`record_type` (`PADDING_RECORD_TYPE` in each language). The conformance
vectors add padding cases. Both legacy ledgers (Python `ledger.jsonl`, Rust
`capsules.jsonl`) store a padding record through `put` and return it from
`get`; it was `not_found`, and a padding line not in a padding record's shape
is now `invalid`.
This lets a log keep its padding leaves in the same store as its Capsules
(capsule-emit#341).

### Changed: TypeScript requires agent-action-capsule 0.4.0

`@action-state-group/capsule-emit` now pins
`@action-state-group/agent-action-capsule` at 0.4.0 instead of 0.1.0, and its
tests replay the AAC corpus at the 0.4.0 release commit. AAC 0.4.0's strict
JSON decoder keeps a member named `__proto__` as an ordinary member
(agent-action-capsule#224); under 0.1.0 it set the object's prototype and
dropped out, so a bound original carrying one failed verification with
`digest_mismatch`. Such a record now round-trips through every artifact store.
AAC 0.4.0 also adds Class 1 check 9 (`provenance_mode`), so `verifyCapsule`,
and every artifact store read, now refuses a Capsule whose `provenance_mode`
is malformed, overclaims its time rung, or has the time-laundering shape;
0.1.0 accepted these. Tests replay the 23 single-Capsule cases of AAC's
`provenance-mode-vectors` at the pin.
The TypeScript package adds no Evidence Bundle API: an artifact `Store` is
already a record store for AAC's `proofSourceFromCll` (capsule-emit#347).

### Changed: `capsule-emit status` speaks in receipts

The default text view of `capsule-emit status` (Python) now reports receipts
sealed, witnessed and awaiting witness, with no checkpoint vocabulary. The
checkpoint count, the latest checkpoint's grade and coverage, records awaiting
checkpoint, checkpoints awaiting stamp and the per-witness backlog move to the
new `--verbose` flag. `--json` output is unchanged. A script that read those
lines from the default text view should read `--json` instead
(capsule-emit#337).

### Fixed

- `capsule-emit bundle --all`'s help, its "no range" message and the README
  no longer say agent-action-capsule#339 lifts the limit for checkpoint
  stamps. #339 will let a range cover padding leaves only; a range over a
  `ledger.jsonl`'s checkpoint stamps stays refused, and such a bundle reads
  INCOMPLETE, until a draft defines the stamp record. For a repeated leaf the
  message now says a range stays refused, instead of pointing at #339.

## 0.12.0 — 2026-10-20

A minor release with breaking changes. Evidence Bundles (`evidence-bundle/v2`)
now come from one producer, agent-action-capsule's
`agent_action_capsule.bundle.build_evidence_bundle`; capsule-emit supplies the
proof sources for its ledgers and no longer builds bundles itself (#338). The
package now requires `agent-action-capsule>=0.11.0`, the release that ships
that producer.

### Added

- `capsule-emit bundle LEDGER -o FILE` writes an Evidence Bundle of a
  `ledger.jsonl` or a mesh ledger directory, proven under the log's signed
  checkpoint. Name one scope: `--exchange`, `--peer`, `--since`/`--until` or
  `--record` carries exactly the records in scope, each with its inclusion
  proof (no range proof unless `--interval-from SEQ`, closure depth 0 unless
  `--closure-depth N`); `--all` proves the whole log, seq 1 to the checkpoint
  tip, at closure depth 2, leaving out records appended after the checkpoint.
  A range cannot yet cover a leaf that is not a record (a `ledger.jsonl`'s
  checkpoint stamps, a padding line); agent-action-capsule#339 lifts this for
  padding only (see the Unreleased Fixed entry). So
  when such a leaf lies inside, `--all` carries no range, proves each record
  alone (the bundle reads INCOMPLETE) and names the leaf; `--interval-from`
  over one is refused by name, as is a scoped record the checkpoint does not
  cover yet.
  A Python mesh `LedgerStore` directory (the frozen
  harness's layout) is refused; `bundle` reads the flat `capsules.jsonl` +
  `checkpoints.jsonl` layout the Rust plugin writes.
- `LegacyLedger.load_cll()` reads a `ledger.jsonl`'s CLL checkpoint state: the
  newest checkpoint stamp whose `checkpoint_cose` verifies, with MMR nodes
  folded from the ledger's own entries and checked against the signed root.
  `proof_source_from_cll(ledger, ledger)` then feeds the producer.
  `commit_cll` is unsupported.
- `capsule_emit.evidence_bundle.MeshLedgerLog(ledger_dir, signing_key=None)`
  reads a mesh ledger directory (`capsules.jsonl`, `checkpoints.jsonl`) as the
  same three interfaces. It uses a checkpoint line's `checkpoint_cose`, or
  signs the newest verified checkpoint with the node's key when the line has
  none; `MeshLedgerError` names every refusal.

### Breaking

- `capsule_emit.bundle` is renamed `capsule_emit.record_proof`: `bundle()` is
  `record_proof()`, `verify_bundle()` is `verify_record_proof()`, `Bundle` is
  `RecordProof` and `BundleError` is `RecordProofError` (CLL's
  `cll.checkpoint.bundle` types under those names).
- `capsule_emit.evidence` is renamed `capsule_emit.verification_comment`:
  `build_evidence_markdown()` is `build_verification_comment()` and
  `EvidenceError` is `VerificationCommentError`. Its viewer link carries the
  new optional `bundle=` as it is (refused when strict verification reads it
  INVALID), else the capsules as agent-action-capsule's
  `build_unproven_bundle`, and the comment says whether the link carries a log
  proof. The comment's offline commands name `capsule-emit verify --store`
  instead of `capsule-emit permalink --ledger ... --check`.
- `capsule_emit.scoped_export` (`export`, `Scope`, `ExportError`) and the
  `capsule-emit export` command are removed: use `capsule-emit bundle`.
- `capsule_emit.permalink.build_bundle` is removed, and `build_url` takes a
  finished bundle: `build_url(bundle, *, base_url, bundle_locations=None,
  max_url_bytes=MAX_INLINE_URL_BYTES)` (it took capsules, `bundle=` and
  `disclosures=`). Build the bundle with `capsule-emit bundle` or with
  agent-action-capsule's `build_evidence_bundle` or `build_unproven_bundle`.
- `capsule_emit.permalink.BUNDLE_KIND`, `capsule_emit.permalink.BUNDLE_VERSION`
  and `capsule_emit.evidence_file.BUNDLE_KIND` are removed: use
  `agent_action_capsule.bundle.BUNDLE_KIND`.
- `capsule-emit permalink`: `--bundle FILE` links that file's bundle as it is
  (it was a flag); capsule files always become one unproven bundle rooted at
  the last file, and `--bundle-out` writes that exact bundle. `--ledger`,
  `--from-run` and `--all` are removed. `--check` on a `--bundle` file runs
  agent-action-capsule's strict verifier and refuses an INVALID bundle.
- `capsule-emit evidence` gains `--bundle FILE`; its comment text changes as
  above.
- `test-vectors/permalink-bundle` is regenerated: each case gives the
  `closure_depth` its bundle is built with by `build_unproven_bundle`, instead
  of the `bundle` flag.

## 0.11.0 — 2026-10-16

A minor release with breaking changes. `ledger_io.local_payload_store()` is
removed, and `disclose()` can read originals from an Artifact Store (#331).
Evidence-file, settlement, witness-receipt and producer-signature verification
are agent-action-capsule's, and capsule-emit builds Capsules itself, so the
package requires `agent-action-capsule>=0.9.0` and calls no deprecated AAC
API (#332). Some inputs AAC's stricter checks refuse are listed below.

### Added: `disclose()` reads originals from an Artifact Store

`disclose(..., store=...)` takes an optional Artifact Store
(`capsule_emit.artifact.Store`) and reads each selected record's bound
`agent_input` and `agent_output` originals from it by `capsule_id` (#328).
`reveal` still works for applications that keep originals elsewhere, and a
field in `reveal` wins over the store's copy. A committed field the store
cannot supply is reported by state (`purged`, `never_retained`, `not_stored`,
`undeclared`): `payloads="all"` refuses and names it, and `payloads="selected"`
records it in the signed `completeness["unavailable"]`. Other store errors fail
the disclosure. `LegacyLedger` keeps no originals and is refused as `store`;
[legacy-ledger.md](docs/legacy-ledger.md#disclosing-originals) shows how to pair
a legacy `ledger.jsonl` with a separate store, or keep using `reveal`.

A JSON `null` original, from the store or from `reveal`, is now checked
against its committed digest and disclosed. Before, `reveal={id: {field:
None}}` was silently withheld while `payloads="all"` counted the field as
supplied.

### Removed (breaking): `ledger_io.local_payload_store()`

`capsule_emit.ledger_io.local_payload_store()` is removed, and with it the last
import of the archived `capsule_ledger` package. It returned capsule-ledger's
`PayloadStore`, worked only with that package installed from git, and had no
caller in this package. Keep originals in an Artifact Store and pass it to
`disclose(store=...)` instead.

### Changed: capsule-emit builds Capsules itself

agent-action-capsule 0.9.0 deprecates its producer, `agent_action_capsule.emit()`, and its
CrewAI and LangChain integrations (action-state-group/agent-action-capsule#281). Producing
Capsules is this package's job:

- `capsule_emit.builder.build_capsule` is the builder `seal()`, `received()` and `log()` use. It is
  `agent_action_capsule.emit()` moved here unchanged in behaviour, so every Capsule this package
  seals stays byte-for-byte the same, and it seals through AAC's `Capsule.seal()`. Nothing here
  calls a deprecated AAC API any more.
- `capsule_emit.adapters.crewai.CrewAICapsuleEmitter` and
  `capsule_emit.adapters.langchain.LangChainCapsuleEmitter` are the replacements AAC's
  deprecation warnings name.
- `build_disclosure_envelope` checks with AAC's `disclosure_envelope.build_disclosure_envelope`,
  keeping this package's keyword signature and `DisclosureError` messages.
- The builder tests AAC dropped live here now (`tests/test_builder*.py`), together with the
  adapter behaviours AAC's integration tests covered (`tests/test_adapters_moved_from_aac.py`).

### Changed: verification is agent-action-capsule's

Evidence-file, witness-receipt, producer-signature and settlement verification now live in
agent-action-capsule (action-state-group/agent-action-capsule#280), and this package calls them.
The package requires `agent-action-capsule>=0.9.0`. Results are unchanged on this package's
tests and vectors.

- `capsule_emit.evidence_file.check_evidence_file` (`capsule-emit verify --bundle`) reads the
  file and reports AAC's `verify_bundle(bundle, strict=True, ...)`.
- `capsule_emit.settlement.verify_settlements` and the draft's tables (`LEGS`, `MEMBERS`,
  `structure_failures`, ...) come from `agent_action_capsule.settlement`. Building and sealing
  legs (`amount`, `wrap`, `build_leg`, `seal_leg`) stay here.
- `signing.verify_capsule_signature_tristate`, `witness_bindings.verify_rekor_receipt`,
  `verify_scrapi_receipt`, `binding_of`, `endpoint_of`, and `witness_directory.row_for` and
  `row_public_keys_pem` call AAC's `producer_envelope.verify_record_signature` and
  `agent_action_capsule.witness`. Their signatures are unchanged.
- AAC's checks are stricter in a few places, so some inputs this package accepted before are now
  refused:
  - A witness receipt counts as a stub only when `is_stub` is JSON `true`.
  - `checkpoint.cose` must be unpadded canonical base64url. A padded one was already INVALID,
    because AAC refused it for interval coverage and membership. Now the `checkpoint` claim fails
    too (`checkpoint_signature_malformed`).
  - A record's `signature` and `key_id` must be hex digit pairs with no whitespace, or the
    signature is `invalid`. The message for a malformed envelope is AAC's.
  - Settlement legs, in `build_leg`, `seal_leg` and `verify_settlements`: an RFC 3339 time must
    name a real instant (no 30 February, no leap second), payment-reference qualifiers must be
    strings, and the optional delivery members must have the draft's types. A leg sealed by 0.10
    with such a value is now reported `settlement_malformed`. In `verify_settlements`, wrapped
    `content` that is not canonical unpadded base64url is `wrapped_digest_mismatch`.

## 0.10.0 — 2026-10-15

A minor release with breaking changes: the HTML pages, `capsule-emit report`
and `ledger view --html` are removed (now in capsule-viewer), and the package
requires `checkpointed-local-log>=0.6,<0.7`.

### Removed (breaking): the HTML pages moved to capsule-viewer

`capsule-emit report`, `capsule-emit ledger view --html`,
`capsule_emit.evidence_report` (`render_report_html`) and
`capsule_emit.viewer.render_html` are removed. The pages are now in
[capsule-viewer](https://github.com/action-state-group/capsule-viewer)
(action-state-group/capsule-viewer#31):

- `capsule-emit report FILE.json -o page.html` is
  `python -m capsule_viewer.evidence_report FILE.json -o page.html`, the same
  page, held to the one this package drew by frozen goldens;
- `capsule-emit ledger view LEDGER --html page.html` is
  `python -m capsule_viewer.ledger LEDGER -o page.html`, now checked by
  `check_evidence_file` as one evidence file: a tampered ledger is refused
  rather than drawn with a failed row, and an empty one is an error.

capsule-viewer is not on PyPI; install it from its repository with
`pip install "capsule-viewer[evidence] @ git+https://github.com/action-state-group/capsule-viewer"`.
It depends on this package, so there are no forwarding wrappers here: they
would make the dependency circular. `capsule-emit ledger view` (the terminal
table, `viewer.render_table`), `verify --bundle` and `check_evidence_file` stay
here.

### Fixed: `verify --bundle` checks a file's disclosures

`check_evidence_file` dropped the disclosure results of
agent-action-capsule's `verify_bundle`, so a file whose `disclosures` overlay
did not match what its records commit to was INCOMPLETE at worst. A file that
carries the overlay now gets a `disclosures` check: it passes when every
disclosed member matches or is withheld, and otherwise fails the file
(INVALID), naming each member by its status (`disclosure_mismatch`,
`disclosure_ineligible_field`, a member with no committed digest). A file
without the overlay is checked as before.

### Fixed: whole-ledger bundles with converging citations finish

`permalink.build_bundle` declared a bundle's citation closure by expanding
every citation path, so records citing a common ancestor (a parent and a
grandparent) grew the walk exponentially and a whole-ledger bundle of a few
dozen of them never finished. Each record is now walked once; the declared
`closure_depth` and `missing` list are unchanged.

### Added: `ledger.jsonl` as a CLL entry log and artifact store backend

`capsule_emit.legacy_ledger.LegacyLedger` puts the flat `ledger.jsonl` behind
`cll.log.EntryStore` and the artifact `Store` (`docs/legacy-ledger.md`).
Existing ledgers open unchanged, with the same sequence positions and
checkpoint roots. It keeps no originals, refuses purge and digest-only appends
with the new `unsupported` code, and declares those limits in `CAPABILITIES`.
`seal()` and `log()` write through it, and the checkpoint index reads the file
through it incrementally instead of re-reading it whole.

### Changed: sealing a `capsule_id` the ledger holds writes nothing

`seal()` and `log()` no longer append a second line for a `capsule_id` already
in the ledger: an identical line returns its existing `seq`, and a different
line under that ID raises `capsule_emit.artifact.ConflictError`. New capsules
produce the same bytes as before. Appends after a torn last line now start a
new line instead of merging into it.

### Added: Rust legacy ledger backend

The Rust ledger (`capsules.jsonl` + `signed-statements/`) is a CLL entry log
and artifact store too, as `capsule_emit_artifact::legacy::LegacyLedger`
behind the crate's `legacy` feature (see `rust/capsule-emit-artifact/CHANGELOG.md`).
The Rust crate now requires `checkpointed-local-log` 0.3.1, one CLL version in
the lock.

### Changed: requires `checkpointed-local-log` 0.6

The dependency is now `checkpointed-local-log>=0.6,<0.7`, for `cll.log`.

### Added: artifact conformance cases for stores without originals

`test-vectors/artifact-store` gains `bare_record`, `bare_rejections` and
`bare_untrusted_on_read`, built on records without originals, and the runners
derive the `originals` and `purge` capabilities from a case's steps.

### Added: one artifact store contract and conformance suite for every language

`docs/artifact-store.md` specifies the optional artifact store (exact sealed
Capsules, Producer Envelopes and originals, with retention and purge) once for
Go, TypeScript, Python and Rust, and `test-vectors/artifact-store` is the
conformance suite every backend runs. Go gains the `artifact.Store` and
`artifact.TxStore` interfaces, an `artifact/memory` backend and
`artifact/artifacttest`. Go SQLite `GetTx` now takes `lock` like MySQL (it
changes nothing on SQLite).

TypeScript's `Store` now includes `namespace` and `init()`, and the new
`TxStore` type (detected with `isTxStore`) covers `putTx(tx, record)` and
`getTx(tx, id, lock)`; SQLite `putTx`/`getTx` take the transaction's database
handle first, and the old forms are deprecated. New subpaths:
`./artifact/memory` and `./artifact/conformance`.

### Fixed: zero-length originals in the Go JSONL and SQLite stores

Both stores wrote a zero-length original and then could not read the record
back. Go JSONL now writes `"content":""` as TypeScript does.
### Added: Python artifact store

`capsule_emit.artifact` stores exact sealed Capsules, Producer Envelopes and
originals with retention and purge, under the shared contract in
`docs/artifact-store.md`: `jsonl`, `memory`, `sqlite` (standard library) and
`mysql` (PyMySQL, the new `mysql` extra) backends behind the `Store` protocol,
with `TxStore` for the SQL backends. Files and rows match the Go and TypeScript
stores byte for byte, and `capsule_emit.artifact.conformance.run` runs the
shared conformance suite against any store. Importing the package loads no
database driver.

### Deprecated: `capsule_emit.evidence_request`

The module implements a pre-00 profile of the Evidence Request protocol. The
-00 implementation is `agent_action_capsule.evidence_request`
(agent-action-capsule 0.8.0), and the Rust crate is
[`evidence-request`](https://crates.io/crates/evidence-request); both live in
agent-action-capsule next to the draft and its vectors
(action-state-group/agent-action-capsule#262). Importing the module now
raises a `DeprecationWarning`. It stays while capsule-emit-mesh still speaks
the pre-00 profile (action-state-group/capsule-emit-mesh#219) and is removed
after that.

### Removed: the `capsule-emit-evidence-request` crate

The Evidence Request protocol crate moved to agent-action-capsule with its
history and continues there as
[`evidence-request`](https://crates.io/crates/evidence-request)
(action-state-group/agent-action-capsule#262). `capsule-emit-evidence-request`
0.0.5, a deprecated re-export of `evidence-request`, is its last release from
this repository; `rust/` now holds only the `capsule-emit` crate.

## 0.9.1 — 2026-10-14

### Changed: Go module path is `github.com/action-state-group/capsule-emit/go`

The Go module now declares `github.com/action-state-group/capsule-emit/go` and
releases as `go/vX.Y.Z` tags here. Versions up to v0.2.0 stay published as
`github.com/action-state-group/capsule-emit-go`; Go treats the paths as
different modules, so move every import in a build together.

### Added: TypeScript release workflow

`publish-ts.yml` publishes `@action-state-group/capsule-emit` from `ts/v*`
releases and refuses versions already on npm. A Go release is the pushed
`go/v*` tag itself and has no workflow.

### Added — evidence-request correlation subject `by: "deal_id"`

A `correlation` subject may now name a deal by `by: "deal_id"`: the one deal id both
parties to a deal hold (for example, capsulectl's `deal open --deal-id`). It matches a
record carrying that value under a `deal_id` key anywhere in the record, including the
top-level `deal_id` member a deal step's Capsule carries. Before this change a Python
responder refused the subject as malformed.

### Changed — requires `checkpointed-local-log` 0.5

The dependency is now `checkpointed-local-log>=0.5,<0.6`. CLL 0.5 has no default witness
and does not use a built-in witness key. Bundle and disclosure verification now delegate
log integrity checks directly to CLL, trusting only the caller's `trust_anchor` keys.
The compatibility guard needed for CLL 0.4 is removed; no-key stamps remain `UNVERIFIED`.

## 0.9.0 — 2026-10-07

### Changed — agent-action-capsule floor raised to 0.7.0

- `pyproject.toml` now requires `agent-action-capsule>=0.7.0`. The old `>=0.4.0` was below what this
  release needs: it stamps the -05 wire (agent-action-capsule 0.6.0 and later), and verification
  hands off to agent-action-capsule, so an environment still on an older release would accept the
  records the 0.7.0 verifier rules reject (non-string in a string-typed field, malformed
  `references[].retention`). CI no longer force-reinstalls agent-action-capsule from a pinned commit;
  it tests the declared floor from PyPI, and still asserts the installed build is the -05 wire.

### Fixed — grade-ladder vocabulary: one axis, and the countersignature annotations

- `TRANSLATION.md`'s ladder table and `docs/why-anchoring.md`'s "honest ladder" section now
  state the ladder as `self-attested` → `witnessed` → `countersigned`, on one axis, and name the
  two countersignature annotations, `self-countersigned` and `unresolved-signer`: they are not
  rungs and leave the grade where witnessing put it (a self-countersigned record with no witness
  receipt is self-attested). Independence is recomputed from the signer's key, never taken as a
  self-reported label: a signer countersigning its own material always resolves as
  `self-countersigned`, regardless of what it claims. The mapping onto an Evidence Result's grade
  is proposed in agent-action-capsule PR #187 (pending). No code or digest behavior changes.

### Changed — BREAKING: capsule-emit writes only the five registered relations

`chain.relation` is now one of `follows`, `confirms`, `supersedes`, `epoch_opens`, `duplicates`
(agent-action-capsule REGISTRY.md section 6); `seal()` / `_emit_capsule` raise `ValueError` for any
other value. New in `capsule_emit.relations`: `REGISTERED_RELATIONS`, `LEGACY_RELATION_ALIASES`,
`registered_meaning()`.

- `seal_adjudication` writes `confirms` (it observes the compared half; the half's open state
  remains), not `adjudicates`. `adjudication.is_adjudication()` recognises an adjudication by its
  adjudication block, or by the legacy `adjudicates` on older records; `chain_segment` uses it.
  `adjudication.RELATION_ADJUDICATES` is now `"confirms"`; `LEGACY_RELATION_ADJUDICATES` is the old
  token.
- `relation=None` with a chain target writes `follows` (the library underneath used to fill in
  the unregistered `sequence`).
- The goose example: its escalation writes `supersedes`, its ordered tool calls `follows`.
- The `seal()` docstring no longer advertises `escalates` / `assesses`; a judge verdict uses
  `confirms`.
- Older records are still read: `sequence`, `resolves`, `escalates`, `adjudicates` and `assesses`
  are documented legacy aliases (`docs/chaining.md`).

### Changed — approvals write the registered `supersedes`, not `resolves`

`seal_approval` wrote `chain.relation = "resolves"`, which is not a registered relation value.
It now writes `supersedes`, the registered terminal relation: an approval or a denial closes the
blocked capsule's open state (every path through `seal_approval` does, so none uses `confirms`).
**Old records still close pending items:** `list_pending` reads `resolves` as a deployed legacy
alias of `supersedes` (`approval.LEGACY_RESOLVES`, `approval.RESOLVING_RELATIONS`); nothing
writes it any more. Documented in `docs/chaining.md`.

### Changed — `checkpointed-local-log` capped below 0.5

The dependency is now `checkpointed-local-log>=0.4.1,<0.5`. cll 0.5 drops its default witness and
built-in witness key (a breaking change capsule-emit adopts in its own release), so a cll release
can no longer change this package's behaviour under it.

### Changed — BREAKING: no default witness, anchor or verify surface

The library no longer sends anything to, or builds links for, a service its caller did not name.

- **Witnessing has no default witness.** With witnessing on and no `witness_url=` /
  `CAPSULE_WITNESS_URL`, no checkpoint leaves the process: a one-time notice says no witness is
  configured and how to name one, `witness_outcome` is `"local_sealed"`, and `push()` returns
  `None`. Before, an unconfigured `seal()` posted checkpoints to
  `https://witness.agentactioncapsule.org`. To keep that, set
  `CAPSULE_WITNESS_URL=https://witness.agentactioncapsule.org` (a public witness, like any other).
- `require_witness=True` with no witness configured raises `WitnessRequiredError`.
- `witness.resolved_witness_urls()` returns `[]` when none is configured (it returned the default).
- `capsule_emit.checkpoint` no longer re-exports `DEFAULT_TS_URL`.
- **The legacy anchor channel has no default endpoint.** An opted-in anchor (`anchor=True` /
  `CAPSULE_ANCHOR=legacy-on`) with no `anchor_url=` / `AAC_ANCHOR_URL` sends nothing
  (`anchor_status` `"skipped"`), where the library underneath would have chosen its own.
- **Verification trusts no built-in witness key.** A witness receipt verifies only under a key the
  caller supplies (`ts_pubkey_pem=`, a `trust_anchor`, or a witness directory the caller names,
  such as the public `witnesses.json`); with none it reads `UNVERIFIED`. Before, a receipt from
  `https://witness.agentactioncapsule.org` was checked under a key built into the library.
  Applies to `witness.verify_witness_stamp_tristate_keyed`, the new `witness.stamp_verdict`,
  `CheckpointWitnessState.grade()`, chain-segment verification and `status`.
  `status.compute_status()` takes `trust_anchor=` / `witness_directory=` (reported as
  `grade_keys`), and `capsule-emit status` takes `--witness-directory`; with no keys the latest
  checkpoint grades self-attested and says its receipts were not checked. `bundle.verify_bundle`
  and `disclose.verify_disclosure` judge a stamp that cll's log check would verify under its own
  built-in key as having no key: `UNVERIFIED` unless `trust_anchor` names it.
- `capsule_emit.checkpoint` no longer re-exports `DEFAULT_TS_PUBLIC_KEY_PEM` or
  `DEFAULT_TS_PUBLIC_KEY_ID`.
- **Permalinks have no default verify surface.** `permalink.DEFAULT_BASE_URL` is removed;
  `build_url()` requires `base_url=`; `capsule-emit permalink` requires `--base-url`;
  `build_evidence_markdown()` and `capsule-emit evidence` require it unless the viewer link is off
  (`viewer_link=False` / `--no-viewer-link`). A public one is `https://verify.agentactioncapsule.org`.

### Added — `export`: a scoped evidence file for a third party

- `capsule-emit export LEDGER_DIR` writes an evidence file (`evidence-bundle/v2`) holding only
  the records in one scope: `--exchange ID`, `--peer NODE`, `--since/--until TIME`, `--record ID`,
  or `--all` (the whole ledger, only on purpose). With no scope it refuses.
- It reads a ledger directory as the Mesh-LLM capsule-emit-mesh plugin writes it
  (`capsules.jsonl`, with padding leaves, and `checkpoints.jsonl`), rebuilds the log, and checks it
  against the newest checkpoint whose signature verifies. The file carries that checkpoint in its
  portable COSE form (signed with the node's own key, `--signing-key`; never created) and one
  inclusion proof per record. A record the checkpoint does not cover yet is refused by name.
- The file says `completeness.selection: "producer-selected"`: each record's place in the log is
  proven, and nothing is claimed about the records between them.
- `verify --bundle` / `report` on such a file: where the installed agent-action-capsule verifier
  does not know producer-selected files (every release up to 0.6.0), the check says so
  ("Producer-selected file; this verifier cannot check its selection"), checks each record's
  inclusion proof against the signed checkpoint itself, and gives INCOMPLETE, never a false
  INVALID. A changed proof or root is still INVALID.

### Changed — BREAKING (default behaviour): a whole-ledger evidence file needs `--all`

- `permalink --ledger PATH --bundle-out FILE` on a ledger of more than one record now **exits 1**
  and writes nothing unless `--all` is given: that file is the node's whole history, across every
  counterparty. Scripts that relied on it pass `--all`, or switch to `capsule-emit export` for a
  scoped file. The URL-only `permalink --ledger` is unchanged.

### Changed — padding
- `read_ledger` no longer reads padding leaves (`record_type: "padding"`) as capsules.

### Changed — `witnesses.json` may publish an Ed25519 witness's key in `public_keys`

- An Ed25519 row's `key_ids` entry is the raw key. A `public_keys` entry used to have to
  hash to a key id, so an Ed25519 key could not be listed there. A `public_keys` entry now
  matches a key id either by its SHA-256 (as before) or, for an Ed25519 key, by its raw
  32 bytes. `row_public_keys_pem` returns the same key either way.
- The `witness.agentactioncapsule.org` row now lists its key in `public_keys`, the value its
  `GET /anchor/authority-pubkey` serves, checked against a receipt it issued.

### Changed — receipt grade `observed-only` (was `countersigned-observed`)

- The existence-and-time receipt grade is now named `observed-only`. A witness registers
  and timestamps a checkpoint; it does not countersign it. `witness.normalize_receipt_grade`
  reads a receipt's label, and a receipt issued before the rename that carries
  `countersigned-observed` still verifies and is reported as `observed-only`, its same
  meaning. `CheckpointWitnessState.receipt_grades()` and `witness_bindings.verify_witnesses()`
  report `observed-only` for both labels, and for a Rekor receipt or an unlabeled SCRAPI
  receipt. A caller that compared a reported grade to the string `"countersigned-observed"`
  should compare to `"observed-only"`.

### Changed — docs

- docs: cite the OTel mapping draft by name (draft-palanisamy-scitt-aac-otel-00)

### Changed — OTel processor: conformance with the OTel mapping profile

- `gen_ai.usage.cache_creation.input_tokens` is now admitted; the table listed
  `gen_ai.usage.cache_write.input_tokens`, which is not an attribute at the pinned
  `open-telemetry/semantic-conventions-genai@8c1b98a`.
- The six "clear-safe, conditional" semconv rows (`gen_ai.workflow.name`,
  `gen_ai.tool.call.id`, `gen_ai.data_source.id`, `gen_ai.memory.store.id`,
  `gen_ai.prompt.name`, `gen_ai.prompt.version`) are omitted unless named in the new
  `admit_conditional` parameter. They were previously carried clear unconditionally.
- `span_name` is carried only with `clear_trace_context=True`; it is no longer replaced by
  its SHA-256 by default, because the profile defines no digest form for it.
- All-zero trace and span IDs are rejected as W3C-invalid.

### Changed — evidence-request refusal reasons aligned to `draft-mih-agent-evidence-request-00`

- `evidence_request.answer()`'s "I hold nothing for this subject" refusal now emits
  `reason="no_such_subject"` (the token `draft-mih-agent-evidence-request-00`, an
  Internet-Draft -00, establishes in its IANA-style registry), not `no_such_record`.
  This repo had modeled that case as the draft's *recorded absence* outcome, which is
  wrong on two counts: `recorded_absence` is not a registry token at all — it is one of
  the draft's three top-level interaction outcomes (artifact, refusal, absence) — and it
  names the *requester's own* record that no answer arrived by a deadline, never
  something a synchronous, always-signed responder like this one produces.
  `REASON_NO_SUCH_RECORD` stays importable for one release as a deprecated alias name;
  `LEGACY_REFUSAL_REASON_ALIASES` / `normalize_refusal_reason()` let a caller that reads a
  peer's refusal keep recognizing the old spelling during a mixed-version rollout.
- Added refusal reason `derivation_unsupported`: a request naming any `derivation` is now
  refused with this reason rather than silently answered as a plain bundle — this responder
  supports no derivation itself (a caller that supports one, e.g. capsule-emit-mesh's
  `served_summary/1`, intercepts before calling `answer()`).
- `request_malformed` and `coverage_unsatisfiable` were already the draft's spellings;
  unchanged. `coverage_unsatisfiable` groups with `no_such_subject` as "evidence not
  found, or not yet committed" per the draft's own status-mapping table — it is not a
  policy-withheld reason like `derivation_unsupported`, and this repo's docs and
  docstrings previously miscategorized it as one.

### Fixed: the first-use witness notice says witnessing, not countersigning

- The notice printed before the first checkpoint goes out said the checkpoint is POSTed "for
  independent countersigning". Posting a checkpoint to a witness is witnessing, and countersigning
  is a different rung of the ladder. The notice now says "for independent witnessing".

### Added: `verify --bundle` and `report` check witness receipts

- An evidence file's checkpoint can carry witness receipts (`checkpoint.witnesses`). They are now
  checked against the **signed** checkpoint, under the keys of a witness directory the verifier
  supplies: `--witness-directory WITNESSES.json` (the `witnesses.json` format). No witness is
  trusted by default: without a directory, no receipt is checked.
- The result is `witnesses` (`check_evidence_file(...).witness`, and `witnesses` in `--json`), with
  one entry per receipt:
  - `pass`: a receipt verifies under a known key;
  - `withheld`: the file carries none, no directory was given, the directory has no row or no key
    for its witness, or the checkpoint itself did not verify;
  - `fail`: a receipt does not verify, or is malformed.
- The bundle draft defines no witness member, so only a failing receipt changes the verdict (to
  INVALID). A file without receipts gets the verdict it got before. The report's "Witness receipts"
  line says which witness each receipt is from and whether it verified.

### Changed: the `checkpointed-local-log` floor is now `>=0.4.1`

From 0.4.1, `LedgerStore.scan` compares a record's time with the bounds as instants, not as
strings. Before it, `report --period` and other period scans dropped a whole-second record
stamped in the period's last second (`…23:59:59Z` sorts after `…23:59:59.999999Z` as a string).

### Added — `capsule_emit.settlement`: payer and payee each record the same payment

- A reference producer and verifier for "Two-Party Settlement Records for Agent Payments",
  [draft-mih-agent-settlement-records-00](https://datatracker.ietf.org/doc/draft-mih-agent-settlement-records/).
  The payer and the payee seal their own legs, in their own logs, under their own keys; nobody
  signs the other side's claim.
- A leg is an ordinary Capsule with a top-level `settlement` member (`version` `"0"`): `terms`,
  `payer_observed` (`amount` + `routing_fee`), `payee_observed` (`received` + `receive_fee`) and
  `delivered` (`delivery.direction` `sent`/`received` + `content_digest`, required unless a
  `carrier` is given). Every leg but the terms names the terms leg's `capsule_id` in
  `terms_ref`. `build_leg()` validates a leg, `seal_leg()` seals it, `wrap()` carries an existing
  signed object by digest over its exact octets (never re-signed), and `counterparty_reference()`
  cites the other side's leg as `counterparty_half`. `_emit_capsule()` gains `payload_members` for
  a profile's own top-level member.
- `verify_settlements(capsules, key_policy=None, wrapped_objects=None)` derives the draft's states
  offline: payment `terms_only` / `payer_stated` / `payee_stated` / `agreed` / `mismatch` /
  `unjoined` and delivery `none` / `stated` / `matched` / `mismatch`, with the draft's failure and
  finding codes. Amounts reconcile as `amount == received + receive_fee`, exactly, never by direct
  equality; an absent `receive_fee` is read as zero only for x402 `exact` (established from the
  wrapped offer or payment payload) and otherwise leaves the pair `unjoined` (`fee_unstated`).
  Lightning `BTC` and on-chain bitcoin are different assets.
- A record is identified by its `capsule_id` and its authenticated key, so a copy of a genuine
  leg signed by another key never stands in for it or excludes it, and a `supersedes` link counts
  only when it is signed by the superseded record's own key (otherwise it is ignored and reported).
  A pair whose two observed legs share a key is never `agreed`: no state of the draft applies, so its
  `payment_state` is `null`, and `sealer_conflation` is listed as a failure and a diagnostic.
- Whether each key belongs to its party is reported separately from the payment state, as the
  draft asks: `key_policy_applied` (without a `key_policy`, `agreed` means two distinct keys agree)
  and `keys`. With a policy, a record under a key it does not accept for the role is refused and
  takes no part; several accepted keys per role (rotation) are fine. What the draft does not make
  a state goes in `diagnostics`: `several_keys_for_role`, `delivery_sealed_under_one_key`,
  `supersedes_ignored`, `sealer_conflation`.
- The draft's 19 conformance vectors run in CI from `test-vectors/settlement-records/`:
  `cases.json` and `registry.json` copied byte for byte from agent-action-capsule at `565d1f0`,
  with that repository's BSD-3 `LICENSE` and a README added; the upstream README, manifest and
  checksum file were not copied, and `SHA256SUMS` here is ours, over the three copied files.

### Fixed — time bounds compare instants, not strings

`holds.aggregate.active_exposure_minor(..., as_of=...)` compared `timestamp <= as_of` as strings.
With whole-second record times (`…23:59:59Z`) next to microsecond ones and bounds
(`…23:59:59.999999Z`), string order is wrong at the last second (`Z` sorts after `.`), so a record
stamped in that second dropped out. It now compares parsed instants (any fraction length, `Z` or an
offset); a record whose time does not parse doesn't count, and an unreadable `as_of` is refused.
`period.py`'s comment no longer says bounds must string-match one format. Its bounds stay the period's
first and last microsecond, which are right when compared as instants, the comparison the ledger
store makes from checkpointed-local-log 0.4.1 on (the floor is now `>=0.4.1`). Boundary tests in
`tests/test_time_bounds.py`.

### Fixed — committed record times are whole seconds with no fraction too

A disclosure record's `timestamp`, a signed refusal's `issued_at` and a hold action's `timestamp`
now use the same whole-second UTC form as checkpoint times (`2026-10-01T23:04:00Z`), not
`isoformat()` microseconds. A test holds all three to the TypeScript CLL verifier's timestamp rule.
The ledger lock file's `acquired_at` is local state and keeps full precision.

### Fixed — checkpoint times are whole seconds with no fraction

The witness path's checkpoints took the checkpoint library's default time, `isoformat()` with
microseconds. A COSE checkpoint's `issued_at` is that time, and the TypeScript CLL verifier holds
RFC 3339 times to one normalized form (no trailing-zero fraction), so it refused about one checkpoint
in ten (any whose microseconds end in 0). Checkpoints now commit to whole-second UTC with no
fraction (`2026-10-01T23:04:00Z`). A test holds a freshly cut checkpoint's time, both the JSON copy
and the signed `issued_at`, to that verifier's rule.

### Added — `capsule-emit verify --bundle` and `capsule-emit report`: check an evidence file offline

- `capsule-emit verify --bundle FILE.json [--require-signature] [--json]` checks an evidence file
  (an AAC Evidence Bundle, `evidence-bundle/v2`, draft-mih-zhang-agent-disclosure-bundle-00) from
  the file alone: every record's `capsule_id`, every record's producer signature, citation closure
  to the declared depth, the signed checkpoint, interval coverage under the checkpoint's range
  root, and each record's inclusion proof. It composes `agent_action_capsule.bundle.verify_bundle`
  with the producer-signature check that verifier leaves to the substrate.
- The checkpoint is read only from its signed COSE form (`checkpoint.cose`): log, size, root, key
  and time come from the verified statement, and a JSON copy that differs from it fails the file.
  A file with no checkpoint signature is never a plain VALID: its coverage and membership claims
  are "not shown", since anyone can rebuild a log over a chosen subset of records.
- Verdicts: `VALID` (exit 0) when everything is proven; `INCOMPLETE` (exit 2) when nothing failed
  but something the file claims is not shown (no signed checkpoint, declared-missing citations,
  unsigned records); `INVALID` (exit 1). It states, without gating, whether the signed
  checkpoint's key signed every record. Proof checks need `checkpointed-local-log>=0.4.0`.
- `capsule-emit report FILE.json [-o OUT.html]` renders one readable page from the same check:
  the verdict, each check in a plain sentence, the records, and what the file does not show (the
  text, records outside its log range, citations it declares missing). No script and no network:
  the page is self-contained. Library: `capsule_emit.evidence_file.check_evidence_file`,
  `capsule_emit.evidence_report.render_report_html`.
- `test-vectors/evidence-file/`: two evidence files an independent producer saved on a live two-node
  run (a padded log, the range bound to the checkpoint by a consistency proof), checked by
  `tests/test_evidence_file_vectors.py` against today's bundle verifier and one that accepts
  consistency-bound ranges.
- The `checkpointed-local-log` floor is now `>=0.4.0`, which `verify --bundle` needs for the range and
  inclusion proof checks.

### Added — OTel processor v0: digest-only `org.agentactioncapsule.otel` correlation (`capsule_emit.otel`)

- `capsule_emit.otel.CapsuleOTelSpanExporter` — an OpenTelemetry Python SDK `SpanExporter`
  (`pip install "capsule-emit[otel]"`) that classifies every span observation/effect via the
  taxonomy above (`classify_span_signal_1`, the OTel-span reference implementation
  `docs/whats-consequential.md` already documented but had no code for), and seals `effect`
  spans as digest-only `org.agentactioncapsule.otel` correlation blocks per
  draft-palanisamy-scitt-aac-otel-00 — allow-list default-deny, trace/span identifiers digested
  by default (`clear_trace_context=True` opts in per the draft's own privacy-assessment
  requirement) — including the span name everywhere it could otherwise leave the process
  (`otel_block["span_name"]` AND the sealed capsule's own `action_id`/`effect.type`, gated by
  the same flag), never-enters content (prompt/completion, tool args/results, session/end-user
  identifiers) never read at all. See `docs/extensions/otel-correlation.md`.
- The reverse-join span attribute (`aac.capsule_id`, provisional) is set reliably via
  `capsule_emit.otel.stamp_reverse_join(span, capsule_id)` for application code that seals
  inline before its own `span.end()`. `CapsuleOTelSpanExporter` itself does NOT attempt this
  attribute — an earlier version stamped `get_current_span()` as a "best-effort" fallback, but
  by export time that span is typically the parent, not the one being joined; a false join is
  worse than no join, so v0 does not attempt it.
- Outcome-context tagging (`ext.otel.outcome_context`, a sibling compute_attestation key, never
  nested inside the OTel block itself per the draft's unconditional "no baggage entries in this
  block" rule) reads real OpenTelemetry Baggage via `opentelemetry.baggage.get_all()` inside
  `export()`, tagging only caller-allow-listed keys (`outcome_context_baggage_keys` — empty by
  default, since no design note naming real keys exists yet; wiring the real keys in once they
  do is a one-line config change, not a code change).

### Fixed — the first checkpoint after a restart carries a consistency proof

- A fresh process chained its first checkpoint from nothing: `prev_size = 0`
  and no `consistency_proof`, for a log the witness already knew. A witness
  that requires a proof on every checkpoint after a log's first refuses that
  (or, in its warn mode, flags it), and the witness's continuity view never
  advanced past it. The witness state now resumes from the newest checkpoint
  stamp already in the ledger (same `log_id` only; a moved ledger is a new
  `log_id` and starts over).
- The witness backlog drain no longer stalls on a checkpoint the witness is
  already past on this ledger's own chain: a 409 naming a last-accepted
  checkpoint that is one of this ledger's stamps, at or beyond the pending one
  (cll >= 0.5 `WitnessContinuityRefused`), skips it and drains the rest.
  Otherwise (the witness is behind, or holds a checkpoint this ledger lacks)
  the drain stops and warns that a ledger whose local state was lost must
  start a new `log_id`.

### Fixed — permalinks use the evidence-bundle/v2 §9 codec; oversize ones fall back to a pointer

- `capsule-emit permalink` and `capsule_emit.permalink.build_url` encoded the
  fragment as padded standard base64 over `json.dumps` of a bare capsule or
  array. No conformant decoder reads that. The fragment is now an
  `evidence-bundle/v2` Bundle encoded with
  `agent_action_capsule.bundle.encode_fragment` (unpadded base64url over JCS),
  and the link opens the viewer's `/bundle` route. One capsule is a Bundle of
  one. A chain's `root` is its last capsule, and its closure depth covers every
  supplied record. A cited capsule that is not supplied is listed in
  `completeness.missing`.
- `--reveal` payloads go in the Bundle-level `disclosures` overlay. Capsules are
  no longer wrapped in `{capsule, disclosures}`.
- A permalink longer than 2 MiB (Chromium's URL cap) used to be printed anyway,
  and it did not open. Now the fragment carries the pointer
  `{"bundle_ref": {"digest", "root", "locations"}}` for the locations you pass
  with `--bundle-location URL`. `--bundle-out PATH` writes the Bundle to host.
  With no location, an oversize permalink exits 1 and prints no URL.
  `resolve_pointer` accepts a fetched Bundle only when its bundle digest and
  `root` equal the pointer's.
- New API: `build_bundle`, `pointer_fragment`, `resolve_pointer`,
  `MAX_INLINE_URL_BYTES`.
- `test-vectors/permalink-bundle/` pins the fragments. They were computed by
  agent-action-capsule's Go `bundle.EncodeFragment`.
- The `agent-action-capsule` floor is now 0.4.0, the first release with
  `agent_action_capsule.bundle`.

### Fixed — bilateral signed payloads are RFC 8785 JCS

- `capsule_emit.bilateral`'s `request_payload`, `action_payload` and
  `confirm_payload` now return the RFC 8785 JCS bytes of the phase object
  (`agent_action_capsule.canonical.jcs`). They used `json.dumps(sort_keys=True)`,
  which escapes every non-ASCII code point, so a payload with any non-ASCII value
  signed different bytes than another JCS implementation computes. ASCII-only
  payloads are byte-identical under both, so signatures over them still verify;
  a signature over a non-ASCII payload made before this change does not.
- The module no longer says the encoding is "TBD".
- `test-vectors/bilateral-payloads/` pins the bytes, computed by
  agent-action-capsule's Go `canonical.JCS`.

### Added — witness bindings (`cll`, `rekor`, `scrapi`) and a plurality policy

- A witness URL's scheme now names its binding: `https://` is the existing `cll` route,
  `rekor+https://` logs the checkpoint in a Sigstore Rekor instance as a `dsse` entry, and
  `scrapi+https://` registers it with a SCITT SCRAPI service. No new setting:
  `witness_url=` / `CAPSULE_WITNESS_URL` take mixed lists, and the backlog and retry machinery
  keys each binding separately.
- `capsule_emit.witness_bindings.verify_witnesses(..., directory=...)` verifies every receipt
  offline against keys read from the witness directory -- the same way for every row, with no
  built-in key for any service -- and applies a `WitnessPolicy(min_receipts, distinct_operators)`.
  It reports per-receipt verdicts and counts, never "trusted". A Rekor receipt is
  `countersigned-observed`, never `mmr-verified`.
- `witnesses.json` at the repository root is the witness directory (rows: `name`, `endpoint`,
  `key_ids`, `since`, optional `binding` and `public_keys`), alphabetical by name. It lists
  `rekor.sigstore.dev` and `witness.agentactioncapsule.org`. `capsule_emit.witness_directory`
  validates it (also published as `docs/schemas/witnesses.schema.json`), and `CONTRIBUTING.md` plus
  `.github/PULL_REQUEST_TEMPLATE/directory-row.md` describe adding a row.
- Rekor uses `dsse`, not `hashedrekord`, because Rekor verifies an Ed25519 `hashedrekord` as
  Ed25519ph over SHA-512 and a checkpoint key signs plain Ed25519.

### Changed — capsules now stamp spec_version -05 (draft -05 wire)

- `seal()`, `received()`, `log()` and the `holds/` lifecycle capsules stamp
  `spec_version: "draft-mih-scitt-agent-action-capsule-05"` (was -04). capsule-emit
  now passes it to `agent_action_capsule.emit()` explicitly
  (`capsule_emit.SPEC_VERSION`), so what it stamps no longer depends on which
  `agent-action-capsule` release is installed.
- Verification is unchanged in behaviour and now stated: -04 and -05 records both
  verify (`capsule_emit.ACCEPTED_SPEC_VERSIONS`), and an unrecognized
  `spec_version` is informational, never by itself a rejection. `spec_version`
  participates in `capsule_id` but selects no algorithm.
- Released vectors are untouched. `test-vectors/producer-envelope/valid-v05/` and
  `test-vectors/slot-composition/valid-v05/` add -05 twins beside the frozen -04
  cases; `SHA256SUMS` and `vectors.json` gain entries for the new files only.
- CI installs `agent-action-capsule` from source at main 439dc02 (the -05 wire;
  no PyPI release carries it yet). The `pyproject.toml` floor is unchanged.

### Added — `verify_witness_stamp_tristate_keyed`: the witness verdict now says which key it was reached under

- `capsule_emit.witness.verify_witness_stamp_tristate_keyed(checkpoint, witness, *, ts_pubkey_pem=None)`
  returns a frozen `StampVerification(verdict, errors, key_pem)`. `key_pem` is the caller's pin,
  else the built-in `DEFAULT_TS_PUBLIC_KEY_PEM` for a witness at `DEFAULT_TS_URL`, else `None`
  (an unpinned witness anywhere else, which is `UNVERIFIED` at best). The key is chosen once and
  passed to the tristate explicitly, so a `WITNESSED` verdict always means "verified under exactly
  `key_pem`".
- The receipt grade (`CheckpointWitnessState.receipt_grades()`) is read under that returned key.
  It no longer repeats the pin-else-default choice, so a later change to how the key is chosen
  cannot leave the grade read under a different key from the one the stamp was verified under.
  It still reads a grade only when the receipt verifies under that key.
- `verify_witness_stamp_tristate` is unchanged and still returns `(verdict, errors)`; for every
  stamp it gives the same verdict and errors as the keyed function.

### Docs — the witness claims on the adapter pages now match what the witness does

- The 14 adapter pages said the checkpoint stream made a re-seal "detectable — by anyone, the key
  holder included". Nothing performs or documents that detection; what an accepted checkpoint gives
  is an outside reference to check the ledger against, and only as far as the witness is trusted
  to be independent of the key holder. The pages now say that.
- The cadence was stated as "every 100 entries or 900 seconds" from a thread "joined at interpreter
  exit". On 0.8.6 the age leg fires only at the next seal (no background timer), and the exit hook
  only waits for a checkpoint already in flight: a run that seals fewer than 100 records within
  900 seconds exits with no checkpoint at all (3 seals → 0 posts; 99 → 0; the 100th → 1). The pages
  now say so, and name the default witness (`witness.agentactioncapsule.org`) and
  `CAPSULE_WITNESS_URL`.
- Five demos that set `CAPSULE_WITNESS=off` commented `anchor_wait` as blocking for "the real
  (stubbed) confirmation"; the witness kill switch also turns the legacy anchor off, so nothing
  reaches the stub. The comment now says the setting is inert there.
- No code or example behavior changed; every page's code blocks are byte-identical.


### Added — Inspect `.eval` log sealing and the bilateral reconciliation fold

- `capsule_emit.adapters.inspect_ai` (extra `inspect-ai`) seals a finished `inspect_ai` `.eval`
  log: one record per model call and per tool call, digested from the harness's own
  request/response bytes and chained in the harness's event order, plus one per sample result.
  The docs say where the signing key lives so a sandboxed process cannot mint a record under the
  harness's `key_id`. `examples/inspect-sealed-log-demo/` walks through it (#177, #178).
- `capsule_emit.reconciliation` folds a requester half against a counterparty half into
  matched / requester_only / contradicted (never a percentage), with a found/not-found
  completeness sampler (#177).

### Added — per-receipt grades beside the derived client grade

- `CheckpointWitnessState.receipt_grades()` reports each effective witness receipt's own grade,
  kept separate from `grade()`'s derived `WITNESSED` / `SELF_ATTESTED`: witnessed means only that
  a receipt exists, never that consistency was checked (#179).

### Changed — examples, tests, docs and CI

- The verify and witness hostnames are canonical on `agentactioncapsule.org`, with a hostname
  lint in CI (#222, #254).
- `examples/a2a-ap2/boundary-seal`: the negative control is an id that can never be registered
  (not hex), and a check notices when a control changes (#284).
- Neutrality scanner: reads only regular files and does not follow symlinks, redacts terms on
  untrusted runs, scans every tracked file, with pinned actions (#233, #234).
- Tests: `verify_disclosure` trusts no built-in witness key (#272); the Evidence Request -00
  vectors are re-copied from agent-action-capsule `ced858f` (#261).
- Docs name every adapter, command, module family and the Rust crates (#278); value sets and
  rules are described directly, and internal planning labels, task tags and paths are removed
  (#235, #279, #280, #281, #282). `.gitignore` excludes env files (#283).

### Rust crates (versioned and released separately)

- The `rust/` crates (`capsule-emit`, `capsule-emit-evidence-request`) landed on this branch
  (#230 to #273, including settlement records #255 and the crates.io Trusted Publishing workflow
  #241). They ship under their own `crates/<name>-v*` tags and are not part of this Python
  release.

## 0.8.6 — 2026-09-23

### Removed — the `ledger-io` extra, which no consumer could ever install

- `pip install "capsule-emit[ledger-io]"` **failed for every consumer of every published wheel.**
  The extra declared `capsule-ledger>=0.0.1`; that package is not on PyPI and never will be — its
  repository was archived 2026-09-02. A published package cannot point an extra at a git URL, so
  the extra had to be removed rather than repaired.
- **CI never noticed because CI is not a consumer:** the test job installs `capsule-ledger` (and
  `capsule-anchor`) from git before running, so the suite has always been green against an
  environment nobody outside this repo can assemble. That is the same blind spot that let three
  demos ship broken (0.8.5) — one layer further down, in the wheel's own metadata.
- Exactly one function needed it. `ledger_io.local_payload_store()` now raises `ImportError` with
  the from-source install line instead of failing obscurely — previously a caller on a real ledger
  directory got a bare `ImportError` from deep inside, and on anything else a silent `None` that
  surfaced as `TypeError: 'NoneType' object does not support the context manager protocol`. Every
  other function in `capsule_emit.ledger_io` works without it and always did.
- **Guard added so this cannot recur:** `clean-room-install` now resolves **every declared extra
  against PyPI alone**, from the built wheel, with no source installs in the environment. Checked
  by hand first — 17 of 18 extras were fine; `ledger-io` was the only one.

### Fixed — the multi-anchor demo's preflight now covers both dependencies, not one

- #214 added a preflight so a reader missing `capsule-anchor` got the real reason instead of a
  start-up timeout. Testing the shipped 0.8.5 wheel showed it only covered one of the two: the
  demo imports `scitt_cose` at module load, which fires **before** the preflight can speak, so a
  reader missing that one still got a raw `ImportError` traceback. That import is now guarded and
  reported through the same one place, with the same install line. Found by running the demo as a
  consumer would after cutting 0.8.5, not before — the functional fixes shipped, this is the
  message.

## 0.8.5 — 2026-09-23

### Fixed — three shipped demos that could not run for anyone who installed the wheel

Found by box job 57, which ran the whole `examples/` tree against the **released 0.8.4 wheel** from
PyPI rather than a checkout: 24 of 28 example directories passed, and the failures were in demos
nobody had re-run since the code around them moved.

- **`multi-anchor-receipt-demo` could not work for any consumer, for two separate reasons.**
  (1) Its own install line said `pip install capsule-anchor`, and **capsule-anchor is not published
  on PyPI** (404) — so the service never started and the demo reported "one or both anchors did not
  start in time", sending the reader after a network problem they did not have. The demo now checks
  for the import up front and prints the real reason plus a from-source install line; the README
  says the same. (2) Even with it installed the demo still failed: `capsule-anchor` now **requires
  `CAPSULE_ANCHOR_PUBLIC_HOST`** (it becomes the `did:web` identity at `/.well-known/did.json`,
  added with its SSRF hardening) and the demo never set it. It now sets loopback, which is the
  honest value for two throwaway in-memory instances. Verified end to end: both anchors up, receipts
  verified, and the partial-reachability scenario reporting `ABSENT` as designed.
- **`amaury-receipt-pack` crashed with `FloatInDigestError`** — it sealed `47.50` as a raw float into
  a digest-bearing monetary field, the one thing every adapter page tells readers not to do. Now the
  decimal string `"47.50"`. The regenerated ledger verifies `4/4 VALID`.
- **`examples/agno-listener/README.md` was a 0-byte file.** Written, modelled on its siblings, with
  output captured from a real run and the async-hook nuance MCP tool calls need.

Noted, not fixed here: 13 other example directories have no README at all. A missing README does not
break a demo; an empty one reads as a broken artifact, which is why only that one was filled.

## 0.8.4

### Fixed — ADK: the long-running flag no longer outlives the call it flags (desk review of #203)

- `ADKCapsuleEmitter` kept five pieces of per-call state; `_lro_ids`, the set of ids a model-call
  event flagged via `long_running_tool_ids`, was the only one nothing ever removed from. It aged on
  its own FIFO clock, out of step with `_seen` and `_lro_pending`, and two failures followed. **(1)**
  A flagged id that aged out before its own placeholder arrived fell through to the plain seal:
  `verdict="executed"`, no `adk_long_running`/`adk_outcome` markers, and a declared effect riding at
  `status: "confirmed"` — a confirmed world-effect for a dispatch that had not happened — after which
  the real outcome was dropped as a `_seen` duplicate. That is the #199 failure reintroduced by the
  change that fixed it. **(2)** `_seal_pending`'s eviction discarded `_seen` but not `_lro_ids`, so
  under mixed callback+tap wiring (the callback path never writes `_lro_ids`) a late response
  re-entered `_seal_pending` and sealed a *second* `pending` record with no `tool_input` and no
  parent, re-opening a chain whose head was orphaned — the opposite of what the eviction log line,
  the docstring, the page and the changelog all promised.
- Now the flag is discarded the moment its placeholder seals, discarded alongside the dedup entry on
  eviction, and discarded when a chain closes on `final`; it is bounded by `max_pending` (the
  call-to-response window it actually spans) rather than by `max_long_running`. Also fixed in the
  same pass: `_seal_update` now refreshes FIFO recency, so an actively progressing chain no longer
  evicts ahead of an idle newer one; and the echoed-placeholder check accepts both shapes a stub can
  take, since ADK hands the callback a tool's return unchanged but normalizes a non-dict return to
  `{"result": value}` for the event stream (`_normalize_tool_result` vs `_as_callback_result`,
  google-adk 2.9.2) — previously a non-dict placeholder never matched its own echo and sealed a
  spurious extra `update`.
- Five regression tests, each verified to fail against the unfixed adapter. The pre-existing eviction
  test drove only the callback path, the one wiring where failure (2) cannot appear.
- Affects 0.8.3, which shipped the original change.

### Fixed — LiteLLM: the documented trust boundary was backwards (desk review of #202)

- The `_client_disconnected` docstring, `docs/adapters/litellm.md` and the #198 changelog entry all
  said the disconnect stamp is metadata litellm seeds from the request body, so "a caller holding a
  proxy key can set the flag itself". **On the proxy path that is false.** litellm carries
  `client_disconnected` in `_UNTRUSTED_METADATA_CONTROL_FIELDS` and pops every such key from
  caller-supplied `metadata` and `litellm_metadata` in `add_litellm_data_to_request`, before the call
  runs; the only writer is the proxy's own `_apply_client_disconnect_metadata`, gated on a real
  disconnect (verified against installed litellm 1.102.0). The caller-settable caveat is true only on
  the pure-SDK path, where there is no proxy in front to strip anything — which the paragraph never
  scoped itself to.
- Wrong in the safe direction: the shipped posture is stronger than the shipped claim. Still a
  security claim on a partner-facing page, now corrected in all three places. Prose only; no code,
  no test, no digest change. Affects 0.8.3.

### Fixed — Dapr Agents: the approval example seals a literal id, and seals before the resume (desk review of #204)

- `docs/adapters/dapr_agents.md`'s `deliver_decision` example passed `tool_call_id="call_abc123"` as
  a literal while the surrounding function never received one, so copying it seals that string into
  every approval record's digest-committed extension. The example now takes the gate object it
  already had and reads `tool_call_id`, `step_name` and `tool_arguments` off it.
- The same example sealed the record *before* `raise_approval_event`, the call that actually resumes
  the workflow. If that call fails, the sealed record claims a decision was delivered when it was
  not. Order reversed, with a sentence on why that failure direction is the honest one.
- The `dapr_agents` extension reference still showed the pre-#200 field set and said only
  "`approver_id` is also included". It now shows a HITL block carrying `approver_id`,
  `approval_request_id` and `tool_call_id`.
- Docs only. Affects 0.8.3.

### Added — LangGraph coverage, documented and tested

- `LangChainCapsuleListener` already seals every tool call a LangGraph
  `StateGraph`/`ToolNode` makes — `ToolNode` routes through the same
  `tool.invoke(call_args, config)` / `tool.ainvoke(call_args, config)` call
  shape (`langgraph-prebuilt` `tool_node.py:958,1105` at `prebuilt==1.1.0`)
  and the same chained LangChain callback manager as any other runnable, so
  no new hook or adapter code was needed. Tested against the released wheel
  (`capsule-emit==0.8.3`, `langgraph==1.2.12`, `langgraph-prebuilt==1.1.0`,
  `langchain-core==1.6.4`): a basic tool call, two tool calls in one turn
  (parallel `ToolNode`, correctly paired by `run_id`), and a raising tool
  (sealed as `planned → failed`). Documented in a new "LangGraph" section of
  `docs/adapters/langchain.md`, including what this does *not* see —
  `interrupt()` raised inside a tool reads as a tool error in the ledger, and
  resuming a rewound checkpoint re-executes the tool for real and seals a
  second, correctly independent record rather than a duplicate. New runnable
  example: `examples/langchain-listener/langgraph_demo.py`.

- Three regression tests guard the claims the new section makes, skipped where `langgraph` is not
  installed (as in CI): a parallel `ToolNode` turn seals both calls and pairs each to its own
  `planned` record by `run_id`; a raising tool seals `errored`/`failed`, chained; and an
  `interrupt()` inside a tool body seals exactly like a broken tool, with nothing in the record
  marking it as paused — the honesty limit the section states, now pinned by a test rather than by
  prose alone.

### Added — `ConnectorPort`: the adapter contract named explicitly (`capsule_emit.connector`)

- Fifteen framework adapters each classified observation-vs-effect (the
  two-signal rule) and captured events into a capsule, informally, in their
  own way. `capsule_emit.connector.ConnectorPort` is that contract as a
  `typing.Protocol` — `classify(event) -> observation | effect`,
  `capture(event) -> seal() | received()`, a declared `boundary_class`
  (`gateway` / `decorator` / `listener` / `engine`) — checkable with
  `isinstance(adapter, ConnectorPort)` rather than read off each adapter's
  source. `classify_signal_1()` implements Signal 1 mechanically off a new
  `ConnectorEvent`, fail-safe default `EFFECT` when no runtime signal is
  present.
- Two adapters conform today, to prove the contract without assuming it onto
  the other thirteen: `adapters.mcp.MCPCapsuleEmitter` (boundary-capture —
  wraps the call at the actual MCP tool boundary) and
  `adapters.langchain_listener.LangChainListenerCore` /
  `LangChainCapsuleListener` (listener — taps LangChain's own callback
  stream). Every other adapter's existing surface is unchanged.
- `docs/whats-consequential.md` extends the two-signal rule with an
  OpenTelemetry-span-derived reading of Signal 1, a formal definition of
  "effect" ("crosses a system boundary carrying a write"), and five worked
  examples.
- `ConnectorPort`, `ConnectorEvent`, `Classification`, `BoundaryClass`, and
  `classify_signal_1` are now exported at package top level
  (`from capsule_emit import ConnectorPort`), and the README adapter table
  notes which adapters conform today.

### Added — Dapr Agents: `record_approval_response`, the HITL record on the native approval flow (#200)

- `DaprAgentsCapsuleEmitter.record_hitl` was documented against a hand-rolled
  `ctx.wait_for_external_event()` gate and was not wired to Dapr Agents' idiomatic path —
  `Hooks(before_tool_call=...)` returning `RequireApproval`, an `ApprovalRequiredEvent`, and the
  human's answer delivered by `DurableAgent.raise_approval_event(instance_id,
  approval_request_id, approved, reason, approver_token)`. `record_approval_response` takes that
  call's own arguments (plus a caller-verified `approver_id` and optional `tool_call_id` /
  `tool_request`), seals the `decide` record (`executed` / `blocked`), and stamps
  `workflow_instance_id`, `approval_request_id`, `tool_call_id`, `approver_id` into the
  `dapr_agents` extension; `record_hitl` and `_dapr_ext` accept the two new correlation ids. The
  module's limitations (L1/L3) now state what the hook context and `ApprovalResponseEvent`
  actually carry (no workflow id, no verified approver; `approver_subject` is plugin-populated
  and `None` as built) and where the record therefore goes: next to `raise_approval_event`,
  never inside the hook. Found by the adapter-coverage recon on dapr-agents 1.0.6.

### Fixed — ADK: a `LongRunningFunctionTool`'s pending placeholder no longer seals as a completed call (#199)

- ADK fires `after_tool_callback` (and emits a function-response event) on whatever a tool returns
  first; for a `LongRunningFunctionTool` that is a pending stub, and progress updates plus the
  real result are injected later under the same `function_call_id`. The framework's
  `is_long_running` check runs *after* the callbacks (it skips the event build, not the callback)
  and the callback signature carries no pending flag — so `ADKCapsuleEmitter.after_tool_callback`
  sealed the stub with the default `verdict="executed"`, indistinguishable from a finished call,
  and the dedup set then dropped every later response as a duplicate id. Now: the placeholder
  seals as a dispatch (`adk_long_running: "true"`, `adk_outcome: "pending"`, digest-committed; a
  declared effect keeps its type with status forced to `dispatched`; an undeclared tool gets no
  effect block, as on the plain path), keyed on `tool.is_long_running` from the callback or the
  model-call event's `long_running_tool_ids` from the tap. Each later response on the event
  stream seals a further record chained to the previous one as `adk_outcome: "update"`; the new
  `long_running_final=` predicate names the terminal one (`adk_outcome: "final"`, chain closed) —
  the adapter never promotes a response to final or to a `confirmed` effect on its own. The
  placeholder echoed on the stream is recognised by canonical form and not sealed twice. Open
  long-running calls are bounded by the new `max_long_running` (default 1024, separate from
  `max_pending`); eviction drops the dedup entry too, so a late response seals as a plain
  unchained call rather than vanishing. Plain tools are unchanged. Found by the adapter-coverage
  recon on google-adk 2.9.1; the update/final split and the effect asymmetry were caught by the
  seance before merge.

### Fixed — LiteLLM: a stream the client abandoned no longer seals as a confirmed completion (#198)

- litellm bills a mid-stream client disconnect as a *success* event over a partial response
  (`metadata.client_disconnected = True`, error code 499; neither hook fires by name — the
  proxy's `_bill_partial_streamed_spend_on_disconnect` assembles the chunks that went out and
  dispatches success logging). `LiteLLMListenerCore.on_success_core` sealed that event exactly
  like a natural end-of-stream: effect `confirmed`, indistinguishable from a full completion.
  It now reads the stamp (on `model_call_details.metadata` or `litellm_params.metadata`) and
  seals the outcome with effect status `dispatched`, stamping `client_disconnected: true` and
  `response_completeness: partial` into `compute_attestation` (digest-committed). Completed
  streams are unchanged. Behind the proxy the stamp is server-set only, and on the pure-SDK path a
  caller can understate its own call as partial but never overstate one — stated on the page. Found
  by the adapter-coverage recon on litellm 1.101.0.

### Fixed — vintage structural-rejection test tracks upstream's format-4-only verifier

- `tests/test_canonicalization_id_emitter.py::TestVintageRule::test_explicit_null_is_the_signed_vintage_shape`
  asserted `verify_store_signed` rejects an explicit-null vintage (`format_version "2"`) record with
  `canonicalization_profile_mismatch` — the code upstream `agent_action_capsule` used to raise when a
  format-2 record declared `canonicalization_id` at all. Upstream's reference verifier is now
  format-4-only (`Capsule.__post_init__`/`compute_capsule_id` reject any `format_version` other than
  `"4"` outright, before the canonicalization-profile check is ever reached; format-2 verification
  moved to the frozen `legacy-verify/v0.1.0` release). The test now asserts `unsupported_format_version`
  and adds a companion assertion that an absent-field vintage record (no `canonicalization_id` key at
  all, not just an explicit null) is rejected identically — this check is format-version-driven, not
  value-driven. No production code changed; `capsule-emit`'s own producers already build only
  `format_version "4"` (confirmed: the one non-`emit()` producer path,
  `capsule_emit/holds/capsules.py`, is migrated separately).
### Fixed — hold-lifecycle capsules now build at `format_version` `"4"`

- `capsule_emit/holds/capsules.py` hardcoded `format_version="2"` and never declared
  `canonicalization_id`, following the pre-reversal vintage profile. `agent_action_capsule`'s
  strict producer path (`Capsule.__post_init__`, `compute_capsule_id`) has since made format-2
  verify-only — it now unconditionally rejects producing anything but `format_version="4"` +
  `canonicalization_id="jcs"` — so every `HoldEngine.evaluate_and_reserve()`/release/expire/
  reconcile call raised `InvariantError: unsupported format_version '2'; expected '4' (§5.1)`.
  `hold.reserve`/`hold.release`/`hold.expire`/`hold.reconcile`/refusal capsules now build via
  `agent_action_capsule.Capsule` with `format_version="4"`, `spec_version=
  "draft-mih-scitt-agent-action-capsule-04"`, and `canonicalization_id="jcs"` (reusing
  `capsule_emit.numbers.CANONICALIZATION_ID`, the same constant the core `emit()` path pins to),
  matching every other capsule this library produces. `capsule_id` for hold capsules changes as
  a result; this is a wire-format fix, not a new digest scheme — old format-2 ledger records
  remain verify-only and unaffected. No test fixtures existed on disk for this path; the builder
  itself was the "fixture."

### Added — `capsule-emit verify --require-signature` (#185)

- `verify_store_signed(records, *, require_signature=False)` gains the keyword: when true, a
  record that carries no producer envelope (`producer_signature_unclaimed`) is a failing
  finding — INVALID, exit 1 — for ledgers whose producer always signs. Default unchanged.

### Changed — `verify` names unsigned records (#185)

- After the `N/M VALID` tally, `capsule-emit verify` prints one line when any record carries
  no producer signature: `N record(s) carry no producer signature (producer_signature_unclaimed)`.
  Fully signed ledgers print exactly what they did before.

### Fixed — companion MCP server on mcp 2.x (#184)

- `capsule_emit/server.py` imports `MCPServer` on mcp >= 2 (renamed from `FastMCP`) and
  `FastMCP` below; the constructor call already passed `instructions` by keyword, so nothing
  else changes. A stdio smoke test drives `python -m capsule_emit.server` with the SDK's own
  client under whichever mcp major is installed.

### Changed — example demos verify with the composed check (#185 follow-up)

- Every `examples/*/demo.py` now verifies through `capsule_emit.signing.verify_store_signed`
  and prints a tristate per record — `VALID` / `INVALID` / `UNSIGNED(warning)` — instead of the
  payload verifier's boolean. Records built with `agent_action_capsule.emit()` directly (two
  interop demos) now show `UNSIGNED` instead of an indistinguishable `PASS`. Chained capsules are
  verified against the full ledger, never a one-element list (a singleton store produced a false
  `chain_parent_missing` on three demos during the change).

## 0.8.2

### Fixed — agentgateway adapter: a refused `tools/call` left no record and shifted every later pairing by one

**What changed.** The `ExtMcp` servicer sealed one capsule per `tools/call`, at
`CheckResponse`, by popping a FIFO of `CheckRequest` params. agentgateway runs guardrail
processors in order and the first `Reject` short-circuits the request phase — the response
phase never runs for that call — so a call refused by a processor listed *after*
capsule-emit produced no capsule, its FIFO entry went stale, and the next response was
sealed under the refused call's arguments: a verifying, false record, and every later
record in the session off by one. Reproduced against agentgateway v1.5.0.

The adapter now seals a **planned** capsule at `CheckRequest` and an **outcome** capsule
at `CheckResponse` chained to it (`effect.status="confirmed"`, or `verdict="errored"` /
`effect.status="failed"` for a JSON-RPC error or `isError: true` result — previously every
result sealed as `executed`). A call with no response leaves its planned capsule as the
record. Pairing is asserted only when unambiguous: stale plans expire after
`CAPSULE_AG_PENDING_TTL` seconds (default 120); with more than one plan pending the outcome
is sealed unchained with `compute_attestation["ext.agentgateway.pairing"]` naming the
candidate planned ids, never a guess. `McpRequest.service_names` is sealed as
`ext.agentgateway.backends` so records join the gateway's access log. `serve()` /
`CapsuleEmitServicer` gain `pending_ttl=`.

**Migration.** Consumers counting one record per call now see two (`effect.status`
`planned` then `confirmed`/`failed`); the outcome record carries both digests and the
authority block from both hooks, the planned record the request-phase block only.

See `tests/test_agentgateway.py`, `docs/adapters/agentgateway.md` (pairing design note +
the executed refused-call run).

### Deprecated — `EmitResult.anchored` / `.anchor_status`

**What changed.** `EmitResult.anchored` / `.anchor_status` report only the legacy,
non-default anchor channel and are kept for backward compatibility — new code should use
`witness_outcome`, the channel actually on by default since 0.5.0. Both fields are now
explicitly marked deprecated in the class docstring. `repr(EmitResult(...))` no longer
shows `anchored=`/`anchor_status=` on the default (non-legacy) path, where
`anchor_status` is always `"skipped"` and the fields were vestigial — it renders the
frozen `EmitResult(capsule_id=...) #logged @ leaf N` shape (item 9, PR #87) with nothing
stale beside it. When the legacy channel is actually engaged (`anchor_status !=
"skipped"`), the repr still surfaces both fields, since they're meaningful there. The
fields themselves are unchanged and still populated on every `EmitResult`.

See `tests/test_logged_leaf_repr.py`.

### Changed — dependencies

- `[llamaindex]` extra pins `llama-index-workflows>=2.14,<2.24`. 2.24.0 (2026-09-16)
  makes `FunctionAgent.run()` raise `TypeError: unhashable type: 'FunctionAgent'` before
  any tool runs, with or without the listener installed; 2.23.x is clean. #182 tracks
  lifting the pin.

### Changed — docs

- `docs/adapters/{agno,adk,strands,llamaindex}.md` now open with what the record is for
  (log vs. record, three claims, a 10-minute proof, network behavior, what it does not do)
  and carry the previous material under Reference; each proof re-run on the released 0.8.1
  wheel. New hermetic `examples/adk-capsule/demo.py`.
- `docs/adapters/{openai-agents,msft-agent-framework,litellm,mcp,goose,hermes,dapr_agents}.md`
  converted the same way; hermes and dapr_agents carry inline proofs the docs gate executes.
- All thirteen adapter pages state what `capsule-emit verify` establishes, verified on the
  released wheel: the payload verifier plus every producer signature present
  (`verify_store_signed`, since 0.6.0); a record with no envelope prints VALID (#185); the
  checkpoint comparison against the transparency service is the one check outside it. The
  signature and key id sit outside the digest, so the signature proves the key named in the
  record signed that id and nothing more until the key is pinned out of band; the default
  witness cadence and the unwitnessed tail are stated.
- `docs/adapters/hermes.md`: the Notes said `after_tool` seals no effect block by default; it
  seals `dispatched`. Corrected.
- `docs/adapters/goose.md` and `examples/goose-capsule/server.py` use mcp 2.x `MCPServer`
  (FastMCP on mcp < 2); the companion server needs `mcp<2` until #184 ports it.
- `examples/{litellm-listener,mcp-capsule,goose-capsule}/demo.py` set `CAPSULE_WITNESS=off`
  themselves, as the agno/strands demos do.

## 0.8.1

### Added — `seal(..., references=...)`: draft-04 §5.5.5 cross-record citations (#166)

`seal()` now accepts `references=` (a tuple of `agent-action-capsule` `ReferenceEntry`
citations) and threads them to AAC **before** `capsule_id` calculation, signing, and
persistence — so references are committed to the content address, not bolted on after.
Slot composition rules: `seal(payload, references=...)` cites on the single payload capsule;
`seal(who(...), did(...), references=...)` cites on the **composition capsule only** (member
capsules never receive `references[]`). A `"references"` key *inside* the payload dict stays
inside the payload digest and is never promoted to a top-level Capsule `references[]` — only an
explicit `references=` kwarg does (guarded by tests). The AAC dependency floor is raised to
`>=0.3.0` (the version that carries `references[]`).

### Added — `ledger_io.py`: capsule-ledger's read/verify seam homed here (#160)

The read/verify seam previously living in capsule-ledger now has its home in capsule-emit, so a
consumer reads and verifies a ledger through one library.

### Added — `examples/a2a-task-evidence` + adapter docs

A running a2a-task-evidence reference example, plus Strands and LlamaIndex adapter doc pages.

### Fixed — `status` renders witness identity neutrally

`status` now renders a witness by its host and self-declared operator, never by our brand — the
neutral-surface discipline (a witness is one row in an alphabetical directory).

## 0.8.0

### Added — `strict-tier KAT class`: dup keys, -0, leading zero (#157)

The strict verification tier previously only caught float tokens (a post-parse float-value
scan), missing duplicate object keys and the negative-zero integer token — `json.loads`
silently collapses both before the verifier ever sees them. Rewritten to inspect raw JSON
tokens directly via `json.loads`'s `parse_int`/`parse_float`/`object_pairs_hook`, closing the
gap so the tier implements the full four-item KAT class: float token form, duplicate keys,
negative zero, and leading-zero integers.

### Added — `ledger.py` learns the `cll.ledger.store.LedgerStore` layout

`read_ledger`/`read_ledger_entries` (and therefore `view`/`view_chains`/
`show`, and every internal caller — `evidence_request.answer`,
`signing.resolve_signer`) now accept a directory holding a
`cll.ledger.store.LedgerStore` (`manifest.json` present — see the new
`is_ledger_store()`) in addition to this repo's own flat JSONL file. A
consumer that has adopted `cll.ledger.store.LedgerStore` as its own capsule
backend (capsule-emit-mesh is the first)
can now point `ledger show`/the library functions straight at its ledger
directory, without capsule-emit needing any consumer-specific wiring.

Reads a store segment-by-segment via `cll.ledger.store`/`cll.ledger.
segments` directly (never `LedgerStore.scan()`, which raises
`SegmentUnmounted` for the whole call the instant any segment anywhere in
the log is archived) — an unmounted segment is reported as one synthesized
`kind="archived_segment"` entry (`ARCHIVED_SEGMENT_KIND`, carrying
`segment`/`first_seq`/`last_seq`/`record_count`/`checkpoint_root`/
`mmr_size`/`note="archived -- mount to view"`) in `read_ledger_entries`'s
raw stream, filtered out of `read_ledger`'s capsule-only view the same way
the other bookkeeping kinds already are — never a crash, never silently
dropped. `show()` reports a labeled "archived -- mount to view" hint
instead of a flat "not found" when the missing capsule might be behind an
unmounted segment.

Floor bumped to `checkpointed-local-log>=0.2.0` (segment rotation/archival
— `LedgerStore.rotate_at_checkpoint`, `list_segments`/`mount_segment`/
`unmount_segment`, `SegmentManifest` — shipped there). Purely additive: a
flat-file ledger (this repo's own default `seal()`/`push()` convention) is
completely unaffected.

### Added — `correlation` evidence-request subject (#155)

`subject: {kind: "correlation", by: "nonce" | "exchange_id" | "counterparty", value}` on the
evidence-request door: resolves to every capsule in this ledger carrying `value` under `by`'s
correlator field. Answer is range-shaped (capped/paged like `range`); a value matching nothing
is a signed `no_such_record` refusal, never an empty artifact.

### Fixed — three-state entry-authorship; `log()`, the unsigned append verb

`verify_bundle`/`verify_store_signed` collapsed "no producer signature" and "producer
signature fails" into the same INVALID verdict, so an honestly-unsigned entry read as forged.
`capsule_emit.signing.AuthorshipVerdict` (AUTHORED/UNCLAIMED/INVALID) is now the one shared
path both verifiers route through; UNCLAIMED is a non-fatal notice, INVALID still gates
fatal. `capsule_emit.surface.log()` is a new, honestly-named unsigned append verb (opaque
digest, full MMR/checkpoint/witness participation, never a signature/key_id) — there is no
`sign=` kwarg anywhere, so `seal(sign=False)` can never become reachable.

### Fixed — evidence-request `range` cap/paging; pull-only checkpoint writes

A `range` subject had no cap or paging, so a large ledger's selector was a one-request
memory/CPU amplifier. `answer()` now returns at most `MAX_PAGE_SIZE` bundles per `range`
request, carrying `next_page_token` when more remains. Also: a `min_freshness` request with a
deadline could force a node to write a checkpoint just because the requester asked;
`allow_forced_checkpoint` (default `False`) now gates that on the node's own opt-in as well.

### Added — fail-closed `require_witness` profile + anti-equivocation docs

`require_witness=True` on `_emit_capsule()` (and therefore `seal()`/`received()`) forces a
synchronous checkpoint and raises `capsule_emit.witness.WitnessRequiredError` unless a
configured witness actually confirms it — never a silent local-only capsule for a profile
that demanded one. Default behavior (`require_witness=False`) is unchanged.
`EmitResult.witness_outcome` reports which of four states applied. `docs/checkpoint.md` gains
a "Fail-closed" section and an anti-equivocation section on verifying with `bundle()`, not
`verify_input_digest()`.

### Added — `chain_segment` evidence-request subject, the cheap form of history

A third evidence-request subject kind, `{kind: "chain_segment", from_size, to_size}` (or `{last: N}`): the
checkpoint CHAIN itself — each signed checkpoint, its witness receipts, and one consistency
proof per link — plus per-checkpoint leaf counts by kind, and for adjudication leaves a
verdict/role split. No records, no inclusion proofs; O(checkpoints), not O(records), so a
stranger's history ask no longer costs one full bundle per record. `capsule_emit.chain_segment`
ships only the vocabulary this repo already owns (`stamp`, `adjudication`); a caller with its
own record taxonomy supplies its own `classify` callback. `verify_chain_segment()` is the
paired offline verifier — walks every link from the artifact alone, stops at the first broken
link.

## 0.7.0

### Changed — emit now depends on `cll` (checkpointed-local-log) (#139)

**Minor, not patch:** this release adds a new runtime dependency
(`checkpointed-local-log`), which changes downstream install graphs —
that is a MINOR bump by semver, not a patch. 0.6.x remains the pre-`cll`
line (patches only); 0.7.0 is the "emit now stands on `cll`" release.

**What changed.** `capsule_emit.checkpoint` (the MMR/COSE core) graduates
out of this repo into the `checkpointed-local-log` repo's `cll` package,
per the W3 one-neutral-library-per-spec decision — the log layer is
deliberately not capsule-specific, so it no longer lives under a
`capsule-*`-branded name. `capsule_emit/checkpoint/{core,cose_wire,emit,
index,store}.py` become true module aliases over `cll.checkpoint.*` (not
name-copying re-exports — several call sites and tests rely on real
identity, e.g. monkeypatching `DEFAULT_TS_URL`). `capsule_emit.bundle`
becomes a thin wrapper over `cll.checkpoint.bundle`'s genericized
record/range-level disclosure-bundle primitive, supplying this repo's own
JSONL-ledger reading and capsule-specific receipt-authenticity check.
`checkpointed-local-log>=0.1.0` (which pulls in `scitt-cose`/`cbor2`/
`agent-action-capsule` transitively) moves to `[project.dependencies]` — a
CORE dependency, not the old `checkpoint` extra (removed): the checkpoint
submodules import `cll.checkpoint.*` unconditionally at module scope, and
witnessing reaches that import from a plain `pip install capsule-emit`
since it's on by default, so every install needs `cll` present.

**Compatibility.** Every existing `capsule_emit.checkpoint.*` /
`capsule_emit.bundle.*` import path keeps working unchanged — this is a
dependency-graph and internal-layering change, not an API break. Full
test suite green against `cll`-as-dependency (1313 passed, 0 failed).

**Alias removal horizon: 0.8.** The `capsule_emit.checkpoint.{core,cose_wire,
emit,index,store}` compat aliases (the `sys.modules` true-alias shims over
`cll.checkpoint.*`) are slated for removal in capsule-emit 0.8 — each now
emits a `DeprecationWarning` on import pointing callers at the equivalent
`cll.checkpoint.*` import path directly. `capsule_emit.bundle` is unaffected
(it carries real capsule-specific logic, not a pure alias, and stays).

**Sequencing.** Held until `checkpointed-local-log` flips public (spec-only,
Sept 9 I-D critical path) and `cll` publishes to PyPI — see that repo's
held branch, same name (`w3-1-cll-extraction`).

## 0.6.1

### Fixed — float tool-arg canonicalization broke the capsule chain (capsule-emit#128, #135)

A tool argument typed `float` made the LangChain listener drop the planned capsule at the
digest layer (raw-float rejection), while the tool still ran — leaving a confirmed record
with `chain: null` and no ledger trace of why. `AgnoCapsuleListener` reproduced the same
failure on both its sync and async hooks.

- `capsule_emit.numbers.canonicalize_for_digest` walks a payload and renders every binary64
  float as its RFC 8785 §3.2.2.3 decimal string before digesting, reusing the existing
  `float_to_str` — one rule, one place.
- `adapters/_base.py`'s `emit_capsule()` applies it to `tool_input`/`tool_output`, covering
  LangChain, Agno, CrewAI, MCP, ADK, Hermes, Goose, and dapr at once. `seal()`/`received()`
  stay strict — a direct caller still owns its own data.
- No digest shift for float-free payloads — they pass through byte-identical, guarded by
  frozen vectors on pristine main (`test_adapter_digest_stability.py`). `1` and `1.0` still
  digest differently and deterministically; `1.0` and `"1"` digest identically.
- NaN/±Infinity still cannot be sealed; listeners warn-and-skip rather than raise, and the
  outcome record now carries `unchained_reason` so an orphaned tool call is legible from the
  ledger alone.

## 0.5.1

Launch-blocker fixes for fresh installs (capsule-emit#123 + a producer/verifier interop mismatch):

- **Pin `agent-action-capsule>=0.2.0`.** 0.5.0 allowed aac 0.1.0, which lacks `agent_action_capsule.media_types` — a fresh `pip install capsule-emit==0.5.0` crashed on the first `seal()` with `ModuleNotFoundError`. Source/editable installs masked it.
- **capsule_id interop.** With aac 0.2.0, capsules now `verify --store` cleanly. aac 0.2.0 fixes a `capsule_id` recompute that omitted the `signature`/`key_id` local-only envelope exclusion (Python + Go), which had made every capsule-emit 0.5.x capsule fail verification.
- **CI: clean-room install guard.** A new `clean-room-install` job builds the wheel and, in a fresh PyPI-only venv, runs `seal()` **and** `verify --store` end-to-end — the from-nothing path that was never actually tested. The main test matrix now installs aac from PyPI (via the pin), not from git source.

## 0.6.0

### Added — neutral fold/account core (`capsule_emit.account`) (#132)

**What changed.** A new public subpackage, `capsule_emit.account`, is the single neutral
implementation of the fold/account contract — definition-as-DATA plus its `definition_digest`,
the account object, and replay/verify. It exists so downstream consumers (a ledger's folds
layer, a mesh account capsule) re-import THIS module through the public interface instead of
re-forking the definition/digest/replay contracts; there must be no second `definition_digest`
implementation anywhere in the neutral stack.

- **Definition-as-data.** `AccountDefinition` / `parse_definition` model a fold definition as
  plain data with a stable `definition_digest`, plus a `Predicate` over a bounded op set
  (`BOUNDED_PREDICATE_OPS`) — no free-form code path.
- **Both derivation classes.** `DERIVATION_DETERMINISTIC` (replay recomputes the asserted result
  and byte-matches it) and `DERIVATION_MODEL_ASSISTED` (replay verifies the carried provenance
  rather than recomputing). `DERIVATION_CLASSES` is the closed set; `verify_account` /
  `VerificationResult` are idempotent on replay.
- **Account object.** `build_account` mints an `Account` of
  `{selection(kind, coverage), derivation(definition_digest | registry_token, class),
  asserted_result, provenance}`.
- **Fail-closed on unknown, at BOTH boundaries.** An unrecognized `selection_kind` or
  `derivation_class` is rejected at construction (`AccountConstructionError`) **and** again at
  verify (`AccountVerificationError` via `verify_account`) — never guessed, never defaulted.
  `AccountDefinitionError` covers a malformed definition.
- **Meter-not-price.** An account counts and asserts a result over a selected range or set; it
  carries no currency, rate, or price.

### Added — `chain_segment` selection kind (#133)

`SELECTION_CHAIN_SEGMENT` joins `SELECTION_RANGE` and `SELECTION_EXPLICIT_SET` in the closed
`SELECTION_KINDS` set — an additive third way to name the covered leaves of a fold (a contiguous
segment of a chain). Unknown selection kinds remain fail-closed at construction and verify.

### Added / Changed — slot-form composition; `compose()`/`carry()` removed

**What changed.** The v4 developer surface
ships complete: `who()`/`can()`/`did()`/`audit()` slot wrappers, passed into `seal()`, replace the
v3 `compose([...])` flat-bind verb; `push()` forces an immediate, synchronous checkpoint instead of
waiting on cadence.

- **Slot wrappers.** `seal(who(a), can(b), did(c), audit(d))` mints (or references) each member and
  produces ONE composition capsule citing them by CPB typed digest ref, annotated with a `slot` key
  — composition semantics, not a new protected claim; `#107`'s `capsule_id` construction is
  untouched. Single-payload `seal(payload)` is byte-for-byte unchanged. A slot wrapper's value is
  either a payload (minted fresh, under the slot name as its action) or an already-produced
  `Capsule` (referenced as-is — `can(received(...))` is byte-identical to calling `received(...)`
  standalone, the slot-composition acceptance case). Bare foreign bytes nested in a slot wrapper are refused,
  same as `seal()`'s own dispatch rule — never guessed.
- **`push()`.** New public verb: forces a checkpoint now, synchronously, sharing the per-ledger
  dispatch lock the cadence-triggered async path uses so the two never race. A no-op when
  witnessing is off or there is nothing new to checkpoint.
- **Clean break, no deprecation:** `compose()` and `carry()` are removed from `__all__` and the
  module namespace (there were no users yet). `compose()`'s flat-bind body survives as the private
  `_compose()` helper the slot-form calls; `carry()`'s body was already `received()`'s. Fixed the
  one adapter calling the public `seal()` verb in the old flat-kwargs shape
  (`adapters/agentgateway.py`) to call the internal primitive directly, like every other adapter.
- **Docs:** AGENTS.md/README.md/ADOPT.md canonical snippets now teach `seal()`, not the
  already-removed `emit()`; `AGENTS.md` shows the slot-form composition once. The OpenClaw skill's
  `seal_server.py` no longer re-enables the legacy per-record anchor channel by default
  (`anchor=(not _ANCHOR_OFF)` was a regression against the off-by-default anchor).

### Fixed — the verify surface authenticates cryptography, not just structure

**What changed.** An adversarial run against `origin/main`
found the offline read/verify surface authenticated almost nothing: the self-attested Ed25519
signature (`#80`) was minted on every capsule but never checked by a shipped verify path, `verify_bundle`
never content-authenticated the receipt it hands a stranger, and the `witnessed` grade was
presence-only (`len(witnesses) > 0`), so a hand-fabricated stamp laundered a self-attested checkpoint
to `witnessed` on every offline read path. Three fixes, landed together (they share one root — the
read path trusted structure over cryptography):

- **BLOCKER-1** — `capsule_emit.signing.verify_store_signed` composes `agent_action_capsule.verify_store`
  with `verify_capsule_signature`, so a key-less forgery (attacker-authored content, invented
  signature/key_id, `capsule_id` recomputed to match) reports INVALID naming the record. Wired into
  CLI `capsule-emit verify`, `ledger view`'s inline verify column, and `permalink`/`evidence`'s
  `check_capsules`.
- **HIGH-2** — `verify_bundle` now recomputes the receipt's own `capsule_id` from its content and
  checks its self-attested signature before reporting VALID — a bundle whose receipt body was
  tampered but `capsule_id` left alone is now caught.
- **HIGH-3** — `capsule_emit.checkpoint.verify_witness_stamp_offline` is a new primitive: a witness
  stamp must be bound to its checkpoint (`entry_hash` recomputed, not trusted) and decode as a
  structurally valid COSE Receipt before it counts. `CheckpointRecord.grade()` and `verify_bundle`
  both use it now — presence in `witnesses` alone no longer grades `witnessed`. Pass a pinned
  `ts_pubkey_pem` for the full identity-bound signature check on top of the structural one.

The three original attack scripts (`/tmp/atk/attack_forge_sig.py`, `attack6b.py`, `attack45.py`) are
reconstructed as permanent regression tests in `tests/test_verify_authenticates_nothing_regressions.py`.

### Fixed — fast-follow hardening on the verify surface

**What changed.** Manager review of the above batch found a residual gap and an honesty gap; both
close here, on the same `verify_bundle`/`grade()` surface:

- **Consistency-proof label (Decision 2).** `verify_bundle` already verified the MMR consistency
  proof bridging `prior_checkpoint` to the covering checkpoint; it now labels a pass for exactly what
  it proves — a notice reading `"history intact between checkpoints N and M"` (anti-**rewrite**) that
  never says or implies `"no fork"` / `"not equivocated"`. Anti-equivocation is the witness's and
  multi-witness config's job, never this offline check's. The first-checkpoint edge
  (`prev_size == 0`, no prior to check continuity against) gets its own honest notice too.
- **Sophisticated-forger closure.** `verify_witness_stamp_offline`'s default (no `ts_pubkey_pem`) tier
  graded `WITNESSED` on receipt *shape* alone — a forger with the public `scitt_cose.build_receipt`
  could mint a well-formed, checkpoint-bound receipt signed with a key of their own choosing and
  launder self-attested to witnessed, one sophistication level up from a garbage-bytes forgery. Fixed
  by pinning the known default witness's (`witness.agentactioncapsule.org`) Ed25519 public key
  (`DEFAULT_TS_PUBLIC_KEY_PEM`) in the default read path: a stamp whose `ts_url` matches the pinned
  default is now signature-verified for the full `WITNESSED` guarantee automatically; a stamp from any
  other TS, with no caller-supplied key, reports `"witness shape valid; TS identity unverified"` and
  grades `SELF_ATTESTED` rather than `WITNESSED`.
- **Doc note.** `CheckpointRecord.grade()`'s two rungs (self-attested/witnessed) are correct as
  shipped — `countersigned`, the ladder's third rung, is a receipt-level property from a
  counterparty/operator's countersign path, not a checkpoint-level fact, so it has no representation
  in `grade()`.

`disclose.verify_disclosure` was adjusted to only fold a bundle's fatal errors (not its non-fatal
notices) into its own result, so the new consistency/first-checkpoint notices don't flip an otherwise
valid disclosure to invalid.

### Added — stub witness + `CAPSULE_ENV=production` refusal

**What changed.** `CAPSULE_WITNESS=stub` previously had no dedicated behavior at all —
only `{"off","0","false","no"}` were recognized as off-values, so a stray `stub` would
have been treated as "on" and attempted a real network call. It is now a distinct
third mode (`capsule_emit.witness.witness_mode()`): the real checkpoint mechanics run —
MMR sync, checkpoint build, signature, stamp persistence — against a new in-process
stub (`capsule_emit.checkpoint.register_checkpoint_stub`), zero network, and the grade
never leaves `Grade.SELF_ATTESTED` no matter how many stub stamps accumulate
(`WitnessRecord.is_stub`, excluded from `CheckpointRecord.grade()`'s witnessed any-of).
`CAPSULE_ENV=production` together with a stub-armed witness now refuses to run —
`capsule_emit.witness.StubWitnessInProductionError`, raised synchronously at the top of
`seal()`/`carry()`/`compose()`, before the capsule is ever written. The scream
surfaces at the first stub-armed `seal()` (a distinct
first-use notice, never conflated with the real witnessing notice) and in `status`
(`"stub_witness": true`, a loud `⚠ STUB WITNESS` line, `witnessing_mode_now`).

**Marker alignment (2026-08-24).** The CLL I-D's "Stub Countersignatures" section
(draft-mih-scitt-checkpointed-local-log-00) now fixes the normative stub marker: a
stub countersignature's COSE protected header MUST carry `cll-stub` (label TBD1,
pending IANA assignment) with value `true`, listed in `crit`. `STUB_MARKER` is now
`"cll-stub"`, and `register_checkpoint_stub`'s placeholder JSON receipt uses that same
name/value plus a `crit`-shaped list naming it — forward-compatible with the real COSE
protected-header encoding once separate COSE-wire work lands the wire format itself
(capsule-emit's stub receipts are still JSON, not COSE_Sign1, today).

See `tests/test_stub_witness.py`, `tests/checkpoint/test_checkpoint_emit.py`, and
`docs/checkpoint.md`'s "Test & dev — the stub witness" section.

### Added — durable witness-outage retry, per-witness cursors, honest status lag

**What changed.** Witnessing is default-on, so outage handling is launch behavior:
a checkpoint that failed to register with a witness was already persisted
(self-attested — no drop), but nothing ever retried it, and `status` had no way
to know a later retry succeeded. New `capsule_emit.witness.retry_pending_witness_stamps`
drains each configured witness's backlog independently (a per-witness cursor,
oldest-pending-first, stopping at that witness's own first failure per call) —
the backlog itself is derived fresh from the ledger on every call
(`checkpoint_witness_backlog`/`checkpoint_witness_states`), not a separate
in-memory or side-file queue, so it survives a process restart intact and never
grows the process's own memory footprint. A late-arriving stamp can't rewrite an
already-persisted checkpoint entry, so it lands as its own small
`checkpoint_witness_backfill` ledger entry (new `ledger.WITNESS_BACKFILL_KIND`)
citing the original checkpoint's `entry_digest`. `_build_and_register` drains the
backlog automatically before handling each cycle's newly-due checkpoint, so
recovery happens on the next real `emit()`/`seal()` after a witness returns, with
no new background timer.

`status`'s `checkpoints_awaiting_stamp` now reads each checkpoint's EFFECTIVE
witness set (original registration + any backfill), not just its own
never-updated `witnesses` list — previously a checkpoint that got backfilled
after an outage would show "awaiting stamp" forever. New `witness_backlog` field
(and `capsule-emit status --witness-url URL`, repeatable) reports, per
currently-configured witness, how many checkpoints it specifically has not yet
confirmed — so a multi-witness deployment can see that one witness being down
never hid the others having already advanced.

See `tests/test_witness_outage_queue.py` and `docs/checkpoint.md`'s new "Witness
outage" section.

### Added — `received()`, standalone + nested-in-`seal()` carry dispatch

**What changed.** There was no `received()` verb — `git grep` for `received` across
the tree returned zero verb-usage hits, and `seal()` performed zero type-checking on
its payload, so raw/undeclared foreign bytes were silently digested with no refusal
and no error naming a fix. New `received(artifact_bytes, *, type, ...)`: the
standalone carry form (`effect = received(bytes, type="machine-mandate")` — same
mechanism as `carry()`, but the foreign artifact is recorded under its own declared
registered type instead of `carry()`'s generic `"foreign-artifact"` marker) and the
nested-in-`seal()` form (`seal(received(bytes, type=...))`, which `seal()` recognizes
by the resulting capsule's `carried_artifact` field and returns unchanged rather than
re-sealing — byte-identical to the standalone form, and it does not append twice).
`seal()` now refuses raw `bytes`/`bytearray` payloads outright, naming `received()` as
the fix — dispatch between "content I authored" and "bytes someone else signed" is
never guessed.

`carry()` is kept, unchanged, alongside `received()` in this release (decouples the
new-verb risk from a breaking removal); its deprecation is a later, separate change.

See `tests/test_seal_carry_compose.py` (dispatch-ambiguity refusal, standalone-carry,
and nested-in-wrapper cases) and `capsule_emit/surface.py`'s module docstring.

### Added — flock-based one-log-one-writer locking

**What changed.** No OS-level write coordination existed: `git grep` for
`flock|fcntl|filelock|LOCK_EX` across the tree returned zero results, and
`ledger.py`'s `_append_lock` (`threading.Lock`) only ever protected same-process
thread races — its own inline comment said so. Two OS *processes* writing to the
same ledger had no coordination beyond OS append-mode atomicity. `append_to_ledger`
now takes an OS-level `flock` (POSIX `fcntl`) on a sidecar `<ledger>.lock` file for
the duration of each append — mandatory, no opt-out. A second process that finds the
lock held fails immediately with `capsule_emit.ledger.LedgerLockedError`, naming the
holder (pid/host/timestamp read from the lock file); waiting is opt-in only
(`append_to_ledger(..., wait=True[, timeout=seconds])`), never silent, because a torn
log manufactures fork evidence.

This is an intentional behavior change: multi-process writers against one log
directory (previously undocumented and unsafe) now get a hard, named error instead
of a silent, lucky-or-not interleave.

See `tests/test_ledger_locking.py` (includes a real two-process test — prior
concurrency coverage was thread-level only) and `docs/concurrency.md`.

### Added — `disclose` CLI verb

**What changed.** There was no `disclose` verb — only `disclosure.py`'s narrow
single-capsule Disclosure Envelope builder, with no `--audience`, no range, no
completeness statement, and no self-sealing disclosure record. New
`capsule_emit.disclose` module + `capsule-emit disclose <path> <id|range> --audience
NAME [--payloads all|selected] [--reveal SELECTOR:FIELD=payload.json] [--suppress
FIELD]` CLI verb: `bundle()` plus selected payload content (built
per record via the existing `build_disclosure_envelope`), a **completeness
statement** (`"contiguous"` for a single id/`id1..id2` range, `"producer-selected"`
for an explicit `id1,id2,...` list — never overstated), an **audience-suppression
profile** (`--suppress`, recorded rather than silently dropped), and its own
**self-sealing disclosure record** — signed with the same producer `Signer` `seal()`
uses, appended to the same ledger as a new `kind` (`capsule_emit.ledger
.DISCLOSURE_RECORD_KIND`) so it becomes an MMR leaf like any other entry
("disclosures are receipts too"). `--payloads all` (default) refuses to build an
incomplete disclosure that claims completeness (the equivocation-honesty rule);
`--payloads selected` discloses exactly what's supplied. `read_ledger()` and
`bundle()`'s own record resolution both exclude the new `disclosure_record` kind, the
same way they already exclude checkpoint-stamp entries (see `ledger
.NON_CAPSULE_KINDS`). `--claim`-driven selection is plugin sugar, out of scope for
this neutral primitive.

See `tests/test_disclose.py`, `docs/checkpoint.md`'s "Disclose" section.

### Added — `#logged @ leaf N` repr

**What changed.** `EmitResult.__repr__` and `capsule-emit ledger show` previously gave
no indication that a sealed capsule is already a leaf in your log, ambiently, before any
checkpoint. `EmitResult` gains a `seq` field — this capsule's
1-indexed position in its ledger file, the same `seq` `capsule_emit.witness`'s
`_JsonlLogSource.scan` assigns per raw line (checkpoint-stamp entries counted too), so it
becomes the MMR leaf index once a checkpoint covers it. `capsule_emit.ledger.append_to_ledger`
now returns this position. Both `repr(cap)` and `ledger show`'s header render it as
`#logged @ leaf <seq>`.

See `tests/test_logged_leaf_repr.py`.

### Changed — kill switch now scopes all egress, not just checkpoint posting

**What changed.** `witness=False` / `CAPSULE_WITNESS=off` used to gate only checkpoint
posting — `status`'s witness-receipt re-check had nothing to gate it, and the
legacy anchor channel was gated solely by the separate `CAPSULE_ANCHOR`
env var, so `CAPSULE_WITNESS=off` alone left it fully live. It is now the single switch
that zeroes all three: `capsule_emit.core._emit_capsule()` ANDs the legacy anchor
channel's own on/off decision with the witness kill switch (an explicit `anchor=True` /
`CAPSULE_ANCHOR=legacy-on` no longer re-enables anchor egress when witnessing is off),
and `capsule_emit.status.compute_status()` skips its read-only witness-receipt GET
whenever the kill switch is set, independent of whether `--offline` was also passed.
**Breaking:** the (until now supported) `anchor=True, witness=False` combination no
longer dispatches the legacy anchor channel — see `tests/test_anchor_disclosure_and_capsule_anchor_env.py`,
updated accordingly.

See `tests/test_kill_switch_scope.py`, `docs/checkpoint.md`'s "Kill switch scope" section.

### Added — `status` CLI verb

**What changed.** No `status` verb existed at all (confirmed against `cli.py`'s actual
subparser list), and there was no separate `fetch` verb either. `capsule-emit status
<ledger> [--offline] [--json]` is net-new (`capsule_emit/status.py`): it reports each
checkpoint's ladder rung (`self-attested` / `witnessed`, via `grade()`), and two
honest lag numbers — records awaiting the next checkpoint (sealed capsules, and a
checkpoint's own not-yet-covered stamp entry, past the latest checkpoint's covered leaf
count per stamp entry) and checkpoints still awaiting a witness stamp (persisted checkpoints
graded `self-attested`). Unless `--offline`, it makes exactly one read-only network
call — a GET of the Transparency Service's public key to independently re-confirm the
latest checkpoint's already-held witness receipt(s) (`verify_receipt_offline`); it never
re-registers a self-attested checkpoint to obtain a new stamp, since that would write a
new TS log entry — writes belong to `push`, not to a read verb. This folds the audit's
"fetch" concept into `status` per the public API's set of read verbs, matching every
other read verb's "reads never write" rule.

See `tests/test_status.py` and `docs/checkpoint.md`'s "Checking status" section.

### Added — `bundle()`, the hand-to-anyone artifact

**What changed.** New `capsule_emit.bundle` module: `bundle(path, capsule_id)` assembles
the shape the public API defines for one record — receipt + inclusion proof + covering
checkpoint (with its witness stamp(s)) + prior checkpoint + consistency proof between the
two — into one standalone `Bundle` object, JSON-round-trippable via `to_dict()`/
`from_dict()`. `verify_bundle(b)` is the pure, offline, total counterpart: it checks
inclusion, both checkpoints' signatures, the `prev_size`/`prev_root` linkage, and the
consistency proof, never raising. `prior_checkpoint`/`consistency_proof` are `None`
together, and only when the covering checkpoint is the log's first (`prev_size == 0`) —
the honest edge case the two-sided append bracket has no lower bound for yet, not a gap.

Also new: `capsule_emit.checkpoint.verify_checkpoint_signature_offline` — a checkpoint
signature check using only the checkpoint's own `key_id` (Ed25519 public key, no private
key, no live `Signer`). The existing `verify_checkpoint_signature` needs a `Signer`
capable of reproducing the signature (the producer's own round-trip check); that's
useless to a stranger verifying a bundle, which is the entire reason
`o16-14-precond-checkpoint-signer` moved the default checkpoint signer to a persisted
Ed25519 identity ahead of this change.

**Out of scope (per the audit).** No CLI verb yet — `disclose` (item 10), `status`'s
render surface (item 17), and `verify`'s bundle mode are each their own item and build on
this library function, not re-planned here. Witness-stamp re-confirmation
(`checkpoint.verify_receipt_offline`) stays a separate, explicit step in `verify_bundle`
since it may need a network fetch of the TS public key.

See `tests/test_bundle.py` and `docs/checkpoint.md`'s new "Bundle" section.

### Added — checkpoint grade: self-attested / witnessed

**What changed.** `CheckpointRecord` gains a `grade()` method and a new `Grade` enum
(`capsule_emit.checkpoint.Grade`, also exported from `capsule_emit.checkpoint.emit`):
`Grade.SELF_ATTESTED` until at least one witness stamp lands, `Grade.WITNESSED`
afterward. Fan-out-to-all and per-endpoint failure isolation already worked (multiple
`witness_url`s each get an independent registration attempt — one endpoint failing never
blocks the others); what was missing was any concept of "grade" at all —
`git grep grade` in `capsule_emit/` previously returned nothing. The transition is
any-of, not all-of: the first valid stamp already flips the
grade, and additional independently-operated witnesses only ever compound independence,
never gate it further. A "valid stamp" here is any `WitnessRecord` present on
`cp.witnesses` — `capsule_emit.witness._build_and_register` only ever appends one after
`register_checkpoint` returns without raising, so presence already means a successful
registration.

**Out of scope (per the audit).** Per-witness cursor/queue state (strict in-order
draining) is O5/O13's scope, not re-planned here. The ladder's third rung,
`countersigned`, is a distinct mechanism (a counterparty/operator receipt citing this
one) with no representation in `Grade`. Wiring `grade()` into a render surface
(`status`, `show`, `bundle`, `disclose`) is each of those verbs' own item once they
exist — this change is additive and does not call `grade()` from anywhere yet.

See `tests/checkpoint/test_checkpoint_emit.py`'s grade tests and
`tests/test_witness_multi_and_notice.py::test_one_valid_stamp_grades_witnessed_even_if_another_endpoint_fails`.

### Added — age-based checkpoint cadence + explicit idle-silence guarantee

**What changed.** `capsule_emit.witness.maybe_checkpoint` (the default `emit()` wiring)
and `capsule_emit.checkpoint.emit.due_for_checkpoint` (the manual/direct API) previously
only ever came due on an entry-count cadence (`cadence_entries`, default 100) — there was
no age-based leg at all, contrary to the documented "Cadence: 100 entries or 15
minutes, whichever first, both configurable." Both now also come due once
`cadence_seconds` (`CheckpointConfig.cadence_seconds` / new `CAPSULE_WITNESS_CADENCE_SECONDS`
env var, default 900 — 15 minutes) has elapsed since the first unwitnessed entry after the
last checkpoint, whichever leg fires first.

**Idle silence, explicitly.** The age leg only ever fires when there is at least one
unwitnessed entry — `due_for_checkpoint` returns `False` outright when
`entries_since_last <= 0`, regardless of `seconds_since_last`, and
`witness.maybe_checkpoint`'s age clock (`witness._armed_at`) is only ever read from
inside a call that itself only runs on the back of a real `emit()`. There is no
background timer or polling thread, so an idle log (no new `emit()` calls) never comes
due on age alone — this is structural, not a runtime guard. Checkpoint-stamp entries
reinforce this: they are written directly through
`ledger.append_to_ledger`, never through `core.emit()`, so persisting a stamp neither
advances the entry counter nor resets/starts the age clock.

**Compatibility.** `due_for_checkpoint`'s new `seconds_since_last` parameter is
keyword-only and defaults to `None` (entry-count-only behavior, matching the prior
signature exactly). `CheckpointConfig.cadence_seconds` defaults to 900 for
constructors/`from_dict()` that don't set it.

See `tests/test_witness_idle_silence_and_age_cadence.py` and `docs/checkpoint.md`.

### Changed — checkpoint/witness stamps are now persisted ledger entries

**What changed.** Previously, once `capsule_emit.witness`'s default checkpoint/witness
wiring built and registered a checkpoint, the returned `WitnessRecord`(s) were attached
only via `cp.witnesses.append(...)` — an in-memory mutation of a `CheckpointRecord` that
was never itself written anywhere; a process restart discarded it. Now every checkpoint
`capsule_emit.witness` builds (witnessed or, if every endpoint failed, still
self-attested) is written back into the *same ledger it covers* as its own JSONL entry —
`{"kind": "checkpoint_stamp", "v": 1, "capsule_id": <checkpoint.entry_digest()>,
"checkpoint": {...}}` — through the same `capsule_emit.ledger.append_to_ledger` every
capsule already goes through. That entry becomes an MMR leaf the *next* checkpoint's
`mmr.sync()` folds in, so checkpoint N's stamp is genuinely covered by checkpoint N+1,
matching the documented rule: "the stamp does land as its own log entry ...
checkpoint N's stamp is covered by checkpoint N+1."

**Leaf coverage (PM gate ruling 2026-08-24).** The leaf commits to the checkpoint entry
AS PERSISTED — signature and witnesses included — via the new
`CheckpointRecord.entry_digest()`, not `CheckpointRecord.digest()` (the signing-body-only
value registered with the TS, unchanged for that purpose). Flipping or deleting a byte of
a persisted stamp's `witnesses` now changes its leaf and breaks the covering checkpoint's
root; see `test_tampering_with_persisted_stamp_witnesses_breaks_inclusion_under_the_covering_root`.

**Read-path compatibility.** `capsule_emit.ledger.read_ledger` filters checkpoint-stamp
entries out by default, so every existing capsule-only consumer (the CLI, `ledger.view` /
`view_chains` / `show`, `server`, `permalink`, `approval`, `holds`) keeps seeing exactly
the capsule stream it always has. `capsule_emit.ledger.read_ledger_entries` returns the
raw file, stamps included — `capsule_emit.witness._JsonlLogSource.scan` now uses this so
the checkpoint layer's own MMR indexes stamp entries as leaves too.

**Foundational.** Audit items 5 (idle-silence's stamp-exclusion leg), 11 (multi-witness
grading), 14 (`bundle`), and 17 (`status`) depend on stamp entries existing in the log at
all. Stamp entries never advance `witness.maybe_checkpoint`'s cadence/idle counter — they
are written directly via `append_to_ledger`, not through `core.emit()`.

See `tests/test_witness_stamp_persistence.py` and `docs/checkpoint.md`'s new
"Checkpoint/stamp persistence" section.

### Changed — BREAKING (default-behavior): per-seal anchor killed as a default; single egress channel

**What changed.** The per-seal SCITT anchor submission that `seal()`/`carry()`/`compose()`
(and the deprecated `emit()`) dispatched on every call by default has been killed as a
default. The checkpoint/witness stream (above) is now the **only** default network
egress path. The anchor channel still exists, as an explicit, non-default opt-in —
pass `anchor=True`, or set `CAPSULE_ANCHOR=legacy-on` (a value deliberately distinct
from the pre-0.5.0 on-values, so an existing `CAPSULE_ANCHOR=true`/unset config does
not silently keep double-egress alive across this upgrade) — kept for one release as a
rollback path. `EmitResult.anchored` / `.anchor_status` are unchanged in shape but now
report `"skipped"` / `False` for the overwhelming majority of calls (anything that
doesn't explicitly opt in). See `docs/why-anchoring.md` and `docs/checkpoint.md`.

**Why.** The dual-channel default (anchor AND witness both firing on every call) was
an undercounted-migration gap against the v4 developer surface (`seal(payload)`
promises one egress story, not two independent default network paths with overlapping
purposes). See the migration audit.

**Rollback.** `CAPSULE_ANCHOR=legacy-on` restores the pre-0.5.0 per-seal anchor
dispatch for one release; not a code revert.

### Added — one-time stderr notice for stale `CAPSULE_ANCHOR=true`/`1`/`yes` (#81 follow-up 1)

**What changed.** The single-egress flip above was documented but silent at runtime: a
pre-0.5.0 affirmative `CAPSULE_ANCHOR` value (`true`/`1`/`yes`, case-insensitive) now
resolves to single-egress with no signal that the setting stopped doing anything.
`seal()`/`carry()`/`compose()` now print a one-time stderr notice, the first time such
a value is seen, naming the value, explaining it is now a no-op, and pointing at
`CAPSULE_ANCHOR=legacy-on` to restore the old behavior. `off`/`0`/`false`/`no`/unset/
`legacy-on` never trigger it, and an explicit `anchor=` kwarg (which always wins over
the env var) suppresses it too, since nothing was silently overridden in that case.

## [0.5.0] — 2026-08-23

### Added — BREAKING (capsule shape): every `seal()`/`carry()`/`compose()` result is now cryptographically signed

**What changed.** `seal()` (`capsule_emit.core._emit_capsule`) never touched a `Signer`
at all — no cryptographic signature existed over sealed capsule content anywhere outside
the opt-in checkpoint layer, and that layer's own default signer (`witness._AutoSigner`)
is ephemeral HMAC-SHA256, not a persisted asymmetric keypair. Now every capsule carries
`signature` (an Ed25519 signature, hex) and `key_id` (the raw Ed25519 public key, hex —
verify straight from the capsule, no registry lookup) by default, signed by a new
`capsule_emit.signing.LocalKeypairSigner`: an Ed25519 keypair auto-generated on first use
and persisted to disk (mode 0600, one key per ledger path by default) so the SAME key
signs every capsule across process restarts. `capsule_id` is computed AFTER
`signature`/`key_id` are added, so it commits to them too — stripping or swapping either
changes `capsule_id`.

**No opt-out, only a choice of key.** `seal(..., signer=<your Signer>)` or
`seal(..., signing_key_path=...)` (or `CAPSULE_SIGNING_KEY_PATH`) bring your own
KMS/HSM/TPM signer or relocate the default key file; there is no way to seal an
unsigned capsule. `capsule_emit.signing.verify_capsule_signature(capsule)` checks the
signature; `LocalKeypairSigner.rotate()` generates a new keypair and returns a
`RotationRecord` binding the old key to the new one (the OLD key signs the NEW
`key_id`), the substrate for a future key-binding WHO-slot receipt.

**New required dependency.** `cryptography>=42.0` moves from the optional `checkpoint`
extra to `capsule-emit`'s base `dependencies` — signing is unconditional, so the base
install needs it. `import capsule_emit` alone still does not import `cryptography` (or
`capsule_emit.checkpoint`) — the cost lands only on the first actual `seal()` call.

**Docs.** `docs/anatomy.md` no longer claims a producer signature is absent from
`cap.capsule` by default — see its "Where 'signed' and 'receipt' come in" section for
what's still layered above `signature`/`key_id` (identity binding, the COSE_Sign1
Signed-Statement wire format).

### Changed — BREAKING (default-behavior): CLL checkpoint/witness is now default-ON

**What changed.** The CLL checkpoint/witness layer (`capsule_emit.checkpoint`, shipped
opt-in in the previous release via the `cll-extract-mmr-to-capsule-emit` port) is now
wired into `capsule_emit.core.emit()`'s default path. Previously a caller had to
`import capsule_emit.checkpoint` and drive `MmrLedger` / `emit_checkpoint` /
`register_checkpoint` by hand to get a witnessed stream at all — near-zero adopters
ever did, so the differentiator never reached the market. Now every ledger
participates automatically: once it accumulates `capsule_emit.witness.DEFAULT_CADENCE_ENTRIES`
(100) entries since its last checkpoint, a signed peaks checkpoint is built and
registered with a Transparency Service with zero code change required.

**Both prior rulings hold across the flip:**
- **Digest-only (privacy posture).** Only the checkpoint's own SHA-256
  digest crosses the wire — no capsule content, no ledger path, no action names. Same
  posture as the already-default per-emit anchor. Registration is async,
  fire-and-forget, on a daemon thread; a cadence-crossing `emit()` call never blocks.
- **Zero cost for non-users (the code's original opt-in reason).** Activation is lazy,
  per ledger path: a caller who emits once and exits, or whose ledger never crosses the
  cadence threshold, imports nothing from `capsule_emit.checkpoint` and builds no MMR —
  `tests/test_checkpoint_layer0_cost.py` and the new
  `tests/test_witness_default_on.py::test_single_default_emit_never_imports_checkpoint_subpackage`
  /  `test_many_emits_below_cadence_still_never_import_checkpoint` assert this directly,
  in a subprocess, so a regression here cannot hide behind another test's warm
  `sys.modules`.

**Endpoint.** Defaults to `witness.agentactioncapsule.org` — semantically a
witness, not the anchor, though it's the same donated public-good tier the
anchor already uses under the hood, not the Authority (that boundary is
unchanged). **[Currently served via `anchor.agentactioncapsule.org` — the
`witness.` CNAME has not propagated yet; `register_checkpoint` dispatches the
default URL's request to the anchor host until it does, so registration keeps
working today. See `capsule_emit.checkpoint.emit._PENDING_CNAME_TARGETS`.]**
Overridable per call (`emit(..., witness_url=...)`) or globally
(`CAPSULE_WITNESS_URL`); any conforming Transparency Service is substitutable.

**Multiple witnesses.** `witness_url=` (and `CAPSULE_WITNESS_URL`) now accept
either a single endpoint or several — a list, or a comma-separated string —
fanning the same checkpoint out to each independently. One endpoint failing
never blocks the others. A single default endpoint is used unless you opt
into more.

**First-use notice.** The first time a checkpoint actually goes out over the
network for a process, `capsule-emit` prints one line to stderr, once: what's
sent (a 32-byte digest, structurally incapable of carrying capsule content),
where (the resolved endpoint(s)), and how to turn it off. It never prints
again in the same process.

**Off switch.** `emit(..., witness=False)` opts out one call/ledger; `CAPSULE_WITNESS=off`
opts out everywhere without a code change. An explicit `witness=` kwarg always wins over
the env var.

**Signing.** The default path signs checkpoints with an ephemeral, per-process HMAC key
auto-generated the first time a ledger needs one. This is sufficient for that ledger's
own rollback/consistency self-check (the checkpoint chain's own integrity), but it is
not persisted across a process restart and carries no externally-attributable identity —
a deployment that wants either should drive `capsule_emit.checkpoint`'s primitives
directly with its own `Signer`, which remains fully supported and unchanged.

**Honest scope, not overclaimed.** A single-TS default checkpoint is
**witnessed (single witness)**: it upgrades the stream from *self-attested*
to third-party-checkable — the witness vouches the records under it
**existed, in that order, and haven't been rewritten since** (existence +
order + non-deletion), **never** that their content is true. It is **not**
the *multi-witness, equivocation-resistant* tier (see
[why anchoring makes it trustworthy](docs/why-anchoring.md#be-precise-about-what-it-proves-and-doesnt)),
which specifically requires witnesses a verifier can cross-check — the same
checkpoint independently co-signed by, or registered to, more than one
independently-operated log. Registering the default checkpoint with more than
one Transparency Service (see "Multiple witnesses" above) is what climbs that
ladder; the zero-config default does not do it for you. `docs/checkpoint.md`
and `docs/why-anchoring.md` say so plainly rather than letting the feature's
own name overclaim it.

**Docs reconciled:** `capsule_emit/checkpoint/__init__.py` and
`capsule_emit/checkpoint/emit.py`'s module docstrings, `capsule_emit/witness.py`'s
module docstring, `docs/checkpoint.md` (new "Default wiring" section, manual-use
section retitled, trust-tier language rewritten), `docs/why-anchoring.md` (ladder
now names the single-witness tier the checkpoint stream reaches), and `README.md`
(new "Checkpoint — your log now proves itself" section) all now describe the
default-ON path, the witness/anchor endpoint split, and multi-witness config; the
manual/direct API (`MmrLedger`, `CheckpointConfig`, `emit_checkpoint`,
`register_checkpoint`) is unchanged and remains independently documented for callers who
want their own cadence, key, or Transparency Service.

### Fixed — LAUNCH BLOCKER: anchor had no first-run disclosure

**The bug (found by Ethan, tested against shipped 0.4.0).** `anchor` defaults to
on, and the very first `seal()`/`carry()`/`compose()` call in a process
dispatched an async, digest-only SCITT anchor submission with **no disclosure
at all** — it only became visible as a cryptic `RuntimeWarning` (a raw
`repr(ModuleNotFoundError(...))`) when the optional `scitt_cose` dependency was
missing, and even then only for whichever anchor futures happened to still be
pending at interpreter shutdown; most vanished silently. This violated the
default-on ruling's safeguard: every default network path
must disclose before it fires. The witness/checkpoint path already got a
correctly-ordered first-checkpoint notice in the previous release
(`emit-witness-0.5.0-followup`) — the anchor path, which fires on every call
rather than lazily, had never had an equivalent.

**Fixed — one combined first-run disclosure.** Before this process's first
anchor *or* witness network attempt, `_emit_capsule()` now prints a single
notice to stderr naming both endpoints (or their env-var overrides) and both
off switches, synchronously, in the calling thread, ahead of dispatch — proven
with a mock that fails if the network call is reached before the notice has
printed (`tests/test_anchor_disclosure_and_capsule_anchor_env.py`). A call
with both paths disabled triggers no network attempt and prints nothing.

**`CAPSULE_ANCHOR` env var reconciled.** The site's setup guide has long
documented `Set CAPSULE_ANCHOR=false` to disable anchoring (Rung 1 of the
adoption ladder) — but `capsule_emit` itself never read that env var; only a
handful of example scripts did their own parsing before passing an explicit
`anchor=`. `anchor` now defaults to `None` (was `True`) and, when left at that
default, resolves via `CAPSULE_ANCHOR` (`off`/`0`/`false`/`no`,
case-insensitive — matching `CAPSULE_WITNESS`'s existing convention exactly),
defaulting to on when unset. An explicit `anchor=` kwarg always overrides the
env var. `CapsuleEmitterBase` and `MCPCapsuleEmitter` (the framework-adapter
base classes) gain the same `anchor: bool | None = None` default for
consistency.

**Missing-dependency failure honesty.** A missing `scitt_cose` (the
`agent-action-capsule[anchor]` extra) is now detected synchronously, once per
process, at the moment of the first anchor attempt — and reported as one
plain stderr line (`pip install 'agent-action-capsule[anchor]'`) instead of
the cryptic per-capsule `ModuleNotFoundError` repr the `atexit` handler used
to warn with. `EmitResult.anchor_status`/`.anchored` were already honestly
derived for this case (never reports `anchored=True` without a real
`AnchorResult`) — only the message was cryptic, not the reported status.

**Endpoint inventory (repo-boundary note).** Three hardcoded anchor-family
domains exist across the stack: `ts.agentactioncapsule.org` (the actual
SCITT-submission default in `agent_action_capsule.anchor`, a separate repo),
`anchor.agentactioncapsule.org` (the domain this repo's docs/examples and the
site document as canonical), and `witness.agentactioncapsule.org` (this
repo's own `capsule_emit.checkpoint.emit.DEFAULT_TS_URL`, already
single-sourced — CNAME onto `anchor.` pending). `ts.` and `anchor.` already
resolve to the same live service via DNS today (confirmed in
`capsule-anchor/README.md`), so this is a naming-hygiene gap, not a live bug —
but true single-sourcing requires a change in `agent-action-capsule` (a
different repo, out of this task's boundary) plus the pending CNAME (an ops
action). Flagged for a follow-up rather than reached into here. This repo's
own disclosure text never hardcodes a domain — it names the resolved
override or the env var, deferring to whichever repo owns the actual default.

### Added — BREAKING: `canonicalization_id` in `compute_attestation` (mesh-llm #1332)

Every emitted capsule now carries `compute_attestation.canonicalization_id: "jcs-n"`,
naming the digest algorithm used to compute `capsule_id` (RFC 8785 JCS over
absent-field-normalised data; SHA-256; lowercase hex).  This field is required by
mesh-llm #1332.  It is distinct from `forwarded_copy.transforms`, which is the
content-transform chain between digest domains — a different concept residing in the
mesh-sidecar block.

**Why this is BREAKING and not versioned:** No previously emitted record carries a
`canonicalization_id`.  The clean migration path — *"old records verify under the
algorithm they recorded"* — is unavailable because nothing was recorded.

**Honest handling of existing records:**

(a) **Existing ledgers are demo-grade.** `ledger-live` already carries the
    briefly-public-key provenance note; nothing of evidentiary weight depends on
    pre-#1332 digests.  The cost of breaking their re-verification is close to zero.

(b) **Retroactive mapping — labelled documented-not-recorded, an inference.**
    Records with `format_version ≤ '2'` that carry no `canonicalization_id` used
    one of two legacy conventions (`repr()` or `f"{x:.3f}"`), neither of which is
    the `jcs-n` rule.  Inferring that they used `jcs-n` would be false; the honest
    label is *"legacy repr-era, convention undeclared."*  Do not verify old digests
    against `jcs-n`; the result is undefined.

(c) **The identifier ships in this PR** — the fix and the spec obligation are one
    change, per the decision of record (2026-08-17).

**Number-rule additions (same PR):**

- `capsule_emit.numbers.float_to_str` — RFC 8785 §3.2.2.3 (ECMA-262 §7.1.12.1)
  binary-float-to-string.  Retires `repr()` and `f"{x:.3f}"` everywhere.  Rust
  side: `ryu-js` 1.0.3 (boa-dev, ECMAScript-compliant, ~28M downloads).
- `capsule_emit.numbers.CANONICALIZATION_ID = "jcs-n"` — the provisional identifier
  (two-maintainer CPB concurrence pending; field ships regardless).
- RFC 8785 Appendix B KAT set added to `tests/test_float_to_str.py` with exact
  IEEE 754 bit patterns.  The KATs catch a compliance gap in an implementing crate
  at the moment it matters; citing `ryu-js` is not the same as testing it.
- `FloatInDigestError` and `UnsafeIntegerError` now propagate immediately at
  `emit()` and `MCPCapsuleEmitter` call sites, naming the rejected field, rather
  than being silently swallowed by the adapter's fail-safe wrapper.

### Added
- **MCP toolset digest — `ext.mcp`** (`capsule_emit/adapters/mcp.py`): closes the gap NSA CSI
  *"MCP: Security Design Considerations"* (May 2026, U/OO/6030316-26) documents — a capsule
  proves what the agent did, not which tool descriptions the model was shown, so a server
  that swaps a tool's description after gaining trust was previously invisible in the record.
  `MCPCapsuleEmitter.capture_toolset(tools)` digests the tool manifest as presented to the
  model (name + description + input schema, JCS canonicalized, sorted by name) and carries it
  as a namespaced payload extension (`ext.mcp.toolset_digest` + `digest_alg` + a
  `manifest_ref` typed reference) on every capsule — the same value while the toolset is
  stable, a visible digest change between adjacent capsules on a mid-session swap.
  `emit_manifest_artifact=True` (default) also writes the canonical manifest bytes to disk as
  openable evidence on first capture and on every change; `False` withholds the bytes while
  keeping the digest visible. See `docs/extensions/mcp-toolset-digest.md` for the exact
  digest context.

### Fixed
- `_pending_anchors` (the module-level dict backing the atexit anchor-join
  handler added in 0.4.0) no longer leaks one entry per `emit()` call forever
  on the default non-blocking path. `_track_pending_anchor` now sweeps
  already-completed futures out of the dict on every new submission — correct
  for both anchor success and anchor failure, since `AnchorFuture.done()`
  goes `True` on either outcome inside `async_anchor`'s worker thread. A
  single capsule anchored right before a process goes idle (no further
  `emit()` calls to trigger a sweep) still relies on the `atexit` handler as
  the final backstop — that residual, bounded case is not fully eliminated,
  only made non-unbounded.
- `examples/mcp-capsule/demo.py` now passes `anchor_wait=10.0` so the
  flagship demo shows a genuine `anchored: True` / `anchor_status: confirmed`
  against a reachable endpoint, instead of the honest-but-discouraging
  `anchored: False` the 0.4.0 fix otherwise surfaces on every run.
  `MCPCapsuleEmitter` and `CapsuleEmitterBase` gain an `anchor_wait=` param
  threaded through to `emit()`.
- `examples/mcp-capsule/demo.py`: `submit_order`'s `amount` parameter was typed `float`,
  which made every capsule in the demo fail to seal (`FloatInDigestError`, silently
  swallowed by the adapter's fail-safe emit, so the demo crashed later on a `None` capsule).
  Now `str`, per the profile's exact-decimal-string rule for monetary values (§5.1).

### Known limitations
- **A failed anchor submission leaves no durable trace.** On the default
  non-blocking path, a background anchor failure is visible only as an
  in-memory `EmitResult` (never observed unless the caller passed
  `anchor_wait=`) or a `RuntimeWarning` printed to stderr by the `atexit`
  handler at interpreter shutdown — the ledger row itself records nothing
  about the failure. A long-running service that never inspects stderr, or a
  short-lived script whose stderr isn't captured, has no way to discover or
  retry a dropped submission after the fact. A retry queue or a sidecar
  failure log would close this gap; tracked as a follow-up, not fixed here.

## [0.4.0] — 2026-08-05

### Fixed — BREAKING: `EmitResult.anchored` is now honestly derived (capsule-emit#43)

**What `anchored` used to mean:** `True` whenever `emit(anchor=True)` was called
(the default), *regardless of whether the anchor submission ever succeeded*.
`core.py` fired the digest off to `agent_action_capsule.anchor.anchor()` (a
fire-and-forget helper that swallows every exception with no error path) and
then hardcoded `anchored = True` on the next line — unconditionally. Unreachable
endpoint, DNS failure, HTTP 500, no `AAC_ANCHOR_URL` set at all: still `True`.
This directly contradicted this same library family's own MUST — "`anchored`
is reported ONLY when a receipt actually verifies" (`agent_action_capsule`'s
`transparent.py` / `verify.py` / `cli.py`) — a conformance defect in the
flagship SDK against a rule enforced everywhere else in the same package.
**`capsule-emit` 0.3.2, published on PyPI, carries this old, incorrect
semantics** — anyone who installed `capsule-emit` before this release and
relied on `anchored=True` as evidence of a successful submission was told
something the library never verified.

**What `anchored` means now:** `True` if, and only if, a real `AnchorResult`
confirmed the submission via `agent_action_capsule.anchor.async_anchor()`
(the `AnchorFuture`/`AnchorResult`/`AnchorError` surface). The default
non-blocking anchor path — still the default — can never observe that outcome
by the time `emit()` returns, so `anchored` is now `False` in the common case.
This is correct, not a regression: the old `True` was never true.

- `EmitResult` gains `anchor_status: "confirmed" | "submitted" | "failed" |
  "skipped"` for callers who want the weaker "was it submitted" fact without
  it being confused for actual confirmation.
- `emit()` gains `anchor_wait: float | None = None` — block up to N seconds
  for the real outcome and get an honest `anchored` back synchronously.
- An `atexit` handler now joins outstanding anchor futures (bounded, shared
  timeout, default 5s, overridable via `CAPSULE_EMIT_ATEXIT_ANCHOR_TIMEOUT`)
  so a short-lived process (script, CLI, notebook, test) no longer silently
  drops an in-flight submission on exit — the exact race independently
  reported three times by @thisjody, including in a real signing ceremony.
  On timeout or failure the handler emits a `RuntimeWarning` naming the
  `capsule_id` and endpoint; a genuine success is never warned about.
- `agent-action-capsule` dependency now pins `[anchor]` (pulls in
  `scitt-cose`/`cryptography`) so the default `anchor=True` path actually
  works out of the box — it previously depended on the bare package, which
  does not include what `async_anchor()` needs.
- Swept every re-export of the old always-`True` claim onto the corrected
  semantics: `skills/openclaw/seal_server.py`'s `/seal` and `/verify`
  endpoints, `examples/mcp-capsule/demo.py`, `examples/nanda-tax-audit`
  (which never branched on `.anchored` but used "anchored" narratively to
  mean "capsule-sealed" — corrected to avoid the same ambiguity), and
  `examples/nanda-trust-capsule`'s reputation-gate docstrings (gate 3 checks
  local-ledger presence, not public-anchor confirmation — was documented as
  "the public time-anchor gate," which it was never enforcing).

**If you pin `capsule-emit` and check `.anchored`:** re-audit that check. If
you need a real synchronous confirmation, pass `anchor_wait=`. If you only
need "was a submission attempted," use `.anchor_status`. Filed and reported
by [@thisjody](https://github.com/thisjody) — thank you for the clean repro
and the accurate root-cause instinct (Fixes #43).

## [0.3.2] — 2026-07-13

### Added
- **Bilateral asymmetry — the ghost** (`capsule_emit/bilateral.py`):
  `BilateralState.COUNTERSIGN_REFUSED`, `BilateralHandshake.ghost()`
  (REQUESTED → COUNTERSIGN_REFUSED), and `seal_ghost()` (emits
  `verdict_class="countersign_refused"`, `effect.status="planned"`,
  `chain.relation="supersedes"`, chained to the request capsule). A ghost is not
  a both-assert: the honest party holds two capsules (request + ghost), the
  counterparty holds zero — the asymmetry is provable end-to-end. Three-arc demo
  (authorized, blocked, ghost) under `examples/bilateral-ghost/`.

### Fixed
- **Seal/verify digest canonicalization mismatch** (`core._digest`): `emit()` sealed
  `agent_input_digest` / `agent_output_digest` / `response_digest` with
  `json.dumps(sort_keys=True)`, while `verify_input_digest()` recomputes with RFC 8785
  (JCS). For "clean" values (all-ASCII, no null, no empty container) the two coincide,
  but for any value carrying a `null`, an empty `{}`/`[]`, or a non-ASCII field they
  diverged — so a **faithfully-sealed** input could fail `verify_input_digest()`
  (returned `False`) and any downstream anchored-receipt check would wrongly reject it.
  `_digest` now delegates to the same `json_digest` (JCS) the verifier uses, so
  seal and verify always agree. Capsule IDs for clean inputs are unchanged
  (JCS ≡ sorted-key JSON there), so this is backward-compatible for existing
  clean-receipt ledgers.

- **`verify_input_digest` never throws** (`verify.py`): per the profile's structured-result
  contract ("a verifier MUST return a structured result, never throw"), a candidate that
  cannot be JCS-canonicalized — e.g. one carrying a raw float (§5.1) — now returns `False`
  instead of propagating `FloatInDigestError`. This closes a crash/DoS surface where a single
  float-bearing receipt could abort a caller's scoring/verification loop.

### Changed (behavior)
- **Floats now fail closed at `emit()`.** A raw JSON float in `agent_input` / `agent_output`
  is a §5.1 error (it cannot be reproducibly digested), so `emit()` raises `FloatInDigestError`
  at seal time rather than silently sealing a receipt its own verifier could never confirm.
  **Encode monetary/quantity values as exact decimal strings** (or integer minor units) before
  sealing. Non-JSON-native types the legacy encoder tolerated (e.g. tuples) still fall back and
  seal. This is a behavior change from 0.3.1, which accepted floats and sealed a non-verifiable
  (non-JCS) digest.

## [0.3.0] — 2026-07-06

### Added
- **Bilateral attestation** (`capsule_emit/bilateral.py`): `BilateralHandshake` state machine,
  canonical payload functions, `seal_request`/`seal_action`/`seal_bilateral`, and a
  `dict_verifier`/`dict_signer` HMAC demo; four-move Org A ↔ Org B example under `examples/bilateral/`.
- **Engine-free ledger viewer** (`capsule_emit/viewer.py`): `render_table()` (refusal markers,
  actor lineage labels, verify column) and `render_html()` (single-file dark theme);
  `ledger view --html <path>` added to the CLI.
- **Approval record + pending-action pattern** (`capsule_emit/approval.py`): `seal_approval()`
  (approver identity, `human_disposed`, `chain.relation="resolves"`) and crash-safe `list_pending()`
  that reads only from the JSONL ledger.
- **Verified-flow wicket**: constraint → check → gate → seal, with a `constraints=` kwarg on the MCP adapter.
- **MCP flagship**: adapter hardening plus a stranger-runnable 5-minute quickstart.
- **AAuth bilateral interop example** and the **Amaury receipt pack** (`examples/amaury-receipt-pack/` —
  four sample capsules with an anchor + pyscitt verification walkthrough).

### Changed
- Pinned `agent-action-capsule>=0.1.0` (the bilateral `verify_pair`, `history`, and
  selective-disclosure modules ship in the 0.1.0 CORE).

## [0.1.1] — 2026-06-21

### Fixed
- `core.emit()` now accepts and threads `human_disposed`, `approver`, `decision`, and
  `relation` parameters — previously hardcoded, so HITL and superseding capsules were
  not expressible via `emit()`.
- `InvariantError` raised when `human_disposed=True` without `approver="human"`, and
  when `relation != "confirms"` without `confirms=<id>` — prevents silently wrong records.
- `adapters/_base.py`: `emit_capsule()` threads all four new params to `core.emit()` —
  adapter-emitted capsules now carry correct disposition and chain fields.
- `agent-action-capsule` pinned to `>=0.0.3` (0.0.2 had a digest-drop bug and no
  JSONL `--store` support; 0.0.3 is the fixed verifier).

### Added
- 100 hardening tests across producer, adapters, and interop paths (W4/W5/W8).
- `relation=` parameter on `emit()` — pass `"supersedes"` or `"escalates"` for non-confirm chains.
- Seeded vocabulary in docs: examples now use `effect.type="write_order"` (a registered
  value) so `verify` produces clean output on the tutorial path.
- "No effect block by default" note in Hermes, LangChain, CrewAI adapter docs.

## [0.1.0] — alpha

Initial public release: the producer/emission layer for the Agent Action Capsule
profile.

### Added
- `emit()` — one call to seal a content-addressed, digest-committed capsule of an agent
  action and its outcome (may/did verdict + confirmed-effect binding).
- Anchoring on by default — digest-only submission to a SCITT transparency log,
  recorded in an RFC 9162 transparency log (inclusion checkable against the log;
  surfacing the receipt onto the result is roadmap); repointable via `AAC_ANCHOR_URL`
  / `anchor_url=`, disable with `anchor=False`.
- Chaining via `confirms=` (parent linkage; `approved → executed → confirmed`).
- Layer capture: `agent_input`, `agent_output`, `model`, and compute attestation
  digest-committed into the capsule.
- Framework adapters: MCP (`@emitter.tool`), LangChain callback, CrewAI `wrap()`,
  Hermes — over one shared `CapsuleEmitterBase`.
- `manifest.md` declaration parser (declare autonomy + constraints; enforcement
  is a downstream, same-file concern).
- `capsule-emit ledger view` CLI over the local append-only JSONL ledger.
- Apache-2.0 license; neutrality CI gate; product-free substrate.

[Unreleased]: https://github.com/action-state-group/capsule-emit/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/action-state-group/capsule-emit/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/action-state-group/capsule-emit/releases/tag/v0.1.0
