# Changelog

All notable changes to the `capsule-emit` Rust crate are documented here. The
Python package in this repository keeps its own changelog at the repository
root. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this crate uses [Semantic Versioning](https://semver.org/) once it reaches 1.0.

## Unreleased

### Changed

- **Breaking:** `capsule::capsule_reference` writes `type: "agent-action-capsule"` (was `"capsule"`), the one artifact type Agent Action Capsule declares (-07 §5.5.5). A record that carries it gets a new `capsule_id`, and verdicts change once you take this version (capsule-evidence#793):
  - a reference to the record's own `chain.parent_capsule_id` is now an error, `reference_duplicates_chain_parent` (under `"capsule"` the verifiers do not make that comparison). Remove that reference before upgrading.
  - a digest that is not 64 lowercase hexadecimal characters is now an error, `reference_malformed`.
  - bundle verifiers now follow the citation, up to the bundle's `closure_depth`: a cited record that the bundle neither carries nor lists in `completeness.missing` fails it (`citation_dangling`). Listing it there, with `records_mode` `declared_incomplete`, makes `graph_closure` withheld when nothing else fails.
  - a bundle builder that follows citations and holds the cited record may now include it. A cited record that belongs to another party should stay out and be listed in `completeness.missing`; check this before upgrading, because including it changes what the bundle discloses.

  `capsule::REFERENCE_TYPE_CAPSULE` keeps the value `"capsule"` and now differs from what `capsule_reference` writes, on purpose: consumers seal the constant into members of their own that are not `references[]` entries. For a `references[]` entry use `capsule::REFERENCE_TYPE_AGENT_ACTION_CAPSULE` (also still exported as `settlement::REFERENCE_TYPE_AGENT_ACTION_CAPSULE`). Records already written with `"capsule"` verify and link as before.

  capsules-plugin writes its references through `capsule_reference`, so it takes the new type with this version. What it must change first, including its byte-comparison and type assertion tests, is in [Mesh-LLM/capsules-plugin#524](https://github.com/Mesh-LLM/capsules-plugin/issues/524).
- `legacy_ledger::LegacyLedger::put` refuses a record of a class other than `capsule` before any other check: `unsupported` for `unsigned_capsule` and `entry`, `invalid` for an unknown class (capsule-emit#644).
- The anchor client moves from ureq 2 to ureq 3 with its default `rustls` feature (the aws-lc-rs provider and the bundled web PKI roots), and `checkpointed-local-log` 0.6.3 (was 0.6.2) is required, which makes the same move, so `ring` is no longer in the dependency graph. `AnchorClient` and its errors are unchanged: no redirect is followed, the timeout is 10 seconds, a non-2xx answer is `AnchorError::Status` with its body (kept when it is readable and within the 1 MiB cap), a 404 from `check_inclusion` is `Ok(None)`, and a response is read up to 1 MiB. The agent ignores `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY`, as before (ureq 3 reads them by default). Two ureq behaviors differ and are not suppressed: a request now identifies itself as `ureq/3.x` rather than `ureq/2.x`, and ureq 3 no longer retries an idempotent GET once on a connection failure, so `check_inclusion` and `authority_pubkey` can return a transient connection error sooner. Tested with a local HTTPS server: a certificate from a trusted test root is accepted, and one from another root or issued for another host is refused. `Cargo.lock` still lists `ring` as an optional dependency of `rustls-webpki`, which nothing enables. Two witness-client behaviors of 0.6.3 reach this crate: a response labeled `x-gzip` is no longer decoded, and a witness URL the client refuses at construction (a port above 65535, for one) is reported on stderr at each delivery pass without an attempt being recorded on its row (capsule-emit#612, checkpointed-local-log#191).

### Fixed

- **Breaking:** `capsule::seal`, `capsule::finish_seal`, `capsule::seal_local_record`, `seal_local_record_with_members`, `seal_local_record_with_options`, `settlement::seal_leg` and `settlement::seal_leg_with_blocks` run Agent Action Capsule Class 1 verification on the record they built, and refuse one that fails it. They verify it on its own, with no store of other records, so a check that needs one (such as `chain_parent_missing`) can still fail when a reader verifies it against theirs. Records like these used to be returned although they never verified: for example an `action_type` other than `fyi` or `decide` (`action_type_invalid`), a `disposition.approver` other than `human`, `policy` or `counterparty` (`approver_invalid`), a verdict class such as `blocked` on a confirmed effect (`verdict_effect_conflict`), or an `agent-action-capsule` reference under `SHA-256` to the record's own chain parent (`reference_duplicates_chain_parent`). The error is the new variant `SealError::Class1`, which carries the verifier's findings (an exhaustive `match` on `SealError` needs an arm for it). A caller that got a record back for such input now gets an error and no record, so test the inputs you seal before upgrading. A record that verifies keeps its bytes and `capsule_id`, and warnings and informational findings do not refuse one. `capsule::seal_body` returns a draft, which is verified when `finish_seal` seals it (capsule-evidence#804).
- `capsule::seal` and `capsule::seal_body` no longer write `effect.effect_attestation` on a `planned` effect, which made every such record fail verification (`effect_attestation_present`). Set `CapsuleInput::effect_attestation` to the empty string for `planned`; any other value is now `SealError::EffectInvariant`. Records with another status are unchanged (capsule-evidence#797).

## 0.0.16

### Added

- A witness-list entry `scrapi+https://host` or `scrapi+http://host` registers a checkpoint with a SCRAPI Transparency Service (`POST /entries`); every other entry still goes to a `/checkpoints` witness unchanged. The receipt binds to its checkpoint by SHA-256 of the checkpoint's COSE statement, not by the digest a `/checkpoints` receipt carries, so a SCRAPI receipt is kept in `witness-backfill.jsonl` and read back after a restart; `effective_witnesses_with_cose` is the form that takes the COSE. A store-backed log keys a SCRAPI entry's witness rows `scrapi:https://host`. Tested against a local SCRAPI stub only (capsule-emit#513, #514).
- `substrate::CheckpointWitness` converts to and from `cll::checkpoint::WitnessRecord` (`From` both ways, member for member), for a store that builds the log's checkpoint record from `checkpoint::witness_from_row`; `CheckpointRecord`'s own conversions to and from the log record use it. No output changes (capsule-emit#487, Mesh-LLM/capsules-plugin#368 row B12).

### Changed

- Requires `checkpointed-local-log` 0.6.2 (was 0.6.0), which carries the `ScrapiClient`; the git pin the previous commits used is gone.

## 0.0.15

### Added

- `settlement::seal_leg_with_blocks` seals a leg with blocks in its `compute_attestation` (`seal_leg` is it with none), `ledger::record_line` turns a stored record into its ledger line (as `Ledger` reads one), and `checkpoint::witness_from_row` is public, for stores that keep their own records and checkpoint history (capsule-emit#477).
- **Breaking:** `SealError` gains a `Timestamp` variant (an exhaustive `match` needs an arm for it). `capsule::seal_local_record_with_options` and `LocalRecordOptions`: a local record with the caller's `action_type`, `provenance`, `disposition.approver`, `human_disposed` and `verdict_class`, and a minute-granular `timestamp`, passed through as given; `seal_local_record_with_members` is it with the defaults and seals what it did. A `timestamp` not in the form the crate writes (`YYYY-MM-DDTHH:MM:00Z`) is `SealError::Timestamp` (capsule-emit#479).

## 0.0.14

### Added

- Witness delivery on a store-backed state (`CheckpointState::load_log`) can run outside the caller's lock:
  `CheckpointState::take_witness_delivery` reads what to send under the lock, `WitnessDelivery::run` sends it with no
  lock held, and `CheckpointState::finish_witness_delivery` records the outcome under a short re-lock. Before, `tick`
  sent inside `&mut self`, so a caller holding the state behind a lock stalled serving for each witness request's
  timeout (30 s by default) while a witness was unreachable. `CheckpointState::set_inline_witness_delivery(false)`
  makes `tick`, `reconnect` and a clock-leg cut leave delivery to the caller (a cut then returns without receipts, and
  `checkpoint_on_shutdown` delivers nothing, so run one last round). The default is unchanged: delivery stays inline.
  Delivery order, the row compare-and-set and the retry of a failed row are unchanged; one pass is out at a time, and `retry_pending_witnesses`, `tick` and `reconnect` skip their inline pass while one is out.

## 0.0.13

### Changed

- **Breaking:** requires `checkpointed-local-log` 0.6.0 (was 0.5.0) and `agent-action-capsule` 0.11.0 (was 0.10.0). A caller that
  names either crate must move to the same versions. No source change in this crate.
- Checkpoints this crate writes and submits to witnesses now carry the CWT `sub` as the log id (CLL -02; it was
  `<log_id>#<mmr_size>`). Readers still accept the earlier form, but a witness that insists on it rejects the new
  checkpoints: run a witness build that accepts both forms (capsule-anchor with capsule-anchor#94, merged 2026-11-16)
  before deploying this writer.

## 0.0.12

### Changed

- **Breaking:** requires `checkpointed-local-log` 0.5.0 (was 0.4.0), and `agent-action-capsule` 0.10.0 (was 0.8.0), which is built on it.
  A store type passed to `CheckpointState::load_log` must implement 0.5.0's `WitnessStateStore`, which gained
  `pending_witnesses_for`; one passed to `Ledger::open_stores_with_indexer` needs only `EntryStore`.
- Witness registration (`POST /checkpoints`, the flat and store paths) goes through checkpointed-local-log's
  `HttpWitnessClient`. It verifies the checkpoint's signature before sending and refuses a response that is not
  JSON, whose `entry_hash_scheme` is not `legacy` (the reference witness sends it), whose position is invalid
  (`tree_size` below 1, `leaf_index` not below it), or whose receipt is not canonical base64. Each refusal is a
  failed attempt: the row (store) or the witness (flat) stays pending and is retried, and a receipt a witness
  issued but this crate refused is no longer held as a permanent row. Because the witness had already accepted
  that checkpoint, the retry is refused as already held (409): the cut ends with no receipt (the store row closes
  as witness-ahead, the flat witness is dropped from pending) and the next cut is delivered. A witness URL with user information, a query
  or a fragment is refused by the client, so that witness is not contacted. The 409 catch-up stays here
  (checkpointed-local-log#91).
- Requires `capsule-emit-artifact` 0.0.3 (was 0.0.2), so a program using both crates gets one copy of the artifact
  store types, on `agent-action-capsule` 0.10.0.
- README: the store-backed ledger snippet now lists the published crates (`capsule-emit` 0.0.12, `capsule-emit-artifact` 0.0.3,
  `checkpointed-local-log` 0.5.0) instead of git dependencies and `checkpointed-local-log` 0.4.0.

### Removed

- **Breaking:** `AnchorClient::post_checkpoint_cose` and `anchor::CheckpointWitnessResponse`.

## 0.0.11

### Changed

- Requires `capsule-emit-artifact` 0.0.2 (was 0.0.1), so a program using both crates gets one copy of the
  artifact store types the ledger takes.

## 0.0.10

### Changed

- **Breaking:** requires `checkpointed-local-log` 0.4.0 (was 0.3.1) and `agent-action-capsule` 0.8.0 (was 0.4.1).
  `Ledger::open_stores_with_indexer` and `CheckpointState::load_log` take CLL 0.4.0's store types, and the
  `agent-action-capsule` types the crate re-exports come from 0.8.0, so a caller that names either crate must
  move to the same versions. No source change in this crate.

## 0.0.9

- **The `produce` module: the Go module's producing calls.** `build`,
  `received`, `carry`, `who`/`can`/`did`/`audit`, `build_composition`,
  `digest_json`, `sign`, `seal`, `verify_capsule`, `verify_envelope`,
  `decode_payload`, `SigningIdentity` and the spec constants, with Capsule and
  Producer Envelope bytes identical to Go's; JSON nesting is capped at 128
  levels (Go: 1000). Nothing in it writes a ledger or store. Additive: `capsule::seal` and the ledger are unchanged.
- **`produce::build` is checked against Go's x-deal-v0 Capsules** (#385).
  Every step and report Capsule in evidencebook's deal baseline vectors
  (vendored under `tests/vectors/evidencebook-deal/`) is rebuilt from its
  members and payload digest, byte for byte and id for id.
- **Breaking: the `structure` module is gone; Class 1 verification is
  agent-action-capsule's** (#366). `verify::verify_offline` takes
  `structure_ok`, `capsule_id_ok` and `chain_ok` from
  `agent_action_capsule::verify::verify`, which recomputes `capsule_id` and
  checks chain-parent membership against the supplied ids. It still checks the
  COSE_Sign1 statement itself. `structure::check_structure`,
  `StructureReport`, `Finding`, `Severity`, `MAX_PATH_FINDINGS` and
  `MAX_DETAIL_CHARS` are removed: call `agent_action_capsule::verify::verify`
  instead. `verify_offline`'s findings are now the reference verifier's codes,
  written `check N: code: detail`. The crate now depends on
  `agent-action-capsule` 0.4.1, whose verifier keeps the bounds `structure`
  had on hostile numbers: at most 64 float and 64 unsafe-integer findings,
  each quoting at most 256 characters of its path.
- **A ledger in the standard storage layers** (#341):
  `ledger::Ledger::open_stores(log, artifacts)` keeps the ledger in a CLL
  entry log (`cll::log::EntryStore`: memory, jsonl, sqlite, mysql) plus a
  `capsule-emit-artifact` `Store`. Each record keeps its producer envelope and
  its signed statement as the unbound attachment `signed-statement`. Every
  `Ledger` method works on both layouts, and the same sealing sequence gives
  the same capsule IDs and lines. Chain linkage, the `capsule_id` recompute,
  padding shape and the statement are checked before every write and on
  reopen. A torn tail is the backends' to repair. An entry without a record,
  or a record the store refuses, fails `open_stores`. `LedgerLine::offset` is
  the log `seq` on this layout. Breaking for an exhaustive `match` on
  `LedgerError`, which is not `#[non_exhaustive]`: new variants
  `MissingRecord`, `Store`, `Log`, `AlreadyInLog` and `Envelope`.
- **Checkpoints in a CLL backend's state** (#341):
  `checkpoint::CheckpointState::load_log(log, log_id, cfg, signers)` folds
  leaves from any `checkpoint::CheckpointLog` (a CLL entry source with
  checkpoint state) and commits the MMR and each checkpoint's COSE form with
  `commit_cll`, so `agent_action_capsule::bundle::proof_source_from_cll` reads
  them. On load it checks every stored node against the entries and the
  checkpoint's COSE against the MMR at its size, and signs the JSON checkpoint
  record again with the signer whose key cut it (pass archived keys after a
  rotation). The same entries give the same root as `CheckpointState::load`.
  Breaking for an exhaustive `match` on `SubstrateError` or
  `CheckpointStateError` (neither is `#[non_exhaustive]`): new `SubstrateError`
  variants and `CheckpointStateError::Log`.
- **Witnesses on checkpoints in a CLL backend** (#346): `load_log` accepts
  `witness_urls`. Each cut gets one CLL witness row per URL (the URL is the
  `witness_id`) in the commit that persists it. The clock legs deliver each
  witness's rows in chain order, so a witness is sent a checkpoint only after
  it accepted the one before. The receipts are kept in the rows, and each one
  reads back with the value the witness issued. A receipt a CLL row cannot
  store holds that witness. `last_checkpoint().witnesses` lists receipts in
  `witness_urls` order and only for configured witnesses, where the flat
  layout uses arrival order. The flat layout's 409 handling is kept, with
  catch-up read from the rows. A URL that is not a CLL identifier, or one
  configured twice, is refused. `checkpoint::CheckpointLog` now also requires
  `cll::log::WitnessStateStore`, which every CLL backend implements.
- **`legacy_ledger`** (moved): `LegacyLedger`, the `capsules.jsonl` ledger as
  an artifact store and a CLL entry log, moved here from
  `capsule_emit_artifact::legacy` (feature `legacy`), because this crate now
  depends on `capsule-emit-artifact`. It is unchanged otherwise.
- Depends on `capsule-emit-artifact` 0.0.1, published on crates.io.

## 0.0.8

- **No longer depends on `evidencebook`** (#321): `cargo tree -p capsule-emit`
  holds neither `evidencebook` nor `evidence-request`, and one
  `checkpointed-local-log` (0.3.1). The padding module is this crate's own:
  `build_padding_record`, `check_padding_shape`, `is_padding`,
  `fresh_store_nonce` and the constants keep their names and output (the
  parity fixture's padded ids are reproduced through the builder), and
  `build_padding_record` now returns this crate's `jcs::JcsError`. New:
  `padding_record_with_nonce`, for checking against conformance vectors.
  `tests/padding_vectors.rs` checks the builder and the shape check against
  the agent-action-capsule Evidence Layer padding vectors (vendored in
  `tests/vectors/aac-evidence-layer-padding/`).
  `check_padding_shape` now also requires `record_type` `padding` and
  `epistemic_type` `producer_claim`, as the Evidence Layer draft does and as
  every known writer (this crate, evidencebook, capsule-cli) writes them.
- The checkpoint path sits on `checkpointed-local-log` directly, as the
  Python producer does, instead of on `evidencebook`'s `CllSubstrate` (#321).
  `checkpoints.jsonl`, `mmr_nodes.dat`, checkpoint roots, signatures, COSE
  wire forms and inclusion proofs are unchanged byte for byte
  (`tests/evidencebook_parity.rs`, now with and without padding). The
  `checkpoint` module's public types keep their names, fields, methods and
  serde shapes (`CheckpointRecord`, `CheckpointWitness`, `InclusionProof`,
  `CheckpointSigner`, `OpenReport`, `verify_inclusion`), but are now this
  crate's own types rather than `evidencebook::substrate`'s, so code that
  passed them to `evidencebook` directly needs converting. **Breaking for a
  custom `CheckpointSigner`:** `sign` now returns
  `Result<[u8; 64], CheckpointSignError>` (exported from `checkpoint`)
  instead of `evidencebook::substrate::SignError`; an implementation changes
  that one type name. Signing with an `ed25519_dalek::SigningKey` is
  unchanged. `SubstrateError` (what `CheckpointRecord::leaf_count` returns)
  is exported too.
- Requires `checkpointed-local-log` 0.3.1.
- `Ledger::lines` lists every line (padding included) in file order as
  `LedgerLine`s, with `read_line` and `read_statement` to read one back, and
  the reload check `check_statement_matches` is public. The
  `capsule-emit-artifact` crate's legacy backend builds on them.

- Canonicalization is the `agent-action-capsule` crate's (0.1), the Rust
  sibling of the Go, Python and TypeScript references, instead of
  `evidencebook::canonical` (#321). Every existing vector, fixture and ledger
  `capsule_id` is unchanged. Differences, all on inputs no vector uses:
  - `-0` is the integer 0, written `0`, as the references do. It was refused
    as a float when this crate was built alone (and accepted in builds with
    `arbitrary_precision`, see below), so behavior no longer depends on the
    build.
  - An integer too large for 64 bits is reported as an unsafe integer, not
    a float, by `jcs` and by the structure check.
  - **Breaking:** `JcsError::UnsafeInteger` no longer carries the integer
    (it was `UnsafeInteger(i128)`, which cannot hold every unsafe integer).
    `JcsError::FloatInDigest` and `NotSerializable` are unchanged.
  - `jcs::normalize` (the withdrawn format-2 normalization, unused here) is
    removed.
  - `compute_capsule_id` stays the ungated digest primitive: it still names
    records without `format_version`, such as padding records.
- **serde_json `arbitrary_precision` is now on** wherever this crate is
  linked: `agent-action-capsule` requires it, and Cargo turns a feature on
  for the whole build. A number then keeps its source text. Under that
  feature, `serde_json`'s own decoder reads an object holding its private
  number token (`{"$serde_json::private::Number": ...}`) as a number or
  refuses it, so every record this crate reads (ledger recovery, `lookup`,
  `read_line`, statement payloads, offline verification, the checkpoint
  fold, `verify_capsule`) now goes through the new `jcs::decode_record`
  (AAC's strict decoder), which reads it as the object the references see.
  Callers that parse records themselves should use it too.
  `LedgerError::Decode` is new, and
  `CheckpointStateError::MalformedLine::source` is now a
  `jcs::DecodeError` (was `serde_json::Error`).

## 0.0.7

No code changes from 0.0.6. The first crate release through the release-PR
workflow (see RELEASING.md).

## 0.0.6

The first release after 0.0.4. 0.0.5 was never published: everything listed
under it below ships in 0.0.6.

### Changed — BREAKING
- `anchor`: no default service. `impl Default for AnchorClient`,
  `DEFAULT_ANCHOR_BASE` and `DEFAULT_WITNESS_URL` are removed: build a client
  with `AnchorClient::new(url)` and the URL you choose (a public witness is,
  for example, `https://witness.agentactioncapsule.org`).
- `anchor::dispatch_base_for` is removed: registration reaches each configured
  witness at exactly its configured URL. It used to send a witness configured
  as `https://witness.agentactioncapsule.org` to
  `https://anchor.agentactioncapsule.org`; the witness host serves the same
  routes itself.

- `anchor`: a redirect is never followed (`AnchorClient` is built with
  `redirects(0)`): a 3xx is returned as `AnchorError::Status`, so a request
  never reaches a host the caller did not name.
- `anchor`: every response body is read up to `MAX_RESPONSE_BYTES` (1 MiB);
  a larger one is `AnchorError::TooLarge` (a new variant). An error body is
  read under the same cap and kept to 4096 characters in the error.

### Added
- `AnchorClient::base_url()`: the URL a client sends to, as given.

## 0.0.5 (never published; included in 0.0.6)

### Fixed
- `checkpoint`: a registration with any configured witness other than the
  library's default URL was sent to the default anchor
  (`https://anchor.agentactioncapsule.org`, through the `AnchorClient` the
  caller passed in) and its receipt filed under the configured URL. The chosen
  witness was never contacted, a witness that was down never showed as
  pending, and a node sent its checkpoints to a witness it had not configured.
  Each configured witness URL is now reached through its own client
  (`dispatch_base_for(ts_url)`: the URL itself, or the default URL's alias),
  so a request for one witness never goes to another and none goes to a
  witness that is not configured. The `anchor` argument of `tick`,
  `checkpoint_covering`, `reconnect`, `checkpoint_on_shutdown` and
  `retry_pending_witnesses` is no longer used to register and is kept so
  callers do not change. The Python package was already correct
  (`cll.checkpoint.emit.register_checkpoint` dispatches each URL itself).
- `checkpoint`: when a witness that had missed checkpoints was caught up, the
  receipts it returned for those earlier checkpoints were dropped. They are now
  recorded in `witness-backfill.jsonl` like any receipt that arrives after its
  checkpoint was written, so with record push on (every checkpoint a push-time
  cut) each checkpoint the witness holds reads as witnessed.
- `checkpoint`: the clock leg cut one interval late. A backlog that arrives
  between ticks starts its age clock at the next tick, a little after that
  tick's scheduled instant, so the tick one interval later measured an age just
  short of `cadence_seconds` and waited a further interval (10 to 15 minutes
  instead of 5 by default). `tick` now allows for that: 5% of the cadence, at
  least one second. The shared due rule is unchanged.
- `checkpoint`: a witness receipt obtained after its checkpoint was written (a
  push-time cut, offered on a later tick, or a retried registration) was kept
  only in memory, so `checkpoints.jsonl` readers and restarts never saw it. It
  is now recorded beside the checkpoints in `witness-backfill.jsonl`, one line
  per receipt, and merged back on load. A receipt is merged only when it is
  bound to that checkpoint (`mmr_size`, `root`, and `entry_hash` =
  `sha256(bytes.fromhex(digest))`); its signature is not checked here, since
  that needs the witness's pinned key. Reading keeps complete lines only, skips
  each unreadable line on its own, and a write after a torn tail starts on a
  new line.

### Added
- `checkpoint::{WITNESS_BACKFILL_FILE, WitnessBackfill, read_witness_backfills,
  effective_witnesses}`: read those receipts, and a checkpoint's own witnesses
  merged with the ones bound to it (one per witness URL; the Python ledger's
  witness-backfill entries play the same role).

## 0.0.4

Producer side only: this crate builds, validates and seals settlement legs; it
does not derive settlement states. Verify legs with the Python reference
(`capsule_emit.settlement.verify_settlements`).

### Added
- `settlement`: two-party settlement records ("Two-Party Settlement Records for
  Agent Payments", draft-mih-agent-settlement-records-00). `build_leg` builds and
  validates a leg's top-level `settlement` member (`terms`, `payer_observed`
  with `amount` + `routing_fee`, `payee_observed` with `received` +
  `receive_fee`, `delivered` with `direction` + `content_digest`);
  `structure_failures` returns the draft's failure codes; `seal_leg` seals a leg
  as a local record; `counterparty_reference` cites the other party's leg.
  Deriving the settlement states is the Python reference verifier's job; a
  conformance test seals the legs of a real two-node Lightning run (1,000 msat
  sent, 995 credited, 5 fee, four invoices) and checks that the reference
  derives `agreed` for each. Another test pins the producer to the draft's
  conformance vectors: for every record of the 19 cases, `build_leg` rebuilds
  the vector's leg (JCS-equal) or refuses it with the expected codes, the
  `capsule_id` recomputes, and the producer envelope re-signs byte for byte.
- `capsule::seal_local_record_with_members`: a local record with extra
  top-level members, refusing any that would replace a member this crate
  writes. `seal_local_record` is unchanged.

## 0.0.3 — unreleased

### Fixed
- Committed times (a record's `timestamp`, a citing record's `received_at`, a
  checkpoint's `timestamp` and so its COSE `issued_at`) are minute-granular
  whole seconds with no fraction (`2026-09-27T17:08:00Z`), not
  `2026-09-27T17:08:00.000Z`. The TypeScript CLL verifier holds RFC 3339 times
  to one normalized form (no trailing-zero fraction) and refused every
  checkpoint this crate cut. `utc_now_minute` and `coarsen_to_minute` changed;
  `utc_now_iso8601` (local state only) keeps milliseconds. Records already
  sealed keep their times and stay valid. A test holds fresh checkpoints and
  records to that verifier's rule.

### Changed
- Requires `checkpointed-local-log` 0.2.1. 0.2.0 encoded a COSE checkpoint's
  claims map in insertion order, which verifiers that require deterministic
  CBOR (the TypeScript CLL verifier) refuse. 0.2.1 encodes it in RFC 8949
  §4.2.1 order, byte-identical to the Python reference. Checkpoints this crate
  signed before stay valid for the Python verifier, and need re-signing for the
  TypeScript one. New tests pin the cross-language checkpoint vectors
  (`tests/vectors/cll-checkpoint/`) and check that the checkpoints this crate
  cuts, chained ones included, sign their claims in that order.

### Fixed
- A witness that missed checkpoints in this log's chain is caught up instead
  of refusing every later one. Push-time cuts are never offered on their own,
  and a registration that failed during an outage is superseded by the next
  checkpoint, so the witness could hold an older checkpoint than the one the
  offered checkpoint chains from and answer 409. On that 409 the crate reads
  the witness's last-accepted checkpoint from the body, sends every later
  checkpoint in `checkpoints.jsonl` in order, then resends the offered one;
  nothing is re-signed. A witness that already holds one of this log's own
  checkpoints at or past the offered one is dropped from pending. A witness
  holding a checkpoint this log does not have (at any size) stays pending, and
  the log says a node that lost its local state must start a new log id.

## 0.0.2

### Changed
- `structure` rejects a malformed `references[].retention` declaration (§5.5.5)
  in check 1, as the reference verifier does since agent-action-capsule#149.
  Within each entry, in the reference's order:
  - `retention` present but not a JSON object (null included): `field_not_object`,
    and nothing else in it is checked;
  - `declarant` absent or null: `missing_required_field`, as for
    `disposition.approver` (a null `declarant` gave `field_not_string` in 0.0.1);
  - `retained_until` or `not_retained_after` of the wrong type: `field_not_string`;
  - neither bound present: `retention_empty`.

  A record that 0.0.1 accepted can now be refused. (#240)
- Vendored conformance vectors: the Class 1 capsule set is pinned to
  agent-action-capsule commit `6470239`, which adds the six `neg-retention-*`
  cases. (#240)

## 0.0.1 — 2026-09-29

First release: the Rust sibling of the Python `capsule-emit` package.

### Added
- `capsule`: seal a format-4 capsule from the core members plus caller-supplied
  `compute_attestation` extension members (committed in order, never
  interpreted; a key that collides with a core member is refused);
  `seal_local_record`; the inline producer envelope. (#230)
- `ledger`: the durable local ledger, with a chain-link check, restart and
  torn-write recovery, and caller-defined indexes. (#230)
- `jcs`, `cose`, `keys`, `checkpoint`, `padding`, `anchor`, `verify`,
  `sequence`, `timestamp`, and the `verify_capsule` binary. (#230)
- `structure`: the Class 1 checks on a capsule's own bytes (§6, no store): every
  error the reference verifier raises without a store, in its order and with
  its codes, plus its one defensive warning. `verify_offline` gates on it.
  Bounded on untrusted input. (#236)
- `structure` refuses a value of the wrong JSON type in a string-typed field
  with `field_not_string` (check 1), for the same fields and in the same order
  as the reference verifier (agent-action-capsule#147, #148). (#239)
- Vendored, checksum-gated conformance vectors: the agent-action-capsule Class 1
  capsule set and the provenance-mode set. (#236, #239)

### Fixed
- A path quoted in a `structure` finding is clipped as it is built, so a long
  key costs only what is kept. (#237)
