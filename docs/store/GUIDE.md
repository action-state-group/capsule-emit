# evidencebook SDK guide

This guide starts with three calls that cover the common case, then walks the SDK as
six paths, in the order a developer meets them.
Each path names the functions it uses and the runnable Go `Example` that shows
it. The API reference is the package documentation on pkg.go.dev:

- [`github.com/action-state-group/evidencebook`](https://pkg.go.dev/github.com/action-state-group/evidencebook)
- [`github.com/action-state-group/evidencebook/report`](https://pkg.go.dev/github.com/action-state-group/evidencebook/report)
- [`github.com/action-state-group/evidencebook/agentact`](https://pkg.go.dev/github.com/action-state-group/evidencebook/agentact), the root module's package that records your agent's acts and evaluates a capsule-engine rules pack over them; the examples that run capsule-engine live there, so the root package imports no engine

Every Example below renders there with its output, from v0.9.0 for the root
module and `report/v0.3.0` for the report module. Path 4's Example renders
from v0.13.0, Path 5's from the first release after v0.13.3, and package `agentact`'s
from the first release after v0.26.0. To run them from a
checkout:

```bash
go test -run 'Example_joinTheLoop|ExampleBook_SealResult|ExampleBook_Respond' -v .
go test -run 'ExampleEvaluatePack|Example_staple|Example_admitAPeer' -v ./agentact
```

Path 4's Mesh History also runs in Rust, from `rust/`:

```bash
cargo test --locked -p evidencebook-interop --test mesh_history -- --nocapture
```

Every Example but `agentact`'s `ExampleEvaluatePack` reads a corpus file from its module's `testdata/` by its path
and runs under `go test` in CI, so the guide, the CI run and the vectors are
the same files.
[VECTORS.md](../VECTORS.md) lists where each set comes from.

## Install

Requires Go 1.27 or newer. In an existing Go module, or a new one (`go mod init example.com/demo`):

```bash
go get github.com/action-state-group/evidencebook@latest
```

The report builder is its own module, so the root module does not depend on
capsule-cli or the viewer. Add it only for path 2:

```bash
go get github.com/action-state-group/evidencebook/report@latest
```

## Start here: three calls

Three calls cover the common case: record an act, get the report, open a
deal. This section only points to them; each is described where it lives.

`agentact.RecordAct` and `agentact.EvaluatePack` are on `main` and ship in the first release
after v0.26.0; the v0.26.0 module does not have them. Until that release,
`go get github.com/action-state-group/evidencebook@main` gets them.

| Call | What it does | Where |
|---|---|---|
| record an act | `agentact.RecordAct` seals one act of your agent, in capsule-engine's action form (the JSON `capsule-engine check --action` reads), as an `agent_act` record, a producer claim (your own word, which no one else has checked) | root module (package `agentact`) |
| get the report | `agentact.EvaluatePack` runs a capsule-engine rules pack over those acts, then seals the Evidence Result and returns the bundle rooted at it; `report.Build` renders that bundle under `report.View{Card: "obligation", ContractReport: true}`, and `report.SealPage` seals the page | root module (package `agentact`), then the report module ([Path 1](#path-1-write-a-terms-pack-and-seal-a-result), [Path 2](#path-2-build-a-report)) |
| open a deal | `deal.Open` opens a deal store on your shelf; `Store.Offer` seals an offer to send whole; each side records what it receives from the other with `Shelf.Receive` and `Store.NoteReceived`; `Store.Agree` then seals the holder's agreement to the offer, which opens the deal book and cites the deal's admission decision (`Store.Admit`), the acceptor first and the offerer once it holds the acceptor's agreement ([package `deal`](https://pkg.go.dev/github.com/action-state-group/evidencebook/deal)); `capsulectl deal offer`, `deal receive` and `deal agree` do the same from the command line | root module (package `deal`) |

After deal.open, the rest of the Deal API is package
`deal` too:

| Design call | Go | What it does |
|---|---|---|
| deal.check | `Store.Check` | seals the caller's check and verdict; it evaluates nothing, and the verdict's rules members are the caller's claim (the library runs and attests no rules). The approval is sealed with `Store.SealJournal` |
| deal.perform | `Store.Perform` | seals an act resting on a passing check whose verdict has its approval (the person's own, or under their standing intent); the first act waits on the other side's stamp proof |
| deal.settle | `Store.SendPayment`, then `Store.Settle` | a payment the holder makes: opened before the rail, sealed as the payer leg when the rail answers; `Store.Settle` alone seals what the holder received |
| deal.statement | `Store.Statement` | says how rows went |
| deal.dispute | `Store.Dispute`, `Store.WithdrawDispute`, `Store.Challenge` | disputes a row before the agreement's adjudicator, takes the dispute back, or challenges a ruling |
| deal.status | `Store.Status` | the deal book's status value now |
| book.admit | capsule-engine's admission evaluation, sealed with `Store.Admit` | the decision an agreement cites |
| book.card | `Cadence.HistoryCard` | a book's history card |
| book.ask | `Book.Request`, then `Book.RecordResponse` | asks a counterparty for evidence and keeps its answer |
| book.answer | `Shelf.Respond` | answers a request |

Example: [a deal from offer to status](https://pkg.go.dev/github.com/action-state-group/evidencebook/deal#example-package-ADealFromOfferToStatus)
(`deal/example_test.go`). It opens a deal between two shelves, checks,
approves and performs a delivery, and reads the deal's status, importing
only this module.

Example: [`EvaluatePack`](https://pkg.go.dev/github.com/action-state-group/evidencebook/agentact#example-EvaluatePack)
(`agentact/example_frontdoor_test.go`). It records three purchases and evaluates them
under capsule-engine's Everyday Rules 0.3.8 (`pack.LoadEveryday038()`). Its
acts are written in the Example, not read from `testdata/`.

The rules capsule-engine's packs carry read an act's commerce fields: amount,
currency, target and action class. On an act without them, such as a reply
the agent sent, most rules do not apply. A rule that does not apply gives no
claim and counts as excluded, never as met. Rows the engine reports that are
no rule of the pack are left out. When no rule of the pack applies to any act,
`EvaluatePack` reports that there is nothing to report (`ErrInvalid`) and
seals nothing. `RecordAct` refuses an act the engine cannot read; the book
itself does not check the `agent_act` type, so an act appended with
`Book.Append` directly is not checked, and `EvaluatePack` refuses a book that
holds one it cannot read (`ErrInvalid`, naming the record).

The bundle `EvaluatePack` returns carries every act in the book in full:
amount, currency, target, operator, developer and every other member. Share
it, or the page built from it, only with someone who may see all of them.

## Path 0: join the loop

`record`, then `request`, then `verify`, then `doctor --probe`.

| Step | Function |
|---|---|
| record | `Book.Append` seals an action as an Agent Action Capsule; `Book.Checkpoint` checkpoints the book |
| request | `Book.Request` records that you are asking before you send, and returns the octets to send |
| verify | `Book.RecordResponse` checks the reply under the responder's pinned keys (`ResponderKeys`) and records the outcome: an artifact, a signed refusal, or a reply that failed verification. `Book.RecordAbsence` records that no reply came in the window |
| doctor --probe | `Book.Doctor` lists what your node would emit: what is self-attested, unwitnessed, `NOT_CHECKED` or unsupported. With `DoctorOptions.Probe` it asks your own responder as a stranger and compares the answers with the advertised policy; a book that serves `standard_history/1` also reports the card a signed requester receives (`probe_standard_history`, the card in `card`), built in-process. It seals nothing |

Example: [`Example (JoinTheLoop)`](https://pkg.go.dev/github.com/action-state-group/evidencebook#example-package-JoinTheLoop)
(`example_guide_test.go`). Bob asks Alice for the request draft's vector
`pos-derivation-history-card`, verifies her answer, and Alice runs the doctor
with a probe.

On the command line, `capsulectl book doctor --probe` runs the same check over
a book profile. It is in capsulectl-book `capsulectl/v0.1.0-rc24` and later, a
release candidate (pre-release).

A book that holds a disclosure policy (`Book.AdoptPolicy`; "evidencebook default v1" for a
person or a node) answers under it, and `Doctor` adds one `setting_*` finding per row of
`DisclosurePolicy.Rows`, the rows the settings page shows, so the page and the probe cannot
disagree on what a setting sends. `DoctorOptions.As` is `stranger` (public questions only) or
`signed` (also the standard card a signed asker receives). A change is a `policy-change/v1`
block, applied with `Book.ApplyPolicyChange` as one sealed record per field; a stale round or a
never-list item is refused and seals nothing.

`Doctor` reports a list of findings and never a score. `NOT_CHECKED` means the
check was not run, never that it passed or failed.

## Path 1: write a Terms Pack and seal a Result

Writing a Terms Pack and the pack verbs are not part of this module. Of
evaluation, it wraps one case: `agentact.EvaluatePack` runs capsule-engine's rules
engine (`guard`) over the acts `agentact.RecordAct` sealed ("Start here" above).
Everything else is outside this module:

- **Packs and evaluation:** [capsule-engine](https://github.com/action-state-group/capsule-engine)
  implements them. Its public Go module is
  `github.com/action-state-group/capsule-engine/go` ([go/README.md](https://github.com/action-state-group/capsule-engine/blob/main/go/README.md)).
  Its package `pack` loads a pack and its definitions at their digests, and
  its package `guard` runs a pack's checks and writes the per-rule report.
- **Judges:** [evidencebook-skills](https://github.com/action-state-group/evidencebook-skills)
  supplies the judges and the Terms Packs' `pack-source.yaml` sources.
- **Not yet shipped:** the pack authoring verbs (`init`, `lint`, `test`,
  `publish`, `run`, `compare`), tracked in
  [evidencebook-skills#56](https://github.com/action-state-group/evidencebook-skills/issues/56),
  and one pack format for live and after-the-fact packs, tracked in
  [capsule-engine#252](https://github.com/action-state-group/capsule-engine/issues/252).

What this module does is seal the Result an evaluator produced:
`Book.SealResult` records an Evidence Result v0 document as one
`evidence_result` record about the contract it reports, and makes sure a
checkpoint covers it, so a bundle can be built on it at once.

Example: [`Book.SealResult`](https://pkg.go.dev/github.com/action-state-group/evidencebook#example-Book.SealResult)
(`example_guide_test.go`). It seals the expected Result of the Deal Reconcile
Contract's vector `pair-matched`.

## Path 2: build a Report

`report.Build` renders a verified, Result-rooted Evidence Bundle v2 into one
offline HTML page under a `report.View`. It verifies before it renders, reads
only the bundle it is given, and refuses to write a page for a bundle that is
not `VALID`, while still saying what it found. A view can carry a wording
layer (`View.Wording`, an `aac.wording-pack/v0` pack over the viewer's own
words), select the contract report (`View.ContractReport`), and carry the
compiled Evidence Contract the Result cites (`View.Contract`, pinned to its
digest like the wording layer), from which the contract report reads each
row's tier. Without a contract, every row's tier is undecided, never
must-have. Like a page with a wording layer, a page built with a contract
gets no permalink.
`report.SealPage` seals the page's digest in the holder's book, and
`report.CheckPage` later tells whether a page file is one the book sealed.

Examples, in package `report` (`report/example_test.go`):

- [`Build`](https://pkg.go.dev/github.com/action-state-group/evidencebook/report#example-Build)
  renders the monthly-outcome presentation fixture and writes exactly the
  committed page.
- [`Build (Wording)`](https://pkg.go.dev/github.com/action-state-group/evidencebook/report#example-Build-Wording)
  renders the same fixture as the contract report, worded by a layer.
- [`Build (Incomplete)`](https://pkg.go.dev/github.com/action-state-group/evidencebook/report#example-Build-Incomplete)
  gets no page for an `INCOMPLETE` bundle, and reports what is unmet.
- [`SealPage`](https://pkg.go.dev/github.com/action-state-group/evidencebook/report#example-SealPage)
  seals a page and checks it, untouched and changed.

On the command line these are `capsulectl book report build --seal` and
`capsulectl book report check`. Like the doctor, they are in capsulectl-book
`capsulectl/v0.1.0-rc24` and later.

## Path 3: serve a History

`respond`, with `request` and `verify` on the other side.

| Step | Function |
|---|---|
| answer | `Book.Respond` answers request octets as received, in the same encoding: a signed envelope carrying the canonical Artifact, or a signed refusal with exactly one registered reason |
| who is answered | `RespondOptions.AuthenticatedRequester`, set only from the transport's own authentication. With it empty, only the `checkpoints` subject (and a `checkpoint_range`) and the `history_card/1` and `history_card/2` derivations pass the authorization gate (the request can still be refused for its subject, coverage or the unsigned-ask limit); every other subject gets a signed refusal |
| what is shared | `SharePolicy` (`DefaultSharePolicy` answers counterparties) |
| a History for one recipient | `Book.RegisterDerivation` registers a derivation definition; its identifier binds the document alone, and only its recipient is answered |
| carriage | `Book.A2A` and `Book.MCP` carry the same Artifact, byte for byte |

Example: [`Book.Respond`](https://pkg.go.dev/github.com/action-state-group/evidencebook#example-Book.Respond)
(`example_guide_test.go`). It answers every malformed case of the request
draft's corpus with the reason the vector states, then registers the
derivation vectors' definition `for-alice` and serves it to its recipient
only.

To check these answers with a verifier you wrote yourself, follow
[THIRD-PARTY-VERIFIER.md](THIRD-PARTY-VERIFIER.md).

## Path 4: History cards that staple

Each party keeps its own shelf and answers its own History. A relying party
staples two parties' evidence of one deal by composing their answers and
joining them on the deal id. Design note
[#254](design/254-shelf.md) §3 gives the reasons.

| Step | Function |
|---|---|
| a shelf | `OpenSQLiteShelf` opens one file for every log a key answers for; `Shelf.Open` opens a book in it, one per deal (`deal/<deal_id>`) and one for what the agent does outside any deal |
| a deal step | `dealprofile.StepCapsule` gives the Capsule of an x-deal-v0 step, which carries the deal id as its `deal_id` member, and `Book.AppendCapsule` commits it as the book's record |
| the cadence | `Shelf.Cadence` and `Cadence.Tick` commit every book's checkpoint under one tick checkpoint at each tick |
| `history_card/1` per log | `Book.Respond`, as in path 3: each log answers for its own stream |
| `history_card/2` for the profile | `Cadence.HistoryCard2(ctx, n, window)` returns the cadence log's sampled card (Evidence Request -03, `history_card/2`) as of a tick as a `Staple`, which `CheckStaple` accepts for the shelf signer: the deal profile's offer staples carry it (the Mesh node's inference-service History, below, is separate). It reads only the sampled ticks, so it has no tick cap; window 0 is `DefaultHistoryWindow`. `Cadence.HistoryCard` (`history_card/1`, which lists every tick and returns `ErrOverLimit` past `DefaultMaxAnswerItems` ticks) and `Book.Staple`'s `history_card/1` and `standard_history/1` are deprecated |
| a History over books at a tick | `Cadence.StandardHistoryAnchor` gives the tick's anchor and how far each book is committed; `dealprofile.StandardHistoryDeal` gives one deal entry per deal book; `DeriveStandardHistory` derives the `standard_history/1` card, and agent-action-capsule's `standardhistory.Check` checks it |
| the Mesh node's History, in Go | `Example (Staple)` derives the period counts over the Mesh stream, embeds the stream's `history_card/1`, signs the envelope under the node's key and checks it with agent-action-capsule's `inferencehistory.Evaluate` (go v0.20.1, which reads the COSE checkpoints of a real card); the Example prints each property's verdict |
| the Mesh node's History, in Rust | agent-action-capsule's Rust `inference_history` (crate 0.10.0, feature `inference-history`): `Definition::from_document` checks the definition, `period_counts` and `artifact` derive an `inference-service-history/0` Standard History over the stream at a period-boundary checkpoint, with the stream's `history_card/1` embedded unchanged, and `check_artifact` checks it |
| each party's half | `Book.Bundle` gives an Evidence Bundle rooted at the party's record of the deal |
| the staple | agent-action-capsule's `bundle.ComposedDigest` and `bundle.VerifyComposed` build and verify a `composed/v1` block (Evidence Bundle -02, "The composed/v1 Extension") whose members are the parties' Bundles |

Example: [`Example (Staple)`](https://pkg.go.dev/github.com/action-state-group/evidencebook/agentact#example-package-Staple)
(`agentact/example_staple_test.go`). A Goose agent buys inference from a Mesh node.

- **The Goose agent** keeps a book for the deal, a node book and the
  cadence. Each book answers `history_card/1`, and the agent's
  `standard_history/1` card is as of a tick, with every property passing.
- **The Mesh node's** whole history is one stream, which answers
  `history_card/1` at its own checkpoint.
- **The relying party** composes the two halves and joins them with
  `pre_agreed_identifier`. The join compares the SHA-256 of the `deal_id`
  member of each half's root record. It derives `agree`, and because the
  two halves declare different custody domains, `corroborating`.
- **One operator's two keys.** The Mesh node's operator also runs a Goose
  agent under a key of its own. The two keys are joined only by a
  `controller_binding` join, through a binding record both keys signed with
  the claim `same_controller_asserted` (controller-binding-v0). The join
  derives `agree` but is reported `redundant`: one controller's keys
  confirm nothing about each other. Without the binding record the join is
  `not_derivable`. A controller binding never joins counterparties.

`shared_artifact_digest` links two records only when both cite the same
artifact's digest, such as the agreed terms. It is not how this example
joins the halves; the deal id is.

The same reference in other languages:

- **Goose, many books at a tick, in Python:**
  [`python/examples/goose`](../python/examples/goose/README.md), a client of
  the capsulectl deal plugin. CI checks each card it writes with Go
  (`capsulectl-deal verify --bundle`).
- **Mesh, one stream, in Rust:** a capsules-plugin node keeps its chain on
  its shelf from release v0.1.11
  ([capsules-plugin#213](https://github.com/Mesh-LLM/capsules-plugin/pull/213)).
  Its History, `inference-service-history/0`, is derived and checked outside
  the plugin by the library a capsules-plugin node now calls
  ([capsules-plugin#246](https://github.com/Mesh-LLM/capsules-plugin/pull/246)):
  [`rust/interop/tests/mesh_history.rs`](../rust/interop/tests/mesh_history.rs)
  (CI runs it). A node serves 12 exchanges in its first week (9 of
  `model-a`, 3 of `model-b`) and 18 in its second (6 and 12), cuts a
  checkpoint at each week's end, and answers `history_card/1` at the second.
  The example derives the History under the definition a Mesh node serves
  (`testdata/mesh-history/service-history-1.json`, named by
  `cbc96d80…`) and checks it. The checked properties are `definition_form`
  and `definition_binding` (the History names that definition), the members
  and `history_card_digest`, the coverage declaration, `period_alignment`
  (both closed weeks, none left out), `period_anchor` (the anchor is on a
  Monday boundary) and `period_floor`. Under the floor of 5 the first week's
  `model-b` is withheld, and its `model-a` with it, since either published
  beside the total of 12 would give the other away; the second week
  publishes 6, 12 and 18. The checker reads the checkpoints from the card the
  History embeds. A History with its first week dropped fails
  `period_alignment`; an anchor off a boundary is refused when deriving
  (`policy_declined`) and fails `period_anchor` when a checker is handed it.
  The embedded card's checkpoint signatures, consistency proofs and witness
  receipts are checked as the `history_card/1` is, not by this library.

### What is not defined yet

- **A History answer as a `composed/v1` member.** A member is an Evidence
  Bundle, a refusal or an absence, and a join reads the member's root
  record. Whether a History answer can be a member, and what its root
  record would be, is not stated (design note [#254](design/254-shelf.md) §9, door
  [D4](design/254-shelf.md#9-one-way-doors)). Until it is, the staple joins
  the parties' halves of the deal, and each party's History is checked on
  its own.

## Path 5: admit a peer

A relying party decides whether to deal with a counterparty from the
counterparty's History, under a policy it holds: an admission pack. The
evaluator is capsule-engine's `admission` package
([`go/v0.3.0`](https://pkg.go.dev/github.com/action-state-group/capsule-engine/go/admission));
this SDK supplies the verified card going in and the book that keeps the
decision coming out. The result is a verdict (GO, ASK, LIMIT or NO) and the
rows behind it, each row one property of the record checked, not a
score.

| Step | Function |
|---|---|
| receive and verify the staple | `CheckStaple` (presenter, request, card form), then the card's own properties with `standardhistory.Check` (agent-action-capsule) and, for a Mesh node's card, `inferencehistory.Evaluate`, as in path 4 |
| the card as evaluator inputs | `admission.StandardHistoryCounts` reads a `standard_history/1` card's bands and disputes, `admission.InferenceServiceHistoryCounts` a Mesh node's served periods; the caller fills the rest of `admission.Inputs.Card` (State, the first and latest checkpoint times, witness, controller, Claims, Receipts) from what it verified, and supplies `Inputs.Now`, `Amount`, `Currency` and `Asks` |
| the pack | `admission.Load`, or `admission.LoadPinned` to refuse any pack but the one named by id and digest |
| evaluate | `admission.Evaluate(pack, inputs)` returns the `Decision` |
| an ASK | each `Decision.Asks` entry names the derivation to ask for and a deadline; `Book.Request` records the request and returns its octets to send, and `Book.RecordResponse` or `Book.RecordAbsence` (after the deadline) records what comes back (the requesting side of path 3) |
| seal the decision | `Decision.Block` is the `admission_decision` block; its `reads` holds the policy only, so the caller appends the card it read, by a commitment of its own choosing, before `Book.Append` commits it as the book's record and `Book.Checkpoint` cuts a checkpoint over it |

**What the builder writes.** The pack's rows and thresholds: which properties a
deal of which value needs, the per-band ladder, the trust roots and the ask
budget. `admission-baseline@1` is the baseline.

**What the evaluator computes.** `admission.Evaluate` gives the deal's value band
and tier, whether the card is fresh as of the caller's clock, each row's count
and denominator, and the asks. The evaluator reads nothing but its inputs: it fetches and verifies
nothing, so a card that was not verified is passed as `unverifiable`, never
guessed.

Example: [`Example (AdmitAPeer)`](https://pkg.go.dev/github.com/action-state-group/evidencebook/agentact#example-package-AdmitAPeer) (`agentact/example_admit_test.go`). It runs
`admission-baseline@1`'s fixtures (`testdata/admission-baseline/`, from
capsule-engine) for a deal of 20,000 sat:

- **GO.** `t1-stranger-climbs-on-its-own-card`: a stranger with a fresh,
  witnessed card whose claims held (12 of 14) is admitted at tier T1.
- **ASK.** `t1-no-card-asks`: with no card the decision is ASK at T0 and it
  derives one request for `served_summary/1` within 86,400 seconds.
- **LIMIT.** `t1-card-refused-limits`: the counterparty refused that ask, so
  the deal is limited at T0. A refusal limits and never bans.

It seals the GO decision in a book. The staple it verifies first is the
`standard_history/1` vector of `testdata/staple/staples.json`; the three
decisions read the cases' inputs, not that staple's counts.

### A Mesh node

The same path admits a Mesh node from its `inference-service-history/0`
answer. `Example (Staple)` (path 4) continues into it: after `inferencehistory.Evaluate`
accepts the node's History, the Goose agent passes the definition, the
artifact, the node's checkpoints and the `expected_pin` it sent to
`admission.InferenceServiceHistoryCounts`, which reads the node's own weekly
served counts (no record text, no LLM) and refuses the answer with the History
property named if one does not hold. The result goes in `Inputs.Card.Served`;
the caller sets the card's state and checkpoint times as in the table above.
The pack is `admission-node-baseline@1` (`testdata/admission-node-baseline/`).

What the decision shows is per property, not a score: the node's served counts
are labelled self-reported (a node's statement about itself), the decision's
coverage population is `NOT_CHECKED`, and exchanges the counterparty confirmed
are a separate row (`confirmed-exchanges`) that is never added to served
counts. The Example prints two deals against the node's one closed week (12
exchanges served):

- **GO.** A 5 USD deal passes the deny-list row and is admitted at T0.
- **LIMIT.** A 12 USD deal needs served exchanges in at least 2 of the last 4
  weeks (`served-periods`); the node has 1 of 4, so that row fails. The
  `witness-receipts` row is `not_read`, because this caller counted no receipts,
  and a `not_read` row limits the deal the same way: a node with enough weeks
  would still be limited here until the caller supplies receipts.

A card the History check rejected, or that `InferenceServiceHistoryCounts`
refuses, goes in as `CardUnverifiable`, never guessed. When the counts reader
refuses it, the refused property is `Card.Reason` (a wrong `expected_pin`
gives `anchor_match`) and the `card-verified` row records it. The `Example`
runs both: a 12 USD deal on such a card is asked for a new card (ASK at T0)
and the 5 USD deal is unchanged.

## Path 6: ask for a report over a holder's records by Terms Pack digest

A requester names a Terms Pack by the digest of its compiled definition in an
Evidence Request's `derivation` (ER -03 §Derivation). The holder sends only the
fields the pack declares it reads, with proofs; the requester runs the pack,
signs the Result and builds one Evidence Bundle that carries the Result and the
`contract-report/v1` view, which `capsulectl verify` checks and the report page
renders.

| Step | Who | Function |
|---|---|---|
| opt the digest in | holder | `Book.RegisterDerivation` with the compiled definition as `Document`, the requesters it is granted to (`Recipient`, `Recipients`), the subject forms, the fields the pack reads (`Fields`: header members or paths such as `statement.generated_at`) and `Proofs: true`. A digest not registered is refused `derivation_unsupported`; a requester not granted, `not_authorized` |
| answer | holder | `Book.Respond`: the answer is the registered derivation's artifact, the declared fields of each record at the coverage anchor, with the anchor's signed checkpoint and one inclusion proof per record |
| ask and keep the answer | requester | `Book.Request`, then `Book.RecordResponse`, which checks the answer and keeps the holder's signed reply |
| the inputs | requester | `Book.DerivedInputs` reads the recorded, verified answer; it refuses a refusal, a failed answer and a registered token |
| the report | requester | `Book.ReportFromDerivation` takes the Result the caller's evaluator returns, checks it with the whole Evidence Result v0 gate (schema and cross-claim rules) and that its claims cite exactly the response record, seals it once however many callers ask, and builds the bundle with every payload and `contract-report/v1`. `ReportOptions.Derivation` must be the digest of the pack the evaluator runs, the one the holder answered |

What the report may claim: the records are in the holder's log at a signed
checkpoint (each digest's inclusion proof is checked), and the field values are
what the holder attested for them. A projection of declared fields cannot be
bound to a record's digest without the record, so the values are the holder's
word; and the proofs show the rows given are in the log, never that no row was
left out. The Result is the requester's, signed by its own book; the holder
signed the inputs. The module runs no pack: the evaluator is the caller's
(`capsule-engine` for its packs). An answer without proofs (a pack registered
without `Proofs`) is refused for a report unless `ReportOptions.AllowUnproven`
is set, and then the Result's view title must begin with `UnprovenInputsTitle`,
so the page never reads as a report over proven inputs. A holder reporting
over its own records builds the Result and bundle itself (`Book.SealResult`,
`Book.Bundle`) and needs none of this. The page's words come from the Result's
view and the viewer's wording pack, not from this package. Until the interop profile defines
record-set material (agent-action-capsule#668) the proofs use the existing
`cll-checkpoint` and `cll-inclusion-proof` kinds, and a verifier that does not
read them reports `anchor_inclusion` NOT_CHECKED.

Tests: `TestTermsPackReportEndToEnd` (root package) answers, records, reports and
verifies a five-row pack; the report module's
`TestDerivedReportBundleRendersAsTheReportPage` renders the same bundle, which the root test holds to what the producer builds,
(`report/testdata/derived-report/bundle.json`) with no unsupported claim.

## Other languages

The Rust crate (`rust/evidencebook`) and the Python package
`capsule-evidencebook` (`python/`) implement the book and the request
interaction with the same records and reply octets, and are checked against
the same vectors. The README's
[Other implementations and parity](../README.md#other-implementations-and-parity)
section lists the shared checks.
