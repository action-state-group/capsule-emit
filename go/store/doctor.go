// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
)

// Doctor checks, one finding each, in the order Doctor reports them.
const (
	DoctorSelfAttested      = "self_attested"
	DoctorControllerBinding = "controller_binding"
	DoctorCheckpoint        = "checkpoint"
	DoctorWitnessed         = "witness"
	DoctorNotChecked        = "not_checked"
	DoctorUnsupported       = "unsupported"
	DoctorSharing           = "sharing"
	DoctorPolicyCommitment  = "policy_in_commitment"
	DoctorStrangerView      = "stranger_view"
	DoctorIdentifiedView    = "identified_view"
	DoctorProbeCheckpoints  = "probe_checkpoints"
	DoctorProbeHistoryCard  = "probe_history_card"
	DoctorProbeStandardCard = "probe_standard_history"
)

// Doctor finding states. NOT_CHECKED means what it means everywhere: the
// check was not run, never that it passed or failed.
const (
	DoctorStateSelfAttested = "self_attested"
	DoctorStateUnbound      = "unbound"
	DoctorStateNone         = "none"
	DoctorStatePresent      = "present"
	DoctorStateMissing      = "missing"
	DoctorStateWitnessed    = "witnessed"
	DoctorStateUnwitnessed  = "unwitnessed"
	DoctorStateNotChecked   = "NOT_CHECKED"
	DoctorStateUnsupported  = "unsupported"
	DoctorStateOn           = "on"
	DoctorStateOff          = "off"
	DoctorStateAnswered     = "answered"
	DoctorStateMatch        = "match"
	DoctorStateMismatch     = "mismatch"
)

// DoctorFinding is one line of a doctor report. A report is a list of
// findings and nothing else: no score, rank or grade is computed from it.
type DoctorFinding struct {
	Check  string `json:"check"`
	State  string `json:"state"`
	Detail string `json:"detail"`
	// Records names what shows the finding: record ids, a binding digest,
	// or an envelope's anchor.
	Records []string `json:"records,omitempty"`
	// Card is the standard_history/1 card exactly as the book serves it to
	// a signed requester (the probe_standard_history finding only).
	Card json.RawMessage `json:"card,omitempty"`
}

// DoctorWitness is what the host knows of one witness delivery of this
// book's checkpoints: the witness, the checkpoint's tree size, and whether
// a receipt is held for it.
type DoctorWitness struct {
	Witness  string
	TreeSize uint64
	Receipt  bool
}

// DoctorTransport carries one request to this node's own responder and
// returns its reply, as a stranger would send and receive it. It must not
// authenticate the request: an authenticated request is sealed by Respond.
type DoctorTransport func(ctx context.Context, request Message) (Message, error)

// DoctorOptions is what Doctor reads besides the book.
type DoctorOptions struct {
	// Policy is the sharing policy this node advertises and answers under.
	Policy SharePolicy
	// ControllerBindings are controller binding records (controller-binding/0)
	// the host holds, as delivered.
	ControllerBindings []json.RawMessage
	// Witnesses are the host's witness deliveries; none means the book is
	// not delivered to any witness.
	Witnesses []DoctorWitness
	// Probe, when set, asks the node's own responder for checkpoints and
	// then history_card/2, as a stranger, and verifies both answers.
	// history_card/1 is still answered but no longer asked (Steven's
	// simplification ruling, Q3). A book
	// that serves standard_history/1 also reports the card a signed
	// requester receives, built in-process by the serve path's own decision
	// and builder, so doctor seals nothing.
	Probe DoctorTransport
	// Keys are the responder keys this node advertises, which the probe
	// verifies under. Either left empty is this book's own key.
	Keys ResponderKeys
	// As is who the probe answers for: DoctorAsStranger asks only the
	// public questions, DoctorAsSigned also renders what a signed asker
	// receives (the standard card, built in-process, sealing nothing).
	// Empty is DoctorAsSigned, as before the option existed.
	As string
}

// Who a doctor probe answers for.
const (
	DoctorAsStranger = "stranger"
	DoctorAsSigned   = "signed"
	// DoctorSettingPrefix starts the check of each settings row, the same
	// rows (DisclosurePolicy.Rows) the settings page shows.
	DoctorSettingPrefix = "setting_"
)

// Doctor inspects this book and returns a list of findings: what is
// self-attested, unwitnessed, NOT_CHECKED or unsupported; whether the
// signing key is bound to a controller; whether sharing is on and whether
// the policy is in a commitment; and what a stranger and an identified
// requester would receive. With opts.Probe it asks the node's own responder
// as a stranger and compares the answers with the advertised policy. Both
// subjects it asks are public under every policy, so a match shows what a
// stranger is served; it does not show what an identified requester is.
//
// Doctor seals nothing and never forces a checkpoint. The identified view
// is computed from the policy, not asked over the wire: Respond seals a
// record for every authenticated requester.
func (b *Book) Doctor(ctx context.Context, opts DoctorOptions) ([]DoctorFinding, error) {
	b.mu.Lock()
	// A book that holds a disclosure policy answers under it: the record,
	// not a separate file, is what each setting sends.
	log := b.logLocked()
	b.mu.Unlock()
	held, hasPolicy, err := policyInForce(log)
	if err != nil {
		return nil, err
	}
	if hasPolicy {
		opts.Policy = held.overlay(opts.Policy)
	}
	if err := opts.Policy.Validate(); err != nil {
		return nil, err
	}
	if opts.As != "" && opts.As != DoctorAsStranger && opts.As != DoctorAsSigned {
		return nil, fmt.Errorf("%w: doctor --as is %q or %q, not %q", ErrInvalid, DoctorAsStranger, DoctorAsSigned, opts.As)
	}
	b.mu.Lock()
	var heldPolicy *DisclosurePolicy
	if hasPolicy {
		heldPolicy = &held
	}
	pack, _, err := effectivePolicy(b.responder, opts.Policy, heldPolicy)
	if err != nil {
		b.mu.Unlock()
		return nil, err
	}
	findings, latest, err := b.doctorLocked(ctx, opts, pack)
	if err == nil && hasPolicy {
		for _, row := range held.Rows() {
			// The host's pack, not this setting, sets the strangers' budget.
			if b.responder.Pack != nil {
				switch row.Setting {
				case "proof_of_records", FieldUnsignedAsks:
					continue
				case FieldStandardHistory:
					row.Sends = "standard_history/1 is answered to a signed asker when on; every other answer is the disclosure pack's"
				}
			}
			findings = append(findings, DoctorFinding{Check: DoctorSettingPrefix + row.Setting, State: DoctorStateAnswered, Detail: row.Value + ": " + row.Sends})
		}
	}
	b.mu.Unlock()
	if err != nil || opts.Probe == nil {
		return findings, err
	}
	// The probe runs without the book's lock: the transport may reach this
	// same book's Respond.
	target := probeTarget{book: b, snapshot: latest, keys: opts.Keys}
	// The floor is one entry: any checkpoint meets it, so the responder is
	// never asked to issue one.
	one := uint64(1)
	coverage := Coverage{MinFreshness: &Freshness{Size: &one}}
	// A form the member leaves off is refused as it says, so it is not asked.
	for _, p := range []struct {
		check, token string
		req          EvidenceRequest
	}{
		{DoctorProbeCheckpoints, string(SubjectCheckpoints), EvidenceRequest{Subject: Subject{Kind: SubjectCheckpoints}, Coverage: coverage}},
		{DoctorProbeHistoryCard, DerivationHistoryCard2, EvidenceRequest{Subject: Subject{Kind: SubjectCheckpoints}, Derivation: DerivationHistoryCard2, Coverage: coverage}},
	} {
		if !pack.answers(RelationshipStranger, p.token) {
			findings = append(findings, DoctorFinding{Check: p.check, State: DoctorStateNotChecked, Detail: "the disclosure pack does not answer " + p.token + " to a stranger, so it was not asked"})
			continue
		}
		finding, err := target.probe(ctx, opts.Probe, p.check, p.req)
		if err != nil {
			return nil, err
		}
		findings = append(findings, finding)
	}
	if b.standardHistory != nil && opts.As != DoctorAsStranger {
		std, err := b.doctorStandardCard(ctx, opts.Policy)
		if err != nil {
			return nil, err
		}
		findings = append(findings, std)
	}
	return findings, nil
}

// doctorStandardCard is the standard_history/1 card a signed requester is
// served now: the full_history request decided by the gate Respond applies
// to an authenticated requester and built by buildArtifact, at the latest
// checkpoint. It is not sent through Respond, which would seal an
// evidence_request_answered record for the asker.
func (b *Book) doctorStandardCard(ctx context.Context, policy SharePolicy) (DoctorFinding, error) {
	f := DoctorFinding{Check: DoctorProbeStandardCard, State: DoctorStateMismatch}
	if !policy.servesStandardHistory(b.standardHistory) {
		f.State = DoctorStateOff
		f.Detail = "standard_history/1 is switched off by the policy: a signed requester is refused derivation_unsupported"
		return f, nil
	}
	one := uint64(1)
	req := EvidenceRequest{Subject: Subject{Kind: SubjectFullHistory}, Derivation: DerivationStandardHistory, Coverage: Coverage{MinFreshness: &Freshness{Size: &one}}}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return f, err
	}
	req.Profile, req.Nonce = ProfileID, hex.EncodeToString(nonce)
	data, err := EncodeRequest(req, MediaTypeJSON)
	if err != nil {
		return f, err
	}
	check := readRequest(Message{Octets: data, MediaType: MediaTypeJSON})
	if check.reason != "" {
		return f, fmt.Errorf("%w: the probe's own request: %s", ErrInvalid, check.reason)
	}
	b.mu.Lock()
	now, log := b.now(), b.logLocked()
	_, isCLL := b.commitments.(cllMaterialSource)
	b.mu.Unlock()
	view, err := b.view(ctx, log, nil)
	if err != nil {
		return f, err
	}
	if !isCLL {
		f.State = DoctorStateNotChecked
		f.Detail = "standard_history/1 is configured, but this book's substrate is not a Checkpointed Local Log, so it serves no anchors and every request is refused"
		return f, nil
	}
	if len(view.checkpoints) == 0 {
		f.State = DoctorStateNotChecked
		f.Detail = "standard_history/1 is served, but the book has no checkpoint to build the card at; a signed requester's ask would issue one, doctor does not"
		return f, nil
	}
	g := gate{requester: "doctor-probe", relationship: view.relationship(""), standardHistory: true, refusalPolicy: b.responder.RefusalPolicy, cll: isCLL, named: view.named}
	// mayIssue is false: doctor never cuts a checkpoint.
	d := decide(view, check, g, now, false)
	switch {
	case d.Reason != "":
		f.Detail = fmt.Sprintf("standard_history/1 is refused %s to a signed requester, but the book serves it", d.Reason)
		return f, nil
	}
	anchor := view.checkpoints[d.Anchor]
	built, err := b.buildArtifact(ctx, view, check.request, anchor, d.Leaves, nil)
	if err != nil {
		f.Detail = fmt.Sprintf("the host cannot build the standard_history/1 card: %v", err)
		return f, nil
	}
	if held, ok, err := policyInForce(log); err != nil {
		return f, err
	} else if ok {
		if mismatch := cardDisagrees(built.artifact, held, b.standardHistory.HolderKind); mismatch != "" {
			f.Detail = mismatch
			return f, nil
		}
	}
	f.State, f.Records, f.Card = DoctorStateMatch, []string{anchorDigest(anchor)}, built.artifact
	f.Detail = "the standard_history/1 card a signed requester receives, whatever the tier, at the latest checkpoint; built in-process, not sent, so no record was sealed"
	var card struct {
		Window struct {
			Months int  `json:"months"`
			All    bool `json:"all"`
		} `json:"window"`
		InWindow struct {
			Counted int `json:"counted"`
		} `json:"in_window"`
	}
	if json.Unmarshal(built.artifact, &card) == nil {
		window := fmt.Sprintf("%d months", card.Window.Months)
		if card.Window.All {
			window = "all time"
		}
		f.Detail += fmt.Sprintf("; window %s, %d deals counted", window, card.InWindow.Counted)
	}
	return f, nil
}

// probeTarget is what a probe's answer is checked against: the advertised
// keys, and this book's latest checkpoint as of doctor's snapshot. The
// book's lock is not held while the probe runs, so another writer may cut
// a checkpoint meanwhile, the book's first included; both are read again
// after the answer arrives.
type probeTarget struct {
	book     *Book
	snapshot *Checkpoint
	keys     ResponderKeys
}

// pinned is the advertised keys, each left empty taken from this book: its
// signer, and the key of its latest checkpoint.
func (t probeTarget) pinned(ctx context.Context) (ResponderKeys, error) {
	keys := t.keys
	if keys.Signer == "" {
		keys.Signer = KeyID(t.book.signer)
	}
	if keys.Checkpoint == "" {
		cps, err := t.since(ctx)
		if err != nil {
			return keys, err
		}
		if n := len(cps); n > 0 {
			keys.Checkpoint = cps[n-1].KeyID
		}
	}
	return keys, nil
}

// since is the snapshot's checkpoint and every CLL checkpoint cut after it.
func (t probeTarget) since(ctx context.Context) ([]Checkpoint, error) {
	history, err := t.book.Checkpoints(ctx)
	if err != nil {
		return nil, err
	}
	var out []Checkpoint
	for _, cp := range history {
		if cp.Kind == SubstrateKindCLL && (t.snapshot == nil || cp.TreeSize >= t.snapshot.TreeSize) {
			out = append(out, cp)
		}
	}
	return out, nil
}

// anchored reports whether anchor is the snapshot's latest checkpoint or
// one cut after it.
func (t probeTarget) anchored(ctx context.Context, anchor string) (bool, error) {
	cps, err := t.since(ctx)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(cps, func(cp Checkpoint) bool { return anchorDigest(cp) == anchor }), nil
}

func (b *Book) doctorLocked(ctx context.Context, opts DoctorOptions, pack DisclosurePack) ([]DoctorFinding, *Checkpoint, error) {
	view, err := b.view(ctx, b.logLocked(), nil)
	if err != nil {
		return nil, nil, err
	}
	var latest *Checkpoint
	if n := len(view.checkpoints); n > 0 {
		latest = &view.checkpoints[n-1]
	}
	signer := KeyID(b.signer)
	findings := []DoctorFinding{{
		Check: DoctorSelfAttested, State: DoctorStateSelfAttested,
		Detail: fmt.Sprintf("each of the %d records is sealed by this book's own signer and by no other party; its content is this node's own statement", len(b.log)),
	}}
	findings = append(findings, controllerBinding(signer, opts.ControllerBindings))

	_, isCLL := b.commitments.(cllMaterialSource)
	switch {
	case !isCLL:
		findings = append(findings, DoctorFinding{Check: DoctorCheckpoint, State: DoctorStateMissing, Detail: "this book's substrate is not a Checkpointed Local Log, so it has no checkpoint a responder can anchor an answer to"})
	case latest == nil:
		findings = append(findings, DoctorFinding{Check: DoctorCheckpoint, State: DoctorStateMissing, Detail: "the book has no checkpoint, so a stranger's checkpoints, history_card/1 and history_card/2 requests are refused: a stranger's request never issues one"})
	case latest.Entries < uint64(len(b.log)):
		findings = append(findings, DoctorFinding{Check: DoctorCheckpoint, State: DoctorStatePresent, Detail: fmt.Sprintf("the latest checkpoint covers %d of %d records; the rest are under no checkpoint yet", latest.Entries, len(b.log)), Records: []string{anchorDigest(*latest)}})
	default:
		findings = append(findings, DoctorFinding{Check: DoctorCheckpoint, State: DoctorStatePresent, Detail: fmt.Sprintf("the latest checkpoint covers all %d records", latest.Entries), Records: []string{anchorDigest(*latest)}})
	}
	findings = append(findings, witnessed(latest, opts.Witnesses))

	var notChecked []string
	var properties []string
	for _, r := range b.log {
		id, h := r.RecordID, r.Header
		if h.RecordType != RecordTypeResponse {
			continue
		}
		var st ResponseStatement
		if json.Unmarshal(h.Statement, &st) == nil && len(st.NotChecked) > 0 {
			notChecked = append(notChecked, id)
			properties = append(properties, st.NotChecked...)
		}
	}
	slices.Sort(properties)
	if len(notChecked) > 0 {
		findings = append(findings, DoctorFinding{Check: DoctorNotChecked, State: DoctorStateNotChecked, Detail: fmt.Sprintf("%d received answers carry properties this node could not check: %s", len(notChecked), strings.Join(slices.Compact(properties), ", ")), Records: notChecked})
	} else {
		findings = append(findings, DoctorFinding{Check: DoctorNotChecked, State: DoctorStateNone, Detail: "no received answer in this book carries an unchecked property"})
	}

	unsupported := "range and full_history are answered to no one except through a recipient-specific derivation"
	if p0 := opts.Policy; p0.servesStandardHistory(b.standardHistory) {
		unsupported += " or, to an authenticated requester, standard_history/1"
	}
	served := []string{"history_card/1", "history_card/2"}
	if opts.Policy.servesStandardHistory(b.standardHistory) {
		served = append(served, "standard_history/1")
	}
	registered := slices.Sorted(maps.Keys(b.derivations))
	if len(registered) > 0 {
		served = append(served, fmt.Sprintf("the %d registered here", len(registered)))
	}
	if len(served) > 1 {
		served = []string{strings.Join(served[:len(served)-1], ", ") + " and " + served[len(served)-1]}
	}
	unsupported += "; every derivation other than " + served[0] + " is refused derivation_unsupported"
	if len(registered) > 0 {
		unsupported += "; the registered derivations served, by the digest of their definition: " + strings.Join(registered, ", ")
	}
	if !isCLL {
		unsupported += "; this book's substrate is not a Checkpointed Local Log, so it serves no anchors and every request is refused"
	}
	findings = append(findings, DoctorFinding{Check: DoctorUnsupported, State: DoctorStateUnsupported, Detail: unsupported})

	p := opts.Policy
	switches := fmt.Sprintf("record_at_completion=%s, history_segments=%s, adjudications=%s", p.RecordAtCompletion, p.HistorySegments, p.Adjudications)
	if p.Witness != "" {
		switches += ", witness=" + p.Witness
	}
	sharing := DoctorStateOn
	if p.HistorySegments == "off" && p.RecordAtCompletion == "off" && p.Adjudications == "off" {
		sharing = DoctorStateOff
	}
	if p.HistorySegments == "peers" {
		switches += "; history_segments=peers was narrowed to counterparties: record bodies go only to the counterparty of every record a subject names"
	}
	if b.responder.Pack != nil {
		digest, err := pack.Digest()
		if err != nil {
			return nil, nil, err
		}
		sharing, switches = DoctorStateOn, "answered under the host's disclosure pack, policy digest "+digest+"; the sharing switches do not change it"
	}
	findings = append(findings,
		DoctorFinding{Check: DoctorSharing, State: sharing, Detail: switches},
		DoctorFinding{Check: DoctorPolicyCommitment, State: DoctorStateNotChecked, Detail: "this book publishes no commitment document, so whether the policy digest is in one is not checked"},
	)

	stranger := "checkpoints, history_card/1 and history_card/2 (commitments only, no record); every other subject is refused not_authorized"
	switch {
	case !isCLL:
		stranger = "refusals only: this book serves no anchors, so every request is refused"
	case latest == nil:
		stranger = "refusals only: checkpoints, history_card/1 and history_card/2 are public, but there is no checkpoint to answer with; every other subject is refused not_authorized"
	}
	if b.responder.Pack != nil && isCLL && latest != nil {
		stranger = packView(pack, RelationshipStranger) + " (commitments only, no record)"
	}
	findings = append(findings, DoctorFinding{Check: DoctorStrangerView, State: DoctorStateAnswered, Detail: stranger})
	identified := identifiedView(p, b.derivations, p.servesStandardHistory(b.standardHistory))
	if b.responder.Pack != nil {
		identified = packView(pack, RelationshipIdentified)
	}
	if !isCLL {
		identified = "refusals only: this book serves no anchors, so every request is refused"
	}
	findings = append(findings, DoctorFinding{Check: DoctorIdentifiedView, State: DoctorStateAnswered, Detail: identified})
	return findings, latest, nil
}

// identifiedView is what an authenticated requester that no record names
// as its counterparty receives, by the same gate Respond applies
// (gate.responderPolicy, SharePolicy.mayHave).
func identifiedView(p SharePolicy, derivations map[string]derivationEntry, standardHistory bool) string {
	var view string
	switch p.HistorySegments {
	case "counterparties", "prospective", "peers":
		view = "what a stranger receives; record, exchange and correlation subjects are refused until a record names it as counterparty, and then it receives those records"
	default:
		view = "what a stranger receives; record, exchange and correlation subjects are refused (history_segments=off)"
	}
	if standardHistory {
		view += "; whatever the tier, standard_history/1: a card of deal counts, the same for every requester"
	}
	granted := 0
	for _, entry := range derivations {
		if len(entry.grants) > 0 {
			granted++
		}
	}
	if granted > 0 {
		view += fmt.Sprintf("; %d recipient-specific derivations are answered to their named recipients only", granted)
	}
	return view
}

// packView names what a member answers tier, with the tiers below it.
func packView(p DisclosurePack, tier string) string {
	lists := [][]string{p.Tiers.Stranger.Answers, p.Tiers.Identified.Answers}
	if tier == RelationshipStranger {
		lists = lists[:1]
	}
	answers := slices.Concat(lists...)
	if len(answers) == 0 {
		return "refusals only: the disclosure pack lists nothing for this requester"
	}
	return "the disclosure pack answers " + strings.Join(answers, ", ")
}

// controllerBinding reports whether a controller binding names the signing
// key, and which record shows it, never who holds either key.
func controllerBinding(signer string, bindings []json.RawMessage) DoctorFinding {
	var names []string
	for _, raw := range bindings {
		var record struct {
			Version string   `json:"binding_version"`
			Keys    []string `json:"keys"`
		}
		if json.Unmarshal(raw, &record) != nil || record.Version != "controller-binding/0" || !slices.Contains(record.Keys, signer) {
			continue
		}
		// The binding digest: SHA-256 of JCS of the record without sigs
		// (Controller Binding v0 §4).
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			continue
		}
		delete(fields, "sigs")
		body, err := canonical.JCS(fields)
		if err != nil {
			continue
		}
		names = append(names, digestBytes(body))
	}
	if len(names) == 0 {
		return DoctorFinding{Check: DoctorControllerBinding, State: DoctorStateUnbound, Detail: "no controller binding record names the signing key " + signer}
	}
	return DoctorFinding{
		Check: DoctorControllerBinding, State: DoctorStateNotChecked,
		Detail:  fmt.Sprintf("%d controller binding records name the signing key; their signatures are not checked, so the key is not shown bound", len(names)),
		Records: names,
	}
}

// witnessed reports whether the latest checkpoint has a witness receipt.
func witnessed(latest *Checkpoint, deliveries []DoctorWitness) DoctorFinding {
	f := DoctorFinding{Check: DoctorWitnessed, State: DoctorStateUnwitnessed}
	switch {
	case latest == nil:
		f.Detail = "there is no checkpoint to witness"
		return f
	case len(deliveries) == 0:
		f.Detail = "no witness is configured: no checkpoint is delivered to one"
		return f
	}
	var held []string
	for _, w := range deliveries {
		if w.TreeSize == latest.TreeSize && w.Receipt {
			held = append(held, w.Witness)
		}
	}
	if len(held) == 0 {
		f.Detail = fmt.Sprintf("no witness receipt is held for the latest checkpoint (tree size %d)", latest.TreeSize)
		return f
	}
	f.State = DoctorStateWitnessed
	f.Detail = fmt.Sprintf("a receipt is held for the latest checkpoint (tree size %d) from %s; doctor does not re-verify it", latest.TreeSize, strings.Join(held, ", "))
	return f
}

// probe sends one public request through the transport, verifies the reply
// under the advertised keys, and compares it with what the advertised
// policy answers a stranger: an artifact anchored at the latest checkpoint.
// It records nothing.
func (t probeTarget) probe(ctx context.Context, send DoctorTransport, check string, req EvidenceRequest) (DoctorFinding, error) {
	f := DoctorFinding{Check: check, State: DoctorStateMismatch}
	asked := "checkpoints"
	if req.Derivation != "" {
		asked = req.Derivation
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return f, err
	}
	req.Profile, req.Nonce = ProfileID, hex.EncodeToString(nonce)
	data, err := EncodeRequest(req, MediaTypeJSON)
	if err != nil {
		return f, err
	}
	request := Message{Octets: data, MediaType: MediaTypeJSON}
	read := readRequest(request)
	if read.reason != "" {
		return f, fmt.Errorf("%w: the probe's own request: %s", ErrInvalid, read.reason)
	}
	sent := sentRequest{bytes: data, digest: digestBytes(data), request: read.request, floorTime: read.floorTime}
	reply, err := send(ctx, request)
	if err != nil {
		f.Detail = fmt.Sprintf("the responder did not answer %s: %v", asked, err)
		return f, nil
	}
	parsed, err := ParseReply(reply)
	if err != nil {
		f.Detail = fmt.Sprintf("the answer to %s is not a reply: %v", asked, err)
		return f, nil
	}
	keys, err := t.pinned(ctx)
	if err != nil {
		return f, err
	}
	if keys.Checkpoint == "" {
		keys.Checkpoint = keys.Signer // nothing to pin; every checkpoint then fails to verify
	}
	st, err := verifyReply(sent, parsed, keys, nil)
	anchored := false
	if err == nil && st.Outcome == OutcomeArtifact {
		if anchored, err = t.anchored(ctx, st.Anchor); err != nil {
			return f, err
		}
	}
	// With no checkpoint of this book to verify against, a conforming
	// refusal is what the stranger view predicts, and the probe checked
	// nothing. A nonconforming one is still a mismatch.
	var held []Checkpoint
	if err == nil && st.Outcome == OutcomeRefusal {
		if held, err = t.since(ctx); err != nil {
			return f, err
		}
	}
	switch {
	case err == nil && st.Outcome == OutcomeRefusal && len(held) == 0:
		f.State = DoctorStateNotChecked
		f.Detail = fmt.Sprintf("%s is refused %s: there is no checkpoint to verify against", asked, st.Reason)
	case err != nil:
		f.Detail = fmt.Sprintf("the answer to %s does not verify under the advertised responder key: %v", asked, err)
	case st.Outcome == OutcomeArtifactFailed:
		f.Detail = fmt.Sprintf("the artifact answering %s fails verification: %s", asked, st.Failure)
		f.Records = []string{st.Anchor}
	case st.Outcome != OutcomeArtifact:
		f.Detail = fmt.Sprintf("%s is refused %s, but the advertised policy answers it to anyone", asked, st.Reason)
	case !anchored:
		f.Detail = fmt.Sprintf("the artifact answering %s verifies, but its anchor is not this book's latest checkpoint", asked)
		f.Records = []string{st.Anchor}
	default:
		f.State = DoctorStateMatch
		f.Detail = fmt.Sprintf("%s is answered with an artifact that verifies, anchored at the latest checkpoint, as the advertised policy says", asked)
		f.Records = []string{st.Anchor}
	}
	return f, nil
}

// cardDisagrees reports how a standard_history/1 card differs from the
// disclosure policy in force: its policy digest, its window, or its holder
// kind. The host builds the card, so the policy is not true of it until
// the card says so.
func cardDisagrees(card []byte, held DisclosurePolicy, holderKind string) string {
	var got struct {
		Policy string `json:"policy"`
		Window struct {
			Months int  `json:"months"`
			All    bool `json:"all"`
		} `json:"window"`
	}
	if json.Unmarshal(card, &got) != nil {
		return "the standard_history/1 card cannot be read"
	}
	want, err := held.StandardPolicy()
	switch {
	case err != nil:
		return "the policy in force has no digest: " + err.Error()
	case holderKind != held.Holder:
		return fmt.Sprintf("the host serves standard_history/1 for a %s, but the policy in force is a %s's", holderKind, held.Holder)
	case got.Policy != want.Digest:
		return "the card names a policy other than the one in force (digest " + got.Policy + ", in force " + want.Digest + ")"
	case got.Window.Months != want.Window.Months || got.Window.All != want.Window.All:
		return "the card counts a window other than the one the policy sets (window " + held.Window + ")"
	}
	return ""
}
