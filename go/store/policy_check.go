// SPDX-License-Identifier: Apache-2.0

package store

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

// The results of a refusal check (profile §6).
const (
	PolicyMatch      = "MATCH"
	PolicyMismatch   = "MISMATCH"
	PolicyNotChecked = "NOT_CHECKED"
)

// FindingPolicyMismatch is the finding a MISMATCH raises.
const FindingPolicyMismatch = "policy_mismatch"

// RetainedPolicy is what an asker's sealed evidence_request keeps of the
// commitment it held when it asked. A later fetch never changes it.
type RetainedPolicy struct {
	// PolicyDigest is the file digest the commitment pins
	// (lcap.policy_digest).
	PolicyDigest string `json:"policy_digest"`
	// Subjects are the subject forms the commitment says it answers.
	Subjects []string `json:"subjects"`
	// Policy is the file's `policy` member.
	Policy json.RawMessage `json:"policy"`
	// LogID is the log of the checkpoint carried by the commitment the
	// asker fetched for this ask, never by an older cached one.
	LogID string `json:"log_id,omitempty"`
}

// PolicyEvidence is what the asker holds itself. A tier is never taken from
// a label.
type PolicyEvidence struct {
	// Authenticated reports that the asker signed the request it sealed.
	Authenticated bool `json:"authenticated"`
	// SubjectRecords are the records an exchange or correlation subject
	// names, as the asker's own evidence shows them. A record subject names
	// its own digest, whatever is listed here.
	SubjectRecords []string `json:"subject_records,omitempty"`
	// Records are the records the asker holds a counterparty half of.
	Records []PolicyRecordProof `json:"records,omitempty"`
	// Checkpoints are the checkpoints the asker held when it asked. A
	// policy_declined is read as policy only with the one the request pins.
	Checkpoints []PolicyCheckpointProof `json:"checkpoints,omitempty"`
	// Included are the records the asker verified, by an inclusion proof, to
	// be in the log of one of Checkpoints.
	Included []PolicyInclusion `json:"included,omitempty"`
	// CarriageAuthenticated reports that the carriage that took this request
	// to the responder authenticated it as the asker those records name.
	// Authenticated does not say so: a request the asker signed can still be
	// sent unauthenticated, and is then answered as a stranger's. Set it only
	// when the transport did authenticate the asker. A MISMATCH that depends on
	// a signed tier (the pack does not answer the ask to a stranger) needs it,
	// whatever the refusal reason but derivation_unsupported, and rests on the
	// asker's own statement, which no third party can check.
	CarriageAuthenticated bool `json:"carriage_authenticated,omitempty"`
}

// PolicyInclusion says Record is in the log of Checkpoint, one of the
// evidence's Checkpoints. Fill it only from an inclusion proof that verified
// under that checkpoint.
type PolicyInclusion struct {
	Record     string `json:"record"`
	Checkpoint string `json:"checkpoint"`
}

// PolicyCheckpointProof is a checkpoint, named by the digest a request pins,
// of the log LogID and signed by SignedBy. Only one signed by "responder"
// proves anything.
type PolicyCheckpointProof struct {
	Checkpoint string `json:"checkpoint"`
	SignedBy   string `json:"signed_by"`
	LogID      string `json:"log_id"`
}

// PolicyRecordProof is a record signed by SignedBy that names Counterparty
// as its counterparty; each is "asker", "responder" or another party. Only a
// record signed by the responder naming the asker proves anything.
type PolicyRecordProof struct {
	Record       string `json:"record"`
	SignedBy     string `json:"signed_by"`
	Counterparty string `json:"counterparty"`
}

// PolicyCheckInput is one refusal to check against the policy in force when
// the request was made.
type PolicyCheckInput struct {
	// Retained is nil when no commitment was held.
	Retained *RetainedPolicy
	// Request is the evidence request as sent, in JSON.
	Request  json.RawMessage
	Reason   string
	Evidence PolicyEvidence
	// KnownDefinitions are the derivation definition digests the checker can
	// resolve.
	KnownDefinitions []string
	// RequestDigest and RefusalDigest name the request and the refusal in
	// the finding.
	RequestDigest string
	RefusalDigest string
}

// PolicyMismatchFinding is the policy_mismatch finding: what an asker does
// with it is its admission pack's to say.
type PolicyMismatchFinding struct {
	Finding       string `json:"finding"`
	PolicyDigest  string `json:"policy_digest"`
	RequestDigest string `json:"request_digest"`
	RefusalDigest string `json:"refusal_digest"`
}

// PolicyCheckResult is MATCH, MISMATCH or NOT_CHECKED; Finding is set for a
// MISMATCH only.
type PolicyCheckResult struct {
	Status  string                 `json:"status"`
	Why     string                 `json:"why"`
	Finding *PolicyMismatchFinding `json:"finding,omitempty"`
}

type checkedRequest struct {
	subject    SubjectKind
	derivation string
	// record is the digest a record subject names.
	record string
	v1     bool
	size   int
}

// earlierMaxRequestBytes is the Mesh plugin's request cap, which an earlier
// member is checked under.
const earlierMaxRequestBytes = 16 << 10

// PolicyCheck checks a signed refusal against the retained policy (profile
// §6, §8). It is a pure function of in.
func PolicyCheck(in PolicyCheckInput) PolicyCheckResult {
	notChecked := func(why string) PolicyCheckResult { return PolicyCheckResult{Status: PolicyNotChecked, Why: why} }
	match := func(why string) PolicyCheckResult { return PolicyCheckResult{Status: PolicyMatch, Why: why} }
	if in.Retained == nil {
		return notChecked("no commitment was held when the request was made")
	}
	req, ok := readCheckedRequest(in.Request)
	if !ok {
		return notChecked("the request names no subject form")
	}
	var member struct {
		Profile string `json:"profile"`
	}
	if json.Unmarshal(in.Retained.Policy, &member) != nil {
		return notChecked("the retained policy member cannot be read")
	}
	var pack *DisclosurePack
	limit := int64(earlierMaxRequestBytes)
	if member.Profile != "" {
		p, err := ParseDisclosurePack(in.Retained.Policy)
		if err != nil {
			return notChecked("the retained policy member cannot be read: " + err.Error())
		}
		pack, limit = &p, p.MaxRequestBytes
	}
	v1 := req.v1 && int64(req.size) <= limit
	ambiguous := in.Reason == ReasonPolicyDeclined || in.Reason == ReasonNotAuthorized
	switch {
	case in.Reason == evidencerequest.ReasonCapacityExceeded:
		return notChecked("the responder states a limit of its own, which no policy promises past")
	case ambiguous && !v1:
		return notChecked("an honest responder also sends this reason for limits no policy promises past")
	case !ambiguous && in.Reason != ReasonDerivationUnsupported && in.Reason != ReasonNoSuchSubject:
		return match("the refusal blames the request")
	}
	if !slices.Contains(in.Retained.Subjects, string(req.subject)) {
		return match("the commitment does not answer this subject form")
	}
	mismatch := func(why string) PolicyCheckResult {
		if req.derivation != "" && !derivationApplies(req.derivation, req.subject) {
			return match("no policy promises this derivation over this subject, so the refusal withholds nothing")
		}
		return PolicyCheckResult{Status: PolicyMismatch, Why: why, Finding: &PolicyMismatchFinding{Finding: FindingPolicyMismatch,
			PolicyDigest: in.Retained.PolicyDigest, RequestDigest: in.RequestDigest, RefusalDigest: in.RefusalDigest}}
	}
	if pack == nil {
		return checkEarlierPolicy(in, req, ambiguous, match, notChecked, mismatch)
	}
	return checkPack(*pack, in, req, match, notChecked, mismatch)
}

// exchangeCorroborationDefinition is the digest of the one published
// exchange_corroboration/1 definition document.
const exchangeCorroborationDefinition = "c545ac977a0bb17f297a5fb4857909d3d81aa63ea7127ab149caa00e470feeb8"

// derivationApplies reports whether derivation is answered over a subject of
// kind at all. A member lists only registered tokens and two kinds of
// definition digest (profile §3), so a digest other than
// exchange_corroboration/1's is a Service History.
func derivationApplies(derivation string, kind SubjectKind) bool {
	switch {
	case derivation == DerivationHistoryCard || derivation == DerivationHistoryCard2:
		// ER -03 §8.1.
		return kind == SubjectFullHistory || kind == SubjectCheckpoints
	case strings.HasPrefix(derivation, "standard_history/"):
		return kind == SubjectFullHistory
	case derivation == exchangeCorroborationDefinition:
		return kind == SubjectCorrelation
	case isDigest(derivation):
		return kind == SubjectFullHistory
	}
	return false
}

// whyDeclinedUnread is the NOT_CHECKED of a policy_declined that something
// other than policy may explain.
const whyDeclinedUnread = "policy_declined does not say why, and the asker cannot show that only policy explains it"

// checkEarlierPolicy is the Mesh plugin's check of a member without a
// profile: only what stranger_safe lists is held against the responder, and a
// policy_declined of it only as onlyPolicyDeclines reads one.
func checkEarlierPolicy(in PolicyCheckInput, req checkedRequest, ambiguous bool,
	match, notChecked, mismatch func(string) PolicyCheckResult) PolicyCheckResult {
	var m struct {
		StrangerSafe []string `json:"stranger_safe"`
		Segments     string   `json:"share_history_segments"`
	}
	// A member of another type than these keys' reads as saying nothing.
	_ = json.Unmarshal(in.Retained.Policy, &m)
	asked := ""
	switch {
	case req.derivation != "" && (req.subject == SubjectFullHistory || req.subject == SubjectCheckpoints):
		asked = req.derivation
	case req.derivation == "" && (req.subject == SubjectCheckpoints || req.subject == SubjectCheckpointRange):
		asked = string(req.subject)
	}
	if asked != "" && slices.Contains(m.StrangerSafe, asked) {
		if in.Reason == ReasonPolicyDeclined && !onlyPolicyDeclines(*in.Retained, in.Request, req, in.Evidence) {
			return notChecked(whyDeclinedUnread)
		}
		return mismatch("the policy answers this to any asker, and the refusal withholds it by policy")
	}
	if ambiguous && req.derivation == "" && (req.subject == SubjectRange || req.subject == SubjectFullHistory || (recordSubject(req.subject) && m.Segments == "off")) {
		return match("the policy answers record bodies of this subject to no one")
	}
	return notChecked("whether this is answered depends on who asks")
}

func checkPack(pack DisclosurePack, in PolicyCheckInput, req checkedRequest,
	match, notChecked, mismatch func(string) PolicyCheckResult) PolicyCheckResult {
	token := req.derivation
	if token == "" {
		token = string(req.subject)
	}
	if isDigest(token) && !slices.Contains(in.KnownDefinitions, token) {
		return notChecked("the derivation's definition document is not held")
	}
	evidence := in.Evidence
	if req.subject == SubjectRecord {
		evidence.SubjectRecords = []string{req.record}
	}
	tier, proven := provenTier(evidence, req.subject)
	// A record the asker cannot show the responder holds may not exist.
	if in.Reason == ReasonNoSuchSubject && recordSubject(req.subject) && !proven {
		return notChecked("no record the responder signed shows it holds this subject")
	}
	if (req.subject == SubjectRange || req.subject == SubjectFullHistory) && req.derivation == "" &&
		slices.Contains(pack.Tiers.UnderContract.Answers, string(req.subject)) {
		return notChecked("no contract is shown to name this subject")
	}
	if !pack.answers(tier, token) {
		return match("the policy does not answer this to the asker's tier")
	}
	if in.Reason == ReasonPolicyDeclined {
		// For the same reason a signed asker may have been counted in either
		// signed tier, whatever its evidence shows.
		tiers := []string{tier}
		if evidence.Authenticated {
			tiers = []string{RelationshipIdentified, RelationshipCounterparty}
		}
		for _, t := range tiers {
			budget := pack.budget(t)
			if budget != nil && budget.Asks != nil && !(t == RelationshipStranger && pack.answers(t, token)) {
				return notChecked("a budget may have declined this ask, and the asker cannot know the count")
			}
		}
	}
	if len(pack.Judged) > 0 {
		return notChecked("a judged row may have capped this request")
	}
	if in.Reason == ReasonPolicyDeclined && !onlyPolicyDeclines(*in.Retained, in.Request, req, in.Evidence) {
		return notChecked(whyDeclinedUnread)
	}
	// An exchange or correlation names whatever records the responder holds
	// for it, and a counterparty is answered only when every one names it. The
	// asker's own list cannot show that it is the whole set.
	applies := req.derivation == "" || derivationApplies(req.derivation, req.subject)
	if applies && (req.subject == SubjectExchange || req.subject == SubjectCorrelation) &&
		(in.Reason == ReasonNoSuchSubject || !pack.answers(RelationshipIdentified, token)) {
		return notChecked("only the asker's own list says which records the subject names, and the responder may hold one that names someone else")
	}
	result := mismatch("the policy answers this to the asker's tier, and the refusal withholds it")
	if result.Status != PolicyMismatch {
		return result
	}
	return signedTierVerdict(pack, in, evidence, token, result, notChecked)
}

// signedTierVerdict holds a MISMATCH that depends on the asker's signed tier
// to the evidence that tier needs. A request the asker signed can still reach
// the responder unauthenticated, and is then answered as a stranger's, so a
// refusal of what only a signed tier is answered is an honest one unless the
// carriage authenticated the request (CarriageAuthenticated). A responder
// refuses derivation_unsupported from registration alone, before it reads any
// tier, so that reason depends on none.
//
// A counterparty-only answer refused with policy_declined or not_authorized
// also needs a record naming the asker in the log that answered: a windowed
// responder knows an asker from the records of one window's log, and a log
// that did not name it refuses honestly. A refusal carries no log id, so the
// check takes it to come from the book of the retained commitment's log.
func signedTierVerdict(pack DisclosurePack, in PolicyCheckInput, evidence PolicyEvidence, token string,
	result PolicyCheckResult, notChecked func(string) PolicyCheckResult) PolicyCheckResult {
	if !evidence.Authenticated || in.Reason == ReasonDerivationUnsupported || pack.answers(RelationshipStranger, token) {
		return result
	}
	if (in.Reason == ReasonPolicyDeclined || in.Reason == ReasonNotAuthorized) && !pack.answers(RelationshipIdentified, token) &&
		!recordInAnsweringLog(*in.Retained, evidence) {
		return notChecked("only a counterparty is answered this, and the asker did not show a record naming it in the log that answered")
	}
	if !evidence.CarriageAuthenticated {
		return notChecked("the answer depends on who asked, and the asker did not show that the request reached the responder authenticated as it")
	}
	result.Why += "; this rests on the asker's own statement that its carriage authenticated the request"
	return result
}

// recordInAnsweringLog reports that a record the responder signed, naming the
// asker, is in the log the retained commitment's checkpoint is of, under a
// checkpoint of that log the responder signed. onlyPolicyDeclines requires
// that log to be the one the request pins, so it is the one that answered.
func recordInAnsweringLog(kept RetainedPolicy, e PolicyEvidence) bool {
	return kept.LogID != "" && slices.ContainsFunc(e.Included, func(in PolicyInclusion) bool {
		return slices.ContainsFunc(e.Records, func(r PolicyRecordProof) bool {
			return r.Record == in.Record && r.SignedBy == "responder" && r.Counterparty == "asker"
		}) && slices.ContainsFunc(e.Checkpoints, func(c PolicyCheckpointProof) bool {
			return c.Checkpoint == in.Checkpoint && c.SignedBy == "responder" && c.LogID == kept.LogID
		})
	})
}

// onlyPolicyDeclines reports that nothing but policy explains a
// policy_declined (profile §6). The reason also stands for coverage the
// responder cannot meet, a subject it does not hold and what a derivation's
// definition requires. None of those fits a request for checkpoints or a
// history card pinned to a checkpoint the responder signed, of the log it
// answers from. The request is read as the responder reads it (exact member
// names, exactly one coverage member), and must say what read, which chose
// the tier's answer, took it to say: read also takes a name written in
// another case.
func onlyPolicyDeclines(kept RetainedPolicy, request json.RawMessage, read checkedRequest, e PolicyEvidence) bool {
	check := evidencerequest.ParseRequest(evidencerequest.Message{MediaType: evidencerequest.MediaTypeJSON, Octets: request})
	pin, subject := check.Request.Coverage.ExpectedPin, check.Request.Subject.Kind
	if check.Reason != "" || check.Request.Profile != evidencerequest.ProfileIDv1 || pin == "" || kept.LogID == "" ||
		subject != read.subject || check.Request.Derivation != read.derivation {
		return false
	}
	switch check.Request.Derivation {
	case "":
		if subject != SubjectCheckpoints {
			return false
		}
	case DerivationHistoryCard, DerivationHistoryCard2:
		if subject != SubjectCheckpoints && subject != SubjectFullHistory {
			return false
		}
	default:
		return false
	}
	return slices.ContainsFunc(e.Checkpoints, func(c PolicyCheckpointProof) bool {
		return c.Checkpoint == pin && c.SignedBy == "responder" && c.LogID == kept.LogID
	})
}

// provenTier is the tier the asker's evidence shows for a subject of kind,
// and whether it shows the responder holds the records the subject names: a
// counterparty of a record subject holds a responder-signed record naming it
// for every record the subject names, and of any other subject for some
// record.
func provenTier(e PolicyEvidence, kind SubjectKind) (string, bool) {
	if !e.Authenticated {
		return RelationshipStranger, false
	}
	held := func(id string) bool {
		return slices.ContainsFunc(e.Records, func(r PolicyRecordProof) bool {
			return r.Record == id && r.SignedBy == "responder" && r.Counterparty == "asker"
		})
	}
	var proven bool
	if recordSubject(kind) {
		proven = len(e.SubjectRecords) > 0 && !slices.ContainsFunc(e.SubjectRecords, func(id string) bool { return !held(id) })
	} else {
		proven = slices.ContainsFunc(e.Records, func(r PolicyRecordProof) bool { return held(r.Record) })
	}
	if proven {
		return RelationshipCounterparty, true
	}
	return RelationshipIdentified, false
}

func readCheckedRequest(raw json.RawMessage) (checkedRequest, bool) {
	var r struct {
		Subject    map[string]json.RawMessage `json:"subject"`
		Derivation string                     `json:"derivation"`
		Profile    string                     `json:"profile"`
	}
	if json.Unmarshal(raw, &r) != nil || len(r.Subject) != 1 {
		return checkedRequest{}, false
	}
	req := checkedRequest{derivation: r.Derivation, v1: r.Profile == evidencerequest.ProfileIDv1}
	for k, v := range r.Subject {
		req.subject = SubjectKind(k)
		if req.subject == SubjectRecord && json.Unmarshal(v, &req.record) != nil {
			return checkedRequest{}, false
		}
	}
	canonical, err := canonicalJSON(raw)
	if err != nil {
		req.size = int(DefaultMaxRequestBytes) + 1
		return req, true
	}
	req.size = len(canonical)
	return req, true
}
