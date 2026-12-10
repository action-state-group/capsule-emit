// SPDX-License-Identifier: Apache-2.0

package store

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

// Refusal policies a responder may declare (profile §11.4.2 refusal_policy).
const (
	// RefusalPolicySpecific answers the most specific registered token.
	RefusalPolicySpecific = "specific"
	// RefusalPolicyUniform answers policy_declined wherever a more specific
	// token would disclose what the responder's policy protects: whether a
	// subject exists, whether it is covered yet, and whether this requester
	// may see it (ER §4.2, §12).
	RefusalPolicyUniform = "uniform"
)

// Defaults of the responder's cost policy.
const (
	DefaultMaxRequestBytes = 64 << 10
	DefaultMaxAnswerItems  = 10_000
)

// RequestLimiter decides whether a requester may be answered now. The
// requester is the authenticated identity, or "" for every caller the
// transport did not authenticate. A request over the limit is refused for a
// limit: capacity_exceeded under evidence-interop/1, policy_declined under /0.
type RequestLimiter interface {
	Allow(requester string, now time.Time) bool
}

// ResponderPolicy is the responder's cost and abuse policy (FR-37). The zero
// value answers uniformly (policy_declined) with no rate limit.
type ResponderPolicy struct {
	// RefusalPolicy is RefusalPolicyUniform (the default when empty) or
	// RefusalPolicySpecific, an explicit operator opt-in: it tells a requester
	// whether the holder has a record for a key it does not hold (#206 row 8).
	RefusalPolicy string
	// Limiter rate-limits requests per requester; nil sets no limit.
	Limiter RequestLimiter
	// MaxRequestBytes caps a request's size; zero is DefaultMaxRequestBytes.
	MaxRequestBytes int
	// MaxAnswerItems caps the records or checkpoints one artifact carries; a
	// larger answer is refused for a limit, as a request over the limiter is.
	// Zero is DefaultMaxAnswerItems.
	MaxAnswerItems int
	// HistoryWindow is the window a history_card/2 states: how many of the
	// newest checkpoints it lists in full, 1 to 64 (ER -03 §8.1.2). Zero is
	// DefaultHistoryWindow.
	HistoryWindow int
	// Pack is the disclosure-pack/0 member the host's commitment pins. When
	// set it alone decides what each tier is answered and its budget: the
	// sharing switches (but standard_history/1's own, and the holder's
	// derivation grants) and a held disclosure policy do not change either.
	// A member with judged rows, under_contract answers, a private class
	// this book cannot enforce or a derivation digest in its identified
	// tier is refused: a registered derivation over records is answered to
	// their counterparty only.
	Pack *DisclosurePack
}

// maxRequestBytes is the largest request answered: the smaller of the
// operator's cap and the pack's, where both are set.
func (p ResponderPolicy) maxRequestBytes() int {
	limit := p.MaxRequestBytes
	if p.Pack != nil {
		if packed := int(min(p.Pack.MaxRequestBytes, math.MaxInt/4)); limit == 0 || packed < limit {
			limit = packed
		}
	}
	return cmp.Or(limit, DefaultMaxRequestBytes)
}

// historyWindow is the window the responder's /2 cards state.
func (p ResponderPolicy) historyWindow() int {
	if p.HistoryWindow == 0 {
		return DefaultHistoryWindow
	}
	return p.HistoryWindow
}

func (p ResponderPolicy) validate() error {
	if p.RefusalPolicy != "" && p.RefusalPolicy != RefusalPolicySpecific && p.RefusalPolicy != RefusalPolicyUniform {
		return fmt.Errorf("%w: refusal policy %q is neither %s nor %s", ErrInvalid, p.RefusalPolicy, RefusalPolicySpecific, RefusalPolicyUniform)
	}
	if p.MaxRequestBytes < 0 || p.MaxAnswerItems < 0 {
		return fmt.Errorf("%w: responder limits must not be negative", ErrInvalid)
	}
	if p.Pack != nil {
		if err := p.Pack.servable(); err != nil {
			return err
		}
	}
	if p.HistoryWindow != 0 && (p.HistoryWindow < MinHistoryWindow || p.HistoryWindow > MaxHistoryWindow) {
		return fmt.Errorf("%w: the history window is %d to %d, not %d", ErrInvalid, MinHistoryWindow, MaxHistoryWindow, p.HistoryWindow)
	}
	return nil
}

// WindowLimiter allows each requester at most N requests in any window of
// Window. Unauthenticated callers share the one "" bucket.
type WindowLimiter struct {
	mu     sync.Mutex
	n      int
	window time.Duration
	// seen holds, per requester, when each counted request stops counting.
	seen map[string][]time.Time
	// sweepAt is the number of requesters at which idle ones are dropped.
	sweepAt int
}

// NewWindowLimiter returns a limiter of n requests per window.
func NewWindowLimiter(n int, window time.Duration) *WindowLimiter {
	return &WindowLimiter{n: n, window: window, seen: make(map[string][]time.Time)}
}

// Allow records a request at now and reports whether it is within the limit.
func (l *WindowLimiter) Allow(requester string, now time.Time) bool {
	return l.allow(requester, now, l.n)
}

// allow is Allow under a limit of n, which a caller may change between
// asks without losing the asks already counted.
func (l *WindowLimiter) allow(requester string, now time.Time, n int) bool {
	return l.allowWithin(requester, now, n, l.window)
}

// allowWithin is allow over a window of its own.
func (l *WindowLimiter) allowWithin(requester string, now time.Time, n int, window time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	expired := func(t time.Time) bool { return !t.After(now) }
	if len(l.seen) >= l.sweepAt {
		for id, until := range l.seen {
			if !slices.ContainsFunc(until, func(t time.Time) bool { return !expired(t) }) {
				delete(l.seen, id)
			}
		}
		l.sweepAt = max(2*len(l.seen), 64)
	}
	recent := slices.DeleteFunc(l.seen[requester], expired)
	if len(recent) >= n {
		// A limit of nothing keeps no bucket for the asker it refuses.
		if len(recent) == 0 {
			delete(l.seen, requester)
		} else {
			l.seen[requester] = recent
		}
		return false
	}
	l.seen[requester] = append(recent, now.Add(window))
	return true
}

// allName reports whether every record names requester as its counterparty.
func allName(named []Header, requester string) bool {
	return !slices.ContainsFunc(named, func(h Header) bool { return h.CounterpartyRef != requester })
}

// SharePolicy is the four-switch sharing policy, carried unchanged from the
// mesh plugin's share.* object. Every default keys on relationship.
//
// HistorySegments decides who may have the records an underived (or
// shared-derivation) record, exchange or correlation subject names:
// "counterparties" (the default) answers only the party each of those
// records names as its counterparty; "off" answers no one. "prospective"
// and "peers" are accepted and read as "counterparties": record bodies are
// above what the disclosure pack profile lets any other requester have. A correlation subject is
// an exact-key lookup (bookView.Correlated), so it is gated like an
// exchange. Whatever the setting, range and full_history are refused, but
// for full_history under standard_history/1 when the host serves it
// (StandardHistorySource). A recipient-specific derivation is the
// holder's grant and is not gated by the setting: it is answered to its
// recipient over every form it declares, "off" included
// (gate.responderPolicy).
type SharePolicy struct {
	RecordAtCompletion string `json:"record_at_completion"`
	HistorySegments    string `json:"history_segments"`
	Adjudications      string `json:"adjudications"`
	Witness            string `json:"witness,omitempty"`
	// StandardHistory is "on" (the default when empty) or "off": whether a
	// host that serves standard_history/1 answers it. Off, it is
	// derivation_unsupported, as for a host that does not serve it.
	StandardHistory string `json:"standard_history,omitempty"`
}

// servesStandardHistory reports whether a book with source answers
// standard_history/1 under this policy.
func (p SharePolicy) servesStandardHistory(source *StandardHistorySource) bool {
	return source != nil && p.StandardHistory != "off"
}

// DefaultSharePolicy returns the documented defaults.
func DefaultSharePolicy() SharePolicy {
	return SharePolicy{RecordAtCompletion: "counterparty", HistorySegments: "counterparties", Adjudications: "deliver_to_subjects"}
}

// Validate rejects any switch outside its enumerated values.
func (p SharePolicy) Validate() error {
	checks := []struct {
		name, value string
		allowed     []string
	}{
		{"record_at_completion", p.RecordAtCompletion, []string{"counterparty", "off"}},
		{"history_segments", p.HistorySegments, []string{"counterparties", "prospective", "peers", "off"}},
		{"adjudications", p.Adjudications, []string{"deliver_to_subjects", "off"}},
		{"standard_history", cmp.Or(p.StandardHistory, "on"), []string{"on", "off"}},
	}
	for _, check := range checks {
		if !slices.Contains(check.allowed, check.value) {
			return fmt.Errorf("%w: share.%s=%q is not one of %v", ErrInvalid, check.name, check.value, check.allowed)
		}
	}
	return nil
}

// Relationship of a requester to this book, checkable from local records. A
// stranger is a caller with no authenticated identity.
const (
	RelationshipStranger     = "stranger"
	RelationshipIdentified   = "identified"
	RelationshipCounterparty = "counterparty"
)

// RespondOptions carries the requester's identity and the sharing policy.
//
// AuthenticatedRequester is the requester identity established by the
// transport's own authentication of the caller (for example a verified
// mutual-TLS peer or a verified signature over the request). Set it only from
// that authentication; leave it empty when the caller is not authenticated.
// It is the only input to the relationship gate: with it empty, Respond
// answers only public questions (the checkpoints subject and the
// history_card/1 derivation) and refuses every other subject with a signed
// not_authorized refusal, whatever the policy tier. It decides whether a
// subject is answered, never what is answered (ER §3.7, §5).
//
// RequesterID is the identity the caller declared. It is never trusted: it
// does not select a relationship, does not grant any scope, and is not
// recorded. A handle, route, Agent Card or connection is not authorization
// either; only AuthenticatedRequester is read.
type RespondOptions struct {
	AuthenticatedRequester string
	// Deprecated: a declared identity is not authentication. Respond ignores
	// it; set AuthenticatedRequester from the transport's authentication.
	RequesterID string
	Policy      SharePolicy
	// OnRefusal, when set, is called once for each request Respond refuses,
	// with the request's digest, the reason the gate decided on and the
	// reason the refusal carries. They differ only under the uniform refusal
	// policy, which folds a reason that would disclose what the policy
	// protects into policy_declined (evidencebook#580). It is a local
	// diagnostic for the holder's operator: never sealed, replied or served,
	// and it changes no byte a requester or a cut sees. It runs on the
	// caller's goroutine after the refusal is signed and any record of it
	// sealed, with no book lock held, but Release waits until it returns: keep it
	// quick, and do not call back into the Book.
	OnRefusal func(requestDigest, decidedReason, sentReason string)
	// ConductPacks are the pack ids the book's owner holds as conduct packs
	// (BundleRequest.ConductPacks). A record that cites one, whatever its type
	// and whoever sealed it, is treated like the holder's other private
	// records (neverServed): no subject form or derivation serves it, and a
	// request that names it gets the uniform refusal an unknown id gets. The
	// kind is local policy, written into no record.
	ConductPacks []string
	// stapleDeal is the deal a standard_history/1 staple is attached for
	// (Book.StapleForDeal); the answered record carries it.
	stapleDeal string
	// charged, when set, is true once the ask has been counted against a
	// tier budget: a windowed shelf answers it again after a roll.
	charged *bool
}

// AnsweredStatement is the body of the record a responder seals for a
// request it answered for an authenticated requester. It names no
// requester, and records of this type are never served to anyone (they are
// not servable), so asking leaves no trace another requester can read.
type AnsweredStatement struct {
	RequestDigest  string      `json:"request_digest"`
	SubjectKind    SubjectKind `json:"subject_kind,omitempty"`
	Outcome        string      `json:"outcome"`
	Reason         string      `json:"reason,omitempty"`
	Relationship   string      `json:"relationship"`
	Anchor         string      `json:"anchor,omitempty"`
	ArtifactDigest string      `json:"artifact_digest,omitempty"`
	// Deal is set only on the record of the book's own standard_history/1
	// staple (Book.StapleForDeal): the deal the card was attached for, as the
	// host named it. It is how the holder reads which deals the standard card
	// left the book for (Book.StandardCardDeals).
	Deal string `json:"deal,omitempty"`
}

// Respond answers one request, received as request (octets and media type),
// with a signed envelope carrying the canonical Artifact or a signed refusal
// with exactly one registered reason, encoded in the request's encoding
// (profile §6, §11.4.1 rule 3). The artifact is a deterministic function of
// (subject, resolved anchor, derivation) only: the requester, nonce, route,
// profile member and encoding never change its bytes (ER §5, FR-8).
//
// For an authenticated requester whose request was well formed, Respond
// seals an evidence_request_answered record and returns it; otherwise the
// returned Record is zero. Malformed and unauthenticated traffic never
// grows the log and never forces a checkpoint (FR-37).
//
// Respond answers from a snapshot of the log and holds the book's lock only
// to take it, to issue an anchor an authenticated requester's freshness
// floor needs, and to seal the evidence_request_answered record. Answering,
// however many requests arrive at once, never holds Append, Checkpoint or
// any other writer for longer than that (evidencebook#208).
func (b *Book) Respond(ctx context.Context, request Message, opts RespondOptions) (Reply, Record, error) {
	return b.respond(ctx, request, opts, false)
}

// respond is Respond; own marks the book's own request (Book.Staple), which
// the cost policy does not count: the limiter and size cap are for askers.
func (b *Book) respond(ctx context.Context, request Message, opts RespondOptions, own bool) (Reply, Record, error) {
	return b.respondInto(ctx, request, opts, own, b)
}

// respondInto is respond with the evidence_request_answered record sealed
// in into rather than b: a windowed shelf answers from the window book a
// request pins and records the answer in the window open now
// (evidencebook#689 §4).
func (b *Book) respondInto(ctx context.Context, request Message, opts RespondOptions, own bool, into *Book) (Reply, Record, error) {
	if err := opts.Policy.Validate(); err != nil {
		return Reply{}, Record{}, err
	}
	if err := checkConductPacks(opts.ConductPacks); err != nil {
		return Reply{}, Record{}, err
	}
	if request.MediaType != MediaTypeJSON && request.MediaType != MediaTypeCBOR {
		return Reply{}, Record{}, fmt.Errorf("%w: a request is carried as %s or %s, not %q", ErrInvalid, MediaTypeJSON, MediaTypeCBOR, request.MediaType)
	}
	b.answering.RLock()
	defer b.answering.RUnlock()
	a := answer{book: b, ctx: ctx, request: request, opts: opts, own: own, digest: digestBytes(request.Octets)}
	if into != b {
		a.policyFrom = into
	}
	reply, err := a.run()
	if err != nil || !a.seal {
		if err == nil {
			a.notifyRefusal()
		}
		return reply, Record{}, err
	}
	body, err := json.Marshal(a.statement)
	if err != nil {
		return Reply{}, Record{}, err
	}
	record, err := into.appendRecord(ctx, body)
	if err != nil {
		return Reply{}, Record{}, err
	}
	a.notifyRefusal()
	return reply, record, nil
}

// appendRecord seals the answered-request statement under the book's lock,
// which it releases before returning.
func (b *Book) appendRecord(ctx context.Context, body []byte) (Record, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.appendLocked(ctx, Entry{RecordType: RecordTypeRequestAnswered, EpistemicType: ObservedEvent, Links: []Link{}, Statement: body})
}

// notifyRefusal calls RespondOptions.OnRefusal once the refusal is signed and
// any record of it sealed, so it never reports a refusal Respond did not
// return. No book lock is held.
func (a *answer) notifyRefusal() {
	if a.opts.OnRefusal != nil && a.sentReason != "" {
		decided := a.decided
		if decided == "" {
			decided = a.sentReason
		}
		a.opts.OnRefusal(a.digest, decided, a.sentReason)
	}
}

// answer is one request being answered, from a snapshot of the book's log.
type answer struct {
	book      *Book
	ctx       context.Context
	request   Message
	opts      RespondOptions
	own       bool
	now       time.Time
	digest    string
	statement AnsweredStatement
	seal      bool
	// decided is the reason the gate decided before the refusal policy folded
	// it, for RespondOptions.OnRefusal; "" means the reason sent.
	decided string
	// sentReason is the reason of the refusal the answer signed, "" if none.
	sentReason string
	// policyFrom is the book whose disclosure policy decides the answer when
	// it is not book: on a windowed shelf, the window open now, which holds
	// the policy in force (evidencebook#689 §4).
	policyFrom *Book
}

// limitReason is the reason a request asking for profile is refused for a
// limit of the book's own: its size, the rate limiter or the answer's item
// cap. evidence-interop/1 (ER -02 §4.2, §11) refuses load shedding
// capacity_exceeded whatever the refusal policy, so policy_declined stays a
// statement about policy; /0 registers no such token and keeps
// policy_declined, as does a profile the book does not implement.
func limitReason(profile string) string {
	if profile == evidencerequest.ProfileIDv1 {
		return evidencerequest.ReasonCapacityExceeded
	}
	return ReasonPolicyDeclined
}

// requestProfile is the profile a request refused for a limit asks for, so
// the refusal conforms under it: the profile of a request the book reads as
// well formed, ProfileID for any other (§3.3 step 2). It runs only once the
// cost checks have declined the request, and reads it as an answer would, so
// a request is read under one definition of well formed (readRequest) and
// no resolution work runs; the carriages bound a message before it reaches
// the book.
func requestProfile(m Message) string {
	if check := readRequest(m); check.reason == "" {
		return check.request.Profile
	}
	return ProfileID
}

func (a *answer) refuse(reason, detail string) (Reply, error) {
	b := a.book
	refusal := Refusal{RequestDigest: a.digest, Reason: reason, IssuedAt: evidencerequest.ProfileTime(a.now), KeyID: KeyID(b.signer), Detail: detail}
	refusal, err := refusal.Sign(a.ctx, b.signer)
	if err != nil {
		return Reply{}, err
	}
	a.statement.Outcome, a.statement.Reason = OutcomeRefusal, reason
	a.sentReason = reason
	return evidencerequest.EncodeReply(a.request.MediaType, nil, &refusal)
}

// gate is what a decision reads besides the evidence: who asks, and under
// which policies.
type gate struct {
	requester    string // the authenticated requester, or ""
	relationship string
	// pack is the member the answer is decided by; fromSwitches reports that
	// it was read from SharePolicy and a held disclosure policy rather than
	// supplied by the host (ResponderPolicy.Pack).
	pack         DisclosurePack
	fromSwitches bool
	derivations  map[string]derivationEntry
	// standardHistory: the host serves standard_history/1.
	standardHistory bool
	refusalPolicy   string
	// cll: the book's substrate is a Checkpointed Local Log, the only one
	// whose anchors and proofs are served.
	cll bool
	// named is the servable records a record, exchange or correlation
	// subject names.
	named func(Subject) []Header
}

// effectivePolicy is the member an answer is decided by: the host's pack, or
// the one the sharing switches and the held disclosure policy read as.
func effectivePolicy(responder ResponderPolicy, share SharePolicy, held *DisclosurePolicy) (DisclosurePack, bool, error) {
	if responder.Pack != nil {
		return *responder.Pack, false, nil
	}
	pack, err := share.Pack()
	if err != nil {
		return DisclosurePack{}, false, err
	}
	if held != nil {
		pack.Tiers.Stranger.Budget = strangerBudget(int64(held.UnsignedAsksPerWeek))
	}
	return pack, true, nil
}

// recordSubject reports whether a subject names particular records.
func recordSubject(kind SubjectKind) bool {
	return kind == SubjectRecord || kind == SubjectExchange || kind == SubjectCorrelation
}

// tier is the requester's tier for req: a counterparty of this book, and of
// every record a record, exchange or correlation subject names; otherwise
// identified, or a stranger when unauthenticated. A requester no record
// names is not a counterparty whatever the subject, so it learns nothing of
// what is held.
func (g gate) tier(req EvidenceRequest) string {
	switch {
	case g.requester == "":
		return RelationshipStranger
	case g.relationship != RelationshipCounterparty:
		return RelationshipIdentified
	case recordSubject(req.Subject.Kind) && !allName(g.named(req.Subject), g.requester):
		return RelationshipIdentified
	}
	return RelationshipCounterparty
}

// askToken is what a member lists to answer req: the derivation, or the
// subject form.
func askToken(req EvidenceRequest) string {
	return cmp.Or(req.Derivation, string(req.Subject.Kind))
}

// authorized reports whether req may be answered at all. A correlation
// subject matches its key exactly, never by prefix or range, so it names a
// deal's records the way an exchange does (Steven's Q1 amendment on #114).
// range and full_history reach records no one requester is party to, so
// only a listed or granted derivation, or the counts-only
// standard_history/1 card, answers them.
func (g gate) authorized(req EvidenceRequest) bool {
	switch {
	case req.Derivation == DerivationStandardHistory:
		// Counts only, the same for every requester it is answered to
		// (SH §3): any authenticated requester, whatever the tier; never
		// a stranger. It is in no tier's ceiling.
		return g.requester != ""
	case req.Derivation != "" && len(g.derivations[req.Derivation].grants) > 0:
		// The holder's grant to the requesters it names.
		return g.requester != "" && slices.Contains(g.derivations[req.Derivation].grants, g.requester)
	}
	tier := g.tier(req)
	if req.Derivation != "" && recordSubject(req.Subject.Kind) {
		// A projection shows what its registration declares, which nothing
		// here can hold to its definition, so over records it goes only to
		// the counterparty of every record the subject names. A host that
		// passes only the sharing switches lists no definition digest: its
		// projections then follow the record bodies they project.
		return tier == RelationshipCounterparty && (g.pack.answers(tier, req.Derivation) ||
			g.fromSwitches && g.pack.answers(tier, string(req.Subject.Kind)))
	}
	// Only a built-in token answers a derivation over any other subject.
	return !isDigest(req.Derivation) && g.pack.answers(tier, askToken(req))
}

// uniform applies the uniform refusal policy to a reason that would
// disclose what the policy protects.
func (g gate) uniform(reason string) string {
	return evidencerequest.Policy{Uniform: g.refusalPolicy != RefusalPolicySpecific}.Disclose(reason)
}

// responderPolicy is the gate as go/evidencerequest's responder policy: the
// registered derivations, who may have a request answered, the refusal
// policy, and whether the substrate serves anchors at all.
func (g gate) responderPolicy(mayIssue bool) evidencerequest.Policy {
	return evidencerequest.Policy{
		Derivation: func(name string) ([]SubjectKind, bool) {
			if name == DerivationStandardHistory {
				return []SubjectKind{SubjectFullHistory}, g.standardHistory
			}
			entry, ok := g.derivations[name]
			return entry.def.Forms, ok && entry.subjectForm == ""
		},
		// Authorization decides whether, never what (ER §3.7, §5). It is
		// decided before the subject is resolved, from the records the
		// subject names.
		Authorize:  g.authorized,
		Uniform:    g.refusalPolicy != RefusalPolicySpecific,
		Unanchored: !g.cll,
		MayIssue:   mayIssue,
	}
}

// decision is Respond's answer to a well-formed request before any
// artifact is built: the resolution, and the registered derivation named.
type decision struct {
	evidencerequest.Resolution
	def *derivationEntry
}

// decide applies Respond's steps that follow the request reader, in the
// request draft's order (evidencerequest.Decide): the deadline, derivation
// support (at all, then for this subject; ER §3.3), authorization, the
// substrate, coverage, the subject, and the refusal policy. mayIssue says
// whether the responder will issue an anchor to meet a freshness floor;
// when that is what is needed, the decision says NeedAnchor and the caller
// decides again after issuing one.
func decide(view evidencerequest.View, check requestCheck, g gate, now time.Time, mayIssue bool) decision {
	d := decision{Resolution: evidencerequest.Decide(view, check.request, g.responderPolicy(mayIssue), now)}
	if entry, ok := g.derivations[check.request.Derivation]; ok && d.Reason == "" {
		d.def = &entry
	}
	return d
}

func (a *answer) run() (Reply, error) {
	b := a.book
	limit := b.responder.maxRequestBytes()
	// The lock is held only for what must be serialized with the book's
	// writers: its clock, the limiter (which the book has always called
	// under its lock) and the snapshot.
	b.mu.Lock()
	a.now = b.now()
	// Cost policy first: an oversized or over-limit request is declined
	// before it is resolved (FR-37); it is read only to pick the reason
	// (requestProfile).
	oversized := !a.own && len(a.request.Octets) > limit
	limited := !a.own && !oversized && b.responder.Limiter != nil && !b.responder.Limiter.Allow(a.opts.AuthenticatedRequester, a.now)
	log, derivations := b.logLocked(), maps.Clone(b.derivations)
	// The book's own disclosure policy, when it holds one, decides the
	// switches it governs, whatever the caller passed.
	b.mu.Unlock()
	// log is a snapshot, so the scan for the policy holds no lock.
	policyLog := log
	if a.policyFrom != nil {
		a.policyFrom.mu.Lock()
		policyLog = a.policyFrom.logLocked()
		a.policyFrom.mu.Unlock()
	}
	held, hasPolicy, err := policyInForce(policyLog)
	if err != nil {
		return Reply{}, err
	}
	var heldPolicy *DisclosurePolicy
	if hasPolicy {
		a.opts.Policy = held.overlay(a.opts.Policy)
		heldPolicy = &held
	}
	pack, fromSwitches, err := effectivePolicy(b.responder, a.opts.Policy, heldPolicy)
	if err != nil {
		return Reply{}, err
	}
	if oversized || limited {
		return a.refuse(limitReason(requestProfile(a.request)), "")
	}
	// The book answers evidence-interop/0 and /1, and an unknown profile's
	// detail lists both (§3.3 step 4), however many the library knows.
	check := readRequest(a.request)
	if check.reason != "" {
		return a.refuse(check.reason, check.detail)
	}
	req := check.request
	// The budget is the requester's, read from the records of the book the
	// answer is recorded in and never from the subject or the window it
	// pins: which budget an ask is counted against must not show what the
	// book holds. It is counted before anything is resolved.
	asker := relationshipIn(policyLog, a.opts.AuthenticatedRequester)
	counted := a.charge(pack, asker, req)
	if !counted && asker == RelationshipStranger {
		return a.refuse(ReasonPolicyDeclined, "")
	}
	view, err := b.view(a.ctx, log, a.opts.ConductPacks)
	if err != nil {
		return Reply{}, err
	}
	// checkpoint_range is recorded as checkpoints: the statement's subject
	// kind is the request draft's registered form, as before -03 and as the
	// Rust book records it.
	statementKind := req.Subject.Kind
	if statementKind == SubjectCheckpointRange {
		statementKind = SubjectCheckpoints
	}
	a.statement = AnsweredStatement{RequestDigest: a.digest, SubjectKind: statementKind, Relationship: view.relationship(a.opts.AuthenticatedRequester)}
	a.seal = a.statement.Relationship != RelationshipStranger
	a.statement.Deal = a.opts.stapleDeal
	_, isCLL := b.commitments.(cllMaterialSource)
	g := gate{requester: a.opts.AuthenticatedRequester, relationship: a.statement.Relationship, pack: pack, fromSwitches: fromSwitches, derivations: derivations, standardHistory: a.opts.Policy.servesStandardHistory(b.standardHistory), refusalPolicy: b.responder.RefusalPolicy, cll: isCLL, named: view.named}
	if !counted {
		return a.refuse(ReasonPolicyDeclined, "")
	}
	d := decide(view, check, g, a.now, a.seal)
	if d.NeedAnchor {
		b.mu.Lock()
		err := b.issueAnchorLocked(a.ctx, check)
		log = b.logLocked()
		b.mu.Unlock()
		if err != nil {
			return Reply{}, err
		}
		if view, err = b.view(a.ctx, log, a.opts.ConductPacks); err != nil {
			return Reply{}, err
		}
		// The new snapshot may hold records sealed since the first, among
		// them one naming the requester as a counterparty.
		a.statement.Relationship = view.relationship(a.opts.AuthenticatedRequester)
		g.relationship, g.named = a.statement.Relationship, view.named
		if d = decide(view, check, g, a.now, false); d.NeedAnchor {
			a.decided = ReasonCoverageUnsatisfiable
			d.Reason = g.uniform(ReasonCoverageUnsatisfiable)
		}
	}
	if d.Reason != "" {
		if a.opts.OnRefusal != nil && a.decided == "" && g.refusalPolicy != RefusalPolicySpecific {
			// Decide again without the fold, only to tell the operator what
			// the gate decided; decide reads the snapshot and changes nothing.
			gs := g
			gs.refusalPolicy = RefusalPolicySpecific
			a.decided = decide(view, check, gs, a.now, false).Reason
		}
		return a.refuse(d.Reason, "")
	}
	r, def := d.Resolution, d.def
	anchor := view.checkpoints[r.Anchor]
	built, err := b.buildArtifact(a.ctx, view, req, anchor, r.Leaves, def)
	if err != nil {
		return Reply{}, err
	}
	if built.overLimit {
		return a.refuse(limitReason(req.Profile), "")
	}
	if built.declined {
		return a.refuse(ReasonPolicyDeclined, "")
	}
	if req.Deadline != "" {
		if deadline, _ := evidencerequest.ParseRequestTime(req.Deadline); b.clock().After(deadline) {
			return a.refuse(ReasonDeadlineUnmet, "")
		}
	}
	envelope := Envelope{
		Profile: req.Profile, RequestDigest: a.digest, Subject: req.Subject, Derivation: req.Derivation,
		Anchor: Anchor{Digest: anchorDigest(anchor)}, ArtifactDigest: digestBytes(built.artifact),
		Verification: built.verification, Responder: KeyID(b.signer), IssuedAt: evidencerequest.ProfileTime(a.now),
		Artifact: built.artifact, VerificationContent: built.material,
	}
	if r.HalfPin {
		envelope.Anchor.Digest = req.Coverage.ExpectedPin
	}
	if floor := req.Coverage.MinFreshness; floor != nil {
		if floor.Size != nil {
			size := anchor.TreeSize
			envelope.Anchor.FreshnessSize = &size
		} else {
			envelope.Anchor.FreshnessTime = evidencerequest.ProfileTime(anchor.IssuedAt)
		}
	}
	envelope, err = envelope.Sign(a.ctx, b.signer)
	if err != nil {
		return Reply{}, err
	}
	a.statement.Outcome, a.statement.Anchor, a.statement.ArtifactDigest = OutcomeArtifact, envelope.Anchor.Digest, envelope.ArtifactDigest
	return evidencerequest.EncodeReply(a.request.MediaType, &envelope, nil)
}

// charge counts the ask against the tier's budget, once however often it is
// answered. The holder's own asks are not counted.
func (a *answer) charge(pack DisclosurePack, tier string, req EvidenceRequest) bool {
	if a.own || (a.opts.charged != nil && *a.opts.charged) {
		return true
	}
	b := a.book
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.chargeLocked(pack, tier, a.opts.AuthenticatedRequester, askToken(req), a.now) {
		return false
	}
	if a.opts.charged != nil {
		*a.opts.charged = true
	}
	return true
}

// issueAnchorLocked issues an anchor meeting check's freshness floor unless one
// already does: answers decide from their own snapshots, so several may
// find the floor unmet at once, and only the first issues one.
func (b *Book) issueAnchorLocked(ctx context.Context, check requestCheck) error {
	stored, err := b.store.Checkpoints(ctx)
	if err != nil {
		return err
	}
	for _, cp := range slices.Backward(stored) {
		if cp.Kind == SubstrateKindCLL {
			if evidencerequest.AnchorMeets(evidencerequest.AnchorView{Entries: cp.Entries, IssuedAt: cp.IssuedAt}, check.request.Coverage.MinFreshness, check.floorTime) {
				return nil
			}
			break
		}
	}
	_, err = b.checkpointLocked(ctx)
	return err
}

// relationship classifies an authenticated requester by counterparty_ref
// on the book's own records. It is only ever given the authenticated
// identity: a counterparty_ref value is not a credential, so knowing one
// grants nothing. Records of answered requests name no requester, so asking
// never makes a stranger a counterparty.
func (v *bookView) relationship(authenticated string) string {
	return relationshipIn(v.log, authenticated)
}

// relationshipIn is relationship over the records of log.
func relationshipIn(log []Record, authenticated string) string {
	if authenticated == "" {
		return RelationshipStranger
	}
	for _, record := range log {
		if record.Header.CounterpartyRef == authenticated {
			return RelationshipCounterparty
		}
	}
	return RelationshipIdentified
}

// clock reads the book's clock under its lock: Config.Now has only ever
// been called with the lock held.
func (b *Book) clock() time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.now()
}

// bookView is the Book's evidencerequest.View over one snapshot of its log
// (Book.logLocked). It reads nothing the book changes after the snapshot,
// so it needs no lock. Its checkpoints are the stored ones that cover no
// record past the snapshot: every anchor it resolves, and so every proof
// built at that anchor's size, is about records the snapshot holds, however
// far the log has grown since (evidencebook#208).
type bookView struct {
	// private are the leaves of records that cite a conduct pack: never
	// served, like neverServed record types.
	private     map[uint64]bool
	log         []Record
	checkpoints []Checkpoint
	views       []evidencerequest.AnchorView
	leaves      map[string]uint64
	commitments []retentionCommitment
	// subjectRoots are the subject ids of the snapshot's subject_root
	// records, by record id (correlationOf).
	subjectRoots map[string]string
}

func (b *Book) view(ctx context.Context, log []Record, conduct []string) (*bookView, error) {
	history, err := b.store.Checkpoints(ctx)
	if err != nil {
		return nil, err
	}
	v := &bookView{log: log, leaves: make(map[string]uint64, len(log)), private: map[uint64]bool{}}
	for _, cp := range history {
		if cp.Kind != SubstrateKindCLL || cp.Entries > uint64(len(log)) {
			continue
		}
		v.checkpoints = append(v.checkpoints, cp)
		v.views = append(v.views, evidencerequest.AnchorView{Digest: anchorDigest(cp), Entries: cp.Entries, IssuedAt: cp.IssuedAt})
	}
	for i, record := range log {
		v.leaves[record.RecordID] = uint64(i)
		if len(conduct) > 0 {
			// A statement that cannot be read fails closed: not served.
			if pack, err := conductPackCited(record.RecordID, record.Header, conduct); pack != "" || err != nil {
				v.private[uint64(i)] = true
			}
		}
		if record.Header.RecordType == RecordTypeSubjectRoot {
			if statement, err := readSubjectRoot(record.Header.Statement); err == nil {
				if v.subjectRoots == nil {
					v.subjectRoots = map[string]string{}
				}
				v.subjectRoots[record.RecordID] = statement.SubjectID
			}
		}
		if record.Header.RecordType == RecordTypeRetentionCommitment {
			if c, ok := readRetentionCommitment(record.Header.Statement); ok {
				v.commitments = append(v.commitments, c)
			}
		}
	}
	return v, nil
}

// record is the snapshot's record with id, if it holds one.
func (v *bookView) record(id string) (Record, bool) {
	leaf, ok := v.leaves[id]
	if !ok {
		return Record{}, false
	}
	return v.log[leaf], true
}

func (v *bookView) Anchors() []evidencerequest.AnchorView { return v.views }
func (v *bookView) LogEntries() uint64                    { return uint64(len(v.log)) }

// servableDigest is false only for a record this snapshot holds that is not
// servable; an id it does not hold is the evidencerequest library's to refuse.
func (v *bookView) servableDigest(digest string) bool {
	leaf, held := v.leaves[digest]
	return !held || v.Servable(leaf)
}

func (v *bookView) LeafOf(digest string) (uint64, bool) {
	leaf, ok := v.leaves[digest]
	return leaf, ok && v.Servable(leaf)
}

// servable: the responder's own bookkeeping of who asked and what it
// disclosed is never served, so one requester's asking or receiving can
// never be read by another (NFR-2, NFR-4).
func (v *bookView) Servable(leaf uint64) bool {
	if leaf >= uint64(len(v.log)) {
		return false
	}
	return !neverServed(v.log[leaf].Header.RecordType) && !v.private[leaf]
}

// neverServed reports the record types that are the holder's own
// bookkeeping or rules: no subject form and no derivation serves them.
func neverServed(recordType string) bool {
	return recordType == RecordTypeRequestAnswered || recordType == RecordTypeDisclosure || recordType == RecordTypePolicy
}

func (v *bookView) matching(match func(Header) bool) []uint64 {
	var out []uint64
	for i, record := range v.log {
		if match(record.Header) && v.Servable(uint64(i)) {
			out = append(out, uint64(i))
		}
	}
	return out
}

// Correlated is a correlation subject's records. A record that carries the
// header's correlation identifier (correlation.exchange_id) is held under
// that identifier and no other. Only a record that carries no exchange_id is held
// under its subject_ref, as before. A host can then keep subject_ref for
// its own use, for example one value per step of a deal, and still answer
// for the deal as a whole (Personal-Agent History Profile v0 §1).
func (v *bookView) Correlated(id string) []uint64 {
	return v.matching(func(h Header) bool { return v.correlationOf(h) == id })
}

// correlationOf is the correlation identifier a record is held under: the
// subject_id of a subject_root it cites (the subject convention v0,
// evidencebook#116), else as the package's correlationOf reads it, so a
// book with no subject_root reads as before.
func (v *bookView) correlationOf(h Header) string {
	for _, target := range h.LinksTo(Cites) {
		if id, ok := v.subjectRoots[target]; ok {
			return id
		}
	}
	return correlationOf(h)
}

// correlationOf is the correlation identifier a record that cites no
// subject_root is held under.
func correlationOf(h Header) string {
	if h.Correlation != nil && h.Correlation.ExchangeID != "" {
		return h.Correlation.ExchangeID
	}
	return h.SubjectRef
}

// named is the servable records a record, exchange or correlation subject
// names, whether or not the anchor covers them yet: the record itself,
// every record citing the half, or every record held under the key.
func (v *bookView) named(subject Subject) []Header {
	var leaves []uint64
	switch subject.Kind {
	case SubjectRecord:
		if leaf, ok := v.LeafOf(subject.Digest); ok {
			leaves = append(leaves, leaf)
		}
	case SubjectExchange:
		leaves = v.Citing(subject.Digest)
	case SubjectCorrelation:
		leaves = v.Correlated(subject.Correlation)
	}
	headers := make([]Header, len(leaves))
	for i, leaf := range leaves {
		headers[i] = v.log[leaf].Header
	}
	return headers
}

func (v *bookView) Citing(half string) []uint64 {
	// An exchange on a private record's id is refused as an unknown id is.
	if leaf, held := v.leaves[half]; held && !v.Servable(leaf) {
		return nil
	}
	return v.matching(func(h Header) bool { return slices.Contains(h.LinksTo(Cites), half) })
}

func (v *bookView) Lapsed(subject Subject, now time.Time) bool {
	// A private record is answered as an unknown id, never as lapsed.
	if (subject.Kind == SubjectRecord || subject.Kind == SubjectExchange) && !v.servableDigest(subject.Digest) {
		return false
	}
	for _, c := range v.commitments {
		if c.subject == subject && now.After(c.until) {
			return true
		}
	}
	return false
}

// capsulePreimage is a record's octets as the log commits them: UTF-8 of
// JCS of the record capsule without capsule_id and the local-only producer
// fields, whose SHA-256 is the record id (the logged entry).
func capsulePreimage(capsule []byte, recordID string) ([]byte, error) {
	decoded, err := decodeJSON(capsule)
	if err != nil {
		return nil, fmt.Errorf("%w: capsule %s: %v", ErrCorrupt, recordID, err)
	}
	fields, ok := decoded.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: capsule %s is not an object", ErrCorrupt, recordID)
	}
	delete(fields, "capsule_id")
	for name := range canonical.LocalOnlyFields {
		delete(fields, name)
	}
	body, err := canonical.JCS(fields)
	if err != nil {
		return nil, fmt.Errorf("%w: capsule %s: %v", ErrCorrupt, recordID, err)
	}
	if digestBytes(body) != recordID {
		return nil, fmt.Errorf("%w: capsule body does not hash to record id %s", ErrCorrupt, recordID)
	}
	return body, nil
}
