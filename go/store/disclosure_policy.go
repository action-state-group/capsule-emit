// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/standardhistory"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The disclosure policy document extends loop's disclosure-policy/0 (the
// signed file whose digest sits in a holder's commitment). The `policy`
// member of that file is a DisclosurePolicy. Every change to it is a sealed
// policy record (RecordTypePolicy); a record already sent is never edited,
// and a reply already given stays what it was.
const (
	// PolicyProfile is the document's profile token, loop's.
	PolicyProfile = "disclosure-policy/0"
	// PolicyChangeProfile is the executor's input: a base policy, the
	// fields to change and the steps to run afterwards.
	PolicyChangeProfile = "policy-change/v1"
	// DefaultPolicyName is the shipped policy's name.
	DefaultPolicyName = "evidencebook default v1"
	// LegacyDefaultPolicyName is the name the shipped policy had before
	// DefaultPolicyName (evidencebook#1163). It is read-side only: a book
	// that adopted the default under it keeps that sealed name, which is
	// part of the policy's digest, and every later record that carries the
	// policy forward (a change, a window rollover) repeats it unchanged.
	// Nothing writes it into a new adoption.
	LegacyDefaultPolicyName = "Action State default v1"
	// RecordTypePolicy is the record type of a policy record: the policy
	// adopted, or one field's change. It is the holder's own rules and is
	// never served to anyone.
	RecordTypePolicy = "disclosure_policy"
)

// Holder kinds a policy is shipped for.
const (
	HolderPerson = "person"
	HolderNode   = "node"
)

// Settings fields a policy-change/v1 may name, in page order.
const (
	FieldStandardHistory = "standard_history"
	FieldWindow          = "window"
	FieldStaple          = "staple"
	FieldMoreThanStd     = "more_than_standard"
	FieldReceipt         = "receipt"
	FieldUnsignedAsks    = "unsigned_asks_per_week"
	FieldUnderContract   = "under_contract"
	FieldAskedLogDays    = "asked_log_retention_days"
)

// SettingsFields lists every changeable field, in page order.
var SettingsFields = []string{FieldStandardHistory, FieldWindow, FieldStaple, FieldMoreThanStd, FieldReceipt, FieldUnsignedAsks, FieldUnderContract, FieldAskedLogDays}

// NeverList is the fixed text of what no setting and no asker can reach
// (Steven, 9b brief, primitive 3). It is in every policy document and is
// not a setting: a document that carries any other list is refused, and a
// change that names one of these is refused.
var NeverList = []string{
	"name", "contact", "items", "amounts_beyond_bands", "counterparties_except_to_themselves",
	"messages", "rules", "asked_of_you_log", "shop_purchases", "pre_book_history",
	"forum_exception_holders_own_copy_only",
}

// neverFields are the names a change may not carry; they are the
// never-list's items as a person or an agent would spell them.
var neverFields = []string{"never", "name", "contact", "items", "amounts", "counterparties", "messages", "rules", "asked_of_you_log", "shop_purchases", "pre_book_history", "proof_of_records", "proof"}

// Steps a policy-change/v1 may list in then[].
var policyThenSteps = []string{"rebuild_card", "rebuild_receipts", "probe_as_stranger", "probe_as_signed", "make_report"}

var (
	// ErrStaleRound reports a change composed against a policy round that
	// is no longer in force, as stale_check reports a stale approval.
	ErrStaleRound = errors.New("evidencebook: stale settings round")
	// ErrNeverList reports a change that names a never-list item.
	ErrNeverList = errors.New("evidencebook: never-list item")
	// ErrNoPolicy reports a book that has adopted no disclosure policy.
	ErrNoPolicy = errors.New("evidencebook: no disclosure policy adopted")
)

// DisclosurePolicy is the `policy` member of a disclosure-policy/0 file.
type DisclosurePolicy struct {
	Name   string `json:"name"`
	Holder string `json:"holder"`
	// Round counts the settings rounds applied; a change names the round
	// it was composed against.
	Round uint64 `json:"round"`
	// StandardHistory is "on" or "off": whether standard_history/1 is
	// answered to a requester that signs.
	StandardHistory string `json:"standard_history"`
	// Window is how far back the card counts: "1", "3", "12" (months) or "all".
	Window string `json:"window"`
	// Staple is "on" or "off": attach the card to offers and orders.
	Staple string `json:"staple"`
	// MoreThanStandard is who decides a signed ask past the policy:
	// "ask_me" or "operator_decides".
	MoreThanStandard string `json:"more_than_standard"`
	// Receipt is "always" or "off": record-at-completion, both sides.
	Receipt string `json:"receipt"`
	// UnsignedAsksPerWeek limits askers that do not sign; 0 sets no limit.
	// It is never applied to signed askers or to the staple.
	UnsignedAsksPerWeek int `json:"unsigned_asks_per_week"`
	// UnderContract is "none" or "named_by_contract" (the under_contract
	// tier scope, applied only when a contract names it).
	UnderContract string `json:"under_contract"`
	// AskedLogRetentionDays is how long the holder-only asked-of-you log
	// is kept; 0 keeps it until the holder deletes it.
	AskedLogRetentionDays int      `json:"asked_log_retention_days"`
	Never                 []string `json:"never"`
}

// DefaultDisclosurePolicy is "evidencebook default v1" for a holder kind:
// Muse's person defaults, or Mesh's node defaults.
func DefaultDisclosurePolicy(holder string) (DisclosurePolicy, error) {
	p := DisclosurePolicy{Name: DefaultPolicyName, Holder: holder, StandardHistory: "on", Window: "3", Staple: "off", MoreThanStandard: "ask_me",
		Receipt: "always", UnsignedAsksPerWeek: 3, UnderContract: "none", Never: slices.Clone(NeverList)}
	switch holder {
	case HolderPerson:
	case HolderNode:
		p.Window, p.Staple, p.MoreThanStandard, p.UnsignedAsksPerWeek = "12", "on", "operator_decides", 0
	default:
		return DisclosurePolicy{}, fmt.Errorf("%w: policy holder %q is neither person nor node", ErrInvalid, holder)
	}
	return p, nil
}

// Validate rejects any value outside its enumeration and any never-list
// that is not the fixed one.
func (p DisclosurePolicy) Validate() error {
	if p.Name == "" {
		return fmt.Errorf("%w: a disclosure policy has a name", ErrInvalid)
	}
	if !slices.Contains([]string{HolderPerson, HolderNode}, p.Holder) {
		return fmt.Errorf("%w: policy holder %q is neither person nor node", ErrInvalid, p.Holder)
	}
	for _, c := range []struct {
		field, value string
		allowed      []string
	}{
		{FieldStandardHistory, p.StandardHistory, []string{"on", "off"}},
		{FieldWindow, p.Window, []string{"1", "3", "12", "all"}},
		{FieldStaple, p.Staple, []string{"on", "off"}},
		{FieldMoreThanStd, p.MoreThanStandard, []string{"ask_me", "operator_decides"}},
		{FieldReceipt, p.Receipt, []string{"always", "off"}},
		{FieldUnderContract, p.UnderContract, []string{"none", "named_by_contract"}},
	} {
		if !slices.Contains(c.allowed, c.value) {
			return fmt.Errorf("%w: policy %s=%q is not one of %v", ErrInvalid, c.field, c.value, c.allowed)
		}
	}
	if p.UnsignedAsksPerWeek < 0 || p.AskedLogRetentionDays < 0 {
		return fmt.Errorf("%w: policy limits must not be negative", ErrInvalid)
	}
	if !slices.Equal(p.Never, NeverList) {
		return fmt.Errorf("%w: the never-list is fixed text and a policy carries it unchanged", ErrInvalid)
	}
	return nil
}

// Digest is the sha256 of the policy's JCS octets: the digest a standard
// card names (SH §5.1) and a commitment carries.
func (p DisclosurePolicy) Digest() (string, error) {
	body, err := canonicalJSON(p)
	if err != nil {
		return "", err
	}
	return digestBytes(body), nil
}

// SharePolicy is the switches Respond reads under this policy, the rest
// at their defaults. A book that holds the policy applies it over whatever
// SharePolicy its caller passes (Book.Respond, Book.Doctor).
func (p DisclosurePolicy) SharePolicy() SharePolicy { return p.overlay(DefaultSharePolicy()) }

// StandardPolicy is the two members of the policy a standard_history/1
// card states: its digest and its window (SH §5.1).
func (p DisclosurePolicy) StandardPolicy() (standardhistory.Policy, error) {
	digest, err := p.Digest()
	if err != nil {
		return standardhistory.Policy{}, err
	}
	w := standardhistory.Window{All: true}
	if p.Window != "all" {
		months, _ := strconv.Atoi(p.Window)
		w = standardhistory.Window{Months: months}
	}
	return standardhistory.Policy{Digest: digest, Window: w}, nil
}

// overlay is base with the switches this policy governs: standard history
// and record-at-completion. The others (history_segments, adjudications,
// witness) stay the caller's.
func (p DisclosurePolicy) overlay(base SharePolicy) SharePolicy {
	base.StandardHistory = p.StandardHistory
	base.RecordAtCompletion = "counterparty"
	if p.Receipt == "off" {
		base.RecordAtCompletion = "off"
	}
	return base
}

// The disclosure pack profile v0 (evidencebook
// docs/disclosure-pack-profile-v0.md) fixes the `policy` member of the signed
// disclosure-policy/0 file. A member without PackProfile is an earlier shape.
const (
	// PackProfile is the profile token of a disclosure-pack/0 member.
	PackProfile = "disclosure-pack/0"
	// PackBaseline is the private-class baseline a member names.
	PackBaseline = "disclosure-baseline@1"

	answerStandardHistoryCard = "standard_history/5"
	answerRecord              = "record"
	answerExchange            = "exchange"
	answerCorrelation         = "correlation"
	answerDealHalf            = "deal_half"
	answerAdjudication        = "adjudication"
)

// baselinePrivate are disclosure-baseline@1's classes, which every member
// lists; personPrivate are the ones a person's default adds.
var (
	baselinePrivate = []string{"amounts", "counterparty_identities", "exact_timestamps", "free_text", "other_customers", "payload_content", "reasoning"}
	personPrivate   = []string{"name", "contact", "asked_of_you_log", "shop_purchases", "pre_book_history"}
)

// DisclosurePack is a disclosure-pack/0 `policy` member.
type DisclosurePack struct {
	Profile         string      `json:"profile"`
	Baseline        string      `json:"baseline"`
	Private         []string    `json:"private"`
	Tiers           PackTiers   `json:"tiers"`
	Judged          []JudgedRow `json:"judged"`
	MaxRequestBytes int64       `json:"max_request_bytes"`
	// Settings are holder settings that are not disclosure; the profile does
	// not interpret them, but the policy digest covers them.
	Settings json.RawMessage `json:"settings,omitempty"`
}

// PackTiers are the four tiers of a member.
type PackTiers struct {
	Stranger      PackTier `json:"stranger"`
	Identified    PackTier `json:"identified"`
	Counterparty  PackTier `json:"counterparty"`
	UnderContract PackTier `json:"under_contract"`
}

// PackTier lists what one tier is answered, beside what the tiers below it
// list, and its budget. Only an empty under_contract may have no budget.
type PackTier struct {
	Answers []string    `json:"answers"`
	Budget  *PackBudget `json:"budget,omitempty"`
}

// PackBudget is at most Asks requests in any Per; a nil Asks sets no limit.
type PackBudget struct {
	Asks        *int64 `json:"asks"`
	Per         string `json:"per"`
	Placeholder bool   `json:"placeholder"`
	Shared      bool   `json:"shared,omitempty"`
}

// JudgedRow names a judged row of a published pack.
type JudgedRow struct {
	ID      string `json:"id"`
	Pack    string `json:"pack"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

// disclosurePackSchemaJSON is a byte-for-byte copy of
// schemas/disclosure-pack.schema.json in action-state-group/evidencebook at
// 8df0056345f36091d70b38042caab614db6911f6.
//
//go:embed schemas/vendor/disclosure-pack.schema.json
var disclosurePackSchemaJSON []byte

var disclosurePackSchema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(disclosurePackSchemaJSON))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	if err := c.AddResource("disclosure-pack.schema.json", doc); err != nil {
		return nil, err
	}
	return c.Compile("disclosure-pack.schema.json")
})

// ParseDisclosurePack reads a disclosure-pack/0 member. It refuses what the
// profile's schema refuses. It does not apply the signer's extra refusals
// (Adoptable).
func ParseDisclosurePack(member []byte) (DisclosurePack, error) {
	schema, err := disclosurePackSchema()
	if err != nil {
		return DisclosurePack{}, err
	}
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(member))
	if err != nil {
		return DisclosurePack{}, fmt.Errorf("%w: disclosure pack: %v", ErrInvalid, err)
	}
	if err := schema.Validate(value); err != nil {
		return DisclosurePack{}, fmt.Errorf("%w: disclosure pack: %v", ErrInvalid, err)
	}
	var p DisclosurePack
	if err := decodeStrict(member, &p); err != nil {
		return DisclosurePack{}, fmt.Errorf("%w: disclosure pack: %v", ErrInvalid, err)
	}
	// The whole member has a JCS form, settings included (profile §1).
	if _, err := p.Digest(); err != nil {
		return DisclosurePack{}, fmt.Errorf("%w: disclosure pack: %v", ErrInvalid, err)
	}
	return p, nil
}

// Validate refuses a member the profile's schema refuses.
func (p DisclosurePack) Validate() error {
	body, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("%w: disclosure pack: %v", ErrInvalid, err)
	}
	_, err = ParseDisclosurePack(body)
	return err
}

// Digest is the policy digest: the SHA-256 of the member's JCS octets.
func (p DisclosurePack) Digest() (string, error) {
	body, err := canonicalJSON(p)
	if err != nil {
		return "", err
	}
	return digestBytes(body), nil
}

// Adoptable applies the refusals a signer or adopter adds to the schema: a
// non-empty judged, a non-empty under_contract (evidence_obligations is not
// specified), and a derivation digest that is not in definitions. A caller
// passes the digests of the exchange_corroboration/1 and Service History
// definition documents it holds and serves.
func (p DisclosurePack) Adoptable(definitions []string) error {
	if err := p.enforceable(); err != nil {
		return err
	}
	for _, tier := range []PackTier{p.Tiers.Identified, p.Tiers.Counterparty} {
		for _, a := range tier.Answers {
			if isDigest(a) && !slices.Contains(definitions, a) {
				return fmt.Errorf("%w: disclosure pack lists the derivation %s, whose definition is not held", ErrInvalid, a)
			}
		}
	}
	return nil
}

// enforceable refuses a member whose restrictions nothing here enforces.
// A holder may sign classes this code does not know (Adoptable), but a book
// refuses to answer under one (servable).
func (p DisclosurePack) enforceable() error {
	if err := p.Validate(); err != nil {
		return err
	}
	if len(p.Judged) > 0 {
		return fmt.Errorf("%w: disclosure pack: no judged row can be run, so a member with one is refused", ErrInvalid)
	}
	if len(p.Tiers.UnderContract.Answers) > 0 {
		return fmt.Errorf("%w: disclosure pack: evidence_obligations is not specified, so under_contract must be empty", ErrInvalid)
	}
	for _, b := range []*PackBudget{p.Tiers.Stranger.Budget, p.Tiers.Identified.Budget, p.Tiers.Counterparty.Budget} {
		if b != nil && b.Asks != nil {
			if _, err := periodDuration(b.Per); err != nil {
				return err
			}
		}
	}
	return nil
}

// servable is what a book answers under: an enforceable member with no
// private class beyond the ones it knows how to keep back, and no
// derivation digest below the counterparty tier.
func (p DisclosurePack) servable() error {
	if err := p.enforceable(); err != nil {
		return err
	}
	for _, class := range p.Private {
		if !slices.Contains(baselinePrivate, class) && !slices.Contains(personPrivate, class) {
			return fmt.Errorf("%w: disclosure pack: the private class %q is not one this responder enforces", ErrInvalid, class)
		}
	}
	if i := slices.IndexFunc(p.Tiers.Identified.Answers, isDigest); i >= 0 {
		return fmt.Errorf("%w: disclosure pack: this responder answers the derivation %s to a counterparty only", ErrInvalid, p.Tiers.Identified.Answers[i])
	}
	return nil
}

func (p DisclosurePack) clone() DisclosurePack {
	cloneTier := func(t PackTier) PackTier {
		t.Answers = slices.Clone(t.Answers)
		if t.Budget != nil {
			b := *t.Budget
			if b.Asks != nil {
				n := *b.Asks
				b.Asks = &n
			}
			t.Budget = &b
		}
		return t
	}
	p.Private, p.Judged, p.Settings = slices.Clone(p.Private), slices.Clone(p.Judged), slices.Clone(p.Settings)
	p.Tiers = PackTiers{Stranger: cloneTier(p.Tiers.Stranger), Identified: cloneTier(p.Tiers.Identified), Counterparty: cloneTier(p.Tiers.Counterparty), UnderContract: cloneTier(p.Tiers.UnderContract)}
	return p
}

var periodPattern = regexp.MustCompile(`^P(?:([0-9]+)D)?(?:T(?:([0-9]+)H)?(?:([0-9]+)M)?(?:([0-9]+)S)?)?$`)

// periodDuration reads a budget's ISO 8601 period. One too long to hold is
// refused rather than shortened.
func periodDuration(per string) (time.Duration, error) {
	m := periodPattern.FindStringSubmatch(per)
	if m == nil {
		return 0, fmt.Errorf("%w: budget period %q", ErrInvalid, per)
	}
	var total time.Duration
	for i, unit := range []time.Duration{24 * time.Hour, time.Hour, time.Minute, time.Second} {
		if m[i+1] == "" {
			continue
		}
		n, err := strconv.ParseInt(m[i+1], 10, 64)
		if err != nil || n > int64((math.MaxInt64-total)/unit) {
			return 0, fmt.Errorf("%w: budget period %q is too long", ErrInvalid, per)
		}
		total += time.Duration(n) * unit
	}
	if total <= 0 {
		return 0, fmt.Errorf("%w: budget period %q is empty", ErrInvalid, per)
	}
	return total, nil
}

// EarlierDefinitions are the definition digests a Mesh plugin member's
// switches name.
type EarlierDefinitions struct {
	ExchangeCorroboration string
	ServiceHistory        []string
}

// EarlierReading is what the profile's migration table (§7) reads from an
// earlier `policy` member. A nil list is a tier the member says nothing about.
type EarlierReading struct {
	Stranger       *[]string      `json:"stranger,omitempty"`
	Identified     *[]string      `json:"identified,omitempty"`
	Counterparty   *[]string      `json:"counterparty,omitempty"`
	UnderContract  *[]string      `json:"under_contract,omitempty"`
	StrangerBudget *PackBudget    `json:"stranger_budget,omitempty"`
	PrivateAdds    []string       `json:"private_adds,omitempty"`
	Settings       map[string]any `json:"settings,omitempty"`
	KeptAsSettings []string       `json:"kept_as_settings,omitempty"`
	// Narrowed names the settings read as less than they said:
	// history_segments=peers is read as counterparties.
	Narrowed []string `json:"narrowed,omitempty"`
}

type earlierMember struct {
	// The Mesh plugin's keys, capsule-cli's and Goose's.
	StrangerSafe          *[]string `json:"stranger_safe"`
	ShareStandardHistory  *string   `json:"share_standard_history"`
	ShareCorroboration    *string   `json:"share_exchange_corroboration"`
	ShareHistorySegments  *string   `json:"share_history_segments"`
	ShareRecordAtComplete *string   `json:"share_record_at_completion"`
	ShareAdjudications    *string   `json:"share_adjudications"`
	ShareDealHalf         *string   `json:"share_deal_half"`
	ShareDealFile         *string   `json:"share_deal_file"`
	AdvertiseRequests     *string   `json:"advertise_evidence_requests"`
	Witness               *string   `json:"witness"`
	// SharePolicy's keys.
	RecordAtCompletion *string `json:"record_at_completion"`
	HistorySegments    *string `json:"history_segments"`
	Adjudications      *string `json:"adjudications"`
	StandardHistory    *string `json:"standard_history"`
	// DisclosurePolicy's keys.
	Name                  *string `json:"name"`
	Holder                *string `json:"holder"`
	Round                 *uint64 `json:"round"`
	Window                *string `json:"window"`
	Staple                *string `json:"staple"`
	MoreThanStandard      *string `json:"more_than_standard"`
	Receipt               *string `json:"receipt"`
	UnsignedAsksPerWeek   *int64  `json:"unsigned_asks_per_week"`
	AskedLogRetentionDays *int    `json:"asked_log_retention_days"`
}

// ReadEarlierPolicy reads an earlier `policy` member by the profile's
// migration table (§7).
func ReadEarlierPolicy(member []byte, defs EarlierDefinitions) (EarlierReading, error) {
	var m earlierMember
	if err := json.Unmarshal(member, &m); err != nil {
		return EarlierReading{}, fmt.Errorf("%w: policy member: %v", ErrInvalid, err)
	}
	var r EarlierReading
	if m.StrangerSafe != nil {
		r.Stranger = m.StrangerSafe
	}
	on := func(s *string) bool { return s != nil && *s == "on" }
	disclosure := m.Holder != nil
	sharePolicy := m.HistorySegments != nil || m.Adjudications != nil

	var identified []string
	if m.ShareStandardHistory != nil || m.ShareCorroboration != nil || m.StandardHistory != nil || sharePolicy {
		identified = []string{}
		if (sharePolicy && m.StandardHistory == nil) || on(m.StandardHistory) {
			identified = append(identified, answerStandardHistoryCard)
		}
		if on(m.ShareStandardHistory) {
			identified = append(identified, defs.ServiceHistory...)
		}
		if on(m.ShareCorroboration) && defs.ExchangeCorroboration != "" {
			identified = append(identified, defs.ExchangeCorroboration)
		}
		r.Identified = &identified
	}

	counterparty, said := []string{}, false
	segments := cmp.Or(m.HistorySegments, m.ShareHistorySegments)
	if segments != nil {
		said = true
		if *segments != "off" {
			counterparty = append(counterparty, answerRecord, answerExchange, answerCorrelation)
		}
		if *segments == "peers" {
			r.Narrowed = []string{"history_segments"}
		}
	}
	record := cmp.Or(m.RecordAtCompletion, m.ShareRecordAtComplete, m.ShareDealHalf, m.ShareDealFile)
	if record != nil || m.Receipt != nil {
		said = true
		if (record != nil && *record == "counterparty") || (m.Receipt != nil && *m.Receipt == "always") {
			counterparty = append(counterparty, answerDealHalf)
		}
	}
	if adjudications := cmp.Or(m.Adjudications, m.ShareAdjudications); adjudications != nil {
		said = true
		if *adjudications == "deliver_to_subjects" {
			counterparty = append(counterparty, answerAdjudication)
		}
	}
	if m.ShareCorroboration != nil && defs.ExchangeCorroboration != "" {
		said = true
		counterparty = append(counterparty, defs.ExchangeCorroboration)
	}
	if said {
		r.Counterparty = &counterparty
	}
	if m.AdvertiseRequests != nil {
		r.KeptAsSettings = append(r.KeptAsSettings, "advertise_evidence_requests")
	}
	if m.Witness != nil {
		r.KeptAsSettings = append(r.KeptAsSettings, "witness")
	}
	if disclosure {
		r.Settings = map[string]any{}
		for k, v := range map[string]any{"name": m.Name, "holder": m.Holder, "round": m.Round, "window": m.Window, "staple": m.Staple,
			"more_than_standard": m.MoreThanStandard, "receipt": m.Receipt, "asked_log_retention_days": m.AskedLogRetentionDays} {
			if !isNil(v) {
				r.Settings[k] = v
			}
		}
		r.PrivateAdds = slices.Clone(personPrivate)
		r.UnderContract = &[]string{}
		if m.UnsignedAsksPerWeek != nil {
			r.StrangerBudget = strangerBudget(*m.UnsignedAsksPerWeek)
		}
	}
	return r, nil
}

func isNil(v any) bool {
	switch p := v.(type) {
	case *string:
		return p == nil
	case *uint64:
		return p == nil
	case *int:
		return p == nil
	}
	return v == nil
}

// strangerBudget is the stranger tier's budget of n unsigned asks a week; 0
// sets no limit.
func strangerBudget(n int64) *PackBudget {
	b := &PackBudget{Per: "P7D", Placeholder: true}
	if n > 0 {
		b.Asks, b.Shared = &n, true
	}
	return b
}

// packFor is the member an earlier switch set reads as: every stranger form,
// each other tier what the switches say, and no budget but the strangers'.
func packFor(r EarlierReading) DisclosurePack {
	list := func(p *[]string) []string {
		if p == nil {
			return []string{}
		}
		return slices.Clone(*p)
	}
	unlimited := func() *PackBudget { return &PackBudget{Per: "P7D", Placeholder: true} }
	stranger := []string{string(SubjectCheckpoints), string(SubjectCheckpointRange), DerivationHistoryCard, DerivationHistoryCard2}
	if r.Stranger != nil {
		stranger = slices.Clone(*r.Stranger)
	}
	budget := r.StrangerBudget
	if budget == nil {
		budget = unlimited()
	}
	return DisclosurePack{
		Profile: PackProfile, Baseline: PackBaseline,
		Private: append(slices.Clone(baselinePrivate), r.PrivateAdds...),
		Tiers: PackTiers{
			Stranger:      PackTier{Answers: stranger, Budget: budget},
			Identified:    PackTier{Answers: list(r.Identified), Budget: unlimited()},
			Counterparty:  PackTier{Answers: list(r.Counterparty), Budget: unlimited()},
			UnderContract: PackTier{Answers: []string{}},
		},
		Judged: []JudgedRow{}, MaxRequestBytes: DefaultMaxRequestBytes,
	}
}

// Pack is the member the sharing switches read as under the profile.
func (p SharePolicy) Pack() (DisclosurePack, error) {
	if err := p.Validate(); err != nil {
		return DisclosurePack{}, err
	}
	body, err := json.Marshal(p)
	if err != nil {
		return DisclosurePack{}, err
	}
	r, err := ReadEarlierPolicy(body, EarlierDefinitions{})
	if err != nil {
		return DisclosurePack{}, err
	}
	return packFor(r), nil
}

// packSettings are a DisclosurePolicy's members of a member's settings.
type packSettings struct {
	Name                  string `json:"name"`
	Holder                string `json:"holder"`
	Round                 uint64 `json:"round"`
	Window                string `json:"window"`
	Staple                string `json:"staple"`
	MoreThanStandard      string `json:"more_than_standard"`
	Receipt               string `json:"receipt"`
	AskedLogRetentionDays int    `json:"asked_log_retention_days"`
}

// Pack is the disclosure-pack/0 member this policy writes: what it and the
// default sharing switches say, with its holder settings in settings.
func (p DisclosurePolicy) Pack() (DisclosurePack, error) {
	if err := p.Validate(); err != nil {
		return DisclosurePack{}, err
	}
	m, err := p.SharePolicy().Pack()
	if err != nil {
		return DisclosurePack{}, err
	}
	m.Private = append(m.Private, personPrivate...)
	m.Tiers.Stranger.Budget = strangerBudget(int64(p.UnsignedAsksPerWeek))
	m.Settings, err = canonicalJSON(packSettings{Name: p.Name, Holder: p.Holder, Round: p.Round, Window: p.Window, Staple: p.Staple,
		MoreThanStandard: p.MoreThanStandard, Receipt: p.Receipt, AskedLogRetentionDays: p.AskedLogRetentionDays})
	if err != nil {
		return DisclosurePack{}, err
	}
	return m, m.Validate()
}

// DisclosurePolicyFromPack reads the settings of a member a DisclosurePolicy
// wrote. under_contract reads as "none": a member lists nothing under contract
// until evidence_obligations exists. The tiers and budgets are the member's
// and are not part of the result beyond standard_history and the strangers'
// weekly limit.
func DisclosurePolicyFromPack(m DisclosurePack) (DisclosurePolicy, error) {
	if err := m.Validate(); err != nil {
		return DisclosurePolicy{}, err
	}
	if len(m.Settings) == 0 {
		return DisclosurePolicy{}, fmt.Errorf("%w: the member carries no holder settings", ErrInvalid)
	}
	var s packSettings
	if err := decodeStrict(m.Settings, &s); err != nil {
		return DisclosurePolicy{}, fmt.Errorf("%w: disclosure pack settings: %v", ErrInvalid, err)
	}
	p := DisclosurePolicy{Name: s.Name, Holder: s.Holder, Round: s.Round, Window: s.Window, Staple: s.Staple,
		MoreThanStandard: s.MoreThanStandard, Receipt: s.Receipt, AskedLogRetentionDays: s.AskedLogRetentionDays,
		StandardHistory: "off", UnderContract: "none", Never: slices.Clone(NeverList)}
	if slices.Contains(m.Tiers.Identified.Answers, answerStandardHistoryCard) {
		p.StandardHistory = "on"
	}
	if b := m.Tiers.Stranger.Budget; b.Asks != nil {
		if b.Per != "P7D" || *b.Asks == 0 || *b.Asks > math.MaxInt {
			return DisclosurePolicy{}, fmt.Errorf("%w: the stranger budget %d per %s is not a number of asks a week", ErrInvalid, *b.Asks, b.Per)
		}
		p.UnsignedAsksPerWeek = int(*b.Asks)
	}
	return p, p.Validate()
}

// answers reports whether tier, or a tier below it, lists token.
func (p DisclosurePack) answers(tier, token string) bool {
	lists := [][]string{p.Tiers.Stranger.Answers, p.Tiers.Identified.Answers, p.Tiers.Counterparty.Answers}
	for i, name := range []string{RelationshipStranger, RelationshipIdentified, RelationshipCounterparty} {
		if slices.Contains(lists[i], token) {
			return true
		}
		if name == tier {
			break
		}
	}
	return false
}

func (p DisclosurePack) budget(tier string) *PackBudget {
	switch tier {
	case RelationshipStranger:
		return p.Tiers.Stranger.Budget
	case RelationshipCounterparty:
		return p.Tiers.Counterparty.Budget
	}
	return p.Tiers.Identified.Budget
}

// chargeLocked records an ask of requester at tier for token and reports
// whether the tier's budget admits it. All strangers share one bucket, since
// none has an identity, and what their tier lists is never counted.
func (b *Book) chargeLocked(p DisclosurePack, tier, requester, token string, now time.Time) bool {
	budget := p.budget(tier)
	if budget == nil || budget.Asks == nil || (tier == RelationshipStranger && p.answers(tier, token)) {
		return true
	}
	window, err := periodDuration(budget.Per)
	if err != nil {
		return false
	}
	if tier == RelationshipStranger {
		requester = ""
	}
	if b.tierAsks == nil {
		b.tierAsks = NewWindowLimiter(0, window)
	}
	return b.tierAsks.allowWithin(tier+"\x00"+requester, now, int(min(*budget.Asks, math.MaxInt)), window)
}

// SettingRow is one line of the settings page, and of doctor's report:
// what a setting is and what it sends. The page and doctor render the same
// rows, so they cannot disagree on what a setting sends.
type SettingRow struct {
	Setting string `json:"setting"`
	Value   string `json:"value"`
	Sends   string `json:"sends"`
}

// Rows lists the settings page in order. The proof-of-records row is fixed.
func (p DisclosurePolicy) Rows() []SettingRow {
	window := "the last " + p.Window + " months"
	switch p.Window {
	case "1":
		window = "the last 1 month"
	case "all":
		window = "all time"
	}
	std := "a signed asker is refused derivation_unsupported; no standard card is served"
	if p.StandardHistory == "on" {
		std = "a signed asker receives the standard card counting " + window + "; an unsigned asker receives history_card/1 and history_card/2 only"
	}
	staple := "no card is attached to offers or orders"
	if p.Staple == "on" {
		staple = "the standard card's digest is attached to offers and orders"
	}
	more := "an ask past the policy goes to the holder, who answers with a wider card, a selection, or a signed policy_declined"
	if p.MoreThanStandard == "operator_decides" {
		more = "an ask past the policy goes to the node operator, who answers with a wider card, a selection, or a signed policy_declined"
	}
	receipt := "record-at-completion is sealed on both sides"
	if p.Receipt == "off" {
		receipt = "no record-at-completion is sealed; the counterparty's receipt is not offered"
	}
	unsigned := "no limit on askers that do not sign"
	if p.UnsignedAsksPerWeek > 0 {
		unsigned = fmt.Sprintf("askers that do not sign share %d asks in any 7 days beyond the public checkpoints, then are refused policy_declined; signed askers and the staple are never limited", p.UnsignedAsksPerWeek)
	}
	contract := "no under_contract scope is granted"
	if p.UnderContract == "named_by_contract" {
		contract = "the under_contract scope is granted where a contract names it"
	}
	logs := "the asked-of-you log is kept for the holder only until the holder deletes it"
	if p.AskedLogRetentionDays > 0 {
		logs = fmt.Sprintf("the asked-of-you log is kept for the holder only, %d days", p.AskedLogRetentionDays)
	}
	return []SettingRow{
		{"proof_of_records", "always", "checkpoints, history_card/1 and history_card/2 are answered to anyone, and are not counted against the unsigned-ask limit"},
		{FieldStandardHistory, p.StandardHistory, std},
		{FieldWindow, p.Window, "the standard card counts " + window},
		{FieldStaple, p.Staple, staple},
		{FieldMoreThanStd, p.MoreThanStandard, more},
		{FieldReceipt, p.Receipt, receipt},
		{FieldUnsignedAsks, zeroAs(p.UnsignedAsksPerWeek, "no limit"), unsigned},
		{FieldUnderContract, p.UnderContract, contract},
		{FieldAskedLogDays, zeroAs(p.AskedLogRetentionDays, "until deleted"), logs},
		{"never", "fixed", "no matter who asks: " + joinList(p.Never)},
	}
}

func joinList(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += ", "
		}
		out += v
	}
	return out
}

// PolicyChange is policy-change/v1: the one block the Muse laptop form,
// the Muse chat buttons (after agent-side batching) and the Mesh dashboard
// all produce. The executor runs the block, never the prose around it.
type PolicyChange struct {
	Profile    string                     `json:"profile"`
	BasePolicy string                     `json:"base_policy"`
	Round      uint64                     `json:"round"`
	Changes    map[string]json.RawMessage `json:"changes"`
	Then       []string                   `json:"then"`
}

// ParsePolicyChange reads a policy-change/v1 block.
func ParsePolicyChange(data []byte) (PolicyChange, error) {
	var c PolicyChange
	if err := decodeStrict(data, &c); err != nil {
		return PolicyChange{}, fmt.Errorf("%w: policy-change/v1: %v", ErrInvalid, err)
	}
	if c.Profile != PolicyChangeProfile {
		return PolicyChange{}, fmt.Errorf("%w: profile %q is not %s", ErrInvalid, c.Profile, PolicyChangeProfile)
	}
	return c, nil
}

// decodeStrict decodes one JSON value into into, refusing a member name that
// is not exactly a field's name (an unknown member or a case variant of one),
// a member name repeated in any object, and trailing data. encoding/json v1
// matches names without case and keeps the last of a repeated one, so a
// statement such as {"subject_id":"b","SUBJECT_ID":"a"} read as "a" at
// admission and as "b" from its canonical form after reopen, and other
// implementations read it exactly (evidencebook#1072).
func decodeStrict(data []byte, into any) error {
	return jsonv2.Unmarshal(data, into, jsonv2.RejectUnknownMembers(true))
}

// PolicyStep is one field's change as it was sealed.
type PolicyStep struct {
	Field string
	From  string
	To    string
	// Policy is the policy in force after this step.
	Policy DisclosurePolicy
}

// Apply returns the policy after c, as one step per field in page order.
// It is pure: nothing is sealed. A change composed against another round or
// another policy is ErrStaleRound; a change naming a never-list item is
// ErrNeverList; an unknown field or value is ErrInvalid.
func (p DisclosurePolicy) Apply(c PolicyChange) ([]PolicyStep, error) {
	if c.Profile != PolicyChangeProfile {
		return nil, fmt.Errorf("%w: profile %q is not %s", ErrInvalid, c.Profile, PolicyChangeProfile)
	}
	digest, err := p.Digest()
	if err != nil {
		return nil, err
	}
	if c.BasePolicy != digest || c.Round != p.Round {
		return nil, fmt.Errorf("%w: the change was composed against round %d, policy %.12s; round %d is in force", ErrStaleRound, c.Round, c.BasePolicy, p.Round)
	}
	for field := range c.Changes {
		if slices.Contains(neverFields, field) {
			return nil, fmt.Errorf("%w: %q is on the never-list and is not a setting", ErrNeverList, field)
		}
		if !slices.Contains(SettingsFields, field) {
			return nil, fmt.Errorf("%w: %q is not a setting", ErrInvalid, field)
		}
	}
	if len(c.Changes) == 0 {
		return nil, fmt.Errorf("%w: a change names at least one field", ErrInvalid)
	}
	for _, step := range c.Then {
		if !slices.Contains(policyThenSteps, step) {
			return nil, fmt.Errorf("%w: then step %q is not one of %v", ErrInvalid, step, policyThenSteps)
		}
	}
	next := p
	next.Never = slices.Clone(p.Never)
	next.Round = p.Round + 1
	var steps []PolicyStep
	for _, field := range SettingsFields {
		raw, ok := c.Changes[field]
		if !ok {
			continue
		}
		if string(bytes.TrimSpace(raw)) == "null" {
			return nil, fmt.Errorf("%w: %s must have a value", ErrInvalid, field)
		}
		from, to, err := next.set(field, raw)
		if err != nil {
			return nil, err
		}
		if from == to {
			return nil, fmt.Errorf("%w: %s is already %s", ErrInvalid, field, to)
		}
		if err := next.Validate(); err != nil {
			return nil, err
		}
		step := PolicyStep{Field: field, From: from, To: to, Policy: next}
		step.Policy.Never = slices.Clone(next.Never)
		steps = append(steps, step)
	}
	return steps, nil
}

func (p *DisclosurePolicy) set(field string, raw json.RawMessage) (from, to string, err error) {
	var text *string
	var number *int
	switch field {
	case FieldStandardHistory:
		text = &p.StandardHistory
	case FieldWindow:
		text = &p.Window
	case FieldStaple:
		text = &p.Staple
	case FieldMoreThanStd:
		text = &p.MoreThanStandard
	case FieldReceipt:
		text = &p.Receipt
	case FieldUnderContract:
		text = &p.UnderContract
	case FieldUnsignedAsks:
		number = &p.UnsignedAsksPerWeek
	case FieldAskedLogDays:
		number = &p.AskedLogRetentionDays
	}
	if text != nil {
		from = *text
		if err := json.Unmarshal(raw, text); err != nil {
			return "", "", fmt.Errorf("%w: %s must be a string: %v", ErrInvalid, field, err)
		}
		return from, *text, nil
	}
	from = strconv.Itoa(*number)
	if err := json.Unmarshal(raw, number); err != nil {
		return "", "", fmt.Errorf("%w: %s must be a whole number: %v", ErrInvalid, field, err)
	}
	return from, strconv.Itoa(*number), nil
}

// policyStatement is the body of a policy record. Policy is the policy in
// force once the record is sealed; the latest record is the policy in force.
type policyStatement struct {
	Kind   string           `json:"kind"` // "adopted" or "change"
	Field  string           `json:"field,omitempty"`
	From   string           `json:"from,omitempty"`
	To     string           `json:"to,omitempty"`
	Change string           `json:"change,omitempty"` // digest of the policy-change/v1 block
	Policy DisclosurePolicy `json:"policy"`
	Digest string           `json:"policy_digest"`
}

// policyInForce reads the latest policy record of log.
func policyInForce(log []Record) (DisclosurePolicy, bool, error) {
	for i := len(log) - 1; i >= 0; i-- {
		h := log[i].Header
		if h.RecordType != RecordTypePolicy {
			continue
		}
		var st policyStatement
		if err := decodeStrict(h.Statement, &st); err != nil {
			return DisclosurePolicy{}, false, fmt.Errorf("%w: policy record %s: %v", ErrCorrupt, log[i].RecordID, err)
		}
		digest, err := st.Policy.Digest()
		if err != nil || st.Policy.Validate() != nil || digest != st.Digest {
			return DisclosurePolicy{}, false, fmt.Errorf("%w: policy record %s does not carry the policy it names", ErrCorrupt, log[i].RecordID)
		}
		return st.Policy, true, nil
	}
	return DisclosurePolicy{}, false, nil
}

// DisclosurePolicy returns the policy in force: the one the latest policy
// record carries. ErrNoPolicy when the book has adopted none.
func (b *Book) DisclosurePolicy() (DisclosurePolicy, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok, err := policyInForce(b.logLocked())
	if err != nil {
		return DisclosurePolicy{}, err
	}
	if !ok {
		return DisclosurePolicy{}, ErrNoPolicy
	}
	return p, nil
}

// AdoptPolicy seals the first policy record: the shipped default for a
// holder kind. A book that has a policy keeps it.
func (b *Book) AdoptPolicy(ctx context.Context, holder string) (DisclosurePolicy, Record, error) {
	p, err := DefaultDisclosurePolicy(holder)
	if err != nil {
		return DisclosurePolicy{}, Record{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if held, ok, err := policyInForce(b.logLocked()); err != nil || ok {
		if err == nil {
			err = fmt.Errorf("%w: this book already holds the policy %q at round %d", ErrInvalid, held.Name, held.Round)
		}
		return DisclosurePolicy{}, Record{}, err
	}
	digest, err := p.Digest()
	if err != nil {
		return DisclosurePolicy{}, Record{}, err
	}
	record, err := b.appendPolicyLocked(ctx, policyStatement{Kind: "adopted", Policy: p, Digest: digest})
	return p, record, err
}

// ApplyPolicyChange seals one policy record per changed field, in page
// order and returns the policy in force with the records. The then[] steps
// are checked here and run by the executor, which reads them from the block.
// The whole block is checked before anything is sealed, so a
// stale round or a refused field seals nothing.
func (b *Book) ApplyPolicyChange(ctx context.Context, c PolicyChange) (DisclosurePolicy, []Record, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok, err := policyInForce(b.logLocked())
	if err != nil {
		return DisclosurePolicy{}, nil, err
	}
	if !ok {
		return DisclosurePolicy{}, nil, ErrNoPolicy
	}
	steps, err := p.Apply(c)
	if err != nil {
		return DisclosurePolicy{}, nil, err
	}
	block, err := canonicalJSON(c)
	if err != nil {
		return DisclosurePolicy{}, nil, err
	}
	var records []Record
	for _, s := range steps {
		digest, err := s.Policy.Digest()
		if err != nil {
			return DisclosurePolicy{}, records, err
		}
		r, err := b.appendPolicyLocked(ctx, policyStatement{Kind: "change", Field: s.Field, From: s.From, To: s.To, Change: digestBytes(block), Policy: s.Policy, Digest: digest})
		if err != nil {
			return DisclosurePolicy{}, records, err
		}
		records = append(records, r)
	}
	return steps[len(steps)-1].Policy, records, nil
}

func (b *Book) appendPolicyLocked(ctx context.Context, st policyStatement) (Record, error) {
	body, err := canonicalJSON(st)
	if err != nil {
		return Record{}, err
	}
	return b.appendLocked(ctx, Entry{RecordType: RecordTypePolicy, EpistemicType: ProducerClaim, Links: []Link{}, Statement: json.RawMessage(body)})
}

// zeroAs is n as text, or words when n is 0, which these settings never
// show as a number.
func zeroAs(n int, words string) string {
	if n == 0 {
		return words
	}
	return strconv.Itoa(n)
}
