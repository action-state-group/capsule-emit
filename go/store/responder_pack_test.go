// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Tests of a host's own disclosure-pack/0 member (ResponderPolicy.Pack).

// hostPack is a member this responder can enforce, changed by edit.
func hostPack(t *testing.T, edit func(*DisclosurePack)) *DisclosurePack {
	t.Helper()
	p, err := DefaultSharePolicy().Pack()
	require.NoError(t, err)
	if edit != nil {
		edit(&p)
	}
	return &p
}

// packBook is a book that enforces pack, holding one record that names
// "peer" and one that names "other".
func packBook(t *testing.T, pack *DisclosurePack, edit func(*Config)) (*Book, Record, Record) {
	t.Helper()
	cfg := newFixture(t, "book-pack", 3).config(t)
	cfg.Responder = ResponderPolicy{RefusalPolicy: RefusalPolicySpecific, Pack: pack}
	if edit != nil {
		edit(&cfg)
	}
	book, err := Open(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = book.Release() })
	mine := mustAppend(t, book, Entry{RecordType: "exchange", EpistemicType: ObservedEvent, CounterpartyRef: "peer"})
	theirs := mustAppend(t, book, Entry{RecordType: "exchange", EpistemicType: ObservedEvent, CounterpartyRef: "other"})
	return book, mine, theirs
}

func askBook(t *testing.T, book *Book, requester string, req EvidenceRequest) Reply {
	t.Helper()
	if req.Coverage == (Coverage{}) {
		req.Coverage = fresh()
	}
	reply, _ := respondWith(t, book, jsonRequest(t, req), RespondOptions{AuthenticatedRequester: requester, Policy: DefaultSharePolicy()})
	return reply
}

func recordAsk(r Record) EvidenceRequest {
	return EvidenceRequest{Subject: Subject{Kind: SubjectRecord, Digest: r.RecordID}}
}

var cardAsk = EvidenceRequest{Subject: Subject{Kind: SubjectCheckpoints}, Derivation: DerivationHistoryCard2}

func TestOpenRefusesAMemberItCannotEnforce(t *testing.T) {
	corroboration := "c545ac977a0bb17f297a5fb4857909d3d81aa63ea7127ab149caa00e470feeb8"
	serviceHistory := "33321827c0e8678cc16cd41f54e9e6bcb0f9d9dcd71e4d4019c39ecbdf6a3d3b"
	for name, tc := range map[string]struct {
		edit func(*DisclosurePack)
		want []string
	}{
		"both admissible definition digests": {func(p *DisclosurePack) {
			p.Tiers.Identified.Answers = []string{corroboration, serviceHistory}
		}, []string{corroboration, serviceHistory}},
		"standard_history/5":               {func(p *DisclosurePack) { p.Tiers.Identified.Answers = []string{"standard_history/5"} }, []string{"standard_history/5"}},
		"a private class it does not know": {func(p *DisclosurePack) { p.Private = append(p.Private, "shoe_size") }, []string{"shoe_size"}},
		"a judged row": {func(p *DisclosurePack) {
			p.Judged = []JudgedRow{{ID: "r", Pack: "p", Version: "1", Digest: strings.Repeat("ab", 32)}}
		}, []string{"judged"}},
		"a request limit too large to hold to": {func(p *DisclosurePack) { p.MaxRequestBytes = maxHostRequestBytes + 1 }, []string{"max_request_bytes"}},
		"a member the schema refuses":          {func(p *DisclosurePack) { p.Baseline = "other" }, nil},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := newFixture(t, "book-pack", 3).config(t)
			cfg.Responder.Pack = hostPack(t, tc.edit)
			_, err := Open(context.Background(), cfg)
			require.ErrorIs(t, err, ErrInvalid)
			for _, want := range tc.want {
				assert.ErrorContains(t, err, want)
			}
			shelf := newShelfFixture(t)
			shelf.cfg.Responder = cfg.Responder
			_, err = OpenSQLiteShelf(context.Background(), shelf.cfg)
			assert.ErrorIs(t, err, ErrInvalid, "a shelf refuses it too")
		})
	}
	t.Run("a MaxRequestBytes that disagrees", func(t *testing.T) {
		cfg := newFixture(t, "book-pack", 3).config(t)
		cfg.Responder = ResponderPolicy{Pack: hostPack(t, nil), MaxRequestBytes: 100}
		_, err := Open(context.Background(), cfg)
		assert.ErrorIs(t, err, ErrInvalid)
	})
}

func TestTheHostMemberDecidesWhatIsAnswered(t *testing.T) {
	pack := hostPack(t, func(p *DisclosurePack) {
		p.Tiers.Stranger.Answers = []string{"checkpoints"}
		p.Tiers.Counterparty.Answers = []string{"record"}
	})
	book, mine, theirs := packBook(t, pack, nil)
	assert.NotNil(t, askBook(t, book, "peer", recordAsk(mine)).Envelope)
	mustRefusal(t, askBook(t, book, "peer", recordAsk(theirs)), ReasonNotAuthorized)
	mustRefusal(t, askBook(t, book, "", cardAsk), ReasonNotAuthorized)
	assert.NotNil(t, askBook(t, book, "", EvidenceRequest{Subject: Subject{Kind: SubjectCheckpoints}}).Envelope)

	// The sharing switches would answer the card and, with the segments off,
	// refuse the record: neither decides.
	reply, _ := respondWith(t, book, jsonRequest(t, EvidenceRequest{Subject: recordAsk(mine).Subject, Coverage: fresh()}),
		RespondOptions{AuthenticatedRequester: "peer", Policy: policyWith("off")})
	assert.NotNil(t, reply.Envelope)

	// A host changing its own value after Open changes nothing.
	pack.Tiers.Stranger.Answers = []string{"checkpoints", DerivationHistoryCard2}
	mustRefusal(t, askBook(t, book, "", cardAsk), ReasonNotAuthorized)
}

func TestAGrantWidensNoHostMember(t *testing.T) {
	book, mine, _ := packBook(t, hostPack(t, nil), nil)
	for name, recipients := range map[string][]string{"granted to the asker": {"peer"}, "shared": nil} {
		id, err := book.RegisterDerivation(DerivationDefinition{
			Document: json.RawMessage(`{"name":"` + name + `"}`), Recipients: recipients,
			Forms: []SubjectKind{SubjectRecord}, Fields: []string{"record_type", "statement"},
		})
		require.NoError(t, err)
		req := recordAsk(mine)
		req.Derivation = id
		mustRefusal(t, askBook(t, book, "peer", req), ReasonNotAuthorized)
	}
}

func budgeted(n int64) *PackBudget { return &PackBudget{Asks: &n, Per: "P1D", Placeholder: true} }

// A budget is charged by who asks alone, so what it refuses and when says
// nothing of whether the subject exists or whose it is.
func TestABudgetDoesNotDependOnWhatTheBookHolds(t *testing.T) {
	pack := hostPack(t, func(p *DisclosurePack) {
		p.Tiers.Identified.Budget = budgeted(5)
		p.Tiers.Counterparty.Budget = budgeted(2)
	})
	absent := EvidenceRequest{Subject: Subject{Kind: SubjectRecord, Digest: digestBytes([]byte("absent"))}}
	reasons := func(subject func(theirs Record) EvidenceRequest) []string {
		book, _, theirs := packBook(t, pack, nil)
		var out []string
		for range 4 {
			reply := askBook(t, book, "peer", subject(theirs))
			require.NotNil(t, reply.Refusal)
			out = append(out, reply.Refusal.Reason)
		}
		return out
	}
	overAbsent := reasons(func(Record) EvidenceRequest { return absent })
	overTheirs := reasons(recordAsk)
	// A counterparty's two asks, then the budget, whatever was asked.
	assert.Equal(t, ReasonPolicyDeclined, overAbsent[2])
	assert.Equal(t, ReasonPolicyDeclined, overTheirs[2])
	assert.NotEqual(t, ReasonPolicyDeclined, overAbsent[1])
	assert.NotEqual(t, ReasonPolicyDeclined, overTheirs[1])
}

func TestBudgetsAreCountedByTier(t *testing.T) {
	pack := hostPack(t, func(p *DisclosurePack) {
		p.Tiers.Stranger.Budget = &PackBudget{Asks: ptr(int64(1)), Per: "P1D", Placeholder: true, Shared: true}
		p.Tiers.Identified.Budget = budgeted(2)
	})
	var clock *testClock
	book, mine, _ := packBook(t, pack, func(c *Config) {
		clock = &testClock{t: time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)}
		c.Now = clock.Now
	})
	anchorPin(t, book)
	// What the stranger tier lists is never counted for a stranger.
	for range 3 {
		assert.NotNil(t, askBook(t, book, "", cardAsk).Envelope)
	}
	mustRefusal(t, askBook(t, book, "", recordAsk(mine)), ReasonNotAuthorized)
	mustRefusal(t, askBook(t, book, "", recordAsk(mine)), ReasonPolicyDeclined)
	// A signed asker's every ask counts, per requester.
	for range 2 {
		assert.NotNil(t, askBook(t, book, "someone", cardAsk).Envelope)
	}
	mustRefusal(t, askBook(t, book, "someone", cardAsk), ReasonPolicyDeclined)
	assert.NotNil(t, askBook(t, book, "someone-else", cardAsk).Envelope)
	// A counterparty has no limit here.
	for range 4 {
		assert.NotNil(t, askBook(t, book, "peer", recordAsk(mine)).Envelope)
	}
	// The period passes.
	setClock(clock, clock.Now().Add(24*time.Hour))
	assert.NotNil(t, askBook(t, book, "someone", cardAsk).Envelope)
}

// A listed subject form does not make a card the stranger tier does not list
// free.
func TestAnUnlistedCardOverAListedFormIsCounted(t *testing.T) {
	pack := hostPack(t, func(p *DisclosurePack) {
		p.Tiers.Stranger = PackTier{Answers: []string{"checkpoints"}, Budget: &PackBudget{Asks: ptr(int64(1)), Per: "P1D", Placeholder: true, Shared: true}}
	})
	book, _, _ := packBook(t, pack, nil)
	anchorPin(t, book)
	mustRefusal(t, askBook(t, book, "", cardAsk), ReasonNotAuthorized)
	mustRefusal(t, askBook(t, book, "", cardAsk), ReasonPolicyDeclined)
	assert.NotNil(t, askBook(t, book, "", EvidenceRequest{Subject: Subject{Kind: SubjectCheckpoints}}).Envelope, "the listed form stays free")
}

// Asks made in a tier with no limit count once the requester is in one with.
func TestAsksCountWhateverTierMadeThem(t *testing.T) {
	p := hostPack(t, func(p *DisclosurePack) { p.Tiers.Identified.Budget = budgeted(2) })
	var counts askBudgets
	now := time.Date(2026, 10, 19, 0, 0, 0, 0, time.UTC)
	for range 2 {
		_, ok := counts.admit(*p, RelationshipCounterparty, "a", now)
		require.True(t, ok)
	}
	_, ok := counts.admit(*p, RelationshipIdentified, "a", now)
	assert.False(t, ok)
	_, ok = counts.admit(*p, RelationshipCounterparty, "a", now)
	assert.True(t, ok, "the unlimited tier stays unlimited")
}

// Concurrent asks reach the count in another order than they read the clock.
func TestAsksCountedOutOfOrderAreAllCounted(t *testing.T) {
	p := hostPack(t, func(p *DisclosurePack) {
		p.Tiers.Identified.Budget = &PackBudget{Asks: ptr(int64(2)), Per: "PT60S", Placeholder: true}
	})
	var counts askBudgets
	start := time.Date(2026, 10, 19, 0, 0, 0, 0, time.UTC)
	admit := func(second int) bool {
		_, ok := counts.admit(*p, RelationshipIdentified, "a", start.Add(time.Duration(second)*time.Second))
		return ok
	}
	require.True(t, admit(50))
	require.True(t, admit(0))
	// At second 65 the ask of second 0 has expired and that of second 50 has not.
	assert.True(t, admit(65))
	assert.False(t, admit(66))
}

// movingLimiter moves the clock while the first ask is being admitted.
type movingLimiter struct{ move func() }

func (l *movingLimiter) Allow(string, time.Time) bool {
	if l.move != nil {
		l.move()
		l.move = nil
	}
	return true
}

// A window that ended between being chosen and refusing for its budget does
// not decide: the shelf asks again in the window open now. A book asked
// directly has nowhere else to ask, and sends its signed refusal.
func TestABudgetRefusalFromAnEndedWindowIsAskedAgain(t *testing.T) {
	ctx := context.Background()
	f := newWindowFixture(t)
	limiter := &movingLimiter{}
	f.cfg.Responder = ResponderPolicy{Limiter: limiter, Pack: hostPack(t, func(p *DisclosurePack) { p.Tiers.Identified.Budget = budgeted(1) })}
	shelf := f.open(t)
	setClock(f.clock, time.Date(2026, 10, 31, 23, 0, 0, 0, time.UTC))
	october, _, err := shelf.Current(ctx)
	require.NoError(t, err)
	req := cardAsk
	req.Coverage = fresh()
	opts := RespondOptions{AuthenticatedRequester: "someone", Policy: DefaultSharePolicy()}
	ask := func(respond func(context.Context, Message, RespondOptions) (Reply, Record, error)) Reply {
		reply, _, err := respond(ctx, jsonRequest(t, req), opts)
		require.NoError(t, err)
		return reply
	}
	assert.NotNil(t, ask(shelf.Respond).Envelope)
	// Over the budget in October; by the time that is decided it is days
	// later, in November, where the ask is within it.
	limiter.move = func() { setClock(f.clock, utc(2026, 11, 3)) }
	assert.NotNil(t, ask(shelf.Respond).Envelope)

	// The old book, asked directly, still refuses rather than failing.
	setClock(f.clock, utc(2026, 11, 3))
	mustRefusal(t, ask(october.Respond), ReasonPolicyDeclined)
}

func TestBudgetPeriod(t *testing.T) {
	for per, want := range map[string]time.Duration{
		"P7D": 7 * 24 * time.Hour, "PT1H": time.Hour, "P1DT2H3M4S": 26*time.Hour + 3*time.Minute + 4*time.Second,
		"P99999999999999999999D": math.MaxInt64, "P9999999999D": math.MaxInt64,
	} {
		got, err := budgetPeriod(per)
		require.NoError(t, err, per)
		assert.Equal(t, want, got, per)
	}
	for _, per := range []string{"", "P", "P0D", "P1W", "1D"} {
		_, err := budgetPeriod(per)
		assert.ErrorIs(t, err, ErrInvalid, per)
	}
}

func TestAnAnswerNoBookRecordsIsNotCharged(t *testing.T) {
	p := hostPack(t, func(p *DisclosurePack) { p.Tiers.Identified.Budget = budgeted(1) })
	var counts askBudgets
	now := time.Date(2026, 10, 19, 0, 0, 0, 0, time.UTC)
	refund, ok := counts.admit(*p, RelationshipIdentified, "a", now)
	require.True(t, ok)
	_, ok = counts.admit(*p, RelationshipIdentified, "a", now)
	require.False(t, ok)
	refund()
	_, ok = counts.admit(*p, RelationshipIdentified, "a", now)
	assert.True(t, ok)

	// A book whose answer cannot be recorded takes its count back.
	book, _, _ := packBook(t, p, nil)
	closed := newFixture(t, "book-closed", 4).open(t)
	require.NoError(t, closed.Release())
	req := cardAsk
	req.Coverage = Coverage{ExpectedPin: anchorPin(t, book)}
	_, _, err := book.respondInto(context.Background(), jsonRequest(t, req), RespondOptions{AuthenticatedRequester: "a", Policy: DefaultSharePolicy()}, false, closed)
	require.Error(t, err)
	assert.NotNil(t, askBook(t, book, "a", cardAsk).Envelope, "the one ask is still unspent")
}

func TestAWindowedShelfRefusesSpecificRefusals(t *testing.T) {
	f := newWindowFixture(t)
	f.cfg.Responder = ResponderPolicy{RefusalPolicy: RefusalPolicySpecific}
	_, err := OpenSQLiteShelf(context.Background(), f.cfg)
	assert.ErrorIs(t, err, ErrInvalid)
}

// A shelf counts one budget across its windows, and the limiter once for an
// ask it answers again after a roll.
func TestAShelfCountsBudgetsAcrossAWindowRoll(t *testing.T) {
	ctx := context.Background()
	f := newWindowFixture(t)
	f.cfg.Responder = ResponderPolicy{Pack: hostPack(t, func(p *DisclosurePack) {
		p.Tiers.Identified.Budget = &PackBudget{Asks: ptr(int64(2)), Per: "P30D", Placeholder: true}
	})}
	shelf := f.open(t)
	setClock(f.clock, utc(2026, 10, 30))
	ask := func() Reply {
		req := cardAsk
		req.Coverage = fresh()
		reply, _, err := shelf.Respond(ctx, jsonRequest(t, req), RespondOptions{AuthenticatedRequester: "someone", Policy: DefaultSharePolicy()})
		require.NoError(t, err)
		return reply
	}
	assert.NotNil(t, ask().Envelope)
	setClock(f.clock, utc(2026, 11, 2))
	assert.NotNil(t, ask().Envelope, "the second ask, in November")
	mustRefusal(t, ask(), ReasonPolicyDeclined)
}

func TestTheHostMembersRequestLimitHoldsOnEveryCarriage(t *testing.T) {
	pack := hostPack(t, func(p *DisclosurePack) { p.MaxRequestBytes = 600 })
	book, _, _ := packBook(t, pack, nil)
	anchorPin(t, book)
	at := func(size int) Message {
		req := cardAsk
		req.Coverage, req.Profile = fresh(), ProfileIDv1
		message := requestIn(t, req, MediaTypeJSON)
		require.Less(t, len(message.Octets), size)
		// Trailing space is JSON, and counts toward the size.
		message.Octets = append(message.Octets, []byte(strings.Repeat(" ", size-len(message.Octets)))...)
		return message
	}
	opts := RespondOptions{AuthenticatedRequester: "peer", Policy: DefaultSharePolicy()}
	reply, _ := respondWith(t, book, at(601), opts)
	mustRefusal(t, reply, evidencerequest.ReasonCapacityExceeded)
	reply, _ = respondWith(t, book, at(600), opts)
	if reply.Refusal != nil {
		assert.NotEqual(t, evidencerequest.ReasonCapacityExceeded, reply.Refusal.Reason)
	}
	mcp, err := book.MCP(MCPOptions{Manifest: ManifestOptions{Bindings: []string{BindingStream, BindingMCP}}, Policy: DefaultSharePolicy()})
	require.NoError(t, err)
	a2a, err := book.A2A(A2AOptions{Manifest: ManifestOptions{Bindings: a2aBindings}, Policy: DefaultSharePolicy(), Name: "n", URL: "https://example.test/a2a"})
	require.NoError(t, err)
	assert.Equal(t, 2*600+64<<10, mcp.maxMessage())
	assert.Equal(t, mcp.maxMessage(), a2a.maxMessage())
}

func manifestDerivations(t *testing.T, book *Book) []string {
	t.Helper()
	raw, err := book.Manifest(ManifestOptions{Bindings: []string{BindingStream}})
	require.NoError(t, err)
	var m struct {
		Derivations []string `json:"derivations"`
	}
	require.NoError(t, json.Unmarshal(raw, &m))
	return m.Derivations
}

func TestTheManifestAndDoctorDescribeTheHostMember(t *testing.T) {
	pack := hostPack(t, func(p *DisclosurePack) {
		p.Tiers.Stranger.Answers = []string{"checkpoints"}
		p.Tiers.Counterparty.Answers = []string{"record"}
	})
	book, _, _ := packBook(t, pack, nil)
	assert.Empty(t, manifestDerivations(t, book))
	anchorPin(t, book)
	findings, err := book.Doctor(context.Background(), DoctorOptions{Policy: DefaultSharePolicy(), Probe: func(ctx context.Context, m Message) (Message, error) {
		reply, _, err := book.Respond(ctx, m, RespondOptions{Policy: DefaultSharePolicy()})
		return reply.Message, err
	}})
	require.NoError(t, err)
	by := map[string]DoctorFinding{}
	for _, f := range findings {
		by[f.Check] = f
	}
	assert.Equal(t, DoctorStateMatch, by[DoctorProbeCheckpoints].State)
	assert.Equal(t, DoctorStateOff, by[DoctorProbeHistoryCard].State)
	assert.Contains(t, by[DoctorStrangerView].Detail, "answers a stranger: checkpoints")
	assert.NotContains(t, by[DoctorStrangerView].Detail, "history_card")
	assert.Contains(t, by[DoctorSharing].Detail, "a counterparty also: record")
	assert.NotContains(t, by[DoctorSharing].Detail, "history_segments")

	withCard, _, _ := packBook(t, hostPack(t, func(p *DisclosurePack) { p.Tiers.Stranger.Answers = []string{DerivationHistoryCard2} }), nil)
	assert.Equal(t, []string{DerivationHistoryCard2}, manifestDerivations(t, withCard))
}

func TestStandardHistoryKeepsItsOwnSwitchUnderAHostMember(t *testing.T) {
	source := &StandardHistorySource{HolderKind: "person", Inputs: dealsOf(nil)}
	with := func(c *Config) { c.StandardHistory = source }
	book := standardHistoryBook(t, source, func(c *Config) { c.Responder.Pack = hostPack(t, nil) })
	assert.Contains(t, manifestDerivations(t, book), DerivationStandardHistory)
	assert.NotNil(t, askStandardHistory(t, book, "someone", "counterparties", anchorPin(t, book)).Envelope)

	off, _, _ := packBook(t, hostPack(t, nil), with)
	policy, _, err := off.AdoptPolicy(context.Background(), HolderPerson)
	require.NoError(t, err)
	_, _, err = off.ApplyPolicyChange(context.Background(), changeOf(t, policy, map[string]any{"standard_history": "off"}))
	require.NoError(t, err)
	assert.NotContains(t, manifestDerivations(t, off), DerivationStandardHistory)

	none, _, _ := packBook(t, hostPack(t, nil), nil)
	assert.NotContains(t, manifestDerivations(t, none), DerivationStandardHistory)
}
