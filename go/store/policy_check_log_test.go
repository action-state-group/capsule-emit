// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cardForCounterparties answers history_card/2 to a counterparty only, with no
// budget that could explain a refusal.
func cardForCounterparties(t *testing.T) *DisclosurePack {
	return hostPack(t, func(p *DisclosurePack) {
		p.Tiers.Stranger.Answers, p.Tiers.Identified.Answers = []string{"checkpoints"}, []string{}
		p.Tiers.Counterparty.Answers = []string{"record", DerivationHistoryCard2}
		for _, b := range []*PackBudget{p.Tiers.Stranger.Budget, p.Tiers.Identified.Budget, p.Tiers.Counterparty.Budget} {
			if b != nil {
				b.Asks = nil
			}
		}
	})
}

// refusalCheck is peer's check of a refusal of request, holding record, which
// names it, and shown to be in the log of the checkpoint inclusion names.
func refusalCheck(t *testing.T, pack *DisclosurePack, request Message, reply Reply, answeringLog string,
	record Record, inclusion string, checkpoints ...PolicyCheckpointProof) PolicyCheckInput {
	t.Helper()
	require.NotNil(t, reply.Refusal, "want a refusal")
	member, err := json.Marshal(pack)
	require.NoError(t, err)
	return PolicyCheckInput{
		Retained: &RetainedPolicy{PolicyDigest: "d", Subjects: []string{string(SubjectCheckpoints)}, Policy: member, LogID: answeringLog},
		Request:  request.Octets,
		Reason:   reply.Refusal.Reason,
		Evidence: PolicyEvidence{
			Authenticated:         true,
			Records:               []PolicyRecordProof{{Record: record.RecordID, SignedBy: "responder", Counterparty: "asker"}},
			Checkpoints:           checkpoints,
			Included:              []PolicyInclusion{{Record: record.RecordID, Checkpoint: inclusion}},
			CarriageAuthenticated: true,
		},
	}
}

func pinnedCardAsk(t *testing.T, pin string) Message {
	return requestIn(t, EvidenceRequest{Profile: ProfileIDv1, Subject: Subject{Kind: SubjectCheckpoints},
		Derivation: DerivationHistoryCard2, Coverage: Coverage{ExpectedPin: pin}}, MediaTypeJSON)
}

// A request the asker signed but sent unauthenticated over MCP is answered as
// a stranger's, honestly: only the carriage's authentication makes that
// refusal a broken promise (capsule-evidence#823).
func TestPolicyCheckNeedsTheCarriageToHaveAuthenticatedTheAsker(t *testing.T) {
	pack := cardForCounterparties(t)
	book, mine, _ := packBook(t, pack, func(c *Config) { c.Responder.RefusalPolicy = "" })
	pin := anchorPin(t, book)
	request := pinnedCardAsk(t, pin)
	mcp, err := book.MCP(MCPOptions{Manifest: ManifestOptions{Bindings: []string{BindingStream, BindingMCP}}, Policy: DefaultSharePolicy()})
	require.NoError(t, err)
	require.NotNil(t, mcpReply(t, mcp, request, "peer").Envelope, "authenticated, the card is answered")

	in := refusalCheck(t, pack, request, mcpReply(t, mcp, request, ""), book.id, mine, pin,
		PolicyCheckpointProof{Checkpoint: pin, SignedBy: "responder", LogID: book.id})
	in.Evidence.CarriageAuthenticated = false
	got := PolicyCheck(in)
	assert.Equal(t, PolicyNotChecked, got.Status, got.Why)
}

// A windowed responder asked in November does not know an asker whose only
// record is in October's log, and its refusal is not held against it.
func TestPolicyCheckDoesNotBlameAWindowThatNeverNamedTheAsker(t *testing.T) {
	ctx := context.Background()
	f := newWindowFixture(t)
	pack := cardForCounterparties(t)
	f.cfg.Responder = ResponderPolicy{Pack: pack}
	shelf := f.open(t)
	october, _, err := shelf.Current(ctx)
	require.NoError(t, err)
	mine := mustAppend(t, october, Entry{RecordType: "exchange", EpistemicType: ObservedEvent, CounterpartyRef: "peer"})
	octoberPin := anchorPin(t, october)

	setClock(f.clock, utc(2026, 11, 3))
	november, _, err := shelf.Current(ctx)
	require.NoError(t, err)
	mustAppend(t, november, Entry{RecordType: "observation", EpistemicType: ObservedEvent})
	pin := anchorPin(t, november)
	request := pinnedCardAsk(t, pin)
	reply, _, err := shelf.Respond(ctx, request, RespondOptions{AuthenticatedRequester: "peer", Policy: DefaultSharePolicy()})
	require.NoError(t, err)

	in := refusalCheck(t, pack, request, reply, november.id, mine, octoberPin,
		PolicyCheckpointProof{Checkpoint: pin, SignedBy: "responder", LogID: november.id},
		PolicyCheckpointProof{Checkpoint: octoberPin, SignedBy: "responder", LogID: october.id})
	got := PolicyCheck(in)
	assert.Equal(t, PolicyNotChecked, got.Status, got.Why)
	assert.Contains(t, got.Why, "did not show a record naming it in the log that answered")
}
