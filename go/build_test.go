package emit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	requestDigest  = "1111111111111111111111111111111111111111111111111111111111111111"
	responseDigest = "2222222222222222222222222222222222222222222222222222222222222222"
	parentDigest   = "3333333333333333333333333333333333333333333333333333333333333333"
)

func TestBuildConfirmedDecisionDerivesAssuranceAndCapsuleID(t *testing.T) {
	input := validInput()
	input.Domain = DomainAction
	input.Provenance = ProvenanceGate
	input.EpochID = "policy-2026-08"
	built, err := Build(input)
	require.NoError(t, err)
	payload, encoded := built.Value, built.JSON

	assert.Equal(t, SpecVersion, payload["spec_version"])
	assert.Equal(t, "2026-08-04T14:20:58.025365Z", payload["timestamp"])
	assert.Equal(t, "action", payload["domain"])
	assert.Equal(t, "gate", payload["provenance"])
	assert.Equal(t, "policy-2026-08", payload["epoch_id"])
	assurance := payload["assurance"].(map[string]any)
	assert.Equal(t, "confirmed", assurance["effect_mode"])
	assert.Equal(t, "self_attested", assurance["attestation_mode"])
	assert.Equal(t, "standalone", assurance["ledger_mode"])

	expectedID, err := canonical.ComputeCapsuleID(payload)
	require.NoError(t, err)
	assert.Equal(t, expectedID, payload["capsule_id"])
	decoded, err := DecodePayload(encoded)
	require.NoError(t, err)
	assert.Equal(t, payload["capsule_id"], decoded["capsule_id"])
}

func TestBuildFormatsWholeSecondTimestampWithoutFraction(t *testing.T) {
	input := validInput()
	input.Timestamp = time.Date(2026, 8, 4, 14, 20, 58, 0, time.UTC)
	built, err := Build(input)
	require.NoError(t, err)
	assert.Equal(t, "2026-08-04T14:20:58Z", built.Value["timestamp"])
}

func TestBuildNormalizesSubMicrosecondTimestamp(t *testing.T) {
	input := validInput()
	input.Timestamp = input.Timestamp.Add(999 * time.Nanosecond)
	built, err := Build(input)
	require.NoError(t, err)
	assert.Equal(t, "2026-08-04T14:20:58.025365Z", built.Value["timestamp"])
}

func TestBuildCommitsChainBlockAndDerivesChainedAssurance(t *testing.T) {
	first := validInput()
	first.Chain = &Chain{ParentCapsuleID: parentDigest, Relation: ChainConfirms}
	firstBuilt, err := Build(first)
	require.NoError(t, err)
	firstPayload, encoded := firstBuilt.Value, firstBuilt.JSON
	assert.Contains(t, string(encoded), `"chain"`)
	assurance := firstPayload["assurance"].(map[string]any)
	assert.Equal(t, "chained", assurance["ledger_mode"])

	second := validInput()
	second.Chain = &Chain{ParentCapsuleID: requestDigest, Relation: ChainRelation("com.example.amends")}
	secondBuilt, err := Build(second)
	require.NoError(t, err)
	secondPayload := secondBuilt.Value
	assert.NotEqual(t, firstPayload["capsule_id"], secondPayload["capsule_id"])
}

func TestBuildPlannedEffectDerivesNotApplicable(t *testing.T) {
	input := validInput()
	input.Effect = &Effect{
		Type:                 "alchemy.query.plan",
		Status:               EffectPlanned,
		IrreversibilityClass: IrreversibilityTwoWay,
	}
	built, err := Build(input)
	require.NoError(t, err)
	payload := built.Value
	assurance := payload["assurance"].(map[string]any)
	assert.Equal(t, "not_applicable", assurance["effect_mode"])
	effect := payload["effect"].(map[string]any)
	assert.NotContains(t, effect, "effect_attestation")
}

func TestBuildAllowsRegistryExtensions(t *testing.T) {
	input := validInput()
	input.Disposition.Decision = Decision("com.example.reviewed")
	input.Disposition.VerdictClass = VerdictClass("com.example.executed")
	input.Effect.Type = "com.example.query"
	input.Effect.IrreversibilityClass = IrreversibilityClass("com.example.reversible")
	input.Effect.EffectAttestation = EffectAttestation("com.example.sensor")
	input.Chain = &Chain{ParentCapsuleID: parentDigest, Relation: ChainRelation("com.example.amends")}

	built, err := Build(input)
	require.NoError(t, err)
	payload := built.Value
	assert.Equal(t, "com.example.amends", payload["chain"].(map[string]any)["relation"])
}

func TestBuildAllowsCounterpartyApprover(t *testing.T) {
	input := validInput()
	input.Disposition.Approver = ApproverCounterparty
	built, err := Build(input)
	require.NoError(t, err)
	assert.Equal(t, "counterparty", built.Value["disposition"].(map[string]any)["approver"])
}

func TestBuildMapsExplicitModelAndComputeAttestation(t *testing.T) {
	input := validInput()
	input.Model = &Model{Provider: "openai", ModelID: "gpt-5"}
	input.Compute = &ComputeAttestation{
		AgentInputDigest:  requestDigest,
		AgentOutputDigest: responseDigest,
		Runtime:           "custom-runtime",
	}
	built, err := Build(input)
	require.NoError(t, err)
	model := built.Value["model_attestation"].(map[string]any)
	assert.Equal(t, "openai", model["provider"])
	assert.Equal(t, "gpt-5", model["model_id"])
	compute := model["compute_attestation"].(map[string]any)
	assert.Equal(t, requestDigest, compute["agent_input_digest"])
	assert.Equal(t, responseDigest, compute["agent_output_digest"])
	assert.Equal(t, "custom-runtime", compute["runtime"])
}

func TestBuildPlacesComputeMembersInComputeAttestation(t *testing.T) {
	input := validInput()
	input.Compute = &ComputeAttestation{Runtime: "otel-collector"}
	input.ComputeMembers = []Extension{
		{Name: "org.agentactioncapsule.otel", Value: json.RawMessage(`{"span_id":"ab","semconv":{"gen_ai.request.max_tokens":100}}`)},
		{Name: "ext.otel.span_time", Value: json.RawMessage(`{"start":"2026-01-01T00:00:00Z"}`)},
	}
	built, err := Build(input)
	require.NoError(t, err)
	compute := built.Value["model_attestation"].(map[string]any)["compute_attestation"].(map[string]any)
	assert.Equal(t, "otel-collector", compute["runtime"])
	block := compute["org.agentactioncapsule.otel"].(map[string]any)
	assert.Equal(t, "ab", block["span_id"])
	assert.Contains(t, compute, "ext.otel.span_time")

	without := validInput()
	without.Compute = &ComputeAttestation{Runtime: "otel-collector"}
	other, err := Build(without)
	require.NoError(t, err)
	assert.NotEqual(t, other.CapsuleID, built.CapsuleID, "members participate in capsule_id")
	class1, err := VerifyCapsule(built.JSON)
	require.NoError(t, err)
	assert.True(t, class1.OK)
}

func TestBuildRejectsInvalidComputeMembers(t *testing.T) {
	tests := []struct {
		name    string
		members []Extension
		runtime string
		want    string
	}{
		{"base member", []Extension{{Name: "runtime", Value: json.RawMessage(`"x"`)}}, "r", "base compute_attestation member"},
		{"carried artifact", []Extension{{Name: "carried_artifact", Value: json.RawMessage(`{}`)}}, "r", "base compute_attestation member"},
		{"duplicate", []Extension{{Name: "ext.a", Value: json.RawMessage(`1`)}, {Name: "ext.a", Value: json.RawMessage(`2`)}}, "r", "more than once"},
		{"bad name", []Extension{{Name: "Ext.A", Value: json.RawMessage(`1`)}}, "r", "dot-separated"},
		{"trailing dot", []Extension{{Name: "ext.", Value: json.RawMessage(`1`)}}, "r", "dot-separated"},
		{"empty value", []Extension{{Name: "ext.a"}}, "r", "has no value"},
		{"null value", []Extension{{Name: "ext.a", Value: json.RawMessage(`null`)}}, "r", "must not be null"},
		{"float", []Extension{{Name: "ext.a", Value: json.RawMessage(`{"t":0.7}`)}}, "r", "float at $.model_attestation.compute_attestation.ext.a.t"},
		{"unsafe int", []Extension{{Name: "ext.a", Value: json.RawMessage(`9007199254740993`)}}, "r", "outside the interoperable range"},
		{"malformed", []Extension{{Name: "ext.a", Value: json.RawMessage(`{`)}}, "r", "compute member \"ext.a\""},
		{"members alone", []Extension{{Name: "ext.a", Value: json.RawMessage(`1`)}}, "", "need a compute attestation"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := validInput()
			if test.runtime != "" {
				input.Compute = &ComputeAttestation{Runtime: test.runtime}
			}
			input.ComputeMembers = test.members
			_, err := Build(input)
			require.Error(t, err)
			assert.Contains(t, err.Error(), test.want)
		})
	}
}

func TestBuildRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name     string
		mutate   func(*Input)
		contains string
	}{
		{name: "action id", mutate: func(input *Input) { input.ActionID = " " }, contains: "action id"},
		{name: "operator", mutate: func(input *Input) { input.Operator = "" }, contains: "operator"},
		{name: "developer", mutate: func(input *Input) { input.Developer = "" }, contains: "developer"},
		{name: "timestamp", mutate: func(input *Input) { input.Timestamp = time.Time{} }, contains: "timestamp"},
		{name: "action type", mutate: func(input *Input) { input.ActionType = "execute" }, contains: "action type"},
		{name: "act remains non-conformant", mutate: func(input *Input) { input.ActionType = "act" }, contains: "action type"},
		{name: "retrieve remains non-conformant", mutate: func(input *Input) { input.ActionType = "retrieve" }, contains: "action type"},
		{name: "empty model", mutate: func(input *Input) { input.Model = &Model{} }, contains: "model must include"},
		{name: "blank model provider", mutate: func(input *Input) { input.Model = &Model{Provider: " ", ModelID: "model"} }, contains: "model provider"},
		{name: "blank model id", mutate: func(input *Input) { input.Model = &Model{Provider: "provider", ModelID: " "} }, contains: "model id"},
		{name: "empty compute", mutate: func(input *Input) { input.Compute = &ComputeAttestation{} }, contains: "compute attestation must include"},
		{name: "input compute digest", mutate: func(input *Input) { input.Compute = &ComputeAttestation{AgentInputDigest: "bad"} }, contains: "agent input digest"},
		{name: "output compute digest", mutate: func(input *Input) { input.Compute = &ComputeAttestation{AgentOutputDigest: "bad"} }, contains: "agent output digest"},
		{name: "blank runtime", mutate: func(input *Input) { input.Compute = &ComputeAttestation{Runtime: " "} }, contains: "runtime must be non-empty"},
		{name: "decide disposition", mutate: func(input *Input) { input.Disposition = nil }, contains: "requires a disposition"},
		{name: "decision", mutate: func(input *Input) { input.Disposition.Decision = "" }, contains: "decision"},
		{name: "approver", mutate: func(input *Input) { input.Disposition.Approver = "robot" }, contains: "approver"},
		{name: "human honesty", mutate: func(input *Input) { input.Disposition.HumanDisposed = true }, contains: "human approver"},
		{name: "reason digest", mutate: func(input *Input) { input.Disposition.ReasonDigest = "bad" }, contains: "reason digest"},
		{name: "effect type", mutate: func(input *Input) { input.Effect.Type = "" }, contains: "effect type"},
		{name: "effect status", mutate: func(input *Input) { input.Effect.Status = "unknown" }, contains: "effect status"},
		{name: "irreversibility", mutate: func(input *Input) { input.Effect.IrreversibilityClass = "" }, contains: "irreversibility"},
		{name: "request digest", mutate: func(input *Input) { input.Effect.RequestDigest = "BAD" }, contains: "request digest"},
		{name: "response digest", mutate: func(input *Input) { input.Effect.ResponseDigest = "BAD" }, contains: "response digest"},
		{name: "planned digests", mutate: func(input *Input) { input.Effect.Status = EffectPlanned }, contains: "planned effect"},
		{name: "planned attestation", mutate: func(input *Input) {
			input.Effect.Status = EffectPlanned
			input.Effect.RequestDigest = ""
			input.Effect.ResponseDigest = ""
		}, contains: "effect attestation"},
		{name: "dispatched response", mutate: func(input *Input) { input.Effect.Status = EffectDispatched }, contains: "response digest"},
		{name: "dispatched attestation", mutate: func(input *Input) {
			input.Effect.Status = EffectDispatched
			input.Effect.ResponseDigest = ""
			input.Effect.EffectAttestation = ""
		}, contains: "effect attestation"},
		{name: "confirmed response", mutate: func(input *Input) { input.Effect.ResponseDigest = "" }, contains: "response digest"},
		{name: "confirmed attestation", mutate: func(input *Input) { input.Effect.EffectAttestation = "" }, contains: "effect attestation"},
		{name: "failed attestation", mutate: func(input *Input) {
			input.Effect.Status = EffectFailed
			input.Effect.EffectAttestation = ""
		}, contains: "effect attestation"},
		{name: "reverted attestation", mutate: func(input *Input) {
			input.Effect.Status = EffectReverted
			input.Effect.EffectAttestation = ""
		}, contains: "effect attestation"},
		{name: "chain parent", mutate: func(input *Input) {
			input.Chain = &Chain{ParentCapsuleID: "bad", Relation: ChainConfirms}
		}, contains: "parent capsule"},
		{name: "chain relation", mutate: func(input *Input) {
			input.Chain = &Chain{ParentCapsuleID: parentDigest}
		}, contains: "chain relation"},
		{name: "epoch opens", mutate: func(input *Input) {
			input.Chain = &Chain{ParentCapsuleID: parentDigest, Relation: ChainEpochOpens}
		}, contains: "epoch id"},
		{name: "invalid UTF-8 identity", mutate: func(input *Input) {
			input.ActionID = string([]byte{'a', 0xff})
		}, contains: "UTF-8"},
		{name: "invalid UTF-8 effect", mutate: func(input *Input) {
			input.Effect.Type = string([]byte{'t', 0xff})
		}, contains: "UTF-8"},
		{name: "never-dispatch verdict with effect", mutate: func(input *Input) {
			input.Disposition.VerdictClass = VerdictDenied
		}, contains: "verdict_effect_conflict"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := validInput()
			test.mutate(&input)
			_, err := Build(input)
			require.ErrorContains(t, err, test.contains)
		})
	}
}

func TestDecodePayloadRejectsInvalidJSONAndNonObject(t *testing.T) {
	_, err := DecodePayload([]byte(`{"broken"`))
	require.Error(t, err)
	_, err = DecodePayload([]byte(`[]`))
	require.ErrorContains(t, err, "not an object")
	_, err = DecodePayload([]byte(`{} null`))
	require.ErrorContains(t, err, "trailing JSON value")
	_, err = DecodePayload([]byte(`{"action_id":"first","action_id":"second"}`))
	require.ErrorContains(t, err, "duplicate object key")
	_, err = DecodePayload([]byte{'{', '"', 'x', '"', ':', '"', 0xff, '"', '}'})
	require.ErrorContains(t, err, "UTF-8")
	deep := `{"value":` + strings.Repeat("[", maxJSONDepth) + strings.Repeat("]", maxJSONDepth) + `}`
	_, err = DecodePayload([]byte(deep))
	require.ErrorContains(t, err, "maximum depth")
}

func TestDecodePayloadNormalizesNegativeZero(t *testing.T) {
	decoded, err := DecodePayload([]byte(`{"value":-0}`))
	require.NoError(t, err)
	assert.Equal(t, json.Number("0"), decoded["value"])
}

func TestBuildVerdictEffectOrthogonality(t *testing.T) {
	verdicts := []VerdictClass{
		VerdictBlocked, VerdictHITLDispatched, VerdictDenied, VerdictEngineFailure,
		VerdictDeferred, VerdictNeedsDecision, VerdictExpired, VerdictEscalated, VerdictResolved,
	}
	statuses := []EffectStatus{EffectDispatched, EffectConfirmed, EffectFailed, EffectReverted}
	for _, verdict := range verdicts {
		for _, status := range statuses {
			t.Run(string(verdict)+"/"+string(status), func(t *testing.T) {
				input := validInput()
				input.Disposition.VerdictClass = verdict
				input.Effect.Status = status
				if status != EffectConfirmed {
					input.Effect.ResponseDigest = ""
				}
				_, err := Build(input)
				require.ErrorContains(t, err, "verdict_effect_conflict")
			})
		}
	}

	input := validInput()
	input.Disposition.VerdictClass = VerdictDenied
	input.Effect = &Effect{Type: "test.tool.send", Status: EffectPlanned, IrreversibilityClass: IrreversibilityOneWayConsequential}
	_, err := Build(input)
	require.NoError(t, err)
}

func validInput() Input {
	return Input{
		ActionID:   "operation-123.attempt-1",
		ActionType: ActionTypeDecide,
		Operator:   "local-operator",
		Developer:  "test-producer@1.0.0",
		Timestamp:  time.Date(2026, 8, 4, 14, 20, 58, 25_365_000, time.UTC),
		Disposition: &Disposition{
			Decision:      DecisionAccept,
			Approver:      ApproverPolicy,
			HumanDisposed: false,
			VerdictClass:  VerdictExecuted,
		},
		Effect: &Effect{
			Type:                 "test.tool.send",
			Status:               EffectConfirmed,
			IrreversibilityClass: IrreversibilityOneWayConsequential,
			EffectAttestation:    AttestationGateExecuted,
			RequestDigest:        requestDigest,
			ResponseDigest:       responseDigest,
		},
	}
}
