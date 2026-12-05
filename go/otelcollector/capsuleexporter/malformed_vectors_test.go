// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	emit "github.com/action-state-group/capsule-emit/go"
)

// The malformed-block vectors (capsule-emit#582) live in
// test-vectors/otel/malformed and are regenerated with
//
//	go test ./capsuleexporter -run TestMalformedBlockVectors -update
//
// from go/otelcollector. records.ndjson holds records sealed by emit.Seal
// around a malformed block, so the capsule id and the producer envelope
// verify while the block does not; the key, timestamp and action ids are
// fixed, so regeneration is byte-identical. expected.json lists each
// record's problem codes and a table of unsigned blocks with theirs; the
// Python port asserts the same codes (python/tests/test_otel_block_problems.py).
var malformedDir = filepath.Join(vectorsDir, "malformed")

const (
	mvTrace  = "4bf92f3577b34da6a3ce929d0e0e4736"
	mvSpan   = "00f067aa0ba902b7"
	mvParent = "b7ad6b7169203331"
)

// validDigestBlock is a block BuildBlock seals by default (digest ids).
func validDigestBlock(t *testing.T) map[string]any {
	block, err := BuildBlock(SpanFacts{
		Name: "execute_tool refund", TraceID: mvTrace, SpanID: mvSpan, ParentSpanID: mvParent,
		Flags: 1, TraceState: "congo=t61rcWkgMzE",
		Attributes: map[string]any{"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "refund", "gen_ai.response.id": "resp-1"},
		Resource:   map[string]any{"service.name": "orders"},
	}, BlockOptions{})
	require.NoError(t, err)
	return block
}

// validClearBlock is a block BuildBlock seals with ClearTraceContext.
func validClearBlock(t *testing.T) map[string]any {
	block, err := BuildBlock(SpanFacts{
		Name: "execute_tool refund", TraceID: mvTrace, SpanID: mvSpan, ParentSpanID: mvParent, Flags: 1,
	}, BlockOptions{ClearTraceContext: true})
	require.NoError(t, err)
	return block
}

func with(block map[string]any, changes map[string]any) map[string]any {
	out := map[string]any{}
	for key, value := range block {
		out[key] = value
	}
	for key, value := range changes {
		if value == nil {
			delete(out, key)
		} else {
			out[key] = value
		}
	}
	return out
}

type blockCase struct {
	Name     string   `json:"name"`
	Block    any      `json:"block"`
	Problems []string `json:"problems"`
}

// jsonNull stands for an explicit JSON null block (with treats nil as delete).
var jsonNull = json.RawMessage("null")

// signedCases are the issue's must-fail cases, plus a valid control, each
// sealed as a record.
func signedCases(t *testing.T) []blockCase {
	digest, clear := validDigestBlock(t), validClearBlock(t)
	return []blockCase{
		{"valid_digest_control", digest, []string{}},
		{"wrong_length_trace_id", with(clear, map[string]any{"trace_id": mvTrace[:30]}), []string{"trace_id_malformed"}},
		{"mixed_case_trace_id", with(clear, map[string]any{"trace_id": strings.ToUpper(mvTrace[:16]) + mvTrace[16:]}), []string{"trace_id_malformed"}},
		{"malformed_span_id", with(clear, map[string]any{"span_id": "00f067aa0ba902bz"}), []string{"span_id_malformed"}},
		{"clear_tracestate", with(digest, map[string]any{"tracestate": "congo=t61rcWkgMzE"}), []string{"tracestate_in_clear"}},
		{"never_admitted_semconv_member", with(digest, map[string]any{"semconv": map[string]any{
			"gen_ai.operation.name": "execute_tool", "gen_ai.system_instructions": "be brief", "source": DefaultSemconvSource,
		}}), []string{"semconv_member_not_allowed"}},
		{"mixed_id_forms", with(digest, map[string]any{"span_id": mvSpan}), []string{"mixed_id_forms"}},
		{"null_block", jsonNull, []string{"block_not_object"}},
	}
}

// tableCases cover each code and the edges both ports must agree on.
func tableCases(t *testing.T) []blockCase {
	digest, clear := validDigestBlock(t), validClearBlock(t)
	digestOf := func(s string) string { return Digest(s) }
	return []blockCase{
		{"valid_clear", clear, []string{}},
		{"valid_digest_minimal", map[string]any{"trace_id": digestOf(mvTrace), "span_id": digestOf(mvSpan)}, []string{}},
		{"valid_conditional_semconv_row", with(digest, map[string]any{"semconv": map[string]any{"gen_ai.workflow.name": "w", "source": "another/conventions@1"}}), []string{}},
		{"block_is_a_list", []any{}, []string{"block_not_object"}},
		{"block_is_a_string", "x", []string{"block_not_object"}},
		{"trace_id_missing", with(digest, map[string]any{"trace_id": nil}), []string{"trace_id_malformed"}},
		{"span_id_missing", with(digest, map[string]any{"span_id": nil}), []string{"span_id_malformed"}},
		{"trace_id_null", with(digest, map[string]any{"trace_id": jsonNull}), []string{"trace_id_malformed"}},
		{"trace_id_number", with(digest, map[string]any{"trace_id": 7}), []string{"trace_id_malformed"}},
		{"trace_id_trailing_newline", with(clear, map[string]any{"trace_id": mvTrace + "\n"}), []string{"trace_id_malformed"}},
		{"trace_id_padded", with(clear, map[string]any{"trace_id": " " + mvTrace}), []string{"trace_id_malformed"}},
		{"trace_id_all_zero", with(clear, map[string]any{"trace_id": strings.Repeat("0", 32)}), []string{"trace_id_malformed"}},
		{"digest_uppercase", with(digest, map[string]any{"span_id": strings.ToUpper(digestOf(mvSpan))}), []string{"span_id_malformed"}},
		{"parent_null", with(digest, map[string]any{"parent_span_id": jsonNull}), []string{"parent_span_id_malformed"}},
		{"parent_clear_with_digest_ids", with(digest, map[string]any{"parent_span_id": mvParent}), []string{"mixed_id_forms"}},
		{"trace_flags_one_digit", with(digest, map[string]any{"trace_flags": "1"}), []string{"trace_flags_malformed"}},
		{"trace_flags_uppercase", with(digest, map[string]any{"trace_flags": "0A"}), []string{"trace_flags_malformed"}},
		{"tracestate_digest_short", with(digest, map[string]any{"tracestate_digest": "abc"}), []string{"tracestate_digest_malformed"}},
		{"span_name_with_digest_ids", with(digest, map[string]any{"span_name": "execute_tool refund"}), []string{"mixed_id_forms"}},
		{"span_name_empty", with(clear, map[string]any{"span_name": ""}), []string{"span_name_malformed"}},
		{"span_name_null", with(clear, map[string]any{"span_name": jsonNull}), []string{"span_name_malformed"}},
		{"unknown_member", with(digest, map[string]any{"baggage": "user=alice"}), []string{"block_member_not_allowed"}},
		{"semconv_not_object", with(digest, map[string]any{"semconv": "x"}), []string{"semconv_malformed"}},
		{"semconv_empty", with(digest, map[string]any{"semconv": map[string]any{}}), []string{"semconv_malformed"}},
		{"semconv_without_source", with(digest, map[string]any{"semconv": map[string]any{"gen_ai.operation.name": "chat"}}), []string{"semconv_malformed"}},
		{"semconv_source_not_string", with(digest, map[string]any{"semconv": map[string]any{"gen_ai.operation.name": "chat", "source": map[string]any{}}}), []string{"semconv_malformed"}},
		{"digest_only_member_in_clear", with(digest, map[string]any{"semconv": map[string]any{"gen_ai.response.id": "resp-1", "source": DefaultSemconvSource}}), []string{"semconv_malformed"}},
		{"resource_not_object", with(digest, map[string]any{"resource": []any{}}), []string{"resource_malformed"}},
		{"resource_not_allowed", with(digest, map[string]any{"resource": map[string]any{"host.name": "h"}}), []string{"resource_member_not_allowed"}},
		{"resource_value_null", with(digest, map[string]any{"resource": map[string]any{"service.name": jsonNull}}), []string{"resource_malformed"}},
		{"semconv_source_only", with(digest, map[string]any{"semconv": map[string]any{"source": DefaultSemconvSource}}), []string{"semconv_malformed"}},
		{"semconv_value_object", with(digest, map[string]any{"semconv": map[string]any{"gen_ai.request.model": map[string]any{}, "source": DefaultSemconvSource}}), []string{"semconv_malformed"}},
		{"semconv_value_float", with(digest, map[string]any{"semconv": map[string]any{"gen_ai.request.temperature": 0.5, "source": DefaultSemconvSource}}), []string{"semconv_malformed"}},
		{"semconv_value_unsafe_integer", with(digest, map[string]any{"semconv": map[string]any{"gen_ai.request.max_tokens": int64(1) << 53, "source": DefaultSemconvSource}}), []string{"semconv_malformed"}},
		{"semconv_array_with_null", with(digest, map[string]any{"semconv": map[string]any{"gen_ai.request.stop_sequences": []any{"END", nil}, "source": DefaultSemconvSource}}), []string{"semconv_malformed"}},
		{"valid_clear_values", with(digest, map[string]any{"semconv": map[string]any{
			"gen_ai.request.max_tokens": 100, "gen_ai.request.top_k": []any{"0.5", []any{int64(2), true}}, "gen_ai.request.stop_sequences": []any{},
			"source": DefaultSemconvSource,
		}}), []string{}},
		{"several_problems", map[string]any{
			"trace_id": "X", "span_id": mvSpan, "parent_span_id": digestOf(mvParent),
			"tracestate": "a=b", "semconv": map[string]any{"gen_ai.input.messages": "m", "gen_ai.output.messages": "m", "source": DefaultSemconvSource},
		}, []string{"mixed_id_forms", "semconv_member_not_allowed", "trace_id_malformed", "tracestate_in_clear"}},
	}
}

// decoded is the block as a reader sees it, after a JSON round trip.
func decoded(t *testing.T, block any) any {
	data, err := json.Marshal(block)
	require.NoError(t, err)
	var value any
	require.NoError(t, json.Unmarshal(data, &value))
	return value
}

func vectorKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("capsule-emit#582 malformed block vectors"))
	return ed25519.NewKeyFromSeed(seed[:])
}

func sealVector(t *testing.T, name string, block any) []byte {
	key := vectorKey()
	identity, err := emit.NewEd25519SigningIdentity(key)
	require.NoError(t, err)
	blockJSON, err := json.Marshal(block)
	require.NoError(t, err)
	isNull := string(blockJSON) == "null"
	if isNull {
		// emit.Seal refuses a null member, as every producer does; seal a
		// placeholder and replace it below.
		blockJSON = []byte("{}")
	}
	result, err := emit.Seal(emit.SealInput{
		Capsule: emit.Input{
			ActionID:       "malformed-vector/" + name,
			ActionType:     emit.ActionTypeFYI,
			Operator:       "capsule-emit-vectors",
			Developer:      "capsule-emit-vectors",
			Timestamp:      time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC),
			Provenance:     emit.ProvenanceCollector,
			ComputeMembers: []emit.Extension{{Name: BlockKey, Value: blockJSON}},
		},
		Payload:     map[string]any{"span_name": name},
		AgentOutput: map[string]any{"status": "OK"},
		Runtime:     Runtime,
		Identity:    identity,
	})
	require.NoError(t, err)
	if isNull {
		result = resealWithNullBlock(t, result.Payload, identity)
	}
	var record map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(result.Payload, &record))
	record["signature"], _ = json.Marshal(hex.EncodeToString(result.Envelope))
	record["key_id"], _ = json.Marshal(hex.EncodeToString(key.Public().(ed25519.PublicKey)))
	line, err := json.Marshal(record)
	require.NoError(t, err)
	return line
}

// resealWithNullBlock sets the block member of a sealed capsule to JSON null,
// recomputes its capsule id (emit.VerifyCapsule) and signs that id
// (emit.Sign), so the record verifies around a block no producer seals.
func resealWithNullBlock(t *testing.T, payload []byte, identity emit.SigningIdentity) emit.Result {
	var capsule map[string]any
	require.NoError(t, json.Unmarshal(payload, &capsule))
	capsule["model_attestation"].(map[string]any)["compute_attestation"].(map[string]any)[BlockKey] = nil
	stale, err := json.Marshal(capsule)
	require.NoError(t, err)
	// Class 1 fails only because capsule_id is now stale; it still reports
	// the recomputed id.
	class1, _ := emit.VerifyCapsule(stale)
	require.NotNil(t, class1.CapsuleID)
	capsule["capsule_id"] = *class1.CapsuleID
	data, err := json.Marshal(capsule)
	require.NoError(t, err)
	envelope, err := emit.Sign(emit.BuiltPayload{CapsuleID: *class1.CapsuleID, JSON: data}, identity)
	require.NoError(t, err)
	return emit.Result{Payload: data, Envelope: envelope}
}

type malformedVectors struct {
	Comment string         `json:"comment"`
	Records []recordVector `json:"records"`
	Blocks  []blockCase    `json:"blocks"`
}

type recordVector struct {
	Line      int      `json:"line"`
	Name      string   `json:"name"`
	CapsuleID string   `json:"capsule_id"`
	Problems  []string `json:"problems"`
}

func TestMalformedBlockVectors(t *testing.T) {
	var records bytes.Buffer
	vectors := malformedVectors{
		Comment: "Generated by the Go reference (go/otelcollector/capsuleexporter, go test -run TestMalformedBlockVectors -update). " +
			"records.ndjson: records whose capsule id and producer envelope verify (public-key.pem) around the block at " +
			"model_attestation.compute_attestation[\"org.agentactioncapsule.otel\"]; problems are what every reader reports for it. " +
			"blocks: unsigned blocks and their problems.",
	}
	for i, c := range signedCases(t) {
		line := sealVector(t, c.Name, c.Block)
		id, err := VerifyRecord(line, vectorKey().Public().(ed25519.PublicKey))
		require.NoError(t, err, c.Name)
		present, problems := RecordBlockProblems(line)
		assert.True(t, present, c.Name)
		assert.Equal(t, c.Problems, problems, c.Name)
		records.Write(line)
		records.WriteByte('\n')
		vectors.Records = append(vectors.Records, recordVector{Line: i + 1, Name: c.Name, CapsuleID: id, Problems: c.Problems})
	}
	for _, c := range tableCases(t) {
		block := decoded(t, c.Block)
		assert.Equal(t, c.Problems, BlockProblems(block), c.Name)
		vectors.Blocks = append(vectors.Blocks, blockCase{Name: c.Name, Block: block, Problems: c.Problems})
	}
	var expected bytes.Buffer
	encoder := json.NewEncoder(&expected)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	require.NoError(t, encoder.Encode(vectors))
	der, err := x509.MarshalPKIXPublicKey(vectorKey().Public())
	require.NoError(t, err)
	files := map[string][]byte{
		"records.ndjson": records.Bytes(),
		"expected.json":  expected.Bytes(),
		"public-key.pem": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}),
	}
	names := []string{"expected.json", "public-key.pem", "records.ndjson"}
	if *update {
		require.NoError(t, os.MkdirAll(malformedDir, 0o755))
		var sums []string
		for _, name := range names {
			require.NoError(t, os.WriteFile(filepath.Join(malformedDir, name), files[name], 0o644))
			sum := sha256.Sum256(files[name])
			sums = append(sums, hex.EncodeToString(sum[:])+"  "+name)
		}
		require.NoError(t, os.WriteFile(filepath.Join(malformedDir, "SHA256SUMS"), []byte(strings.Join(sums, "\n")+"\n"), 0o644))
	}
	for _, name := range names {
		pinned, err := os.ReadFile(filepath.Join(malformedDir, name))
		require.NoError(t, err)
		assert.Equal(t, string(pinned), string(files[name]), "%s: rerun with -update only for a deliberate change", name)
	}
	sums, err := os.ReadFile(filepath.Join(malformedDir, "SHA256SUMS"))
	require.NoError(t, err)
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		parts := strings.Fields(line)
		require.Len(t, parts, 2)
		file, err := os.ReadFile(filepath.Join(malformedDir, parts[1]))
		require.NoError(t, err)
		sum := sha256.Sum256(file)
		assert.Equal(t, parts[0], hex.EncodeToString(sum[:]), parts[1])
	}
}

// Members are matched by their exact names, and a number the decoder cannot
// hold as float64 still reads as a malformed id, not an undecodable block.
func TestRecordBlockProblemsExactKeysAndNumbers(t *testing.T) {
	present, _ := RecordBlockProblems([]byte(`{"Model_Attestation":{"compute_attestation":{"org.agentactioncapsule.otel":null}}}`))
	assert.False(t, present)
	present, problems := RecordBlockProblems([]byte(`{"model_attestation":{"compute_attestation":{` +
		`"org.agentactioncapsule.otel":{"trace_id":1e400,"span_id":"00f067aa0ba902b7"}}}}`))
	assert.True(t, present)
	assert.Equal(t, []string{"trace_id_malformed"}, problems)
	_, problems = RecordBlockProblems([]byte(`{"model_attestation":{"compute_attestation":{` +
		`"org.agentactioncapsule.otel":{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7",` +
		`"resource":{"service.name":9007199254740992}}}}}`))
	assert.Equal(t, []string{"resource_malformed"}, problems)
}

// A record that does not carry the block, or is not JSON, has none to check.
func TestRecordBlockProblemsWithoutABlock(t *testing.T) {
	present, problems := RecordBlockProblems([]byte(`{"model_attestation":{"compute_attestation":{}}}`))
	assert.False(t, present)
	assert.Empty(t, problems)
	present, _ = RecordBlockProblems([]byte(`not json`))
	assert.False(t, present)
	present, _ = RecordBlockProblems([]byte(`{"model_attestation":[]}`))
	assert.False(t, present)
}

// Every block BuildBlock seals for the shared fixture, under every option
// set, has no problems: the reader accepts what the producers seal.
func TestBlockProblemsAcceptsSharedVectors(t *testing.T) {
	for _, config := range computeVectors(t).Configs {
		for _, span := range config.Spans {
			if span.Block != nil {
				assert.Empty(t, BlockProblems(decoded(t, span.Block)), "%s %s", config.Name, span.Name)
			}
		}
	}
}
