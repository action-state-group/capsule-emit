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
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	emit "github.com/action-state-group/capsule-emit/go"
)

// The grouping vectors (capsule-emit#648) live in test-vectors/otel/grouping
// and are regenerated with
//
//	go test ./capsuleexporter -run TestSharedVectorsGrouping -update
//
// from go/otelcollector. app.ndjson stands for an application's seal() ledger
// export (no declared provenance, its own key) and collector.ndjson for the
// Collector's output (provenance "collector", another key); expected.json
// says which records group, and the verifier's own test prints them. A third
// key signs the record that must stay untrusted. The test name keeps it in
// examples/otel-collector/run.sh's uncached `-run TestSharedVectors`, since
// Go's test cache does not recheck files outside the module.
var groupingDir = filepath.Join(vectorsDir, "grouping")

const (
	gvTrace  = "4bf92f3577b34da6a3ce929d0e0e4736"
	gvTrace2 = "0af7651916cd43dd8448eb211c80319c"
	gvSpanA  = "00f067aa0ba902b7"
	gvSpanB  = "53995c3f42cd8ad8"
	gvSpanC  = "b9c7c989f97918e1"
	gvSpanD  = "d75597dee50b0cac"
	gvSpanE  = "e457b5a2e4d86bd1"
)

func groupingKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("capsule-emit#648 grouping vectors " + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

type groupingRecord struct {
	name string
	// signer is "app", "collector" or "other" (never trusted).
	signer string
	block  map[string]any // nil: the record has no block
	// damaged flips one byte of the signature after sealing.
	damaged bool
}

func gvBlock(t *testing.T, trace, span string, clear bool) map[string]any {
	block, err := BuildBlock(SpanFacts{TraceID: trace, SpanID: span}, BlockOptions{ClearTraceContext: clear})
	require.NoError(t, err)
	return block
}

func groupingInputs(t *testing.T) map[string][]groupingRecord {
	return map[string][]groupingRecord{
		"app.ndjson": {
			{name: "span_a_app", signer: "app", block: gvBlock(t, gvTrace, gvSpanA, false)},
			{name: "span_c_app_clear_ids", signer: "app", block: gvBlock(t, gvTrace, gvSpanC, true)},
			{name: "span_e_trace_2", signer: "app", block: gvBlock(t, gvTrace2, gvSpanE, false)},
			{name: "span_a_untrusted_key", signer: "other", block: gvBlock(t, gvTrace, gvSpanA, false)},
			{name: "span_a_damaged_signature", signer: "app", block: gvBlock(t, gvTrace, gvSpanA, false), damaged: true},
			{name: "span_a_malformed_block", signer: "app", block: with(gvBlock(t, gvTrace, gvSpanA, false), map[string]any{"span_id": gvSpanA})},
			{name: "no_block", signer: "app"},
		},
		"collector.ndjson": {
			{name: "span_a_collector", signer: "collector", block: gvBlock(t, gvTrace, gvSpanA, false)},
			{name: "span_b_collector_same_trace", signer: "collector", block: gvBlock(t, gvTrace, gvSpanB, false)},
			{name: "span_c_collector_digest_ids", signer: "collector", block: gvBlock(t, gvTrace, gvSpanC, false)},
			{name: "span_d_single", signer: "collector", block: gvBlock(t, gvTrace, gvSpanD, false)},
			{name: "span_e_other_trace", signer: "collector", block: gvBlock(t, gvTrace, gvSpanE, false)},
		},
	}
}

func sealGrouping(t *testing.T, r groupingRecord) []byte {
	key := groupingKey(r.signer)
	identity, err := emit.NewEd25519SigningIdentity(key)
	require.NoError(t, err)
	input := emit.Input{
		ActionID: "grouping-vector/" + r.name, ActionType: emit.ActionTypeFYI,
		Operator: "capsule-emit-vectors", Developer: "capsule-emit-vectors",
		Timestamp: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC),
	}
	if r.signer == "collector" {
		input.Provenance = emit.ProvenanceCollector
	}
	if r.block != nil {
		blockJSON, err := json.Marshal(r.block)
		require.NoError(t, err)
		input.ComputeMembers = []emit.Extension{{Name: BlockKey, Value: blockJSON}}
	}
	result, err := emit.Seal(emit.SealInput{Capsule: input, Payload: map[string]any{"name": r.name}, Identity: identity})
	require.NoError(t, err)
	var record map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(result.Payload, &record))
	envelope := append([]byte(nil), result.Envelope...)
	if r.damaged {
		envelope[len(envelope)-1] ^= 1
	}
	record["signature"], _ = json.Marshal(hex.EncodeToString(envelope))
	record["key_id"], _ = json.Marshal(hex.EncodeToString(key.Public().(ed25519.PublicKey)))
	line, err := json.Marshal(record)
	require.NoError(t, err)
	return line
}

type groupingVectors struct {
	Comment string          `json:"comment"`
	Inputs  []string        `json:"inputs"`
	Keys    []string        `json:"trusted_keys"`
	Groups  []groupingGroup `json:"groups"`
	// Ungrouped are the records of no group, with why.
	Ungrouped []groupingUngrouped `json:"ungrouped"`
}

type groupingGroup struct {
	TraceDigest string   `json:"trace_digest"`
	SpanDigest  string   `json:"span_digest"`
	Members     []string `json:"members"` // record names
}

type groupingUngrouped struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

func publicPEM(t *testing.T, name string) []byte {
	der, err := x509.MarshalPKIXPublicKey(groupingKey(name).Public())
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func TestSharedVectorsGrouping(t *testing.T) {
	inputs := groupingInputs(t)
	trusted := []ed25519.PublicKey{
		groupingKey("app").Public().(ed25519.PublicKey),
		groupingKey("collector").Public().(ed25519.PublicKey),
	}
	vectors := groupingVectors{
		Comment: "Generated by the Go reference (go/otelcollector/capsuleexporter, go test -run TestSharedVectorsGrouping -update). " +
			"Verify the inputs with the trusted keys; groups lists the records by the span their block names " +
			"(most records first), ungrouped the records of no group. No record of a group is evidence for another.",
		Inputs: []string{"app.ndjson", "collector.ndjson"},
		Keys:   []string{"app.pub.pem", "collector.pub.pem"},
	}
	files := map[string][]byte{"app.pub.pem": publicPEM(t, "app"), "collector.pub.pem": publicPEM(t, "collector")}
	var spans SpanGroups
	for _, file := range vectors.Inputs {
		var lines bytes.Buffer
		for i, r := range inputs[file] {
			line := sealGrouping(t, r)
			lines.Write(line)
			lines.WriteByte('\n')
			id, err := VerifyRecordTrusted(line, trusted)
			if err != nil {
				reason := "failed verification"
				vectors.Ungrouped = append(vectors.Ungrouped, groupingUngrouped{r.name, reason})
				continue
			}
			span, status := RecordSpan(line)
			switch status {
			case SpanNoBlock:
				vectors.Ungrouped = append(vectors.Ungrouped, groupingUngrouped{r.name, "no trace context"})
			case SpanMalformed:
				vectors.Ungrouped = append(vectors.Ungrouped, groupingUngrouped{r.name, "malformed trace context"})
			default:
				spans.Add(span, SpanMember{Source: r.name, Line: i + 1, CapsuleID: id})
			}
		}
		files[file] = lines.Bytes()
	}
	for _, group := range spans.Groups() {
		g := groupingGroup{TraceDigest: group.Span.TraceDigest, SpanDigest: group.Span.SpanDigest}
		for _, m := range group.Members {
			g.Members = append(g.Members, m.Source)
		}
		vectors.Groups = append(vectors.Groups, g)
	}

	// The cases the issue names, stated independently of the code above.
	members := map[string]string{}
	for _, g := range vectors.Groups {
		for _, name := range g.Members {
			members[name] = strings.Join(g.Members, "+")
		}
	}
	assert.Equal(t, map[string]string{
		"span_a_app":                  "span_a_app+span_a_collector",
		"span_a_collector":            "span_a_app+span_a_collector",
		"span_c_app_clear_ids":        "span_c_app_clear_ids+span_c_collector_digest_ids",
		"span_c_collector_digest_ids": "span_c_app_clear_ids+span_c_collector_digest_ids",
		"span_b_collector_same_trace": "span_b_collector_same_trace",
		"span_d_single":               "span_d_single",
		"span_e_trace_2":              "span_e_trace_2",
		"span_e_other_trace":          "span_e_other_trace",
	}, members)
	assert.Equal(t, []groupingUngrouped{
		{"span_a_untrusted_key", "failed verification"},
		{"span_a_damaged_signature", "failed verification"},
		{"span_a_malformed_block", "malformed trace context"},
		{"no_block", "no trace context"},
	}, vectors.Ungrouped)
	assert.Equal(t, Digest(gvTrace), vectors.Groups[0].TraceDigest)
	assert.Equal(t, Digest(gvSpanA), vectors.Groups[0].SpanDigest)

	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetIndent("", "  ")
	require.NoError(t, encoder.Encode(vectors))
	files["expected.json"] = encoded.Bytes()
	var names []string
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var sums bytes.Buffer
	for _, name := range names {
		sum := sha256.Sum256(files[name])
		fmt.Fprintf(&sums, "%x  %s\n", sum, name)
	}
	files["SHA256SUMS"] = sums.Bytes()
	if *update {
		require.NoError(t, os.MkdirAll(groupingDir, 0o755))
		for name, data := range files {
			require.NoError(t, os.WriteFile(filepath.Join(groupingDir, name), data, 0o644))
		}
	}
	for name, data := range files {
		pinned, err := os.ReadFile(filepath.Join(groupingDir, name))
		require.NoError(t, err)
		assert.Equal(t, string(pinned), string(data), "%s: rerun with -update only for a deliberate change", name)
	}
}

func TestVerifyRecordTrusted(t *testing.T) {
	line := sealGrouping(t, groupingRecord{name: "t", signer: "app"})
	app := groupingKey("app").Public().(ed25519.PublicKey)
	other := groupingKey("other").Public().(ed25519.PublicKey)
	_, err := VerifyRecordTrusted(line, []ed25519.PublicKey{other, app})
	assert.NoError(t, err)
	_, err = VerifyRecordTrusted(line, nil)
	assert.ErrorContains(t, err, "not signed by a trusted key", "no trusted key accepts no record")
	_, err = VerifyRecordTrusted(line, []ed25519.PublicKey{other})
	assert.EqualError(t, err, "envelope is not signed by the trusted key")
	_, err = VerifyRecordTrusted([]byte("not json"), []ed25519.PublicKey{app})
	assert.Error(t, err)
}

func TestRecordSpanWithoutAUsableBlock(t *testing.T) {
	for line, want := range map[string]SpanStatus{
		`{}`:       SpanNoBlock,
		`not json`: SpanNoBlock,
		`{"model_attestation":{"compute_attestation":{"` + BlockKey + `":null}}}`: SpanMalformed,
		`{"model_attestation":{"compute_attestation":{"` + BlockKey + `":{}}}}`:   SpanMalformed,
	} {
		_, status := RecordSpan([]byte(line))
		assert.Equal(t, want, status, line)
	}
}
