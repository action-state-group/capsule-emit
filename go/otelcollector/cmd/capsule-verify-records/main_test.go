// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/action-state-group/capsule-emit/go/otelcollector/capsuleexporter"
)

// TestRunVerifiesRecordsLargerThanAScannerLine covers a record bigger than
// any fixed line buffer: one allow-listed value near the OTLP receiver's
// 20 MiB request limit.
func TestRunVerifiesRecordsLargerThanAScannerLine(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sealer, err := capsuleexporter.NewSealer("acme", "agent@v1", private, capsuleexporter.BlockOptions{})
	require.NoError(t, err)
	facts := capsuleexporter.SpanFacts{
		Name: "big", TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b7",
		Attributes: map[string]any{"gen_ai.tool.name": strings.Repeat("x", 17<<20)},
	}
	line, err := sealer.Seal(facts)
	require.NoError(t, err)
	small, err := sealer.Seal(capsuleexporter.SpanFacts{Name: "s", TraceID: facts.TraceID, SpanID: facts.SpanID})
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "records.jsonl")
	require.NoError(t, os.WriteFile(path, append(append(append(line, '\n'), small...), '\n'), 0o600))
	require.Equal(t, 0, run([]string{path}, keys(public), io.Discard, io.Discard))

	other, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.Equal(t, 1, run([]string{path}, keys(other), io.Discard, io.Discard), "records signed by another key fail")

	empty := filepath.Join(t.TempDir(), "empty.jsonl")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	var out bytes.Buffer
	require.Equal(t, 1, run([]string{empty}, keys(public), &out, io.Discard), "a file with no record fails")
	require.Equal(t, "0 records, 0 failed\n", out.String())
}

func keys(public ...ed25519.PublicKey) [][]byte {
	out := make([][]byte, len(public))
	for i, key := range public {
		out[i] = key
	}
	return out
}

// sealRecord seals a record in the exporter's ledger form (the Capsule's
// members plus hex `signature` and `key_id`) with the given provenance;
// an empty provenance leaves the member out.
func sealRecord(t *testing.T, private ed25519.PrivateKey, provenance emit.Provenance) []byte {
	t.Helper()
	identity, err := emit.NewEd25519SigningIdentity(private)
	require.NoError(t, err)
	result, err := emit.Seal(emit.SealInput{
		Capsule: emit.Input{
			ActionID: "act/" + string(provenance), ActionType: emit.ActionTypeFYI,
			Operator: "acme", Developer: "agent@v1",
			Timestamp: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Provenance: provenance,
		},
		Payload:  map[string]any{"n": 1},
		Identity: identity,
	})
	require.NoError(t, err)
	var record map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(result.Payload, &record))
	record["signature"], _ = json.Marshal(hex.EncodeToString(result.Envelope))
	record["key_id"], _ = json.Marshal(hex.EncodeToString(private.Public().(ed25519.PublicKey)))
	line, err := json.Marshal(record)
	require.NoError(t, err)
	return line
}

// runCapture runs the command over lines and returns its exit code and output.
func runCapture(t *testing.T, public ed25519.PublicKey, lines ...[]byte) (int, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "records.jsonl")
	require.NoError(t, os.WriteFile(path, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600))
	var out bytes.Buffer
	code := run([]string{path}, keys(public), &out, io.Discard)
	return code, out.String()
}

// TestRunShowsAndSplitsProvenance covers capsule-emit#583: each line names the
// provenance the record declares, and the totals are split by it.
func TestRunShowsAndSplitsProvenance(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	collector := sealRecord(t, private, emit.ProvenanceCollector)
	collector2 := sealRecord(t, private, emit.ProvenanceCollector)
	gate := sealRecord(t, private, emit.ProvenanceGate)
	none := sealRecord(t, private, "")
	require.NotContains(t, string(none), `"provenance"`)

	code, out := runCapture(t, public, collector, gate, none, collector2)
	assert.Equal(t, 0, code)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	require.Len(t, lines, 9)
	assert.Regexp(t, `^ok   [0-9a-f]{64} \[provenance "collector"\]$`, lines[0])
	assert.Regexp(t, `^ok   [0-9a-f]{64} \[provenance "gate"\]$`, lines[1])
	assert.Regexp(t, `^ok   [0-9a-f]{64} \[provenance not declared\]$`, lines[2])
	assert.Equal(t, []string{
		"4 records, 0 failed",
		"by declared provenance:",
		`  "collector": 2 records, 0 failed`,
		`  "gate": 1 record, 0 failed`,
		"  not declared: 1 record, 0 failed",
	}, lines[4:])

	// A record whose signature no longer verifies keeps its declared
	// provenance; a line that is not a JSON object is unreadable.
	var tampered map[string]any
	require.NoError(t, json.Unmarshal(collector2, &tampered))
	tampered["signature"] = "00"
	bad, err := json.Marshal(tampered)
	require.NoError(t, err)
	code, out = runCapture(t, public, collector, bad, []byte("not json"))
	assert.Equal(t, 1, code)
	assert.Contains(t, out, `FAIL line 2 [provenance "collector"]: `)
	assert.Contains(t, out, "FAIL line 3 [provenance unreadable]: ")
	assert.True(t, strings.HasSuffix(out, "3 records, 2 failed\n"+
		"by declared provenance:\n"+
		`  "collector": 2 records, 1 failed`+"\n"+
		"  unreadable: 1 record, 1 failed\n"), out)
}

func TestProvenanceLabel(t *testing.T) {
	for line, want := range map[string]string{
		`{"provenance":"collector"}`:             `"collector"`,
		`{"provenance":"runtime"}`:               `"runtime"`,
		`{"provenance":"not declared"}`:          `"not declared"`,
		`{"provenance":"a\nb<c>"}`:               `"a\nb<c>"`,
		`{"provenance":null}`:                    "null (not a string)",
		`{"provenance":""}`:                      `""`,
		`{"provenance":{"x": 1, "a": "\u00e9"}}`: `{"a":"é","x":1} (not a string)`,
		`{"provenance":"caf\u00e9"}`:             `"café"`,
		"{\"provenance\":\"a\u2028b\"}":          `"a\u2028b"`,
		`{"provenance":1.50}`:                    "1.50 (not a string)",
		`{"provenance":"gate"} {}`:               "unreadable",
		`{"provenance":"gate"} x`:                "unreadable",
		"{\"provenance\":\"gate\"} \t ":          `"gate"`,
		`{"provenance":42}`:                      "42 (not a string)",
		`{"Provenance":"collector"}`:             "not declared",
		`{"a":{"provenance":"gate"}}`:            "not declared",
		`{}`:                                     "not declared",
		`{"provenance":"gate","provenance":"x"}`: "ambiguous (duplicate key)",
		`{"provenance":"gate","provenance":`:     "unreadable",
		`{"provenance":1,"provenance":2} x`:      "unreadable",
		"{\"provenance\":\"a\u0085b\"}":          `"a\u0085b"`,
		`{"provenance":"\ud800"}`:                "\"\ufffd\"",
		`[1]`:                                    "unreadable",
		`{"provenance":"gate"`:                   "unreadable",
		``:                                       "unreadable",
	} {
		assert.Equal(t, want, provenanceLabel([]byte(line)), line)
	}
}

// TestRunWarnsOnMalformedBlocks runs the shared malformed-block vectors
// (test-vectors/otel/malformed, capsule-emit#582): every record still
// verifies and the exit status stays 0, each malformed block gets one warning
// line naming its line and capsule id with the problem codes, and no
// malformed value is printed.
func TestRunWarnsOnMalformedBlocks(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "..", "test-vectors", "otel", "malformed")
	public, err := loadPublicKey(filepath.Join(dir, "public-key.pem"))
	require.NoError(t, err)
	var expected struct {
		Records []struct {
			Line      int      `json:"line"`
			CapsuleID string   `json:"capsule_id"`
			Problems  []string `json:"problems"`
		} `json:"records"`
	}
	data, err := os.ReadFile(filepath.Join(dir, "expected.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &expected))

	var out bytes.Buffer
	require.Equal(t, 0, run([]string{filepath.Join(dir, "records.ndjson")}, keys(public), &out, io.Discard))
	var want []string
	for _, record := range expected.Records {
		want = append(want, "ok   "+record.CapsuleID+` [provenance "collector"]`)
		if len(record.Problems) > 0 {
			want = append(want, fmt.Sprintf("warn line %d %s: trace context (org.agentactioncapsule.otel block) is malformed (%s); "+
				"it is not used, and the verdict above is unchanged", record.Line, record.CapsuleID, strings.Join(record.Problems, ", ")))
		}
	}
	want = append(want, "8 records, 0 failed", "by declared provenance:", `  "collector": 8 records, 0 failed`)
	assert.Equal(t, strings.Join(want, "\n")+"\n", out.String())
	for _, value := range []string{"congo=", "4BF92F", "0ba902bz", "be brief"} {
		assert.NotContains(t, out.String(), value)
	}
}

// A record that fails verification and has a malformed block keeps its FAIL
// line and exit status; the warning names only its line, since its capsule id
// is not verified.
func TestRunWarnsOnMalformedBlockOfAFailedRecord(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "..", "test-vectors", "otel", "malformed")
	public, err := loadPublicKey(filepath.Join(dir, "public-key.pem"))
	require.NoError(t, err)
	data, err := os.ReadFile(filepath.Join(dir, "records.ndjson"))
	require.NoError(t, err)
	var record map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.Split(string(data), "\n")[4]), &record))
	require.Contains(t, record["model_attestation"].(map[string]any)["compute_attestation"].(map[string]any)["org.agentactioncapsule.otel"], "tracestate")
	record["capsule_id"] = "bad\nid"
	line, err := json.Marshal(record)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "records.jsonl")
	require.NoError(t, os.WriteFile(path, append(line, '\n'), 0o600))

	var out bytes.Buffer
	require.Equal(t, 1, run([]string{path}, keys(public), &out, io.Discard))
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	require.GreaterOrEqual(t, len(lines), 2)
	assert.True(t, strings.HasPrefix(lines[0], "FAIL line 1 "), lines[0])
	assert.Equal(t, "warn line 1: trace context (org.agentactioncapsule.otel block) is malformed (tracestate_in_clear); "+
		"it is not used, and the verdict above is unchanged", lines[1])
	assert.Equal(t, "1 record, 1 failed", lines[2])
}

// vectorsRun runs the command over the grouping vectors (test-vectors/otel/
// grouping) from their directory, so the report names the files as an operator
// passes them.
func vectorsRun(t *testing.T, files ...string) (int, string) {
	t.Helper()
	t.Chdir(filepath.Join("..", "..", "..", "..", "test-vectors", "otel", "grouping"))
	app, err := loadPublicKey("app.pub.pem")
	require.NoError(t, err)
	collector, err := loadPublicKey("collector.pub.pem")
	require.NoError(t, err)
	var out bytes.Buffer
	code := run(files, keys(app, collector), &out, io.Discard)
	return code, out.String()
}

// TestRunGroupsRecordsOfOneSpan covers capsule-emit#648 over the shared
// vectors: the report lists each span's verified records with their declared
// provenance, and counts the records of no span.
func TestRunGroupsRecordsOfOneSpan(t *testing.T) {
	var expected struct {
		Groups []struct {
			TraceDigest string   `json:"trace_digest"`
			SpanDigest  string   `json:"span_digest"`
			Members     []string `json:"members"`
		} `json:"groups"`
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "test-vectors", "otel", "grouping", "expected.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &expected))

	code, out := vectorsRun(t, "app.ndjson", "collector.ndjson")
	assert.Equal(t, 1, code, "two records fail")

	// Which record each name is, from the files themselves.
	where := map[string]string{}
	for _, file := range []string{"app.ndjson", "collector.ndjson"} {
		content, err := os.ReadFile(file)
		require.NoError(t, err)
		for i, line := range strings.Split(strings.TrimSuffix(string(content), "\n"), "\n") {
			var record struct {
				ActionID  string `json:"action_id"`
				CapsuleID string `json:"capsule_id"`
			}
			require.NoError(t, json.Unmarshal([]byte(line), &record))
			label := "not declared"
			if file == "collector.ndjson" {
				label = `"collector"`
			}
			where[strings.TrimPrefix(record.ActionID, "grouping-vector/")] =
				fmt.Sprintf("    %s:%d %s [provenance %s]", file, i+1, record.CapsuleID, label)
		}
	}
	want := []string{"by span (trace and span id digests; records listed together name the same span, and none is evidence for another):"}
	for _, g := range expected.Groups {
		want = append(want, fmt.Sprintf("  trace %s span %s: %s", g.TraceDigest, g.SpanDigest, records(len(g.Members))))
		for _, name := range g.Members {
			want = append(want, where[name])
		}
	}
	want = append(want, "not grouped: 2 failed verification, 1 with malformed trace context, 1 with no trace context")
	_, spans, found := strings.Cut(out, "by span ")
	require.True(t, found, out)
	assert.Equal(t, strings.Join(want, "\n")+"\n", "by span "+spans)

	assert.Contains(t, out, "FAIL app.ndjson:4 [provenance not declared]: envelope is not signed by a trusted key\n")
	assert.Contains(t, out, "FAIL app.ndjson:5 [provenance not declared]: ")
	assert.Contains(t, out, "\nwarn app.ndjson:6 ")
	assert.Contains(t, out, "12 records, 2 failed\n")
}

// A single input in which no span has two records reports as before.
func TestRunPrintsNoSpansForOneFileOfDistinctSpans(t *testing.T) {
	code, out := vectorsRun(t, "collector.ndjson")
	assert.Equal(t, 0, code)
	assert.NotContains(t, out, "by span")
	assert.NotContains(t, out, "not grouped")
}

// A single input with two records of one span lists them.
func TestRunGroupsWithinOneFile(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sealer, err := capsuleexporter.NewSealer("acme", "agent@v1", private, capsuleexporter.BlockOptions{})
	require.NoError(t, err)
	facts := capsuleexporter.SpanFacts{TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b7"}
	one, err := sealer.Seal(facts)
	require.NoError(t, err)
	two, err := sealer.Seal(facts)
	require.NoError(t, err)
	code, out := runCapture(t, public, one, two)
	assert.Equal(t, 0, code)
	assert.Contains(t, out, ": 2 records\n    ")
}

// With several inputs every diagnostic names its file and line, also when two
// files fail on the same line number.
func TestRunNamesTheFileInEveryDiagnostic(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	dir := t.TempDir()
	t.Chdir(dir)
	require.NoError(t, os.WriteFile("a.jsonl", []byte("not json\n"), 0o600))
	require.NoError(t, os.WriteFile("b.jsonl", []byte("not json\n"), 0o600))
	var out bytes.Buffer
	assert.Equal(t, 1, run([]string{"a.jsonl", "b.jsonl"}, keys(public), &out, io.Discard))
	assert.Contains(t, out.String(), "FAIL a.jsonl:1 [provenance unreadable]: ")
	assert.Contains(t, out.String(), "FAIL b.jsonl:1 [provenance unreadable]: ")
	assert.Contains(t, out.String(), "by span: no verified record names a span\nnot grouped: 2 failed verification\n")
}

func TestRunRejectsInputsItCannotReport(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	dir := t.TempDir()
	t.Chdir(dir)
	require.NoError(t, os.WriteFile("good.jsonl", append(sealRecord(t, private, ""), '\n'), 0o600))
	require.NoError(t, os.WriteFile("empty.jsonl", nil, 0o600))
	require.NoError(t, os.Mkdir("ledger", 0o700))

	var out bytes.Buffer
	assert.Equal(t, 1, run([]string{"good.jsonl", "empty.jsonl"}, keys(public), &out, io.Discard), "an empty input is not hidden by a good one")
	assert.Contains(t, out.String(), "FAIL empty.jsonl: holds no record\n")

	for _, bad := range []string{"missing.jsonl", "ledger", "no\nsuch"} {
		out.Reset()
		var errOut bytes.Buffer
		assert.Equal(t, 2, run([]string{"good.jsonl", bad}, keys(public), &out, &errOut), bad)
		assert.Equal(t, 1, strings.Count(errOut.String(), "\n"), errOut.String())
		assert.Empty(t, out.String(), "no verdict before every input is open")
	}

	// A file name cannot add a line to the report.
	name := "x\nok   forged.jsonl"
	require.NoError(t, os.WriteFile(name, []byte("not json\n"), 0o600))
	out.Reset()
	assert.Equal(t, 1, run([]string{"good.jsonl", name}, keys(public), &out, io.Discard))
	assert.Contains(t, out.String(), `FAIL "x\nok   forged.jsonl":1 `)
	assert.NotContains(t, out.String(), "\nok   forged")
}

// The command takes several -public-key-file flags and files, and trusts
// every key given.
func TestCommandTrustsEveryKeyGiven(t *testing.T) {
	t.Chdir(filepath.Join("..", "..", "..", "..", "test-vectors", "otel", "grouping"))
	var out, errOut bytes.Buffer
	code := command([]string{"-public-key-file", "app.pub.pem", "-public-key-file", "collector.pub.pem",
		"app.ndjson", "collector.ndjson"}, &out, &errOut)
	assert.Equal(t, 1, code, "the vectors hold two failing records")
	assert.Contains(t, out.String(), "12 records, 2 failed\n")
	assert.Contains(t, out.String(), ": 2 records\n    app.ndjson:1 ")
	assert.Empty(t, errOut.String())

	for _, args := range [][]string{nil, {"app.ndjson"}, {"-public-key-file", "app.pub.pem"}, {"-public-key-file", "missing.pem", "app.ndjson"}, {"-nope"}} {
		out.Reset()
		errOut.Reset()
		assert.Equal(t, 2, command(args, &out, &errOut), args)
		assert.Empty(t, out.String())
		assert.NotEmpty(t, errOut.String())
	}
}

// A read that fails partway through a line is an error at that line, and the
// partial line is not judged.
func TestReadErrorDoesNotJudgeAPartialLine(t *testing.T) {
	var out bytes.Buffer
	r := &report{out: &out, tallies: map[string]*tally{}}
	reader := io.MultiReader(strings.NewReader("not json\n{\"par"), iotest.ErrReader(errors.New("disk gone")))
	line, err := r.read("a.jsonl", reader)
	assert.EqualError(t, err, "disk gone")
	assert.Equal(t, 2, line)
	assert.Equal(t, 1, r.count)
}
