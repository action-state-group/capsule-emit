// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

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
	require.Equal(t, 0, run(path, public))

	other, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.Equal(t, 1, run(path, other), "records signed by another key fail")

	empty := filepath.Join(t.TempDir(), "empty.jsonl")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	require.Equal(t, 1, run(empty, public), "a file with no record fails")
}
