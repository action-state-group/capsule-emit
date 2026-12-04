// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"unicode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pythonTablePath is the Python port's generated copy of table.go.
var pythonTablePath = filepath.Join("..", "..", "..", "python", "capsule_emit", "otel", "_table.py")

// TestPythonTable is the drift check: the committed Python module must be
// exactly what renderPythonTable makes from table.go. With -update it
// rewrites the module instead.
func TestPythonTable(t *testing.T) {
	rendered := renderPythonTable()
	if *update {
		require.NoError(t, os.WriteFile(pythonTablePath, []byte(rendered), 0o644))
	}
	committed, err := os.ReadFile(pythonTablePath)
	require.NoError(t, err)
	assert.Equal(t, rendered, string(committed),
		"python/capsule_emit/otel/_table.py differs from table.go: run go test ./capsuleexporter -run TestPythonTable -update in go/otelcollector")
}

// TestTableValuesAreASCII guards the case maps: Python matches a value
// against the table after mapping only the characters whose Go case mapping
// is an ASCII letter, which equals Go's strings.ToUpper or ToLower match
// only while every table value is ASCII and already in its compared case.
func TestTableValuesAreASCII(t *testing.T) {
	check := func(values []string, fold func(string) string) {
		for _, value := range values {
			for _, r := range value {
				assert.Less(t, r, rune(unicode.MaxASCII+1), value)
			}
			if fold != nil {
				assert.Equal(t, fold(value), value, value)
			}
		}
	}
	check(sortedKeys(writeDBOps), strings.ToUpper)
	check(sortedKeys(readDBOps), strings.ToUpper)
	check(sortedKeys(writeMessagingOps), strings.ToLower)
	check(sortedKeys(readMessagingOps), strings.ToLower)
	check(sortedKeys(readOnlyHTTPMethods), strings.ToUpper)
	check(sortedKeys(inferenceOperations), nil)
	check(mutatingRPCPrefixes, nil)
	check(queryRPCPrefixes, nil)
}

func renderPythonTable() string {
	var b strings.Builder
	b.WriteString(`# SPDX-License-Identifier: Apache-2.0
# Code generated from go/otelcollector/capsuleexporter/table.go by TestPythonTable. DO NOT EDIT.
# Regenerate: (cd go/otelcollector && go test ./capsuleexporter -run TestPythonTable -update)
"""The OTel span classification and attribute allow-list table, generated from
the Go reference (go/otelcollector/capsuleexporter/table.go), which owns it.
capsule_emit.otel.signal and capsule_emit.otel.allowlist read it, and
test-vectors/otel checks that both ports give the same results.

The read-only HTTP methods are not here: capsule_emit.connector classifies
HTTP calls outside OTel too and keeps them.
"""
from __future__ import annotations

`)
	b.WriteString("#: The span attributes the classification reads, in its rule order.\n")
	b.WriteString("OPERATION_NAME_ATTRIBUTE = " + pyString(operationNameAttribute) + "\n")
	b.WriteString("TOOL_NAME_ATTRIBUTE = " + pyString(toolNameAttribute) + "\n")
	b.WriteString("HTTP_METHOD_ATTRIBUTE = " + pyString(httpMethodAttribute) + "\n")
	b.WriteString("DB_OPERATION_ATTRIBUTE = " + pyString(dbOperationAttribute) + "\n")
	b.WriteString("MESSAGING_OPERATION_ATTRIBUTE = " + pyString(messagingOperationAttribute) + "\n")
	b.WriteString("RPC_METHOD_ATTRIBUTE = " + pyString(rpcMethodAttribute) + "\n\n")
	b.WriteString("#: gen_ai.operation.name values of a model inference call (an observation).\n")
	b.WriteString("INFERENCE_OPERATIONS = " + pyFrozenset(sortedKeys(inferenceOperations)) + "\n\n")
	b.WriteString("#: db.operation.name values, compared after TRIM_CHARACTERS and UPPER_CASE.\n")
	b.WriteString("WRITE_DB_OPERATIONS = " + pyFrozenset(sortedKeys(writeDBOps)) + "\n")
	b.WriteString("READ_DB_OPERATIONS = " + pyFrozenset(sortedKeys(readDBOps)) + "\n\n")
	b.WriteString("#: messaging.operation.type values, compared after TRIM_CHARACTERS and LOWER_CASE.\n")
	b.WriteString("WRITE_MESSAGING_OPERATIONS = " + pyFrozenset(sortedKeys(writeMessagingOps)) + "\n")
	b.WriteString("READ_MESSAGING_OPERATIONS = " + pyFrozenset(sortedKeys(readMessagingOps)) + "\n\n")
	b.WriteString("#: rpc.method prefixes, compared case-sensitively.\n")
	b.WriteString("MUTATING_RPC_PREFIXES = " + pyTuple(mutatingRPCPrefixes) + "\n")
	b.WriteString("QUERY_RPC_PREFIXES = " + pyTuple(queryRPCPrefixes) + "\n\n")
	b.WriteString("#: The characters Go's strings.TrimSpace removes (unicode.IsSpace).\n")
	b.WriteString("TRIM_CHARACTERS = " + pyString(runesWhere(unicode.IsSpace)) + "\n\n")
	b.WriteString("#: str.translate tables giving Go's strings.ToUpper and strings.ToLower for\n")
	b.WriteString("#: every character whose Go mapping is an ASCII letter. Python's own\n")
	b.WriteString("#: str.upper and str.lower differ (U+0130 lowercases to two characters).\n")
	b.WriteString("UPPER_CASE = " + pyCaseMap(unicode.ToUpper) + "\n")
	b.WriteString("LOWER_CASE = " + pyCaseMap(unicode.ToLower) + "\n\n")
	b.WriteString("#: The GenAI semantic-conventions commit the allow-lists were transcribed against.\n")
	b.WriteString("DEFAULT_SEMCONV_SOURCE = " + pyString(DefaultSemconvSource) + "\n\n")
	b.WriteString("#: Resource attribute allow-list: key to tier. Absent keys never leave the process.\n")
	b.WriteString("RESOURCE_ATTRIBUTES = " + pyTierMap(ResourceAttributes) + "\n\n")
	b.WriteString("#: Span attribute allow-list: key to tier. Absent keys never leave the process.\n")
	b.WriteString("SEMCONV_ATTRIBUTES = " + pyTierMap(SemconvAttributes) + "\n\n")
	b.WriteString("#: The draft's never-enters keys, for leak tests; absence above already denies them.\n")
	never := append([]string(nil), NeverEnters...)
	sort.Strings(never)
	b.WriteString("NEVER_ENTERS = " + pyFrozenset(never) + "\n")
	b.WriteString("NEVER_ENTERS_PREFIXES = " + pyTuple(NeverEntersPrefixes) + "\n")
	return b.String()
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func runesWhere(keep func(rune) bool) string {
	var b strings.Builder
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if keep(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// pyString is a Python string literal of s, in ASCII: printable ASCII stays,
// everything else is a \x, \u or \U escape.
func pyString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r >= 0x20 && r < 0x7f:
			b.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r < 0x10000:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func pyFrozenset(values []string) string {
	items := make([]string, len(values))
	for i, value := range values {
		items[i] = pyString(value)
	}
	return "frozenset({" + strings.Join(items, ", ") + "})"
}

func pyTuple(values []string) string {
	var b strings.Builder
	b.WriteString("(\n")
	for _, value := range values {
		b.WriteString("    " + pyString(value) + ",\n")
	}
	b.WriteString(")")
	return b.String()
}

func pyTierMap(table map[string]Tier) string {
	var b strings.Builder
	b.WriteString("{\n")
	for _, key := range sortedKeys(table) {
		b.WriteString("    " + pyString(key) + ": " + pyString(string(table[key])) + ",\n")
	}
	b.WriteString("}")
	return b.String()
}

// pyCaseMap maps each character other than itself whose Go case mapping is
// an ASCII letter to that letter, as a str.translate table of code points.
func pyCaseMap(mapping func(rune) rune) string {
	var b strings.Builder
	b.WriteString("{\n")
	for r := rune(0); r <= unicode.MaxRune; r++ {
		mapped := mapping(r)
		if mapped != r && mapped <= unicode.MaxASCII && unicode.IsLetter(mapped) {
			fmt.Fprintf(&b, "    0x%04X: 0x%02X,  # %s -> %s\n", r, mapped, pyString(string(r)), string(mapped))
		}
	}
	b.WriteString("}")
	return b.String()
}
