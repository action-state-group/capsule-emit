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

// pythonTablePath is the Python port's generated copy of table.go. It sits
// outside the capsule_emit.otel package so capsule_emit.connector, which
// capsule_emit.otel imports, can read the HTTP methods from it without a
// circular import; capsule_emit/otel/_table.py re-exports it.
var pythonTablePath = filepath.Join("..", "..", "..", "python", "capsule_emit", "_otel_table.py")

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
		"python/capsule_emit/_otel_table.py differs from table.go: run go test ./capsuleexporter -run TestPythonTable -update in go/otelcollector")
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
	var body strings.Builder
	var names []string
	assign := func(name, value string) {
		names = append(names, name)
		body.WriteString(name + " = " + value + "\n")
	}
	comment := func(text string) { body.WriteString("#: " + text + "\n") }
	blank := func() { body.WriteString("\n") }

	comment("The span attributes the classification reads, in its rule order.")
	assign("OPERATION_NAME_ATTRIBUTE", pyString(operationNameAttribute))
	assign("TOOL_NAME_ATTRIBUTE", pyString(toolNameAttribute))
	assign("HTTP_METHOD_ATTRIBUTE", pyString(httpMethodAttribute))
	assign("DB_OPERATION_ATTRIBUTE", pyString(dbOperationAttribute))
	assign("MESSAGING_OPERATION_ATTRIBUTE", pyString(messagingOperationAttribute))
	assign("RPC_METHOD_ATTRIBUTE", pyString(rpcMethodAttribute))
	blank()
	comment("gen_ai.operation.name values of a model inference call (an observation).")
	assign("INFERENCE_OPERATIONS", pyFrozenset(sortedKeys(inferenceOperations)))
	blank()
	comment("HTTP methods that read, compared upper-cased: when the HTTP method is the")
	comment("deciding signal, these give an observation and any other method an effect.")
	comment("capsule_emit.connector applies them to any HTTP call, not only OTel spans.")
	assign("READ_ONLY_HTTP_METHODS", pyFrozenset(sortedKeys(readOnlyHTTPMethods)))
	blank()
	comment("db.operation.name values, compared after TRIM_CHARACTERS and UPPER_CASE.")
	assign("WRITE_DB_OPERATIONS", pyFrozenset(sortedKeys(writeDBOps)))
	assign("READ_DB_OPERATIONS", pyFrozenset(sortedKeys(readDBOps)))
	blank()
	comment("messaging.operation.type values, compared after TRIM_CHARACTERS and LOWER_CASE.")
	assign("WRITE_MESSAGING_OPERATIONS", pyFrozenset(sortedKeys(writeMessagingOps)))
	assign("READ_MESSAGING_OPERATIONS", pyFrozenset(sortedKeys(readMessagingOps)))
	blank()
	comment("rpc.method prefixes, compared case-sensitively.")
	assign("MUTATING_RPC_PREFIXES", pyTuple(mutatingRPCPrefixes))
	assign("QUERY_RPC_PREFIXES", pyTuple(queryRPCPrefixes))
	blank()
	comment("The characters Go's strings.TrimSpace removes (unicode.IsSpace).")
	assign("TRIM_CHARACTERS", pyString(runesWhere(unicode.IsSpace)))
	blank()
	comment("str.translate tables giving Go's strings.ToUpper and strings.ToLower for")
	comment("every character whose Go mapping is an ASCII letter. Python's own")
	comment("str.upper and str.lower differ (U+0130 lowercases to two characters).")
	assign("UPPER_CASE", pyCaseMap(unicode.ToUpper))
	assign("LOWER_CASE", pyCaseMap(unicode.ToLower))
	blank()
	comment("The GenAI semantic-conventions commit the allow-lists were transcribed against.")
	assign("DEFAULT_SEMCONV_SOURCE", pyString(DefaultSemconvSource))
	blank()
	comment("Resource attribute allow-list: key to tier. Absent keys never leave the process.")
	assign("RESOURCE_ATTRIBUTES", pyTierMap(ResourceAttributes))
	blank()
	comment("Span attribute allow-list: key to tier. Absent keys never leave the process.")
	assign("SEMCONV_ATTRIBUTES", pyTierMap(SemconvAttributes))
	blank()
	comment("The draft's never-enters keys, for leak tests; absence above already denies them.")
	never := append([]string(nil), NeverEnters...)
	sort.Strings(never)
	assign("NEVER_ENTERS", pyFrozenset(never))
	assign("NEVER_ENTERS_PREFIXES", pyTuple(NeverEntersPrefixes))

	var b strings.Builder
	b.WriteString(`# SPDX-License-Identifier: Apache-2.0
# Code generated from go/otelcollector/capsuleexporter/table.go by TestPythonTable. DO NOT EDIT.
# Regenerate: (cd go/otelcollector && go test ./capsuleexporter -run TestPythonTable -update)
"""The OTel span classification and attribute allow-list table, generated from
the Go reference (go/otelcollector/capsuleexporter/table.go), which owns it.
capsule_emit.connector, capsule_emit.otel.signal and capsule_emit.otel.allowlist
read it, and test-vectors/otel checks that both ports give the same results.

This module imports nothing and sits outside the capsule_emit.otel package, so
capsule_emit.connector reads it without loading any OTel code;
capsule_emit.otel._table re-exports it.
"""

`)
	b.WriteString("__all__ = [\n")
	for _, name := range names {
		b.WriteString("    " + pyString(name) + ",\n")
	}
	b.WriteString("]\n\n")
	b.WriteString(body.String())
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
