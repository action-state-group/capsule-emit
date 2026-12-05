// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTraceIsNotARead pins the one safe method readOnlyHTTPMethods leaves
// out on purpose: a TRACE span keeps the effect verdict, even over a
// lower-priority read.
func TestTraceIsNotARead(t *testing.T) {
	assert.NotContains(t, readOnlyHTTPMethods, "TRACE")
	assert.Equal(t, Effect, Classify(map[string]any{httpMethodAttribute: "TRACE", dbOperationAttribute: "SELECT"}))
}

// TestEveryTableEntryDecides walks every classification entry in table.go.
// Each write or read value is paired with a lower-priority attribute that
// decides the other way, so an entry missing from its set changes the
// result instead of falling to the fail-safe default.
func TestEveryTableEntryDecides(t *testing.T) {
	for op := range inferenceOperations {
		assert.Equal(t, Observation, Classify(map[string]any{operationNameAttribute: op, httpMethodAttribute: "POST"}), op)
	}
	for method := range readOnlyHTTPMethods {
		assert.Equal(t, Observation, Classify(map[string]any{httpMethodAttribute: method, dbOperationAttribute: "INSERT"}), method)
	}
	for op := range writeDBOps {
		assert.Equal(t, Effect, Classify(map[string]any{dbOperationAttribute: op, messagingOperationAttribute: "receive"}), op)
	}
	for op := range readDBOps {
		assert.Equal(t, Observation, Classify(map[string]any{dbOperationAttribute: op, messagingOperationAttribute: "send"}), op)
	}
	for op := range writeMessagingOps {
		assert.Equal(t, Effect, Classify(map[string]any{messagingOperationAttribute: op, rpcMethodAttribute: "GetOrder"}), op)
	}
	for op := range readMessagingOps {
		assert.Equal(t, Observation, Classify(map[string]any{messagingOperationAttribute: op, rpcMethodAttribute: "CreateOrder"}), op)
	}
	// rpc.method is the last rule, so its entries are checked at the rule.
	for _, prefix := range mutatingRPCPrefixes {
		write, decided := commitStep(map[string]any{rpcMethodAttribute: prefix + "Thing"})
		assert.True(t, decided && write, prefix)
	}
	for _, prefix := range queryRPCPrefixes {
		write, decided := commitStep(map[string]any{rpcMethodAttribute: prefix + "Thing"})
		assert.True(t, decided && !write, prefix)
	}
}

// TestASCIIOnlyTrimAndCase pins the ASCII-only rule for DB and messaging
// values: only ASCII whitespace is trimmed (not U+001C to U+001F, which
// Python's str.strip would trim, nor Unicode spaces) and only ASCII case is
// folded, so any non-ASCII character leaves the value unrecognized. Each
// value sits over a lower-priority signal that decides the other way, so a
// wrong trim or fold changes the result.
func TestASCIIOnlyTrimAndCase(t *testing.T) {
	for _, sep := range []string{"\x1c", "\x1d", "\x1e", "\x1f"} {
		assert.Equal(t, Effect, Classify(map[string]any{dbOperationAttribute: sep + "SELECT"}), "%q", sep)
		assert.Equal(t, Effect, Classify(map[string]any{messagingOperationAttribute: "receive" + sep}), "%q", sep)
	}
	for _, space := range []string{"\t", "\n", "\v", "\f", "\r", " "} {
		assert.Equal(t, Observation, Classify(map[string]any{dbOperationAttribute: space + "Select" + space, messagingOperationAttribute: "send"}), "%q", space)
		assert.Equal(t, Effect, Classify(map[string]any{dbOperationAttribute: space + "iNSERT" + space, messagingOperationAttribute: "receive"}), "%q", space)
		assert.Equal(t, Observation, Classify(map[string]any{messagingOperationAttribute: space + "ReCeive" + space, rpcMethodAttribute: "CreateOrder"}), "%q", space)
		assert.Equal(t, Effect, Classify(map[string]any{messagingOperationAttribute: space + "SETTLE" + space, rpcMethodAttribute: "GetOrder"}), "%q", space)
	}
	for _, space := range []string{"\u0085", "\u00a0", "\u2003", "\u3000"} {
		assert.Equal(t, Effect, Classify(map[string]any{dbOperationAttribute: space + "SELECT"}), "%q", space)
		assert.Equal(t, Observation, Classify(map[string]any{dbOperationAttribute: "INSERT" + space, messagingOperationAttribute: "receive"}), "%q", space)
		assert.Equal(t, Effect, Classify(map[string]any{messagingOperationAttribute: "receive" + space}), "%q", space)
		assert.Equal(t, Observation, Classify(map[string]any{messagingOperationAttribute: space + "send", rpcMethodAttribute: "GetOrder"}), "%q", space)
	}
	// strings.ToUpper and ToLower would map these to a known value.
	assert.Equal(t, Effect, Classify(map[string]any{dbOperationAttribute: "\u017felect"}))                                              // long s
	assert.Equal(t, Effect, Classify(map[string]any{messagingOperationAttribute: "rece\u0130ve"}))                                      // capital I with dot
	assert.Equal(t, Observation, Classify(map[string]any{dbOperationAttribute: "\u0131nsert", messagingOperationAttribute: "receive"})) // dotless i
	assert.Equal(t, Observation, Classify(map[string]any{messagingOperationAttribute: "\u017fend", rpcMethodAttribute: "GetOrder"}))
}

// TestNonASCIIHTTPMethodIsAnEffect: strings.ToUpper maps "OPTIONſ" to
// "OPTIONS", so without the ASCII check it would read as a read.
func TestNonASCIIHTTPMethodIsAnEffect(t *testing.T) {
	assert.Equal(t, "OPTIONS", strings.ToUpper("OPTION\u017f"))
	assert.Equal(t, Effect, Classify(map[string]any{httpMethodAttribute: "OPTION\u017f", dbOperationAttribute: "SELECT"}))
	assert.Equal(t, Effect, Classify(map[string]any{httpMethodAttribute: "OPTION\u017f"}))
	// A GenAI inference span still decides first.
	assert.Equal(t, Observation, Classify(map[string]any{operationNameAttribute: "chat", httpMethodAttribute: "OPTION\u017f"}))
	assert.Equal(t, Observation, Classify(map[string]any{httpMethodAttribute: "", dbOperationAttribute: "SELECT"}))
	assert.Equal(t, Effect, Classify(map[string]any{httpMethodAttribute: " ", dbOperationAttribute: "SELECT"}))
}

// TestNeverEntersStayDenied checks the allow-lists against the never-enters
// rows: no never-enters key or prefix is admitted.
func TestNeverEntersStayDenied(t *testing.T) {
	for key := range semconvAttributes {
		assert.False(t, IsNeverEnters(key), key)
	}
	for key := range resourceAttributes {
		assert.False(t, IsNeverEnters(key), key)
	}
	assert.True(t, IsNeverEnters("user.email"))
	assert.True(t, IsNeverEnters("session_id"))
}

// The exported tables are detached copies: writing to them changes no later
// block and no config validation, so semconv.source always describes the
// table the block was built from (capsule-emit#586).
func TestExportedTablesAreDetached(t *testing.T) {
	leaked := NeverEnters[0]
	const extraResource = "host.name"
	const fakeConditional = "gen_ai.made.up"
	t.Cleanup(func() {
		delete(SemconvAttributes, leaked)
		delete(SemconvAttributes, fakeConditional)
		delete(ResourceAttributes, extraResource)
	})
	SemconvAttributes[leaked] = ClearSafe
	SemconvAttributes[fakeConditional] = ClearSafeConditional
	ResourceAttributes[extraResource] = ClearSafe

	facts := baseFacts()
	facts.Attributes = map[string]any{leaked: "secret", "gen_ai.provider.name": "local"}
	facts.Resource = map[string]any{extraResource: "box-1", "service.name": "svc"}
	block, err := BuildBlock(facts, BlockOptions{})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"gen_ai.provider.name": "local", "source": DefaultSemconvSource}, block["semconv"])
	assert.Equal(t, map[string]any{"service.name": "svc"}, block["resource"])

	cfg, _ := testConfig(t)
	cfg.AdmitConditional = []string{fakeConditional}
	assert.ErrorContains(t, cfg.Validate(), `"gen_ai.made.up" is not a clear-safe-conditional row`)

	// The copies still hold every row, so existing readers see the tables.
	delete(SemconvAttributes, leaked)
	delete(SemconvAttributes, fakeConditional)
	delete(ResourceAttributes, extraResource)
	assert.Equal(t, semconvAttributes, SemconvAttributes)
	assert.Equal(t, resourceAttributes, ResourceAttributes)
}

// Rebinding the exported names is as harmless as writing to them.
func TestRebindingExportedTablesChangesNothing(t *testing.T) {
	savedSemconv, savedResource := SemconvAttributes, ResourceAttributes
	t.Cleanup(func() { SemconvAttributes, ResourceAttributes = savedSemconv, savedResource })
	leaked := NeverEnters[0]
	SemconvAttributes = map[string]Tier{leaked: ClearSafe, "gen_ai.made.up": ClearSafeConditional}
	ResourceAttributes = map[string]Tier{"host.name": ClearSafe}

	facts := baseFacts()
	facts.Attributes = map[string]any{leaked: "secret", "gen_ai.provider.name": "local"}
	facts.Resource = map[string]any{"host.name": "box-1", "service.name": "svc"}
	block, err := BuildBlock(facts, BlockOptions{})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"gen_ai.provider.name": "local", "source": DefaultSemconvSource}, block["semconv"])
	assert.Equal(t, map[string]any{"service.name": "svc"}, block["resource"])

	cfg, _ := testConfig(t)
	cfg.AdmitConditional = []string{"gen_ai.made.up"}
	assert.ErrorContains(t, cfg.Validate(), `"gen_ai.made.up" is not a clear-safe-conditional row`)
}
