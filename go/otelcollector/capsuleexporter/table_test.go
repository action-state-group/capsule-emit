// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"testing"

	"github.com/stretchr/testify/assert"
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

// TestTrimAndCaseFollowGo pins the two decided port differences: the
// separators U+001C to U+001F are not trimmed (Python's str.strip would trim
// them), and U+0130 lowercases to "i" (Python's str.lower gives two
// characters).
func TestTrimAndCaseFollowGo(t *testing.T) {
	for _, sep := range []string{"\x1c", "\x1d", "\x1e", "\x1f"} {
		assert.Equal(t, Effect, Classify(map[string]any{dbOperationAttribute: sep + "SELECT"}), "%q", sep)
		assert.Equal(t, Effect, Classify(map[string]any{messagingOperationAttribute: "receive" + sep}), "%q", sep)
	}
	assert.Equal(t, Observation, Classify(map[string]any{dbOperationAttribute: "\u0085 select　"}))
	assert.Equal(t, Observation, Classify(map[string]any{messagingOperationAttribute: "receİve"}))
	assert.Equal(t, Observation, Classify(map[string]any{dbOperationAttribute: "ſelect"}))
}

// TestNeverEntersStayDenied checks the allow-lists against the never-enters
// rows: no never-enters key or prefix is admitted.
func TestNeverEntersStayDenied(t *testing.T) {
	for key := range SemconvAttributes {
		assert.False(t, IsNeverEnters(key), key)
	}
	for key := range ResourceAttributes {
		assert.False(t, IsNeverEnters(key), key)
	}
	assert.True(t, IsNeverEnters("user.email"))
	assert.True(t, IsNeverEnters("session_id"))
}
