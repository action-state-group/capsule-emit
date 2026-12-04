// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"strings"
	"unicode"
)

// Classification is the two-signal rule's verdict for one span. Signal 2
// (resource sensitivity) can only add a reason to capture an observation and
// never changes the verdict, so a span tap reads Signal 1 alone.
type Classification string

const (
	// Effect: the span changed something outside the process; it is sealed.
	Effect Classification = "EFFECT"
	// Observation: the span only read; it is not sealed.
	Observation Classification = "OBSERVATION"
)

// Classify reads Signal 1 off one span's own attributes (never a parent's or
// a child's), first deciding attribute wins:
//
//  1. gen_ai.operation.name an inference operation, and no gen_ai.tool.name:
//     Observation. A span naming a tool keeps the rules below.
//  2. http.request.method: GET, HEAD and OPTIONS are Observation, any other
//     method Effect.
//  3. db.operation.name, then messaging.operation.type, then rpc.method: a
//     write is Effect, a read Observation, an unrecognized value undecided.
//  4. Nothing decided: Effect. Unknown is fail-safe, never fail-open.
//
// The order matches docs/whats-consequential.md and the Python port
// (python/capsule_emit/otel/signal.py); the sets are in table.go, and
// test-vectors/otel pins both ports.
func Classify(attributes map[string]any) Classification {
	if op, ok := attributes[operationNameAttribute].(string); ok && inferenceOperations[op] {
		if tool, named := attributes[toolNameAttribute].(string); !named || strings.TrimFunc(tool, isPythonSpace) == "" {
			return Observation
		}
	}
	if method, ok := attributes[httpMethodAttribute].(string); ok && method != "" {
		if readOnlyHTTPMethods[strings.ToUpper(method)] {
			return Observation
		}
		return Effect
	}
	if write, decided := commitStep(attributes); decided {
		if write {
			return Effect
		}
		return Observation
	}
	return Effect
}

func commitStep(attributes map[string]any) (write, decided bool) {
	if op, ok := attributes[dbOperationAttribute].(string); ok {
		normalized := strings.ToUpper(strings.TrimSpace(op))
		if writeDBOps[normalized] {
			return true, true
		}
		if readDBOps[normalized] {
			return false, true
		}
	}
	if op, ok := attributes[messagingOperationAttribute].(string); ok {
		normalized := strings.ToLower(strings.TrimSpace(op))
		if writeMessagingOps[normalized] {
			return true, true
		}
		if readMessagingOps[normalized] {
			return false, true
		}
	}
	if method, ok := attributes[rpcMethodAttribute].(string); ok {
		if hasAnyPrefix(method, mutatingRPCPrefixes) {
			return true, true
		}
		if hasAnyPrefix(method, queryRPCPrefixes) {
			return false, true
		}
	}
	return false, false
}

func hasAnyPrefix(value string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

// isPythonSpace is Python's str.isspace for one rune: what the Python port's
// str.strip() removes when it decides a gen_ai.tool.name is blank. It is
// Go's unicode.IsSpace plus the separators U+001C to U+001F.
func isPythonSpace(r rune) bool {
	return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
}
