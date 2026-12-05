// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

// This file is the one OTel table: every value the span classification
// (classify.go) and the default-deny allow-list (allowlist.go, block.go)
// read. The Python port does not keep its own copy: TestPythonTable
// generates python/capsule_emit/_otel_table.py from these values and fails
// when the committed file differs. After a change here, run
//
//	go test ./capsuleexporter -run TestPythonTable -update
//
// from go/otelcollector, then TestSharedVectors -update when the shared
// vectors change. test-vectors/otel pins both ports to the same results.

import "maps"

// The span attributes Classify reads, in its rule order.
const (
	operationNameAttribute      = "gen_ai.operation.name"
	toolNameAttribute           = "gen_ai.tool.name"
	httpMethodAttribute         = "http.request.method"
	dbOperationAttribute        = "db.operation.name"
	messagingOperationAttribute = "messaging.operation.type"
	rpcMethodAttribute          = "rpc.method"
)

// inferenceOperations are the gen_ai.operation.name values of a model
// inference call, from the pinned GenAI semconv (DefaultSemconvSource,
// model/gen-ai/registry.yaml). Such a span is an observation, not an effect
// (ruling on capsule-emit#516, option B). Deliberately absent, so they keep
// the fail-safe default: fetch_response (the registry: "without performing
// inference"), retrieval (a vector-store search, not a model call),
// execute_tool, and the agent, workflow, plan and memory operations.
var inferenceOperations = map[string]bool{
	"chat": true, "text_completion": true, "generate_content": true, "embeddings": true,
}

// readOnlyHTTPMethods are the http.request.method values this classifier
// treats as reads (RFC 9110 section 9.2.1 also names TRACE safe; it is not
// here, so a TRACE span keeps the effect verdict). They are generated into the
// Python port with the rest of this table; capsule_emit.connector reads them
// there, since it classifies HTTP calls outside OTel too.
var readOnlyHTTPMethods = map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true}

// The db.operation.name values (compared upper-cased) and
// messaging.operation.type values (compared lower-cased) that decide a span,
// after trimming asciiSpace. A value holding any non-ASCII character, and any
// other value, is undecided.
var (
	writeDBOps        = map[string]bool{"INSERT": true, "UPDATE": true, "DELETE": true, "MERGE": true}
	readDBOps         = map[string]bool{"SELECT": true}
	writeMessagingOps = map[string]bool{"create": true, "send": true, "settle": true}
	readMessagingOps  = map[string]bool{"receive": true, "process": true}
)

// asciiSpace is the whitespace trimmed from a db.operation.name or
// messaging.operation.type value: the ASCII characters both Go's
// unicode.IsSpace and Python's str.isspace count as space.
const asciiSpace = "\t\n\v\f\r "

// An rpc.method carries only a bare method name. These prefixes read
// unambiguously as a command or a query (compared case-sensitively); any
// other name falls to the fail-safe default.
var (
	mutatingRPCPrefixes = []string{
		"Create", "Update", "Delete", "Put", "Post", "Insert", "Remove", "Set",
		"Write", "Patch", "Merge", "Cancel", "Submit", "Register", "Revoke", "Grant",
	}
	queryRPCPrefixes = []string{
		"Get", "List", "Describe", "Read", "Query", "Find", "Search", "Lookup",
		"Check", "Head", "Fetch", "Watch",
	}
)

// DefaultSemconvSource is the GenAI semantic-conventions commit the tables
// were transcribed against, carried in the block's semconv.source.
const DefaultSemconvSource = "open-telemetry/semantic-conventions-genai@8c1b98a"

// resourceAttributes is the resource allow-list. The draft also lists
// service.instance.id, host.name, host.id and container.id as "digest-only at
// most and SHOULD be omitted"; they are omitted. BuildBlock reads only this
// unexported map, so no caller can change what a block carries under its
// semconv.source.
var resourceAttributes = map[string]Tier{
	"service.name":                ClearSafe,
	"service.version":             ClearSafe,
	"service.namespace":           ClearSafe,
	"deployment.environment.name": ClearSafe,
	"telemetry.sdk.name":          ClearSafe,
	"telemetry.sdk.version":       ClearSafe,
}

// semconvAttributes is the span-attribute allow-list. Rows the draft marks
// out of scope or never-enters are absent, so default-deny drops them.
// BuildBlock and Config.Validate read only this unexported map, so no caller
// can change what a block carries under its semconv.source.
var semconvAttributes = map[string]Tier{
	"gen_ai.provider.name":  ClearSafe,
	"gen_ai.request.model":  ClearSafe,
	"gen_ai.response.model": ClearSafe,
	operationNameAttribute:  ClearSafe,
	"gen_ai.agent.id":       ClearSafe,
	"gen_ai.agent.name":     ClearSafe,
	"gen_ai.agent.version":  ClearSafe,
	toolNameAttribute:       ClearSafe,
	"gen_ai.tool.type":      ClearSafe,
	// Usage counts: cache_read and cache_creation are the two cache
	// counters that exist at the pinned commit.
	"gen_ai.usage.input_tokens":                ClearSafe,
	"gen_ai.usage.output_tokens":               ClearSafe,
	"gen_ai.usage.reasoning.output_tokens":     ClearSafe,
	"gen_ai.usage.cache_read.input_tokens":     ClearSafe,
	"gen_ai.usage.cache_creation.input_tokens": ClearSafe,
	"gen_ai.request.temperature":               ClearSafe,
	"gen_ai.request.top_p":                     ClearSafe,
	"gen_ai.request.top_k":                     ClearSafe,
	"gen_ai.request.max_tokens":                ClearSafe,
	"gen_ai.request.seed":                      ClearSafe,
	"gen_ai.request.stop_sequences":            ClearSafe,
	"gen_ai.request.reasoning.level":           ClearSafe,
	"gen_ai.request.choice.count":              ClearSafe,
	"gen_ai.response.finish_reasons":           ClearSafe,
	"gen_ai.response.status":                   ClearSafe,
	"gen_ai.output.type":                       ClearSafe,
	// Clear only under a condition this package cannot check: fixed workflow
	// names, never user-derived; a non-identifying tool call id; a
	// deployment constant naming a data source or memory store; prompt names
	// and versions from a small value space. Omitted unless admitted by name.
	"gen_ai.workflow.name":   ClearSafeConditional,
	"gen_ai.tool.call.id":    ClearSafeConditional,
	"gen_ai.data_source.id":  ClearSafeConditional,
	"gen_ai.memory.store.id": ClearSafeConditional,
	"gen_ai.prompt.name":     ClearSafeConditional,
	"gen_ai.prompt.version":  ClearSafeConditional,
	// Provider-assigned correlation handles into provider logs.
	"gen_ai.response.id":                  DigestOnly,
	"gen_ai.request.previous_response.id": DigestOnly,
}

// ResourceAttributes is a copy of the resource allow-list, made at package
// initialization.
//
// Deprecated: BuildBlock does not read this map, so changing it changes no
// block. It is kept so existing callers still compile.
var ResourceAttributes = maps.Clone(resourceAttributes)

// SemconvAttributes is a copy of the span-attribute allow-list, made at
// package initialization.
//
// Deprecated: BuildBlock and Config.Validate do not read this map, so
// changing it changes no block or validation. It is kept so existing callers
// still compile.
var SemconvAttributes = maps.Clone(semconvAttributes)

// NeverEnters lists the draft's never-enters keys. Production code never
// reads it: absence from semconvAttributes already denies them. Tests plant
// these keys to prove nothing leaks.
var NeverEnters = []string{
	"gen_ai.input.messages", "gen_ai.output.messages", "gen_ai.system_instructions",
	"gen_ai.tool.call.arguments", "gen_ai.tool.call.result", "gen_ai.tool.definitions",
	"gen_ai.memory.records", "gen_ai.memory.query.text", "gen_ai.retrieval.query.text",
	"gen_ai.retrieval.documents", "gen_ai.conversation.id", "mcp.session.id", "session_id",
}

// NeverEntersPrefixes are the never-enters rows with arbitrary suffixes.
var NeverEntersPrefixes = []string{"gen_ai.prompt.variable.", "enduser.", "user."}
