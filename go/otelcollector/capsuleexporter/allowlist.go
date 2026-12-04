// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import "strings"

// Tier is an attribute's data-admission tier in the
// `org.agentactioncapsule.otel` block (draft-palanisamy-scitt-aac-otel-00,
// "Resource attributes" and "GenAI semantic conventions"; the tier names are
// the AAC "Data-Admission Tiers"). The tables are default-deny: a key absent
// from them never leaves the process.
type Tier string

const (
	// ClearSafe values may leave the process as they are.
	ClearSafe Tier = "clear_safe"
	// ClearSafeConditional values are clear only for keys the deployment
	// admits by name (Config.AdmitConditional) after checking the row's
	// condition, which this package cannot check; omitted otherwise.
	ClearSafeConditional Tier = "clear_safe_conditional"
	// DigestOnly values leave only as SHA-256 of the string value.
	DigestOnly Tier = "digest_only"
)

// DefaultSemconvSource is the GenAI semantic-conventions commit the tables
// were transcribed against, carried in the block's semconv.source.
const DefaultSemconvSource = "open-telemetry/semantic-conventions-genai@8c1b98a"

// ResourceAttributes is the resource allow-list. The draft also lists
// service.instance.id, host.name, host.id and container.id as "digest-only at
// most and SHOULD be omitted"; they are omitted.
var ResourceAttributes = map[string]Tier{
	"service.name":                ClearSafe,
	"service.version":             ClearSafe,
	"service.namespace":           ClearSafe,
	"deployment.environment.name": ClearSafe,
	"telemetry.sdk.name":          ClearSafe,
	"telemetry.sdk.version":       ClearSafe,
}

// SemconvAttributes is the span-attribute allow-list. Rows the draft marks
// out of scope or never-enters are absent, so default-deny drops them.
var SemconvAttributes = map[string]Tier{
	"gen_ai.provider.name":                     ClearSafe,
	"gen_ai.request.model":                     ClearSafe,
	"gen_ai.response.model":                    ClearSafe,
	"gen_ai.operation.name":                    ClearSafe,
	"gen_ai.agent.id":                          ClearSafe,
	"gen_ai.agent.name":                        ClearSafe,
	"gen_ai.agent.version":                     ClearSafe,
	"gen_ai.tool.name":                         ClearSafe,
	"gen_ai.tool.type":                         ClearSafe,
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
	"gen_ai.workflow.name":                     ClearSafeConditional,
	"gen_ai.tool.call.id":                      ClearSafeConditional,
	"gen_ai.data_source.id":                    ClearSafeConditional,
	"gen_ai.memory.store.id":                   ClearSafeConditional,
	"gen_ai.prompt.name":                       ClearSafeConditional,
	"gen_ai.prompt.version":                    ClearSafeConditional,
	"gen_ai.response.id":                       DigestOnly,
	"gen_ai.request.previous_response.id":      DigestOnly,
}

// NeverEnters lists the draft's never-enters keys. Production code never
// reads it: absence from SemconvAttributes already denies them. Tests plant
// these keys to prove nothing leaks.
var NeverEnters = []string{
	"gen_ai.input.messages", "gen_ai.output.messages", "gen_ai.system_instructions",
	"gen_ai.tool.call.arguments", "gen_ai.tool.call.result", "gen_ai.tool.definitions",
	"gen_ai.memory.records", "gen_ai.memory.query.text", "gen_ai.retrieval.query.text",
	"gen_ai.retrieval.documents", "gen_ai.conversation.id", "mcp.session.id", "session_id",
}

// NeverEntersPrefixes are the never-enters rows with arbitrary suffixes.
var NeverEntersPrefixes = []string{"gen_ai.prompt.variable.", "enduser.", "user."}

// IsNeverEnters reports whether key is a never-enters row.
func IsNeverEnters(key string) bool {
	for _, name := range NeverEnters {
		if key == name {
			return true
		}
	}
	for _, prefix := range NeverEntersPrefixes {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}
