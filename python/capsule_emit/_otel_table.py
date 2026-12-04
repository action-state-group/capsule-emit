# SPDX-License-Identifier: Apache-2.0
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

__all__ = [
    "OPERATION_NAME_ATTRIBUTE",
    "TOOL_NAME_ATTRIBUTE",
    "HTTP_METHOD_ATTRIBUTE",
    "DB_OPERATION_ATTRIBUTE",
    "MESSAGING_OPERATION_ATTRIBUTE",
    "RPC_METHOD_ATTRIBUTE",
    "INFERENCE_OPERATIONS",
    "READ_ONLY_HTTP_METHODS",
    "WRITE_DB_OPERATIONS",
    "READ_DB_OPERATIONS",
    "WRITE_MESSAGING_OPERATIONS",
    "READ_MESSAGING_OPERATIONS",
    "MUTATING_RPC_PREFIXES",
    "QUERY_RPC_PREFIXES",
    "TRIM_CHARACTERS",
    "UPPER_CASE",
    "LOWER_CASE",
    "DEFAULT_SEMCONV_SOURCE",
    "RESOURCE_ATTRIBUTES",
    "SEMCONV_ATTRIBUTES",
    "NEVER_ENTERS",
    "NEVER_ENTERS_PREFIXES",
]

#: The span attributes the classification reads, in its rule order.
OPERATION_NAME_ATTRIBUTE = "gen_ai.operation.name"
TOOL_NAME_ATTRIBUTE = "gen_ai.tool.name"
HTTP_METHOD_ATTRIBUTE = "http.request.method"
DB_OPERATION_ATTRIBUTE = "db.operation.name"
MESSAGING_OPERATION_ATTRIBUTE = "messaging.operation.type"
RPC_METHOD_ATTRIBUTE = "rpc.method"

#: gen_ai.operation.name values of a model inference call (an observation).
INFERENCE_OPERATIONS = frozenset({"chat", "embeddings", "generate_content", "text_completion"})

#: HTTP methods that read, compared upper-cased: when the HTTP method is the
#: deciding signal, these give an observation and any other method an effect.
#: capsule_emit.connector applies them to any HTTP call, not only OTel spans.
READ_ONLY_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

#: db.operation.name values, compared after TRIM_CHARACTERS and UPPER_CASE.
WRITE_DB_OPERATIONS = frozenset({"DELETE", "INSERT", "MERGE", "UPDATE"})
READ_DB_OPERATIONS = frozenset({"SELECT"})

#: messaging.operation.type values, compared after TRIM_CHARACTERS and LOWER_CASE.
WRITE_MESSAGING_OPERATIONS = frozenset({"create", "send", "settle"})
READ_MESSAGING_OPERATIONS = frozenset({"process", "receive"})

#: rpc.method prefixes, compared case-sensitively.
MUTATING_RPC_PREFIXES = (
    "Create",
    "Update",
    "Delete",
    "Put",
    "Post",
    "Insert",
    "Remove",
    "Set",
    "Write",
    "Patch",
    "Merge",
    "Cancel",
    "Submit",
    "Register",
    "Revoke",
    "Grant",
)
QUERY_RPC_PREFIXES = (
    "Get",
    "List",
    "Describe",
    "Read",
    "Query",
    "Find",
    "Search",
    "Lookup",
    "Check",
    "Head",
    "Fetch",
    "Watch",
)

#: The characters Go's strings.TrimSpace removes (unicode.IsSpace).
TRIM_CHARACTERS = "\x09\x0a\x0b\x0c\x0d \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"

#: str.translate tables giving Go's strings.ToUpper and strings.ToLower for
#: every character whose Go mapping is an ASCII letter. Python's own
#: str.upper and str.lower differ (U+0130 lowercases to two characters).
UPPER_CASE = {
    0x0061: 0x41,  # "a" -> A
    0x0062: 0x42,  # "b" -> B
    0x0063: 0x43,  # "c" -> C
    0x0064: 0x44,  # "d" -> D
    0x0065: 0x45,  # "e" -> E
    0x0066: 0x46,  # "f" -> F
    0x0067: 0x47,  # "g" -> G
    0x0068: 0x48,  # "h" -> H
    0x0069: 0x49,  # "i" -> I
    0x006A: 0x4A,  # "j" -> J
    0x006B: 0x4B,  # "k" -> K
    0x006C: 0x4C,  # "l" -> L
    0x006D: 0x4D,  # "m" -> M
    0x006E: 0x4E,  # "n" -> N
    0x006F: 0x4F,  # "o" -> O
    0x0070: 0x50,  # "p" -> P
    0x0071: 0x51,  # "q" -> Q
    0x0072: 0x52,  # "r" -> R
    0x0073: 0x53,  # "s" -> S
    0x0074: 0x54,  # "t" -> T
    0x0075: 0x55,  # "u" -> U
    0x0076: 0x56,  # "v" -> V
    0x0077: 0x57,  # "w" -> W
    0x0078: 0x58,  # "x" -> X
    0x0079: 0x59,  # "y" -> Y
    0x007A: 0x5A,  # "z" -> Z
    0x0131: 0x49,  # "\u0131" -> I
    0x017F: 0x53,  # "\u017f" -> S
}
LOWER_CASE = {
    0x0041: 0x61,  # "A" -> a
    0x0042: 0x62,  # "B" -> b
    0x0043: 0x63,  # "C" -> c
    0x0044: 0x64,  # "D" -> d
    0x0045: 0x65,  # "E" -> e
    0x0046: 0x66,  # "F" -> f
    0x0047: 0x67,  # "G" -> g
    0x0048: 0x68,  # "H" -> h
    0x0049: 0x69,  # "I" -> i
    0x004A: 0x6A,  # "J" -> j
    0x004B: 0x6B,  # "K" -> k
    0x004C: 0x6C,  # "L" -> l
    0x004D: 0x6D,  # "M" -> m
    0x004E: 0x6E,  # "N" -> n
    0x004F: 0x6F,  # "O" -> o
    0x0050: 0x70,  # "P" -> p
    0x0051: 0x71,  # "Q" -> q
    0x0052: 0x72,  # "R" -> r
    0x0053: 0x73,  # "S" -> s
    0x0054: 0x74,  # "T" -> t
    0x0055: 0x75,  # "U" -> u
    0x0056: 0x76,  # "V" -> v
    0x0057: 0x77,  # "W" -> w
    0x0058: 0x78,  # "X" -> x
    0x0059: 0x79,  # "Y" -> y
    0x005A: 0x7A,  # "Z" -> z
    0x0130: 0x69,  # "\u0130" -> i
    0x212A: 0x6B,  # "\u212a" -> k
}

#: The GenAI semantic-conventions commit the allow-lists were transcribed against.
DEFAULT_SEMCONV_SOURCE = "open-telemetry/semantic-conventions-genai@8c1b98a"

#: Resource attribute allow-list: key to tier. Absent keys never leave the process.
RESOURCE_ATTRIBUTES = {
    "deployment.environment.name": "clear_safe",
    "service.name": "clear_safe",
    "service.namespace": "clear_safe",
    "service.version": "clear_safe",
    "telemetry.sdk.name": "clear_safe",
    "telemetry.sdk.version": "clear_safe",
}

#: Span attribute allow-list: key to tier. Absent keys never leave the process.
SEMCONV_ATTRIBUTES = {
    "gen_ai.agent.id": "clear_safe",
    "gen_ai.agent.name": "clear_safe",
    "gen_ai.agent.version": "clear_safe",
    "gen_ai.data_source.id": "clear_safe_conditional",
    "gen_ai.memory.store.id": "clear_safe_conditional",
    "gen_ai.operation.name": "clear_safe",
    "gen_ai.output.type": "clear_safe",
    "gen_ai.prompt.name": "clear_safe_conditional",
    "gen_ai.prompt.version": "clear_safe_conditional",
    "gen_ai.provider.name": "clear_safe",
    "gen_ai.request.choice.count": "clear_safe",
    "gen_ai.request.max_tokens": "clear_safe",
    "gen_ai.request.model": "clear_safe",
    "gen_ai.request.previous_response.id": "digest_only",
    "gen_ai.request.reasoning.level": "clear_safe",
    "gen_ai.request.seed": "clear_safe",
    "gen_ai.request.stop_sequences": "clear_safe",
    "gen_ai.request.temperature": "clear_safe",
    "gen_ai.request.top_k": "clear_safe",
    "gen_ai.request.top_p": "clear_safe",
    "gen_ai.response.finish_reasons": "clear_safe",
    "gen_ai.response.id": "digest_only",
    "gen_ai.response.model": "clear_safe",
    "gen_ai.response.status": "clear_safe",
    "gen_ai.tool.call.id": "clear_safe_conditional",
    "gen_ai.tool.name": "clear_safe",
    "gen_ai.tool.type": "clear_safe",
    "gen_ai.usage.cache_creation.input_tokens": "clear_safe",
    "gen_ai.usage.cache_read.input_tokens": "clear_safe",
    "gen_ai.usage.input_tokens": "clear_safe",
    "gen_ai.usage.output_tokens": "clear_safe",
    "gen_ai.usage.reasoning.output_tokens": "clear_safe",
    "gen_ai.workflow.name": "clear_safe_conditional",
}

#: The draft's never-enters keys, for leak tests; absence above already denies them.
NEVER_ENTERS = frozenset({"gen_ai.conversation.id", "gen_ai.input.messages", "gen_ai.memory.query.text", "gen_ai.memory.records", "gen_ai.output.messages", "gen_ai.retrieval.documents", "gen_ai.retrieval.query.text", "gen_ai.system_instructions", "gen_ai.tool.call.arguments", "gen_ai.tool.call.result", "gen_ai.tool.definitions", "mcp.session.id", "session_id"})
NEVER_ENTERS_PREFIXES = (
    "gen_ai.prompt.variable.",
    "enduser.",
    "user.",
)
