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

#: db.operation.name values, compared upper-cased after trimming TRIM_CHARACTERS;
#: a value with any non-ASCII character is unrecognized.
WRITE_DB_OPERATIONS = frozenset({"DELETE", "INSERT", "MERGE", "UPDATE"})
READ_DB_OPERATIONS = frozenset({"SELECT"})

#: messaging.operation.type values, compared lower-cased after trimming
#: TRIM_CHARACTERS; a value with any non-ASCII character is unrecognized.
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

#: The ASCII whitespace trimmed from DB and messaging values.
TRIM_CHARACTERS = "\x09\x0a\x0b\x0c\x0d "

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
