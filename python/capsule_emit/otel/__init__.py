# SPDX-License-Identifier: Apache-2.0
"""OTel processor v0 -- digest-only export of the ``org.agentactioncapsule.otel``
correlation block (draft-palanisamy-scitt-aac-otel-00) plus taxonomy-driven
observation/effect classification of spans. See ``capsule_emit.otel.processor``
for the module docstring covering the design (a Python SpanExporter, a port
of the Go Collector component; why the exporter never stamps the span it
exports) and
``docs/extensions/otel-correlation.md`` for the user-facing writeup.
"""
from __future__ import annotations

from .allowlist import DEFAULT_SEMCONV_SOURCE, RESOURCE_ATTRS, SEMCONV_ATTRS, Tier
from .backfill import BackfillReport, seal_otlp_file
from .block import OTEL_BLOCK_KEY, OUTCOME_CONTEXT_KEY, build_otel_block, build_outcome_context_block
from .processor import (
    ACTION_VERB_ATTRIBUTE,
    DECISION_ATTRIBUTE,
    PROFILE_DECISIONS,
    RECEIPT_DIGEST_ATTRIBUTE,
    REVERSE_JOIN_ATTRIBUTE,
    CapsuleOTelSpanExporter,
    SpanFacts,
    active_span_otel_block,
    process_span_facts,
    stamp_capsule_reference,
    stamp_reverse_join,
)
from .signal import GENAI_INFERENCE_OPERATIONS, classify_span_signal_1

__all__ = [
    "DEFAULT_SEMCONV_SOURCE",
    "RESOURCE_ATTRS",
    "SEMCONV_ATTRS",
    "Tier",
    "OTEL_BLOCK_KEY",
    "OUTCOME_CONTEXT_KEY",
    "build_otel_block",
    "build_outcome_context_block",
    "ACTION_VERB_ATTRIBUTE",
    "DECISION_ATTRIBUTE",
    "PROFILE_DECISIONS",
    "RECEIPT_DIGEST_ATTRIBUTE",
    "REVERSE_JOIN_ATTRIBUTE",
    "CapsuleOTelSpanExporter",
    "SpanFacts",
    "active_span_otel_block",
    "process_span_facts",
    "stamp_capsule_reference",
    "stamp_reverse_join",
    "GENAI_INFERENCE_OPERATIONS",
    "classify_span_signal_1",
    "BackfillReport",
    "seal_otlp_file",
]
