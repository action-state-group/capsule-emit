# SPDX-License-Identifier: Apache-2.0
"""The `org.agentactioncapsule.otel` allow-list — draft-palanisamy-scitt-aac-otel-00.

Every table here is transcribed field-for-field from the draft's "The
`org.agentactioncapsule.otel` Block", "Resource attributes", and "GenAI
semantic conventions" sections. **Allow-list, default-deny**: a key absent from a
table below never leaves this process, full stop — see
:func:`capsule_emit.otel.block.build_otel_block`, which looks up every
incoming attribute in these tables and drops anything not found, no
exceptions.

Four tiers, transcribed from the draft's own vocabulary (not this
extension's invention — see `I-D.mih-scitt-agent-action-capsule`,
"Data-Admission Tiers"):

- ``CLEAR_SAFE`` — the value MAY leave the process as-is.
- ``CLEAR_SAFE_CONDITIONAL`` — clear, but only for keys the caller admits by
  name after checking the row's condition; omitted otherwise.
- ``DIGEST_ONLY`` — only ``SHA-256(value)`` may leave; the raw value never
  does.
- ``NEVER_ENTERS`` — the key is named here ONLY so the leak-mutant test
  (``tests/test_otel_processor.py``) has a real, spec-cited row to plant a
  broken allow-list entry for. A ``NEVER_ENTERS`` row is never read as
  permission to emit anything — :func:`capsule_emit.otel.block.build_otel_block`
  only ever emits a ``CLEAR_SAFE`` or ``DIGEST_ONLY`` key.

**v0's own conservative choice, on top of the draft.** The draft leaves
``trace_id``/``span_id``/``parent_span_id``/``span_name`` as clear-safe
*conditional on a producer privacy assessment* it cannot verify mechanically
(are the systems these IDs index into free of end-user data?). This module
does not attempt that assessment; the block builder defaults every one of
those fields to ``DIGEST_ONLY`` and only emits them clear when the caller
passes ``clear_trace_context=True`` — an explicit, per-deployment opt-in
after doing the draft's own required assessment, never a default.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from enum import Enum
from types import MappingProxyType

from .. import _otel_table as _table

__all__ = [
    "Tier",
    "RESOURCE_ATTRS",
    "SEMCONV_ATTRS",
    "NEVER_ENTERS_SEMCONV",
    "NEVER_ENTERS_SEMCONV_PREFIXES",
    "DEFAULT_SEMCONV_SOURCE",
    "BLOCK_FIELDS",
    "TRACE_ID_RE",
    "SPAN_ID_RE",
    "TRACE_FLAGS_RE",
    "tier_for_semconv_attribute",
]


class Tier(str, Enum):
    CLEAR_SAFE = "clear_safe"
    #: "clear-safe, conditional" in the mapping profile: clear only after the
    #: producer has checked a condition this module cannot check (a fixed,
    #: never user-derived name; a non-identifying id; a deployment-constant
    #: store). Omitted unless the caller names the key in
    #: ``admit_conditional`` -- the same opt-in posture as
    #: ``clear_trace_context`` for trace/span identifiers.
    CLEAR_SAFE_CONDITIONAL = "clear_safe_conditional"
    DIGEST_ONLY = "digest_only"
    NEVER_ENTERS = "never_enters"


#: The draft's "GenAI semantic conventions" commit these tables were
#: transcribed against — carried in the block's ``semconv.source`` field per
#: the draft's own requirement ("MUST name the repository and the commit or
#: release").
DEFAULT_SEMCONV_SOURCE = _table.DEFAULT_SEMCONV_SOURCE

# The tables below come from the Go reference's table
# (:mod:`capsule_emit._otel_table`, generated from
# ``go/otelcollector/capsuleexporter/table.go``, which carries each row's
# reason); this module only gives them their Python types.

# The block builder reads only these private tables. The public names below
# are read-only views over separate copies: a caller can neither assign into
# them nor reach the builder's table through them (a mapping proxy hands its
# underlying dict to the other operand of ``|``), and rebinding a public name
# changes nothing the builder reads. ``semconv.source`` therefore always names
# the conventions commit of the table a block was actually built from.
_RESOURCE_ATTRS: dict[str, Tier] = {key: Tier(tier) for key, tier in _table.RESOURCE_ATTRIBUTES.items()}
_SEMCONV_ATTRS: dict[str, Tier] = {key: Tier(tier) for key, tier in _table.SEMCONV_ATTRIBUTES.items()}

#: Resource attributes table (draft, "Resource attributes"), read-only.
#: Deliberately narrower than the draft's own ceiling: the draft lists
#: ``service.instance.id``/``host.name``/``host.id``/``container.id`` as
#: "digest-only at most and SHOULD be omitted"; they are omitted outright.
RESOURCE_ATTRS: Mapping[str, Tier] = MappingProxyType(dict(_RESOURCE_ATTRS))

#: GenAI semantic-convention attributes table (draft, "GenAI semantic
#: conventions"), read-only. Rows the draft marks "out of scope" or leaves
#: unclassified are absent (default-deny already covers them). Conditional
#: rows are omitted unless the caller admits them by name
#: (``admit_conditional``).
SEMCONV_ATTRS: Mapping[str, Tier] = MappingProxyType(dict(_SEMCONV_ATTRS))

#: The draft's "never-enters" semconv rows as their own table — NOT consulted
#: by the allow-list lookup (absence from ``SEMCONV_ATTRS`` already denies
#: them). Exists so a test can plant one of these keys into a *copy* of
#: ``SEMCONV_ATTRS`` and prove the real block-builder leaks it (the
#: leak-mutant test). Never imported by production code paths other than
#: that test.
NEVER_ENTERS_SEMCONV: frozenset[str] = _table.NEVER_ENTERS

#: Prefix form of the draft's ``gen_ai.prompt.variable.*``/``enduser.*``/
#: ``user.*`` never-enters rows (arbitrary suffixes, not enumerable keys).
NEVER_ENTERS_SEMCONV_PREFIXES: tuple[str, ...] = _table.NEVER_ENTERS_PREFIXES

#: The field set of the block itself. Anything else under the block would
#: have to be namespaced; this module emits nothing else.
BLOCK_FIELDS: frozenset[str] = frozenset(
    {
        "trace_id",
        "span_id",
        "parent_span_id",
        "trace_flags",
        "tracestate_digest",
        "span_name",
        "resource",
        "semconv",
    }
)

TRACE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
SPAN_ID_RE = re.compile(r"^[0-9a-f]{16}$")
TRACE_FLAGS_RE = re.compile(r"^[0-9a-f]{2}$")


def tier_for_semconv_attribute(key: str, table: Mapping[str, Tier] | None = None) -> Tier | None:
    """``None`` when *key* is not in *table* — default-deny, the only path
    :func:`capsule_emit.otel.block.build_otel_block` uses to decide whether a
    semconv attribute leaves the process at all. *table* defaults to the
    builder's own table; it is a parameter so the leak-mutant test can pass
    in a deliberately broken copy without monkeypatching module state.
    """
    return (_SEMCONV_ATTRS if table is None else table).get(key)
