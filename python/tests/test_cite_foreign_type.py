# SPDX-License-Identifier: Apache-2.0
"""A reference is identified by ``{type, digest_alg, digest}``, so only an
``agent-action-capsule`` entry stands for the citation ``confirms=`` adds
(capsule-evidence#794)."""
from __future__ import annotations

from agent_action_capsule.contracts import ReferenceEntry

from capsule_emit.core import _cite_foreign

TARGET = "a" * 64


def _entry(type_, purpose="acted_on"):
    return ReferenceEntry(type=type_, digest_alg="SHA-256", digest=TARGET, citation_purpose=purpose)


def test_an_entry_of_another_type_does_not_suppress_the_citation():
    other = _entry("capsule")
    assert _cite_foreign(TARGET, (other,)) == (other, _entry("agent-action-capsule", "responds_to"))


def test_an_agent_action_capsule_entry_already_cites_the_target():
    mine = _entry("agent-action-capsule")
    assert _cite_foreign(TARGET, (mine,)) == (mine,)
