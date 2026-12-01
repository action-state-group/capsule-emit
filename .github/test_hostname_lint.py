#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for hostname_lint.py's file listing: every tracked file is scanned, whatever its name.

Each case commits one file into a throwaway `git init` tree, never this repository's content.
git quotes a name holding a non-ASCII character, a newline or a double quote unless the listing
uses `git ls-files -z`; the quoted string names no file, so such a file was skipped silently.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

LINT = Path(__file__).with_name("hostname_lint.py")

# Built from parts so this file holds no stale reference for the lint to find in this repository.
STALE = "verify." + "actionstate" + ".ai"

NAMES = {
    "plain": "notes.md",
    "non-ascii": "café.md",
    "space": "two words.md",
    "newline": "line\nbreak.md",
    "double-quote": 'say "hi".md',
}


def _repo_with(tmp_path: Path, name: str, text: str) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    git = ["git", "-c", "user.email=test@example.invalid", "-c", "user.name=test"]
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    (repo / name).write_text(text)
    subprocess.run(["git", "add", "--", name], cwd=repo, check=True)
    subprocess.run([*git, "commit", "-q", "-m", "test"], cwd=repo, check=True)
    return repo


def _lint(repo: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(LINT), str(repo)], capture_output=True, text=True
    )


@pytest.mark.parametrize("name", NAMES.values(), ids=list(NAMES))
def test_stale_reference_found_whatever_the_name(tmp_path: Path, name: str) -> None:
    repo = _repo_with(tmp_path, name, f"see https://{STALE}/x\n")
    result = _lint(repo)
    assert result.returncode == 1, result.stdout + result.stderr
    assert f"{name}:1: see https://{STALE}/x" in result.stdout


@pytest.mark.parametrize("name", NAMES.values(), ids=list(NAMES))
def test_clean_file_passes_whatever_the_name(tmp_path: Path, name: str) -> None:
    repo = _repo_with(tmp_path, name, "see https://verify.agentactioncapsule.org/x\n")
    result = _lint(repo)
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout == "hostname-lint: clean.\n"
