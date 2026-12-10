#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Whether this pull request is a Dependabot manifest bump, which gets no secrets.

Usage: python bot_manifest_pr.py PATH_REGEX...

Exit 0 only when every one of these holds; anything else, including any error, exits 1
(or 2), so the term-list checks then behave as for any other pull request:
  - the pull request's author and the run's actor are both dependabot[bot], and its head
    is a branch of this repository;
  - the diff between the event's base and head SHAs is non-empty, complete (the compare
    API lists at most 300 files) and every path in it, both names of a rename included,
    fully matches one of the PATH_REGEX arguments (the manifests and lockfiles the
    repository's dependabot.yml updates).

Environment: PR_AUTHOR, ACTOR, HEAD_REPO, GITHUB_REPOSITORY, BASE_SHA, HEAD_SHA, GH_TOKEN.
Run it from the base commit's checkout only.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

BOT = "dependabot[bot]"
#: The compare API returns no more than this many files, with no sign of the cut.
COMPARE_FILE_LIMIT = 300
SHA = re.compile(r"[0-9a-f]{40}")


def allowed_diff(compare: object, patterns: list[re.Pattern[str]]) -> bool:
    """Whether `compare`, a compare API response, changes only allowed paths."""
    files = compare.get("files") if isinstance(compare, dict) else None
    if not isinstance(files, list) or not 0 < len(files) < COMPARE_FILE_LIMIT:
        return False
    for entry in files:
        if not isinstance(entry, dict):
            return False
        names = [entry.get("filename")]
        if entry.get("status") == "renamed" or "previous_filename" in entry:
            names.append(entry.get("previous_filename"))
        for name in names:
            if not isinstance(name, str) or not any(p.fullmatch(name) for p in patterns):
                return False
    return True


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    env = os.environ.get
    repo = env("GITHUB_REPOSITORY", "")
    base, head = env("BASE_SHA", ""), env("HEAD_SHA", "")
    if not (argv and repo and env("PR_AUTHOR") == BOT and env("ACTOR") == BOT and env("HEAD_REPO") == repo):
        return 1
    if not (SHA.fullmatch(base) and SHA.fullmatch(head)):
        return 1
    try:
        patterns = [re.compile(p) for p in argv]
        out = subprocess.run(
            ["gh", "api", f"repos/{repo}/compare/{base}...{head}"],
            capture_output=True, text=True, check=True, timeout=60,
        ).stdout
        compare = json.loads(out)
    except (OSError, subprocess.SubprocessError, ValueError, re.error) as exc:
        print(f"bot_manifest_pr: cannot read the diff: {exc}", file=sys.stderr)
        return 1
    if not allowed_diff(compare, patterns):
        print("bot_manifest_pr: the diff is not only manifests and lockfiles.")
        return 1
    print("bot_manifest_pr: a Dependabot manifest bump; private term matching is skipped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
