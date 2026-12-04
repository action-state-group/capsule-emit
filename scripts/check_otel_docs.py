#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check that every code block on the OpenTelemetry options page is a quote.

docs/otel/README.md shows no example code of its own: each fenced code block
is a contiguous range of lines from a file in a public action-state-group
repository, at a full commit SHA, and the first non-blank line after the
block links that range:

    https://github.com/action-state-group/<repo>/blob/<40-hex sha>/<path>#L<a>-L<b>

This check reads each linked file at that commit (``git show <sha>:<path>``
after fetching the commit) and fails when a block differs from its lines by
even one character, when a block has no such link, when the page links
capsule-examples at a branch or at more than one commit (the quickstarts are
pinned once, so the page moves to a new commit in one edit), when an option's
section quotes another option's quickstart or none, or when the page has an
indented code block (four spaces), which this check does not read.

    python scripts/check_otel_docs.py [PAGE] [--source REPO=DIR ...]

``--source`` reads REPO from a local git repository instead of fetching it
from GitHub; the commit must be in that repository.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

ORG_URL = "https://github.com/action-state-group/"
PINNED_REPO = "capsule-examples"
DEFAULT_PAGE = Path(__file__).resolve().parent.parent / "docs" / "otel" / "README.md"

FENCE = re.compile(r"^(?P<indent> {0,3})(?P<fence>`{3,}|~{3,})")
SOURCE_LINK = re.compile(
    r"https://github\.com/action-state-group/(?P<repo>[A-Za-z0-9_.-]+)/blob/"
    r"(?P<sha>[0-9a-f]{40})/(?P<path>[^\s)#]+)#L(?P<start>\d+)(?:-L(?P<end>\d+))?"
)
#: Each option's section heading, and the capsule-examples directory its code
#: blocks must come from. Every option section must quote its own quickstart.
OPTION_SECTIONS = {
    "### Option N:": "otel/N-native/",
    "### Option 1:": "otel/1-span-exporter/",
    "### Option 2:": "otel/2-otlp-backfill/",
    "### Option 3:": "otel/3-export-digest/",
    "### Option 4:": "otel/4-collector/",
    "### Option 5:": "otel/5-agentgateway-join/",
}
REPO_REF = re.compile(
    r"https://github\.com/action-state-group/"
    + re.escape(PINNED_REPO)
    + r"/(?:blob|tree|raw)/(?P<ref>[^/\s)#]+)"
)


class Block(NamedTuple):
    line: int  # 1-based line of the opening fence
    lines: list[str]
    source: str | None  # the line after the block that should hold the link
    heading: str | None  # the nearest heading above the block


class Quote(NamedTuple):
    repo: str
    sha: str
    path: str
    start: int
    end: int


def parse_blocks(text: str) -> list[Block]:
    """Fenced code blocks (CommonMark backtick and tilde fences) with their
    content and the first non-blank line after the closing fence."""
    lines = text.split("\n")
    blocks: list[Block] = []
    heading: str | None = None
    i = 0
    while i < len(lines):
        opening = FENCE.match(lines[i])
        if not opening:
            if lines[i].startswith("#"):
                heading = lines[i].strip()
            i += 1
            continue
        fence = opening.group("fence")
        start = i
        i += 1
        content: list[str] = []
        closed = False
        while i < len(lines):
            closing = FENCE.match(lines[i])
            if (
                closing
                and closing.group("fence")[0] == fence[0]
                and len(closing.group("fence")) >= len(fence)
                and lines[i].strip() == closing.group("fence")
            ):
                closed = True
                i += 1
                break
            content.append(lines[i])
            i += 1
        if not closed:
            blocks.append(Block(start + 1, content, None, heading))
            break
        j = i
        while j < len(lines) and not lines[j].strip():
            j += 1
        source = lines[j] if j < len(lines) and not FENCE.match(lines[j]) else None
        blocks.append(Block(start + 1, content, source, heading))
    return blocks


def indented_code_lines(text: str) -> list[int]:
    """Lines that start an indented code block: four or more spaces, or a tab,
    after a blank line, outside a fenced block. List continuations on this
    page indent by two spaces, so any such line is a code block."""
    found: list[int] = []
    fence: str | None = None
    previous_blank = True
    for n, line in enumerate(text.split("\n"), 1):
        match = FENCE.match(line)
        if fence is None and match:
            fence = match.group("fence")
        elif (
            fence is not None
            and match
            and match.group("fence")[0] == fence[0]
            and len(match.group("fence")) >= len(fence)
            and line.strip() == match.group("fence")
        ):
            fence = None
        elif (
            fence is None
            and previous_blank
            and line.strip()
            and (line.startswith("    ") or line.startswith("\t"))
        ):
            found.append(n)
        previous_blank = not line.strip()
    return found


class Sources:
    """Reads files at commits, from local repositories or fetched ones."""

    def __init__(self, local: dict[str, Path]) -> None:
        self.local = local
        self.fetched: dict[tuple[str, str], Path] = {}
        self.tmp: tempfile.TemporaryDirectory | None = None

    def _repo(self, repo: str, sha: str) -> Path:
        if repo in self.local:
            return self.local[repo]
        key = (repo, sha)
        if key not in self.fetched:
            if self.tmp is None:
                self.tmp = tempfile.TemporaryDirectory(prefix="check-otel-docs-")
            where = Path(self.tmp.name) / f"{repo}-{sha}"
            subprocess.run(["git", "init", "--quiet", str(where)], check=True)
            subprocess.run(
                ["git", "-C", str(where), "fetch", "--quiet", "--depth", "1", ORG_URL + repo, sha],
                check=True,
            )
            self.fetched[key] = where
        return self.fetched[key]

    def read(self, repo: str, sha: str, path: str) -> str:
        where = self._repo(repo, sha)
        done = subprocess.run(
            ["git", "-C", str(where), "show", f"{sha}:{path}"],
            capture_output=True,
            check=False,
        )
        if done.returncode != 0:
            raise LookupError(done.stderr.decode("utf-8", "replace").strip() or f"{path} not found at {sha}")
        return done.stdout.decode("utf-8")

    def close(self) -> None:
        if self.tmp is not None:
            self.tmp.cleanup()


def check_page(text: str, sources: Sources, options: dict[str, str] | None = None) -> list[str]:
    """Every problem with the page, as messages; empty when it passes.
    *options* maps an option heading to its quickstart directory
    (default: :data:`OPTION_SECTIONS`)."""
    options = OPTION_SECTIONS if options is None else options
    problems: list[str] = []

    refs = sorted({m.group("ref") for m in REPO_REF.finditer(text)})
    for ref in refs:
        if not re.fullmatch(r"[0-9a-f]{40}", ref):
            problems.append(f"{PINNED_REPO} is linked at {ref!r}, not at a full commit SHA")
    shas = [ref for ref in refs if re.fullmatch(r"[0-9a-f]{40}", ref)]
    if len(shas) > 1:
        problems.append(f"{PINNED_REPO} is linked at more than one commit: {', '.join(shas)}")

    for n in indented_code_lines(text):
        problems.append(f"line {n}: an indented code block; use a fenced block with a source link")

    blocks = parse_blocks(text)
    if not blocks:
        problems.append("the page has no code blocks")
    quoted_by_section: dict[str, int] = {}
    for block in blocks:
        where = f"code block at line {block.line}"
        if block.source is None:
            problems.append(f"{where}: no source link after the block (or the block is not closed)")
            continue
        found = SOURCE_LINK.search(block.source)
        if not found:
            problems.append(
                f"{where}: the first line after the block does not link a line range at a full commit SHA: "
                f"{block.source.strip()!r}"
            )
            continue
        start = int(found.group("start"))
        end = int(found.group("end") or start)
        quote = Quote(found.group("repo"), found.group("sha"), found.group("path"), start, end)
        label = f"{quote.repo}/{quote.path}#L{start}-L{end} at {quote.sha[:12]}"
        section = next((h for h in options if block.heading and block.heading.startswith(h)), None)
        if section is not None:
            directory = options[section]
            if quote.repo != PINNED_REPO or not quote.path.startswith(directory):
                problems.append(
                    f"{where}: under {block.heading!r} it quotes {label}, not {PINNED_REPO}/{directory}"
                )
            else:
                quoted_by_section[section] = quoted_by_section.get(section, 0) + 1
        if end < start:
            problems.append(f"{where}: {label}: the range ends before it starts")
            continue
        try:
            source_lines = sources.read(quote.repo, quote.sha, quote.path).split("\n")
        except (LookupError, subprocess.CalledProcessError) as exc:
            problems.append(f"{where}: {label}: cannot read the source: {exc}")
            continue
        if source_lines and source_lines[-1] == "":
            source_lines.pop()  # the file's final newline ends its last line
        if end > len(source_lines):
            problems.append(f"{where}: {label}: the file has only {len(source_lines)} lines")
            continue
        want = source_lines[start - 1 : end]
        if block.lines != want:
            problems.append(f"{where}: differs from {label}{first_difference(block.lines, want)}")
    for section, directory in options.items():
        if not quoted_by_section.get(section):
            problems.append(f"no code block under a {section!r} heading quotes {PINNED_REPO}/{directory}")
    return problems


def first_difference(got: list[str], want: list[str]) -> str:
    for n, (a, b) in enumerate(zip(got, want), 1):
        if a != b:
            return f"; line {n} of the block is {a!r}, the source has {b!r}"
    return f"; the block has {len(got)} lines, the range {len(want)}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("page", nargs="?", type=Path, default=DEFAULT_PAGE)
    parser.add_argument(
        "--source",
        action="append",
        default=[],
        metavar="REPO=DIR",
        help="read REPO from the local git repository DIR instead of fetching it",
    )
    args = parser.parse_args(argv)
    local: dict[str, Path] = {}
    for item in args.source:
        repo, sep, directory = item.partition("=")
        if not sep or not repo or not directory:
            parser.error(f"--source takes REPO=DIR, got {item!r}")
        local[repo] = Path(directory)

    sources = Sources(local)
    try:
        problems = check_page(args.page.read_text(encoding="utf-8"), sources)
    finally:
        sources.close()
    if problems:
        for problem in problems:
            print(f"{args.page}: {problem}", file=sys.stderr)
        return 1
    print(f"{args.page}: every code block matches its pinned source")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
