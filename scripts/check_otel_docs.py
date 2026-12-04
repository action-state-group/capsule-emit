#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check that every code block on the OpenTelemetry options page is a quote.

docs/otel/README.md shows no example code of its own: each fenced code block
is a contiguous range of lines from a file in a public action-state-group
repository, at a full commit SHA, and the first non-blank line after the
block is exactly a link to that range:

    From [<text>](https://github.com/action-state-group/<repo>/blob/<sha>/<path>#L<a>-L<b>).

This check reads each linked file at that commit (``git show <sha>:<path>``
after fetching the commit) and fails when:

- a block differs from its lines by even one character, or has no such link;
- a code fence is anywhere but the start of a line (inside a list item, a
  block quote or indented), or the page has an indented code block: the page
  keeps to the one block form this check reads;
- the page links capsule-examples at a branch, or at more than one commit
  (the quickstarts are pinned once, so the page moves to a new commit in one
  edit);
- a block under an option's heading (down to the next heading of the same or
  a higher level) quotes another option's quickstart, or an option quotes
  none of its own.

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

#: The one fence form the page uses: at the start of the line.
FENCE = re.compile(r"^(?P<fence>`{3,}|~{3,})")
#: A fence anywhere else: after indentation, block-quote markers or a list marker.
OTHER_FENCE = re.compile(r"^(?:[ \t]|>|[-*+][ \t]|\d+[.)][ \t])+[ \t>]*(?:`{3,}|~{3,})")
HEADING = re.compile(r"^(?P<level>#{1,6})[ \t]")
SOURCE_LINE = re.compile(
    r"^From \[[^\]\n]+\]\(https://github\.com/action-state-group/(?P<repo>[A-Za-z0-9_.-]+)/blob/"
    r"(?P<sha>[0-9a-f]{40})/(?P<path>[^\s()#]+)#L(?P<start>\d+)-L(?P<end>\d+)\)\.$"
)
REPO_REF = re.compile(
    r"https://github\.com/action-state-group/"
    + re.escape(PINNED_REPO)
    + r"/(?:blob|tree|raw)/(?P<ref>[^/\s)#]+)"
)
#: Each option's heading (level 3), and the capsule-examples directory its
#: code blocks must come from. Every option must quote its own quickstart.
OPTION_SECTIONS = {
    "### Option N:": "otel/N-native/",
    "### Option 1:": "otel/1-span-exporter/",
    "### Option 2:": "otel/2-otlp-backfill/",
    "### Option 3:": "otel/3-export-digest/",
    "### Option 4:": "otel/4-collector/",
    "### Option 5:": "otel/5-agentgateway-join/",
}


class Block(NamedTuple):
    line: int  # 1-based line of the opening fence
    lines: list[str]
    source: str | None  # the first non-blank line after the block
    option: str | None  # the option heading the block sits under, if any


class Page(NamedTuple):
    blocks: list[Block]
    problems: list[str]


def parse_page(text: str, options: dict[str, str]) -> Page:
    """The page's fenced code blocks, and every line that would render as
    code in a form this check does not read."""
    lines = text.split("\n")
    blocks: list[Block] = []
    problems: list[str] = []
    option: str | None = None
    option_level = 0
    previous_blank = True
    i = 0
    while i < len(lines):
        line = lines[i]
        heading = HEADING.match(line)
        if heading:
            level = len(heading.group("level"))
            if option is not None and level <= option_level:
                option = None
            match = next((h for h in options if line.startswith(h)), None)
            if match is not None:
                option, option_level = match, level
        if OTHER_FENCE.match(line):
            problems.append(
                f"line {i + 1}: a code fence inside a list, a quote or indented; start it at the line start"
            )
        elif previous_blank and line.strip() and (line.startswith("    ") or line.startswith("\t")):
            problems.append(f"line {i + 1}: an indented code block; use a fenced block with a source link")
        opening = FENCE.match(line)
        if not opening:
            previous_blank = not line.strip()
            i += 1
            continue
        fence = opening.group("fence")
        start = i
        i += 1
        content: list[str] = []
        closed = False
        while i < len(lines):
            # A closing fence, as CommonMark reads one: up to three spaces of
            # indentation, then only fence characters, at least as many.
            bare = lines[i].strip(" \t")
            indent = len(lines[i]) - len(lines[i].lstrip(" "))
            if indent <= 3 and bare and bare == fence[0] * len(bare) and len(bare) >= len(fence):
                closed = True
                i += 1
                break
            content.append(lines[i])
            i += 1
        if not closed:
            blocks.append(Block(start + 1, content, None, option))
            break
        j = i
        while j < len(lines) and not lines[j].strip():
            j += 1
        source = lines[j] if j < len(lines) else None
        blocks.append(Block(start + 1, content, source, option))
        previous_blank = False
    return Page(blocks, problems)


class Sources:
    """Reads files at commits, from local repositories or fetched ones. Each
    repository and commit is fetched once per run, a failure included."""

    def __init__(self, local: dict[str, Path], base_url: str = ORG_URL) -> None:
        self.local = local
        self.base_url = base_url
        self.fetched: dict[tuple[str, str], Path | str] = {}
        self.tmp: tempfile.TemporaryDirectory | None = None

    def _repo(self, repo: str, sha: str) -> Path:
        if repo in self.local:
            return self.local[repo]
        key = (repo, sha)
        if key not in self.fetched:
            if self.tmp is None:
                self.tmp = tempfile.TemporaryDirectory(prefix="check-otel-docs-")
            where = Path(self.tmp.name) / f"{repo}-{sha}"
            subprocess.run(["git", "init", "--quiet", str(where)], check=True, capture_output=True)
            done = subprocess.run(
                ["git", "-C", str(where), "fetch", "--quiet", "--depth", "1", self.base_url + repo, sha],
                capture_output=True,
                check=False,
            )
            if done.returncode != 0:
                error = done.stderr.decode("utf-8", "replace").strip()
                self.fetched[key] = f"cannot fetch {repo} at {sha}: {error or 'git fetch failed'}"
            else:
                self.fetched[key] = where
        got = self.fetched[key]
        if isinstance(got, str):
            raise LookupError(got)
        return got

    def read(self, repo: str, sha: str, path: str) -> str:
        where = self._repo(repo, sha)
        done = subprocess.run(
            ["git", "-C", str(where), "show", f"{sha}:{path}"], capture_output=True, check=False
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

    page = parse_page(text, options)
    problems.extend(page.problems)
    if not page.blocks:
        problems.append("the page has no code blocks")
    quoted: set[str] = set()
    for block in page.blocks:
        where = f"code block at line {block.line}"
        if block.source is None:
            problems.append(f"{where}: no source link after the block (or the block is not closed)")
            continue
        found = SOURCE_LINE.match(block.source)
        if not found:
            problems.append(
                f"{where}: the first line after the block is not 'From [...](<pinned line range>).': "
                f"{block.source.strip()!r}"
            )
            continue
        repo, sha, path = found.group("repo"), found.group("sha"), found.group("path")
        start, end = int(found.group("start")), int(found.group("end"))
        label = f"{repo}/{path}#L{start}-L{end} at {sha[:12]}"
        if not 1 <= start <= end:
            problems.append(f"{where}: {label}: not a line range")
            continue
        if block.option is not None:
            directory = options[block.option]
            if repo != PINNED_REPO or not path.startswith(directory):
                problems.append(
                    f"{where}: under {block.option!r} it quotes {label}, not {PINNED_REPO}/{directory}"
                )
                continue
        try:
            source_lines = sources.read(repo, sha, path).split("\n")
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
        elif block.option is not None:
            quoted.add(block.option)
    for option, directory in options.items():
        if option not in quoted:
            problems.append(f"no code block under a {option!r} heading quotes {PINNED_REPO}/{directory}")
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
