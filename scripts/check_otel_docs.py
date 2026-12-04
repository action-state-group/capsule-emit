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
  block quote or indented), or the page has an indented code block, raw HTML
  or a heading inside a list or quote: the page keeps to the forms this
  check reads;
- the page links capsule-examples at a branch, or at more than one commit
  (the quickstarts are pinned once, so the page moves to a new commit in one
  edit);
- a block under an option's heading (down to the next heading of the same or
  a higher level) quotes another option's quickstart, or an option quotes
  none of its own.

The page is read as CommonMark renders it (markdown-it-py), so what counts as
a block, where it ends and which link follows it are the renderer's answers.

    python scripts/check_otel_docs.py [PAGE] [--source REPO=DIR ...]

``--source`` reads REPO from a local git repository instead of fetching it
from GitHub; the commit must be in that repository. Needs markdown-it-py
(``pip install markdown-it-py==3.0.0``).
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

from markdown_it import MarkdownIt
from markdown_it.token import Token

ORG_URL = "https://github.com/action-state-group/"
PINNED_REPO = "capsule-examples"
DEFAULT_PAGE = Path(__file__).resolve().parent.parent / "docs" / "otel" / "README.md"

#: The link after a block: the whole href of the paragraph's one link.
SOURCE_URL = re.compile(
    r"https://github\.com/action-state-group/(?P<repo>[A-Za-z0-9_.-]+)/blob/"
    r"(?P<sha>[0-9a-f]{40})/(?P<path>[^\s()#]+)#L(?P<start>\d+)-L(?P<end>\d+)"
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
    source: str | None  # the href of the source link after the block, if there is one
    source_text: str  # what follows the block, for messages
    option: str | None  # the option heading the block sits under, if any


class Page(NamedTuple):
    blocks: list[Block]
    problems: list[str]


def _source_link(tokens: list[Token], i: int) -> tuple[str | None, str]:
    """The href of the paragraph at *tokens[i]* when it is exactly
    ``From [label](href).``, else None; and the paragraph's text."""
    if i + 2 >= len(tokens) or tokens[i].type != "paragraph_open" or tokens[i].level != 0:
        return None, tokens[i].content if i < len(tokens) else "(end of page)"
    inline = tokens[i + 1]
    children = inline.children or []
    text = inline.content
    if (
        len(children) >= 4
        and children[0].type == "text"
        and children[0].content == "From "
        and children[1].type == "link_open"
        and children[-2].type == "link_close"
        and children[-1].type == "text"
        and children[-1].content == "."
        and sum(1 for c in children if c.type == "link_open") == 1
    ):
        return str(children[1].attrs.get("href", "")), text
    return None, text


def parse_page(text: str, options: dict[str, str]) -> Page:
    """The page's fenced code blocks, read as CommonMark renders them, and
    every code block in a form this check does not read: an indented code
    block, or a fence inside a list item or a block quote."""
    tokens = MarkdownIt("commonmark").enable("table").parse(text)
    blocks: list[Block] = []
    problems: list[str] = []
    option: str | None = None
    option_level = 0
    for i, token in enumerate(tokens):
        line = (token.map[0] + 1) if token.map else 0
        if token.type == "html_block" or any(c.type == "html_inline" for c in token.children or []):
            problems.append(
                f"line {line}: raw HTML; the page is Markdown only, so every code block is checked"
            )
        elif token.type == "heading_open" and token.level != 0:
            problems.append(f"line {line}: a heading inside a list or a quote")
        elif token.type == "heading_open":
            level = int(token.tag[1])
            if option is not None and level <= option_level:
                option = None
            title = "#" * level + " " + tokens[i + 1].content
            match = next((h for h in options if title.startswith(h)), None)
            if match is not None:
                option, option_level = match, level
        elif token.type == "code_block":
            problems.append(f"line {line}: an indented code block; use a fenced block with a source link")
        elif token.type == "fence" and token.level != 0:
            problems.append(f"line {line}: a code fence inside a list or a quote; start it at the line start")
        elif token.type == "fence":
            if token.map is None or not text.split("\n")[token.map[0]].startswith(token.markup):
                problems.append(f"line {line}: an indented code fence; start it at the line start")
                continue
            href, after = _source_link(tokens, i + 1)
            lines = token.content.split("\n")
            if lines and lines[-1] == "":
                lines.pop()
            blocks.append(Block(line, lines, href, after, option))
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
        found = SOURCE_URL.fullmatch(block.source or "")
        if not found:
            problems.append(
                f"{where}: the paragraph after the block is not 'From [...](<pinned line range>).': "
                f"{block.source_text.strip()!r}"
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
