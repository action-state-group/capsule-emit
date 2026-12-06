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

docs/otel/agent-guide.md, the agent guide, is generated from the otel-capsules
agent skill, evidencebook-skills ``skills/otel-capsules/SKILL.md`` at the
commit ``GUIDE_SHA`` names: the skill's front matter is dropped, its relative
links are made absolute at that commit, and a header naming the source goes
on top. Nothing else changes, and nobody edits the page by hand. The check
fails when the page differs from what that commit generates.

Re-pinning: the skill's text is maintained in evidencebook-skills. After a
change to it merges there, a capsule-emit pull request sets ``GUIDE_SHA`` to
the merged commit and regenerates the page with ``--write-guide``; the
check fails until both are done together.

    python scripts/check_otel_docs.py [PAGE] [--source REPO=DIR ...]
    python scripts/check_otel_docs.py --write-guide [--source REPO=DIR ...]

With no PAGE the check reads both the options page and the agent guide; with
PAGE it checks that file as an options page only. ``--write-guide``
regenerates the agent guide. ``--source`` reads REPO from a local git
repository instead of fetching it from GitHub; the commit must be in that
repository. Needs markdown-it-py (``pip install markdown-it-py==3.0.0``).
"""

from __future__ import annotations

import argparse
import posixpath
import re
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path
from typing import NamedTuple

from markdown_it import MarkdownIt
from markdown_it.token import Token

ORG_URL = "https://github.com/action-state-group/"
PINNED_REPO = "capsule-examples"
DEFAULT_PAGE = Path(__file__).resolve().parent.parent / "docs" / "otel" / "README.md"

#: The agent guide: generated from GUIDE_PATH in GUIDE_REPO at GUIDE_SHA.
GUIDE_PAGE = DEFAULT_PAGE.parent / "agent-guide.md"
GUIDE_REPO = "evidencebook-skills"
GUIDE_PATH = "skills/otel-capsules/SKILL.md"
GUIDE_SHA = "d81f9a9fdd8ffdc733f82a44ff5bc067e2f80128"
#: A link target with a scheme (https:, mailto:) is absolute.
URL_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")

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


def _relative(href: str) -> bool:
    return bool(href) and not (href.startswith(("#", "//")) or URL_SCHEME.match(href))


#: A front matter line: a key, or an indented continuation of the one before.
FRONT_MATTER_LINE = re.compile(r"[A-Za-z0-9_-]+:.*|[ \t].*|")
#: A code span on one line (CommonMark: a backtick string, closed by one of the same length).
CODE_SPAN = re.compile(r"(?<!`)(`+)(?!`).*?(?<!`)\1(?!`)")
#: The HTML attributes that hold a link or image target.
HTML_TARGETS = {"src", "href", "srcset"}


class _AttributeNames(HTMLParser):
    """The attribute names of every tag in a piece of HTML, as HTML reads them."""

    def __init__(self, html: str) -> None:
        super().__init__(convert_charrefs=True)
        self.names: set[str] = set()
        self.feed(html)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.names.update(name.lower() for name, _ in attrs)


def _shape(tokens: list[Token], rewrite=None) -> list[tuple]:
    """What *tokens* render, flattened; with *rewrite*, each relative link or
    image target replaced by ``rewrite(target, is_image)``. Two texts whose
    shapes are equal render the same page."""
    shape: list[tuple] = []
    for token in tokens:
        if token.type == "inline":
            shape.extend(_shape(token.children or [], rewrite))
            continue
        attrs = {key: str(value) for key, value in token.attrs.items()}
        for key in ("href", "src"):
            if rewrite is not None and key in attrs and _relative(attrs[key]):
                attrs[key] = rewrite(attrs[key], token.type == "image")
        shape.append((token.type, token.tag, token.content, token.info, sorted(attrs.items())))
    return shape


def _strip_front_matter(source: str, label: str) -> str:
    """*source* after its front matter's closing line, byte for byte."""
    if source.startswith("---\r\n"):
        raise ValueError(f"{label}: front matter with CRLF line ends")
    if not source.startswith("---\n"):
        return source
    lines = source.split("\n")
    end = next((n for n in range(1, len(lines)) if lines[n] == "---"), None)
    if end is None:
        raise ValueError(f"{label}: the front matter is not closed")
    for n in range(1, end):
        if not FRONT_MATTER_LINE.fullmatch(lines[n]):
            raise ValueError(f"{label}: line {n + 1} is not front matter: {lines[n]!r}")
    return source[sum(len(line) + 1 for line in lines[: end + 1]) :]


def _rewrite_inline(text: str, relative: list[str], absolute) -> str:
    """*text* with each target in *relative* made absolute where it is an
    inline link's or image's target, outside code spans."""
    out, at = [], 0
    pieces = []
    for span in CODE_SPAN.finditer(text):
        pieces += [(text[at : span.start()], False), (span.group(), True)]
        at = span.end()
    pieces.append((text[at:], False))
    for piece, code in pieces:
        if not code:
            for href in relative:
                end = r"(?=[>\s)])"
                image, link = absolute(href, True), absolute(href, False)
                piece = re.sub(
                    r"(!\[[^\]]*\]\(\s*<?)" + re.escape(href) + end,
                    lambda m, url=image: m.group(1) + url,
                    piece,
                )
                piece = re.sub(
                    r"(\]\(\s*<?)" + re.escape(href) + end, lambda m, url=link: m.group(1) + url, piece
                )
        out.append(piece)
    return "".join(out)


def render_guide(source: str, sha: str, repo: str = GUIDE_REPO, path: str = GUIDE_PATH) -> str:
    """The agent guide page for *source*, the text of *path* in *repo* at
    *sha*: the front matter dropped, each relative inline link or image
    target made absolute at *sha* (a link to its GitHub page, an image to
    its raw file), and a header naming the source on top. Nothing else
    changes. Raises ValueError, so nothing is written, when the front matter
    is malformed, a target leaves the repository, a relative target is in a
    form this does not rewrite (a reference definition), raw HTML has a
    link or image attribute, or the
    result would render anything but those targets differently."""
    label = f"{repo}/{path} at {sha[:12]}"
    body = _strip_front_matter(source, label)
    directory = posixpath.dirname(path)

    def absolute(href: str, image: bool) -> str:
        target, hash_mark, fragment = href.partition("#")
        target, question, query = target.partition("?")
        if not target:
            resolved = path  # only a query or fragment: the source file itself
        elif target.startswith("/"):
            resolved = posixpath.normpath(target.lstrip("/") or ".")  # GitHub reads / as the repository root
        else:
            resolved = posixpath.normpath(posixpath.join(directory, target))
        if resolved == ".." or resolved.startswith("../"):
            raise ValueError(f"{label}: the link {href!r} leaves {repo}")
        base = (
            f"https://raw.githubusercontent.com/action-state-group/{repo}/{sha}/"
            if image
            else f"{ORG_URL}{repo}/blob/{sha}/"
        )
        return base + resolved + question + query + hash_mark + fragment

    parser = MarkdownIt("commonmark").enable("table")
    env: dict = {}
    tokens = parser.parse(body, env)
    references = list(env.get("references", {}).items()) + [
        (duplicate.get("label", ""), duplicate) for duplicate in env.get("duplicate_refs", [])
    ]
    for name, reference in references:
        if _relative(str(reference.get("href", ""))):
            raise ValueError(
                f"{label}: the reference [{name}] has a relative target; write it as an inline link"
            )
    for token in tokens:
        for html in [token] + list(token.children or []):
            # Raw HTML is passed through as it is, so a target in it cannot be
            # rewritten: refuse any, rather than parse HTML attributes here.
            if (
                html.type in ("html_block", "html_inline")
                and HTML_TARGETS & _AttributeNames(html.content).names
            ):
                line = token.map[0] + 1 if token.map else 0
                raise ValueError(f"{label}: line {line}: raw HTML with a link or image; write it in Markdown")
    want = _shape(tokens, absolute)
    if want != _shape(tokens):
        code: set[int] = set()
        for token in tokens:
            if token.type in ("fence", "code_block", "html_block") and token.map:
                code.update(range(*token.map))
        targets = {str(c.attrs.get(k, "")) for t in tokens for c in t.children or [] for k in ("href", "src")}
        relative = sorted((t for t in targets if _relative(t)), key=len, reverse=True)
        lines = body.split("\n")
        body = "\n".join(
            line if n in code else _rewrite_inline(line, relative, absolute) for n, line in enumerate(lines)
        )
        if _shape(parser.parse(body)) != want:
            raise ValueError(
                f"{label}: cannot make its relative link targets absolute without changing anything else"
            )

    source_url = f"{ORG_URL}{repo}/blob/{sha}/{path}"
    header = (
        f"> This page is generated from the agent skill [`{path}`]({source_url})\n"
        f"> in {repo}, at commit `{sha[:12]}`. Do not edit it here: change the\n"
        f"> skill in {repo}. Once that change merges, a capsule-emit pull request\n"
        "> sets `GUIDE_SHA` in `scripts/check_otel_docs.py` to the merged commit and\n"
        "> regenerates this page with `python scripts/check_otel_docs.py --write-guide`\n"
        "> (it needs `pip install markdown-it-py==3.0.0`).\n"
    )
    return header + "\n" + body


def check_guide(text: str, sources: Sources, sha: str | None = None) -> list[str]:
    """Every problem with the agent guide page *text*: empty when it is what
    the skill at *sha* (default: :data:`GUIDE_SHA`) generates."""
    sha = GUIDE_SHA if sha is None else sha
    label = f"{GUIDE_REPO}/{GUIDE_PATH} at {sha[:12]}"
    try:
        want = render_guide(sources.read(GUIDE_REPO, sha, GUIDE_PATH), sha)
    except (LookupError, ValueError, subprocess.CalledProcessError) as exc:
        return [f"cannot generate the agent guide from {label}: {exc}"]
    if text == want:
        return []
    got_lines, want_lines = text.split("\n"), want.split("\n")
    n = next((i for i, (a, b) in enumerate(zip(got_lines, want_lines)) if a != b), None)
    if n is None:
        where = f"the page has {len(got_lines)} lines, the generated page {len(want_lines)}"
    else:
        where = f"line {n + 1} is {got_lines[n]!r}, the generated page has {want_lines[n]!r}"
    return [f"differs from what {label} generates: {where}; regenerate it with --write-guide, never by hand"]


def first_difference(got: list[str], want: list[str]) -> str:
    for n, (a, b) in enumerate(zip(got, want), 1):
        if a != b:
            return f"; line {n} of the block is {a!r}, the source has {b!r}"
    return f"; the block has {len(got)} lines, the range {len(want)}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__.split("\n\n")[0],
        epilog=(
            f"The agent guide is generated from {GUIDE_REPO} {GUIDE_PATH} at GUIDE_SHA. "
            f"After a change to that file merges in {GUIDE_REPO}, a capsule-emit pull request "
            "sets GUIDE_SHA in this script to the merged commit and runs --write-guide."
        ),
    )
    parser.add_argument(
        "page",
        nargs="?",
        type=Path,
        help="check this file as an options page only (default: the options page and the agent guide)",
    )
    parser.add_argument(
        "--write-guide",
        action="store_true",
        help=f"regenerate {GUIDE_PAGE.name} from {GUIDE_REPO} {GUIDE_PATH} at GUIDE_SHA",
    )
    parser.add_argument(
        "--source",
        action="append",
        default=[],
        metavar="REPO=DIR",
        help="read REPO from the local git repository DIR instead of fetching it",
    )
    args = parser.parse_args(argv)
    if args.write_guide and args.page is not None:
        parser.error("--write-guide takes no PAGE")
    local: dict[str, Path] = {}
    for item in args.source:
        repo, sep, directory = item.partition("=")
        if not sep or not repo or not directory:
            parser.error(f"--source takes REPO=DIR, got {item!r}")
        local[repo] = Path(directory)

    sources = Sources(local)
    try:
        if args.write_guide:
            try:
                text = render_guide(sources.read(GUIDE_REPO, GUIDE_SHA, GUIDE_PATH), GUIDE_SHA)
            except (LookupError, ValueError) as exc:
                print(f"cannot generate {GUIDE_PAGE}: {exc}", file=sys.stderr)
                return 1
            GUIDE_PAGE.write_bytes(text.encode("utf-8"))  # bytes: no newline translation
            print(f"{GUIDE_PAGE}: generated from {GUIDE_REPO}/{GUIDE_PATH} at {GUIDE_SHA}")
            return 0
        page = DEFAULT_PAGE if args.page is None else args.page
        failed = report(
            page,
            check_page(page.read_text(encoding="utf-8"), sources),
            "every code block matches its pinned source",
        )
        if args.page is None:
            if GUIDE_PAGE.exists():
                problems = check_guide(GUIDE_PAGE.read_bytes().decode("utf-8"), sources)
            else:
                problems = ["missing; generate it with --write-guide"]
            failed |= report(GUIDE_PAGE, problems, f"matches {GUIDE_REPO}/{GUIDE_PATH} at {GUIDE_SHA[:12]}")
    finally:
        sources.close()
    return 1 if failed else 0


def report(page: Path, problems: list[str], ok: str) -> bool:
    """Print *problems* for *page*, or *ok* when there are none; True when any."""
    for problem in problems:
        print(f"{page}: {problem}", file=sys.stderr)
    if not problems:
        print(f"{page}: {ok}")
    return bool(problems)


if __name__ == "__main__":
    raise SystemExit(main())
