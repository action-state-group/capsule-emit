#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Neutrality gate — fail the build if reserved vocabulary appears in this repo.

This repository is a neutral public surface. A small set of concepts is
reserved and must not appear here. The reserved list is deliberately NOT stored
in this repository — a public gate that enumerated the terms would itself
disclose them. Instead the list is supplied at run time via the
``NEUTRALITY_TERMS`` repository secret, and this script is pure matching logic
parameterized by that secret.

Fail-closed: if the secret is absent/empty the gate errors (exit 2) rather than
passing silently — a missing list must never read as "clean".

Secret schema (JSON):
    {"substring": [...], "word": [...], "allow_phrases": [...]}
  - substring   : matched case-insensitively anywhere
  - word        : matched case-insensitively at word boundaries (low-collision
                  short names that must not false-positive inside other words)
  - allow_phrases: already-public sentences that legitimately carry a token; a
                  match is exempt ONLY when it falls inside the span of such a
                  phrase on the same line — not every occurrence of the token on
                  the line (two-occurrence fix: track spans, not just presence).

Reading: only regular files inside the scanned root are read. A path whose
own name or any parent directory is a symbolic link, or that resolves outside
the root, is skipped and never opened. The root is untrusted content on a fork
run, and a link could otherwise point the scanner at a file outside it.

Output redaction: matched terms are printed only when ``NEUTRALITY_REVEAL`` is
set to a truthy value (``1``, ``true``, ``yes``, ``on``). Otherwise, ``false``
included, a failing run prints one constant verdict: no term, path, line or
count. Opt in on a local run only. CI never does: the workflow pins it to
``"false"`` on every event, because the Actions log is public and GitHub masks
only the whole ``NEUTRALITY_TERMS`` value, not each term this script parses out
of it; under GitHub Actions (``GITHUB_ACTIONS=true``) the opt-in is refused
outright. For the detail behind a red CI run, run the scanner locally with
``NEUTRALITY_REVEAL=1`` and the term list in ``NEUTRALITY_TERMS``, using the
trusted scanner as the workflow's header describes (for a pull request, the
base commit's scanner over the head checked out separately).

Usage: python .github/neutrality_scan.py [ROOT=.]
       python .github/neutrality_scan.py --self-test [--synthetic]
       python .github/neutrality_scan.py --deps [ROOT] [--base-allowlist PATH] [--permission base|head]
Exit 0 = clean; 1 = reserved vocabulary found (file:line only with NEUTRALITY_REVEAL
truthy, on a local run); 2 = misconfig.

--self-test runs every self-test, including the dependency check of this
checkout's own manifests; --synthetic leaves that one out (the term scan's CI
job, so a dependency problem never stops the term scan). --deps checks the
manifests' action-state-group dependencies against
.github/asg-dependency-allowlist.json and needs no secret; see the "Dependency
allowlist" section below. Exit 0 = allowed; 1 = a dependency, manifest or
mapping problem; 2 = a missing or invalid allowlist.
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

SCAN_SUFFIXES = (
    ".html", ".py", ".go", ".rs", ".md", ".rst", ".txt", ".xml", ".toml",
    ".cfg", ".yml", ".yaml", ".json", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
)

#: The whole output of a failing scan without the reveal opt-in, which is every
#: CI run. It is constant so the public log carries nothing that varies with
#: the scanned content.
CI_VERDICT = (
    "neutrality: content check failed. Details are withheld in CI; to see them, "
    "run the trusted scanner locally with NEUTRALITY_REVEAL=1 as the LOG "
    "REDACTION note in .github/workflows/neutrality.yml says (for a pull "
    "request, the base commit's scanner over the head; never the pull "
    "request's own scanner)."
)

#: The workflow that runs this scanner in CI, checked by the self-test.
WORKFLOW_PATH = Path(__file__).resolve().parent / "workflows" / "neutrality.yml"


def _load_config() -> tuple[re.Pattern[str], tuple[str, ...]]:
    raw = os.environ.get("NEUTRALITY_TERMS", "").strip()
    if not raw:
        print(
            "error: NEUTRALITY_TERMS secret is empty or unset. The neutrality "
            "gate is fail-closed — configure the repository secret. (On fork PRs "
            "secrets are withheld by design; run this gate on same-repo PRs.)",
            file=sys.stderr,
        )
        raise SystemExit(2)
    try:
        cfg = json.loads(raw)
        if isinstance(cfg, str):
            # Some secret-setting paths double-encode the JSON (the secret's
            # raw value is a JSON string literal containing the real object).
            # One extra decode recovers the intended dict; anything else past
            # that is a genuine config error, not a shape we paper over.
            cfg = json.loads(cfg)
    except json.JSONDecodeError as exc:
        print(f"error: NEUTRALITY_TERMS is not valid JSON: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    if not isinstance(cfg, dict):
        print(
            f"error: NEUTRALITY_TERMS must decode to a JSON object, got {type(cfg).__name__}.",
            file=sys.stderr,
        )
        raise SystemExit(2)
    substring = tuple(cfg.get("substring", ()))
    word = tuple(cfg.get("word", ()))
    allow = tuple(p.lower() for p in cfg.get("allow_phrases", ()))
    if not substring and not word:
        print("error: NEUTRALITY_TERMS carries no terms.", file=sys.stderr)
        raise SystemExit(2)
    parts = [re.escape(t) for t in substring]
    parts += [r"\b" + re.escape(t) + r"\b" for t in word]
    return re.compile("|".join(parts), re.IGNORECASE), allow


def _line_offenders(line: str, pattern: re.Pattern[str], allow: tuple[str, ...]) -> list[str]:
    """Return reserved-vocabulary hits in *line* that are NOT inside an allow-phrase span.

    Each allow-phrase match creates a character span [start, end) over the
    lowercased line.  A vocabulary hit is exempt only when its entire span falls
    inside one of those allow-phrase spans.  Two occurrences of the same term on
    one line are therefore handled correctly: one inside a phrase → exempt, one
    outside → flagged.
    """
    line_lower = line.lower()

    # Collect all allow-phrase spans (case-insensitive, over lowercased line).
    allow_spans: list[tuple[int, int]] = []
    for phrase in allow:
        start = 0
        while True:
            pos = line_lower.find(phrase, start)
            if pos < 0:
                break
            allow_spans.append((pos, pos + len(phrase)))
            start = pos + 1  # allow overlapping phrase matches

    hits: list[str] = []
    for m in pattern.finditer(line):
        ms, me = m.start(), m.end()
        # Exempt only if this hit's span is fully contained within an allow span.
        if any(s <= ms and me <= e for s, e in allow_spans):
            continue
        hits.append(m.group(0))
    return hits


_MARKDOWN_SOURCE_COMMENT_RE = re.compile(
    r"<!--\s*##markdown-source:.*?-->", re.DOTALL
)


def _strip_generated_comments(text: str) -> str:
    """Strip kramdown-rfc's compressed+base64 markdown-source echo.

    xml2rfc/kramdown-rfc embeds the original .md source, gzip+base64
    encoded, in a ``<!-- ##markdown-source: ... -->`` comment for
    round-trip tooling. That blob is opaque binary data reflected through
    base64's limited alphabet, so it can coincidentally spell a reserved
    substring nowhere present in the actual .md source, which is scanned
    directly and is already the authoritative text. Strip the blob before
    matching so the gate can't fire on its own compression noise.
    """
    return _MARKDOWN_SOURCE_COMMENT_RE.sub("", text)


def _git_tracked_files(root: Path) -> list[Path] | None:
    """Every tracked path, exactly. ``-z`` separates names with NUL and never
    quotes them: without it, a name holding a non-ASCII character, a newline
    or a quote comes back quoted, names no file, and would be skipped."""
    r = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True)
    if r.returncode != 0:
        return None
    return [root / os.fsdecode(f) for f in r.stdout.split(b"\0") if f]


def _read_regular_file(root: Path, path: Path) -> str | None:
    """The text of *path* when it is safe to read, else ``None``.

    Safe means: no component from *root* down to *path* is a symbolic link, the
    resolved path is inside the resolved *root*, and it is a regular file. The
    file is opened without following a link at its last component, and checked
    again after opening, so a link swapped in after the checks is not followed
    either.
    """
    try:
        rel = path.relative_to(root)
    except ValueError:
        return None
    current = root
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            return None
    try:
        if not path.resolve().is_relative_to(root.resolve()):
            return None
        if not stat.S_ISREG(path.lstat().st_mode):
            return None
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read().decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)


def _reveal_matches() -> bool:
    """Whether matched terms may be printed verbatim.

    Redaction is the DEFAULT, and the caller must opt in. The reserved list is
    withheld from this repository precisely so that it is not public; echoing a
    matched term back into a build log republishes the very thing the gate
    exists to protect. The workflow does not give a fork run the term list, but a
    run that did reach a fork's content would be reachable from outside, so on an untrusted run an outsider could recover the list one term
    at a time by submitting a wordlist and reading the output. Actions' log
    masking does not help here: it masks the whole ``NEUTRALITY_TERMS`` JSON
    payload, not the individual terms this script parses out and re-emits.

    Redaction of the term alone is not sufficient. ``path:line`` on a fork run
    describes content the SUBMITTER wrote, so a stranger can submit one candidate
    per line and read the reserved list out of the line numbers in the public log
    — a faster oracle than the per-term one it replaced. So an untrusted run emits
    the verdict and NOTHING that varies with the input: no path, no line, no count.
    That leaves one bit per pull request, which is irreducible for any gate that
    reports a verdict to an untrusted contributor, and is visible to a human each
    time.

    The same holds for a trusted run: its Actions log is public too, so CI never
    opts in. The workflow pins ``NEUTRALITY_REVEAL`` to ``"false"`` on every
    event, and the self-test checks that pin. Under GitHub Actions
    (``GITHUB_ACTIONS=true``) the opt-in is refused outright as well: a pull
    request runs its own copy of the workflow but the base commit's scanner,
    and the self-test reads the base commit's workflow, so a pull request that
    changed the pin back would otherwise print terms in its own run. The only
    intended opt-in is a maintainer's local run of the trusted scanner, with
    the term list supplied locally: for a pull request, the base commit's
    scanner over the head checked out separately, never the pull request's own
    scanner, as the LOG REDACTION note in ``.github/workflows/neutrality.yml``
    says.

    THIS ENVIRONMENT VARIABLE IS THE WHOLE SECURITY BOUNDARY. It reads as a
    convenience toggle and is not one.
    """
    if os.environ.get("GITHUB_ACTIONS", "").strip().lower() == "true":
        return False
    return os.environ.get("NEUTRALITY_REVEAL", "").strip().lower() in (
        "1", "true", "yes", "on",
    )


def scan(
    root: Path,
    pattern: re.Pattern[str],
    allow: tuple[str, ...],
    reveal: bool | None = None,
) -> list[str]:
    if reveal is None:
        reveal = _reveal_matches()
    tracked = _git_tracked_files(root)
    candidates: list[Path] = tracked if tracked is not None else sorted(root.rglob("*"))
    offenders: list[str] = []
    for path in candidates:
        path = Path(path)
        if path.suffix.lower() not in SCAN_SUFFIXES or ".git/" in str(path):
            continue
        text = _read_regular_file(root, path)
        if text is None:
            continue
        text = _strip_generated_comments(text)
        for i, line in enumerate(text.splitlines(), 1):
            hits = _line_offenders(line, pattern, allow)
            if not hits:
                continue
            rel = path.relative_to(root)
            if reveal:
                offenders.extend(f"{rel}:{i}: {tok!r}" for tok in hits)
            else:
                n = len(hits)
                offenders.append(
                    f"{rel}:{i}: {n} reserved term{'' if n == 1 else 's'} (redacted)"
                )
    return offenders


#: The one workflow line that runs the scan: the base checkout's copy of this
#: scanner over the scan root. It must be exactly this, so a pull request's own
#: copy (``pr/...``) never receives the term list.
SCAN_RUN_LINE = 'run: python base/.github/neutrality_scan.py "$SCAN_ROOT"'
#: The self-test step's line, one of the two other lines allowed to name this
#: scanner.
SELF_TEST_RUN_LINE = "run: python base/.github/neutrality_scan.py --self-test --synthetic"
#: The dependency check's line, the other one. It runs in a job that has no
#: secret, and ``--deps`` never reads the term list.
DEPS_RUN_LINE = (
    'run: python base/.github/neutrality_scan.py --deps "$DEPS_ROOT" '
    '--base-allowlist "$DEPS_BASE" --permission "$DEPS_PERMISSION"'
)


# ---------------------------------------------------------------------------
# Dependency allowlist (--deps)
# ---------------------------------------------------------------------------
#
# The manifests' dependency declarations may name action-state-group
# repositories only as `.github/asg-dependency-allowlist.json` allows. The
# check reads no secret: package names and repository names are public.
#
# Ownership (is a dependency an action-state-group one, and of which
# repository) comes from the source URL, the Go module path or npm scope, or
# the allowlist's `packages` map, taken as the union of the trusted base map
# and the head map, so removing a mapping never turns a used name into a
# third-party one. Permission comes from `allowed_repositories`: the base list
# on a pull request (`--permission base`, so a pull request cannot widen the
# list and use it at once) and the head list on the final head
# (`--permission head`). In both modes the head map may not drop or re-point
# a base mapping whose name the head manifests still use.

ALLOWLIST_PATH = Path(".github") / "asg-dependency-allowlist.json"
ORG = "action-state-group"
ECOSYSTEMS = ("go", "npm", "pypi", "crates")
MANIFEST_KINDS = {
    "go.mod": "go",
    "Cargo.toml": "crates",
    "pyproject.toml": "pypi",
    "package.json": "npm",
}
_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class AllowlistError(Exception):
    """The allowlist is missing or malformed: a configuration error (exit 2)."""


def _norm_name(eco: str, name: str) -> str:
    """A package name as its registry compares names."""
    name = name.strip()
    if eco == "pypi":  # PEP 503
        return re.sub(r"[-_.]+", "-", name).lower()
    if eco == "crates":  # crates.io treats - and _ alike, ignoring case
        return name.replace("_", "-").lower()
    if eco == "npm":
        return name.lower()
    return name  # Go module paths are case-sensitive


def _parse_allowlist(text: str | None, label: str) -> dict:
    """The validated allowlist: ``{"allowed": set, "packages": {eco: {name: repo}}}``."""
    if text is None:
        raise AllowlistError(f"{label}: allowlist is missing or cannot be read safely")

    def no_duplicates(pairs: list[tuple[str, object]]) -> dict:
        seen: dict = {}
        for k, v in pairs:
            if k in seen:
                raise AllowlistError(f"{label}: duplicate key {k!r}")
            seen[k] = v
        return seen

    try:
        data = json.loads(text, object_pairs_hook=no_duplicates)
    except json.JSONDecodeError as exc:
        raise AllowlistError(f"{label}: not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise AllowlistError(f"{label}: must be a JSON object")
    extra = set(data) - {"note", "allowed_repositories", "packages"}
    if extra:
        raise AllowlistError(f"{label}: unknown keys {sorted(extra)!r}")
    allowed = data.get("allowed_repositories")
    if not isinstance(allowed, list) or not all(
        isinstance(r, str) and _REPO_NAME_RE.match(r) for r in allowed
    ):
        raise AllowlistError(f"{label}: allowed_repositories must be a list of repository names")
    if len({r.lower() for r in allowed}) != len(allowed):
        raise AllowlistError(f"{label}: allowed_repositories repeats a name")
    packages = data.get("packages")
    if not isinstance(packages, dict) or set(packages) != set(ECOSYSTEMS):
        raise AllowlistError(f"{label}: packages must be an object with exactly the keys {list(ECOSYSTEMS)!r}")
    out: dict[str, dict[str, str]] = {}
    for eco in ECOSYSTEMS:
        table = packages[eco]
        if not isinstance(table, dict):
            raise AllowlistError(f"{label}: packages.{eco} must be an object")
        out[eco] = {}
        for name, repo in table.items():
            if not name.strip() or not isinstance(repo, str) or not _REPO_NAME_RE.match(repo):
                raise AllowlistError(f"{label}: packages.{eco}.{name!r} must map to a repository name")
            key = _norm_name(eco, name)
            if key in out[eco]:
                raise AllowlistError(f"{label}: packages.{eco} lists {name!r} twice after normalization")
            out[eco][key] = repo.lower()  # GitHub repository names ignore case
    return {"allowed": {r.lower() for r in allowed}, "packages": out}


# A GitHub URL or shorthand naming the organization: https, git and ssh URLs
# (port 443 on ssh.github.com included, and npm's ``git+ssh://git@github.com:org``
# form), scp-style ``git@github.com:org/repo``, and ``github:org/repo``; with or
# without a git+ prefix, a user, a .git suffix or a ref. The host must be exactly
# github.com, www.github.com or ssh.github.com, so a look-alike host passes.
_GITHUB_URL_RE = re.compile(
    r"^(?:git\+)?(?:(?:https?|git|ssh)://(?:[^@/]+@)?(?:www\.|ssh\.)?github\.com(?::\d+/|/|:)"
    r"|(?:[^@/:]+@)?(?:ssh\.)?github\.com:"
    r"|github:)"
    r"(?P<org>[^/#@?\s]+)/(?P<repo>[^/#@?\s]+)",
    re.IGNORECASE,
)


def _url_repo(spec: str) -> str | None:
    """The action-state-group repository a source URL or shorthand names, else None."""
    m = _GITHUB_URL_RE.match(spec.strip())
    if not m or m.group("org").lower() != ORG:
        return None
    repo = m.group("repo").lower()
    return repo[:-4] if repo.endswith(".git") else repo


def _go_module_repo(path: str) -> str | None:
    parts = path.split("/")
    if len(parts) >= 3 and parts[0].lower() == "github.com" and parts[1].lower() == ORG:
        return parts[2].lower()
    return None


def _safe(text: str) -> str:
    """*text* with control characters escaped, so a name or path taken from a
    pull request prints on one line, and with the runner's legacy ``##[``
    command marker (matched anywhere in a line) broken up, so it cannot form
    a workflow command. Lines also never start with ``::`` (see _deps_main)."""
    text = re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m.group()):02x}", text)
    return text.replace("##[", "#\\x23[")


#: One dependency declaration: (ecosystem, package name or None, source URL or
#: None, manifest path).
Decl = tuple


def _table(container: dict, key: str) -> dict:
    """``container[key]`` when it is a table, {} when absent; a value of another
    type is a malformed manifest, never an empty one."""
    if key not in container:
        return {}
    value = container[key]
    if not isinstance(value, dict):
        raise ValueError(f"{key} must be a table or object")
    return value


def _list(container: dict, key: str) -> list:
    if key not in container:
        return []
    value = container[key]
    if not isinstance(value, list):
        raise ValueError(f"{key} must be a list")
    return value


def _pep508(req: object, where: str) -> list[Decl]:
    if not isinstance(req, str):
        raise ValueError(f"not a requirement: {req!r}")
    m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", req)
    if not m:
        raise ValueError(f"not a requirement: {req!r}")
    url = None
    rest = req[m.end():].split(";", 1)[0]
    if "@" in rest:
        url = rest.split("@", 1)[1].strip()
    return [("pypi", m.group(1), url, where)]


_GO_TOKEN_RE = re.compile(r'"(?:[^"\\]|\\.)*"|`[^`]*`|\S+')


def _go_strip_comment(line: str) -> str:
    """*line* up to a ``//`` comment that is outside any quoted string; Go
    starts a comment there even right after a token, as in ``v1.0.0//note``."""
    quote = None
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"`":
            quote = c
        elif line.startswith("//", i):
            return line[:i]
        i += 1
    return line


def _go_tokens(line: str) -> list[str]:
    """The tokens of a go.mod line with its comment removed and quoted strings
    decoded as Go decodes them; raises ValueError on a malformed string."""
    import ast

    tokens: list[str] = []
    for m in _GO_TOKEN_RE.finditer(_go_strip_comment(line)):
        tok = m.group(0)
        if tok.startswith('"'):
            try:
                tok = ast.literal_eval(tok)
            except (SyntaxError, ValueError) as exc:
                raise ValueError(f"bad quoted string {tok}") from exc
        elif tok.startswith("`"):
            tok = tok[1:-1]
        elif '"' in tok or "`" in tok:
            raise ValueError(f"bad token {tok}")
        tokens.append(tok)
    return tokens


def _go_decls(text: str, where: str) -> list[Decl]:
    decls: list[Decl] = []
    block = None
    for raw in text.splitlines():
        tokens = _go_tokens(raw)
        if not tokens:
            continue
        if block:
            if tokens == [")"]:
                block = None
            else:
                decls += _go_entry(block, tokens, where)
            continue
        kind = tokens[0]
        if kind.endswith("(") and kind[:-1] in ("require", "replace", "tool"):
            tokens = [kind[:-1], "(", *tokens[1:]]
            kind = tokens[0]
        if kind not in ("require", "replace", "tool"):
            continue
        if tokens[1:2] == ["("]:
            if len(tokens) > 2:
                raise ValueError(f"unexpected text after {kind} (")
            block = kind
            continue
        decls += _go_entry(kind, tokens[1:], where)
    if block:
        raise ValueError(f"unclosed {block} ( block")
    return decls


def _go_entry(kind: str, tokens: list[str], where: str) -> list[Decl]:
    if not tokens:
        raise ValueError(f"empty {kind} line")
    paths = [tokens[0]]
    if kind == "replace":
        if "=>" not in tokens:
            raise ValueError("replace without =>")
        target = tokens[tokens.index("=>") + 1:]
        if not target:
            raise ValueError("replace without a target")
        if not target[0].startswith((".", "/")):
            paths.append(target[0])
    return [("go", p, None, where) for p in paths]


_CARGO_DEP_TABLES = ("dependencies", "dev-dependencies", "dev_dependencies",
                     "build-dependencies", "build_dependencies")


def _cargo_entries(table: dict, where: str, strip_version: bool = False) -> list[Decl]:
    decls: list[Decl] = []
    for key, spec in table.items():
        name = key.split(":", 1)[0] if strip_version else key
        decls.append(("crates", name, None, where))
        if isinstance(spec, dict):
            if isinstance(spec.get("package"), str):
                decls.append(("crates", spec["package"], None, where))
            if isinstance(spec.get("git"), str):
                decls.append(("crates", None, spec["git"], where))
        elif not isinstance(spec, str):
            raise ValueError(f"dependency {key} must be a string or a table")
    return decls


def _cargo_decls(data: dict, where: str) -> list[Decl]:
    decls: list[Decl] = []
    for t in _CARGO_DEP_TABLES:
        decls += _cargo_entries(_table(data, t), where)
    for cfg in _table(data, "target").values():
        if not isinstance(cfg, dict):
            raise ValueError("target.<cfg> must be a table")
        for t in _CARGO_DEP_TABLES:
            decls += _cargo_entries(_table(cfg, t), where)
    decls += _cargo_entries(_table(_table(data, "workspace"), "dependencies"), where)
    for source, table in _table(data, "patch").items():
        if not isinstance(table, dict):
            raise ValueError("patch.<source> must be a table")
        decls.append(("crates", None, source, where))
        decls += _cargo_entries(table, where)
    decls += _cargo_entries(_table(data, "replace"), where, strip_version=True)
    return decls


def _source_urls(spec: object, keys: tuple[str, ...], eco: str, where: str) -> list[Decl]:
    """The URLs of a source spec (a table, or a list of tables)."""
    out: list[Decl] = []
    for s in spec if isinstance(spec, list) else [spec]:
        if isinstance(s, dict):
            out += [(eco, None, s[k], where) for k in keys if isinstance(s.get(k), str)]
        elif isinstance(s, str) and _url_repo(s) is not None:
            out.append((eco, None, s, where))
        elif isinstance(s, str) and re.match(r"^(?:git\+|https?://|ssh://|git@)", s):
            out.append((eco, None, s, where))
    return out


def _group_items(table: dict, name: str) -> list:
    """The items of a table of requirement lists, such as optional-dependencies."""
    items: list = []
    for key, value in table.items():
        if not isinstance(value, list):
            raise ValueError(f"{name}.{key} must be a list")
        items += value
    return items


def _pyproject_decls(data: dict, where: str) -> list[Decl]:
    reqs: list[object] = []
    project = _table(data, "project")
    reqs += _list(project, "dependencies")
    reqs += _group_items(_table(project, "optional-dependencies"), "optional-dependencies")
    reqs += _list(_table(data, "build-system"), "requires")
    for item in _group_items(_table(data, "dependency-groups"), "dependency-groups"):
        # A group may include another group by name; that names no package.
        if isinstance(item, dict) and set(item) == {"include-group"} and isinstance(item["include-group"], str):
            continue
        reqs.append(item)
    tool = _table(data, "tool")
    uv = _table(tool, "uv")
    for k in ("dev-dependencies", "override-dependencies", "constraint-dependencies"):
        reqs += _list(uv, k)
    pdm = _table(tool, "pdm")
    reqs += _group_items(_table(pdm, "dev-dependencies"), "tool.pdm.dev-dependencies")
    decls: list[Decl] = []
    for r in reqs:
        decls += _pep508(r, where)
    for name, src in _table(uv, "sources").items():
        decls.append(("pypi", name, None, where))
        decls += _source_urls(src, ("git", "url"), "pypi", where)
    # PDM overrides: name = "version or URL".
    for name, spec in _table(_table(pdm, "resolution"), "overrides").items():
        decls.append(("pypi", name, None, where))
        decls += _source_urls(spec, ("git", "url"), "pypi", where)
    poetry = _table(tool, "poetry")
    tables = [_table(poetry, "dependencies"), _table(poetry, "dev-dependencies")]
    for group in _table(poetry, "group").values():
        if not isinstance(group, dict):
            raise ValueError("tool.poetry.group.<name> must be a table")
        tables.append(_table(group, "dependencies"))
    for table in tables:
        for name, spec in table.items():
            if name.lower() == "python":
                continue
            decls.append(("pypi", name, None, where))
            decls += _source_urls(spec, ("git", "url"), "pypi", where)
    return [d for d in decls if d[1] is not None or d[2] is not None]


def _npm_names_in_selector(selector: str) -> list[str]:
    """Package names in an overrides or resolutions key: ``a@1``, ``@s/a``,
    ``**/a``, ``a/b`` or a pnpm ``a>b``."""
    names: list[str] = []
    for part in selector.split(">"):
        tokens = [t for t in part.split("/") if t and t != "**"]
        i = 0
        while i < len(tokens):
            t = tokens[i]
            if t.startswith("@") and i + 1 < len(tokens):
                t = t + "/" + tokens[i + 1]
                i += 1
            at = t.find("@", 1)
            names.append(t[:at] if at > 0 else t)
            i += 1
    return [n for n in names if n and n != "."]


def _npm_spec(spec: str, where: str) -> list[Decl]:
    spec = spec.strip()
    if spec.startswith("npm:"):
        target = spec[4:]
        at = target.find("@", 1)
        return [("npm", target[:at] if at > 0 else target, None, where)]
    if _url_repo(spec) is not None or re.match(r"^(?:git\+|git:|github:|https?://|ssh://|git@)", spec):
        return [("npm", None, spec, where)]
    # GitHub shorthand: owner/repo with an optional #ref.
    if re.match(r"^[^@./:][^/:\s]*/[^/:\s]+$", spec):
        return [("npm", None, "github:" + spec, where)]
    return []


def _npm_decls(data: dict, where: str) -> list[Decl]:
    decls: list[Decl] = []
    for t in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        for name, spec in _table(data, t).items():
            decls.append(("npm", name, None, where))
            if not isinstance(spec, str):
                raise ValueError(f"{t}.{name} must be a string")
            decls += _npm_spec(spec, where)
    for t in ("bundleDependencies", "bundledDependencies"):
        value = data.get(t)
        if isinstance(value, list):
            decls += [("npm", n, None, where) for n in value if isinstance(n, str)]
        elif value is not None and not isinstance(value, bool):
            raise ValueError(f"{t} must be a list or a boolean")

    def walk_overrides(node: dict) -> None:
        for key, value in node.items():
            decls.extend(("npm", n, None, where) for n in _npm_names_in_selector(key))
            if isinstance(value, str):
                decls.extend(_npm_spec(value, where))
            elif isinstance(value, dict):
                walk_overrides(value)
            else:
                raise ValueError(f"override {key} must be a string or an object")

    walk_overrides(_table(data, "overrides"))
    walk_overrides(_table(data, "resolutions"))
    walk_overrides(_table(_table(data, "pnpm"), "overrides"))
    return decls


def _manifest_decls(kind: str, text: str, where: str) -> list[Decl]:
    """The dependency declarations of one manifest. Raises ValueError when it
    cannot be parsed or has a dependency field of the wrong type."""
    if kind == "go.mod":
        return _go_decls(text, where)
    if kind == "package.json":
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("not a JSON object")
        return _npm_decls(data, where)
    try:
        import tomllib
    except ImportError as exc:  # Python < 3.11
        raise ValueError("reading TOML needs Python 3.11 or later (tomllib)") from exc
    data = tomllib.loads(text)
    return _cargo_decls(data, where) if kind == "Cargo.toml" else _pyproject_decls(data, where)


def _manifest_paths(root: Path) -> list[Path]:
    tracked = _git_tracked_files(root)
    if tracked is None:  # not a git checkout, such as scripts/check.sh's lane copy
        tracked = [p for p in sorted(root.rglob("*"))
                   if not {".git", "node_modules", "target"} & set(p.relative_to(root).parts)]
    return [p for p in tracked if p.name in MANIFEST_KINDS]


def check_dependencies(root: Path, base: dict, head: dict, permission: str) -> list[str]:
    """Problems with the action-state-group dependencies of the manifests under
    *root*; empty when every one is allowed.

    *base* and *head* are parsed allowlists. With *permission* ``"head"`` a
    repository must be in the head list's ``allowed_repositories``; with
    ``"base"`` (a pull request) in both lists, so a pull request can neither
    widen the list and use it at once nor drop a permission still in use.
    """
    lists = [("head", head)] if permission == "head" else [("base", base), ("head", head)]
    problems: list[str] = []
    decls: list[Decl] = []
    for path in _manifest_paths(root):
        rel = _safe(path.relative_to(root).as_posix())
        text = _read_regular_file(root, path)
        if text is None:
            problems.append(f"{rel}: a dependency manifest that cannot be read safely "
                            "(a symbolic link, or not a regular file); it must be checked")
            continue
        try:
            decls += _manifest_decls(path.name, text, rel)
        except (ValueError, TypeError, AttributeError) as exc:
            # json and tomllib errors subclass ValueError.
            problems.append(f"{rel}: cannot parse the manifest: {_safe(str(exc))}")

    used: set[tuple[str, str]] = set()
    for eco, name, url, where in decls:
        owners: set[str] = set()
        label = _safe(name if name is not None else url)
        if url is not None:
            repo = _url_repo(url)
            if repo:
                owners.add(repo)
        if name is not None:
            key = _norm_name(eco, name)
            used.add((eco, key))
            for allow in (base, head):
                if key in allow["packages"][eco]:
                    owners.add(allow["packages"][eco][key])
            if eco == "go":
                repo = _go_module_repo(name)
                if repo:
                    owners.add(repo)
            elif eco == "npm" and key.startswith(f"@{ORG}/"):
                # A scoped name needs a mapping in every list that grants
                # permission: in a pull request a head mapping alone could
                # point it anywhere.
                missing = [n for n, allow in lists if key not in allow["packages"]["npm"]]
                if missing:
                    problems.append(f"{where}: {label} is an @{ORG} package with no entry in "
                                    f"packages.npm of the {' and '.join(missing)} allowlist")
                    continue
        for repo in sorted(owners):
            missing = [n for n, allow in lists if repo not in allow["allowed"]]
            if missing:
                problems.append(f"{where}: {label} belongs to {ORG}/{repo}, which is not in "
                                f"allowed_repositories of the {' and '.join(missing)} allowlist")

    for eco, key in sorted(used):
        before = base["packages"][eco].get(key)
        after = head["packages"][eco].get(key)
        if before is not None and after != before:
            change = "removes" if after is None else f"re-points to {after}"
            problems.append(f"{ALLOWLIST_PATH.as_posix()}: packages.{eco} {change} "
                            f"{_safe(key)} (was {before}), which the manifests still use")
    return problems


def _deps_main(argv: list[str]) -> int:
    import argparse

    ap = argparse.ArgumentParser(prog="neutrality_scan.py --deps")
    ap.add_argument("root", nargs="?", default=".")
    ap.add_argument("--base-allowlist",
                    help="the trusted allowlist to compare with (default: the head's own)")
    ap.add_argument("--permission", choices=("base", "head"), default="head",
                    help="base: a pull request, allowed by both lists; head: the final head")
    args = ap.parse_args(argv)
    root = Path(args.root)
    try:
        head = _parse_allowlist(_read_regular_file(root, root / ALLOWLIST_PATH),
                                f"head {ALLOWLIST_PATH.as_posix()}")
        if args.base_allowlist:
            try:
                base_text = Path(args.base_allowlist).read_text(encoding="utf-8")
            except OSError:
                base_text = None
            base = _parse_allowlist(base_text, f"base allowlist {args.base_allowlist}")
        elif args.permission == "base":
            raise AllowlistError("--permission base needs --base-allowlist")
        else:
            base = head
    except AllowlistError as exc:  # may quote keys from the pull request's allowlist
        print(f"error: {_safe(str(exc))}", file=sys.stderr)
        return 2
    problems = check_dependencies(root, base, head, args.permission)
    if problems:
        print(f"DEPENDENCY ALLOWLIST: {len(problems)} problem(s):")
        for p in problems:
            # A fixed "- " lead, so no line starts with "::" (a workflow
            # command) whatever a path or name from the pull request holds.
            print(f"  - {p}")
        print(f"\nA dependency on another {ORG} repository needs that repository in "
              f"allowed_repositories, added by a separate pull request first.")
        return 1
    print(f"OK: every {ORG} dependency is allowed ({args.permission} mode).")
    return 0


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _check_workflow_reveal_pin(workflow: Path) -> list[str]:
    """Problems with the reveal pin in *workflow*; empty when it is correct.

    Correct means: ``NEUTRALITY_REVEAL`` appears exactly once in the file, with
    the literal value ``"false"``, as a key of the block ``env:`` mapping of the
    one step whose ``run:`` invokes this scanner over content. A line scan rather
    than a YAML parse, since the CI job installs no YAML library; requiring the
    key inside that step's block ``env:`` keeps a pin under another step, at the
    workflow or job level, or in an inline mapping from passing.
    """
    try:
        lines = workflow.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return [f"workflow-pin check: cannot read {workflow}: {exc}"]

    def code(j: int) -> bool:
        return bool(lines[j].strip()) and not lines[j].lstrip().startswith("#")

    key_lines = [i for i, line in enumerate(lines) if "NEUTRALITY_REVEAL" in line
                 and not line.lstrip().startswith("#")]
    if len(key_lines) != 1:
        return [(f"workflow-pin check: expected NEUTRALITY_REVEAL exactly once in "
                 f"{workflow.name}, found {len(key_lines)}")]
    idx = key_lines[0]
    m = re.match(r"\s*NEUTRALITY_REVEAL\s*:(.*)$", lines[idx])
    if not m:
        return ["workflow-pin check: NEUTRALITY_REVEAL is not a block mapping key"]
    value = m.group(1).split(" #", 1)[0].strip()
    if value != '"false"':
        return [(f"workflow-pin check: NEUTRALITY_REVEAL must be the literal "
                 f'"false", found {value!r}')]
    key_indent = _indent(lines[idx])
    # Walk up to the owning mapping: the nearest shallower line must be the
    # step's block `env:`, and the nearest line above it that is shallower or
    # opens a sequence item must open the scan step.
    env_idx = next((j for j in range(idx - 1, -1, -1)
                    if code(j) and _indent(lines[j]) < key_indent), None)
    if env_idx is None or lines[env_idx].strip() != "env:":
        return ["workflow-pin check: NEUTRALITY_REVEAL is not under a block env: mapping"]
    env_indent = _indent(lines[env_idx])
    step_idx = next((j for j in range(env_idx - 1, -1, -1) if code(j)
                     and (_indent(lines[j]) < env_indent
                          or lines[j].lstrip().startswith("- "))), None)
    if step_idx is None or not lines[step_idx].lstrip().startswith("- "):
        return ["workflow-pin check: NEUTRALITY_REVEAL is not in the env: of a step"]
    step_indent = _indent(lines[step_idx])
    step_end = next((j for j in range(step_idx + 1, len(lines)) if code(j)
                     and _indent(lines[j]) <= step_indent), len(lines))
    def bare(j: int) -> str:
        s = lines[j].strip()
        return s[2:].lstrip() if s.startswith("- ") else s

    # Every non-comment line that names this scanner, other than the exact
    # self-test line, counts as a scan, wherever it sits (a block `run: |`
    # script included). There must be exactly one, it must be exactly
    # SCAN_RUN_LINE, and it must be the pinned step's own `run:` key, at the
    # same indent as its `env:`, not text inside a block script.
    scan_runs = [j for j in range(len(lines)) if code(j)
                 and "neutrality_scan.py" in lines[j]
                 and bare(j) not in (SELF_TEST_RUN_LINE, DEPS_RUN_LINE)]
    if len(scan_runs) != 1:
        return [(f"workflow-pin check: expected exactly one line that runs the "
                 f"scan, found {len(scan_runs)}")]
    scan_idx = scan_runs[0]
    if bare(scan_idx) != SCAN_RUN_LINE:
        return [(f"workflow-pin check: the scan must be exactly {SCAN_RUN_LINE!r}, "
                 f"found {bare(scan_idx)!r}")]
    if not (step_idx < scan_idx < step_end and _indent(lines[scan_idx]) == env_indent):
        return [("workflow-pin check: NEUTRALITY_REVEAL is not in the env: of the "
                 "step that runs the scan")]
    return []


def _run_self_tests(repo_check: bool = True) -> None:
    """Anton two-occurrence test: span-based allow-phrase exemption.

    One occurrence of the term inside the allow-phrase span → exempt.
    One occurrence outside → flagged.  Both on the same line.
    """
    errors: list[str] = []
    pattern = re.compile(r"reserved", re.IGNORECASE)
    allow: tuple[str, ...] = ("use of reserved keyword",)

    # Occurrence entirely outside any allow-phrase → must be flagged.
    line1 = "reserved word found here"
    hits1 = _line_offenders(line1, pattern, allow)
    if hits1 != ["reserved"]:
        errors.append(
            f"two-occurrence test 1 failed: expected ['reserved'], got {hits1!r}"
        )

    # Occurrence inside the allow-phrase → must be exempt.
    line2 = "see use of reserved keyword in docs"
    hits2 = _line_offenders(line2, pattern, allow)
    if hits2 != []:
        errors.append(
            f"two-occurrence test 2 failed: expected [], got {hits2!r}"
        )

    # Two occurrences on the same line: one inside the phrase (exempt), one outside (flagged).
    line3 = "reserved is bad but use of reserved keyword is documented"
    hits3 = _line_offenders(line3, pattern, allow)
    if len(hits3) != 1 or hits3[0].lower() != "reserved":
        errors.append(
            f"two-occurrence test 3 failed: expected exactly one 'reserved', got {hits3!r}"
        )

    # kramdown-rfc markdown-source comment: a reserved term that appears only
    # inside the compressed/base64 echo must NOT be flagged; the same term in
    # real content, outside the comment, still must be.
    pattern2 = re.compile(r"reserved", re.IGNORECASE)
    doc = (
        "real content before\n"
        "<!-- ##markdown-source:\n"
        "b64noisereservedmorenoise\n"
        "-->\n"
        "reserved appears here in real content\n"
    )
    stripped = _strip_generated_comments(doc)
    if "reservedmorenoise" in stripped:
        errors.append(
            "markdown-source comment test failed: blob text survived stripping"
        )
    hits4 = [
        tok
        for line in stripped.splitlines()
        for tok in _line_offenders(line, pattern2, ())
    ]
    if hits4 != ["reserved"]:
        errors.append(
            f"markdown-source comment test failed: expected exactly one "
            f"real-content 'reserved' hit after stripping, got {hits4!r}"
        )

    # Redaction: the matched term must never appear in redacted output, and
    # must appear when the caller explicitly opts in. Run against a real tree
    # rather than _line_offenders, since scan() is what formats the output.
    # The stand-in term must not collide with the wording of the redaction
    # label itself, or "term absent from the output" cannot be asserted.
    secret_term = "zzsecretterm"
    pattern3 = re.compile(re.escape(secret_term), re.IGNORECASE)

    with tempfile.TemporaryDirectory() as td:
        troot = Path(td)
        (troot / "doc.md").write_text(
            f"{secret_term} here\nclean line\n{secret_term} and {secret_term}\n",
            encoding="utf-8",
        )

        redacted = scan(troot, pattern3, (), reveal=False)
        if any(secret_term in o.lower() for o in redacted):
            errors.append(
                f"redaction test failed: matched term echoed in redacted "
                f"output: {redacted!r}"
            )
        if redacted != [
            "doc.md:1: 1 reserved term (redacted)",
            "doc.md:3: 2 reserved terms (redacted)",
        ]:
            errors.append(
                f"redaction test failed: expected path:line + per-line count, "
                f"got {redacted!r}"
            )

        # The default path, with no reveal argument and no env set, is the one
        # a fork run actually takes — assert it directly. Passing reveal=False
        # above only proves the formatting branch, not that it is the default.
        prior = os.environ.pop("NEUTRALITY_REVEAL", None)
        try:
            defaulted = scan(troot, pattern3, ())
        finally:
            if prior is not None:
                os.environ["NEUTRALITY_REVEAL"] = prior
        if defaulted != redacted:
            errors.append(
                f"redaction-default test failed: with NEUTRALITY_REVEAL unset "
                f"scan() must redact, got {defaulted!r}"
            )

        revealed = scan(troot, pattern3, (), reveal=True)
        if revealed != [f"doc.md:1: '{secret_term}'",
                        f"doc.md:3: '{secret_term}'",
                        f"doc.md:3: '{secret_term}'"]:
            errors.append(
                f"reveal test failed: expected one entry per hit with the term, "
                f"got {revealed!r}"
            )

    # Default must be redacted: an unset NEUTRALITY_REVEAL is the untrusted
    # case, and this is the assertion that keeps redaction opt-in rather than
    # opt-out if the env plumbing is ever changed.
    # Under GitHub Actions no value opts in, whatever the workflow sets.
    for value, actions, expected in (
        ("", "", False), ("0", "", False), ("no", "", False), ("false", "", False),
        ("1", "", True), ("true", "", True), ("YES", "", True),
        ("1", "true", False), ("true", "TRUE", False), ("", "true", False),
    ):
        prior = os.environ.get("NEUTRALITY_REVEAL")
        prior_actions = os.environ.get("GITHUB_ACTIONS")
        try:
            for name, v in (("NEUTRALITY_REVEAL", value), ("GITHUB_ACTIONS", actions)):
                if v:
                    os.environ[name] = v
                else:
                    os.environ.pop(name, None)
            if _reveal_matches() is not expected:
                errors.append(
                    f"reveal-env test failed: NEUTRALITY_REVEAL={value!r} "
                    f"GITHUB_ACTIONS={actions!r} should be {expected}"
                )
        finally:
            for name, v in (("NEUTRALITY_REVEAL", prior), ("GITHUB_ACTIONS", prior_actions)):
                if v is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = v

    # CI output carries NOTHING that varies with the input. Redacting the term
    # is not enough: path:line describes the scanned content, so one candidate
    # per line turns the log into a per-line oracle. This asserts the whole-run
    # output (stdout and stderr), not scan()'s return value, because main() is
    # what the log actually sees. It covers both forms without the opt-in: the
    # variable unset, and the literal "false" the workflow sets on every CI run.
    # The scanner runs as a child process, as in CI, so a write that bypasses
    # sys.stdout or sys.stderr (to the file descriptor, or from a subprocess)
    # is caught as well. The child gets the placeholder term list, never one
    # inherited from the caller's environment.
    base_env = {k: v for k, v in os.environ.items()
                if k not in ("NEUTRALITY_REVEAL", "GITHUB_ACTIONS")}
    base_env["NEUTRALITY_TERMS"] = json.dumps({"substring": [secret_term]})
    for reveal_env, actions in ((None, None), ("false", None), (None, "true"),
                                ("false", "true"), ("1", "true")):
        label = "unset" if reveal_env is None else repr(reveal_env)
        if actions:
            label += ", GITHUB_ACTIONS=true"
        with tempfile.TemporaryDirectory() as td:
            first = Path(td) / "first"
            first.mkdir()
            (first / "secretfile.md").write_text(
                f"clean line\n{secret_term} here\nclean\n", encoding="utf-8"
            )
            # A second tree differing in filename, line number and hit count
            # must produce byte-identical output. This catches leaks nobody
            # thought to enumerate, which a list of forbidden substrings cannot.
            second = Path(td) / "second"
            second.mkdir()
            (second / "wholly-different-name.md").write_text(
                f"{secret_term}\n{secret_term} and {secret_term}\n",
                encoding="utf-8",
            )
            env = dict(base_env)
            if reveal_env is not None:
                env["NEUTRALITY_REVEAL"] = reveal_env
            if actions is not None:
                env["GITHUB_ACTIONS"] = actions
            for tree in (first, second):
                r = subprocess.run(
                    [sys.executable, "-I", str(Path(__file__).resolve()), str(tree)],
                    env=env, capture_output=True, text=True, check=False,
                )
                where = f"CI-output test (NEUTRALITY_REVEAL {label}, {tree.name})"
                if r.returncode != 1:
                    errors.append(f"{where}: expected exit 1, got {r.returncode}")
                if r.stdout != CI_VERDICT + "\n":
                    errors.append(
                        f"{where}: stdout must be exactly the constant verdict, "
                        f"got {r.stdout!r}"
                    )
                if r.stderr:
                    errors.append(f"{where}: stderr must be empty, got {r.stderr!r}")
    if secret_term in CI_VERDICT.lower():
        errors.append("CI-output test failed: the verdict itself names the stand-in term")

    # The documented local opt-in (outside Actions) does show the detail.
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "local.md").write_text(f"clean\n{secret_term}\n", encoding="utf-8")
        r = subprocess.run(
            [sys.executable, "-I", str(Path(__file__).resolve()), td],
            env={**base_env, "NEUTRALITY_REVEAL": "1"},
            capture_output=True, text=True, check=False,
        )
        if r.returncode != 1 or f"local.md:2: '{secret_term}'" not in r.stdout:
            errors.append(
                f"local opt-in test failed: expected exit 1 and local.md:2 with the "
                f"term, got {r.returncode} {r.stdout!r} {r.stderr!r}"
            )

    # The CI decision lives in the workflow: the scan step must pin the opt-in
    # to the literal "false" on every event, never compute it. The fixtures
    # use this repository's layout, where CI runs the base checkout's copy.
    errors.extend(_check_workflow_reveal_pin(WORKFLOW_PATH))
    scan_run = SCAN_RUN_LINE[len("run: "):]
    self_test = (
        "      - name: Neutrality scanner self-test\n"
        f"        {SELF_TEST_RUN_LINE}\n"
    )
    pin = '          NEUTRALITY_REVEAL: "false"\n'
    good = (
        "jobs:\n  neutrality:\n    steps:\n" + self_test +
        "      - name: Reserved-vocabulary neutrality scan (term list from secret)\n"
        "        env:\n          NEUTRALITY_TERMS: ${{ secrets.NEUTRALITY_TERMS }}\n"
        + pin + f"        run: {scan_run}\n"
    )
    scan_step = f"      - name: Scan\n        run: {scan_run}\n"
    for name, text, should_pass in (
        ("the pin on the scan step", good, True),
        ("a computed expression",
         good.replace('"false"', "${{ github.event_name != 'pull_request' }}"), False),
        ("a computed expression for false",
         good.replace('"false"', "${{ false }}"), False),
        ("an unquoted false", good.replace('"false"', "false"), False),
        ('"true"', good.replace('"false"', '"true"'), False),
        ("no pin", good.replace(pin, ""), False),
        ("a pin only at workflow level",
         'env:\n  NEUTRALITY_REVEAL: "false"\n' + good.replace(pin, ""), False),
        ("a pin only at job level", good.replace(pin, "").replace(
            "    steps:\n", '    env:\n      NEUTRALITY_REVEAL: "false"\n    steps:\n'), False),
        ("a duplicate on another step",
         good + '      - name: Other\n        env:\n          NEUTRALITY_REVEAL: "1"\n'
                "        run: echo other\n", False),
        ("a duplicate on the same step", good.replace(pin, pin + pin), False),
        ("an inline env mapping", good.replace(
            "        env:\n          NEUTRALITY_TERMS: ${{ secrets.NEUTRALITY_TERMS }}\n" + pin,
            '        env: {NEUTRALITY_REVEAL: "false"}\n'), False),
        ("the pin on a step that only mentions the scanner",
         good.replace(scan_run, 'echo "see python base/.github/neutrality_scan.py"')
         + scan_step, False),
        ("the pin on the self-test step only",
         "jobs:\n  neutrality:\n    steps:\n"
         "      - name: Neutrality scanner self-test\n        env:\n" + pin
         + "        run: python base/.github/neutrality_scan.py --self-test\n"
         + scan_step, False),
        ("a second scan step", good + scan_step, False),
        ("the dependency check step beside the scan",
         good + f"      - name: Dependencies\n        {DEPS_RUN_LINE}\n", True),
        ("the dependency check run from the pull request's own checkout",
         good + f"      - name: Dependencies\n        {DEPS_RUN_LINE.replace('python base/', 'python pr/')}\n",
         False),
        # Shapes the line scan cannot judge fail closed rather than pass.
        ("a quoted key", good.replace(pin, pin.replace(
            "NEUTRALITY_REVEAL", '"NEUTRALITY_REVEAL"')), False),
        ("a block run: for the scan",
         good.replace(f"        run: {scan_run}\n",
                      f"        run: |\n          {scan_run}\n"), False),
        ("the scan run from the pull request's own checkout",
         good.replace("python base/", "python pr/"), False),
        ("an unpinned block-script scan beside the pinned one",
         good + f"      - name: Extra\n        run: |\n          {scan_run}\n", False),
        ("an extra block scan whose line ends in a self-test comment",
         good + f"      - name: Extra\n        run: |\n          {scan_run}  # --self-test\n",
         False),
        ("the scan line only printed inside the pinned step's block script",
         good.replace(f"        run: {scan_run}\n",
                      f"        run: |\n          cat <<'X'\n          run: {scan_run}\n"
                      "          X\n"), False),
        ("a comment after env:", good.replace("        env:\n", "        env:  # x\n"),
         False),
    ):
        with tempfile.TemporaryDirectory() as td:
            wf = Path(td) / "neutrality.yml"
            wf.write_text(text, encoding="utf-8")
            problems = _check_workflow_reveal_pin(wf)
        if bool(problems) == should_pass:
            errors.append(
                f"workflow-pin checker test failed for {name}: got {problems!r}"
            )

    # Links are never followed: a link to a file outside the root, a linked
    # directory, and a real directory reached through a linked parent are all
    # skipped, and the outside file's text never reaches the output. Checked
    # both on a plain tree and as tracked files in a git checkout (the path a
    # CI run takes).
    if hasattr(os, "symlink"):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            outside = base / "outside"
            outside.mkdir()
            (outside / "secret.md").write_text(f"{secret_term}\n", encoding="utf-8")
            troot = base / "root"
            troot.mkdir()
            (troot / "clean.md").write_text("clean\n", encoding="utf-8")
            os.symlink(outside / "secret.md", troot / "link.md")
            os.symlink(outside, troot / "linked-dir")
            (outside / "sub").mkdir()
            (outside / "sub" / "deep.md").write_text(f"{secret_term}\n", encoding="utf-8")
            if _read_regular_file(troot, troot / "link.md") is not None:
                errors.append("symlink test failed: a link to a file outside the root was read")
            if _read_regular_file(troot, troot / "linked-dir" / "secret.md") is not None:
                errors.append("symlink test failed: a file under a linked directory was read")
            if _read_regular_file(troot, troot / "linked-dir" / "sub" / "deep.md") is not None:
                errors.append("symlink test failed: a file under a linked parent was read")
            found = scan(troot, pattern3, (), reveal=True)
            if found:
                errors.append(f"symlink test failed: the plain-tree scan read through a link: {found!r}")
            if subprocess.run(["git", "--version"], capture_output=True).returncode == 0:
                git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(troot)]
                subprocess.run(git + ["init", "-q"], check=True)
                subprocess.run(git + ["add", "-A"], check=True)
                subprocess.run(git + ["commit", "-q", "-m", "t"], check=True)
                tracked = subprocess.run(git + ["ls-files"], capture_output=True, text=True).stdout
                if "link.md" not in tracked:
                    errors.append("symlink test setup failed: the link is not a tracked file")
                found = scan(troot, pattern3, (), reveal=True)
                if found:
                    errors.append(f"symlink test failed: the git-tracked scan read through a link: {found!r}")
            (troot / "inner").mkdir()
            (troot / "inner" / "real.md").write_text("inside\n", encoding="utf-8")
            os.symlink(troot / "inner", troot / "inner-link")
            if _read_regular_file(troot, troot / "inner-link" / "real.md") is not None:
                errors.append("symlink test failed: a path through a linked directory inside the root was read")
            if _read_regular_file(troot, troot / "inner" / "real.md") != "inside\n":
                errors.append("symlink test failed: the same file by its real path was not read")
            if _read_regular_file(troot, troot / "clean.md") != "clean\n":
                errors.append("symlink test failed: a regular file inside the root was not read")

    # Every tracked name is scanned, however unusual: a non-ASCII character, a
    # newline or a quote in a name must not make the file invisible.
    if subprocess.run(["git", "--version"], capture_output=True).returncode == 0:
        with tempfile.TemporaryDirectory() as td:
            troot = Path(td)
            odd = ["caf\u00e9.md", "a\nb.md", 'q"x.md']
            for name in odd:
                try:
                    (troot / name).write_text(f"{secret_term}\n", encoding="utf-8")
                except OSError:
                    odd.remove(name)
            git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(troot)]
            subprocess.run(git + ["init", "-q"], check=True)
            subprocess.run(git + ["add", "-A"], check=True)
            subprocess.run(git + ["commit", "-q", "-m", "t"], check=True)
            found = scan(troot, pattern3, (), reveal=True)
            flagged = {o.rsplit(":", 2)[0] for o in found}
            missing = [n for n in odd if n not in flagged]
            if missing:
                errors.append(f"tracked-name test failed: files with these names were not scanned: {missing!r}")

    errors.extend(_deps_self_tests(repo_check))

    if errors:
        print("NEUTRALITY SELF-TEST FAILURES:")
        for e in errors:
            print(f"  {e}")
        raise SystemExit(1)

    print("neutrality self-test: OK (span-based allow-phrase exemption; no links followed; every tracked name scanned; redacted by default; constant CI output; workflow pins reveal off; dependency allowlist)")



def _deps_self_tests(repo_check: bool) -> list[str]:
    """The dependency allowlist check, on synthetic manifests and allowlists,
    plus, with *repo_check*, this checkout's own manifests against its own
    allowlist. The term scan's job runs without it (--synthetic), so a
    dependency problem on the base branch never stops that scan; the
    dependencies job and scripts/check.sh check the manifests."""
    import contextlib
    import io

    errors: list[str] = []
    org = ORG
    base_allow = {
        "note": "synthetic",
        "allowed_repositories": ["lib-allowed", "lib-allowed-2"],
        "packages": {
            "go": {},
            "npm": {f"@{org}/lib-allowed": "lib-allowed", f"@{org}/lib-other": "lib-other",
                    "lib-stub": "lib-other"},
            "pypi": {"lib-allowed": "lib-allowed", "lib-other": "lib-other"},
            "crates": {"lib-allowed": "lib-allowed", "lib-other": "lib-other",
                       "la": "lib-allowed"},
        },
    }

    def variant(**changes: object) -> dict:
        """A copy of base_allow with each ``a__b=value`` set (None removes it)."""
        d = json.loads(json.dumps(base_allow))
        for path, value in changes.items():
            node = d
            keys = path.split("__")
            for k in keys[:-1]:
                node = node[k]
            if value is None:
                node.pop(keys[-1], None)
            else:
                node[keys[-1]] = value
        return d

    def run(files: dict[str, str], head: object = base_allow, base: object = base_allow,
            permission: str = "head") -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "root"
            (root / ".github").mkdir(parents=True)
            for rel, text in files.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text, encoding="utf-8")
            if head is not None:
                (root / ALLOWLIST_PATH).write_text(
                    head if isinstance(head, str) else json.dumps(head), encoding="utf-8")
            base_path = Path(td) / "base.json"
            if base is not None:
                base_path.write_text(base if isinstance(base, str) else json.dumps(base),
                                     encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    code = _deps_main([str(root), "--base-allowlist", str(base_path),
                                       "--permission", permission])
                except SystemExit as exc:  # argparse
                    code = int(exc.code or 0)
            return code, out.getvalue() + err.getvalue()

    def pyproject(*deps: str, extra: str = "") -> dict[str, str]:
        listed = ", ".join(json.dumps(d) for d in deps)
        return {"pyproject.toml": f'[project]\nname = "x"\ndependencies = [{listed}]\n{extra}'}

    def cargo(body: str) -> dict[str, str]:
        return {"Cargo.toml": f'[package]\nname = "x"\nversion = "0.1.0"\n{body}'}

    def npm(**tables: object) -> dict[str, str]:
        return {"package.json": json.dumps({"name": "x", **tables})}

    def gomod(body: str) -> dict[str, str]:
        return {"go.mod": f"module example.com/x\n\ngo 1.22\n\n{body}\n"}

    gh = f"github.com/{org}"
    cases: list[tuple[str, dict[str, str], dict, int]] = [
        # Passes.
        ("allowed dependencies in all four manifest kinds",
         {**pyproject("lib-allowed>=1"), **cargo('[dependencies]\nla = { package = "lib-allowed", version = "1" }\n'),
          **npm(dependencies={f"@{org}/lib-allowed": "1.0.0"}),
          **gomod(f"require {gh}/lib-allowed/go v1.0.0")}, {}, 0),
        ("third-party bare names (pycose, serde, testify, left-pad)",
         {**pyproject("pycose>=1.0", "requests"), **cargo('[dependencies]\nserde = "1"\n'),
          **npm(dependencies={"left-pad": "1"}),
          **gomod("require github.com/stretchr/testify v1.9.0")}, {}, 0),
        ("project metadata that names the organization",
         {**pyproject(extra=f'[project.urls]\nSource = "https://{gh}/lib-other"\n'),
          **cargo(f'repository = "https://{gh}/lib-other"\n'),
          **npm(repository={"url": f"git+https://{gh}/lib-other.git"},
                homepage=f"https://{gh}/lib-other", bugs={"url": f"https://{gh}/lib-other/issues"}),
          "go.mod": f"module {gh}/lib-other\n\ngo 1.22\n"}, {}, 0),
        ("a look-alike host",
         {**pyproject(f"x @ https://github.com.example.org/{org}/lib-other"),
          **npm(dependencies={"y": f"git+https://github.com.example.org/{org}/lib-other.git"})}, {}, 0),
        ("a third-party PyPI name that matches only an npm entry",
         pyproject("lib-stub"), {}, 0),
        # Failures: an unlisted dependency in each manifest kind.
        ("go.mod require", gomod(f"require (\n\t{gh}/lib-other/go v1.0.0 // indirect\n)"), {}, 1),
        ("go.mod replace target", gomod(f"replace example.com/y => {gh}/lib-other v1.0.0"), {}, 1),
        ("go.mod tool", gomod(f"tool {gh}/lib-other/cmd/t"), {}, 1),
        ("Cargo.toml dependency", cargo('[dependencies]\nlib-other = "1"\n'), {}, 1),
        ("Cargo.toml target dev-dependency",
         cargo("[target.'cfg(unix)'.dev-dependencies]\nlib_other = \"1\"\n"), {}, 1),
        ("Cargo.toml workspace dependency", {"Cargo.toml": '[workspace.dependencies]\nlib-other = "1"\n'}, {}, 1),
        ("Cargo.toml git source", cargo(f'[dependencies]\nz = {{ git = "ssh://git@{gh}/lib-other" }}\n'), {}, 1),
        ("Cargo.toml patch source", cargo(f'[patch."https://{gh}/lib-other"]\nz = {{ path = "z" }}\n'), {}, 1),
        ("Cargo.toml replace", cargo('[replace]\n"lib-other:1.0.0" = { path = "z" }\n'), {}, 1),
        ("pyproject dependency", pyproject("lib-other>=1"), {}, 1),
        ("pyproject normalized name", pyproject("Lib_Other"), {}, 1),
        ("pyproject optional dependency",
         {"pyproject.toml": '[project]\nname = "x"\n[project.optional-dependencies]\ne = ["lib-other"]\n'}, {}, 1),
        ("pyproject direct reference",
         pyproject(f"z @ git+https://{gh}/lib-other.git@v1"), {}, 1),
        ("pyproject build requirement", {"pyproject.toml": '[build-system]\nrequires = ["lib-other"]\n'}, {}, 1),
        ("pyproject dependency group", {"pyproject.toml": '[dependency-groups]\ndev = ["lib-other"]\n'}, {}, 1),
        ("pyproject uv override", {"pyproject.toml": '[tool.uv]\noverride-dependencies = ["lib-other"]\n'}, {}, 1),
        ("pyproject uv source",
         pyproject("z", extra=f'[tool.uv.sources]\nz = {{ git = "https://{gh}/lib-other" }}\n'), {}, 1),
        ("pyproject poetry dependency",
         {"pyproject.toml": '[tool.poetry.group.dev.dependencies]\nlib-other = "^1"\n'}, {}, 1),
        ("package.json dependency", npm(dependencies={f"@{org}/lib-other": "1"}), {}, 1),
        ("package.json known bare name", npm(devDependencies={"lib-stub": "1"}), {}, 1),
        ("package.json github: spec", npm(dependencies={"z": f"github:{org}/lib-other#v1"}), {}, 1),
        ("package.json shorthand", npm(dependencies={"z": f"{org}/lib-other"}), {}, 1),
        ("package.json scp-style ssh", npm(dependencies={"z": f"git@github.com:{org}/lib-other.git"}), {}, 1),
        ("package.json nested override",
         npm(overrides={"parent": {"child": f"github:{org}/lib-other"}}), {}, 1),
        ("package.json override selector", npm(overrides={f"@{org}/lib-other@1": "1.0.1"}), {}, 1),
        ("package.json resolutions", npm(resolutions={"**/lib-stub": "1"}), {}, 1),
        ("package.json pnpm override", npm(pnpm={"overrides": {"a>lib-stub": "1"}}), {}, 1),
        ("package.json bundled dependency", npm(bundleDependencies=["lib-stub"]), {}, 1),
        # Renamed aliases.
        ("Cargo.toml renamed alias", cargo('[dependencies]\nok = { package = "lib-other", version = "1" }\n'), {}, 1),
        ("package.json npm: alias", npm(dependencies={"ok": f"npm:@{org}/lib-other@1"}), {}, 1),
        # An @org package that no list maps.
        ("package.json unmapped scoped name", npm(dependencies={f"@{org}/unknown": "1"}), {}, 1),
        # Go strings decode as Go decodes them, and a block must close.
        ("go.mod escaped module path",
         gomod('require "github.com/action\\x2dstate-group/lib-other" v1.0.0'), {}, 1),
        ("go.mod raw-string module path", gomod(f"require `{gh}/lib-other` v1.0.0"), {}, 1),
        ("go.mod escaped replace target",
         gomod('replace example.com/y => "github.com/action-state\\u002dgroup/lib-other" v1.0.0'), {}, 1),
        ("go.mod unclosed block", gomod(f"require (\n\t{gh}/lib-allowed/go v1.0.0"), {}, 1),
        ("go.mod mapped module name behind a local replace",
         gomod("require verify-mod v0.0.0\nreplace verify-mod => ../verify"),
         {"head": variant(packages__go={"verify-mod": "lib-other"}),
          "base": variant(packages__go={"verify-mod": "lib-other"})}, 1),
        # More source URL forms.
        ("Cargo.toml ssh on port 443",
         cargo(f'[dependencies]\nz = {{ git = "ssh://git@ssh.github.com:443/{org}/lib-other.git" }}\n'), {}, 1),
        ("pyproject git+ssh direct reference",
         pyproject(f"z @ git+ssh://git@github.com/{org}/lib-other.git"), {}, 1),
        ("package.json git+ssh with a colon after the host",
         npm(dependencies={"z": f"git+ssh://git@github.com:{org}/lib-other.git"}), {}, 1),
        ("pyproject PDM override URL",
         {"pyproject.toml": '[tool.pdm.resolution.overrides]\n'
                            f'z = "https://{gh}/lib-other/releases/download/v1/z-1.tar.gz"\n'}, {}, 1),
        ("a URL whose organization and repository differ in case only",
         pyproject("z @ https://github.com/Action-State-Group/Lib-Allowed/archive/v1.zip"), {}, 0),
        # A dependency field of the wrong type is a malformed manifest.
        ("package.json dependencies as a list", npm(dependencies=[f"@{org}/lib-other"]), {}, 1),
        ("Cargo.toml target as a string", {"Cargo.toml": 'target = "x"\n'}, {}, 1),
        ("package.json dependencies as null", {"package.json": '{"dependencies": null}'}, {}, 1),
        ("pyproject include-group outside dependency-groups",
         {"pyproject.toml": '[project]\nname = "x"\ndependencies = [{include-group = "dev"}]\n'}, {}, 1),
        ("pyproject include-group inside dependency-groups",
         {"pyproject.toml": '[dependency-groups]\ndev = ["pycose"]\nall = [{include-group = "dev"}]\n'},
         {}, 0),
        ("go.mod comment right after a version",
         gomod('require example.org/lib v1.0.0//note "open'), {}, 0),
        ("go.mod comment after a quoted path",
         gomod(f'require "{gh}/lib-other" v1.0.0 // "x"'), {}, 1),
        ("pyproject optional-dependencies group as a string",
         {"pyproject.toml": '[project]\nname = "x"\n[project.optional-dependencies]\ne = "lib-other"\n'},
         {}, 1),
    ]
    for name, files, kwargs, want in cases:
        code, out = run(files, **kwargs)
        if code != want:
            errors.append(f"deps test '{name}': expected exit {want}, got {code}: {out!r}")

    # Allowlist changes, with the manifests unchanged.
    uses_allowed = pyproject("lib-allowed")
    for name, files, head, permission, want in (
        ("removing a used name's mapping and its permission in one change", uses_allowed,
         variant(allowed_repositories=["lib-allowed-2"], packages__pypi={"lib-other": "lib-other"}),
         "head", 1),
        ("removing only a used name's mapping (head list)", uses_allowed,
         variant(packages__pypi={"lib-other": "lib-other"}), "head", 1),
        ("removing only a used name's mapping (base list)", uses_allowed,
         variant(packages__pypi={"lib-other": "lib-other"}), "base", 1),
        ("removing only a used repository's permission (final head)", uses_allowed,
         variant(allowed_repositories=["lib-allowed-2"]), "head", 1),
        ("re-pointing a used name between two allowed repositories", uses_allowed,
         variant(packages__pypi={"lib-allowed": "lib-allowed-2", "lib-other": "lib-other"}), "head", 1),
        ("a pull request adding a dependency and its permission together",
         pyproject("lib-other"),
         variant(allowed_repositories=["lib-allowed", "lib-allowed-2", "lib-other"]), "base", 1),
        ("the same change judged by its own list on the final head",
         pyproject("lib-other"),
         variant(allowed_repositories=["lib-allowed", "lib-allowed-2", "lib-other"]), "head", 0),
        ("a head-only mapping of a bare name to a repository not allowed (base list)",
         pyproject("newname"),
         variant(packages__pypi={"lib-allowed": "lib-allowed", "lib-other": "lib-other",
                                 "newname": "lib-other"}), "base", 1),
        ("a head-only mapping of a bare name to a repository not allowed (head list)",
         pyproject("newname"),
         variant(packages__pypi={"lib-allowed": "lib-allowed", "lib-other": "lib-other",
                                 "newname": "lib-other"}), "head", 1),
        ("a head-only mapping that vouches for a new @org package (base list)",
         npm(dependencies={f"@{org}/new": "1"}),
         variant(packages__npm={f"@{org}/lib-allowed": "lib-allowed", f"@{org}/new": "lib-allowed"}),
         "base", 1),
        ("a separate allowlist pull request removing a permission still in use",
         uses_allowed, variant(allowed_repositories=["lib-allowed-2"]), "base", 1),
        ("removing an unused mapping and permission", pyproject("pycose"),
         variant(allowed_repositories=["lib-allowed"], packages__pypi={"lib-allowed": "lib-allowed"}),
         "head", 0),
    ):
        code, out = run(files, head=head, permission=permission)
        if code != want:
            errors.append(f"deps test '{name}': expected exit {want}, got {code}: {out!r}")

    # Ownership takes the union of the maps: with the mapping and the permission
    # both gone, the name still belongs to its repository, so the permission
    # problem is reported, not only the removed mapping.
    code, out = run(uses_allowed, head=variant(allowed_repositories=["lib-allowed-2"],
                                               packages__pypi={"lib-other": "lib-other"}))
    if code != 1 or "lib-allowed belongs to" not in out:
        errors.append(f"deps test 'union ownership': expected the permission problem, got {code}: {out!r}")

    # A missing or invalid allowlist is a configuration error (exit 2).
    dup = json.dumps(base_allow)[:-1] + ', "allowed_repositories": []}'
    norm_dup = variant(packages__pypi={"lib-other": "lib-other", "Lib_Other": "lib-other"})
    for name, kwargs in (
        ("a missing head allowlist", {"head": None}),
        ("a missing base allowlist", {"base": None}),
        ("an allowlist that is not JSON", {"head": "{not json"}),
        ("an allowlist with a duplicate key", {"head": dup}),
        ("an allowlist with a name listed twice after normalization", {"head": norm_dup}),
        ("an allowlist without allowed_repositories", {"head": variant(allowed_repositories=None)}),
        ("an allowlist missing a registry", {"base": variant(packages__go=None)}),
        ("an allowlist with an unknown key", {"head": variant(extra=[])}),
    ):
        code, out = run(pyproject("pycose"), **kwargs)
        if code != 2:
            errors.append(f"deps test '{name}': expected exit 2, got {code}: {out!r}")

    # A name or path from the pull request prints on one line: a newline in it
    # cannot start a workflow command.
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / ".github").mkdir()
        (root / ALLOWLIST_PATH).write_text(json.dumps(base_allow), encoding="utf-8")
        odd = root / "x\n::warning::injected"
        try:
            odd.mkdir()
        except OSError:
            odd = None
        if odd is not None:
            (odd / "package.json").write_text(
                json.dumps({"dependencies": {"lib-stub\n::error::injected": "1", "lib-stub": "1"}}),
                encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = _deps_main([str(root)])
            text = out.getvalue()
            if code != 1 or "\\x0a::warning::injected" not in text:
                errors.append(f"deps test 'control characters in output': got {code}: {text!r}")
            for line in text.splitlines():
                if line.lstrip().startswith("::"):
                    errors.append(f"deps test 'workflow command in output': {line!r}")
        # The legacy "##[" marker, which the runner finds anywhere in a line.
        legacy = root / "##[warning]probe"
        try:
            legacy.mkdir()
        except OSError:
            legacy = None
        if legacy is not None:
            (legacy / "package.json").write_text(
                json.dumps({"dependencies": {"##[error]x": "github:" + org + "/lib-other"}}),
                encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = _deps_main([str(root)])
            if code != 1 or "##[" in out.getvalue():
                errors.append(f"deps test 'legacy workflow command marker': got {code}: {out.getvalue()!r}")
        # The same without a newline: a path that itself starts with "::".
        cmd = root / "::warning::injected"
        try:
            cmd.mkdir()
        except OSError:
            cmd = None
        if cmd is not None:
            (cmd / "package.json").write_text(json.dumps({"dependencies": {"lib-stub": "1"}}),
                                              encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = _deps_main([str(root)])
            for line in out.getvalue().splitlines():
                if line.lstrip().startswith("::"):
                    errors.append(f"deps test 'workflow command in output': {line!r}")
            if code != 1:
                errors.append(f"deps test 'a path starting with ::': expected exit 1, got {code}")

    # A manifest that cannot be read safely or parsed fails rather than being skipped.
    code, out = run({"Cargo.toml": "[dependencies\n"})
    if code != 1:
        errors.append(f"deps test 'an unparseable manifest': expected exit 1, got {code}: {out!r}")
    if hasattr(os, "symlink"):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".github").mkdir()
            (root / ALLOWLIST_PATH).write_text(json.dumps(base_allow), encoding="utf-8")
            (root / "data.toml").write_text('[dependencies]\nlib-other = "1"\n', encoding="utf-8")
            os.symlink("data.toml", root / "Cargo.toml")
            with contextlib.redirect_stdout(io.StringIO()):
                code = _deps_main([str(root)])
            if code != 1:
                errors.append(f"deps test 'a symlinked manifest': expected exit 1, got {code}")

    if not repo_check:
        return errors
    # This checkout's own manifests pass against its own allowlist.
    repo = Path(__file__).resolve().parents[1]
    with contextlib.redirect_stdout(io.StringIO()) as out:
        code = _deps_main([str(repo)])
    if code != 0:
        errors.append(f"deps test 'this repository's manifests': expected exit 0, got {code}: {out.getvalue()!r}")
    return errors


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv

    if argv and argv[0] == "--self-test":
        if argv[1:] not in ([], ["--synthetic"]):
            print("usage: neutrality_scan.py --self-test [--synthetic]", file=sys.stderr)
            return 2
        _run_self_tests(repo_check=argv[1:] != ["--synthetic"])
        return 0
    if argv and argv[0] == "--deps":
        return _deps_main(argv[1:])

    root = Path(argv[0]) if argv else Path(".")
    pattern, allow = _load_config()
    offenders = scan(root, pattern, allow)
    if offenders:
        if not _reveal_matches():
            # Every CI run: verdict only. The location count is the same oracle
            # at lower resolution, so it is withheld too.
            print(CI_VERDICT)
            return 1
        # "location(s)", not "hit(s)": a redacted entry collapses every hit on a
        # line into one entry carrying its own count, so entry count == hit
        # count only on a revealing run.
        print(
            f"NEUTRALITY VIOLATION: reserved vocabulary present "
            f"({len(offenders)} location(s)):"
        )
        for o in offenders:
            print(f"  {o}")
        print("\nThis public repo must carry none of the reserved vocabulary. "
              "Remove the flagged content.")
        return 1
    print("OK: no reserved vocabulary found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
