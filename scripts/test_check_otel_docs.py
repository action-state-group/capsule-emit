# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/check_otel_docs.py, against a local git repository."""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_otel_docs  # noqa: E402

QUICKSTART = (
    'from capsule_emit import seal\n\nrecord = seal({"claim_id": "C-1042"})\nprint(record.capsule_id)\n'
)


def git(where: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(where), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def commit(where: Path, message: str) -> str:
    git(where, "add", "-A")
    git(where, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "--quiet", "-m", message)
    return git(where, "rev-parse", "HEAD")


class CheckOtelDocsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.repo = root / "capsule-examples"
        self.repo.mkdir()
        git(self.repo, "init", "--quiet")
        (self.repo / "otel").mkdir()
        (self.repo / "otel" / "quickstart.py").write_text(QUICKSTART, encoding="utf-8")
        self.sha = commit(self.repo, "one")
        self.page = root / "README.md"

    def link(self, start: int, end: int, sha: str = "", path: str = "otel/quickstart.py") -> str:
        return (
            f"From [`{path}`](https://github.com/action-state-group/capsule-examples/blob/"
            f"{sha or self.sha}/{path}#L{start}-L{end})."
        )

    def run_check(self, page: str, options: object = None) -> list:
        self.page.write_text(page, encoding="utf-8")
        sources = check_otel_docs.Sources({"capsule-examples": self.repo})
        try:
            problems = check_otel_docs.check_page(page, sources, options or {})
        finally:
            sources.close()
        return problems

    def test_exact_quote_passes(self) -> None:
        page = f'# Page\n\n```python\nrecord = seal({{"claim_id": "C-1042"}})\nprint(record.capsule_id)\n```\n\n{self.link(3, 4)}\n'
        self.assertEqual(self.run_check(page), [])

    def test_main_exit_status(self) -> None:
        for directory in check_otel_docs.OPTION_SECTIONS.values():
            (self.repo / directory).mkdir(parents=True, exist_ok=True)
            (self.repo / directory / "quickstart.py").write_text(QUICKSTART, encoding="utf-8")
        self.sha = commit(self.repo, "more")
        good = "".join(
            f"{heading} x\n\n```python\nfrom capsule_emit import seal\n```\n"
            f"{self.link(1, 1, path=directory + 'quickstart.py')}\n\n"
            for heading, directory in check_otel_docs.OPTION_SECTIONS.items()
        )
        self.page.write_text(good, encoding="utf-8")
        args = [str(self.page), "--source", f"capsule-examples={self.repo}"]
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(check_otel_docs.main(args), 0)
        self.page.write_text(good.replace("seal\n", "sea1\n", 1), encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(check_otel_docs.main(args), 1)
        self.assertIn("sea1", err.getvalue())

    def test_option_quoting_another_option_fails(self) -> None:
        options = {"### Option 1:": "otel/one/", "### Option 2:": "otel/two/"}
        for name in ("one", "two"):
            (self.repo / "otel" / name).mkdir()
            (self.repo / "otel" / name / "q.py").write_text(f"{name}\n", encoding="utf-8")
        self.sha = commit(self.repo, "more")
        right = (
            f"### Option 1: one\n\n```\none\n```\n{self.link(1, 1, path='otel/one/q.py')}\n\n"
            f"### Option 2: two\n\n```\ntwo\n```\n{self.link(1, 1, path='otel/two/q.py')}\n"
        )
        self.assertEqual(self.run_check(right, options), [])
        swapped = right.replace(
            "```\ntwo\n```\n" + self.link(1, 1, path="otel/two/q.py"),
            "```\none\n```\n" + self.link(1, 1, path="otel/one/q.py"),
        )
        problems = self.run_check(swapped, options)
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("under '### Option 2:' it quotes capsule-examples/otel/one/q.py", problems[0])
        self.assertIn("no code block under a '### Option 2:' heading", problems[1])
        missing = right.split("### Option 2")[0]
        problems = self.run_check(missing, options)
        self.assertEqual(
            problems, ["no code block under a '### Option 2:' heading quotes capsule-examples/otel/two/"]
        )

    def test_indented_code_block_fails(self) -> None:
        page = f"```python\nfrom capsule_emit import seal\n```\n{self.link(1, 1)}\n\n    seal({{}})\n"
        self.assertEqual(
            self.run_check(page), ["line 6: an indented code block; use a fenced block with a source link"]
        )

    def test_indentation_inside_fence_is_compared(self) -> None:
        good = f'```python\nrecord = seal({{"claim_id": "C-1042"}})\n```\n{self.link(3, 3)}\n'
        self.assertEqual(self.run_check(good), [])
        indented = good.replace("```python\nrecord", "```python\n    record")
        problems = self.run_check(indented)
        # One problem: the block differs. Indentation inside a fence is not an indented code block.
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("differs from", problems[0])

    def test_one_character_change_fails(self) -> None:
        page = f'```python\nrecord = seal({{"claim_id": "C-1043"}})\n```\n{self.link(3, 3)}\n'
        problems = self.run_check(page)
        self.assertEqual(len(problems), 1)
        self.assertIn("differs from", problems[0])
        self.assertIn("C-1043", problems[0])

    def test_whitespace_change_fails(self) -> None:
        page = f'```python\nrecord = seal({{"claim_id": "C-1042"}}) \n```\n{self.link(3, 3)}\n'
        self.assertEqual(len(self.run_check(page)), 1)

    def test_extra_or_missing_line_fails(self) -> None:
        page = f"```python\nfrom capsule_emit import seal\n```\n{self.link(1, 2)}\n"
        problems = self.run_check(page)
        self.assertEqual(len(problems), 1)
        self.assertIn("the block has 1 lines, the range 2", problems[0])

    def test_block_without_link_fails(self) -> None:
        page = "```python\nfrom capsule_emit import seal\n```\n\nSome prose.\n"
        problems = self.run_check(page)
        self.assertEqual(len(problems), 1)
        self.assertIn("is not 'From [...](<pinned line range>).'", problems[0])

    def test_block_at_end_without_link_fails(self) -> None:
        problems = self.run_check("```python\nfrom capsule_emit import seal\n```\n")
        self.assertIn("'(end of page)'", problems[0])

    def test_unclosed_block_fails(self) -> None:
        # An unclosed fence runs to the end of the page, the link inside it.
        problems = self.run_check(f"```python\nfrom capsule_emit import seal\n{self.link(1, 1)}\n")
        self.assertIn("'(end of page)'", problems[0])

    def test_tab_indented_closing_fence_does_not_close(self) -> None:
        # CommonMark reads a tab as four columns: this does not close the
        # fence, so the link renders inside the block.
        problems = self.run_check(f"```python\nfrom capsule_emit import seal\n\t```\n{self.link(1, 1)}\n")
        self.assertIn("'(end of page)'", problems[0])

    def test_branch_link_fails(self) -> None:
        page = (
            f"```python\nfrom capsule_emit import seal\n```\n{self.link(1, 1)}\n\n"
            "See [the quickstarts](https://github.com/action-state-group/capsule-examples/tree/main/otel).\n"
        )
        problems = self.run_check(page)
        self.assertEqual(problems, ["capsule-examples is linked at 'main', not at a full commit SHA"])

    def test_branch_line_range_fails(self) -> None:
        page = (
            "```python\nfrom capsule_emit import seal\n```\n"
            "From https://github.com/action-state-group/capsule-examples/blob/main/otel/quickstart.py#L1-L1\n"
        )
        problems = self.run_check(page)
        self.assertEqual(len(problems), 2)

    def test_two_commits_fail(self) -> None:
        (self.repo / "otel" / "quickstart.py").write_text(QUICKSTART + "# two\n", encoding="utf-8")
        second = commit(self.repo, "two")
        page = (
            f"```python\nfrom capsule_emit import seal\n```\n{self.link(1, 1)}\n\n"
            f"```python\n# two\n```\n{self.link(5, 5, sha=second)}\n"
        )
        problems = self.run_check(page)
        self.assertEqual(len(problems), 1)
        self.assertIn("more than one commit", problems[0])

    def test_range_past_end_fails(self) -> None:
        problems = self.run_check(f"```python\nx\n```\n{self.link(4, 5)}\n")
        self.assertIn("the file has only 4 lines", problems[0])

    def test_missing_file_fails(self) -> None:
        problems = self.run_check(f"```python\nx\n```\n{self.link(1, 1, path='otel/nope.py')}\n")
        self.assertIn("cannot read the source", problems[0])

    def test_unknown_commit_fails(self) -> None:
        problems = self.run_check(f"```python\nx\n```\n{self.link(1, 1, sha='0' * 40)}\n")
        self.assertIn("cannot read the source", problems[0])

    def test_tilde_fence_and_longer_fence(self) -> None:
        page = (
            f"~~~python\nfrom capsule_emit import seal\n~~~\n{self.link(1, 1)}\n\n"
            f"````md\n```\n````\n{self.link(1, 1)}\n"
        )
        problems = self.run_check(page)
        self.assertEqual(len(problems), 1)
        self.assertIn("code block at line 6", problems[0])

    def test_fence_in_quote_list_or_indented_fails(self) -> None:
        good = f"```python\nfrom capsule_emit import seal\n```\n{self.link(1, 1)}\n\n"
        for bad in ("> ```python\n> x\n> ```\n", "- ```python\n  x\n  ```\n", "  ```python\n  x\n  ```\n"):
            with self.subTest(bad=bad):
                problems = self.run_check(good + bad)
                self.assertTrue(problems, bad)
                self.assertRegex(problems[0], "a code fence inside a list or a quote|an indented code fence")

    def test_source_line_must_be_exactly_a_link(self) -> None:
        url = self.link(1, 1)[len("From [`otel/quickstart.py`](") : -2]
        for bad in (
            f"<!-- {self.link(1, 1)} -->",
            f"From [x]({url}junk).",
            f"From [x]({url}) and more.",
            f"See [x]({url}).",
            f"From [x\\]({url}).",
        ):
            with self.subTest(bad=bad):
                problems = self.run_check(f"```python\nfrom capsule_emit import seal\n```\n{bad}\n")
                # The HTML comment is also raw HTML, reported on its own.
                self.assertEqual(len(problems), 2 if bad.startswith("<!--") else 1, problems)
                self.assertIn("is not 'From [...](<pinned line range>).'", problems[-1])

    def test_line_zero_is_not_a_range(self) -> None:
        problems = self.run_check(f"```python\n```\n{self.link(0, 1)}\n")
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("not a line range", problems[0])

    def test_subheading_stays_in_its_option(self) -> None:
        options = {"### Option 1:": "otel/one/", "### Option 2:": "otel/two/"}
        for name in ("one", "two"):
            (self.repo / "otel" / name).mkdir()
            (self.repo / "otel" / name / "q.py").write_text(f"{name}\n", encoding="utf-8")
        self.sha = commit(self.repo, "opts")
        one = f"```\none\n```\n{self.link(1, 1, path='otel/one/q.py')}\n\n"
        two = f"```\ntwo\n```\n{self.link(1, 1, path='otel/two/q.py')}\n\n"
        page = f"### Option 1: one\n\n{one}#### Configuration\n\n{two}### Option 2: two\n\n{two}"
        problems = self.run_check(page, options)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("under '### Option 1:' it quotes capsule-examples/otel/two/q.py", problems[0])
        # A heading of the same level ends the option: a block after it is not bound.
        page = f"### Option 1: one\n\n{one}### Other\n\n{two}### Option 2: two\n\n{two}"
        self.assertEqual(self.run_check(page, options), [])

    def test_fetches_a_pinned_commit_behind_the_branch(self) -> None:
        # The default path: no --source, the commit fetched by SHA into a
        # temporary repository, run from a directory with no .git.
        (self.repo / "otel" / "quickstart.py").write_text("changed\n", encoding="utf-8")
        commit(self.repo, "the branch moves on")
        bare = Path(self.tmp.name) / "remote"
        bare.mkdir()
        subprocess.run(
            ["git", "clone", "--quiet", "--bare", str(self.repo), str(bare / "capsule-examples")], check=True
        )
        page = f"```python\nfrom capsule_emit import seal\n```\n{self.link(1, 1)}\n\n```python\nx\n```\n{self.link(1, 1, sha='1' * 40)}\n"
        sources = check_otel_docs.Sources({}, base_url=bare.as_uri() + "/")
        elsewhere = Path(self.tmp.name) / "no-git"
        elsewhere.mkdir()
        cwd = Path.cwd()
        try:
            os.chdir(elsewhere)
            problems = check_otel_docs.check_page(page, sources, {})
            self.assertIsInstance(sources.fetched[("capsule-examples", "1" * 40)], str)
            # A second read of the failed commit reuses the recorded failure.
            with self.assertRaises(LookupError) as again:
                sources.read("capsule-examples", "1" * 40, "otel/quickstart.py")
            self.assertIn("cannot fetch capsule-examples at " + "1" * 40, str(again.exception))
        finally:
            os.chdir(cwd)
            sources.close()
        # The pinned commit behind the branch was fetched and matched; the
        # unknown one is reported (and is also a second commit).
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("more than one commit", problems[0])
        self.assertIn("code block at line 6", problems[1])
        self.assertIn("cannot fetch capsule-examples", problems[1])

    def test_raw_html_and_quoted_heading_fail(self) -> None:
        good = f"```python\nfrom capsule_emit import seal\n```\n{self.link(1, 1)}\n\n"
        problems = self.run_check(good + "<pre><code>seal()\n</code></pre>\n")
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("raw HTML", problems[0])
        problems = self.run_check(good + "Some text <pre><code>seal()</code></pre>\n")
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("raw HTML", problems[0])
        problems = self.run_check(good + "> ### Option 2: quoted\n")
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("a heading inside a list or a quote", problems[0])

    def test_quoted_heading_does_not_end_an_option(self) -> None:
        options = {"### Option 1:": "otel/one/", "### Option 2:": "otel/two/"}
        for name in ("one", "two"):
            (self.repo / "otel" / name).mkdir()
            (self.repo / "otel" / name / "q.py").write_text(f"{name}\n", encoding="utf-8")
        self.sha = commit(self.repo, "opts")
        one = f"```\none\n```\n{self.link(1, 1, path='otel/one/q.py')}\n\n"
        two = f"```\ntwo\n```\n{self.link(1, 1, path='otel/two/q.py')}\n\n"
        page = f"### Option 1: one\n\n{one}> ### Note\n\n{two}### Option 2: two\n\n{two}"
        problems = self.run_check(page, options)
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("a heading inside a list or a quote", problems[0])
        self.assertIn("under '### Option 1:' it quotes capsule-examples/otel/two/q.py", problems[1])

    def test_page_without_blocks_fails(self) -> None:
        self.assertEqual(self.run_check("# Page\n"), ["the page has no code blocks"])


SKILL = """---
name: otel-capsules
description: A test skill.
---
# Add capsules

See [the sibling](AGENTS.md), [a parent file](../README.md#top), ![a picture](img/x.png),
[a query](notes/q.md?plain=1#L2), [this file](?plain=1#L2), `[code](AGENTS.md)`,
[the options page](https://github.com/action-state-group/capsule-emit/blob/main/docs/otel/README.md),
[a section](#add-capsules), [root](/docs/a.md) and [a reference][ref].

```markdown
[not a link](inside-a-fence.md)
```

[ref]: https://example.com/ref
"""


class GuideTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.repo = root / "evidencebook-skills"
        (self.repo / "skills" / "otel-capsules").mkdir(parents=True)
        git(self.repo, "init", "--quiet")
        (self.repo / check_otel_docs.GUIDE_PATH).write_text(SKILL, encoding="utf-8")
        self.sha = commit(self.repo, "skill")
        self.base = f"https://github.com/action-state-group/evidencebook-skills/blob/{self.sha}/"

    def test_render_drops_front_matter_and_makes_links_absolute(self) -> None:
        page = check_otel_docs.render_guide(SKILL, self.sha)
        self.assertNotIn("name: otel-capsules", page)
        self.assertTrue(page.startswith("> This page is generated from the agent skill"))
        self.assertIn(f"commit `{self.sha[:12]}`", page)
        self.assertIn("--write-guide", page)
        self.assertIn(f"[the sibling]({self.base}skills/otel-capsules/AGENTS.md)", page)
        self.assertIn(f"[a parent file]({self.base}skills/README.md#top)", page)
        raw = f"https://raw.githubusercontent.com/action-state-group/evidencebook-skills/{self.sha}/"
        self.assertIn(f"![a picture]({raw}skills/otel-capsules/img/x.png)", page)
        self.assertIn(f"[a query]({self.base}skills/otel-capsules/notes/q.md?plain=1#L2)", page)
        self.assertIn("`[code](AGENTS.md)`", page)
        self.assertIn(f"[root]({self.base}docs/a.md)", page)
        self.assertIn(f"[this file]({self.base}skills/otel-capsules/SKILL.md?plain=1#L2)", page)
        self.assertIn("[ref]: https://example.com/ref", page)
        self.assertIn("[a section](#add-capsules)", page)
        self.assertIn(
            "(https://github.com/action-state-group/capsule-emit/blob/main/docs/otel/README.md)", page
        )
        self.assertIn("[not a link](inside-a-fence.md)", page)
        # Apart from the header and the rewritten targets, the body is the skill's, byte for byte.
        body = page.split("\n\n", 1)[1]
        want = SKILL.split("---\n", 2)[2]
        for target, url in (
            ("(AGENTS.md)", f"({self.base}skills/otel-capsules/AGENTS.md)"),
            ("(../README.md#top)", f"({self.base}skills/README.md#top)"),
            ("(img/x.png)", f"({raw}skills/otel-capsules/img/x.png)"),
            ("(notes/q.md?plain=1#L2)", f"({self.base}skills/otel-capsules/notes/q.md?plain=1#L2)"),
            ("(?plain=1#L2)", f"({self.base}skills/otel-capsules/SKILL.md?plain=1#L2)"),
            ("(/docs/a.md)", f"({self.base}docs/a.md)"),
        ):
            want = want.replace(target, url, 1)
        self.assertEqual(body, want)
        # Blank lines after the front matter are the body's own and stay.
        page = check_otel_docs.render_guide("---\nname: x\n---\n\n# T\n", self.sha)
        self.assertTrue(page.endswith("`).\n\n\n# T\n"), page)

    def test_render_refuses_what_it_cannot_rewrite(self) -> None:
        with self.assertRaisesRegex(ValueError, "front matter is not closed"):
            check_otel_docs.render_guide("---\nname: x\n# Title\n", self.sha)
        # A missing closing line does not end the front matter at a later rule.
        with self.assertRaisesRegex(ValueError, "line 3 is not front matter: '# Title'"):
            check_otel_docs.render_guide("---\nname: x\n# Title\n\ntext\n\n---\n\nmore\n", self.sha)
        with self.assertRaisesRegex(ValueError, "CRLF"):
            check_otel_docs.render_guide("---\r\nname: x\r\n---\r\n# T\r\n", self.sha)
        # A relative target in a form the rewrite does not read fails, never half rewritten.
        for text, error in (
            ("[a][r]\n\n[r]: notes/r.md\n", r"reference \[R\] has a relative target"),
            ("![a][d]\n\n[d]: d.png\n", r"reference \[D\] has a relative target"),
            (
                "[r]: https://example.com/a\n[r]: local.md\n\n[a][r]\n",
                r"reference \[R\] has a relative target",
            ),
            ('<picture><img src="d.png"></picture>\n', "line 3: raw HTML with a link or image"),
            ('Text <a href=" x.md">x</a>.\n', "line 3: raw HTML with a link or image"),
            ('<img SRCSET="https://example.com/1x.png 1x, local.png 2x">\n', "raw HTML with a link or image"),
            ('<img src="https://example.com/d.png">\n', "raw HTML with a link or image"),
        ):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, error):
                check_otel_docs.render_guide("# T\n\n" + text, self.sha)
        self.assertIn(
            '<span data-href="x.md">x</span>',
            check_otel_docs.render_guide('# T\n\n<span data-href="x.md">x</span>\n', self.sha),
        )
        title = '<span title="Use href= to set a link">x</span>'
        self.assertIn(title, check_otel_docs.render_guide(f"# T\n\n{title}\n", self.sha))
        with self.assertRaisesRegex(ValueError, "without changing anything else"):
            check_otel_docs.render_guide("# T\n\n[a](<a b.md>)\n", self.sha)
        with self.assertRaisesRegex(ValueError, "leaves evidencebook-skills"):
            check_otel_docs.render_guide("# T\n\n[out](../../../x.md)\n", self.sha)

    def test_check_guide(self) -> None:
        sources = check_otel_docs.Sources({"evidencebook-skills": self.repo})
        self.addCleanup(sources.close)
        good = check_otel_docs.render_guide(SKILL, self.sha)
        self.assertEqual(check_otel_docs.check_guide(good, sources, self.sha), [])
        problems = check_otel_docs.check_guide(
            good.replace("Add capsules", "Add capsu1es", 1), sources, self.sha
        )
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("line 8 is '# Add capsu1es'", problems[0])
        problems = check_otel_docs.check_guide(good.replace("\n", "\r\n", 1), sources, self.sha)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("\\r", problems[0])
        problems = check_otel_docs.check_guide(good + "\n", sources, self.sha)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("lines", problems[0])
        problems = check_otel_docs.check_guide(good, sources, "0" * 40)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("cannot generate the agent guide", problems[0])

    def test_default_invocation_checks_both_pages(self) -> None:
        examples = Path(self.tmp.name) / "capsule-examples"
        examples.mkdir()
        git(examples, "init", "--quiet")
        for directory in check_otel_docs.OPTION_SECTIONS.values():
            (examples / directory).mkdir(parents=True, exist_ok=True)
            (examples / directory / "quickstart.py").write_text(QUICKSTART, encoding="utf-8")
        examples_sha = commit(examples, "quickstarts")
        options = Path(self.tmp.name) / "README.md"
        options.write_text(
            "".join(
                f"{heading} x\n\n```python\nfrom capsule_emit import seal\n```\n"
                f"From [`q`](https://github.com/action-state-group/capsule-examples/blob/{examples_sha}/"
                f"{directory}quickstart.py#L1-L1).\n\n"
                for heading, directory in check_otel_docs.OPTION_SECTIONS.items()
            ),
            encoding="utf-8",
        )
        guide = Path(self.tmp.name) / "agent-guide.md"
        # The skill's working tree is ahead of the pin: generation reads the pinned commit.
        (self.repo / check_otel_docs.GUIDE_PATH).write_text(
            SKILL.replace("sibling", "unpinned"), encoding="utf-8"
        )
        sources = ["--source", f"capsule-examples={examples}", "--source", f"evidencebook-skills={self.repo}"]
        patches = (
            mock.patch.object(check_otel_docs, "DEFAULT_PAGE", options),
            mock.patch.object(check_otel_docs, "GUIDE_PAGE", guide),
            mock.patch.object(check_otel_docs, "GUIDE_SHA", self.sha),
        )
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            err = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            self.assertEqual(check_otel_docs.main(sources), 1)  # the guide is missing
            self.assertIn("agent-guide.md: missing", err.getvalue())
            self.assertEqual(check_otel_docs.main(["--write-guide", *sources]), 0)
            self.assertEqual(guide.read_text(encoding="utf-8"), check_otel_docs.render_guide(SKILL, self.sha))
            self.assertEqual(check_otel_docs.main(sources), 0, err.getvalue())
            # A one-character change to the generated page fails the default invocation.
            guide.write_text(
                guide.read_text(encoding="utf-8").replace("sibling", "sib1ing", 1), encoding="utf-8"
            )
            err.truncate(0)
            self.assertEqual(check_otel_docs.main(sources), 1)
            self.assertIn("agent-guide.md: differs from what evidencebook-skills/", err.getvalue())
            self.assertIn("sib1ing", err.getvalue())
            # An explicit PAGE checks only that page, as an options page, even when it is the default one.
            guide.unlink()
            self.assertEqual(check_otel_docs.main([str(options), *sources]), 0)
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                check_otel_docs.main(["--write-guide", str(options)])
            # The default invocation still fails on the options page when the guide is right.
            self.assertEqual(check_otel_docs.main(["--write-guide", *sources]), 0)
            options.write_text(
                options.read_text(encoding="utf-8").replace("seal\n", "sea1\n", 1), encoding="utf-8"
            )
            err.truncate(0)
            self.assertEqual(check_otel_docs.main(sources), 1)
            self.assertIn("sea1", err.getvalue())
            self.assertNotIn("agent-guide.md:", err.getvalue())
            del out

    def test_the_pin_is_a_full_sha_and_the_committed_header_names_it(self) -> None:
        page = check_otel_docs.GUIDE_PAGE.read_text(encoding="utf-8")
        self.assertIn(f"/blob/{check_otel_docs.GUIDE_SHA}/{check_otel_docs.GUIDE_PATH})", page)
        self.assertRegex(check_otel_docs.GUIDE_SHA, r"^[0-9a-f]{40}$")


if __name__ == "__main__":
    unittest.main()
