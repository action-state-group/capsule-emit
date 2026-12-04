# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/check_otel_docs.py, against a local git repository."""

from __future__ import annotations

import contextlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_otel_docs  # noqa: E402

QUICKSTART = (
    'from capsule_emit import seal\n\nrecord = seal({"claim_id": "C-1042"})\nprint(record.capsule_id)\n'
)


def git(where: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(where), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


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
        git(self.repo, "add", "otel/quickstart.py")
        git(
            self.repo,
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "commit",
            "--quiet",
            "-m",
            "one",
        )
        self.sha = git(self.repo, "rev-parse", "HEAD")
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
        git(self.repo, "add", "otel")
        git(
            self.repo,
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "commit",
            "--quiet",
            "-m",
            "all",
        )
        self.sha = git(self.repo, "rev-parse", "HEAD")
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
        git(self.repo, "add", "otel")
        git(
            self.repo,
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "commit",
            "--quiet",
            "-m",
            "opts",
        )
        self.sha = git(self.repo, "rev-parse", "HEAD")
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
        self.assertIn("under '### Option 2: two' it quotes capsule-examples/otel/one/q.py", problems[0])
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
        self.assertIn("does not link a line range", problems[0])

    def test_block_at_end_without_link_fails(self) -> None:
        problems = self.run_check("```python\nfrom capsule_emit import seal\n```\n")
        self.assertIn("no source link", problems[0])

    def test_unclosed_block_fails(self) -> None:
        problems = self.run_check(f"```python\nfrom capsule_emit import seal\n{self.link(1, 1)}\n")
        self.assertIn("no source link", problems[0])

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
        git(
            self.repo,
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "commit",
            "--quiet",
            "-am",
            "two",
        )
        second = git(self.repo, "rev-parse", "HEAD")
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

    def test_page_without_blocks_fails(self) -> None:
        self.assertEqual(self.run_check("# Page\n"), ["the page has no code blocks"])


if __name__ == "__main__":
    unittest.main()
