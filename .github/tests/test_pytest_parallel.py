"""pytest-parallel.sh runs the database test files serially and the rest under
xdist, and fails when either part fails."""

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "pytest-parallel.sh"
# Stands in for `python`: records its arguments and the MySQL address, and fails
# the part named by FAIL.
FAKE = """#!/usr/bin/env bash
part=database
for a in "$@"; do [[ "$a" != -n ]] || part=rest; done
echo "${CAPSULE_STORAGE_TEST_MYSQL:-unset} $*" > "$OUT/$part"
[[ "${FAIL:-}" != "$part" ]]
"""


class PytestParallelTest(unittest.TestCase):
    def run_script(self, files, fail="", reports=""):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            for name, text in files.items():
                (root / "tests" / name).write_text(text)
            (root / "python").write_text(FAKE)
            (root / "python").chmod(0o755)
            env = dict(os.environ, PATH=f"{root}{os.pathsep}{os.environ['PATH']}",
                       OUT=str(root), FAIL=fail, CAPSULE_STORAGE_TEST_MYSQL="addr")
            env["PYTEST_REPORTS"] = reports
            done = subprocess.run(["bash", str(SCRIPT)], cwd=root, env=env,
                                  capture_output=True, text=True)
            code, self.stderr = done.returncode, done.stderr
            calls = {p: (root / p).read_text() for p in ("database", "rest") if (root / p).exists()}
            return code, calls

    FILES = {"test_db.py": "CAPSULE_STORAGE_TEST_MYSQL", "test_plain.py": ""}

    def test_split(self):
        code, calls = self.run_script(self.FILES)
        self.assertEqual(code, 0)
        self.assertEqual(calls["database"], "addr -m pytest -q tests/test_db.py\n")
        self.assertEqual(calls["rest"], "unset -m pytest -q -n auto --ignore=tests/test_db.py\n")

    def test_either_part_failing_fails(self):
        for part in ("database", "rest"):
            self.assertEqual(self.run_script(self.FILES, fail=part)[0], 1, part)

    def test_no_database_file_is_an_error(self):
        code, calls = self.run_script({"test_plain.py": ""})
        self.assertEqual((code, calls), (1, {}))
        self.assertIn("found no database test files", self.stderr)

    def test_reports(self):
        _, calls = self.run_script(self.FILES, reports="/r")
        self.assertIn("--junitxml=/r/database.xml", calls["database"])
        self.assertIn("--junitxml=/r/rest.xml", calls["rest"])

    def test_a_file_that_borrows_a_database_fixture_is_serial(self):
        # A file that imports a database test file gets its server fixtures; in
        # the parallel part, without the addresses, those cases would only skip.
        tests = SCRIPT.parents[2] / "python" / "tests"
        pattern = re.compile(r"CAPSULE_STORAGE_TEST_|(from|import) test_(artifact_store|sql_ledger)")
        self.assertIn(f"'{pattern.pattern}'", SCRIPT.read_text())
        sources = {p.stem: p.read_text(encoding="utf-8") for p in tests.rglob("test_*.py")}
        serial = {name for name, text in sources.items() if pattern.search(text)}
        for name, text in sources.items():
            borrowed = set(re.findall(r"^\s*(?:from|import) (test_\w+)", text, re.M)) & serial
            if borrowed:
                self.assertIn(name, serial, f"{name} imports {sorted(borrowed)}")


if __name__ == "__main__":
    unittest.main()
