# SPDX-License-Identifier: Apache-2.0
"""scripts/check.sh builds its virtual environments on uv-managed Pythons."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class CheckShPythonTests(unittest.TestCase):
    def test_every_uv_venv_requires_a_managed_python(self):
        # Without --managed-python, uv prefers an installed system Python when it
        # has no managed one, and on a Mac that is Apple's Command Line Tools
        # 3.9, whose SQLite keeps WAL files and fails a store test CI passes
        # (#508).
        script = (ROOT / "scripts/check.sh").read_text()
        calls = [line for line in script.splitlines() if re.search(r"\buv venv\b", line)]
        self.assertTrue(calls, "check.sh has no uv venv call")
        for line in calls:
            self.assertIn("--managed-python", line, line.strip())


if __name__ == "__main__":
    unittest.main()
