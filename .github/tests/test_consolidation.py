# SPDX-License-Identifier: Apache-2.0
"""Regression checks for incoming language coverage and release isolation."""
import importlib.util
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The README may link only with plain inline links, `[text](destination)`,
# which the rewrite below makes absolute for the PyPI page. A reference-style
# definition, an angle-bracket destination or an HTML href or src would pass
# through the rewrite unchanged, so none may appear, absolute or not.
UNSUPPORTED_LINK_FORM = re.compile(
    r"^ {0,3}\[[^\]]+\]:|\]\(\s*<|\b(?:href|src)\s*=",
    re.MULTILINE | re.IGNORECASE,
)


class ConsolidationTests(unittest.TestCase):
    def test_unsupported_link_forms_are_caught(self):
        for text in ("[guide]: docs/start-here.md", "[guide]: <https://example.org/a>",
                     "[guide](<docs/a.md>)", "[guide]( <docs/a.md>)",
                     "[guide](<https://example.org/a>)", '<img src="docs/a.png">',
                     "<img src = docs/a.png>", "<A HREF='https://x/a'>"):
            self.assertRegex(text, UNSUPPORTED_LINK_FORM)
        for text in ("[guide](docs/a.md)", "[guide](https://example.org/a)",
                     "[guide](#top)", "a [bracketed] word: and more"):
            self.assertNotRegex(text, UNSUPPORTED_LINK_FORM)

    def test_python_readme_matches_root_with_absolute_links(self):
        # python/README.md is the PyPI page, where relative links do not
        # resolve: it is the root README with every repository-relative link
        # made absolute.
        root = (ROOT / "README.md").read_text()
        self.assertIsNone(UNSUPPORTED_LINK_FORM.search(root))
        root = re.sub(
            r"\]\((?!https?://|#|mailto:)",
            "](https://github.com/action-state-group/capsule-emit/blob/main/", root,
        )
        self.assertEqual(root, (ROOT / "python/README.md").read_text())

    def test_all_language_pitch_roots_and_source_exclusion(self):
        guard = load("messaging", ".github/messaging_guard.py")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for language in ("python", "rust", "go", "ts"):
                (root / language / "docs").mkdir(parents=True)
                (root / language / "README.md").write_text("Just logging\n")
                (root / language / "docs" / "guide.md").write_text("Your log, now provable\n")
                (root / language / "source.py").write_text('"Just logging"\n')
                (root / language / "CHANGELOG.md").write_text("Just logging\n")
            self.assertEqual(len(guard.scan(root)), 8)

    def test_typescript_source_scanned_with_destination_exemptions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / ".github").mkdir()
            phrase = "https://verify." + "actionstate.example"
            # The incoming tree cannot grant itself an exemption.
            (root / ".github" / "hostname_lint_allowlist.txt").write_text(phrase)
            for suffix in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".rs"):
                (root / ("source" + suffix)).write_text(phrase)
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            result = subprocess.run(
                ["python3", str(ROOT / ".github/hostname_lint.py"), str(root),
                 "--allowlist-root", str(ROOT)], capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 1)
            for suffix in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".rs"):
                self.assertIn("source" + suffix, result.stdout)
            env = {**os.environ, "NEUTRALITY_TERMS": json.dumps({"word": ["syntheticmarker"]}),
                   "NEUTRALITY_REVEAL": "false"}
            for path in root.glob("source.*"):
                path.write_text("syntheticmarker\n")
            result = subprocess.run(
                ["python3", str(ROOT / ".github/neutrality_scan.py"), str(root)],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("syntheticmarker", result.stdout + result.stderr)
            env.pop("NEUTRALITY_TERMS")
            result = subprocess.run(
                ["python3", str(ROOT / ".github/neutrality_scan.py"), str(root)],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 2)

    def test_python_store_has_its_own_release_path(self):
        # capsule-emit-store is published from its own workflow, tag namespace
        # and Release · Prepare choice, so a python/v tag never builds it.
        import json

        config = json.loads((ROOT / ".github/releases.json").read_text())
        entry = config["python-store"]
        self.assertEqual(entry["kind"], "python")
        self.assertEqual(entry["manifest"], "python-store/pyproject.toml")
        self.assertEqual(entry["tag_prefix"], "python-store/v")
        text = (ROOT / ".github/workflows" / entry["workflow"]).read_text()
        self.assertIn("startsWith(github.event.release.tag_name, 'python-store/v')", text)
        self.assertIn("startsWith(github.ref, 'refs/tags/python-store/v')", text)
        self.assertIn('check python-store "$RELEASE_TAG"', text)
        self.assertIn("python -m build python-store", text)
        self.assertIn("packages-dir: python-store/dist/", text)
        self.assertIn("environment: pypi", text)
        self.assertIn("id-token: write", text)
        self.assertNotIn("python/v", text.replace("python-store/v", ""))
        prepare = (ROOT / ".github/workflows/prepare-release.yml").read_text()
        self.assertIn("python-store", prepare.split("options: [", 1)[1].split("]", 1)[0])
        # Every configured package is a Release · Prepare choice.
        options = prepare.split("options: [", 1)[1].split("]", 1)[0].split(", ")
        self.assertEqual(sorted(options), sorted(config))

    def test_publishers_check_out_the_triggering_tag(self):
        # Without a `ref:`, actions/checkout takes the event's full tag ref and
        # SHA and refuses a tag that moved. A short tag name resolves to a
        # same-named branch first.
        workflows = ROOT / ".github/workflows"
        publishers = {path.name: path.read_text() for path in workflows.glob("publish-*.yml")}
        self.assertIn("publish-rust.yml", publishers)
        for name, text in sorted(publishers.items()):
            with self.subTest(workflow=name):
                code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
                steps = [s for s in re.split(r"(?m)^      - ", code) if "actions/checkout@" in s]
                self.assertEqual(len(steps), code.count("actions/checkout@"))
                own = []
                for step in steps:
                    repository = re.search(r"\brepository:[ \t]*(.+)", step)
                    if repository is None or repository.group(1).strip() in (
                            "action-state-group/capsule-evidence", "${{ github.repository }}"):
                        own.append(step)
                self.assertEqual(len(own), 2 if name == "publish-rust.yml" else 1)
                for step in own:
                    # The key may be quoted in YAML.
                    self.assertNotRegex(step, r"""\bref["']?[ \t]*:""")
        tag_release = (workflows / "tag-release.yml").read_text()
        self.assertEqual(
            [line.strip() for line in tag_release.splitlines() if line.strip().startswith("gh workflow run")],
            ['gh workflow run "$workflow" --ref "refs/tags/$tag"'])

    def test_publishers_route_only_their_own_tag_namespace(self):
        workflows = ROOT / ".github/workflows"
        routes = {
            "publish-python.yml": "startsWith(github.event.release.tag_name, 'python/v')",
            "publish-ts.yml": "startsWith(github.event.release.tag_name, 'ts/v')",
            "publish-rust.yml": 'tags: ["crates/*-v*"]',
        }
        for name, route in routes.items():
            with self.subTest(workflow=name):
                self.assertIn(route, (workflows / name).read_text())
        # The tag guard itself is tested in .github/test_release.py.
        for name in ("publish-python.yml", "publish-ts.yml"):
            language = name.removeprefix("publish-").removesuffix(".yml")
            with self.subTest(workflow=name):
                self.assertIn(f"check {language} ", (workflows / name).read_text())
                self.assertIn("release.py", (workflows / name).read_text())
        publish_ts = (workflows / "publish-ts.yml").read_text()
        self.assertIn("ARTIFACT_MYSQL_TEST: '1'", publish_ts)
        self.assertIn('npm publish --tag "$DIST_TAG"', publish_ts)
        self.assertNotIn("run: npm publish\n", publish_ts)
