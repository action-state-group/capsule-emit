# SPDX-License-Identifier: Apache-2.0
"""scripts/check.sh and the Rust conformance job it mirrors.

The resolve tests run the real code (check.sh's functions, its --resolve-main
entry point and rust.yml's step scripts) against local git repositories.
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK_SH = ROOT / "scripts/check.sh"
RUST_YML = ROOT / ".github/workflows/rust.yml"
DEPS = ("scitt-cose", "capsule-anchor")
BASH = shutil.which("bash")
GIT = shutil.which("git")


class CheckShPythonTests(unittest.TestCase):
    def test_every_uv_venv_requires_a_managed_python(self):
        # Without --managed-python, uv prefers an installed system Python when it
        # has no managed one, and on a Mac that is Apple's Command Line Tools
        # 3.9, whose SQLite keeps WAL files and fails a store test CI passes
        # (#508).
        script = CHECK_SH.read_text()
        calls = [line for line in script.splitlines() if re.search(r"\buv venv\b", line)]
        self.assertTrue(calls, "check.sh has no uv venv call")
        for line in calls:
            self.assertIn("--managed-python", line, line.strip())


def _function(script: str, name: str) -> str:
    """One shell function's definition: a one-line `name() { ...; }`, or from its
    `name() {` line to the first `}` line."""
    m = re.search(rf"(?m)^{name}\(\) \{{ .*; \}}\n", script) or re.search(rf"(?ms)^{name}\(\) \{{\n.*?^\}}\n", script)
    if not m:
        raise AssertionError(f"check.sh has no function {name}")
    return m.group(0)


def _git(*args, cwd=None):
    # The fixtures ignore the maintainer's git configuration (commit signing, hooks).
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    return subprocess.run([GIT, *args], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout.strip()


def _conformance_job() -> str:
    job = RUST_YML.read_text().split("\n  conformance:\n", 1)[1]
    return re.split(r"\n  [a-z-]+:\n", job, maxsplit=1)[0]


def _workdir() -> str:
    """The workflow's default working directory for `run:` steps, relative to the workspace."""
    return re.search(r"(?m)^defaults:\n  run:\n(?:    .*\n)*?    working-directory: (\S+)\n", RUST_YML.read_text()).group(1)


def _step(job: str, name: str) -> str:
    """The text of the conformance step called `name`, up to the next step."""
    marker = f"      - name: {name}\n"
    if marker not in job:
        raise AssertionError(f"rust.yml conformance has no step {name!r}")
    return job.split(marker, 1)[1].split("\n      - ", 1)[0]


def _step_env(step: str) -> dict:
    """A step's `env:` map, as written (expressions unevaluated)."""
    block = step.split("env:\n", 1)[1].split("run: |", 1)[0]
    return dict(re.findall(r"(?m)^\s+([A-Z_]+): (.+)$", block))


def _run_block(step: str) -> str:
    """A step's `run: |` block, dedented."""
    body = step.split("run: |\n", 1)[1]
    lines = [line[10:] if line.startswith(" " * 10) else line.strip() for line in body.splitlines()]
    return "\n".join(lines) + "\n"


@unittest.skipUnless(BASH and GIT, "needs bash and git")
class ResolveMainTests(unittest.TestCase):
    """Internal test dependencies follow main at run time (capsule-emit#560)."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.base = self.dir / "remotes"
        for name in DEPS:
            self._commit(name, "first")

    def _commit(self, name: str, msg: str) -> str:
        repo = self.base / f"{name}.git"
        if not repo.exists():
            repo.mkdir(parents=True)
            _git("init", "-q", "-b", "main", cwd=repo)
            _git("config", "uploadpack.allowAnySHA1InWant", "true", cwd=repo)
        (repo / "f").write_text(f"{name} {msg}")
        _git("add", "f", cwd=repo)
        _git("commit", "-q", "-m", msg, cwd=repo)
        return _git("rev-parse", "HEAD", cwd=repo)

    def _main(self, name: str) -> str:
        return _git("rev-parse", "main", cwd=self.base / f"{name}.git")

    def _env(self) -> dict:
        return {**os.environ, "CHECK_GIT_BASE": self.base.as_uri()}

    # ---- scripts/check.sh --------------------------------------------------

    def _harness(self, stub_dir: Path) -> Path:
        """A script with check.sh's real resolve, checkout, step and
        rust_conformance functions; the build and install commands it reaches
        after the checkouts are stubs that log their calls."""
        script = CHECK_SH.read_text()
        git_base = re.search(r"(?m)^git_base=.*$", script).group(0)
        funcs = "".join(_function(script, f) for f in (
            "resolve_ref", "resolve_main", "checkout", "checkout_main", "step", "rust_conformance"))
        calls = self.dir / "calls"
        stub_dir.mkdir(exist_ok=True)
        for tool in ("cargo",):
            stub = stub_dir / tool
            stub.write_text(f'#!/bin/sh\necho "{tool} $*" >> "{calls}"\n')
            stub.chmod(0o755)
        h = self.dir / "harness.sh"
        h.write_text(f"""set -uo pipefail
repo="$FAKE_REPO" cache="$FAKE_CACHE" tmp="$FAKE_TMP" lane=rust
mkdir -p "$repo/python" "$repo/rust" "$cache" "$tmp/results"
{git_base}
venv() {{
  mkdir -p "$tmp/venv/bin"
  printf '#!/bin/sh\\necho "pip $*" >> "{calls}"\\n' > "$tmp/venv/bin/pip"
  printf '#!/bin/sh\\necho "python $*" >> "{calls}"\\n' > "$tmp/venv/bin/python"
  chmod +x "$tmp/venv/bin/pip" "$tmp/venv/bin/python"
  echo "$tmp/venv"
}}
{funcs}
step "rust conformance" rust_conformance
""")
        return h

    def _check_run(self, cache: Path) -> tuple:
        """One check.sh rust conformance step; returns (results, stderr, calls)."""
        run = self.dir / f"run{len(list(self.dir.glob('run*')))}"
        stubs = self.dir / "stubs"
        h = self._harness(stubs)
        calls = self.dir / "calls"
        calls.write_text("")
        env = {**self._env(), "FAKE_REPO": str(run / "repo"), "FAKE_CACHE": str(cache),
               "FAKE_TMP": str(run / "tmp"), "PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}"}
        p = subprocess.run([BASH, str(h)], env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL)
        self.assertEqual(p.returncode, 0, p.stderr)
        return (run / "tmp/results/rust").read_text(), p.stderr, calls.read_text()

    def test_check_sh_follows_an_advanced_main_and_records_the_commits_used(self):
        cache = self.dir / "cache"
        results, err, calls = self._check_run(cache)
        first = {n: self._main(n) for n in DEPS}
        self.assertRegex(results, r"(?m)^ok    rust conformance ")
        used = (f"used  rust conformance: action-state-group/scitt-cose main {first['scitt-cose']}, "
                f"action-state-group/capsule-anchor main {first['capsule-anchor']}\n")
        self.assertIn(used, results)
        for n in DEPS:
            self.assertIn(f"{n}.git refs/heads/main resolved to {first[n]}", err)
        self.assertIn("pip install -q .", calls)
        self.assertIn(f"{cache}/capsule-anchor-{first['capsule-anchor']}", calls)

        # main moves on: the next run records and installs the new commit
        new = self._commit("capsule-anchor", "second")
        self.assertNotEqual(new, first["capsule-anchor"])
        results, err, calls = self._check_run(cache)
        self.assertIn(f"action-state-group/capsule-anchor main {new}\n", results)
        self.assertIn(f"{cache}/capsule-anchor-{new}", calls)
        self.assertIn(f"action-state-group/scitt-cose main {first['scitt-cose']},", results)

    def test_check_sh_resolve_failure_fails_the_named_step_before_any_install(self):
        shutil.rmtree(self.base / "capsule-anchor.git")
        results, err, calls = self._check_run(self.dir / "cache")
        self.assertRegex(results, r"(?m)^FAIL  rust conformance \(.*exit 1\)$")
        self.assertNotIn("used  ", results)
        self.assertIn("check.sh: git ls-remote", err)
        self.assertEqual(calls, "")

    def test_check_sh_missing_main_fails_the_named_step(self):
        _git("branch", "-q", "-m", "main", "trunk", cwd=self.base / "scitt-cose.git")
        results, err, calls = self._check_run(self.dir / "cache")
        self.assertRegex(results, r"(?m)^FAIL  rust conformance ")
        self.assertIn("check.sh: cannot resolve refs/heads/main of", err)
        self.assertEqual(calls, "")

    def test_check_sh_checkout_failure_fails_the_named_step(self):
        # main resolves, but its checkout cannot be made: the cache is a file
        cache = self.dir / "cache-file"
        cache.write_text("")
        results, err, calls = self._check_run(cache)
        self.assertRegex(results, r"(?m)^FAIL  rust conformance ")
        self.assertIn("refs/heads/main resolved to", err)
        self.assertNotIn("used  ", results)
        self.assertEqual(calls, "")

    def test_check_sh_cached_checkout_not_at_the_commit_fails(self):
        cache = self.dir / "cache"
        self._check_run(cache)
        sha = self._main("scitt-cose")
        cached = cache / f"scitt-cose-{sha}"
        self._commit("scitt-cose", "elsewhere")
        _git("fetch", "-q", self.base.joinpath("scitt-cose.git").as_uri(), "main", cwd=cached)
        _git("checkout", "-q", "FETCH_HEAD", cwd=cached)
        _git("reset", "-q", "--hard", sha, cwd=self.base / "scitt-cose.git")
        results, err, calls = self._check_run(cache)
        self.assertRegex(results, r"(?m)^FAIL  rust conformance ")
        self.assertIn(f"is not at {sha}", err)
        self.assertEqual(calls, "")

    def test_check_sh_resolve_main_entry_point(self):
        p = subprocess.run([BASH, str(CHECK_SH), "--resolve-main", *DEPS], env=self._env(),
                           capture_output=True, text=True, stdin=subprocess.DEVNULL)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, f"scitt_cose={self._main('scitt-cose')}\ncapsule_anchor={self._main('capsule-anchor')}\n")
        p = subprocess.run([BASH, str(CHECK_SH), "--resolve-main", "scitt-cose", "absent"], env=self._env(),
                           capture_output=True, text=True, stdin=subprocess.DEVNULL)
        self.assertEqual(p.returncode, 1)
        self.assertIn("check.sh: git ls-remote", p.stderr)

    # ---- rust.yml ----------------------------------------------------------

    def test_ci_resolves_each_main_once_with_check_sh_and_checks_out_that_commit(self):
        job = _conformance_job()
        resolve = _step(job, "Resolve scitt-cose and capsule-anchor main once for the run")
        self.assertIn("id: resolve", resolve)
        self.assertIn('"$GITHUB_WORKSPACE/scripts/check.sh" --resolve-main scitt-cose capsule-anchor >> "$GITHUB_OUTPUT"', resolve)
        self.assertIn("::error::Resolve scitt-cose and capsule-anchor main once for the run", resolve)
        self.assertEqual(job.count("--resolve-main scitt-cose capsule-anchor"), 1, "the job resolves more than once")
        record_env = _step_env(_step(job, "Record the scitt-cose and capsule-anchor commits this run used"))
        for name in DEPS:
            out = name.replace("-", "_")
            # each named checkout, and the record step's variable for it, take that repository's own output
            checkout = _step(job, f"Check out {name} at the resolved main")
            self.assertRegex(checkout, rf"repository: action-state-group/{name}\n\s+ref: \$\{{\{{ steps\.resolve\.outputs\.{out} \}}\}}\n\s+path: ext/{name}\n")
            self.assertEqual(record_env[f"{out.upper()}_SHA"], f"${{{{ steps.resolve.outputs.{out} }}}}")
        self.assertEqual(len(record_env), len(DEPS))
        self.assertNotRegex(job, r"\bref: [0-9a-f]{40}\b", "the conformance job pins a commit")
        # the record step comes after both checkouts and before anything uses them
        order = [job.index(s) for s in ("id: resolve", "path: ext/scitt-cose", "path: ext/capsule-anchor",
                                         "Record the scitt-cose and capsule-anchor commits this run used",
                                         "actions/setup-go@")]
        self.assertEqual(order, sorted(order))
        # check.sh changes run this workflow, since its resolver is check.sh's
        self.assertEqual(RUST_YML.read_text().count('"scripts/check.sh"'), 2)

    def _ci_run(self, workdir: Path) -> tuple:
        """rust.yml's resolve step, the checkouts actions/checkout makes, then
        its record step; returns (record step result, summary)."""
        job = _conformance_job()
        out, summary = self.dir / "output", self.dir / "summary"
        out.write_text("")
        summary.write_text("")
        # Each step runs as Actions runs it: in the workflow's default working
        # directory, with GITHUB_WORKSPACE at the checkout.
        env = {**self._env(), "GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(summary), "GITHUB_WORKSPACE": str(ROOT)}
        resolve = _run_block(_step(job, "Resolve scitt-cose and capsule-anchor main once for the run"))
        p = subprocess.run([BASH, "-e", "-c", resolve], cwd=ROOT / _workdir(), env=env, capture_output=True, text=True,
                           stdin=subprocess.DEVNULL)
        self.assertEqual(p.returncode, 0, p.stderr)
        outputs = dict(line.split("=", 1) for line in out.read_text().splitlines())
        for name in DEPS:
            dest = workdir / "ext" / name
            shutil.rmtree(dest, ignore_errors=True)
            dest.mkdir(parents=True)
            _git("init", "-q", cwd=dest)
            _git("fetch", "-q", "--depth", "1", (self.base / f"{name}.git").as_uri(), outputs[name.replace("-", "_")], cwd=dest)
            _git("checkout", "-q", "FETCH_HEAD", cwd=dest)
        record = _step(job, "Record the scitt-cose and capsule-anchor commits this run used")
        env["GITHUB_WORKSPACE"] = str(workdir)
        (workdir / _workdir()).mkdir(parents=True, exist_ok=True)
        for var, expr in _step_env(record).items():
            env[var] = outputs[re.fullmatch(r"\$\{\{ steps\.resolve\.outputs\.(\w+) \}\}", expr).group(1)]
        p = subprocess.run([BASH, "-e", "-c", _run_block(record)], cwd=workdir / _workdir(), env=env, capture_output=True,
                           text=True, stdin=subprocess.DEVNULL)
        return p, summary.read_text()

    def test_ci_follows_an_advanced_main_and_records_the_commits_used(self):
        work = self.dir / "work"
        p, summary = self._ci_run(work)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        for name in DEPS:
            self.assertIn(f"- action-state-group/{name} main at `{self._main(name)}`", summary)
        old = self._main("scitt-cose")
        new = self._commit("scitt-cose", "second")
        p, summary = self._ci_run(work)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn(f"- action-state-group/scitt-cose main at `{new}`", summary)
        self.assertNotIn(old, summary)

    def test_ci_resolve_failure_names_the_step(self):
        _git("branch", "-q", "-m", "main", "trunk", cwd=self.base / "capsule-anchor.git")
        resolve = _run_block(_step(_conformance_job(), "Resolve scitt-cose and capsule-anchor main once for the run"))
        out = self.dir / "output"
        p = subprocess.run([BASH, "-e", "-c", resolve], cwd=ROOT / _workdir(),
                           env={**self._env(), "GITHUB_OUTPUT": str(out), "GITHUB_WORKSPACE": str(ROOT)},
                           capture_output=True, text=True, stdin=subprocess.DEVNULL)
        self.assertEqual(p.returncode, 1)
        self.assertIn("::error::Resolve scitt-cose and capsule-anchor main once for the run", p.stdout)
        self.assertIn("cannot resolve refs/heads/main of", p.stderr)

    def test_ci_record_step_fails_naming_itself_when_a_checkout_is_not_at_the_resolved_commit(self):
        record = _run_block(_step(_conformance_job(), "Record the scitt-cose and capsule-anchor commits this run used"))
        work = self.dir / "work"
        self._ci_run(work)
        summary = self.dir / "summary"
        env = {**os.environ, "GITHUB_STEP_SUMMARY": str(summary), "GITHUB_WORKSPACE": str(work),
               "SCITT_COSE_SHA": self._main("scitt-cose"), "CAPSULE_ANCHOR_SHA": "0" * 40}
        p = subprocess.run([BASH, "-e", "-c", record], cwd=work / _workdir(), env=env, capture_output=True, text=True,
                           stdin=subprocess.DEVNULL)
        self.assertEqual(p.returncode, 1)
        self.assertIn("::error::Record the scitt-cose and capsule-anchor commits this run used: ext/capsule-anchor", p.stdout)
        # an empty output (resolve skipped) fails the same way
        env["CAPSULE_ANCHOR_SHA"] = ""
        p = subprocess.run([BASH, "-e", "-c", record], cwd=work / _workdir(), env=env, capture_output=True, text=True,
                           stdin=subprocess.DEVNULL)
        self.assertEqual(p.returncode, 1)


if __name__ == "__main__":
    unittest.main()
