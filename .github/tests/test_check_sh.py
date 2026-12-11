# SPDX-License-Identifier: Apache-2.0
"""scripts/check.sh, its container reaper and the Rust conformance job it mirrors.

The resolve tests run the real code (check.sh's functions, its --resolve-main
entry point and rust.yml's step scripts) against local git repositories.
"""
import fcntl
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK_SH = ROOT / "scripts/check.sh"
REAP_SH = ROOT / "scripts/check-reap.sh"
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


@unittest.skipUnless(BASH and GIT and shutil.which("perl"), "needs bash, git and perl")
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
        (repo / "packages").mkdir(exist_ok=True)
        for f in ("f", "packages/f"):
            (repo / f).write_text(f"{name} {msg}")
        _git("add", "f", "packages", cwd=repo)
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
        after the checkouts are stubs that log their calls. The pip and cargo
        stubs write into capsule-anchor's source, as the install and the
        conformance server do, and log the committed file they read there."""
        script = CHECK_SH.read_text()
        git_base = re.search(r"(?m)^git_base=.*$", script).group(0)
        funcs = "".join(_function(script, f) for f in (
            "resolve_ref", "resolve_main", "exclusive", "checkout", "checkout_locked", "checkout_main",
            "export_checkout", "step",
            "rust_conformance"))
        calls = self.dir / "calls"
        stub_dir.mkdir(exist_ok=True)
        cargo = stub_dir / "cargo"
        cargo.write_text(f"""#!/bin/sh
echo "cargo $*" >> "{calls}"
[ -n "${{CAPSULE_ANCHOR_DIR:-}}" ] || exit 0
read -r got < "$CAPSULE_ANCHOR_DIR/f"
[ -n "$got" ] || exit 1
echo "served $got" >> "{calls}"
mkdir "$CAPSULE_ANCHOR_DIR/__pycache__" && : > "$CAPSULE_ANCHOR_DIR/__pycache__/m.pyc"
""")
        cargo.chmod(0o755)
        pip = stub_dir / "pip-stub"
        pip.write_text(f"""#!/bin/sh
echo "pip $*" >> "{calls}"
for src; do :; done
read -r got < "$src/f"
[ -n "$got" ] || exit 1
echo "installed $got" >> "{calls}"
for d in build packages/capsule_anchor.egg-info; do mkdir "$src/$d" && : > "$src/$d/f" || exit 1; done
""")
        pip.chmod(0o755)
        h = self.dir / "harness.sh"
        h.write_text(f"""set -uo pipefail
repo="$FAKE_REPO" cache="$FAKE_CACHE" tmp="$FAKE_TMP" lane=rust
mkdir -p "$repo/python" "$repo/rust" "$cache" "$tmp/results"
{git_base}
venv() {{
  mkdir -p "$tmp/venv/bin"
  cp "{stub_dir}/pip-stub" "$tmp/venv/bin/pip"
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

    def _assert_untouched(self, cached: Path):
        """Nothing in a cached checkout but its commit and the .done marker."""
        self.assertEqual(_git("status", "--porcelain", "--ignored", "--untracked-files=all", cwd=cached),
                         "?? .done")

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
        self.assertIn("installed capsule-anchor first\n", calls)
        self.assertIn("served capsule-anchor first\n", calls)
        # this repository's package is installed beside capsule-anchor's
        self.assertRegex(calls, r"(?m)^pip install -q \. .+/tmp/anchor$")
        cached = cache / f"capsule-anchor-{first['capsule-anchor']}"
        self._assert_untouched(cached)

        # build output an earlier check.sh left there stays out of the export
        # (the pip stub fails if its build/ is already in the source)
        (cached / "build").mkdir()
        (cached / "build/f").write_text("left over")
        results, err, calls = self._check_run(cache)
        self.assertRegex(results, r"(?m)^ok    rust conformance ")
        self.assertEqual((cached / "build/f").read_text(), "left over")

        # main moves on: the next run records and installs the new commit
        new = self._commit("capsule-anchor", "second")
        self.assertNotEqual(new, first["capsule-anchor"])
        results, err, calls = self._check_run(cache)
        self.assertIn(f"action-state-group/capsule-anchor main {new}\n", results)
        self.assertIn("installed capsule-anchor second\n", calls)
        self.assertIn("served capsule-anchor second\n", calls)
        self._assert_untouched(cache / f"capsule-anchor-{new}")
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


# A `docker` that keeps its containers in a file and resolves the endpoint as the
# Docker CLI does: --host or --context, then DOCKER_HOST, then DOCKER_CONTEXT,
# then the current context.
FAKE_DOCKER = r"""
import fcntl, json, os, re, sys

state_path = os.environ["FAKE_DOCKER_STATE"]
state = json.load(open(state_path))
argv = sys.argv[1:]
flags = {}
while argv and argv[0] in ("--host", "--context"):
    flags[argv[0]] = argv[1]
    argv = argv[2:]
if "--host" in flags:
    name, host = "default", flags["--host"]
else:
    name = flags.get("--context") or ("default" if os.environ.get("DOCKER_HOST") else os.environ.get("DOCKER_CONTEXT") or state["current"])
    host = os.environ["DOCKER_HOST"] if name == "default" and os.environ.get("DOCKER_HOST") else state["contexts"][name]
call = {"cmd": argv[0], "argv": argv, "flags": flags, "host": host}


def labels():
    return dict(argv[i + 1].split("=", 1) for i, a in enumerate(argv) if a == "--label")


def matches(c):
    for i, a in enumerate(argv):
        if a != "--filter":
            continue
        key, value = argv[i + 1].split("=", 1)
        if key == "name" and not re.search(value, c["name"]):
            return False
        if key == "label":
            k, v = value.split("=", 1)
            if c["labels"].get(k) != v:
                return False
    return True


status = 0
if argv[:2] == ["context", "inspect"]:
    print(name)
    print(host)
elif argv[0] == "info":
    fmt = argv[argv.index("--format") + 1] if "--format" in argv else ""
    profile = host.rsplit("/", 2)[-2] if "/.colima/" in host else ""
    if fmt == "{{.ID}}":
        print(state.get("daemon") or "id-" + (profile or "default"))
elif argv[0] == "ps":
    for c in filter(matches, state["containers"]):
        if "-aq" in argv:
            print(c["id"])
            continue
        line = argv[argv.index("--format") + 1]
        line = line.replace("{{.ID}}", c["id"]).replace("{{.Names}}", c["name"]).replace("{{.CreatedAt}}", "2026-01-02 03:04:05")
        print(re.sub(r'\{\{json \(\.Label "([^"]+)"\)\}\}', lambda m: json.dumps(c["labels"].get(m.group(1), "")), line))
elif argv[0] == "rm":
    if os.environ.get("FAKE_DOCKER_RM_FAILS") in argv:
        argv, status = [], 1
    state["containers"] = [c for c in state["containers"] if c["id"] not in argv]
    if "-v" in argv:
        state["volumes"] = [v for v in state["volumes"] if v not in argv]
elif argv[0] == "run":
    token = labels().get("capsule-emit-check.run")
    if token:
        # whether the run's lock was already held when the container was asked for
        with open(os.path.join(os.environ["HOME"], ".cache/capsule-emit-check/locks", token)) as f:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                call["locked"] = False
            except OSError:
                call["locked"] = True
    if os.environ.get("FAKE_DOCKER_RUN_FAILS"):
        status = 125
    else:
        n = argv[argv.index("--name") + 1]
        state["containers"].append({"id": "id-" + n, "name": n, "labels": labels()})
        state["volumes"].append("id-" + n)  # its anonymous volume
elif argv[0] == "port":
    print("127.0.0.1:" + os.environ.get("FAKE_DOCKER_PORT", "1"))
json.dump(state, open(state_path, "w"))
with open(state_path + ".calls", "a") as f:
    f.write(json.dumps(call) + "\n")
sys.exit(status)
"""


@unittest.skipUnless(BASH and shutil.which("perl"), "needs bash and perl")
class ContainerReapTests(unittest.TestCase):
    """check.sh's containers are removed after a killed run (capsule-emit#626)."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.dir)
        self.home = self.dir / "home"
        self.bin = self.dir / "bin"
        self.locks = self.home / ".cache/capsule-emit-check/locks"
        for d in (self.locks, self.bin):
            d.mkdir(parents=True)
        # `colima ssh` reaches the profile's VM; it must not get a lock descriptor.
        colima = self.bin / "colima"
        colima.write_text('#!/bin/sh\n[ ! -e /dev/fd/7 ] && [ ! -e /dev/fd/8 ] || exit 1\necho "id-$3"\n')
        colima.chmod(0o755)
        self.local = f"unix://{self.home}/.colima/default/docker.sock"
        self.other = f"unix://{self.home}/.colima/other/docker.sock"
        fake = self.bin / "docker"
        fake.write_text(f"#!{sys.executable}\n{FAKE_DOCKER}")
        fake.chmod(0o755)
        self.state = self.dir / "state.json"
        self._save({"current": "colima", "containers": [], "volumes": [],
                    "contexts": {"colima": self.local, "other": self.other, "remote": "tcp://192.0.2.7:2376"}})
        env = {k: v for k, v in os.environ.items() if not k.startswith("DOCKER_")}
        self.env = {**env, "HOME": str(self.home), "FAKE_DOCKER_STATE": str(self.state),
                    "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}"}
        self.host = subprocess.run([BASH, "-c", f'. "{REAP_SH}"; host_id'], env=self.env, check=True,
                                   capture_output=True, text=True).stdout.strip()

    def _load(self) -> dict:
        return json.loads(self.state.read_text())

    def _save(self, state: dict):
        self.state.write_text(json.dumps(state))

    def _calls(self, cmd=None) -> list:
        log = Path(f"{self.state}.calls")
        calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return [c for c in calls if cmd in (None, c["cmd"])]

    def _names(self) -> list:
        return [c["name"] for c in self._load()["containers"]]

    def _add(self, name: str, labels: dict):
        state = self._load()
        state["containers"].append({"id": "id-" + name, "name": name, "labels": labels})
        state["volumes"].append("id-" + name)
        self._save(state)

    def _run_of(self, token="1-2-3", name="capsule-emit-check-1-mysql", **override) -> Path:
        """A container of a run that is gone: its lock file exists and is free."""
        lock = self.locks / token
        lock.write_text(token + "\n")
        labels = {"run": token, "host": self.host, "endpoint": self.local,
                  "lock-id": str(lock.stat().st_ino), **override}
        self._add(name, {f"capsule-emit-check.{k}": v for k, v in labels.items()})
        return lock

    def _bash(self, script: str, **env):
        return subprocess.run([BASH, "-c", script], env={**self.env, **env}, capture_output=True, text=True,
                              stdin=subprocess.DEVNULL)

    def _reap(self, **env) -> str:
        p = subprocess.run([BASH, str(REAP_SH)], env={**self.env, **env}, capture_output=True, text=True,
                           stdin=subprocess.DEVNULL)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def _assert_kept(self, out: str, why: str):
        self.assertIn(why, out)
        self.assertEqual(self._calls("rm"), [])
        self.assertTrue(self._names())

    def test_a_stale_run_is_removed_with_its_lock_file(self):
        lock = self._run_of()
        self._run_of(name="capsule-emit-check-1-go-postgres")  # the same run's second container
        out = self._reap()
        self.assertIn("removed capsule-emit-check-1-mysql", out)
        self.assertEqual(self._names(), [])
        self.assertEqual([c["host"] for c in self._calls("rm")], [self.local] * 2)
        self.assertFalse(lock.exists())

    def test_a_failed_removal_keeps_the_lock_and_fails_the_reap(self):
        lock = self._run_of()
        self._run_of(name="capsule-emit-check-1-go-postgres")
        p = self._bash(f'"{BASH}" "{REAP_SH}"', FAKE_DOCKER_RM_FAILS="id-capsule-emit-check-1-mysql")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("kept capsule-emit-check-1-mysql: removing it failed", p.stdout)
        self.assertEqual(self._names(), ["capsule-emit-check-1-mysql"])
        self.assertTrue(lock.exists())

    def test_a_run_label_naming_another_file_is_not_a_lock(self):
        other = self.locks.parent / "notes"
        other.write_text("../notes\n")
        self._run_of(run="../notes", **{"lock-id": str(other.stat().st_ino)})
        self._assert_kept(self._reap(), "is not its run's lock file")
        self.assertTrue(other.exists())

    def test_a_label_cannot_add_a_row(self):
        self._run_of(host="x\nid-victim\x1fvictim")
        self._assert_kept(self._reap(), "kept capsule-emit-check-1-mysql: made on host x\\nid-victim\\u001fvictim")

    def test_another_daemon_behind_a_colima_path_is_listed_only(self):
        self._run_of()
        self._save({**self._load(), "daemon": "buildbox"})
        self._assert_kept(self._reap(), "is not a local Colima socket")

    def test_a_live_run_is_kept(self):
        with open(self._run_of()) as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            self._assert_kept(self._reap(), "its run is still going")

    def _dead_parent_with_a_live_worker(self) -> tuple:
        """check.sh's own lock and labels; the parent is SIGKILLed and a
        background worker lives on. Returns (worker pid, lock path)."""
        p = self._bash(f"""set -euo pipefail
. "{REAP_SH}"
docker_resolve
run_lock_take
dk run -d --name capsule-emit-check-$$-mysql "${{run_labels[@]}}" mysql:8.4
( sleep 60; : ) > /dev/null 2>&1 &
echo "$! $run_lock"
kill -9 $$
""")
        self.assertEqual(p.returncode, -signal.SIGKILL, p.stderr)
        pid, lock = p.stdout.split()
        self.addCleanup(self._kill_worker, int(pid))
        self.assertTrue(self._calls("run")[0]["locked"])
        return int(pid), Path(lock)

    def _kill_worker(self, pid: int):
        """Ends the worker subshell and its sleep, and waits for the lock to go."""
        subprocess.run(["pkill", "-9", "-P", str(pid)], check=False)
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def test_a_dead_parent_with_a_live_worker_is_kept_until_the_worker_ends(self):
        worker, lock = self._dead_parent_with_a_live_worker()
        self._assert_kept(self._reap(), "its run is still going")
        self._kill_worker(worker)
        with open(lock) as f:
            for _ in range(500):
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    time.sleep(0.01)
        self.assertIn("removed capsule-emit-check-", self._reap())
        self.assertEqual(self._names(), [])

    def test_a_live_worker_whose_lock_path_was_deleted_is_kept(self):
        _, lock = self._dead_parent_with_a_live_worker()
        lock.unlink()
        self._assert_kept(self._reap(), "is missing or unreadable")

    def test_a_replaced_lock_file_is_not_that_runs_lock(self):
        _, lock = self._dead_parent_with_a_live_worker()
        new = lock.with_name("new")
        new.write_text(lock.read_text())  # same token, another file, and free
        new.replace(lock)
        self._assert_kept(self._reap(), "is not its run's lock file")

    def test_a_lock_file_with_another_token_is_not_that_runs_lock(self):
        self._run_of().write_text("1-2-4\n")
        self._assert_kept(self._reap(), "is not its run's lock file")

    @unittest.skipIf(os.geteuid() == 0, "root reads any file")
    def test_an_unreadable_lock_is_kept(self):
        self._run_of().chmod(0)
        self._assert_kept(self._reap(), "is missing or unreadable")

    def test_another_hosts_container_is_kept(self):
        self._run_of(host="elsewhere")
        self._assert_kept(self._reap(), "made on host elsewhere")

    def test_another_endpoints_container_is_kept(self):
        self._run_of()
        self._assert_kept(self._reap(DOCKER_CONTEXT="other"), f"made through {self.local}")

    def test_a_remote_context_is_listed_only_and_keeps_its_context_flags(self):
        self._run_of(endpoint="tcp://192.0.2.7:2376")
        self._assert_kept(self._reap(DOCKER_CONTEXT="remote"), "is not a local Colima socket")
        self.assertEqual(self._calls("ps")[0]["flags"], {"--context": "remote"})

    def test_a_socket_outside_colima_is_listed_only(self):
        # Docker Desktop's too: nothing proves which machine answers on it
        for n, path in enumerate((f"{self.dir}/forwarded.sock", f"{self.home}/.docker/run/docker.sock",
                                  f"{self.home}/.docker/desktop/docker.sock")):
            with self.subTest(path=path):
                self._run_of(token=f"1-2-{n}", name=f"capsule-emit-check-{n}-mysql", endpoint=f"unix://{path}")
                self._assert_kept(self._reap(DOCKER_HOST=f"unix://{path}"), "is not a local Colima socket")

    def test_the_endpoint_is_the_one_the_cli_resolves(self):
        for env, want in (({}, self.local), ({"DOCKER_CONTEXT": "other"}, self.other),
                          # DOCKER_HOST wins over DOCKER_CONTEXT, as in the CLI
                          ({"DOCKER_HOST": self.other, "DOCKER_CONTEXT": "colima"}, self.other)):
            with self.subTest(env=env):
                self.assertIn(f"check-reap: {want}\n", self._reap(**env))
                self.assertEqual(self._calls("ps")[-1]["host"], want)

    def test_a_symlinked_socket_is_resolved(self):
        target = self.home / ".colima/default/docker.sock"
        target.parent.mkdir(parents=True)
        target.write_text("")
        link = self.dir / "docker.sock"
        link.symlink_to(target)
        self._run_of(endpoint=f"unix://{target}")
        self.assertIn("removed ", self._reap(DOCKER_HOST=f"unix://{link}"))

    def test_unlabelled_containers_are_only_listed_with_their_evidence(self):
        gone = subprocess.Popen([BASH, "-c", ":"])
        gone.wait()
        self._add(f"capsule-emit-check-{gone.pid}-mysql", {})
        self._add(f"capsule-emit-check-{os.getpid()}-interlock", {})
        out = self._reap()
        self.assertIn(f"PID {gone.pid}, created 2026-01-02 03:04:05, no process has PID or process group {gone.pid}", out)
        self.assertIn(f"a process with PID or process group {os.getpid()} is alive", out)
        self.assertEqual(self._calls("rm"), [])
        self.assertEqual(len(self._names()), 2)

    # ---- scripts/check.sh --------------------------------------------------

    def _cleanup_harness(self, body: str) -> str:
        """check.sh's real cleanup and database functions, after its endpoint and lock."""
        script = CHECK_SH.read_text()
        funcs = "".join(_function(script, f) for f in ("cleanup", "db", "start_db", "db_port", "wait_db", "reset_mysql", "reset_postgres", "reset_dbs", "reset_go_dbs"))
        return f"""set -euo pipefail
. "{REAP_SH}"
tmp="{self.dir}/tmp"; mkdir -p "$tmp"
docker_resolve
run_lock_take
{funcs}
{body}
"""

    def test_check_sh_makes_every_docker_call_on_the_endpoint_resolved_at_start(self):
        server = socket.socket()
        self.addCleanup(server.close)
        server.bind(("127.0.0.1", 0))
        server.listen(8)
        switched = json.dumps({**self._load(), "current": "other"})  # `docker context use` mid-run
        p = self._bash(self._cleanup_harness(f"""lanes_running=0
echo '{switched}' > "{self.state}"
start_db mysql mysql:8.4
start_db go-mysql mysql:8.4
start_db go-postgres postgres:17
port=$(db_port mysql 3306)
wait_db mysql "$port" true
reset_dbs
reset_go_dbs
cleanup"""), FAKE_DOCKER_PORT=str(server.getsockname()[1]))
        self.assertEqual(p.returncode, 0, p.stderr)
        calls = [c for c in self._calls() if c["cmd"] != "context"]
        self.assertEqual({c["cmd"] for c in calls}, {"run", "port", "exec", "ps", "rm"})
        self.assertEqual({c["host"] for c in calls}, {self.local})
        self.assertEqual(self._names(), [])
        self.assertEqual(list(self.locks.iterdir()), [])

    def _volumes(self) -> list:
        """The fake's anonymous volumes, each named by its container's ID."""
        return self._load()["volumes"]

    def test_check_sh_exit_trap_removes_each_container_with_its_volume(self):
        trap = re.search(r"(?m)^trap cleanup EXIT$", CHECK_SH.read_text())
        self.assertIsNotNone(trap)
        p = self._bash(self._cleanup_harness(f"""lanes_running=0
{trap.group(0)}
start_db mysql mysql:8.4
start_db go-postgres postgres:17
exit 42"""))
        self.assertEqual(p.returncode, 42, p.stderr)
        self.assertEqual(len(self._calls("run")), 2)
        self.assertEqual(len([a for a in self._calls("rm")[0]["argv"] if a.startswith("id-")]), 2)
        self.assertEqual(self._names(), [])
        self.assertEqual(self._volumes(), [])

    def test_reap_after_a_killed_run_removes_each_container_with_its_volume(self):
        p = self._bash(self._cleanup_harness("start_db mysql mysql:8.4\nkill -9 $$"))
        self.assertEqual(p.returncode, -signal.SIGKILL, p.stderr)
        self.assertEqual(len(self._names()), 1)
        self.assertEqual(len(self._volumes()), 1)
        self._reap()
        self.assertEqual(self._names(), [])
        self.assertEqual(self._volumes(), [])

    def test_check_sh_keeps_its_lock_file_while_a_lane_may_still_start_a_container(self):
        p = self._bash(self._cleanup_harness("lanes_running=1\ncleanup"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(len(list(self.locks.iterdir())), 1)

    def test_check_sh_calls_docker_only_through_the_pinned_endpoint(self):
        direct = [line.strip() for line in CHECK_SH.read_text().splitlines()
                  if not line.lstrip().startswith("#")
                  and re.search(r"(?<![\w.-])docker (run|ps|port|exec|rm|logs|info|inspect)\b", line)]
        self.assertEqual(direct, [])

    def test_check_sh_locks_and_reaps_before_its_first_container(self):
        for tool in ("go", "rustup", "cargo", "uv", "curl"):
            stub = self.bin / tool
            stub.write_text("#!/bin/sh\nexit 1\n")
            stub.chmod(0o755)
        self._run_of()
        cache = self.dir / "cache"
        p = subprocess.run([BASH, str(CHECK_SH), "--full"], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                           env={**self.env, "CAPSULE_EMIT_CHECK_CACHE": str(cache), "FAKE_DOCKER_RUN_FAILS": "1"})
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("removed capsule-emit-check-1-mysql", p.stdout)
        cmds = [c["cmd"] for c in self._calls()]
        self.assertLess(cmds.index("rm"), cmds.index("run"))
        run = self._calls("run")[0]
        self.assertTrue(run["locked"], "the run's lock was not held when its first container was started")
        labels = dict(run["argv"][i + 1].split("=", 1) for i, a in enumerate(run["argv"]) if a == "--label")
        self.assertEqual(labels["capsule-emit-check.host"], self.host)
        self.assertEqual(labels["capsule-emit-check.endpoint"], self.local)
        self.assertTrue(labels["capsule-emit-check.run"])
        self.assertEqual(list(self.locks.iterdir()), [])


class GoLaneDatabaseTests(unittest.TestCase):
    """The Go lane's own database servers (#627): its steps never wait for the
    lock the Python and Rust lanes share their MySQL under."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.log = self.dir / "calls"
        coverage = self.dir / "repo/go/scripts/check-coverage.sh"
        coverage.parent.mkdir(parents=True)
        coverage.write_text('#!/bin/sh\necho "coverage $CAPSULE_STORAGE_TEST_DSN" >> "$CALLS"\n')
        coverage.chmod(0o755)
        for pkg, text in (("db", "CAPSULE_STORAGE_TEST_DSN"), ("pure", "package pure")):
            test = self.dir / f"repo/go/{pkg}/x_test.go"
            test.parent.mkdir()
            test.write_text(text)

    def _run(self, body: str, dk_status: int = 0):
        script = CHECK_SH.read_text()
        funcs = "".join(_function(script, f) for f in (
            "db", "exclusive", "db_exclusive", "reset_mysql", "reset_postgres", "reset_dbs", "reset_go_dbs",
            "go_env", "go_test", "go_race", "step"))
        harness = f"""set -euo pipefail
export CALLS="{self.log}"
tmp="{self.dir}" repo="{self.dir}/repo" lane=go
mkdir -p "$tmp/results"
mysql_port=1111 go_mysql_port=2222 pg_port=3333 aac_main=unused
dk() {{ echo "dk $2" >> "$CALLS"; return {dk_status}; }}
go() {{
  if [[ $1 == list ]]; then printf 'm/db %s/db\\nm/pure %s/pure\\n' "$PWD" "$PWD"; return; fi
  echo "go $* ${{CAPSULE_STORAGE_TEST_DSN:-}} ${{CAPSULE_STORAGE_TEST_POSTGRES_DSN:-}}" >> "$CALLS"
}}
{funcs}
{body}
"""
        return subprocess.run([BASH, "-c", harness], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)

    def _calls(self) -> list:
        return self.log.read_text().splitlines() if self.log.exists() else []

    def test_go_steps_run_on_their_own_servers_while_the_shared_lock_is_held(self):
        with open(self.dir / "db.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            p = self._run('step "go test (coverage)" go_test\nstep "go race" go_race nodb\nstep "go race db" go_race db')
        self.assertEqual(p.returncode, 0, p.stderr)
        calls = self._calls()
        resets = [c.split()[1] for c in calls if c.startswith("dk ")]
        self.assertEqual([r.rsplit("-", 2)[-2:] for r in resets], [["go", "mysql"], ["go", "postgres"]] * 2)
        runs = [c for c in calls if not c.startswith("dk ")]
        self.assertEqual([c.split()[:3] for c in runs][1:],
                         [["go", "test", "-count=1"], ["go", "test", "-race"], ["go", "test", "-race"]])
        # The packages without a database run without a DSN; every package runs once.
        self.assertEqual(runs[2].split(), ["go", "test", "-race", "m/pure"])
        self.assertEqual(runs[3].split()[:4], ["go", "test", "-race", "m/db"])
        for c in runs[:2] + runs[3:]:
            self.assertIn("127.0.0.1:2222)", c)
        self.assertIn("127.0.0.1:3333/", runs[-1])
        results = (self.dir / "results/go").read_text()
        self.assertEqual(re.findall(r"(?m)^(\w+) ", results), ["ok", "ok", "ok"], results)

    def test_a_failed_reset_fails_the_go_step_before_its_tests(self):
        p = self._run('step "go test (coverage)" go_test\nstep "go race" go_race db', dk_status=1)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual([c for c in self._calls() if not c.startswith("dk ")], [])
        results = (self.dir / "results/go").read_text()
        self.assertEqual(re.findall(r"(?m)^(\w+) ", results), ["FAIL", "FAIL"], results)

    def test_the_go_lane_records_both_concurrent_suites_whichever_fails(self):
        lane = _function(CHECK_SH.read_text(), "lane_go")
        for failing in ("go_test", "go_race"):
            body = f"""{lane}
go_quality() {{ :; }}
go_test() {{ [[ {failing} != go_test ]]; }}
go_race() {{ [[ $1 == db ]] && return; sleep 1; echo race-output; [[ {failing} != go_race ]]; }}
set +e
lane_go"""
            (self.dir / "results/go").unlink(missing_ok=True)
            p = self._run(body)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("race-output", p.stdout)
            results = (self.dir / "results/go").read_text()
            self.assertEqual(len(re.findall(r"(?m)^ok ", results)), 3, results)
            self.assertEqual(len(re.findall(r"(?m)^FAIL ", results)), 1, results)

    def _ramdisk(self, mount_status: int, existing: bool = False):
        """ramdisk_start with its tools stubbed, then ramdisk_eject if it mounted."""
        mounts = self.dir / "mounts"
        mounts.mkdir()
        if existing:
            (mounts / "cec-1-2-3").mkdir()
        script = CHECK_SH.read_text()
        funcs = (_function(script, "ramdisk_start") + _function(script, "ramdisk_eject")).replace(
            "/private/tmp", str(mounts))
        stubs = ('uname() { echo Darwin; }\n'
                 'hdiutil() { echo "hdiutil $*" >> "$CALLS"; echo /dev/disk9; }\n'
                 'newfs_hfs() { :; }\n'
                 f'mount() {{ return {mount_status}; }}\n'
                 'umount() { echo "umount $*" >> "$CALLS"; }\n')
        p = self._run(f'{stubs}{funcs}run_token=1-2-3 ramdisk=\nramdisk_start\n'
                      'if [[ -n "$ramdisk" ]]; then ramdisk_eject; fi')
        self.assertEqual(p.returncode, 0, p.stderr)
        return mounts, p

    def test_an_interrupted_or_unmounted_ram_disk_is_still_detached(self):
        eject = _function(CHECK_SH.read_text(), "ramdisk_eject")
        # Interrupted before the mount: a device, no directory. Then unmounted
        # by someone else: umount fails and the device is detached all the same.
        for state in ("ramdisk_dev=/dev/disk9", f'ramdisk_dev=/dev/disk9 ramdisk_dir="{self.dir}/gone"'):
            self.log.unlink(missing_ok=True)
            (self.dir / "gone").mkdir(exist_ok=True)
            p = self._run(f'hdiutil() {{ echo "hdiutil $*" >> "$CALLS"; }}\numount() {{ return 1; }}\n'
                          f'{eject}\n{state}\nramdisk_eject')
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(self._calls(), ["hdiutil detach /dev/disk9 -force"])
        self.assertFalse((self.dir / "gone").exists())

    def test_a_run_ejects_the_ram_disk_it_mounted(self):
        mounts, _ = self._ramdisk(mount_status=0)
        self.assertEqual(self._calls()[1:], [f"umount -f {mounts}/cec-1-2-3", "hdiutil detach /dev/disk9 -force"])
        self.assertEqual(list(mounts.iterdir()), [])

    def test_a_failed_mount_falls_back_to_the_disk_and_leaves_nothing(self):
        mounts, p = self._ramdisk(mount_status=1)
        self.assertIn("no RAM disk", p.stderr)
        self.assertEqual(self._calls()[1:], [f"umount -f {mounts}/cec-1-2-3", "hdiutil detach /dev/disk9 -force"])
        self.assertEqual(list(mounts.iterdir()), [])

    def test_a_directory_the_run_did_not_make_is_kept(self):
        mounts, p = self._ramdisk(mount_status=0, existing=True)
        self.assertIn("no RAM disk", p.stderr)
        self.assertEqual([d.name for d in mounts.iterdir()], ["cec-1-2-3"])

    def test_the_go_suites_take_turns_when_a_fixture_is_being_rewritten(self):
        lane = _function(CHECK_SH.read_text(), "lane_go")
        body = f"""{lane}
go_quality() {{ :; }}
go_test() {{ sleep 1; echo coverage >> "$CALLS"; }}
go_race() {{ echo "race $1" >> "$CALLS"; }}
export EB_WRITE_SHELF_VECTORS=1
export FILLER="$(printf 'x%.0s' {{1..100000}})"
set +e
lane_go"""
        p = self._run(body)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self._calls(), ["coverage", "race nodb", "race db"])

    def test_setup_points_the_go_steps_at_the_go_server_it_waited_for(self):
        script = CHECK_SH.read_text()
        setup = script[script.index('echo "==> setup:'):]
        setup = setup[:setup.index("export GOTOOLCHAIN")]
        servers = {}
        for name in ("mysql", "go-mysql", "go-postgres", "shared-postgres"):
            servers[name] = socket.socket()
            self.addCleanup(servers[name].close)
            servers[name].bind(("127.0.0.1", 0))
            servers[name].listen(8)
        ports = {name: s.getsockname()[1] for name, s in servers.items()}
        funcs = "".join(_function(script, f) for f in ("db", "start_db", "start_mysql", "start_interlock_mysql", "start_postgres", "start_shared_postgres", "db_port", "wait_db", "go_env"))
        small = re.search(r"(?ms)^MYSQL_SMALL=\(.*?\)\n", script).group(0)
        harness = f"""set -euo pipefail
export CALLS="{self.log}"
repo="{self.dir}/repo" aac_ts_pin=unused run_labels=(--label=t)
checkout() {{ echo unused; }}
lanes=(go python:3.12)
{_function(script, "has")}
checkout_head() {{ echo unused; }}
node_home() {{ :; }}
dk() {{
  echo "dk $*" >> "$CALLS"
  case "$1 $2" in
    "port "*-go-mysql) echo 127.0.0.1:{ports["go-mysql"]} ;;
    "port "*-go-postgres) echo 127.0.0.1:{ports["go-postgres"]} ;;
    "port "*-shared-postgres) echo 127.0.0.1:{ports["shared-postgres"]} ;;
    "port "*-mysql) echo 127.0.0.1:{ports["mysql"]} ;;
  esac
}}
{small}{funcs}
{setup}
go_env
start_interlock_mysql
echo "dsn $CAPSULE_STORAGE_TEST_DSN"
"""
        p = subprocess.run([BASH, "-c", harness], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(f"127.0.0.1:{ports['go-mysql']})", p.stdout.splitlines()[-1])
        for verb in ("run", "exec"):
            self.assertTrue(any(c.startswith(f"dk {verb} ") and "-go-mysql" in c for c in self._calls()), verb)
        caps, malloc = {}, {}
        for c in self._calls():
            if c.startswith("dk run ") and "mysql:8.4" in c:
                name = re.search(r"--name capsule-emit-check-\d+-(\S+)", c).group(1)
                caps[name] = re.search(r"--memory=(\S+)", c).group(1)
                malloc[name] = re.findall(r"(?:-e|--env)[ =](MALLOC_\S+)", c)
        self.assertEqual(caps, {"mysql": "600m", "go-mysql": "400m", "interlock": "400m"})
        tuned = ["MALLOC_ARENA_MAX=2", "MALLOC_MMAP_THRESHOLD_=131072", "MALLOC_TRIM_THRESHOLD_=131072"]
        self.assertEqual(malloc, {"mysql": tuned, "go-mysql": tuned, "interlock": []})

    def _assert_waits_for_the_shared_lock(self, funcs: tuple, body: str, test_command: str, before_lock: tuple):
        """The real step body resets and tests the shared server only once it has db.lock."""
        script = CHECK_SH.read_text()
        stubs = f"""set -euo pipefail
export CALLS="{self.log}"
tmp="{self.dir}" repo="{self.dir}/repo" lane=shared mysql_port=1111 shared_pg_port=4444 aac_main=unused
export CAPSULE_STORAGE_TEST_MYSQL=outside:1 CAPSULE_STORAGE_TEST_POSTGRES=outside:2
mkdir -p "$tmp/results" "$repo/python" "$repo/rust"
dk() {{ echo reset >> "$CALLS"; echo "dk $*" >> "$CALLS"; }}
git() {{ echo unused; }}
cargo() {{ echo "cargo $*" >> "$CALLS"; }}
venv() {{ echo "{self.dir}/venv"; }}
aac_export() {{ echo unused; }}
"""
        bin_dir = self.dir / "venv/bin"
        bin_dir.mkdir(parents=True)
        for tool in ("python", "pip"):
            (bin_dir / tool).write_text(f'#!/bin/sh\necho "{tool} $*" >> "$CALLS"\n'
                                        'case "$*" in *--ignore*) [ -z "${CAPSULE_STORAGE_TEST_MYSQL:-}${CAPSULE_STORAGE_TEST_POSTGRES:-}" ] || echo leaked >> "$CALLS" ;; esac\n'
                                        'case "$*" in *"-q tests/"*) echo "addresses $CAPSULE_STORAGE_TEST_MYSQL $CAPSULE_STORAGE_TEST_POSTGRES" >> "$CALLS" ;; esac\n')
            (bin_dir / tool).chmod(0o755)
        names = ("db", "exclusive", "db_exclusive", "reset_mysql", "reset_postgres", "reset_dbs", *funcs)
        harness = stubs + "".join(_function(script, f) for f in names) + body
        started = self.dir / "locking"
        harness = harness.replace("exec 9>> \"$file\"", f'exec 9>> "$file"; touch "{started}"')
        with open(self.dir / "db.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            p = subprocess.Popen([BASH, "-c", harness], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.addCleanup(p.kill)
            deadline = time.monotonic() + 30
            while not started.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(started.exists(), "the step never asked for the lock")
            time.sleep(0.5)
            self.assertIsNone(p.poll(), "the step did not wait for the lock")
            held = self._calls()
            self.assertNotIn("reset", held)
            self.assertNotIn(test_command, held)
        self.assertNotIn("leaked", "\n".join(held))
        for command in before_lock:
            self.assertIn(command, held)
        _, err = p.communicate(timeout=60)
        self.assertEqual(p.returncode, 0, err)
        calls = self._calls()
        self.assertLess(calls.index("reset"), calls.index(test_command))
        for server in ("-mysql mysql ", "-shared-postgres psql "):
            reset = next(i for i, c in enumerate(calls) if c.startswith("dk exec ") and server in c)
            self.assertLess(reset, calls.index(test_command))
            self.assertFalse([c for c in held if server in c], "reset without the lock")

    def test_python_resets_and_tests_the_shared_server_under_the_lock(self):
        tests = self.dir / "repo/python/tests"
        tests.mkdir(parents=True)
        (tests / "test_db.py").write_text("CAPSULE_STORAGE_TEST_MYSQL")
        (tests / "test_pg.py").write_text("from test_artifact_store import POSTGRES")
        (tests / "test_pure.py").write_text("")
        self._assert_waits_for_the_shared_lock(("python_test", "python_mysql_pytest"), "python_test 3.9",
                                               "python -m pytest -q tests/test_db.py tests/test_pg.py",
                                               ("python -m pytest -q --ignore=tests/test_db.py --ignore=tests/test_pg.py",))
        self.assertIn("addresses 127.0.0.1:1111 127.0.0.1:4444", self._calls())

    def test_only_lanes_with_go_or_python_tests_make_a_ram_disk(self):
        script = CHECK_SH.read_text()
        line = next(x for x in script.splitlines() if x.endswith("then ramdisk_start; fi"))
        for lanes, made in (("lints", False), ("lints rust interlock ts:22", False),
                            ("go_light", True), ("python:3.12", True), ("store:3.10", True)):
            harness = f"lanes=({lanes})\n{_function(script, 'has')}ramdisk_start() {{ echo made; }}\n{line}\n"
            p = subprocess.run([BASH, "-c", harness], capture_output=True, text=True, timeout=60)
            self.assertEqual((p.returncode, p.stdout.strip() == "made"), (0, made), (lanes, p.stderr))

    def test_a_failure_outside_the_database_tests_still_runs_them_and_fails(self):
        tests = self.dir / "repo/python/tests"
        tests.mkdir(parents=True)
        (tests / "test_db.py").write_text("CAPSULE_STORAGE_TEST_MYSQL")
        python = self.dir / "venv/bin/python"
        python.parent.mkdir(parents=True)
        python.write_text('#!/bin/sh\necho "$*" >> "$CALLS"\ncase "$*" in *--ignore*) exit 1 ;; esac\n')
        python.chmod(0o755)
        (python.parent / "pip").write_text("#!/bin/sh\n")
        (python.parent / "pip").chmod(0o755)
        script = CHECK_SH.read_text()
        funcs = "".join(_function(script, f) for f in ("python_test", "python_mysql_pytest"))
        p = self._run(f'shared_pg_port=4444\n{funcs}\nvenv() {{ echo "{self.dir}/venv"; }}\ngit() {{ :; }}\naac_export() {{ echo unused; }}\nstep python python_test 3.9')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("-m pytest -q tests/test_db.py", self._calls())
        self.assertIn("FAIL  python", (self.dir / "results/go").read_text())

    def test_rust_resets_and_tests_the_shared_server_under_the_lock(self):
        self._assert_waits_for_the_shared_lock(("rust_artifact_store", "rust_artifact_tests"), "rust_artifact_store",
                                               "cargo test --locked -p capsule-emit-artifact --all-features",
                                               ("cargo test --locked -p capsule-emit-artifact --all-features --no-run",))



@unittest.skipUnless(BASH and GIT, "needs bash and git")
class FailureRecordTests(unittest.TestCase):
    """The summary names the containers this run recorded when they failed."""

    def _names(self, cache: Path) -> str:
        function = _function((ROOT / "scripts" / "check.sh").read_text(), "failure_records")
        return subprocess.run(
            ["bash", "-euo", "pipefail", "-c", f'cache="$1" run_token=1-2-3\n{function}\nfailure_records', "-", str(cache)],
            capture_output=True, text=True, check=True,
        ).stdout

    def test_it_names_this_runs_records_only(self):
        with tempfile.TemporaryDirectory() as d:
            cache = Path(d)
            self.assertEqual(self._names(cache), "")
            for run in ("1-2-3", "9-9-9"):
                (cache / "failures" / run).mkdir(parents=True)
                (cache / "failures" / run / "mysql-node22.log").write_text("x")
            self.assertEqual(self._names(cache), f"failed container record: {cache}/failures/1-2-3/mysql-node22.log\n")


@unittest.skipUnless(BASH and GIT, "needs bash and git")
class LightSelectionTests(unittest.TestCase):
    """The light run's choice of lanes from the paths a branch changes."""

    def _select(self, *paths):
        script = CHECK_SH.read_text()
        funcs = "".join(_function(script, f) for f in ("add_lane", "has", "add_go_package", "select_lanes"))
        harness = f"""set -euo pipefail
repo="{ROOT}"
{funcs}
select_lanes
echo "${{lanes[*]}}"
echo "$go_pkgs"
echo "$a2a_live"
"""
        p = subprocess.run([BASH, "-c", harness], input="".join(f"{x}\n" for x in paths),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        lanes, pkgs, live = p.stdout.split("\n")[:3]
        return set(lanes.split()), pkgs.split(), live == "1"

    def test_docs_only_runs_the_lints_alone(self):
        self.assertEqual(self._select("README.md", "docs/consolidation.md", "go/README.md", ""),
                         ({"lints"}, [], False))

    def test_a_shared_vector_runs_every_language_that_reads_it(self):
        lanes, pkgs, _ = self._select("test-vectors/artifact-store/SHA256SUMS")
        self.assertEqual(lanes, {"lints", "go_light", "python:3.12", "store:3.12", "ts:24", "rust"})
        self.assertEqual(pkgs, ["./..."])

    def test_go_files_select_their_packages(self):
        lanes, pkgs, _ = self._select("go/artifact/mysql/store.go", "go/store/testdata.go", "go/sign.go",
                                      "go/store/gone/removed.go")
        self.assertEqual(lanes, {"lints", "go_light"})
        self.assertEqual(pkgs, ["./artifact/mysql", "./store", "."])

    def test_shared_inputs_select_the_tests_that_use_them(self):
        self.assertEqual(self._select("go/artifact/artifacttest/suite.go")[1], ["./artifact/..."])
        for path in ("python/capsule_emit/otel.py", "python/tests/fixtures/go_collector_record.json"):
            self.assertIn("otel_collector", self._select(path)[0], path)

    def test_a_script_changed_with_the_package_is_still_linted(self):
        lanes = self._select("scripts/check_otel_docs.py", "python/capsule_emit/otel.py")[0]
        self.assertLessEqual({"ruff", "python:3.12"}, lanes)

    def test_a_store_python_file_is_linted_by_its_own_lane_only(self):
        self.assertEqual(self._select("python-store/capsule_emit_store/book.py")[0], {"lints", "store:3.12"})

    def test_inputs_outside_a_module_select_their_readers(self):
        self.assertEqual(self._select("docs/store/PORT-PARITY.tsv")[1], ["./store"])
        self.assertEqual(self._select("witnesses.json")[0], {"lints", "python:3.12"})
        self.assertEqual(self._select("rust/Cargo.lock")[0], {"lints", "rust"})
        self.assertEqual(self._select("scripts/x.py")[0], {"lints", "ruff"})

    def test_an_example_directory_maps_to_its_entry_when_it_has_one(self):
        self.assertIn("example:agno", self._select("examples/agno-listener/demo.py")[0])
        self.assertIn("example:goose", self._select("examples/goose-capsule/x.md")[0])
        self.assertEqual(self._select("examples/crewai-listener/demo.py")[0], {"lints", "ruff", "python:3.12"})
        self.assertTrue(self._select("examples/a2a-ap2/boundary-seal/check_controls.py")[2])


@unittest.skipUnless(BASH and GIT and shutil.which("perl"), "needs bash, git and perl")
class LightRunTests(unittest.TestCase):
    """The default entry point on a copy of the scripts in its own repository."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.dir)
        self.repo = self.dir / "repo"
        for name in ("scripts/check.sh", "scripts/check-reap.sh", ".github/scripts/examples.sh",
                     ".github/workflows/rust.yml", "ts/test/aac-pin.ts"):
            (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, self.repo / name)
        (self.repo / "go").mkdir()
        for name in ("go.mod", "go.sum"):
            (self.repo / "go" / name).write_text("")
        _git("init", "-q", str(self.repo))
        _git("add", ".", cwd=self.repo)
        _git("commit", "-q", "-m", "base", cwd=self.repo)
        stubs = self.dir / "bin"
        stubs.mkdir()
        self.calls = self.dir / "docker-calls"
        # A local stand-in for the agent-action-capsule head the Go lane takes.
        aac = self.dir / "aac"
        _git("init", "-q", str(aac))
        _git("commit", "-q", "--allow-empty", "-m", "head", cwd=aac)
        server = socket.socket()
        self.addCleanup(server.close)
        server.bind(("127.0.0.1", 0))
        server.listen(32)
        port = server.getsockname()[1]
        self.go_calls = self.dir / "go-calls"
        self.local = f"unix://{self.dir}/.colima/default/docker.sock"
        scripts = {
            "docker": 'echo "$*" >> "$CALLS"\ncase "$*" in\n'
                      '"context inspect"*) printf "colima\\n%s\\n" "$LOCAL" ;;\n'
                      f'*" port "*) echo 127.0.0.1:{port} ;;\n'
                      '*" run -d "*) [ -e /dev/fd/8 ] || exit 1 ;;\nesac\n',
            "go": 'echo "$* $CAPSULE_STORAGE_TEST_DSN" >> "$GO_CALLS"\n',
            # `uv venv ... DIR`: a venv whose python and pip do nothing.
            "uv": 'for d; do :; done\nmkdir -p "$d/bin"\n'
                  'for t in python pip; do printf "#!/bin/sh\\n" > "$d/bin/$t"; chmod +x "$d/bin/$t"; done\n',
            **{tool: "" for tool in ("rustup", "cargo", "curl", "gofmt")},
        }
        for tool, body in scripts.items():
            (stubs / tool).write_text("#!/bin/sh\n" + body)
            (stubs / tool).chmod(0o755)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("DOCKER_", "GIT_"))}
        self.env = {**env, "HOME": str(self.dir), "CALLS": str(self.calls), "GO_CALLS": str(self.go_calls),
                    "LOCAL": self.local, "CAPSULE_EMIT_CHECK_CACHE": str(self.dir / "cache"),
                    "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"url.{aac}.insteadOf",
                    "GIT_CONFIG_VALUE_0": "https://github.com/action-state-group/agent-action-capsule.git",
                    "PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}"}

    def _check(self):
        return subprocess.run([BASH, str(self.repo / "scripts/check.sh")], env=self.env, capture_output=True,
                              text=True, stdin=subprocess.DEVNULL, timeout=300)

    def _docker_runs(self):
        calls = self.calls.read_text().splitlines() if self.calls.exists() else []
        return [c for c in calls if "run -d" in c]

    def test_without_origin_main_it_fails_before_any_lane(self):
        p = self._check()
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("no merge base with origin/main", p.stderr)
        self.assertNotIn("==> lanes", p.stdout)

    def test_a_docker_host_the_cli_does_not_use_is_refused(self):
        self.env.update(LOCAL="ssh://builder", DOCKER_HOST="unix:///elsewhere.sock")
        p = self._check()
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("unset one", p.stderr)

    def test_a_docs_change_passes_with_no_container(self):
        _git("update-ref", "refs/remotes/origin/main", "HEAD", cwd=self.repo)
        (self.repo / "README.md").write_text("x\n")
        p = self._check()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("==> lanes: lints\n", p.stdout)
        self.assertIn(f"==> docker: {self.local}\n", p.stdout)
        self.assertEqual(self._docker_runs(), [])

    def test_a_go_change_tests_its_package_against_the_databases_it_started(self):
        _git("update-ref", "refs/remotes/origin/main", "HEAD", cwd=self.repo)
        (self.repo / "go/artifact/mysql").mkdir(parents=True)
        (self.repo / "go/artifact/mysql/store.go").write_text("package mysql\n")
        p = self._check()
        self.assertIn("ok    go test and race (./artifact/mysql)", p.stdout, p.stdout + p.stderr)
        self.assertEqual(len(self._docker_runs()), 2, "the locked go-mysql and go-postgres")
        tests = [c for c in self.go_calls.read_text().splitlines() if c.startswith("test ")]
        self.assertEqual([c.split(" ./")[0] for c in tests], ["test -count=1", "test -count=1 -race"])
        for c in tests:
            self.assertIn("root@tcp(127.0.0.1:", c)


@unittest.skipUnless(BASH and GIT and shutil.which("tar"), "needs bash, git and tar")
class SnapshotTests(unittest.TestCase):
    """check.sh's real snapshot(), with a `tar` on PATH that fixes the order of
    the two ends of its pipe (#748)."""

    # -x reads the one 10240-byte record of a small archive, which holds the
    # end-of-archive marker, closes the pipe and only then lets -c write one
    # more record, as a writer that is behind its reader does on a loaded machine.
    SHIM = """#!/bin/sh
case " $* " in
  *" -xf "*)
    if [ -n "$FAIL_EXTRACT" ]; then : > "$STATE/reader-done"; exit 3; fi
    head -c 10240 > "$STATE/record" || exit 1
    exec <&-
    "$REAL_TAR" -xf "$STATE/record" -C "$4" || exit 1
    : > "$STATE/reader-done" ;;
  *)
    "$REAL_TAR" "$@" || exit 1
    n=0
    while [ ! -e "$STATE/reader-done" ] && [ "$n" -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
    [ -e "$STATE/reader-done" ] || { echo "shim: no reader-done" >&2; exit 1; }
    head -c 10240 /dev/zero ;;
esac
"""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.repo = self.dir / "repo"
        (self.repo / "sub").mkdir(parents=True)
        (self.repo / "tracked").write_text("committed\n")
        _git("init", "-q", cwd=self.repo)
        _git("add", ".", cwd=self.repo)
        _git("commit", "-q", "-m", "base", cwd=self.repo)
        (self.repo / "tracked").write_text("edited\n")
        (self.repo / "sub/untracked").write_text("new\n")
        stubs = self.dir / "bin"
        stubs.mkdir()
        (stubs / "tar").write_text(self.SHIM)
        (stubs / "tar").chmod(0o755)
        self.env = {**os.environ, "REAL_TAR": shutil.which("tar"), "STATE": str(self.dir), "FAIL_EXTRACT": "",
                    "PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}"}

    def _snapshot(self):
        script = f'set -euo pipefail\nrepo="$1" tmp="$2"\n{_function(CHECK_SH.read_text(), "snapshot")}snapshot\n'
        return subprocess.run([BASH, "-c", script, "snapshot", str(self.repo), str(self.dir / "tmp")], env=self.env,
                              capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)

    def test_a_write_after_the_reader_reached_the_end_of_the_archive_passes(self):
        p = self._snapshot()
        self.assertEqual(p.returncode, 0, p.stderr)
        copy = self.dir / "tmp/snapshot"
        self.assertEqual((copy / "tracked").read_text(), "edited\n")
        self.assertEqual((copy / "sub/untracked").read_text(), "new\n")

    def test_a_failed_extract_fails_the_snapshot(self):
        self.env["FAIL_EXTRACT"] = "1"
        p = self._snapshot()
        self.assertEqual(p.returncode, 3, p.stderr)


@unittest.skipUnless(BASH and GIT and shutil.which("perl") and shutil.which("tar"), "needs bash, git, perl and tar")
class SharedCheckoutTests(unittest.TestCase):
    """Runs on one machine share the cached checkouts (#684): one run at a time
    creates a commit's directory, and the interop step installs and builds only
    in its own run's copy."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name).resolve()
        self.cache = self.dir / "cache"
        self.cache.mkdir()
        src = self.dir / "cll.git"
        _git("init", "-q", "-b", "main", str(src))
        for part in ("go", "ts", "python"):
            (src / part).mkdir()
            (src / part / "file").write_text(part)
        _git("add", ".", cwd=src)
        _git("commit", "-q", "-m", "cll", cwd=src)
        self.url, self.sha = src.as_uri(), _git("rev-parse", "HEAD", cwd=src)
        self.script = CHECK_SH.read_text()

    def _spawn(self, script: str, **env) -> subprocess.Popen:
        p = subprocess.Popen([BASH, "-c", script], env={**os.environ, **env}, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)

        def stop():
            if p.poll() is None:
                os.killpg(p.pid, signal.SIGKILL)
                p.communicate()

        self.addCleanup(stop)
        return p

    def _wait_for(self, path: Path):
        deadline = time.monotonic() + 30
        while not path.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(path.exists(), f"{path.name} never appeared")

    def test_two_runs_on_a_cold_cache_create_the_checkout_once(self):
        funcs = "".join(_function(self.script, f) for f in ("exclusive", "checkout", "checkout_locked"))
        # A run that finds the lock held says so, from a non-blocking try.
        probe = ("""perl -MFcntl=:flock -e 'open(my $f, ">&=", 9) or die; exit !flock($f, LOCK_EX | LOCK_NB)'"""
                 ' || touch "$DIR/contended-$RUN"')
        funcs = funcs.replace('exec 9>> "$file" || exit 1\n', f'exec 9>> "$file" || exit 1\n    {probe}\n')
        self.assertIn("contended-$RUN", funcs)
        # git's fetch holds the first run inside the checkout until released.
        harness = f"""set -uo pipefail
cache="{self.cache}"
git() {{
  if [[ " $* " == *" fetch "* ]]; then
    echo "$RUN" >> "$DIR/fetches"
    while [[ ! -e "$DIR/release" ]]; do sleep 0.02; done
  fi
  command git "$@"
}}
{funcs}
checkout cll "{self.url}" {self.sha}
"""
        first = self._spawn(harness, DIR=str(self.dir), RUN="1")
        self._wait_for(self.dir / "fetches")
        second = self._spawn(harness, DIR=str(self.dir), RUN="2")
        self._wait_for(self.dir / "contended-2")
        self.assertIsNone(second.poll(), "the second run did not wait")
        (self.dir / "release").touch()
        for p in (first, second):
            out, err = p.communicate(timeout=60)
            self.assertEqual(p.returncode, 0, err)
            self.assertEqual(out.strip(), f"{self.cache}/cll-{self.sha}")
        self.assertEqual((self.dir / "fetches").read_text(), "1\n")

    def test_a_lock_that_cannot_be_taken_does_not_run_the_command(self):
        harness = f"""set -uo pipefail
perl() {{ return 42; }}
{_function(self.script, "exclusive")}
out=$(exclusive "{self.dir}/lock" touch "{self.dir}/ran") && exit 9
out=$(exclusive "{self.dir}/missing/lock" touch "{self.dir}/ran") && exit 9
exit 0
"""
        p = self._spawn(harness)
        _, err = p.communicate(timeout=60)
        self.assertEqual(p.returncode, 0, err)
        self.assertFalse((self.dir / "ran").exists())

    def test_a_failed_export_fails_the_step_before_any_install(self):
        funcs = "".join(_function(self.script, f) for f in ("export_checkout", "producer_interop", "step"))
        # git archive writes a whole archive, then fails.
        harness = f"""set -uo pipefail
tmp="{self.dir}" cll="{self.dir}/cll.git" lane=interop
mkdir "$tmp/results"
git() {{ command git "$@"; return 3; }}
venv() {{ touch "$tmp/installed"; return 1; }}
{funcs}
step "producer interoperability" producer_interop
"""
        p = self._spawn(harness)
        _, err = p.communicate(timeout=60)
        self.assertEqual(p.returncode, 0, err)
        self.assertRegex((self.dir / "results/interop").read_text(), r"^FAIL  producer interoperability .*exit 3")
        self.assertFalse((self.dir / "installed").exists())

    def test_two_interop_runs_at_once_build_in_their_own_copies(self):
        funcs = "".join(_function(self.script, f) for f in (
            "exclusive", "checkout", "checkout_locked", "export_checkout", "aac_export", "producer_interop"))
        bin_dir = self.dir / "bin"
        repo_files = ("go/scripts/check-format4-interop.sh", "go/scripts/check-producer-cll-interop.sh")
        bin_dir.mkdir()
        # npm ci waits until both runs are inside it.
        (bin_dir / "npm").write_text("""#!/bin/sh
echo "npm $*" >> "$LOG"
case "$*" in
  "--prefix $(cd "$TMP_RUN" && pwd -P)/cll/ts ci")
    mkdir "$TMP_RUN/cll/ts/node_modules" && touch "$DIR/in-ci-$RUN"
    i=0
    while [ ! -e "$DIR/in-ci-1" ] || [ ! -e "$DIR/in-ci-2" ]; do
      i=$((i + 1)); [ "$i" -lt 1500 ] || exit 1; sleep 0.02
    done ;;
esac
""")
        (bin_dir / "python").write_text('#!/bin/sh\necho "python $*" >> "$LOG"\n')
        for tool in bin_dir.iterdir():
            tool.chmod(0o755)
        harness = f"""set -euo pipefail
cache="{self.cache}" tmp="$TMP_RUN" repo="$TMP_RUN/repo"
venv() {{ echo "{self.dir}/venv"; }}
node_home() {{ echo "{self.dir}/node"; }}
{funcs}
cll=$(checkout cll "{self.url}" {self.sha})
aac_main=$cll
producer_interop
"""
        # A warm cache, holding the build output an earlier version left there.
        cached = self.cache / f"cll-{self.sha}"
        _git("clone", "-q", self.url, str(cached))
        (cached / ".done").touch()
        (cached / "ts/node_modules").mkdir()
        (cached / "ts/node_modules/stale").touch()
        before = sorted(str(f.relative_to(cached)) for f in cached.rglob("*") if ".git" not in f.parts)
        runs = []
        for run in ("1", "2"):
            # The run's temp directory is reached through a symlink, as macOS's is.
            (self.dir / f"real{run}").mkdir()
            tmp = self.dir / f"run{run}"
            tmp.symlink_to(self.dir / f"real{run}")
            for name in repo_files:
                f = tmp / "repo" / name
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text('#!/bin/sh\necho "interop $CLL_GO_ROOT $CLL_TS_ROOT" >> "$LOG"\n')
                f.chmod(0o755)
            (tmp / "repo/ts").mkdir()
            log = self.dir / f"log{run}"
            runs.append((tmp, log, self._spawn(
                harness, DIR=str(self.dir), RUN=run, TMP_RUN=str(tmp), LOG=str(log),
                PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}")))
        for tmp, log, p in runs:
            _, err = p.communicate(timeout=60)
            self.assertEqual(p.returncode, 0, err)
            calls = log.read_text()
            own = f"{tmp.resolve()}/cll"
            for call in (f"python -m pip install -q -e {own}/python", f"npm --prefix {own}/ts ci",
                         f"npm --prefix {own}/ts run build", f"interop {own}/go {own}/ts"):
                self.assertIn(call + "\n", calls)
            self.assertNotIn(str(self.cache), calls)
            self.assertRegex(calls, rf"(?m)^python -m pip install -q -e {re.escape(str(tmp))}/aac\.\w+/src/python$")
            self.assertEqual((tmp / "cll/go/file").read_text(), "go")
            self.assertFalse((tmp / "cll/ts/node_modules/stale").exists())
        self.assertEqual(before, sorted(str(f.relative_to(cached)) for f in cached.rglob("*") if ".git" not in f.parts))

@unittest.skipUnless(BASH and GIT, "needs bash and git")
class AacExportTests(unittest.TestCase):
    """No agent-action-capsule install writes into the shared cached checkout (#700)."""

    INSTALLS = ("python_test 3.12", "python_inspect_ai", "python_extras mcp", "python_extras adk", "python_store 3.12")

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.dir)
        self.script = CHECK_SH.read_text()
        # A warm cache: a checkout holding what earlier editable installs left.
        self.cached = self.dir / "cache/aac"
        (self.cached / "python/pkg").mkdir(parents=True)
        (self.cached / ".gitignore").write_text("*.egg-info/\n__pycache__/\n")
        (self.cached / "python/pkg/__init__.py").write_text("committed")
        _git("init", "-q", cwd=self.cached)
        _git("add", ".", cwd=self.cached)
        _git("commit", "-q", "-m", "first", cwd=self.cached)
        for stale in ("python/pkg.egg-info/PKG-INFO", "python/pkg/__pycache__/stale.pyc"):
            (self.cached / stale).parent.mkdir()
            (self.cached / stale).write_text("stale")
        self.tmp = self.dir / "run"
        (self.tmp / "results").mkdir(parents=True)
        for sub in ("repo/python", "repo/python-store", "repo/.github/scripts"):
            (self.tmp / sub).mkdir(parents=True)
        (self.tmp / "repo/.github/scripts/python_extras_tests.sh").write_text("")
        # python_test needs a database test file to run under the lock.
        (self.tmp / "repo/python/tests").mkdir()
        (self.tmp / "repo/python/tests/test_db.py").write_text("CAPSULE_STORAGE_TEST_MYSQL")
        # pip checks the export it is given, then writes what an editable install does.
        bin_dir = self.dir / "venv/bin"
        bin_dir.mkdir(parents=True)
        (bin_dir / "pip").write_text("""#!/bin/sh
for a in "$@"; do
  case "$a" in
    */src/python*)
      src=${a%%\\[*}
      [ -f "$src/pkg/__init__.py" ] && [ ! -e "$src/pkg.egg-info" ] && [ ! -e "$src/pkg/__pycache__" ] || exit 7
      mkdir "$src/pkg.egg-info" "$src/pkg/__pycache__" || exit 8
      echo "$src" >> "$DIR/installs" ;;
  esac
done
""")
        (bin_dir / "python").write_text("#!/bin/sh\n")
        for tool in bin_dir.iterdir():
            tool.chmod(0o755)

    def _run(self, body: str, prelude: str = ""):
        funcs = "".join(_function(self.script, f) for f in (
            "export_checkout", "aac_export", "step", "python_test", "python_inspect_ai", "python_extras", "python_store"))
        harness = f"""set -uo pipefail
tmp="{self.tmp}" repo="{self.tmp}/repo" aac_main="{self.cached}" lane=py mysql_port=1 shared_pg_port=2
venv() {{ echo "{self.dir}/venv"; }}
db_exclusive() {{ :; }}
{prelude}
{funcs}
{body}
"""
        return subprocess.run([BASH, "-c", harness], env={**os.environ, "DIR": str(self.dir)},
                              capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)

    def _cache_state(self):
        return {str(f.relative_to(self.cached)): (f.stat().st_mtime_ns, f.read_bytes() if f.is_file() else None)
                for f in self.cached.rglob("*") if ".git" not in f.relative_to(self.cached).parts}

    def test_lanes_of_one_run_each_install_their_own_export(self):
        before = self._cache_state()
        # All at once, as the lanes run.
        p = self._run("\n".join(f'step "{i}" {i} &' for i in self.INSTALLS) + "\nwait")
        results = (self.tmp / "results/py").read_text()
        self.assertEqual(len(re.findall(r"(?m)^ok ", results)), len(self.INSTALLS), results + p.stderr + p.stdout)
        installs = (self.dir / "installs").read_text().splitlines()
        self.assertEqual(len(set(installs)), len(self.INSTALLS), installs)
        for src in installs:
            self.assertTrue(src.startswith(f"{self.tmp}/aac."), src)
        self.assertEqual(self._cache_state(), before)

    def test_a_failed_export_fails_the_step_before_the_install(self):
        # git archive writes a whole archive, then fails.
        p = self._run('step "python inspect-ai" python_inspect_ai',
                      prelude='git() { command git "$@"; local rc=$?; [[ " $* " != *" archive "* ]] || return 3; return $rc; }')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertRegex((self.tmp / "results/py").read_text(), r"^FAIL  python inspect-ai .*exit 3")
        self.assertFalse((self.dir / "installs").exists())

    def test_check_sh_installs_nothing_from_the_cached_checkout(self):
        self.assertEqual([line for line in self.script.splitlines()
                          if re.search(r"\bpip\b.*\binstall\b.*\$\{?aac_main", line)], [])


if __name__ == "__main__":
    unittest.main()
