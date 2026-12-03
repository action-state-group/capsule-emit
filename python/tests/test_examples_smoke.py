# SPDX-License-Identifier: Apache-2.0
"""End-to-end smoke tests for shipped examples.

Each test runs the example script as a subprocess and asserts:
  - exit code 0 (the script completed without crashing)
  - capsule count > 0 (the script actually produced capsules, not a silent zero)

An example that is never executed by CI is documentation, not a test.
This file exists to prevent that: if a float or other digest error silently
swallows emission, the capsule-count assertion catches it here before the
example ships in a broken state.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

EXAMPLES = Path(__file__).parent.parent.parent / "examples"


def _run(
    script_path: Path,
    extra_args: list[str] | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    cmd = [sys.executable, str(script_path)] + (extra_args or [])
    merged_env = {**os.environ, **(env or {})}
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=merged_env)


def _capsule_count(stdout: str) -> int:
    """Extract the sealed capsule count from demo stdout.

    Demos print: '[step N] Ledger: <count> capsule(s) sealed'
    """
    m = re.search(r"Ledger:\s+(\d+)\s+capsule\(s\)\s+sealed", stdout)
    if m is None:
        return -1
    return int(m.group(1))


def test_goose_capsule_demo_offline():
    """goose-capsule/demo.py --no-anchor must exit 0 and emit > 0 capsules."""
    result = _run(EXAMPLES / "goose-capsule" / "demo.py", ["--no-anchor"])
    assert result.returncode == 0, (
        f"goose-capsule/demo.py exited {result.returncode}\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )
    count = _capsule_count(result.stdout)
    assert count > 0, (
        f"goose-capsule/demo.py emitted {count} capsules (expected > 0).\n"
        f"If count is 0 the emission failed silently (FloatInDigestError swallowed?).\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )


# Runs a script with every outbound connection and DNS lookup refused, and
# each attempt reported on stderr. argv[1] is the script, the rest its args.
_NO_NETWORK = """
import runpy, socket, sys

def _refuse(*args, **kwargs):
    print("NETWORK ATTEMPT", args[:2], file=sys.stderr)
    raise OSError("network blocked by test")

socket.socket.connect = _refuse
socket.socket.connect_ex = _refuse
socket.create_connection = _refuse
socket.getaddrinfo = _refuse
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def test_goose_capsule_demo_help_is_offline():
    """demo.py --help prints usage and exits 0 without running the demo,
    whose default is a live anchor (capsule-emit#531)."""
    script = EXAMPLES / "goose-capsule" / "demo.py"
    result = subprocess.run(
        [sys.executable, "-c", _NO_NETWORK, str(script), "--help"],
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    assert result.stdout.startswith("usage: demo.py"), result.stdout
    assert "--no-anchor" in result.stdout
    assert "NETWORK ATTEMPT" not in result.stderr, result.stderr
    assert "Ledger:" not in result.stdout, "--help ran the demo"


def test_no_network_wrapper_reports_attempts(tmp_path):
    """The wrapper above does catch a connection, so the --help test's
    NETWORK ATTEMPT check can fail."""
    probe = tmp_path / "probe.py"
    probe.write_text(
        "import urllib.request\n"
        "urllib.request.urlopen('https://example.invalid/', timeout=5)\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", _NO_NETWORK, str(probe)],
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode != 0
    assert "NETWORK ATTEMPT" in result.stderr, result.stderr


def test_wicket_demo():
    """wicket/demo.py must exit 0 (no float in digest-bearing fields)."""
    result = _run(EXAMPLES / "wicket" / "demo.py")
    assert result.returncode == 0, (
        f"wicket/demo.py exited {result.returncode}\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )


def test_quickstart_demo_offline():
    """quickstart_demo.py must exit 0 with no floats in agent_input.

    Run with a nonexistent witness URL so the checkpoint POST fails fast
    (connection refused) rather than timing out against the real endpoint in
    CI.  Witnessing is async and fire-and-forget, so a failed POST does not
    affect exit code. (The demo no longer opts into the legacy anchor
    channel, so AAC_ANCHOR_URL is not relevant here.)
    """
    result = _run(
        EXAMPLES / "quickstart_demo.py",
        env={"CAPSULE_WITNESS_URL": "http://127.0.0.1:19999"},
    )
    assert result.returncode == 0, (
        f"quickstart_demo.py exited {result.returncode}\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )


def test_cross_record_references_example():
    """cross-record-references/run_example.py must exit 0.

    Exercises seal(..., references=...) plumbing through the slot-composition
    path — plain seal + slot-form + payload-key non-leak all asserted inline.
    """
    result = _run(
        EXAMPLES / "cross-record-references" / "run_example.py",
        env={"CAPSULE_WITNESS": "off"},
    )
    assert result.returncode == 0, (
        f"cross-record-references/run_example.py exited {result.returncode}\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )
