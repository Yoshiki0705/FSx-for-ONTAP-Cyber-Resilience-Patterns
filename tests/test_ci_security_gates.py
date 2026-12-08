"""The security scans in ci.yml are gates: a finding above their threshold fails the job.

``bandit ... || true`` and ``pip-audit ... || true`` passed whatever the scan found, so a
new High finding or a vulnerable pinned dependency could not turn the job red.
These tests read the commands from ``.github/workflows/ci.yml`` and, where bandit is
installed, run the bandit command as written on small fixtures.
"""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.cfn_helpers import ROOT

CI = ROOT / ".github" / "workflows" / "ci.yml"
_SWALLOWED = re.compile(r"\|\|\s*(true|:|exit\s+0)\b|;\s*true\b")
_FORMAT_WORDS = r"(json|columns|markdown|cyclonedx-json|cyclonedx-xml)"


def _workflow() -> dict:
    return yaml.safe_load(CI.read_text())


def _steps() -> list[dict]:
    return _workflow()["jobs"]["lint-and-test"]["steps"]


def _scan_steps(tool: str) -> list[dict]:
    return [s for s in _steps() if re.search(rf"^\s*{re.escape(tool)}\s", s.get("run", ""), re.MULTILINE)]


@pytest.mark.parametrize("tool", ["bandit", "pip-audit"])
def test_a_scan_step_exists_and_its_result_is_not_swallowed(tool: str) -> None:
    steps = _scan_steps(tool)
    assert steps, f"ci.yml has no step that runs {tool}"
    for step in steps:
        assert not _SWALLOWED.search(step["run"]), f"{step['name']}: the exit code of {tool} is swallowed"
        assert step.get("continue-on-error") in (None, False), f"{step['name']}: continue-on-error hides the result"


def test_pip_audit_output_option_is_a_file_not_a_format() -> None:
    """`pip-audit --output json` writes to a file named json; the format option is `--format`."""
    for step in _scan_steps("pip-audit"):
        assert not re.search(rf"(--output|-o)\s+{_FORMAT_WORDS}\b", step["run"])


def test_the_pip_audit_ignore_list_gives_a_vulnerability_id_each() -> None:
    for step in _scan_steps("pip-audit"):
        for ignored in re.findall(r"--ignore-vuln\s+(\S+)", step["run"]):
            assert re.match(
                r"^(GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|CVE-\d{4}-\d{4,}|PYSEC-\d{4}-\d+)$", ignored
            ), ignored


def test_ci_runs_when_the_files_the_deployment_tests_read_change() -> None:
    triggers = _workflow().get("on") or _workflow()[True]
    for event in ("push", "pull_request"):
        paths = triggers[event]["paths"]
        for needed in ("Makefile", "parameters/**", "cfn-params/**", "env.example"):
            assert needed in paths, f"{event} paths of ci.yml do not include {needed}"


# ---------------------------------------------------------------------------
# bandit, as ci.yml runs it
# ---------------------------------------------------------------------------
def _bandit_command(target: Path) -> list[str]:
    (step,) = _scan_steps("bandit")
    (line,) = [ln.strip() for ln in step["run"].splitlines() if ln.strip().startswith("bandit ")]
    tokens = shlex.split(line)
    assert "solutions/" in tokens, "the bandit command no longer scans solutions/"
    return [str(target) if token == "solutions/" else token for token in tokens]


def _run_bandit(tmp_path: Path, source: str) -> int:
    (tmp_path / "sample.py").write_text(source)
    return subprocess.run(_bandit_command(tmp_path), capture_output=True, text=True, check=False).returncode  # noqa: S603


needs_bandit = pytest.mark.skipif(
    shutil.which("bandit") is None, reason="bandit is not installed (CI installs it before pytest)"
)


@needs_bandit
def test_a_medium_severity_finding_fails_the_command(tmp_path: Path) -> None:
    assert _run_bandit(tmp_path, "import pickle\n\n\ndef load(blob):\n    return pickle.loads(blob)\n") != 0


@needs_bandit
def test_a_high_severity_finding_fails_the_command(tmp_path: Path) -> None:
    assert _run_bandit(tmp_path, "import subprocess\n\n\ndef run(cmd):\n    subprocess.call(cmd, shell=True)\n") != 0


@needs_bandit
def test_a_low_severity_finding_alone_passes(tmp_path: Path) -> None:
    assert _run_bandit(tmp_path, "def check(value):\n    assert value\n") == 0
