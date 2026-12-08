"""The build provenance workflows keep the shape the adoption guide describes.

``provenance.yml`` and ``sbom.yml`` attest release-relevant files. These tests read the
workflow files and check what a review would check by eye: the signing permissions sit only on
the job that attests, the triggers exclude pull requests, every ``uses:`` is a full commit SHA
with a version comment, checkout does not keep credentials, and the packaging step is the
script a person runs locally.
"""
from __future__ import annotations

import re
from typing import Any

import pytest
import yaml

from tests.cfn_helpers import ROOT

WORKFLOWS = ROOT / ".github" / "workflows"
ATTESTING = ["provenance.yml", "sbom.yml"]
_SIGNING = {"id-token", "attestations"}
_SHA_USES = re.compile(r"^\s*(?:-\s+)?uses:\s+(?P<ref>\S+)@(?P<sha>[0-9a-f]{40})\s+#\s+\S+", re.MULTILINE)
_ANY_USES = re.compile(r"^\s*(?:-\s+)?uses:\s+(?P<ref>\S+)", re.MULTILINE)


def _load(name: str) -> dict[str, Any]:
    return yaml.safe_load((WORKFLOWS / name).read_text())


def _triggers(workflow: dict[str, Any]) -> dict[str, Any]:
    # PyYAML reads the bare key ``on`` as the boolean True.
    return workflow.get("on", workflow.get(True))


def _attest_jobs(workflow: dict[str, Any]) -> list[str]:
    return [
        name
        for name, job in workflow["jobs"].items()
        if any(str(step.get("uses", "")).startswith("actions/attest@") for step in job.get("steps", []))
    ]


@pytest.mark.parametrize("name", ATTESTING)
def test_triggers_are_push_to_main_and_manual_only(name: str) -> None:
    triggers = _triggers(_load(name))
    assert set(triggers) == {"push", "workflow_dispatch"}
    assert triggers["push"] == {"branches": ["main"]}


@pytest.mark.parametrize("name", ATTESTING)
def test_workflow_default_permissions_are_empty(name: str) -> None:
    assert _load(name)["permissions"] == {}


@pytest.mark.parametrize("name", ATTESTING)
def test_signing_permissions_only_on_the_attest_job(name: str) -> None:
    workflow = _load(name)
    attesting = _attest_jobs(workflow)
    assert attesting, f"{name} has no job that uses actions/attest"
    for job_name, job in workflow["jobs"].items():
        permissions = job.get("permissions", {})
        granted = {key for key, value in permissions.items() if value == "write"}
        if job_name in attesting:
            assert granted == _SIGNING, f"{name}:{job_name} must hold exactly {sorted(_SIGNING)} as write"
            assert permissions.get("contents") == "read"
        else:
            assert not granted & _SIGNING, f"{name}:{job_name} must not hold signing permissions"


@pytest.mark.parametrize("name", ATTESTING)
def test_attest_job_runs_after_the_job_that_makes_the_files(name: str) -> None:
    workflow = _load(name)
    for job_name in _attest_jobs(workflow):
        assert workflow["jobs"][job_name].get("needs"), f"{name}:{job_name} must depend on the job that makes the files"


@pytest.mark.parametrize("name", ["provenance.yml", "sbom.yml", "ci.yml"])
def test_every_action_is_pinned_to_a_full_sha_with_a_version_comment(name: str) -> None:
    text = (WORKFLOWS / name).read_text()
    all_uses = [m.group("ref") for m in _ANY_USES.finditer(text) if "@" in m.group("ref")]
    pinned = {m.group("ref") + "@" + m.group("sha") for m in _SHA_USES.finditer(text)}
    for ref in all_uses:
        assert ref in pinned, f"{name}: {ref} is not pinned to a 40-character SHA with a version comment"


def test_checkout_does_not_persist_credentials() -> None:
    for name in ATTESTING:
        for job in _load(name)["jobs"].values():
            for step in job.get("steps", []):
                if str(step.get("uses", "")).startswith("actions/checkout@"):
                    assert step["with"]["persist-credentials"] is False


def test_no_attesting_workflow_uses_pull_request_triggers() -> None:
    for name in ATTESTING:
        text = (WORKFLOWS / name).read_text()
        assert "pull_request" not in text.replace("pull requests", "")


def test_provenance_builds_with_the_local_packaging_script_and_no_upload() -> None:
    workflow = _load("provenance.yml")
    runs = [step.get("run", "") for step in workflow["jobs"]["build"]["steps"]]
    assert "./scripts/package-lambdas.sh" in runs
    assert not any("--upload" in run or "aws " in run for run in runs)
    attest_steps = [s for s in workflow["jobs"]["attest"]["steps"] if str(s.get("uses", "")).startswith("actions/attest@")]
    subjects = attest_steps[0]["with"]["subject-path"]
    assert "lambda-packages/*.zip" in subjects and "lambda-packages/manifest.json" in subjects
