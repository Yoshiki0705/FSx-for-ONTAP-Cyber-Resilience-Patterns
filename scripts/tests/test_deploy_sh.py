"""Shell-level tests for scripts/deploy.sh with a stub ``aws`` on PATH.

The script is copied into a temporary project so that nothing in the real tree is touched and
``package-lambdas.sh`` can be replaced by a stub that records its arguments. No AWS call is made.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SECRET = "S3cr3t-Pass-for-tests"

AWS_STUB = """#!/bin/sh
printf '%s\\n' "$*" >> "$AWS_STUB_LOG"
if [ "$1" = "sts" ]; then
  echo '{"Arn": "arn:aws:iam::123456789012:user/test"}'
fi
exit 0
"""

PACKAGE_STUB = """#!/bin/sh
printf 'package-lambdas %s\\n' "$*" >> "$AWS_STUB_LOG"
exit 0
"""


def _write_exec(target: Path, text: str) -> None:
    target.write_text(text)
    target.chmod(target.stat().st_mode | stat.S_IXUSR)


@pytest.fixture
def project(tmp_path: Path) -> dict[str, Path]:
    """A throwaway project: real deploy.sh, stub package-lambdas.sh, stub aws."""
    scripts = tmp_path / "proj" / "scripts"
    scripts.mkdir(parents=True)
    (tmp_path / "proj" / "templates").mkdir()
    shutil.copy(REPO / "scripts" / "deploy.sh", scripts / "deploy.sh")
    _write_exec(scripts / "package-lambdas.sh", PACKAGE_STUB)
    stubs = tmp_path / "bin"
    stubs.mkdir()
    _write_exec(stubs / "aws", AWS_STUB)
    return {"script": scripts / "deploy.sh", "bin": stubs, "log": tmp_path / "aws.log"}


def _run(project: dict[str, Path], *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    base = {
        "PATH": f"{project['bin']}:/usr/bin:/bin",
        "HOME": str(project["log"].parent),
        "AWS_STUB_LOG": str(project["log"]),
    }
    base.update(env or {})
    return subprocess.run(
        ["/bin/bash", str(project["script"]), *args],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        env=base,
        check=False,
    )


def _log(project: dict[str, Path]) -> str:
    return project["log"].read_text() if project["log"].exists() else ""


def test_storage_passes_password_and_never_prints_it(project: dict[str, Path]) -> None:
    result = _run(project, "dev", "storage", env={"FSX_ADMIN_PASSWORD": SECRET})
    assert result.returncode == 0, result.stderr
    deploys = [line for line in _log(project).splitlines() if line.startswith("cloudformation deploy")]
    assert len(deploys) == 1
    assert f"FsxAdminPassword={SECRET}" in deploys[0]
    assert SECRET not in result.stdout
    assert SECRET not in result.stderr


def test_storage_without_password_refuses_before_any_aws_call(project: dict[str, Path]) -> None:
    result = _run(project, "dev", "storage")
    assert result.returncode != 0
    assert "FSX_ADMIN_PASSWORD" in result.stdout + result.stderr
    assert _log(project) == ""


def test_all_without_password_refuses_before_packaging(project: dict[str, Path]) -> None:
    result = _run(project, "dev", "all")
    assert result.returncode != 0
    assert _log(project) == ""


@pytest.mark.parametrize("value", ["short", "x" * 51, "not-used-for-existing-fsx"])
def test_bad_password_is_refused_without_echoing_it(project: dict[str, Path], value: str) -> None:
    result = _run(project, "dev", "storage", env={"FSX_ADMIN_PASSWORD": value})
    assert result.returncode != 0
    assert value not in result.stdout + result.stderr
    assert "cloudformation deploy" not in _log(project)


def test_password_is_not_traced_even_when_shell_tracing_is_requested(project: dict[str, Path]) -> None:
    result = _run(
        project,
        "dev",
        "storage",
        env={"FSX_ADMIN_PASSWORD": SECRET, "SHELLOPTS": "xtrace"},
    )
    assert SECRET not in result.stdout
    # The value does reach the stub's argv, but the script itself must not trace it.
    assert "+ deploy_storage" not in result.stderr
    assert SECRET not in result.stderr


def test_network_does_not_need_a_password(project: dict[str, Path]) -> None:
    result = _run(project, "dev", "network")
    assert result.returncode == 0, result.stderr
    assert "FsxAdminPassword" not in _log(project)


def test_package_uploads_when_bucket_is_set(project: dict[str, Path]) -> None:
    result = _run(project, "dev", "package", env={"LAMBDA_ARTIFACT_BUCKET": "example-bucket"})
    assert result.returncode == 0, result.stderr
    assert "package-lambdas --upload" in _log(project)


def test_package_without_bucket_does_not_upload_and_says_so(project: dict[str, Path]) -> None:
    result = _run(project, "dev", "package")
    assert result.returncode == 0, result.stderr
    assert "package-lambdas" in _log(project)
    assert "--upload" not in _log(project)
    assert "nothing is uploaded" in result.stdout + result.stderr


def test_script_does_not_enable_xtrace() -> None:
    text = (REPO / "scripts" / "deploy.sh").read_text()
    assert "set -x" not in text.replace("set +x", "")
    assert "set -euxo" not in text
    assert os.access(REPO / "scripts" / "deploy.sh", os.R_OK)


def test_package_packs_the_region_ca_bundle_by_default(project: dict[str, Path]) -> None:
    """With OntapTlsVerify=true (the template default) the quarantine zip needs the FSx CA bundle."""
    result = _run(project, "dev", "package", env={"AWS_REGION": "eu-west-1"})
    assert result.returncode == 0, result.stderr
    assert "--with-ca-bundle --region eu-west-1" in _log(project)


def test_package_uses_a_local_ca_bundle_file_when_given(project: dict[str, Path]) -> None:
    """A downloaded bundle is packed without a network call."""
    result = _run(project, "dev", "package", env={"ONTAP_CA_BUNDLE_FILE": "/tmp/bundle.pem"})
    assert result.returncode == 0, result.stderr
    assert "--ca-bundle-file /tmp/bundle.pem" in _log(project)
    assert "--with-ca-bundle" not in _log(project)
