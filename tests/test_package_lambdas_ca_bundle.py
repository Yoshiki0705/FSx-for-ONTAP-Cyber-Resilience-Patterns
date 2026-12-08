"""``scripts/package-lambdas.sh`` and the Amazon FSx CA bundle.

The script runs inside a copy of the project in a temporary directory, so the repository's
``lambda-packages/`` is never touched. ``curl`` is a stub on ``PATH`` that records its arguments and
copies a local file: nothing here reaches the network, and a test that reaches ``curl`` when it
must not fails.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import zipfile
from pathlib import Path

import pytest

from tests.cfn_helpers import ROOT

SCRIPT = ROOT / "scripts" / "package-lambdas.sh"
FIXTURES = ROOT / "tests" / "fixtures" / "ca_bundle"
TEST_CA = FIXTURES / "test-ca.crt"
AWS_CA = FIXTURES / "amazon-fsx-ap-northeast-1.crt"
BUNDLE_NAME = "fsx-ca-bundle.pem"
PUBLIC_URL = "https://fsx-aws-certificates.s3.amazonaws.com/bundle-{region}.pem"
GOV_URL = "https://fsx-aws-us-gov-certificates.s3.us-gov-west-1.amazonaws.com/bundle-{region}.pem"
CN_URL = "https://fsx-aws-cn-certificates.s3.cn-north-1.amazonaws.com.cn/bundle-{region}.pem"

pytestmark = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("zip", "unzip", "zipinfo", "shasum", "python3")),
    reason="package-lambdas.sh needs zip, unzip, zipinfo, shasum and python3",
)

CURL_STUB = """#!/usr/bin/env bash
# Records the call; copies $STUB_CURL_BODY to the --output file; exits with $STUB_CURL_RC.
printf '%s\\n' "$*" >> "$STUB_CURL_LOG"
out=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --output|-o) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[[ "${STUB_CURL_RC:-0}" == "0" ]] || exit "$STUB_CURL_RC"
cp "$STUB_CURL_BODY" "$out"
"""


class Project:
    """A copy of the files the script reads, with a stub ``curl`` in front of the real one."""

    def __init__(self, root: Path) -> None:
        self.root = root
        for relative in (
            "solutions/shared/ontap_client.py",
            "solutions/event-driven-response/lambda",
            "solutions/deep-instinct/verdict_handler.py",
            "solutions/trendai-file-security/scan_result_handler.py",
        ):
            source = ROOT / relative
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            if source.is_dir():
                shutil.copytree(source, target, ignore=shutil.ignore_patterns("__pycache__"))
            else:
                shutil.copy(source, target)
        (root / "scripts").mkdir()
        shutil.copy(SCRIPT, root / "scripts" / "package-lambdas.sh")
        self.bin = root / "stub-bin"
        self.bin.mkdir()
        curl = self.bin / "curl"
        curl.write_text(CURL_STUB)
        curl.chmod(curl.stat().st_mode | stat.S_IXUSR)
        self.curl_log = root / "curl.log"
        self.curl_log.touch()

    @property
    def curl_calls(self) -> list[str]:
        return [line for line in self.curl_log.read_text().splitlines() if line]

    @property
    def out(self) -> Path:
        return self.root / "lambda-packages"

    def run(self, *args: str, body: Path | None = TEST_CA, curl_rc: int = 0) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(self.root),
            "STUB_CURL_LOG": str(self.curl_log),
            "STUB_CURL_BODY": str(body or TEST_CA),
            "STUB_CURL_RC": str(curl_rc),
        }
        return subprocess.run(
            ["bash", str(self.root / "scripts" / "package-lambdas.sh"), *args],
            capture_output=True,
            text=True,
            env=env,
            cwd=self.root,
            check=False,
        )

    def zips(self) -> list[Path]:
        return sorted(self.out.glob("*.zip")) if self.out.exists() else []

    def manifest(self) -> dict[str, str]:
        return json.loads((self.out / "manifest.json").read_text())

    def members(self, name: str) -> list[str]:
        (archive,) = self.out.glob(f"{name}-*.zip")
        with zipfile.ZipFile(archive) as z:
            return z.namelist()

    def read_member(self, name: str, member: str) -> bytes:
        (archive,) = self.out.glob(f"{name}-*.zip")
        with zipfile.ZipFile(archive) as z:
            return z.read(member)


@pytest.fixture
def project(tmp_path: Path) -> Project:
    return Project(tmp_path / "project")


def refused(result: subprocess.CompletedProcess[str]) -> bool:
    """The script stopped on purpose: a non-zero exit that is not an unknown-option error."""
    return result.returncode != 0 and "Unknown option" not in result.stderr


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestWithoutTheFlag:
    """The provenance workflow runs the script like this, with no network."""

    def test_it_succeeds_without_calling_curl(self, project):
        result = project.run()
        assert result.returncode == 0, result.stderr
        assert project.curl_calls == []

    def test_no_zip_holds_a_bundle_and_the_manifest_has_no_bundle_entry(self, project):
        assert project.run().returncode == 0
        for name in ("event-transformer", "quarantine-action", "verdict-handler", "scan-result-handler"):
            assert BUNDLE_NAME not in project.members(name)
        assert not [key for key in project.manifest() if "ca-bundle" in key]

    def test_it_says_that_the_lambda_will_fail_closed_unless_the_bundle_is_added(self, project):
        result = project.run()
        assert "--with-ca-bundle" in result.stderr
        assert "OntapTlsVerify" in result.stderr


class TestWithALocalFile:
    def test_the_bundle_goes_into_the_quarantine_zip_only(self, project):
        result = project.run("--ca-bundle-file", str(TEST_CA))
        assert result.returncode == 0, result.stderr
        assert project.members("quarantine-action").count(BUNDLE_NAME) == 1
        assert project.read_member("quarantine-action", BUNDLE_NAME) == TEST_CA.read_bytes()
        for name in ("event-transformer", "verdict-handler", "scan-result-handler"):
            assert BUNDLE_NAME not in project.members(name)

    def test_the_bundle_sits_at_the_zip_root_where_lambda_unpacks_it_to_var_task(self, project):
        project.run("--ca-bundle-file", str(TEST_CA))
        names = project.members("quarantine-action")
        assert BUNDLE_NAME in names and "ontap_client.py" in names and "quarantine_action.py" in names

    def test_the_manifest_records_the_sha256_and_that_the_source_was_a_local_file(self, project):
        project.run("--ca-bundle-file", str(TEST_CA))
        manifest = project.manifest()
        assert manifest["fsx-ca-bundle-sha256"] == sha256(TEST_CA)
        assert manifest["fsx-ca-bundle-source"] == "local-file"
        assert {"event-transformer", "quarantine-action"} <= set(manifest)

    def test_it_makes_no_network_call(self, project):
        result = project.run("--ca-bundle-file", str(TEST_CA))
        assert result.returncode == 0, result.stderr
        assert project.curl_calls == []

    def test_a_different_bundle_gives_a_different_zip_name(self, project, tmp_path):
        project.run("--ca-bundle-file", str(TEST_CA))
        first = project.manifest()["quarantine-action"]
        project.run("--ca-bundle-file", str(AWS_CA))
        second = project.manifest()["quarantine-action"]
        assert first != second

    def test_the_real_amazon_fsx_bundle_format_is_accepted(self, project):
        result = project.run("--ca-bundle-file", str(AWS_CA))
        assert result.returncode == 0, result.stderr
        assert project.manifest()["fsx-ca-bundle-sha256"] == sha256(AWS_CA)


class TestDownload:
    def test_a_public_region_is_fetched_from_the_documented_url(self, project):
        result = project.run("--with-ca-bundle", "--region", "ap-northeast-1")
        assert result.returncode == 0, result.stderr
        (call,) = project.curl_calls
        assert PUBLIC_URL.format(region="ap-northeast-1") in call.split()
        assert "--fail" in call and "--proto =https" in call
        manifest = project.manifest()
        assert manifest["fsx-ca-bundle-source"] == PUBLIC_URL.format(region="ap-northeast-1")
        assert manifest["fsx-ca-bundle-sha256"] == sha256(TEST_CA)
        assert project.read_member("quarantine-action", BUNDLE_NAME) == TEST_CA.read_bytes()

    @pytest.mark.parametrize(
        ("region", "url"),
        [("us-gov-west-1", GOV_URL), ("cn-north-1", CN_URL), ("eu-central-1", PUBLIC_URL)],
    )
    def test_each_partition_uses_its_own_documented_url(self, project, region, url):
        assert project.run("--with-ca-bundle", "--region", region).returncode == 0
        (call,) = project.curl_calls
        assert url.format(region=region) in call.split()

    def test_the_region_defaults_to_aws_region_of_the_script(self, project):
        assert project.run("--with-ca-bundle").returncode == 0
        (call,) = project.curl_calls
        assert PUBLIC_URL.format(region="ap-northeast-1") in call.split()

    @pytest.mark.parametrize("region", ["../x", "ap-northeast-1/../../x", "AP-NORTHEAST-1", "ap northeast 1", "x;rm", ""])
    def test_a_region_that_is_not_a_region_name_never_reaches_curl(self, project, region):
        result = project.run("--with-ca-bundle", "--region", region)
        assert refused(result), result.stderr
        assert project.curl_calls == []

    def test_a_failed_download_stops_the_build_before_any_zip_is_written(self, project):
        result = project.run("--with-ca-bundle", "--region", "ap-northeast-1", curl_rc=22)
        assert refused(result), result.stderr
        assert len(project.curl_calls) == 1
        assert project.zips() == []
        assert not (project.out / "manifest.json").exists()


@pytest.fixture
def bad_file(tmp_path: Path):
    def make(content: bytes) -> Path:
        path = tmp_path / "candidate.crt"
        path.write_bytes(content)
        return path

    return make


# Built from parts so that no private-key marker appears in this file; the block is not a real key.
KEY_BLOCK = "-----BEGIN " + "PRIVATE KEY-----\nQUJD\n-----END " + "PRIVATE KEY-----\n"


class TestValidation:
    """What the script refuses to ship as a trust anchor."""

    CERT = TEST_CA.read_text()

    @pytest.mark.parametrize(
        ("label", "content"),
        [
            ("html error page", b"<html><body>AccessDenied</body></html>\n"),
            ("empty", b""),
            ("private key", KEY_BLOCK.encode()),
            ("garbage between blocks", (CERT + "\nnot a certificate\n" + CERT).encode()),
            ("truncated", CERT[:-40].encode()),
            ("bad base64", b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"),
            ("certificate plus private key", (CERT + KEY_BLOCK).encode()),
            ("too large", (CERT * 3000).encode()),
            ("non-ascii", (CERT + "é").encode()),
        ],
    )
    def test_a_file_that_is_not_a_certificate_bundle_stops_the_build(self, project, bad_file, label, content):
        result = project.run("--ca-bundle-file", str(bad_file(content)))
        assert refused(result), (label, result.stderr)
        assert not (project.out / "manifest.json").exists(), label
        assert project.zips() == [], label

    def test_a_downloaded_error_page_stops_the_build_too(self, project, bad_file):
        page = bad_file(b"<?xml version='1.0'?><Error><Code>AccessDenied</Code></Error>\n")
        result = project.run("--with-ca-bundle", "--region", "ap-northeast-1", body=page)
        assert refused(result), result.stderr
        assert len(project.curl_calls) == 1
        assert not (project.out / "manifest.json").exists()

    def test_a_missing_file_stops_the_build(self, project, tmp_path):
        result = project.run("--ca-bundle-file", str(tmp_path / "absent.crt"))
        assert refused(result), result.stderr
        assert "absent.crt" in result.stderr

    def test_two_certificates_are_accepted(self, project, bad_file):
        both = bad_file((self.CERT + AWS_CA.read_text()).encode())
        assert project.run("--ca-bundle-file", str(both)).returncode == 0


class TestHelp:
    def test_the_flags_are_documented_in_help(self, project):
        out = project.run("--help").stdout
        assert "--with-ca-bundle" in out and "--ca-bundle-file" in out
