"""Refusals added for the third pillar (Requirement 4.4, design D-4, P3).

Order of work (待機列 #6 and Requirement 26.2): these tests were first run against the guards as
they were at ``9656030``. The ``BLOCKED`` inputs and the ``file://`` case failed there (the
verdict was ``allow``), and the ``ALLOWED`` reads passed. They pass with the change.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from benchmarks.recovery import guards as g
from tests.recovery_helpers import UUID_A, UUID_B

REPO = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).parent / "fixtures" / "forensics"

# Inputs the maintainer listed for Requirement 4.4: before the change the classifier said ``allow``.
BLOCKED = [
    "snaplock compliance-clock initialize -node node1",
    "snaplock compliance-clock initialize",
    "snaplock log create -vserver svm1 -volume audit -max-log-size 20MB",
    "snaplock log create",
    "snaplock compliance-clock ntp modify -is-enabled true",
    "snaplock compliance-clock ntp modify",
    "ssh fsxadmin@10.0.0.1 'snaplock compliance-clock initialize -node node1'",
    "echo ok; snaplock log create -vserver vs1 -volume v",
    "vserver audit create -vserver svm1 -destination /audit -snaplock-compliance true",
    'volume snapshot create -vserver svm1 -volume v -snapshot s -snaplock-expiry-time "11/10/2030 09:00:00"',
    "aws s3api put-object-lock-configuration --bucket p6f-x --object-lock-configuration file:///tmp/none",
    "aws s3api create-bucket --bucket p6f-x --object-lock-enabled-for-bucket",
    "aws cloudtrail create-trail --name p6f-t --s3-bucket-name b --is-organization-trail",
]
ALLOWED = [
    "snaplock compliance-clock show",
    "snaplock compliance-clock ntp show",
    "snaplock log show",
    "vserver audit show -vserver svm1",
    "vserver audit show -vserver svm1 -instance",
    "security audit show",
    "security audit log show -fields timestamp",
    "cluster date show",
    "cluster time-service ntp server show",
    "security login create -user-or-group-name p6f_audit_user -application ssh -authentication-method password -role fsxadmin-readonly",
    "security login role config show",
    "event notification destination show",
    "event log show",
    "volume snapshot create -vserver svm1 -volume p6f_data -snapshot p6f_s1",
    "git commit -m 'docs: snaplock compliance-clock initialize needs approval'",
    "gh pr create --title x --body 'snaplock log create is refused by the guard'",
]
APPROVAL_REQUIRED = [
    "cluster log-forwarding create -destination 10.0.0.9 -port 514 -protocol tcp-unencrypted",
    "cluster log-forwarding modify -destination 10.0.0.9 -port 514",
    "cluster log-forwarding delete -destination 10.0.0.9 -port 514",
    "ssh fsxadmin@10.0.0.1 'cluster log-forwarding create -destination 10.0.0.9 -port 514'",
    "curl -sk -X POST https://127.0.0.1:18443/api/security/audit/destinations -d '{}'",
]


@pytest.mark.parametrize("command", BLOCKED)
def test_irreversible_commands_are_blocked(command: str) -> None:
    assert g.classify_command(command) == "block"
    with pytest.raises(g.GuardError):
        g.check_command(command)


@pytest.mark.parametrize("command", ALLOWED)
def test_reads_and_prose_are_not_refused(command: str) -> None:
    assert g.classify_command(command) == "allow"
    g.check_command(command)


@pytest.mark.parametrize("command", APPROVAL_REQUIRED)
def test_log_forwarding_is_refused_as_needing_approval(command: str) -> None:
    with pytest.raises(g.GuardError, match="approval"):
        g.check_command(command)


def test_log_forwarding_show_and_audit_destination_reads_are_allowed() -> None:
    g.check_command("cluster log-forwarding show")
    g.check_command("curl -sk -X GET https://127.0.0.1:18443/api/security/audit/destinations")


def test_the_runbook_locked_snapshot_command_is_refused_as_written() -> None:
    """X7: the runbook's evidence snapshot carries the lock option; it must not run as it is written."""
    text = (REPO / "docs" / "runbooks" / "ransomware-recovery.md").read_text(encoding="utf-8")
    blocks = [b for b in re.findall(r"```bash\n(.*?)```", text, flags=re.S) if "-snaplock-expiry-time" in b and "snapshot create" in b]
    assert blocks, "the runbook no longer carries the command this test guards against"
    command = blocks[0].replace("\\\n", " ")
    with pytest.raises(g.GuardError):
        g.check_command(command)
    # The same snapshot without the lock is the preservation step this spec runs.
    unlocked = re.sub(r"-snaplock-expiry-time\s+\"[^\"]*\"", "", command)
    unlocked = "\n".join(line for line in unlocked.splitlines() if not line.lstrip().startswith("#"))
    g.check_command(unlocked)


# --- file:// JSON bodies (Requirement 4.4 (d)) ---------------------------------------------------


def _write(tmp_path: Path, body: dict) -> str:
    target = tmp_path / "input.json"
    target.write_text(json.dumps(body), encoding="utf-8")
    return f"file://{target}"


def test_a_json_file_that_carries_the_lock_configuration_is_refused(tmp_path: Path) -> None:
    ref = _write(tmp_path, {"OntapConfiguration": {"SnaplockConfiguration": {"SnaplockType": "ENTERPRISE", "AuditLogVolume": True}}})
    with pytest.raises(g.GuardError):
        g.check_command(f"aws fsx create-volume --cli-input-json {ref}")


def test_a_json_file_without_a_lock_passes(tmp_path: Path) -> None:
    ref = _write(tmp_path, {"Name": "p6f-ap1", "Type": "ONTAP"})
    g.check_command(f"aws fsx create-and-attach-s3-access-point --cli-input-json {ref}")


def test_an_unreadable_json_file_is_refused_not_ignored(tmp_path: Path) -> None:
    with pytest.raises(g.GuardError, match="cannot read"):
        g.check_command(f"aws fsx create-volume --cli-input-json file://{tmp_path}/missing.json")


def test_a_cloudformation_template_file_is_not_read(tmp_path: Path) -> None:
    """Only JSON payloads are judged; the existing ``--template-body file://...yaml`` calls keep working."""
    g.check_command(f"aws cloudformation create-stack --stack-name s --template-body file://{tmp_path}/absent.yaml")


# --- Hub guard parity ----------------------------------------------------------------------------


def test_every_hub_selftest_case_gets_the_same_verdict() -> None:
    data = json.loads((FIXTURES / "guard_selftest_cases.json").read_text(encoding="utf-8"))
    assert len(data["cases"]) >= 20
    wrong = [c["description"] for c in data["cases"] if g.classify_command(c["command"]) != c["expect"]]
    assert wrong == []


# --- profile: names, tags, destructive operations (P3) -------------------------------------------


@given(st.text(min_size=0, max_size=30))
def test_p3_only_p6f_names_pass_the_forensics_prefix(name: str) -> None:
    if name.startswith("p6f_"):
        g.check_name_prefix(name, "p6f_")
    else:
        with pytest.raises(g.GuardError):
            g.check_name_prefix(name, "p6f_")


def test_a_p5m_name_is_refused_under_the_forensics_prefix_and_the_reverse() -> None:
    with pytest.raises(g.GuardError):
        g.check_name_prefix("p5m_vol1", "p6f_")
    with pytest.raises(g.GuardError):
        g.check_name_prefix("p6f_vol1")
    g.check_name_prefix("p6f_vol1", "p6f_")


def _entry(kind: str, name: str, uuid: str = UUID_A, **extra: object) -> dict:
    return {"kind": kind, "name": name, "uuid": uuid, "state": "created", **extra}


def test_destructive_operation_needs_a_manifest_uuid_even_with_the_right_prefix() -> None:
    created = [_entry("ontap-volume", "p6f_audit", UUID_A)]
    g.check_destructive("volume-delete", g.ResourceRef("ontap-volume", "p6f_audit", UUID_A), created, "p6f_")
    with pytest.raises(g.GuardError):
        g.check_destructive("volume-delete", g.ResourceRef("ontap-volume", "p6f_audit", UUID_B), created, "p6f_")
    with pytest.raises(g.GuardError):
        g.check_destructive("volume-delete", g.ResourceRef("ontap-volume", "p5m_audit", UUID_A), [_entry("ontap-volume", "p5m_audit")], "p6f_")


def test_aws_named_kinds_need_the_hyphen_prefix() -> None:
    created = [_entry("s3-access-point", "p6f-ap1", "ap-1"), _entry("s3-access-point", "p6f_ap1", "ap-2")]
    g.check_destructive("s3-access-point-delete", g.ResourceRef("s3-access-point", "p6f-ap1", "ap-1"), created, "p6f_")
    with pytest.raises(g.GuardError):
        g.check_destructive("s3-access-point-delete", g.ResourceRef("s3-access-point", "p6f_ap1", "ap-2"), created, "p6f_")
    with pytest.raises(g.GuardError):
        g.check_destructive("s3-access-point-delete", g.ResourceRef("s3-access-point", "other-ap", "ap-3"), [_entry("s3-access-point", "other-ap", "ap-3")], "p6f_")


def test_tags_are_checked_against_the_forensics_project_tag() -> None:
    tag = {"Project": "fsxn-cyber-resilience-patterns", "Layer": "forensics", "Component": "phase6-measurement"}
    mine = {**tag, "MeasurementId": "p6-fm1-20261120", "Teardown": "required"}
    g.check_tags(mine, "p6-fm1-20261120", tag)
    with pytest.raises(g.GuardError):
        g.check_tags(mine, "p6-fm1-20261120")  # judged as the second pillar: Layer and Component differ
