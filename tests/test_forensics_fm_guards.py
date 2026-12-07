"""The executors' allow-list: a non-``p6f_`` target and an irreversible verb are refused (design D-4; P3)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from benchmarks.forensics import cli_rest, fm_guards
from benchmarks.forensics import ops_forensics as fops
from benchmarks.recovery import guards
from benchmarks.recovery.ops import Op

V = "11111111-2222-3333-4444-123456789012"  # a UUID the manifest created
OTHER = "99999999-8888-7777-6666-5555555555aa"  # a UUID it did not
def rest(method: str, path: str, body: Any = None) -> dict[str, Any]:
    return Op("ontap-rest", method=method, path=path, body=body).as_plan()
def aws(*argv: str) -> dict[str, Any]:
    return Op("aws-cli", argv=("aws", *argv)).as_plan()
def cli(text: str) -> dict[str, Any]:
    return Op("ssh-cli", command=text).as_plan()
def check(op: dict[str, Any], **kw: Any) -> None:
    fm_guards.check_op(op, created_uuids=kw.pop("created", [V]), client_ids=kw.pop("clients", ["i-0123456789abcdef0"]), **kw)
# -- what is allowed ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "op",
    [
        fops.create_volume("fsxsvm03", "p6f_data1", 1, "/p6f_data1", measurement_id="p6-fm1-20261120")[0].as_plan(),
        fops.create_volume("p6f_svm1", "p6f_ntfs", 1, "/p6f_ntfs", measurement_id="p6-fm1-20261120", security_style="ntfs")[0].as_plan(),
        fops.create_snapshot(V, "p6f_s1")[0].as_plan(),
        fops.patch_volume_comment(V, "p6f comment")[0].as_plan(),
        fops.delete_snapshot(V, "p6f_s1")[0].as_plan(),
        fops.delete_volume(V)[0].as_plan(),
        fops.create_export_policy("fsxsvm03", "p6f_rw", "10.0.0.1", read_only=False)[0].as_plan(),
        fops.audit_create("fsxsvm03", "/p6f_audit")[0].as_plan(),
        fops.audit_enable("fsxsvm03")[0].as_plan(),
        fops.audit_rotate("fsxsvm03")[0].as_plan(),
        fops.nfs_acl_setting(V, True)[0].as_plan(),
        fops.nfs_acl_setting(V, True, "4.1")[0].as_plan(),
        fops.create_unix_user("fsxsvm03")[0].as_plan(),
        fops.export_rule_superuser_sys("<uuid-of:p6f_fm1_rw>")[0].as_plan(),
        fops.create_local_user("p6f_svm1", "p6f_apuser", "p6f_apuser")[0].as_plan(),
        fops.create_audit_account("p6f_audit_user")[0].as_plan(),
        fops.flexclone_create("fsxsvm03", "p6f_c", "p6f_data1", "p6f_s1")[0].as_plan(),
        aws("fsx", "detach-and-delete-s3-access-point", "--name", "p6f-ap1"),
        aws("ssm", "send-command", "--instance-ids", "i-0123456789abcdef0", "--document-name", "AWS-RunShellScript"),
        aws("ec2", "stop-instances", "--instance-ids", "<id:instance-id>"),
        rest("GET", "/api/cluster"),
        aws("cloudtrail", "lookup-events", "--lookup-attributes", "AttributeKey=ResourceName,AttributeValue=x"),
        cli("vserver audit show -vserver fsxsvm03 -instance"),
    ],
)
def test_the_operations_of_the_plan_pass(op: dict[str, Any]) -> None:
    check(op)
# -- non-p6f targets ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "op",
    [
        rest("POST", "/api/storage/volumes", {"name": "p5m_vol", "svm": {"name": "fsxsvm03"}}),  # the second pillar's prefix
        rest("POST", "/api/storage/volumes", {"name": "data1", "svm": {"name": "fsxsvm03"}}),
        rest("POST", "/api/storage/volumes", {"name": "p6f_ok", "svm": {"name": "fsxsvm01"}}),  # another SVM
        rest("PATCH", f"/api/storage/volumes/{OTHER}", {"comment": "x"}),  # a UUID the manifest did not create
        rest("DELETE", f"/api/storage/volumes/{OTHER}"),
        rest("DELETE", "/api/storage/volumes/<uuid-of:data1>"),
        rest("POST", f"/api/storage/volumes/{V}/snapshots", {"name": "daily"}),
        rest("DELETE", f"/api/storage/volumes/{V}/snapshots/<uuid-of:data1>/x"),
        rest("POST", "/api/protocols/nfs/export-policies", {"name": "default", "svm": {"name": "fsxsvm03"}}),
        rest("POST", "/api/security/accounts", {"name": "admin2"}),
        rest("DELETE", "/api/security/accounts/uuid/fsxadmin"),
        rest("POST", "/api/protocols/cifs/services", {"svm": {"name": "fsxsvm03"}, "name": "X"}),
        aws("fsx", "detach-and-delete-s3-access-point", "--name", "ap-other"),
        aws("fsx", "tag-resource", "--resource-arn", "arn:aws:fsx:ap-northeast-1:123456789012:volume/fs-0123456789abcdef0/fsvolx", "--tags", "Key=a,Value=b"),
        aws("ssm", "send-command", "--instance-ids", "i-0aaaaaaaaaaaaaaaa", "--document-name", "AWS-RunShellScript"),
        aws("ec2", "stop-instances", "--instance-ids", "i-0aaaaaaaaaaaaaaaa"),
        cli("vserver audit create -vserver fsxsvm01 -destination /p6f_audit -format xml"),
        cli("vserver audit create -vserver fsxsvm03 -destination /vol0 -format xml"),
        cli("vserver security file-directory apply -vserver fsxsvm03 -policy-name p6f_policy1"),  # SACLs only in p6f_svm1
        cli("vserver security file-directory policy create -vserver p6f_svm1 -policy-name other"),
    ],
)
def test_a_target_that_is_not_p6f_or_not_the_manifests_is_refused(op: dict[str, Any]) -> None:
    with pytest.raises(guards.GuardError):
        check(op)
# -- irreversible verbs --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "op",
    [
        aws("fsx", "create-file-system", "--snaplock-configuration", "SnaplockType=COMPLIANCE"),
        rest("POST", "/api/storage/volumes", {"name": "p6f_x", "svm": {"name": "fsxsvm03"}, "snaplock": {"type": "compliance"}}),
        rest("POST", f"/api/storage/volumes/{V}/snapshots", {"name": "p6f_s", "snaplock_expiry_time": "2030-01-01T00:00:00Z"}),
        rest("POST", f"/api/storage/volumes/{V}/snapshots", {"name": "p6f_s", "expiry_time": "2030-01-01T00:00:00Z"}),
        rest("PATCH", f"/api/storage/volumes/{V}", {"snapshot_locking_enabled": True}),
        cli("volume snapshot modify-snaplock-expiry-time -vserver fsxsvm03 -volume p6f_v -snapshot p6f_s"),
        cli("snaplock compliance-clock initialize -node n1"),
        cli("volume create -vserver fsxsvm03 -volume p6f_v -snaplock-type compliance"),
        aws("s3api", "put-object-retention", "--bucket", "b", "--key", "k"),
        aws("backup", "put-backup-vault-lock-configuration", "--backup-vault-name", "v"),
        aws("fsx", "delete-file-system", "--file-system-id", "fs-0123456789abcdef0"),
        aws("fsx", "delete-storage-virtual-machine", "--storage-virtual-machine-id", V),  # only a teardown deletes an SVM
        aws("fsx", "delete-volume", "--volume-id", "fsvol-0123456789abcdef0"),
        aws("kms", "create-key"),
        rest("PATCH", "/api/security/audit", {"cli": True}),  # not approved outside FM3's one call
        rest("POST", "/api/private/cli/volume/recovery-queue/purge", {"volume": "p6f_v", "vserver": "fsxsvm03"}),
        cli("cluster log-forwarding create -destination x"),
        cli("vserver audit modify -vserver fsxsvm03 -audit-guarantee false"),
        cli("vserver audit create -vserver fsxsvm03 -destination /p6f_audit -rotate-limit 10"),
        cli("security login lock -username fsxadmin"),
        rest("POST", "/api/snapmirror/relationships", {"destination": {"path": "p6f"}}),
    ],
)
def test_an_irreversible_or_unapproved_verb_is_refused(op: dict[str, Any]) -> None:
    with pytest.raises(guards.GuardError):
        check(op)
def test_a_lock_in_the_access_point_request_file_is_read_and_refused(tmp_path: Path) -> None:
    body = {"Name": "p6f-ap1", "Type": "ONTAP", "OntapConfiguration": {"VolumeId": V}, "SnaplockConfiguration": {"SnaplockType": "ENTERPRISE"}}
    path = tmp_path / "ap.json"
    path.write_text(json.dumps(body), encoding="utf-8")
    with pytest.raises(guards.GuardError):
        check(aws("fsx", "create-and-attach-s3-access-point", "--cli-input-json", f"file://{path}"))
def test_an_access_point_goes_only_to_a_volume_of_the_manifest(tmp_path: Path) -> None:
    path = tmp_path / "ap.json"
    for volume, ok in ((V, True), ("<volume-id-of:p6f_ap1>", True), (OTHER, False), ("<volume-id-of:ap1>", False)):
        path.write_text(json.dumps(fops.access_point_request_body("p6f-ap1", volume, "p6f_apuser")), encoding="utf-8")
        op = aws("fsx", "create-and-attach-s3-access-point", "--cli-input-json", f"file://{path}")
        if ok:
            check(op)
        else:
            with pytest.raises(guards.GuardError):
                check(op)
# -- the one approved PATCH --------------------------------------------------------------------------------------------------
def test_the_security_audit_patch_is_the_current_values_once() -> None:
    current = {"cli": True, "http": False}
    op = rest("PATCH", "/api/security/audit", current)
    check(op, audit_patch={"current": current, "done": False})
    with pytest.raises(guards.GuardError, match="current values"):
        check(rest("PATCH", "/api/security/audit", {"cli": False, "http": False}), audit_patch={"current": current, "done": False})
    with pytest.raises(guards.GuardError, match="once"):
        check(op, audit_patch={"current": current, "done": True})
    with pytest.raises(guards.GuardError, match="not approved"):
        check(op, audit_patch=None)
# -- teardown mode ------------------------------------------------------------------------------------------------------------
def test_the_teardown_may_delete_only_what_the_manifest_created() -> None:
    check(aws("fsx", "delete-storage-virtual-machine", "--storage-virtual-machine-id", V), teardown=True)
    with pytest.raises(guards.GuardError):
        check(aws("fsx", "delete-storage-virtual-machine", "--storage-virtual-machine-id", OTHER), teardown=True)
    check(rest("POST", "/api/private/cli/volume/recovery-queue/purge", {"volume": "p6f_v_1", "vserver": "fsxsvm03"}), teardown=True)
    with pytest.raises(guards.GuardError):
        check(rest("POST", "/api/private/cli/volume/recovery-queue/purge", {"volume": "p5m_v_1", "vserver": "fsxsvm03"}), teardown=True)
    with pytest.raises(guards.GuardError):
        check(aws("fsx", "delete-file-system", "--file-system-id", "fs-0123456789abcdef0"), teardown=True)  # never, even in a teardown
# -- the CLI passthrough -----------------------------------------------------------------------------------------------------
def test_cli_lines_become_private_cli_calls() -> None:
    assert cli_rest.to_rest("vserver audit create -vserver fsxsvm03 -destination /p6f_audit -format xml -rotate-limit 0") == (
        "POST", "vserver/audit", {"vserver": "fsxsvm03", "destination": "/p6f_audit", "format": "xml", "rotate_limit": "0"}, None,
    )  # fmt: skip
    assert cli_rest.to_rest("vserver audit show -vserver fsxsvm03 -instance") == ("GET", "vserver/audit", None, {"vserver": "fsxsvm03", "fields": "*"})
    assert cli_rest.to_rest("vserver audit delete -vserver fsxsvm03") == ("DELETE", "vserver/audit", None, {"vserver": "fsxsvm03"})
    assert cli_rest.to_rest("vserver audit rotate-log -vserver fsxsvm03")[:2] == ("POST", "vserver/audit/rotate-log")
    assert cli_rest.to_rest("vserver audit modify -vserver fsxsvm03 -rotate-size 1GB") == ("PATCH", "vserver/audit", {"rotate_size": "1GB"}, {"vserver": "fsxsvm03"})
    with pytest.raises(guards.GuardError):
        cli_rest.to_rest("-vserver fsxsvm03")
def test_run_sends_the_translated_call_through_the_client() -> None:
    sent: list[tuple[Any, ...]] = []
    class Client:
        def cli(self, method: str, path: str, body: Any = None, query: Any = None) -> dict[str, Any]:
            sent.append((method, path, body, query))
            return {"num_records": 0}
    assert json.loads(cli_rest.run(Client(), "vserver audit enable -vserver fsxsvm03")) == {"num_records": 0}
    assert sent == [("POST", "vserver/audit/enable", {"vserver": "fsxsvm03"}, None)]



@pytest.mark.parametrize(
    "op",
    [
        rest("POST", "/api/name-services/unix-users", {"svm": {"name": "fsxsvm03"}, "name": "p6f_root", "id": 0, "primary_gid": 0}),
        rest("POST", "/api/name-services/unix-users", {"svm": {"name": "fsxsvm03"}, "name": "app", "id": 61001, "primary_gid": 65534}),
        rest("POST", "/api/name-services/unix-users", {"svm": {"name": "fsxsvm01"}, "name": "p6f_apuser", "id": 61001, "primary_gid": 65534}),
        rest("PATCH", "/api/protocols/nfs/export-policies/<uuid-of:p6f_fm1_rw>/rules/1", {"superuser": ["sys"], "rw_rule": ["any"]}),
        rest("PATCH", "/api/protocols/nfs/export-policies/12345/rules/1", {"superuser": ["sys"]}),  # not an id of the manifest
        rest("POST", "/api/protocols/cifs/local-users", {"svm": {"name": "fsxsvm03"}, "name": "p6f_apuser", "password": "<secret:p6f_apuser>"}),
        rest("PATCH", f"/api/protocols/nfs/services/{V}", {"protocol": {"v40_features": {"acl_enabled": True}, "v41_features": {"acl_enabled": True}}}),
        rest("PATCH", f"/api/protocols/nfs/services/{V}", {"protocol": {"v41_features": {"enabled": False}}}),
    ],
)
def test_the_new_user_rule_and_acl_writes_stay_narrow(op: dict[str, Any]) -> None:
    with pytest.raises(fm_guards.FmGuardError):
        check(op)


def test_the_teardown_deletes_the_unix_user_and_puts_back_the_41_switch() -> None:
    from benchmarks.forensics import teardown_kinds as tk  # noqa: PLC0415
    steps = tk._unix_user({"name": "p6f_apuser"}, V)  # noqa: SLF001
    assert steps[0][1][0].as_plan()["path"] == f"/api/name-services/unix-users/{V}/p6f_apuser"
    check(steps[0][1][0].as_plan(), teardown=True)
    body = tk._nfs_v4_acl({"previous_acl_enabled": False, "version": "4.1"}, V)[0][1][0].as_plan()["body"]  # noqa: SLF001
    assert body == {"protocol": {"v41_features": {"acl_enabled": False}}}
    assert tk._nfs_v4_acl({"previous_acl_enabled": True}, V)[0][1][0].as_plan()["body"] == {"protocol": {"v40_features": {"acl_enabled": True}}}  # noqa: SLF001


def test_a_snapshot_delete_by_uuid_needs_a_uuid_the_runner_resolved() -> None:
    vol, snap = "1b2994b9-e972-11f1-b43a-0336f49a8c1d", "a8772bfb-ecaf-11f1-b43a-0336f4b28c1e"
    op = {"kind": "ontap-rest", "method": "DELETE", "path": f"/api/storage/volumes/{vol}/snapshots/{snap}"}
    fm_guards.check_op(op, created_uuids=[vol, snap], client_ids=[], audit_patch=None)
    with pytest.raises(fm_guards.FmGuardError):
        fm_guards.check_op(op, created_uuids=[vol], client_ids=[], audit_patch=None)
