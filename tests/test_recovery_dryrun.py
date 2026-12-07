"""Dry-run plans must carry the real API paths and commands, not stubs (待機列 #6, Requirement 5.3, 24.2)."""

from __future__ import annotations

import pytest

from benchmarks.recovery import guards, ops
from tests.recovery_helpers import UUID_A

SVM = "p5m_svm_src"
VOL = "<uuid-of:p5m_vol1>"


def _all_m1_ops() -> list[dict]:
    plan: list[ops.Op] = []
    plan += ops.create_volume(SVM, "p5m_vol1", 15 * 2**30, "/p5m_vol1", measurement_id="p5-m1-20261120")
    plan += ops.create_snapshot(VOL, "p5m_s1")
    for route in ("rest-patch", "cli-passthrough", "ssh-cli"):
        plan += ops.snapshot_restore(SVM, "p5m_vol1", VOL, "p5m_s1", route)
    plan += ops.restore_file(SVM, "p5m_vol1", VOL, "p5m_s1", "/d00000/f0000000.bin", "/d00000/f0000000.restored", "rest-patch")
    plan += ops.flexclone_create(SVM, "p5m_clone1", "p5m_vol1", "p5m_s1")
    plan += ops.flexclone_split("<uuid-of:p5m_clone1>")
    plan += ops.snapmirror_create(SVM, "p5m_a", SVM, "p5m_b")
    plan += ops.snapmirror_transfer("<uuid-of:rel1>")
    plan += ops.snapmirror_break("<uuid-of:rel1>")
    plan += ops.snapmirror_resync("<uuid-of:rel1>")
    plan += ops.snapmirror_delete("<uuid-of:rel1>", destination_only=True)
    plan += ops.recovery_queue_purge(SVM, "p5m_vol1_1")
    plan += ops.ontap_delete_volume("<uuid-of:p5m_vol1>")
    plan += ops.fsx_delete_volume("fsvol-0123456789abcdef0")
    plan += ops.fsx_create_backup("fsvol-0123456789abcdef0", "p5-m2-20261120")
    plan += ops.fsx_delete_backup("backup-0123456789abcdef0")
    plan += ops.fsx_delete_svm("svm-0123456789abcdef0")
    return [op.as_plan() for op in plan]


def test_every_operation_is_a_real_call() -> None:
    plan = _all_m1_ops()
    assert len(plan) >= 18
    # Independent of ops.assert_real_plan, so that a stub detector that passes everything cannot hide a stub plan.
    for step in plan:
        assert step["kind"] in {"ontap-rest", "aws-cli", "ssh-cli"}
        if step["kind"] == "ontap-rest":
            assert step["path"].startswith("/api/") and step["method"] in {"GET", "POST", "PATCH", "DELETE"}
        elif step["kind"] == "aws-cli":
            assert step["argv"][0] == "aws" and step["argv"][1] in {"fsx", "backup", "cloudformation"}
        else:
            assert step["command"].startswith(("volume ", "snapmirror ", "vserver "))
    ops.assert_real_plan(plan)


def test_the_plan_names_the_real_ontap_paths() -> None:
    paths = {(p.get("method"), p.get("path")) for p in _all_m1_ops() if p["kind"] == "ontap-rest"}
    assert ("PATCH", f"/api/storage/volumes/{VOL}") in paths
    assert ("POST", "/api/private/cli/volume/snapshot/restore") in paths
    assert ("POST", "/api/storage/volumes") in paths
    assert ("POST", "/api/snapmirror/relationships") in paths
    assert ("POST", "/api/private/cli/volume/recovery-queue/purge") in paths


def test_rest_restore_carries_the_documented_query() -> None:
    restore = [p for p in _all_m1_ops() if p["kind"] == "ontap-rest" and p.get("query", {}).get("restore_to.snapshot.name")]
    assert restore and restore[0]["query"] == {"restore_to.snapshot.name": "p5m_s1"}


def test_restore_file_uses_the_file_scoped_parameters() -> None:
    plan = _all_m1_ops()
    rf = [p for p in plan if "restore_to.path" in p.get("query", {})]
    assert rf and rf[0]["query"]["restore_to.restore_path"] == "/d00000/f0000000.restored"


def test_flexclone_body_sets_is_flexclone() -> None:
    clone = next(p for p in _all_m1_ops() if p["kind"] == "ontap-rest" and "clone" in (p.get("body") or {}))
    assert clone["body"]["clone"]["is_flexclone"] is True


def test_created_volume_has_the_measurement_settings() -> None:
    create = next(p for p in _all_m1_ops() if p["path"] == "/api/storage/volumes" and p["method"] == "POST" and "clone" not in p["body"])
    body = create["body"]
    assert body["name"].startswith("p5m_")
    assert body["snapshot_policy"] == {"name": "none"}
    assert body["autosize"] == {"mode": "off"}
    assert body["tiering"] == {"policy": "none"}
    assert "p5-m1-20261120" in body["comment"] and "Teardown=required" in body["comment"]


def test_aws_commands_are_real_and_safe() -> None:
    aws = [p for p in _all_m1_ops() if p["kind"] == "aws-cli"]
    assert aws and all(p["argv"][0] == "aws" for p in aws)
    delete = next(p for p in aws if "delete-volume" in p["argv"])
    guards.check_fsx_delete_volume(delete["argv"])
    assert "SkipFinalBackup=true" in " ".join(delete["argv"])
    backup = next(p for p in aws if "create-backup" in p["argv"])
    assert "Key=MeasurementId,Value=p5-m2-20261120" in " ".join(backup["argv"])


def test_no_operation_in_the_plan_is_irreversible() -> None:
    for p in _all_m1_ops():
        ops.check_op_is_safe(p)


def test_the_whole_plan_has_a_stable_id_and_passes_the_gate() -> None:
    plan = _all_m1_ops()
    gate = guards.PlanGate()
    pid = gate.register_dry_run(plan)
    assert pid == guards.plan_id(_all_m1_ops())
    gate.start(pid)
    for op in plan:
        gate.authorize(op, {})
    gate.finish()


# --- the stub detector must fail on stubs -----------------------------------------------------------------


@pytest.mark.parametrize(
    "stub",
    [
        {"kind": "note", "text": "restore the volume"},
        {"kind": "aws-cli", "argv": ["echo", "aws", "fsx", "delete-volume"]},
        {"kind": "aws-cli", "argv": ["aws"]},
        {"kind": "ontap-rest", "method": "POST", "path": "restore the volume"},
        {"kind": "ontap-rest", "method": "FETCH", "path": "/api/storage/volumes"},
        {"kind": "ontap-rest", "method": "GET", "path": "/storage/volumes"},
        {"kind": "ssh-cli", "command": "echo restore"},
        {"kind": "ssh-cli", "command": ""},
        {},
    ],
)
def test_stub_operations_are_rejected(stub) -> None:
    with pytest.raises(ops.StubOperation):
        ops.assert_real_plan([stub])


def test_an_empty_plan_is_rejected() -> None:
    with pytest.raises(ops.StubOperation):
        ops.assert_real_plan([])


def test_a_plan_of_only_echo_steps_fails_even_among_real_ones() -> None:
    plan = _all_m1_ops() + [{"kind": "aws-cli", "argv": ["echo", "teardown"]}]
    with pytest.raises(ops.StubOperation):
        ops.assert_real_plan(plan)


def test_execution_goes_through_the_guards() -> None:
    calls: list[list[str]] = []
    bad = {"kind": "aws-cli", "argv": ["aws", "fsx", "delete-volume", "--volume-id", "fsvol-0123456789abcdef0"]}
    with pytest.raises(guards.GuardError, match="SkipFinalBackup"):
        ops.execute(bad, aws_runner=lambda argv: calls.append(argv) or "", ontap=None)
    assert calls == []


def test_execution_dispatches_aws_and_ontap() -> None:
    ran: list[list[str]] = []

    class FakeOntap:
        def __init__(self) -> None:
            self.calls: list[tuple] = []

        def request(self, method, path, body=None, query=None):
            self.calls.append((method, path, body, query))
            return {"ok": True}

    fake = FakeOntap()
    out = ops.execute(
        {"kind": "ontap-rest", "method": "PATCH", "path": f"/api/storage/volumes/{UUID_A}", "query": {"restore_to.snapshot.name": "p5m_s1"}},
        aws_runner=lambda argv: ran.append(argv) or "",
        ontap=fake,
    )
    assert out == {"ok": True} and fake.calls[0][1] == f"/storage/volumes/{UUID_A}"  # the client path is relative to /api
    ops.execute(
        {"kind": "aws-cli", "argv": ["aws", "fsx", "describe-volumes"]}, aws_runner=lambda argv: ran.append(argv) or "{}", ontap=fake
    )
    assert ran == [["aws", "fsx", "describe-volumes"]]


def test_aws_create_without_measurement_tags_is_refused() -> None:
    op = {"kind": "aws-cli", "argv": ["aws", "fsx", "create-backup", "--volume-id", "fsvol-0123456789abcdef0"]}
    with pytest.raises(guards.GuardError):
        ops.check_op_is_safe(op, measurement_id="p5-m2-20261120")


def test_render_shows_the_command_a_person_would_read() -> None:
    line = ops.render({"kind": "ontap-rest", "method": "PATCH", "path": "/api/storage/volumes/x", "query": {"a": "b"}})
    assert line == "PATCH /api/storage/volumes/x?a=b"
    assert ops.render({"kind": "aws-cli", "argv": ["aws", "fsx", "describe-volumes"]}) == "aws fsx describe-volumes"


def test_whole_plan_dry_run_is_real_prefixed_and_writes_nothing(tmp_path) -> None:
    from benchmarks.recovery import plan

    assert plan.main(["--out", str(tmp_path)]) == 0
    text = (tmp_path / "plan.txt").read_text()
    assert "POST /api/storage/volumes" in text and "aws fsx create-backup" in text
    assert "fsxsvm03" in text and "snowflaketest" not in text and "marutest" not in text
