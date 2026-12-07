"""The dry-run is real calls, not descriptions (待機列 #6; task 2.7, 3.2; Requirement 4.7, 26.2).

A mutation check was run once by hand (2026-11-19): with ``audit_create`` and ``create_access_point`` replaced by
``echo``-only operations, ``plan.main(["--dry-run", "--stage", "fm1:prep"])`` stopped with ``StubOperation``. The
tests below keep the same property in place: an echo-only plan is refused, and the real plan carries the paths.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from benchmarks.forensics import ops_forensics as fops
from benchmarks.forensics import plan as plan_mod
from benchmarks.recovery import guards, ops


def _stages(tmp_path: Path) -> dict[str, list[ops.Op]]:
    return plan_mod.build_stages(tmp_path)


def test_every_stage_is_a_real_plan(tmp_path: Path) -> None:
    for name, built in _stages(tmp_path).items():
        plan = [op.as_plan() for op in built]
        ops.assert_real_plan(plan)
        fops.check_plan(plan, "p6-fm1-00000000")
        assert plan, name


def test_the_plan_contains_the_api_paths_and_cli_lines_the_design_names(tmp_path: Path) -> None:
    rendered = "\n".join(ops.render(op.as_plan()) for built in _stages(tmp_path).values() for op in built)
    for needle in (
        "GET /api/protocols/audit",
        "POST /api/storage/volumes",
        "vserver audit create -vserver",
        "-format xml",
        "-rotate-limit 0",
        "vserver audit rotate-log -vserver",
        "vserver audit disable -vserver",
        "vserver audit delete -vserver",
        "aws fsx create-and-attach-s3-access-point --cli-input-json file://",
        "aws fsx detach-and-delete-s3-access-point --name p6f-ap1",
        "aws cloudtrail validate-logs --trail-arn",
        "aws cloudtrail get-event-selectors",
        "aws s3api list-objects-v2",
        "aws s3api get-object --bucket",
        "aws fsx tag-resource",
        "aws fsx untag-resource",
        "POST /api/protocols/nfs/export-policies",
        "is_flexclone",
        "vserver security file-directory ntfs sacl add",
    ):
        if needle.startswith("vserver security file-directory"):
            continue  # the SACL steps belong to the (B) configuration builder, covered in test_sacl_steps_are_cli_lines
        assert needle in rendered, needle


def test_a_stub_plan_is_refused() -> None:
    """The failure this guards against: a plan whose steps only describe an action. It must not pass."""
    stub = [{"kind": "ssh-cli", "command": "echo vserver audit create"}, {"kind": "note", "text": "create the audit volume"}]
    with pytest.raises(ops.StubOperation):
        ops.assert_real_plan(stub)
    with pytest.raises(ops.StubOperation):
        fops.check_plan([{"kind": "aws-cli", "argv": ["aws", "echo", "create-and-attach-s3-access-point"]}], "p6-fm1-00000000")


def test_sacl_steps_are_cli_lines() -> None:
    steps = [op.as_plan() for op in fops.sacl_apply(fops.SVM, "p6f_sd1", "p6f_pol", "/p6f_ap_ntfs")]
    ops.assert_real_plan(steps)
    assert [s["command"].split(" ")[0] for s in steps] == ["vserver"] * 5
    assert any("sacl add" in s["command"] and "-access-type success" in s["command"] for s in steps)
    with pytest.raises(guards.GuardError):
        fops.sacl_apply(fops.SVM, "p5m_sd1", "p6f_pol", "/p6f_x")
    with pytest.raises(guards.GuardError):
        fops.sacl_apply(fops.SVM, "p6f_sd1", "p6f_pol", "/other_volume")


def test_the_plan_id_is_stable_across_two_builds_and_changes_with_the_plan(tmp_path: Path) -> None:
    a = guards.plan_id([op.as_plan() for op in _stages(tmp_path)["fm1:prep"]])
    b = guards.plan_id([op.as_plan() for op in _stages(tmp_path)["fm1:prep"]])
    assert a == b and re.fullmatch(r"[0-9a-f]{64}", a)
    changed = [op.as_plan() for op in _stages(tmp_path)["fm1:prep"]][:-1]
    assert guards.plan_id(changed) != a


def test_the_command_line_makes_two_identical_plan_ids_and_calls_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert plan_mod.main(["--dry-run", "--all", "--out", str(tmp_path)]) == 0
    first = json.loads((tmp_path / "plan.json").read_text(encoding="utf-8"))
    assert plan_mod.main(["--dry-run", "--all", "--out", str(tmp_path)]) == 0
    second = json.loads((tmp_path / "plan.json").read_text(encoding="utf-8"))
    assert first == second and len(first["plan_ids"]) == len(plan_mod.build_stages(tmp_path))
    text = capsys.readouterr().out
    assert "no AWS or ONTAP call was made" in text and "at most" in text
    assert plan_mod.main(["--all"]) == 2  # without --dry-run the module refuses
    assert plan_mod.main(["--dry-run"]) == 2  # nothing chosen
    assert plan_mod.main(["--dry-run", "--stage", "nope"]) == 2


def test_the_stage_list_matches_what_is_built_and_bad_arguments_write_nothing(tmp_path: Path) -> None:
    assert tuple(plan_mod.build_stages(tmp_path)) == plan_mod.STAGE_NAMES
    elsewhere = tmp_path / "never"
    for argv in (["--all"], ["--dry-run"], ["--dry-run", "--stage", "nope", "--out", str(elsewhere)]):
        assert plan_mod.main(argv) == 2
    assert not elsewhere.exists()  # arguments are checked before the request file is written


def test_the_access_point_payload_is_written_and_judged(tmp_path: Path) -> None:
    plan_mod.build_stages(tmp_path)
    body = json.loads((tmp_path / "ap1-request.json").read_text(encoding="utf-8"))
    assert body["Name"] == "p6f-ap1" and body["OntapConfiguration"]["FileSystemIdentity"]["Type"] == "UNIX"
    ap = fops.create_access_point(str(tmp_path / "ap1-request.json"))[0].as_plan()
    fops.check_plan([ap], "p6-fm1-00000000")
    (tmp_path / "ap1-request.json").write_text(json.dumps({"SnaplockConfiguration": {"SnaplockType": "ENTERPRISE"}}), encoding="utf-8")
    with pytest.raises(guards.GuardError):
        fops.check_plan([ap], "p6-fm1-00000000")  # the body, not just the command text, is judged
    (tmp_path / "ap1-request.json").unlink()
    with pytest.raises(guards.GuardError, match="cannot read"):
        fops.check_plan([ap], "p6-fm1-00000000")


def test_p3_names_outside_the_profile_never_reach_a_plan() -> None:
    with pytest.raises(guards.GuardError):
        fops.create_volume(fops.SVM, "p5m_vol", 1, "/x", measurement_id="p6-fm1-00000000")
    with pytest.raises(guards.GuardError):
        fops.create_volume(fops.SVM, "audit_vol", 1, "/x", measurement_id="p6-fm1-00000000")
    with pytest.raises(guards.GuardError):
        fops.delete_access_point("p6f_ap1")  # underscore: the AWS spelling is p6f-
    with pytest.raises(guards.GuardError):
        fops.audit_create(fops.SVM, "/vol_audit")
    with pytest.raises(guards.GuardError):
        fops.create_export_policy(fops.SVM, "default", "<client>")
    with pytest.raises(guards.GuardError):
        fops.flexclone_create(fops.SVM, "p6f_c", "other_parent", "p6f_s")
    with pytest.raises(guards.GuardError):
        fops.check_plan([op.as_plan() for op in fops.trail_reads("<arn>", "ap-northeast-1")], "p5-m1-20261120")  # wrong measurement series


def test_the_locked_snapshot_forms_do_not_exist_in_the_builders() -> None:
    snap = fops.create_snapshot("<uuid>", "p6f_s1")[0].as_plan()
    assert "snaplock" not in json.dumps(snap).lower()
    assert "-snaplock-expiry-time" not in json.dumps([op.as_plan() for op in fops.audit_create(fops.SVM, "/p6f_audit")])


# --- constraints that the second pillar's code gives this profile (Requirement 4.6, 4.9) -------------


def test_a_failed_fsxadmin_login_stops_after_one_for_this_profile_too() -> None:
    from benchmarks.recovery import ontap

    assert ontap.classify_error(401, ontap.AUTH_FAILURE_CODE, "Invalid ONTAP credentials") == "auth"
    assert ontap.classify_error(403, None, "forbidden") == "auth"  # not a role denial: it stops the run
    assert ontap.classify_error(403, ontap.ROLE_DENIED_CODE, "") == "role-denied"  # a result for that operation, not a stop


def test_client_io_is_held_to_half_the_throughput_capacity_and_to_the_utilisation_ceiling() -> None:
    from benchmarks.recovery import dataset

    assert dataset.io_limit_mib_s(128) == 64
    assert dataset.pv_limit_arg(128) == "64m"
    with pytest.raises(guards.WaitRequired):
        guards.check_io_ceiling(80.1, 0.0)
    guards.check_io_ceiling(80.0, 80.0)
