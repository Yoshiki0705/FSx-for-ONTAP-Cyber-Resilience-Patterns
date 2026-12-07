"""Operation builders (Requirement 4.3, 5.3, 10.1; P3, P10)."""
from __future__ import annotations

import json

import pytest
from hypothesis import given
from hypothesis import strategies as st

from benchmarks.forensics import ops_forensics as fops
from benchmarks.recovery import guards, ops

PROBE_NAMES = sorted(fops.PROBE_EVENTS)


@given(probes=st.lists(st.sampled_from(PROBE_NAMES), min_size=1, max_size=30), repetitions=st.integers(1, 400))
def test_p10_a_plan_over_the_limit_is_refused_and_one_within_it_is_accepted(probes, repetitions) -> None:
    bound = fops.data_event_upper_bound(probes, repetitions)
    assert bound == repetitions * sum(fops.PROBE_EVENTS[p] for p in probes)
    if bound > fops.DATA_EVENT_LIMIT:
        with pytest.raises(guards.GuardError, match="data events"):
            fops.check_data_event_budget(probes, repetitions)
    else:
        assert fops.check_data_event_budget(probes, repetitions) == bound


def test_the_fm1_plan_and_its_four_repetitions_are_far_below_the_limit() -> None:
    one = fops.data_event_upper_bound(fops.FM1_PROBES)
    four = fops.data_event_upper_bound(fops.FM1_PROBES, 4)
    assert one == 15 and four == 60 < fops.DATA_EVENT_LIMIT / 50  # about 1% of the limit (the design text says about 30 per plan; this counts 15, see impl-0-2.md)


def test_the_limit_is_exactly_5000() -> None:
    assert fops.DATA_EVENT_LIMIT == 5000
    assert fops.check_data_event_budget(["PutObject"], 5000) == 5000
    with pytest.raises(guards.GuardError):
        fops.check_data_event_budget(["PutObject"], 5001)
    with pytest.raises(guards.GuardError):
        fops.check_data_event_budget(["MultipartUpload"], 1001)  # 5 events each


def test_unknown_probes_and_empty_repetitions_are_refused_not_counted_as_zero() -> None:
    with pytest.raises(guards.GuardError, match="cannot be counted"):
        fops.data_event_upper_bound(["PutObject", "CopyObject"])
    with pytest.raises(guards.GuardError):
        fops.data_event_upper_bound(["PutObject"], 0)


# --- builders ------------------------------------------------------------------------------------


def test_audit_lines_follow_the_reference_options() -> None:
    (create,) = [op.as_plan() for op in fops.audit_create("fsxsvm03", "/p6f_audit")]
    cmd = create["command"]
    assert cmd.startswith("vserver audit create -vserver fsxsvm03 -destination /p6f_audit -format xml")
    assert "-rotate-size 100MB" in cmd and "-rotate-limit 0" in cmd
    assert "-audit-guarantee" not in cmd and "-snaplock" not in cmd  # the guarantee is read, never set (D-17)
    for builder, verb in ((fops.audit_enable, "enable"), (fops.audit_disable, "disable"), (fops.audit_delete, "delete"), (fops.audit_rotate, "rotate-log")):
        assert builder("fsxsvm03")[0].as_plan()["command"] == f"vserver audit {verb} -vserver fsxsvm03"
    assert fops.audit_show_instance("fsxsvm03")[0].as_plan()["command"].endswith("-instance")


def test_volume_bodies_never_carry_a_lock_or_an_autosize() -> None:
    (vol,) = [op.as_plan() for op in fops.create_volume("fsxsvm03", "p6f_x", 1 << 30, "/p6f_x", measurement_id="p6-fm1-20261120")]
    text = json.dumps(vol).lower()
    assert "snaplock" not in text and vol["body"]["autosize"] == {"mode": "off"} and vol["body"]["snapshot_policy"] == {"name": "none"}
    assert vol["body"]["nas"]["security_style"] == "unix"
    with pytest.raises(ValueError):
        fops.create_volume("fsxsvm03", "p6f_x", 1, "/x", measurement_id="p6-fm1-20261120", security_style="mixed")


def test_the_evidence_snapshot_has_no_lock_and_the_clone_is_a_flexclone() -> None:
    snap = fops.create_snapshot("<uuid>", "p6f_ev_s1")[0].as_plan()
    assert snap["body"] == {"name": "p6f_ev_s1"}
    clone = fops.flexclone_create("fsxsvm03", "p6f_c", "p6f_d", "p6f_ev_s1")[0].as_plan()
    # ONTAP refuses an export policy in a FlexClone create (2026-11-29); the policy is a separate PATCH
    assert clone["body"]["clone"]["is_flexclone"] is True and "export_policy" not in clone["body"]["nas"]


def test_export_policy_read_only_has_no_write_rule() -> None:
    rule = fops.create_export_policy("fsxsvm03", "p6f_ro", "<client>", read_only=True)[0].as_plan()["body"]["rules"][0]
    assert rule["rw_rule"] == ["never"] and rule["superuser"] == ["sys"]  # root stays root (the client tool runs as root); no write either way
    assert fops.create_export_policy("fsxsvm03", "p6f_rw", "<client>", read_only=False)[0].as_plan()["body"]["rules"][0]["rw_rule"] == ["sys"]


def test_the_account_password_is_a_symbol_and_resolves_only_at_send_time() -> None:
    plan = fops.create_audit_account("p6f_audit_user")[0].as_plan()
    assert plan["body"]["password"] == "<secret:p6f_audit_user>"
    assert "hunter2" not in json.dumps(plan)
    sent = fops.resolve_secret_symbols(plan["body"], {"p6f_audit_user": "hunter2"})
    assert sent["password"] == "hunter2" and plan["body"]["password"] == "<secret:p6f_audit_user>"  # the plan is not changed
    assert fops.resolve_secret_symbols(["x", {"k": "<secret:a>"}], {"a": "s"}) == ["x", {"k": "s"}]
    with pytest.raises(guards.GuardError):
        fops.create_audit_account("someone")


def test_log_reads_are_reads_and_the_download_destination_is_local() -> None:
    for op in fops.trail_reads("<arn>", "ap-northeast-1") + fops.s3_list("<bucket>", "p/", "ap-northeast-1") + fops.s3_copy_down("<b>", "<k>", "/tmp/x.json.gz", "ap-northeast-1"):
        plan = op.as_plan()
        ops.assert_real_plan([plan])
        assert plan["argv"][2].split("-")[0] in {"get", "list", "describe", "lookup", "validate"}
    with pytest.raises(guards.GuardError):
        fops.s3_copy_down("<b>", "<k>", "s3://other/key", "ap-northeast-1")


def test_nfs4_audit_ace_is_a_client_command_not_an_ontap_operation() -> None:
    assert fops.nfs4_audit_ace_command("/mnt/p6f_nfs1/dir") == ["nfs4_setfacl", "-a", "U:fdSF:EVERYONE@:rwaDdxtT", "/mnt/p6f_nfs1/dir"]


def test_nothing_the_builders_make_is_refused_by_the_guards_and_the_refused_forms_are() -> None:
    built = [
        *fops.audit_create("fsxsvm03", "/p6f_audit"), *fops.audit_enable("fsxsvm03"), *fops.audit_rotate("fsxsvm03"),
        *fops.create_snapshot("<uuid>", "p6f_s1"), *fops.fsx_tag_resource("<arn>", {"p6f-probe": "1"}), *fops.delete_access_point("p6f-ap1"),
    ]
    for op in built:
        ops.check_op_is_safe(op.as_plan(), None)
    for refused in (
        "snaplock compliance-clock initialize -node n1",
        "snaplock log create -vserver fsxsvm03 -volume p6f_audit",
        "cluster log-forwarding create -destination 10.0.0.9 -port 514",
        "vserver audit create -vserver fsxsvm03 -destination /p6f_audit -snaplock-compliance true",
    ):
        with pytest.raises(guards.GuardError):
            ops.check_op_is_safe({"kind": "ssh-cli", "command": refused}, None)

def test_the_acl_switch_of_each_nfs_version_and_the_unix_user_of_the_access_point() -> None:
    assert fops.nfs_acl_setting("<s>", True, "4.1")[0].as_plan()["body"] == {"protocol": {"v41_features": {"acl_enabled": True}}}
    assert fops.nfs_acl_setting("<s>", False)[0].as_plan()["body"] == {"protocol": {"v40_features": {"acl_enabled": False}}}
    user = fops.create_unix_user("fsxsvm03")[0].as_plan()
    assert user["path"] == "/api/name-services/unix-users" and user["body"]["name"] == "p6f_apuser" and user["body"]["id"] == 61001
    import pytest  # noqa: PLC0415
    with pytest.raises(ValueError):
        fops.create_unix_user("fsxsvm03", uid=0)
    assert fops.export_rule_superuser_sys("<uuid-of:p6f_fm1_rw>")[0].as_plan()["path"] == "/api/protocols/nfs/export-policies/<uuid-of:p6f_fm1_rw>/rules/1"
    assert "grep -q" in fops.nfs4_audit_ace_check("/mnt/p6f/ap1")
