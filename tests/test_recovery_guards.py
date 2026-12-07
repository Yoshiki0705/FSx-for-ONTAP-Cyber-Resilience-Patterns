"""Safety guards (Requirement 5, P3, P11, design D-4, D-7)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from benchmarks.recovery import guards as g
from tests.recovery_helpers import ACCOUNT, FS_ID, UUID_A, UUID_B

FIXTURES = Path(__file__).parent / "fixtures" / "recovery"
MID = "p5-m1-20261120"


def _entry(kind="ontap-volume", name="p5m_vol1", uuid=UUID_A, state="created", **extra):
    return {"kind": kind, "name": name, "uuid": uuid, "state": state, **extra}


# --- names, tags, manifest (P3) -------------------------------------------------


@given(st.text(min_size=0, max_size=30))
def test_p3_only_prefixed_names_pass_the_prefix_check(name) -> None:
    if name.startswith("p5m_"):
        g.check_name_prefix(name)
    else:
        with pytest.raises(g.GuardError):
            g.check_name_prefix(name)


@pytest.mark.parametrize("name", ["", "vol1", "P5M_vol1", "p5m", "xp5m_vol1", " p5m_vol1"])
def test_names_without_the_prefix_are_refused(name) -> None:
    with pytest.raises(g.GuardError):
        g.check_name_prefix(name)


def test_aws_resource_without_tags_is_refused() -> None:
    with pytest.raises(g.GuardError):
        g.check_tags({}, MID)


@pytest.mark.parametrize("missing", ["Project", "Layer", "Component", "MeasurementId", "Teardown"])
def test_each_measurement_tag_is_required(missing) -> None:
    tags = {
        "Project": "fsxn-cyber-resilience-patterns",
        "Layer": "recovery-objectives",
        "Component": "phase5-measurement",
        "MeasurementId": MID,
        "Teardown": "required",
    }
    g.check_tags(tags, MID)
    tags.pop(missing)
    with pytest.raises(g.GuardError):
        g.check_tags(tags, MID)


def test_tag_with_another_measurement_id_is_refused() -> None:
    tags = {
        "Project": "fsxn-cyber-resilience-patterns",
        "Layer": "recovery-objectives",
        "Component": "phase5-measurement",
        "MeasurementId": "p5-m2-20261120",
        "Teardown": "required",
    }
    with pytest.raises(g.GuardError):
        g.check_tags(tags, MID)


def test_destructive_op_on_manifest_resource_passes() -> None:
    target = g.ResourceRef("ontap-volume", "p5m_vol1", UUID_A)
    g.check_destructive("volume-snapshot-restore", target, [_entry()])


def test_prefix_alone_is_not_enough() -> None:
    target = g.ResourceRef("ontap-volume", "p5m_vol1", UUID_A)
    with pytest.raises(g.GuardError, match="manifest"):
        g.check_destructive("volume-snapshot-restore", target, [])


def test_same_name_with_another_uuid_is_refused() -> None:
    target = g.ResourceRef("ontap-volume", "p5m_vol1", UUID_B)
    with pytest.raises(g.GuardError):
        g.check_destructive("volume-delete", target, [_entry(uuid=UUID_A)])


@pytest.mark.parametrize("state", ["planned", "abandoned"])
def test_only_created_entries_authorise_a_destructive_op(state) -> None:
    target = g.ResourceRef("ontap-volume", "p5m_vol1", UUID_A)
    with pytest.raises(g.GuardError):
        g.check_destructive("volume-delete", target, [_entry(state=state)])


def test_destructive_op_on_unprefixed_name_is_refused_even_if_listed() -> None:
    target = g.ResourceRef("ontap-volume", "vol_prod", UUID_A)
    with pytest.raises(g.GuardError):
        g.check_destructive("volume-delete", target, [_entry(name="vol_prod")])


def test_kind_must_match_the_manifest_entry() -> None:
    target = g.ResourceRef("ontap-snapshot", "p5m_vol1", UUID_A)
    with pytest.raises(g.GuardError):
        g.check_destructive("volume-delete", target, [_entry()])


def test_unknown_operation_is_refused() -> None:
    target = g.ResourceRef("ontap-volume", "p5m_vol1", UUID_A)
    with pytest.raises(g.GuardError):
        g.check_destructive("format-everything", target, [_entry()])


@pytest.mark.parametrize(
    "op",
    [
        "volume-snapshot-restore", "restore-file", "volume-delete", "snapmirror-break", "snapmirror-resync",
        "snapmirror-release", "svm-delete", "svm-peer-delete", "clone-split", "clone-delete",
        "recovery-queue-purge", "backup-delete",
    ],
)
def test_every_destructive_op_requires_a_manifest_entry(op) -> None:
    target = g.ResourceRef("ontap-volume", "p5m_vol1", UUID_A)
    with pytest.raises(g.GuardError):
        g.check_destructive(op, target, [])


def test_purge_needs_a_recorded_deletion() -> None:
    target = g.ResourceRef("ontap-volume", "p5m_vol1", UUID_A)
    with pytest.raises(g.GuardError, match="deletion"):
        g.check_destructive("recovery-queue-purge", target, [_entry()])
    g.check_destructive("recovery-queue-purge", target, [_entry(deleted_at="2026-11-20T01:00:00Z")])


def test_snapmirror_needs_both_ends_in_the_manifest() -> None:
    src = g.ResourceRef("ontap-volume", "p5m_src", UUID_A)
    dst = g.ResourceRef("ontap-volume", "p5m_dst", UUID_B)
    only_src = [_entry(name="p5m_src", uuid=UUID_A)]
    both = only_src + [_entry(name="p5m_dst", uuid=UUID_B)]
    with pytest.raises(g.GuardError):
        g.check_snapmirror_op("snapmirror-break", src, dst, only_src)
    g.check_snapmirror_op("snapmirror-break", src, dst, both)


def test_snapmirror_with_a_foreign_destination_is_refused() -> None:
    src = g.ResourceRef("ontap-volume", "p5m_src", UUID_A)
    dst = g.ResourceRef("ontap-volume", "existing_vol", UUID_B)
    created = [_entry(name="p5m_src", uuid=UUID_A), _entry(name="existing_vol", uuid=UUID_B)]
    with pytest.raises(g.GuardError):
        g.check_snapmirror_op("snapmirror-resync", src, dst, created)


def test_awsbackup_restore_test_volumes_are_never_touched_without_an_entry() -> None:
    target = g.ResourceRef("fsx-volume", "awsbackup_restore_test_abc", "fsvol-0123456789abcdef0")
    with pytest.raises(g.GuardError):
        g.check_destructive("volume-delete", target, [])
    assert g.is_restore_test_volume("awsbackup_restore_test_abc")
    assert not g.is_restore_test_volume("p5m_vol1")


# --- account, region, cluster -----------------------------------------------------


def _expected():
    return {"account_id": ACCOUNT, "region": "ap-northeast-1", "file_system_id": FS_ID}


def test_identity_matches() -> None:
    g.check_identity(ACCOUNT, {"FileSystemId": FS_ID, "Region": "ap-northeast-1"}, _expected())


@pytest.mark.parametrize(
    ("account", "fs"),
    [
        ("9" * 12, {"FileSystemId": FS_ID, "Region": "ap-northeast-1"}),
        (ACCOUNT, {"FileSystemId": "fs-0fedcba9876543210", "Region": "ap-northeast-1"}),
        (ACCOUNT, {"FileSystemId": FS_ID, "Region": "us-east-1"}),
    ],
)
def test_identity_mismatch_stops_everything(account, fs) -> None:
    with pytest.raises(g.GuardError):
        g.check_identity(account, fs, _expected())


def test_cluster_identity() -> None:
    base = {"name": "FsxId0123", "uuid": UUID_A, "version": "9.18.1P6"}
    g.check_cluster_identity({"name": "FsxId0123", "uuid": UUID_A, "version": {"full": "NetApp Release 9.18.1P6: x"}}, base)
    for bad in (
        {"name": "other", "uuid": UUID_A, "version": {"full": "9.18.1P6"}},
        {"name": "FsxId0123", "uuid": UUID_B, "version": {"full": "9.18.1P6"}},
        {"name": "FsxId0123", "uuid": UUID_A, "version": {"full": "9.17.1P7D1"}},
        {},
    ):
        with pytest.raises(g.GuardError):
            g.check_cluster_identity(bad, base)


# --- capacity, load, cost ---------------------------------------------------------


def test_ssd_headroom_counts_queue_restore_and_margin() -> None:
    # capacity 1000, used 500, queue 100, plan 50, restored volume 100, margin 20% = 200 -> need 450 <= free 500
    g.check_ssd_headroom(capacity_gib=1000, used_gib=500, recovery_queue_gib=100, planned_gib=50, restore_volume_gib=100)
    with pytest.raises(g.GuardError):
        g.check_ssd_headroom(capacity_gib=1000, used_gib=500, recovery_queue_gib=160, planned_gib=50, restore_volume_gib=100)


def test_ssd_headroom_refuses_when_the_restore_volume_is_unaccounted() -> None:
    # The default restore size is 1 TiB: a 1 GiB source with the default fills a 1024 GiB SSD.
    with pytest.raises(g.GuardError):
        g.check_ssd_headroom(capacity_gib=1024, used_gib=54, recovery_queue_gib=0, planned_gib=1, restore_volume_gib=1024)


def test_data_limits() -> None:
    g.check_data_limits(datasets_gib=[50], recovery_queue_gib=10, snapshot_gib=10, clone_gib=10, restored_gib=10)
    with pytest.raises(g.GuardError, match="single"):
        g.check_data_limits(datasets_gib=[51], recovery_queue_gib=0, snapshot_gib=0, clone_gib=0, restored_gib=0)
    with pytest.raises(g.GuardError, match="total"):
        g.check_data_limits(datasets_gib=[50, 40], recovery_queue_gib=5, snapshot_gib=5, clone_gib=0, restored_gib=1)
    g.check_data_limits(datasets_gib=[50, 40], recovery_queue_gib=5, snapshot_gib=5, clone_gib=0, restored_gib=0)


def test_background_load_waits_at_10_percent() -> None:
    g.check_background_load(9.9, 0.0)
    for disk, net in ((10.0, 0.0), (0.0, 10.0), (55.0, 55.0)):
        with pytest.raises(g.WaitRequired):
            g.check_background_load(disk, net)


def test_io_ceiling_waits_above_80_percent() -> None:
    g.check_io_ceiling(80.0, 80.0)
    with pytest.raises(g.WaitRequired):
        g.check_io_ceiling(80.1, 0.0)


def test_cost_limits() -> None:
    led = g.CostLedger(per_run_limit=10.0, total_limit=50.0)
    led.reserve(9.99)
    with pytest.raises(g.GuardError, match="per-run"):
        led.reserve(10.01)
    for _ in range(4):
        led.reserve(9.0)
    with pytest.raises(g.GuardError, match="cumulative"):
        led.reserve(9.0)
    with pytest.raises(g.GuardError):
        led.reserve(-1.0)


def test_cost_refusal_does_not_spend() -> None:
    led = g.CostLedger()
    with pytest.raises(g.GuardError):
        led.reserve(11.0)
    assert led.spent == 0.0


@given(st.lists(st.floats(min_value=0, max_value=12, allow_nan=False), max_size=30))
def test_p11_cumulative_cost_is_monotone_and_never_exceeds_the_limit(amounts) -> None:
    led = g.CostLedger()
    prev = 0.0
    for a in amounts:
        try:
            led.reserve(a)
        except g.GuardError:
            pass
        assert led.spent >= prev
        assert led.spent <= 50.0 + 1e-9
        prev = led.spent


# --- waiting ----------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def now(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s


def test_wait_returns_when_the_state_is_terminal() -> None:
    clk = Clock()
    states = iter(["CREATING", "CREATING", "CREATED"])
    out = g.wait_for(lambda: next(states), terminal={"CREATED", "FAILED"}, limit_seconds=14400, interval=30, now=clk.now, sleep=clk.sleep)
    assert out.state == "CREATED" and not out.timed_out


def test_wait_gives_up_after_4_hours() -> None:
    clk = Clock()
    out = g.wait_for(lambda: "CREATING", terminal={"CREATED"}, limit_seconds=14400, interval=600, now=clk.now, sleep=clk.sleep)
    assert out.timed_out and clk.t >= 14400


def test_after_a_timeout_the_next_measurement_waits_for_a_terminal_state() -> None:
    clk = Clock()
    seq = iter(["CREATING"] * 5 + ["FAILED"])
    assert g.wait_for_terminal_after_timeout(lambda: next(seq), now=clk.now, sleep=clk.sleep) == "FAILED"


def test_a_state_that_never_ends_stops_for_a_human_after_one_hour() -> None:
    clk = Clock()
    with pytest.raises(g.NeedsHuman):
        g.wait_for_terminal_after_timeout(lambda: "CREATING", now=clk.now, sleep=clk.sleep)
    assert 3600 <= clk.t < 3600 + 600


# --- irreversible operations (Requirement 5.11) ---------------------------------------


def _hub_cases():
    data = json.loads((FIXTURES / "guard_selftest_cases.json").read_text())
    return [(c["expect"], c["description"], c["command"]) for c in data["cases"]]


@pytest.mark.parametrize(("expect", "description", "command"), _hub_cases())
def test_matches_the_hub_guard_selftest(expect, description, command) -> None:
    assert g.classify_command(command) == expect, description


def test_the_fixture_has_all_three_verdicts() -> None:
    assert {c[0] for c in _hub_cases()} == {"block", "ask", "allow"}


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("PATCH", "/api/storage/volumes/" + UUID_A, {"snapshot_locking_enabled": True}),
        ("POST", "/api/storage/volumes", {"name": "p5m_x", "snaplock": {"type": "enterprise"}}),
        ("POST", "/api/storage/snaplock/audit-logs", {}),
        ("PATCH", "/api/storage/volumes/" + UUID_A, {"snaplock": {"privileged_delete": "permanently_disabled"}}),
        ("POST", "/api/private/cli/volume/snapshot/modify-snaplock-expiry-time", {"volume": "p5m_x", "snapshot": "s"}),
        ("POST", "/api/snapmirror/policies", {"name": "p5m_p", "retention": [{"label": "l", "period": "retention-period 6 months"}]}),
    ],
)
def test_irreversible_rest_requests_are_refused(method, path, body) -> None:
    with pytest.raises(g.GuardError, match="irreversible"):
        g.check_request(method, path, body)


@pytest.mark.parametrize(
    "command",
    [
        "aws fsx update-volume --volume-id fsvol-0123456789abcdef0 --ontap-configuration PrivilegedDelete=PERMANENTLY_DISABLED",
        "aws kms create-key --description x",
        "aws backup put-backup-vault-lock-configuration --backup-vault-name v --changeable-for-days 3",
        "aws fsx create-volume --ontap-configuration SnaplockConfiguration={SnaplockType=ENTERPRISE}",
        "volume modify -vserver s -volume p5m_v -snapshot-locking-enabled true",
        "volume snaplock modify -vserver s -volume p5m_v -privileged-delete permanently-disabled",
    ],
)
def test_irreversible_commands_are_refused(command) -> None:
    with pytest.raises(g.GuardError, match="irreversible"):
        g.check_command(command)


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("PATCH", "/api/storage/volumes/" + UUID_A + "?restore_to.snapshot.name=p5m_s1", None),
        ("POST", "/api/private/cli/volume/recovery-queue/purge", {"vserver": "s", "volume": "p5m_vol1_1"}),
        ("POST", "/api/snapmirror/relationships", {"source": {"path": "s:p5m_a"}, "destination": {"path": "s:p5m_b"}}),
        ("GET", "/api/storage/snaplock/audit-logs", None),
        ("POST", "/api/storage/volumes", {"name": "p5m_v", "snapshot_policy": {"name": "none"}}),
    ],
)
def test_ordinary_measurement_requests_pass(method, path, body) -> None:
    g.check_request(method, path, body)


def test_a_read_of_a_lock_feature_is_not_refused() -> None:
    g.check_request("GET", "/api/storage/volumes?fields=snapshot_locking_enabled", None)


@pytest.mark.parametrize(
    "args",
    [
        {},
        {"OntapConfiguration": {}},
        {"OntapConfiguration": {"SkipFinalBackup": False}},
        "--ontap-configuration SkipFinalBackup=false",
        "--volume-id fsvol-0123456789abcdef0",
    ],
)
def test_delete_volume_without_skip_final_backup_is_refused(args) -> None:
    with pytest.raises(g.GuardError, match="SkipFinalBackup"):
        g.check_fsx_delete_volume(args)


@pytest.mark.parametrize(
    "args",
    [
        {"OntapConfiguration": {"SkipFinalBackup": True}},
        "--ontap-configuration SkipFinalBackup=true",
        '--ontap-configuration \'{"SkipFinalBackup": true}\'',
    ],
)
def test_delete_volume_with_skip_final_backup_passes(args) -> None:
    g.check_fsx_delete_volume(args)


def test_the_guard_does_not_read_an_approval_file() -> None:
    source = (Path(g.__file__)).read_text()
    assert "approvals" not in source


# --- dry-run plan identity (Requirement 5.3) ------------------------------------------


def _plan():
    return [
        {"kind": "ontap-rest", "method": "POST", "path": "/api/storage/volumes", "body": {"name": "p5m_vol1", "size": "2GB"}},
        {"kind": "ontap-rest", "method": "PATCH", "path": "/api/storage/volumes/<uuid-of:p5m_vol1>", "query": {"restore_to.snapshot.name": "p5m_s1"}},
        {"kind": "ontap-rest", "method": "GET", "path": "/api/cluster/jobs/<job-id-1>"},
    ]


def _runtime():
    ops = json.loads(json.dumps(_plan()))
    ops[1]["path"] = f"/api/storage/volumes/{UUID_A}"
    ops[2]["path"] = "/api/cluster/jobs/4711"
    return ops, {UUID_A: "<uuid-of:p5m_vol1>", "4711": "<job-id-1>"}


def test_plan_id_is_stable_and_order_sensitive() -> None:
    assert g.plan_id(_plan()) == g.plan_id(_plan())
    assert len(g.plan_id(_plan())) == 64
    assert g.plan_id(_plan()) != g.plan_id(list(reversed(_plan())))


def test_execution_without_a_dry_run_is_refused() -> None:
    gate = g.PlanGate()
    ops, binds = _runtime()
    with pytest.raises(g.GuardError, match="dry-run"):
        gate.authorize(ops[0], binds)


def test_runtime_values_are_replaced_before_comparison() -> None:
    gate = g.PlanGate()
    pid = gate.register_dry_run(_plan())
    ops, binds = _runtime()
    gate.start(pid)
    for op in ops:
        gate.authorize(op, binds)
    gate.finish()


def test_a_changed_name_is_refused() -> None:
    gate = g.PlanGate()
    gate.start(gate.register_dry_run(_plan()))
    ops, binds = _runtime()
    ops[0]["body"]["name"] = "p5m_vol2"
    with pytest.raises(g.GuardError, match="plan"):
        gate.authorize(ops[0], binds)


def test_a_changed_api_path_is_refused() -> None:
    gate = g.PlanGate()
    gate.start(gate.register_dry_run(_plan()))
    ops, binds = _runtime()
    ops[0]["path"] = "/api/storage/qtrees"
    with pytest.raises(g.GuardError):
        gate.authorize(ops[0], binds)


def test_a_changed_argument_is_refused() -> None:
    gate = g.PlanGate()
    gate.start(gate.register_dry_run(_plan()))
    ops, binds = _runtime()
    gate.authorize(ops[0], binds)
    ops[1]["query"] = {"restore_to.snapshot.name": "p5m_other"}
    with pytest.raises(g.GuardError):
        gate.authorize(ops[1], binds)


def test_an_unbound_uuid_is_refused() -> None:
    gate = g.PlanGate()
    gate.start(gate.register_dry_run(_plan()))
    ops, binds = _runtime()
    gate.authorize(ops[0], binds)
    ops[1]["path"] = f"/api/storage/volumes/{UUID_B}"
    with pytest.raises(g.GuardError):
        gate.authorize(ops[1], binds)


def test_an_extra_operation_beyond_the_plan_is_refused() -> None:
    gate = g.PlanGate()
    gate.start(gate.register_dry_run(_plan()))
    ops, binds = _runtime()
    for op in ops:
        gate.authorize(op, binds)
    with pytest.raises(g.GuardError, match="beyond"):
        gate.authorize(ops[0], binds)


def test_stopping_early_is_reported() -> None:
    gate = g.PlanGate()
    gate.start(gate.register_dry_run(_plan()))
    ops, binds = _runtime()
    gate.authorize(ops[0], binds)
    with pytest.raises(g.GuardError, match="unexecuted"):
        gate.finish()


def test_timestamps_are_runtime_values() -> None:
    plan = [{"kind": "ontap-rest", "method": "POST", "path": "/api/x", "body": {"at": "<now>"}}]
    gate = g.PlanGate()
    gate.start(gate.register_dry_run(plan))
    gate.authorize({"kind": "ontap-rest", "method": "POST", "path": "/api/x", "body": {"at": "2026-11-20T01:02:03Z"}}, {})


def test_a_plan_id_that_was_never_registered_is_refused() -> None:
    gate = g.PlanGate()
    with pytest.raises(g.GuardError, match="dry-run"):
        gate.start("0" * 64)


# --- background-load window, existing volumes ------------------------------------
def _minutes(now: float, values: list[tuple[float, float]]) -> list[dict[str, float]]:
    """One-minute points ending just before ``now``; the last entry is the most recent minute."""
    n = len(values)
    return [{"epoch": now - 60 * (n - i), "disk": d, "network": w} for i, (d, w) in enumerate(values)]
def test_background_load_judges_only_the_window_before_the_measurement() -> None:
    now = 100_000.0
    old = {"epoch": now - 3 * 3600, "disk": 107.0, "network": 357.0}
    quiet = _minutes(now, [(1.0, 2.0)] * 5)
    g.check_background_load_window([old, *quiet], now)
    with pytest.raises(g.WaitRequired):
        g.check_background_load_window([*quiet[:-1], {"epoch": now - 60, "disk": 12.0, "network": 2.0}], now)
def test_own_client_io_minutes_are_left_out_but_other_sessions_still_refuse() -> None:
    now = 100_000.0
    pts = _minutes(now, [(1.0, 1.0)] * 4 + [(40.0, 30.0), (45.0, 35.0)])  # the last two minutes: our own write
    own = [(now - 100, now - 20)]
    with pytest.raises(g.WaitRequired):  # old behaviour: every minute counts, 45% > 10%
        g.check_background_load_window(pts, now)
    judged = g.check_background_load_window(pts, now, own)
    assert judged["minutes_left_out_own_io"] == 2 and judged["disk_max"] == 1.0
    busy_elsewhere = _minutes(now, [(1.0, 1.0)] * 3 + [(15.0, 1.0)] + [(40.0, 30.0)] * 2)  # another session at 15% outside our minutes
    with pytest.raises(g.WaitRequired, match="background load"):
        g.check_background_load_window(busy_elsewhere, now, own)
def test_when_own_io_covers_the_window_there_is_nothing_to_judge() -> None:
    now = 100_000.0
    pts = _minutes(now, [(40.0, 30.0)] * 15)
    with pytest.raises(g.WaitRequired, match="cannot judge"):
        g.check_background_load_window(pts, now, [(now - 900, now)])
def test_background_load_with_no_recent_datapoints_waits() -> None:
    with pytest.raises(g.WaitRequired):
        g.check_background_load_window([{"epoch": 1.0, "disk": 0.0, "network": 0.0}], 100_000.0)


def test_utilisation_query_uses_only_the_file_system_dimension() -> None:
    args = g.utilisation_query("fs-0123456789abcdef0", "a", "b")
    assert args.count("--dimensions") == 1
    assert "Name=FileSystemId,Value=fs-0123456789abcdef0" in args
    assert not any("FileServer" in a and "Name=" in a for a in args)


@pytest.mark.parametrize("name", ["snowflaketest", "marutest_s3ap01", "marutest_s3ap02", "marutest_s3ap03"])
def test_existing_volumes_on_the_measurement_svm_are_never_targeted(name) -> None:
    with pytest.raises(g.GuardError):
        g.check_name_prefix(name)
    ref = g.ResourceRef("ontap-volume", name, UUID_A)
    with pytest.raises(g.GuardError):
        g.check_destructive("volume-delete", ref, [_entry(name=name, uuid=UUID_A)])


def test_an_approved_limit_raises_one_measurements_ceiling_only_and_survives_writes(tmp_path) -> None:
    path = tmp_path / "cost-ledger.json"
    path.write_text(json.dumps({"measurements_usd": {"m3": 9.5, "m4": 9.5}, "limits_usd": {"m3": 15}, "limits_note": "approved"}))
    led = g.SharedCostLedger(path, per_measurement_limit=10, total_limit=50)
    led.check("m3", 4.0)
    with pytest.raises(g.GuardError):
        led.check("m4", 1.0)
    with pytest.raises(g.GuardError):
        led.check("m3", 6.0)
    led.add("m3", 1.0)
    assert json.loads(path.read_text())["limits_usd"] == {"m3": 15} and led.limit_for("m4") == 10
