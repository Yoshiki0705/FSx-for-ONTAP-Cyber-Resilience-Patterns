"""M5 driver pieces that run without AWS (task 9): the SVM, DP-volume and SnapMirror operations, lag arithmetic, the Terraform plan check, the dry-run plan
(alternating arms, the SVM period, the failback chain, teardown order) and the extra IAM of the driver role for the second SVM."""
from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from benchmarks.recovery import guards, ops, teardown
from benchmarks.recovery import m5_snapmirror as m5
from benchmarks.recovery.common import validate_record
from tests.recovery_helpers import valid_record

STACK_MIDS = {"If": ["HasAdditionalMeasurementIds", {"Split": [",", {"Join": [",", [{"Ref": "MeasurementId"}, {"Join": [",", {"Ref": "AdditionalMeasurementIds"}]}]]}]}, [{"Ref": "MeasurementId"}]]}  # stack id plus the exact additional list

SVM_ID = "svm-0123456789abcdef0"
FS_ID = "fs-0123456789abcdef0"
TEMPLATE = Path(__file__).resolve().parent.parent / "templates" / "recovery-measurement-driver.yaml"


# -- operations ---------------------------------------------------------------------------------------------------------------
def test_the_second_svm_is_created_through_the_fsx_api_with_the_tag_and_never_without_it() -> None:
    op = ops.fsx_create_svm(FS_ID, "p5m_svm2", measurement_id="p5-m5-20261121")[0]
    assert op.argv is not None and op.argv[:3] == ("aws", "fsx", "create-storage-virtual-machine") and "MeasurementId" in " ".join(op.argv)
    ops.check_op_is_safe(op.as_plan(), "p5-m5-20261121")
    with pytest.raises(guards.GuardError):
        ops.fsx_create_svm(FS_ID, "other_svm", measurement_id="p5-m5-20261121")
    with pytest.raises(ValueError):
        ops.fsx_create_svm("not-a-fs", "p5m_svm2", measurement_id="p5-m5-20261121")
    untagged = op.as_plan() | {"argv": [a for a in op.argv if not a.startswith("Key=MeasurementId")]}
    with pytest.raises(guards.GuardError):
        ops.check_op_is_safe(untagged, "p5-m5-20261121")


def test_a_dp_destination_is_made_by_the_fsx_api_as_type_dp_with_the_tag_and_copy_tags() -> None:
    op = ops.fsx_create_dp_volume("p5m_m5_b01_r1", SVM_ID, 2048, measurement_id="p5-m5-20261121")[0]
    text = " ".join(op.argv or ())
    assert "OntapVolumeType=DP" in text and "CopyTagsToBackups=true" in text and "MeasurementId" in text and f"StorageVirtualMachineId={SVM_ID}" in text
    ops.check_op_is_safe(op.as_plan(), "p5-m5-20261121")
    with pytest.raises(guards.GuardError):
        ops.fsx_create_dp_volume("vol_without_prefix", SVM_ID, 2048, measurement_id="p5-m5-20261121")


def test_the_svm_peer_names_snapmirror_and_the_scheduled_relationship_names_the_cron_schedule() -> None:
    peer = ops.svm_peer_create("fsxsvm03", "p5m_svm2")[0].as_plan()
    assert peer["method"] == "POST" and peer["path"] == "/api/svm/peers" and peer["body"]["applications"] == ["snapmirror"]
    assert peer["body"]["peer"] == {"svm": {"name": "p5m_svm2"}}, "a local peer names no cluster"
    rel = ops.snapmirror_create("fsxsvm03", "p5m_m5_s01", "fsxsvm03", "p5m_m5_lag_dst", schedule="5min")[0].as_plan()
    assert rel["body"]["transfer_schedule"] == {"name": "5min"} and rel["body"]["policy"] == {"name": "MirrorAllSnapshots"}
    assert "transfer_schedule" not in ops.snapmirror_create("fsxsvm03", "p5m_a", "fsxsvm03", "p5m_b")[0].as_plan()["body"]
    with pytest.raises(guards.GuardError):
        ops.svm_peer_create("fsxsvm03", "other_svm")
    quiesce = ops.snapmirror_quiesce("<uuid-of:r>")[0].as_plan()
    assert quiesce["body"] == {"state": "paused"}
    ops.assert_real_plan([peer, rel, quiesce])


# -- lag arithmetic ---------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(("text", "seconds"), [("PT8H35M42S", 30942.0), ("PT5M", 300.0), ("PT0S", 0.0), ("P1DT1H", 90000.0), ("PT1.5S", 1.5), ("PT45S", 45.0)])
def test_an_iso_duration_is_read_in_seconds(text: str, seconds: float) -> None:
    assert m5.parse_iso_duration(text) == seconds


@pytest.mark.parametrize("text", [None, "", "P", "PT", "5 minutes", "T5M"])
def test_a_missing_or_unreadable_lag_is_none_never_zero(text: str | None) -> None:
    assert m5.parse_iso_duration(text) is None


def test_the_distribution_uses_observed_values_only_and_the_nearest_rank() -> None:
    values = [float(v) for v in range(1, 101)]
    assert m5.percentile(values, 95) == 95.0 and m5.percentile(values, 50) == 50.0 and m5.percentile([7.0], 95) == 7.0
    d = m5.distribution(values)
    assert d == {"lag_min_seconds": 1.0, "lag_median_seconds": 50.5, "lag_p95_seconds": 95.0, "lag_max_seconds": 100.0}
    with pytest.raises(ValueError):
        m5.percentile([], 95)


def test_the_collector_comparison_reports_the_share_inside_the_range_and_the_phase_rank() -> None:
    one_min = [float(v) for v in range(0, 301, 5)]  # a sawtooth: 0 .. 300 s
    near_zero = m5.collector_comparison(one_min, [5.0, 10.0, 5.0])
    near_top = m5.collector_comparison(one_min, [290.0, 295.0, 300.0])
    assert near_zero["collector_within_range"] == 1.0 and near_zero["collector_median_rank"] < 0.1 and near_top["collector_median_rank"] > 0.9
    assert m5.collector_comparison(one_min, [400.0])["collector_within_range"] == 0.0
    assert m5.collector_comparison(one_min, []) == {"collector_points": 0}


# -- the Terraform plan check (9.1) ------------------------------------------------------------------------------------------------------
def _plan(*actions: list[str]) -> dict[str, Any]:
    return {"resource_changes": [{"change": {"actions": a}} for a in actions]}


def test_a_plan_of_additions_only_is_additive_and_a_delete_or_replace_or_update_is_not() -> None:
    assert m5.plan_is_additive(m5.terraform_plan_changes(_plan(["create"], ["create"], ["no-op"])))
    for bad in (["delete"], ["delete", "create"], ["update"]):
        assert not m5.plan_is_additive(m5.terraform_plan_changes(_plan(["create"], bad)))
    assert not m5.plan_is_additive(m5.terraform_plan_changes(_plan(["no-op"])))
    assert m5.terraform_plan_changes(_plan(["delete", "create"]))["replace"] == 1


def test_the_collector_vars_turn_the_qtree_collector_off_and_tag_everything() -> None:
    args = m5.terraform_vars(file_system_id=FS_ID, management_ip="10.0.0.1", secret_arn="arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:x", vpc_id="vpc-0123456789abcdef0",
                             subnet_ids=["subnet-0123456789abcdef0"], measurement_id="p5-m5-20261121")  # fmt: skip
    pairs = dict(zip(args[1::2], [""] * 0 or args[1::2], strict=False))
    assert args[0::2] == ["-var"] * (len(args) // 2) and "enable_qtree_collector=false" in pairs and "name_prefix=p5m-m5" in pairs
    tags = json.loads(next(v for v in args[1::2] if v.startswith("tags="))[5:])
    assert tags["MeasurementId"] == "p5-m5-20261121" and tags["Teardown"] == "required"
    assert json.loads(next(v for v in args[1::2] if v.startswith("subnet_ids="))[11:]) == ["subnet-0123456789abcdef0"]


def test_the_collector_apply_refuses_without_a_saved_additive_plan(monkeypatch: pytest.MonkeyPatch) -> None:
    class Done:
        def __init__(self, rc: int, out: str) -> None:
            self.returncode, self.stdout, self.stderr = rc, out, ""

    calls: list[list[str]] = []

    def fake(argv: list[str], cwd: Path) -> Done:
        calls.append(argv)
        return Done(0, json.dumps(_plan(["create"], ["delete"])))

    monkeypatch.setattr(m5, "_run", fake)
    ns = m5.argparse.Namespace(action="apply", module_dir=".", plan_file="/tmp/x.plan", auth_checked=True)
    assert m5.collector_main(ns) == 3 and not any(c[:2] == ["terraform", "apply"] for c in calls)
    monkeypatch.setattr(m5, "_run", lambda argv, cwd: (calls.append(argv), Done(0, json.dumps(_plan(["create"]))))[1])
    ns.auth_checked = False
    assert m5.collector_main(ns) == 3 and not any(c[:2] == ["terraform", "apply"] for c in calls), "the one authentication check comes first"
    ns.auth_checked = True
    assert m5.collector_main(ns) == 0 and any(c[:2] == ["terraform", "apply"] and c[-1] == "/tmp/x.plan" for c in calls)


# -- arms, estimates, records ------------------------------------------------------------------------------------------------------------
def test_the_arms_alternate_a_b_a_b_four_times_each() -> None:
    order = m5.arm_order()
    assert [a for _, a in order] == ["same-svm", "two-svm"] * 4 and [r for r, _ in order] == [1, 1, 2, 2, 3, 3, 4, 4]


def test_the_svm_period_is_measured_from_the_two_instants() -> None:
    got = m5.svm_period("2026-11-21T01:00:00Z", "2026-11-21T03:30:00Z")
    assert got["svm_count_6_seconds"] == 9000.0 and got["svm_count_6_from"] == "2026-11-21T01:00:00Z"


def test_the_estimate_stays_under_the_per_run_ceiling_and_the_svm_billing_is_marked_open() -> None:
    assert 0 < m5.total_estimate_usd() < guards.PER_RUN_COST_LIMIT_USD
    assert "open" in m5.SVM_BILLING_BASIS and m5.svm_cost_estimate_usd() == 0.0


def _record(variant: str = "same-svm", gib: int = 1, **over: Any) -> dict[str, Any]:
    kw: dict[str, Any] = dict(variant=variant, measurement="M5", gib=gib, rep=1, of=4, order=1, started_at="2026-11-21T01:00:00Z", ended_at="2026-11-21T01:10:00Z",
                              timings={"initialize_seconds": 31.0, "update_seconds": 9.0, "timings_error_ms": 4000.0}, checks=[{"name": "initialized", "ok": True}], result="ok", error=None,
                              env=valid_record()["environment"], plan_id="a" * 64, caveats=["c"], resources=[{"kind": "fsx-volume", "ref": "p5m_m5_s01"}], cost_usd=0.01)  # fmt: skip
    kw.update(over)
    rec = m5.build_record(**kw)
    rec["measurement_id"] = "p5-m5-20261121"
    rec["run_id"] = rec["run_id"].replace(m5.MID, "p5-m5-20261121")
    return rec


@pytest.mark.parametrize(("variant", "gib"), [("same-svm", 1), ("same-svm", 10), ("two-svm", 1), ("two-svm", 10), ("lag-24h", 1), ("cross-fs", 1), ("cross-fs", 10), ("lag-24h-cross-fs", 1)])
def test_every_arm_and_size_makes_a_schema_valid_record_in_its_own_group(variant: str, gib: int) -> None:
    rec = _record(variant, gib)
    validate_record(rec)
    assert rec["variance"]["group"] == f"m5-{variant}-{gib}gib-large-file-rest-patch"


def test_the_list_metrics_probe_is_an_m6_record_on_the_cloudwatch_route() -> None:
    rec = _record("freshness-probe", 1, measurement="M6", timings={}, route="cloudwatch", checks=[{"name": "list_metrics_complete", "ok": True}])
    validate_record(rec)
    assert rec["variance"]["group"] == "m6-freshness-probe-1gib-large-file-cloudwatch"


# -- the dry-run plan ---------------------------------------------------------------------------------------------------------------------
class _Manifest:
    def live(self) -> list[dict[str, Any]]:
        return []

    def created(self) -> list[dict[str, Any]]:
        return []


class DryStub(m5.M5):
    """M5 for a dry-run: no session, no files."""

    def __init__(self, stages: list[str]) -> None:  # noqa: D107 - test double
        self.dry = True
        self.state: dict[str, Any] = {"nfs_dns": "nfs.example", "svm2_nfs_dns": "svm2.example"}
        self.plan: list[dict[str, Any]] = []
        self.stages = stages
        self.client_up = True
        self.manifest = _Manifest()  # type: ignore[assignment]
        self.baseline = {"fsxsvm03_users": {"svm_id": SVM_ID}}
        self.fs_id = FS_ID
        self.order = 0

    def save_state(self) -> None:
        raise AssertionError("a dry-run writes no state")


def _labels(stub: DryStub) -> list[str]:
    return [x["label"] for x in stub.plan]


def _full() -> DryStub:
    stub = DryStub(["svm", "ab", "svm-retire", "lag", "final"])
    stub.sequence()
    return stub


def _idx(labels: list[str], label: str) -> int:
    return labels.index(label)


def test_the_second_svm_exists_only_between_its_creation_and_its_retirement_which_encloses_all_eight_blocks() -> None:
    labels = _labels(_full())
    up, down = _idx(labels, "svm2-create"), _idx(labels, "svm2-delete")
    peer = _idx(labels, "svm-peer-create")
    assert up < peer < min(i for i, lbl in enumerate(labels) if lbl.startswith("two-svm-")) and max(i for i, lbl in enumerate(labels) if lbl.startswith(("same-svm-", "two-svm-"))) < _idx(labels, "svm-peer-delete") < down
    assert down < _idx(labels, "lag-create-dp-volume"), "the 24-hour record uses no second SVM and starts after it is gone"


def test_the_arms_run_a_b_a_b_in_the_plan() -> None:
    labels = _labels(_full())
    first = [_idx(labels, f"{arm}-s01-r{r}-create-dp-volume") for r in (1, 2, 3, 4) for arm in m5.ARMS]
    assert first == sorted(first)


def test_each_pair_creates_the_destination_by_the_fsx_api_then_the_relationship_then_initialises_by_a_transfer_post() -> None:
    labels = _labels(_full())
    seq = [_idx(labels, f"two-svm-s10-r2-{x}") for x in ("create-dp-volume", "snapmirror-create", "initialize", "change", "update", "snapmirror-delete-destination", "snapmirror-release-source", "delete-volume", "purge-queue")]
    assert seq == sorted(seq)
    plan = _full().plan
    assert not any(x["kind"] == "ontap-rest" and x["method"] == "POST" and x["path"] == "/api/storage/volumes" for x in plan), "no volume is made over ONTAP REST (it would not carry the tag)"
    init = next(x for x in plan if x["label"] == "two-svm-s10-r2-initialize")
    assert init["method"] == "POST" and init["path"].endswith("/transfers")


def test_the_dp_volumes_of_the_two_arms_sit_in_their_own_svms() -> None:
    plan = _full().plan
    a = next(x for x in plan if x["label"] == "same-svm-s01-r1-create-dp-volume")
    b = next(x for x in plan if x["label"] == "two-svm-s01-r1-create-dp-volume")
    assert SVM_ID in " ".join(a["argv"]) and "<fsx-id-of:p5m_svm2>" in " ".join(b["argv"])
    purges = {x["label"]: x["body"]["vserver"] for x in plan if x["label"].endswith("purge-queue") and x["label"].startswith(("same-svm-s01-r1", "two-svm-s01-r1"))}
    assert purges == {"same-svm-s01-r1-purge-queue": "fsxsvm03", "two-svm-s01-r1-purge-queue": "p5m_svm2"}


def test_the_failback_chain_runs_each_step_in_order_once_per_repetition_at_one_gib_and_never_uses_failover() -> None:
    plan = _full().plan
    labels = [x["label"] for x in plan]
    for r in (1, 2, 3, 4):
        steps = ["update", "chain-umount-source", "break-1", "break-2", "dst-writable", "dst-write", "reverse-create", "reverse-resync", "dst-write-2", "reverse-update", "dst-umount",
                 "reverse-break-1", "reverse-break-2", "forward-resync", "reverse-delete-destination", "reverse-release-source", "chain-mount-source", "snapmirror-delete-destination"]  # fmt: skip
        idx = [_idx(labels, f"two-svm-s01-r{r}-{x}") for x in steps]
        assert idx == sorted(idx), (r, steps)
    assert not any(lbl.startswith("two-svm-s10") and "break" in lbl for lbl in labels) and not any(lbl.startswith("same-svm") and "reverse" in lbl for lbl in labels)
    assert "failover" not in json.dumps(plan)


def test_the_reverse_relationship_runs_from_the_destination_back_to_the_source_and_resyncs_by_state() -> None:
    plan = _full().plan
    rev = next(x for x in plan if x["label"] == "two-svm-s01-r1-reverse-create")
    assert rev["body"]["source"]["path"] == "p5m_svm2:p5m_m5_b01_r1" and rev["body"]["destination"]["path"] == "fsxsvm03:p5m_m5_s01"
    resync = next(x for x in plan if x["label"] == "two-svm-s01-r1-reverse-resync")
    assert resync["method"] == "PATCH" and resync["body"] == {"state": "snapmirrored"}


def test_the_break_is_a_quiesce_then_a_break_and_the_resync_a_state_patch() -> None:
    plan = _full().plan
    states = [x["body"]["state"] for x in plan if x["label"].startswith("two-svm-s01-r1-") and x["label"].split("-")[-2:] and x["label"].endswith(("break-1", "break-2"))]
    assert states[:2] == ["paused", "broken_off"]


def test_the_svm_peer_is_deleted_before_the_svm_and_the_svm_through_the_fsx_api() -> None:
    plan = _full().plan
    labels = [x["label"] for x in plan]
    assert _idx(labels, "svm-peer-delete") < _idx(labels, "svm2-delete")
    peer, svm = plan[_idx(labels, "svm-peer-delete")], plan[_idx(labels, "svm2-delete")]
    assert peer["method"] == "DELETE" and peer["path"].startswith("/api/svm/peers/") and svm["argv"][1:3] == ["fsx", "delete-storage-virtual-machine"]


def test_the_peer_is_made_for_snapmirror_and_the_second_svm_gets_its_own_export_policy() -> None:
    plan = _full().plan
    peer = next(x for x in plan if x["label"] == "svm-peer-create")
    assert peer["body"]["applications"] == ["snapmirror"]
    pol = next(x for x in plan if x["label"] == "svm2-export-policy-create")
    assert pol["body"]["svm"] == {"name": "p5m_svm2"} and pol["body"]["name"] == m5.SVM2_POLICY


def test_the_lag_stage_uses_a_five_minute_schedule_a_known_load_and_removes_its_own_volume() -> None:
    plan = _full().plan
    rel = next(x for x in plan if x["label"] == "lag-snapmirror-create")
    assert rel["body"]["transfer_schedule"] == {"name": "5min"} and rel["body"]["destination"]["path"] == "fsxsvm03:p5m_m5_lag_dst"
    load = next(x for x in plan if x["label"] == "lag-start-load")
    text = " ".join(json.loads(load["argv"][load["argv"].index("--parameters") + 1])["commands"])
    assert "seq 1 288" in text and "count=100" in text and "sleep 300" in text
    assert [p["body"]["volume"].startswith("p5m_m5_lag_dst_") or p["body"]["volume"].startswith("p5m_m5_lag_dst") for p in plan if p["label"] == "lag-purge-queue"] == [True]
    assert any(x["label"] == "lag-delete-volume" and "SkipFinalBackup=true" in " ".join(x["argv"]) for x in plan)


def test_every_create_carries_the_tag_and_every_volume_delete_skips_the_final_backup() -> None:
    for x in _full().plan:
        if x["kind"] == "aws-cli" and x["argv"][2] in {"create-volume", "create-storage-virtual-machine"}:
            assert "MeasurementId" in " ".join(x["argv"])
        if x["kind"] == "aws-cli" and x["argv"][2] == "delete-volume":
            assert "SkipFinalBackup=true" in " ".join(x["argv"])


def test_the_plan_is_the_same_on_a_second_dry_run_and_each_stage_lists_only_its_own_steps() -> None:
    a, b = _full(), _full()
    assert guards.plan_id(a.plan_ops()) == guards.plan_id(b.plan_ops()) and len(a.plan) > 150
    only = DryStub(["svm-retire"])
    only.sequence()
    assert _labels(only) == ["svm-peer-delete", "svm2-delete"]


def test_a_started_pair_block_stops_the_dry_run_instead_of_repeating_a_write() -> None:
    stub = DryStub(["ab"])
    stub.state["blocks"] = {"ab:2:two-svm": "started"}
    with pytest.raises(SystemExit, match="mid-way resume"):
        stub.sequence()


def test_unknown_stage_is_refused_and_main_needs_an_m5_id(capsys: pytest.CaptureFixture[str]) -> None:
    assert m5.parse_stages("svm, ab") == ["svm", "ab"]
    with pytest.raises(ValueError):
        m5.parse_stages("everything")
    if m5.MID == m5.PLACEHOLDER_MID:
        assert m5.main(["status"]) == 2 and "P5_M5_MID" in capsys.readouterr().err


# -- the transfer wait ---------------------------------------------------------------------------------------------------------------------
class _Rel(m5.M5):
    def __init__(self, recs: list[dict[str, Any]]) -> None:  # noqa: D107 - test double
        self.recs = recs
        self.activity = ""

    def relationship(self, uuid: str) -> dict[str, Any]:
        return self.recs.pop(0) if len(self.recs) > 1 else self.recs[0]


def test_a_transfer_ends_on_a_success_with_a_fresh_end_time_and_not_on_an_older_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(m5.time, "sleep", lambda s: None)
    since = 1_800_000_000.0
    old = {"state": "snapmirrored", "transfer": {"state": "success", "end_time": "2026-01-01T00:00:00+00:00"}}
    new = {"state": "snapmirrored", "transfer": {"state": "success", "end_time": "2027-06-01T00:00:00+00:00"}}
    seen, rec, err = _Rel([old, old, new]).wait_transfer("u", since)
    assert err is None and rec is new


def test_a_failed_transfer_is_an_error_code(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(m5.time, "sleep", lambda s: None)
    failed = {"state": "snapmirrored", "transfer": {"state": "failed", "end_time": "2027-06-01T00:00:00+00:00"}}
    assert _Rel([failed]).wait_transfer("u", 1_800_000_000.0)[2] == "transfer-failed"


def test_without_an_end_time_a_transfer_seen_running_stands_in_for_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(m5.time, "sleep", lambda s: None)
    running = {"state": "snapmirrored", "transfer": {"state": "transferring"}}
    done = {"state": "snapmirrored", "transfer": {"state": "success"}}
    assert _Rel([running, done]).wait_transfer("u", 1.0)[2] is None


# -- the driver role (IAM) ---------------------------------------------------------------------------------------------------------------------
class _Loader(yaml.SafeLoader):
    """Safe loader that keeps CloudFormation short-form tags as plain dicts."""


def _construct(loader: yaml.Loader, suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return {suffix: loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode):
        return {suffix: loader.construct_sequence(node, deep=True)}
    return {suffix: loader.construct_mapping(node, deep=True)}


_Loader.add_multi_constructor("!", _construct)


@pytest.fixture(scope="module")
def template() -> dict:
    return yaml.load(TEMPLATE.read_text(encoding="utf-8"), Loader=_Loader)  # noqa: S506


def _acts(stmt: dict) -> list[str]:
    a = stmt["Action"]
    return [a] if isinstance(a, str) else list(a)


def check_snapmirror_grant(stmts: list[dict]) -> None:
    for s in stmts:
        assert s["Effect"] == "Allow" and s["Resource"] != "*"
        assert set(_acts(s)) <= {"fsx:CreateStorageVirtualMachine", "fsx:TagResource", "fsx:DeleteStorageVirtualMachine"}, s
        res = json.dumps(s["Resource"])
        if "fsx:DeleteStorageVirtualMachine" in _acts(s):
            assert s.get("Condition", {}).get("StringEquals", {}).get("aws:ResourceTag/MeasurementId") == STACK_MIDS
        elif "file-system/" in res:
            assert _acts(s) == ["fsx:CreateStorageVirtualMachine"] and "FileSystemId" in res
        else:
            assert s.get("Condition", {}).get("StringEquals", {}).get("aws:RequestTag/MeasurementId") == STACK_MIDS


def _stmts(template: dict) -> list[dict]:
    return template["Resources"]["DriverSnapMirrorManagedPolicy"]["Properties"]["PolicyDocument"]["Statement"]


def test_the_snapmirror_grant_is_off_by_default_and_exists_only_with_the_parameter(template: dict) -> None:
    assert template["Parameters"]["EnableSnapMirror"]["Default"] == "false" and template["Resources"]["DriverSnapMirrorManagedPolicy"]["Condition"] == "SnapMirrorEnabled"


def test_the_snapmirror_grant_is_exactly_the_svm_create_and_delete_with_the_tag(template: dict) -> None:
    check_snapmirror_grant(_stmts(template))
    assert {a for s in _stmts(template) for a in _acts(s)} == {"fsx:CreateStorageVirtualMachine", "fsx:TagResource", "fsx:DeleteStorageVirtualMachine"}


@pytest.mark.parametrize("mutation", ["delete-without-tag", "create-without-tag", "star", "file-system-delete", "update-file-system"])
def test_a_broader_snapmirror_grant_fails_the_check(template: dict, mutation: str) -> None:
    st = copy.deepcopy(_stmts(template))
    delete = next(s for s in st if "fsx:DeleteStorageVirtualMachine" in _acts(s))
    create = next(s for s in st if "fsx:TagResource" in _acts(s))
    if mutation == "delete-without-tag":
        delete.pop("Condition")
    elif mutation == "create-without-tag":
        create.pop("Condition")
    elif mutation == "star":
        delete["Resource"] = "*"
    elif mutation == "file-system-delete":
        delete["Action"] = ["fsx:DeleteStorageVirtualMachine", "fsx:DeleteFileSystem"]
    else:
        st.append({"Effect": "Allow", "Action": "fsx:UpdateFileSystem", "Resource": "arn:aws:fsx:ap-northeast-1:123456789012:file-system/*"})
    with pytest.raises(AssertionError):
        check_snapmirror_grant(st)


# -- M5 client stack through a CloudFormation service role (same pattern as M4, stacks p5m-m5-* only) ----------------------------
def _stack_driver(template: dict) -> list[dict]:
    return template["Resources"]["DriverSnapMirrorStackManagedPolicy"]["Properties"]["PolicyDocument"]["Statement"]


def _stack_service(template: dict) -> list[dict]:
    return template["Resources"]["SnapMirrorStackRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]


def check_m5_stack_driver(stmts: list[dict]) -> None:
    allowed = {"cloudformation:CreateStack", "cloudformation:UpdateStack", "cloudformation:DeleteStack", "cloudformation:DescribeStacks",
               "cloudformation:DescribeStackEvents", "cloudformation:DescribeStackResources", "iam:PassRole"}
    for s in stmts:
        assert s["Effect"] == "Allow" and s["Resource"] != "*"
        assert set(_acts(s)) <= allowed, s
        role = {"GetAtt": "SnapMirrorStackRole.Arn"}
        cond = s.get("Condition", {}).get("StringEquals", {})
        if "cloudformation:CreateStack" in _acts(s):
            assert "stack/p5m-m5-*/*" in json.dumps(s["Resource"])
            assert cond.get("aws:RequestTag/MeasurementId") == STACK_MIDS and cond.get("cloudformation:RoleARN") == role
        elif "cloudformation:UpdateStack" in _acts(s):
            assert "stack/p5m-m5-*/*" in json.dumps(s["Resource"]) and cond.get("cloudformation:RoleARN") == role
        elif "iam:PassRole" in _acts(s):
            assert s["Resource"] == role and cond.get("iam:PassedToService") == "cloudformation.amazonaws.com"
        else:
            assert "stack/p5m-m5-*/*" in json.dumps(s["Resource"])


def check_m5_service_role(stmts: list[dict]) -> None:
    for s in stmts:
        assert s["Effect"] == "Allow"
        for a in _acts(s):
            assert a.split(":")[0] in {"ec2", "iam"} and not a.endswith(":*"), a
            assert a not in {"iam:PutRolePolicy", "iam:AttachUserPolicy", "iam:CreatePolicy", "iam:CreateUser", "iam:UpdateAssumeRolePolicy"}
        if s["Resource"] == "*":
            assert all(a.startswith("ec2:Describe") for a in _acts(s))
        res = json.dumps(s["Resource"])
        if any(a.startswith("iam:") for a in _acts(s)):
            assert "role/p5m-m5-*" in res and "p5m-m4" not in res
        if "ec2:RunInstances" in _acts(s) and "Condition" in s:
            assert s["Condition"]["StringEquals"].get("aws:RequestTag/MeasurementId") == STACK_MIDS
        if "ec2:TerminateInstances" in _acts(s):
            assert s["Condition"]["StringEquals"]["aws:ResourceTag/MeasurementId"] == STACK_MIDS
        if "iam:AttachRolePolicy" in _acts(s):
            assert "AmazonSSMManagedInstanceCore" in json.dumps(s["Condition"])
        if "iam:PassRole" in _acts(s):
            assert s["Condition"]["StringEquals"]["iam:PassedToService"] == "ec2.amazonaws.com"


def test_the_m5_stack_grant_exists_only_with_enable_snapmirror(template: dict) -> None:
    for name in ("SnapMirrorStackRole", "DriverSnapMirrorStackManagedPolicy"):
        assert template["Resources"][name]["Condition"] == "SnapMirrorEnabled"
    assert template["Outputs"]["SnapMirrorStackRoleArn"]["Condition"] == "SnapMirrorEnabled"
    assert template["Resources"]["SnapMirrorStackRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]["Principal"] == {"Service": "cloudformation.amazonaws.com"}


def test_the_m5_stack_grants_keep_their_rules(template: dict) -> None:
    check_m5_stack_driver(_stack_driver(template))
    check_m5_service_role(_stack_service(template))
    assert {a for s in _stack_driver(template) for a in _acts(s)} == {"cloudformation:CreateStack", "cloudformation:UpdateStack", "cloudformation:DeleteStack",
        "cloudformation:DescribeStacks", "cloudformation:DescribeStackEvents", "cloudformation:DescribeStackResources", "iam:PassRole"}  # fmt: skip
    assert "p5m-m4" not in json.dumps(_stack_driver(template)) + json.dumps(_stack_service(template))
    assert "p5m-m5" not in json.dumps(template["Resources"]["DriverRebuildManagedPolicy"]) + json.dumps(template["Resources"]["RebuildStackRole"])


@pytest.mark.parametrize("mutation", ["create-without-tag", "create-without-role", "any-stack", "update-without-role", "passrole-any", "driver-ec2", "service-iam-star", "service-run-any-tag"])
def test_a_broader_m5_stack_grant_fails_the_check(template: dict, mutation: str) -> None:
    drv, svc = copy.deepcopy(_stack_driver(template)), copy.deepcopy(_stack_service(template))
    create = next(s for s in drv if "cloudformation:CreateStack" in _acts(s))
    if mutation == "create-without-tag":
        create["Condition"]["StringEquals"].pop("aws:RequestTag/MeasurementId")
    elif mutation == "create-without-role":
        create["Condition"]["StringEquals"].pop("cloudformation:RoleARN")
    elif mutation == "any-stack":
        create["Resource"] = {"Sub": "arn:aws:cloudformation:*:*:stack/*"}
    elif mutation == "update-without-role":
        next(s for s in drv if "cloudformation:UpdateStack" in _acts(s)).pop("Condition")
    elif mutation == "passrole-any":
        next(s for s in drv if "iam:PassRole" in _acts(s))["Resource"] = "*"
    elif mutation == "driver-ec2":
        drv.append({"Effect": "Allow", "Action": "ec2:RunInstances", "Resource": "arn:aws:ec2:ap-northeast-1:123456789012:instance/*"})
    elif mutation == "service-iam-star":
        next(s for s in svc if "iam:CreateRole" in _acts(s))["Resource"] = "*"
    else:
        next(s for s in svc if s.get("Sid") == "LaunchTaggedClientInstances")["Condition"]["StringEquals"].pop("aws:RequestTag/MeasurementId")
    with pytest.raises(AssertionError):
        check_m5_stack_driver(drv)
        check_m5_service_role(svc)


def test_the_m5_stack_create_passes_the_service_role_only_when_one_is_set(monkeypatch: pytest.MonkeyPatch) -> None:
    assert m5.M5.CFN_ROLE_ARN == "" or m5.M5.CFN_ROLE_ARN.startswith("arn:")
    obj = m5.M5.__new__(m5.M5)
    assert obj.cfn_role_args() == []
    monkeypatch.setattr(m5.M5, "CFN_ROLE_ARN", "arn:aws:iam::123456789012:role/p5m-m5-x-SnapMirrorStackRole-ABC")
    assert obj.cfn_role_args() == ["--role-arn", "arn:aws:iam::123456789012:role/p5m-m5-x-SnapMirrorStackRole-ABC"]
def test_a_dp_volume_create_names_none_of_the_fields_fsx_refuses_for_dp() -> None:
    cfg = " ".join(ops.fsx_create_dp_volume("p5m_m5_a01_r1", SVM_ID, 4096, measurement_id="p5-m5-20261121")[0].argv)
    assert "OntapVolumeType=DP" in cfg
    for field in ("JunctionPath", "StorageEfficiency", "SnapshotPolicy", "SecurityStyle"):
        assert field not in cfg
def test_the_svm2_mount_names_the_same_host_in_the_plan_and_in_the_run() -> None:
    m5x_base = m5
    x = object.__new__(m5x_base.M5)
    sid = "svm-0123456789abcdef1"
    x.fs_id, x.dry = "fs-0123456789abcdef0", False
    x.state = {"svm2_nfs_dns": f"{sid}.fs-0123456789abcdef0.fsx.ap-northeast-1.amazonaws.com", "symbols": {m5x_base.M5.svm2_symbol(): sid}}
    planned = x.svm2_dns()
    dry = object.__new__(m5x_base.M5)
    dry.fs_id, dry.dry, dry.state = "fs-0123456789abcdef0", True, {}  # the dry pass has no SVM yet: it must still write the run's text
    assert dry.svm2_dns() == planned
    assert sid not in planned and planned.startswith(m5x_base.M5.svm2_symbol())
    op = ops._aws("ssm", "send-command", "--parameters", f"mount {planned}:/v /mnt/v")  # noqa: SLF001
    real = teardown._swap(op, x.swaps()).as_plan()  # noqa: SLF001
    assert sid in " ".join(real["argv"]) and guards._symbolize(real, x.bindings()) == op.as_plan()  # noqa: SLF001
def test_lag_sampling_reopens_the_session_after_an_authentication_stop_at_most_every_15_minutes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from benchmarks.recovery import ontap as ontap_mod  # noqa: PLC0415
    clock = {"t": 0.0}
    monkeypatch.setattr(m5.time, "time", lambda: clock["t"])
    monkeypatch.setattr(m5.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s))
    start = datetime(2026, 11, 24, 0, 0, tzinfo=UTC)
    monkeypatch.setattr(m5, "utc_now", lambda: start + timedelta(seconds=clock["t"]))
    x = object.__new__(m5.M5)
    x.dry, x.samples_path = False, tmp_path / "s.jsonl"
    x.state = {"lag_started_at": "2026-11-24T00:00:00Z", "symbols": {x.rel_symbol("d1"): "u1"}}
    reopened: list[float] = []
    x.open_session = lambda: reopened.append(clock["t"])  # type: ignore[method-assign]
    def rel(uuid: str) -> dict[str, Any]:
        if clock["t"] < 3600:
            raise ontap_mod.AuthenticationStop(401, "stop", "/x", None, "auth")
        return {"lag_time": "PT1M", "state": "snapmirrored"}
    x.relationship = rel  # type: ignore[method-assign]
    monkeypatch.setattr(m5, "LAG_HOURS", 2)
    x.sample_lags(["d1"])
    assert reopened and all(b - a >= m5.REOPEN_AFTER_AUTH_STOP_SECONDS for a, b in zip([0.0, *reopened], reopened))
    rows = x.read_samples("d1")
    assert any(r.get("error") == "AuthenticationStop" for r in rows) and any(r.get("lag_seconds") == 60 for r in rows)
def test_an_export_policy_of_a_deleted_svm_counts_as_gone() -> None:
    from benchmarks.recovery import ontap as ontap_mod  # noqa: PLC0415
    x = object.__new__(m5.M5)
    def get(path: str, q: Any = None) -> Any:
        raise ontap_mod.OntapError(400, 'SVM "p5m_svm2" does not exist. ', path, "2621462", "client")
    x.get = get  # type: ignore[method-assign]
    assert x.exists({"kind": "export-policy", "name": "p5m_m5_policy2", "vserver": "p5m_svm2"}) is False
