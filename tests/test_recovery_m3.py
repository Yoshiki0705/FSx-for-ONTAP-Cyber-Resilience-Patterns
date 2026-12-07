"""M3 driver pieces that run without AWS (task 7): the AWS Backup operations, the dry-run plan, the timing and the records of a
restore test, the existence checks, and the extra IAM of the driver role (limited by tag, ARN or plan-name prefix; a broader grant must fail)."""
from __future__ import annotations

import copy
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from benchmarks.recovery import guards, ops, summarize, teardown
from benchmarks.recovery import m3_restore_testing as m3
from benchmarks.recovery.common import RecordError, validate_record
from tests.recovery_helpers import valid_record

STACK_MIDS = {"If": ["HasAdditionalMeasurementIds", {"Split": [",", {"Join": [",", [{"Ref": "MeasurementId"}, {"Join": [",", {"Ref": "AdditionalMeasurementIds"}]}]]}]}, [{"Ref": "MeasurementId"}]]}  # stack id plus the exact additional list

ACCOUNT = "123456789012"
SVM_ID = "svm-0123456789abcdef0"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/p5m3-restore-role"
VOLUME_ARN = f"arn:aws:fsx:ap-northeast-1:{ACCOUNT}:volume/fs-0123456789abcdef0/fsvol-0123456789abcdef0"
VAULT_ARN = f"arn:aws:backup:ap-northeast-1:{ACCOUNT}:backup-vault:Default"
TEMPLATE = Path(__file__).resolve().parent.parent / "templates" / "recovery-measurement-driver.yaml"
# -- operations -------------------------------------------------------------------------------------------------------------
def _plan_op(**over: Any) -> ops.Op:
    kw: dict[str, Any] = dict(plan_name="p5m3_20261201_r1", schedule_expression="cron(5 3 * * ? *)", vault_arn=VAULT_ARN, start_window_hours=1, selection_window_days=1, measurement_id=m3.MID)
    kw.update(over)
    return ops.backup_create_restore_testing_plan(kw.pop("plan_name"), kw.pop("schedule_expression"), kw.pop("vault_arn"), **kw)[0]
def _sel_op(**over: Any) -> ops.Op:
    kw: dict[str, Any] = dict(plan_name="p5m3_20261201_r1", selection_name="p5m3_20261201_sel1", role_arn=ROLE_ARN, arns=[VOLUME_ARN], svm_id=SVM_ID, validation_window_hours=1)
    kw.update(over)
    return ops.backup_create_restore_testing_selection(kw["plan_name"], kw["selection_name"], kw["role_arn"], kw["arns"], kw["svm_id"], validation_window_hours=kw["validation_window_hours"])[0]
def _arg(op: ops.Op, flag: str) -> Any:
    assert op.argv is not None
    return json.loads(op.argv[op.argv.index(flag) + 1])
def test_the_plan_names_one_vault_by_arn_snapshots_only_and_carries_the_measurement_tag() -> None:
    op = _plan_op()
    body, tags = _arg(op, "--restore-testing-plan"), _arg(op, "--tags")
    sel = body["RecoveryPointSelection"]
    assert sel == {"Algorithm": "LATEST_WITHIN_WINDOW", "IncludeVaults": [VAULT_ARN], "RecoveryPointTypes": ["SNAPSHOT"], "SelectionWindowDays": 1}
    assert body["StartWindowHours"] == 1 and body["RestoreTestingPlanName"] == "p5m3_20261201_r1"
    assert tags["MeasurementId"] == m3.MID and tags["Teardown"] == "required"
    ops.check_op_is_safe(op.as_plan(), m3.MID)
    ops.assert_real_plan([op.as_plan()])
@pytest.mark.parametrize("over", [
    {"vault_arn": "*"}, {"vault_arn": "arn:aws:backup:ap-northeast-1:123456789012:backup-vault:*"}, {"plan_name": "mine"}, {"plan_name": "p5m3_" + "x" * 50},
    {"plan_name": "p5m3_has-hyphen"}, {"start_window_hours": 0}, {"start_window_hours": 169}, {"selection_window_days": 0}, {"selection_window_days": 366},
])
def test_a_plan_outside_the_documented_ranges_or_the_name_prefix_is_not_built(over: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        _plan_op(**over)
def test_a_plan_without_the_measurement_tag_is_refused() -> None:
    bad = ops._aws("backup", "create-restore-testing-plan", "--restore-testing-plan", "{}", "--tags", json.dumps({"Project": "x"}))  # noqa: SLF001
    with pytest.raises(guards.GuardError):
        ops.check_op_is_safe(bad.as_plan(), m3.MID)
    other = _plan_op(measurement_id="p5-m3-20990101")
    with pytest.raises(guards.GuardError):
        ops.check_op_is_safe(other.as_plan(), m3.MID)
def test_the_selection_names_explicit_arns_the_svm_override_and_the_role() -> None:
    body = _arg(_sel_op(), "--restore-testing-selection")
    assert body["ProtectedResourceArns"] == [VOLUME_ARN] and "ProtectedResourceConditions" not in body
    overrides = body["RestoreMetadataOverrides"]
    assert list(overrides) == ["ontapConfiguration"] and json.loads(overrides["ontapConfiguration"]) == {"storageVirtualMachineId": SVM_ID}
    assert body["ProtectedResourceType"] == "FSx" and body["IamRoleArn"] == ROLE_ARN and body["ValidationWindowHours"] == 1
@pytest.mark.parametrize("over", [
    {"arns": ["*"]}, {"arns": []}, {"arns": [f"arn:aws:fsx:ap-northeast-1:{ACCOUNT}:volume/*"]}, {"arns": [f"arn:aws:fsx:ap-northeast-1:{ACCOUNT}:backup/backup-0123456789abcdef0"]},
    {"role_arn": "*"}, {"svm_id": "fsxsvm03"}, {"validation_window_hours": 169}, {"plan_name": "other"},
])
def test_a_selection_by_wildcard_or_tag_or_with_a_bad_override_is_not_built(over: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        _sel_op(**over)
def test_the_backup_job_carries_the_tag_and_names_the_volume_vault_and_role() -> None:
    (op,) = ops.backup_start_backup_job(VOLUME_ARN, "Default", ROLE_ARN, measurement_id=m3.MID)
    assert op.argv is not None and op.argv[1:3] == ("backup", "start-backup-job")
    assert _arg(op, "--recovery-point-tags")["MeasurementId"] == m3.MID
    ops.check_op_is_safe(op.as_plan(), m3.MID)
    bad = ops._aws("backup", "start-backup-job", "--backup-vault-name", "Default", "--resource-arn", VOLUME_ARN, "--iam-role-arn", ROLE_ARN)  # noqa: SLF001
    with pytest.raises(guards.GuardError):
        ops.check_op_is_safe(bad.as_plan(), m3.MID)
    with pytest.raises(ValueError):
        ops.backup_start_backup_job("arn:aws:s3:::bucket", "Default", ROLE_ARN, measurement_id=m3.MID)
def test_the_deletes_are_real_calls_and_the_selection_goes_before_its_plan() -> None:
    sel, plan = ops.backup_delete_restore_testing_selection("p5m3_x_r1", "p5m3_x_sel1")[0], ops.backup_delete_restore_testing_plan("p5m3_x_r1")[0]
    for op in (sel, plan):
        ops.assert_real_plan([op.as_plan()])
        ops.check_op_is_safe(op.as_plan(), m3.MID)
    assert teardown.KIND_ORDER.index("restore-testing-selection") < teardown.KIND_ORDER.index("restore-testing-plan")
    steps = teardown._step_ops({"kind": "restore-testing-selection", "name": "s1", "plan": "p1"})  # noqa: SLF001
    assert steps[0][1][0].argv[2] == "delete-restore-testing-selection" and "p1" in steps[0][1][0].argv
    steps = teardown._step_ops({"kind": "recovery-point", "name": "rp", "vault": "Default", "arn": "arn:aws:fsx:r:a:backup/backup-0123456789abcdef0"})  # noqa: SLF001
    assert steps[0][0] == "backup-delete" and steps[0][1][0].argv[2] == "delete-recovery-point"
def test_the_recovery_point_delete_matches_its_plan_after_binding() -> None:
    """The plan holds the symbol and the run the ARN; the gate maps the ARN back (M3's manifest stores the ARN as the uuid)."""
    arn = "arn:aws:fsx:r:a:backup/backup-0123456789abcdef0"
    entry = {"kind": "recovery-point", "name": "rp", "vault": "Default", "arn": arn, "uuid": arn, "entry_id": "e1"}
    planned = [o.as_plan() for _n, step in teardown._step_ops(entry) for o in step]  # noqa: SLF001
    real = [o.as_plan() for _n, step in teardown._real_steps(entry) for o in step]  # noqa: SLF001
    assert arn not in json.dumps(planned) and arn in json.dumps(real)
    gate = guards.PlanGate()
    gate.start(gate.register_dry_run(planned))
    for op in real:
        gate.authorize(op, {arn: teardown._symbol(entry)})  # noqa: SLF001
# -- schedule, timing, records --------------------------------------------------------------------------------------------------
def test_the_schedule_is_a_daily_cron_a_few_minutes_ahead() -> None:
    expr, at = m3.schedule_expression(datetime(2026, 12, 1, 3, 52, 40, tzinfo=UTC))
    assert at == datetime(2026, 12, 1, 4, 3, tzinfo=UTC) and expr == "cron(3 4 * * ? *)"
    expr, at = m3.schedule_expression(datetime(2026, 12, 1, 23, 55, tzinfo=UTC))
    assert at.date().isoformat() == "2026-12-02" and expr == "cron(6 0 * * ? *)"
def _job(**over: Any) -> dict[str, Any]:
    job = {"RestoreJobId": "job-1", "Status": "COMPLETED", "CreationDate": datetime(2026, 12, 1, 4, 20, 0, tzinfo=UTC), "CompletionDate": datetime(2026, 12, 1, 4, 41, 30, tzinfo=UTC),
           "CreatedResourceArn": VOLUME_ARN, "DeletionStatus": "SUCCESSFUL", "ExpectedCompletionTimeMinutes": 30, "PercentDone": "100.00%", "BackupSizeInBytes": 1073741824}
    job.update(over)
    return job
START = datetime(2026, 12, 1, 3, 52, tzinfo=UTC)
SCHEDULED = datetime(2026, 12, 1, 4, 3, tzinfo=UTC)
def test_the_job_time_and_the_start_wait_are_separate_values() -> None:
    t = m3.job_timings(_job(), plan_created=START, scheduled_at=SCHEDULED, deleted_seen=datetime(2026, 12, 1, 5, 45, tzinfo=UTC))
    assert t["restore_job_seconds"] == 1290.0 and t["start_wait_seconds"] == 1020.0 and t["delete_after_completion_seconds"] == 3810.0
    assert "s_restore_seconds" not in t, "the job time is not S_restore (no mount, no first read)"
    assert t["t_scheduled_at"] == "2026-12-01T04:03:00Z"
def test_a_job_that_started_before_the_schedule_has_no_negative_wait() -> None:
    t = m3.job_timings(_job(CreationDate=datetime(2026, 12, 1, 4, 2, tzinfo=UTC)), plan_created=START, scheduled_at=SCHEDULED, deleted_seen=None)
    assert t["start_wait_seconds"] == 0.0 and "t_auto_deleted_seen_at" not in t
def test_the_override_is_observed_from_the_svm_of_the_restored_volume() -> None:
    assert m3.override_observed({"OntapConfiguration": {"StorageVirtualMachineId": SVM_ID}}, SVM_ID) is True
    assert m3.override_observed({"OntapConfiguration": {"StorageVirtualMachineId": "svm-0aaaaaaaaaaaaaaaa"}}, SVM_ID) is False
    assert m3.override_observed(None, SVM_ID) is None
def _record(**over: Any) -> dict[str, Any]:
    timings = m3.job_timings(_job(), plan_created=START, scheduled_at=SCHEDULED, deleted_seen=datetime(2026, 12, 1, 5, 45, tzinfo=UTC))
    kw: dict[str, Any] = dict(variant=m3.VARIANT_RT, rep=1, of=4, order=2, started_at="2026-12-01T03:52:00Z", ended_at="2026-12-01T05:45:00Z", timings=timings,
                              checks=[{"name": "restore_job_completed", "ok": True}], result="ok", error=None, env=valid_record()["environment"], plan_id="b" * 64, caveats=["c"],
                              resources=[{"kind": "restore-testing-plan", "ref": "p5m3_20261201_r1"}], cost_usd=1.82)  # fmt: skip
    kw.update(over)
    return m3.build_record(**kw)
def test_a_restore_testing_record_is_schema_valid_with_its_own_group_and_the_aws_backup_route() -> None:
    rec = _record()
    validate_record(rec)
    assert rec["measurement"] == "M3" and rec["variant"] == "restore-testing" and rec["config"]["route"] == "aws-backup"
    assert rec["variance"]["group"] == "m3-restore-testing-1gib-large-file-aws-backup"
def test_the_backup_job_record_has_its_own_group() -> None:
    rec = _record(variant=m3.VARIANT_BACKUP, timings={"backup_create_seconds": 120.0, "timings_error_ms": 1000.0}, ended_at="2026-12-01T03:55:00Z", run_id="p5-m3-00000000-backup-create-1gib-large-file-g1-r01")
    validate_record(rec)
    assert rec["variance"]["group"] == "m3-backup-create-1gib-large-file-aws-backup"
def test_a_job_time_longer_than_the_run_is_refused() -> None:
    with pytest.raises(RecordError):
        validate_record(_record(ended_at="2026-12-01T04:00:00Z"))
def test_the_summary_uses_the_job_time_as_the_primary_metric_of_a_restore_testing_group() -> None:
    recs = [_record(rep=i) for i in (1, 2)]
    agg = summarize.build_aggregate(recs, "0" * 64)
    (group,) = agg["groups"].values()
    assert group["metric"] == "restore_job_seconds" and group["n_ok"] == 2
# -- cost ----------------------------------------------------------------------------------------------------------------------------
def test_four_tests_cost_the_fixed_fee_four_times_and_stay_under_the_ceiling_of_one_measurement() -> None:
    assert m3.RESTORE_TEST_FEE_USD == 1.80
    assert 4 * 1.80 < m3.total_estimate_usd() < guards.PER_RUN_COST_LIMIT_USD
# -- a driver without AWS --------------------------------------------------------------------------------------------------------------------
class _Manifest:
    def live(self) -> list[dict[str, Any]]:
        return []
    def created(self) -> list[dict[str, Any]]:
        return []
class DryStub(m3.M3):
    """M3 for a dry-run: no session, no files."""
    def __init__(self, stages: list[str]) -> None:  # noqa: D107 - test double
        self.dry = True
        self.state: dict[str, Any] = {"nfs_dns": "nfs.example", "ami": "ami-0123456789abcdef0", "account_id": ACCOUNT}
        self.plan: list[dict[str, Any]] = []
        self.stages = stages
        self.role_arn = ROLE_ARN
        self.client_up = True
        self.manifest = _Manifest()  # type: ignore[assignment]
        self.baseline = {"fsxsvm03_users": {"svm_id": SVM_ID}}
        self.order = 0
    def save_state(self) -> None:
        raise AssertionError("a dry-run writes no state")
    def base_block(self) -> None:
        return None
def _labels(stub: DryStub) -> list[str]:
    return [x["label"] for x in stub.plan]
def _full_plan() -> DryStub:
    stub = DryStub(["source", "rt", "final"])
    stub.sequence()
    return stub
def test_the_dry_run_orders_backup_then_four_plans_each_deleted_selection_first_then_the_source() -> None:
    labels = _labels(_full_plan())
    assert labels.index("g1-v1-start-backup-job") < labels.index("g1-rt1-create-plan")
    for i in range(1, 5):
        seq = [labels.index(f"g1-rt{i}-{x}") for x in ("create-plan", "create-selection", "delete-selection", "delete-plan")]
        assert seq == sorted(seq), i
        if i < 4:
            assert seq[-1] < labels.index(f"g1-rt{i + 1}-create-plan"), "one plan at a time; the schedule is gone before the next plan"
    assert labels.index("g1-rt4-delete-plan") < labels.index("g1-final-delete-volume")
    assert [lbl for lbl in labels if "backup-job" in lbl] == ["g1-v1-start-backup-job"]
    assert any(lbl.endswith("after-backup-stop-client") for lbl in labels), "the client is stopped while the restore tests wait"
def test_the_dry_run_names_explicit_arns_never_a_wildcard_and_tags_every_create() -> None:
    plan = _full_plan().plan
    for x in plan:
        if x["kind"] != "aws-cli":
            continue
        text = " ".join(x["argv"])
        if x["argv"][2] == "create-restore-testing-selection":
            body = json.loads(x["argv"][x["argv"].index("--restore-testing-selection") + 1])
            assert body["ProtectedResourceArns"] == ["<arn-of:p5m_m3_g1_v1>"] and json.loads(body["RestoreMetadataOverrides"]["ontapConfiguration"]) == {"storageVirtualMachineId": SVM_ID}
            assert "ProtectedResourceConditions" not in body and "*" not in text
        if x["argv"][2] in {"create-restore-testing-plan", "start-backup-job", "create-volume"}:
            assert "MeasurementId" in text
        if x["argv"][2] == "create-restore-testing-plan":
            assert VAULT_ARN in text and "<cron:p5m3_" in text
def test_the_dry_run_deletes_the_source_with_skip_final_backup_and_purges_only_its_own_queue_entry() -> None:
    plan = _full_plan().plan
    deletes = [x for x in plan if x["label"].endswith("delete-volume")]
    assert len(deletes) == 1 and "SkipFinalBackup=true" in " ".join(deletes[0]["argv"])
    purges = [x for x in plan if x["label"].endswith("purge-queue")]
    assert [p["body"]["volume"].startswith("p5m_m3_g1_") for p in purges] == [True]
def test_the_volume_is_tagged_with_the_m3_id_and_gets_the_m3_export_policy_not_m2s() -> None:
    plan = _full_plan().plan
    create = next(x for x in plan if x["kind"] == "aws-cli" and x["argv"][2] == "create-volume")
    assert m3.MID in " ".join(create["argv"]) and "p5-m2-" not in " ".join(create["argv"])
    patch = next(x for x in plan if x["label"].endswith("up-volume-settings"))
    assert patch["body"]["nas"]["export_policy"]["name"] == "p5m_m3_policy"
def test_the_plan_is_the_same_on_a_second_dry_run_and_each_stage_lists_only_its_own_steps() -> None:
    a, b = _full_plan(), _full_plan()
    assert guards.plan_id(a.plan_ops()) == guards.plan_id(b.plan_ops()) and len(a.plan) > 20
    rt_only = DryStub(["rt"])
    rt_only.sequence()
    assert all("-rt" in x["label"] for x in rt_only.plan) and len(rt_only.plan) == 4 * 4
def test_unknown_stage_is_refused_and_the_default_leaves_out_the_stack_creation() -> None:
    assert m3.parse_stages("source, rt") == ["source", "rt"]
    with pytest.raises(ValueError):
        m3.parse_stages("everything")
def test_main_refuses_to_run_without_an_m3_id(capsys: pytest.CaptureFixture[str]) -> None:
    if m3.MID != m3.PLACEHOLDER_MID:
        pytest.skip("P5_M3_MID is set in this environment")
    assert m3.main(["status"]) == 2 and "P5_M3_MID" in capsys.readouterr().err
# -- existence and the restored-volume path ----------------------------------------------------------------------------------------------------
class _NotFound(Exception):
    pass
_NotFound.__name__ = "ResourceNotFoundException"
class _Backup:
    def __init__(self, status: str | None = None, missing: bool = False) -> None:
        self.status, self.missing = status, missing
    def _go(self) -> dict[str, Any]:
        if self.missing:
            raise _NotFound("gone")
        return {"Status": self.status, "RestoreTestingPlan": {"RestoreTestingPlanName": "p"}}
    def get_restore_testing_plan(self, **k: Any) -> dict[str, Any]:
        return self._go()
    def get_restore_testing_selection(self, **k: Any) -> dict[str, Any]:
        return self._go()
    def describe_recovery_point(self, **k: Any) -> dict[str, Any]:
        return self._go()
class ExistsStub(m3.M3):
    def __init__(self, backup: _Backup) -> None:  # noqa: D107 - test double
        self._backup = backup
    def backup(self) -> Any:
        return self._backup
@pytest.mark.parametrize(("entry", "status", "missing", "expected"), [
    ({"kind": "restore-testing-plan", "name": "p"}, None, False, True), ({"kind": "restore-testing-plan", "name": "p"}, None, True, False),
    ({"kind": "restore-testing-selection", "name": "s", "plan": "p"}, None, False, True), ({"kind": "restore-testing-selection", "name": "s", "plan": "p"}, None, True, False),
    ({"kind": "recovery-point", "name": "rp", "vault": "Default", "arn": "a"}, "COMPLETED", False, True),
    ({"kind": "recovery-point", "name": "rp", "vault": "Default", "arn": "a"}, "DELETING", False, True),
    ({"kind": "recovery-point", "name": "rp", "vault": "Default", "arn": "a"}, "EXPIRED", False, False),
    ({"kind": "recovery-point", "name": "rp", "vault": "Default", "arn": "a"}, None, True, False),
])
def test_a_plan_selection_or_recovery_point_is_gone_on_not_found_and_a_deleted_recovery_point_is_gone_while_it_is_listed_as_expired(entry, status, missing, expected) -> None:
    assert ExistsStub(_Backup(status, missing)).exists(entry) is expected
class _Created:
    def __init__(self, created: list[dict[str, Any]]) -> None:
        self._created = created
    def created(self) -> list[dict[str, Any]]:
        return self._created
def test_a_planned_plan_is_abandoned_when_a_later_entry_of_that_name_was_created_and_resolved_by_name_otherwise() -> None:
    planned = {"entry_id": "e6", "kind": "restore-testing-plan", "name": "p"}
    stub = ExistsStub(_Backup())
    stub.manifest = _Created([{"entry_id": "e9", "kind": "restore-testing-plan", "name": "p", "state": "created"}])
    assert stub.find_planned(planned) is None
    stub._backup = _Backup()
    stub._backup._go = lambda: {"RestoreTestingPlan": {"RestoreTestingPlanArn": "arn:p"}}  # type: ignore[method-assign]
    stub.manifest = _Created([])
    assert stub.find_planned(planned) == {"uuid": "arn:p"}
    stub._backup = _Backup(missing=True)
    assert stub.find_planned(planned) is None
    assert stub.find_planned({"entry_id": "e7", "kind": "restore-testing-selection", "name": "s", "plan": "p"}) is None
class RecordStub(m3.M3):
    """finish_rt with the writing and the state replaced."""
    def __init__(self) -> None:  # noqa: D107 - test double
        self.state: dict[str, Any] = {"recovery_point": {"id": "backup-0123456789abcdef0"}}
        self.baseline = {"fsxsvm03_users": {"svm_id": SVM_ID}}
        self.order = 2
        self.last_load: dict[str, float] = {}
        self.records: list[dict[str, Any]] = []
    def env2(self, s: Any, load: Any, clock: Any, vol: Any = None) -> dict[str, Any]:
        return valid_record()["environment"]
    def version_caveats(self, env: Any) -> list[str]:
        return []
    def queue_note(self) -> list[str]:
        return []
    def write_and_charge(self, rec: dict[str, Any]) -> None:
        validate_record(rec)
        self.records.append(rec)
    def save_state(self) -> None:
        pass
def _finish(stub: RecordStub, *, job: dict[str, Any] | None, volume: dict[str, Any] | None = None, deleted: datetime | None = None, adopted: bool = False, error: dict[str, str] | None = None) -> dict[str, Any]:
    stub.finish_rt(1, START, SCHEDULED, job, volume, deleted, adopted, error, {}, "p5m3_20261201_r1")
    return stub.records[-1]
def test_a_completed_job_is_an_ok_record_with_the_job_time_the_override_and_the_deletion_in_the_config(monkeypatch) -> None:
    monkeypatch.setattr(m3, "utc_now", lambda: datetime(2026, 12, 1, 5, 46, tzinfo=UTC))
    vol = {"Name": "awsbackup_restore_test_ab12", "OntapConfiguration": {"StorageVirtualMachineId": SVM_ID}}
    rec = _finish(RecordStub(), job=_job(), volume=vol, deleted=datetime(2026, 12, 1, 5, 45, tzinfo=UTC))
    assert rec["result"] == "ok" and rec["timings"]["restore_job_seconds"] == 1290.0
    cfg = rec["config"]
    assert cfg["override_storage_virtual_machine_id"] == "applied" and cfg["auto_deleted_by_aws_backup"] is True and cfg["restored_volume_name_prefix_ok"] is True
    assert cfg["expected_completion_minutes"] == 30 and cfg["recovery_point_id"] == "backup-0123456789abcdef0"
    assert not any("arn:" in str(v) for v in cfg.values()), "no ARN (and so no account id) in the record"
    assert any("not S_restore" in c for c in rec["caveats"]) and [c["name"] for c in rec["checks"]] == ["restore_job_completed"]
def test_a_restored_volume_the_script_had_to_delete_is_still_an_ok_job_but_says_so(monkeypatch) -> None:
    monkeypatch.setattr(m3, "utc_now", lambda: datetime(2026, 12, 1, 5, 46, tzinfo=UTC))
    rec = _finish(RecordStub(), job=_job(), volume=None, deleted=None, adopted=True)
    assert rec["result"] == "ok" and rec["config"]["auto_deleted_by_aws_backup"] is False and rec["config"]["override_storage_virtual_machine_id"] == "not-observed"
    assert any("outlived the validation window" in c for c in rec["caveats"])
def test_a_failed_job_is_an_error_record_without_timings_and_with_the_aws_message(monkeypatch) -> None:
    monkeypatch.setattr(m3, "utc_now", lambda: datetime(2026, 12, 1, 5, 0, tzinfo=UTC))
    failed = _job(Status="FAILED", StatusMessage="not authorized")
    rec = _finish(RecordStub(), job=failed, error={"code": "restore-job-failed", "source": "aws", "message": "not authorized"})
    assert rec["result"] == "error" and rec["timings"] == {} and rec["error"]["source"] == "aws" and rec["config"]["job_status"] == "FAILED"
def test_a_run_without_a_job_is_an_error_record(monkeypatch) -> None:
    monkeypatch.setattr(m3, "utc_now", lambda: datetime(2026, 12, 1, 5, 0, tzinfo=UTC))
    rec = _finish(RecordStub(), job=None, error={"code": "no-job", "source": "script", "message": "none"})
    assert rec["result"] == "error" and rec["timings"] == {} and rec["estimated_cost_usd"] == 0.0 and rec["config"]["restore_job_id"] is None
def test_two_failures_in_a_group_stop_the_run(monkeypatch) -> None:
    monkeypatch.setattr(m3, "utc_now", lambda: datetime(2026, 12, 1, 5, 0, tzinfo=UTC))
    stub = RecordStub()
    err = {"code": "no-job", "source": "script", "message": "none"}
    _finish(stub, job=None, error=err)
    with pytest.raises(SystemExit, match="Error Budget"):
        _finish(stub, job=None, error=err)
# -- the driver role: extra IAM of M3 ------------------------------------------------------------------------------------------------------------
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
def _res(stmt: dict) -> str:
    return json.dumps(stmt["Resource"])
def check_m3_statements(stmts: list[dict]) -> None:
    """The rules the M3 grant must keep; used on the real template and on broadened copies (which must fail)."""
    for s in stmts:
        assert s["Effect"] == "Allow"
        for a in _acts(s):
            assert a != "*" and not a.endswith(":*"), a
            assert not a.startswith(("kms:", "secretsmanager:", "ec2:", "ssm:", "s3:", "fsx:", "cloudformation:", "sts:")), a
            if a.startswith("iam:"):
                assert a in {"iam:PassRole", "iam:CreateServiceLinkedRole"}, a
        if s["Resource"] == "*":
            assert all(a.split(":", 1)[1].startswith(("Describe", "Get", "List")) for a in _acts(s)), s
            continue
        if "iam:PassRole" in _acts(s):
            assert _acts(s) == ["iam:PassRole"] and s["Resource"] == {"GetAtt": "RestoreRole.Arn"}
            assert s["Condition"]["StringEquals"]["iam:PassedToService"] == ["backup.amazonaws.com", "restore-testing.backup.amazonaws.com"]
        elif "iam:CreateServiceLinkedRole" in _acts(s):
            assert _acts(s) == ["iam:CreateServiceLinkedRole"] and "AWSServiceRoleForBackupRestoreTesting" in _res(s) and "*" not in _res(s)
            assert s["Condition"]["StringEquals"]["iam:AWSServiceName"] == "restore-testing.backup.amazonaws.com"
        elif "backup:StartBackupJob" in _acts(s):
            assert _acts(s) == ["backup:StartBackupJob"] and _res(s).endswith(":backup-vault:Default\"}") and "*" not in _res(s)
        elif _acts(s) in (["backup:CreateRestoreTestingPlan"], ["backup:TagResource"]):
            assert "restore-testing-plan:p5m3_*" in _res(s)
            assert s["Condition"]["StringEquals"]["aws:RequestTag/MeasurementId"] == STACK_MIDS
        elif set(_acts(s)) <= {"backup:GetRestoreTestingPlan", "backup:GetRestoreTestingSelection", "backup:ListRestoreTestingSelections"}:
            # reads by name only: with a tag condition a read of a deleted plan is AccessDenied instead of not-found
            assert "restore-testing-plan:p5m3_*" in _res(s) and "Condition" not in s, s
        else:  # plan management and recovery point deletion: the resource tag, on a bounded resource
            assert "restore-testing-plan:p5m3_*" in _res(s) or ":backup/*" in _res(s), s
            assert s["Condition"]["StringEquals"]["aws:ResourceTag/MeasurementId"] == STACK_MIDS
def _m3_statements(template: dict) -> list[dict]:
    return template["Resources"]["DriverRestoreTestingManagedPolicy"]["Properties"]["PolicyDocument"]["Statement"]
def test_the_m3_grant_is_off_by_default_and_exists_only_with_the_parameter(template: dict) -> None:
    assert template["Parameters"]["EnableRestoreTesting"]["Default"] == "false" and template["Parameters"]["EnableRestoreTesting"]["AllowedValues"] == ["true", "false"]
    for name in ("RestoreRole", "DriverRestoreTestingManagedPolicy"):
        assert template["Resources"][name]["Condition"] == "RestoreTestingEnabled"
    assert template["Outputs"]["RestoreRoleArn"]["Condition"] == "RestoreTestingEnabled"
    base = json.dumps(template["Resources"]["DriverRole"])
    assert "backup:" not in base and "RestoreRole" not in base, "the M2 role itself is unchanged"
def test_the_m3_grant_keeps_every_rule(template: dict) -> None:
    check_m3_statements(_m3_statements(template))
def test_the_m3_grant_is_exactly_these_actions(template: dict) -> None:
    granted = sorted(a for s in _m3_statements(template) for a in _acts(s))
    assert granted == sorted([
        "backup:DescribeBackupJob", "backup:DescribeProtectedResource", "backup:DescribeRecoveryPoint", "backup:DescribeRestoreJob", "backup:GetRestoreJobMetadata",
        "backup:GetRestoreTestingInferredMetadata", "backup:ListBackupJobs", "backup:ListProtectedResources", "backup:ListRecoveryPointsByBackupVault",
        "backup:ListRecoveryPointsByResource", "backup:ListRestoreJobs", "backup:ListRestoreJobsByProtectedResource", "backup:ListRestoreTestingPlans",
        "config:DescribeConfigurationRecorders", "config:DescribeConfigurationRecorderStatus", "backup:StartBackupJob", "iam:PassRole", "backup:CreateRestoreTestingPlan", "backup:TagResource",
        "backup:CreateRestoreTestingSelection", "backup:DeleteRestoreTestingSelection", "backup:DeleteRestoreTestingPlan", "backup:GetRestoreTestingPlan",
        "backup:GetRestoreTestingSelection", "backup:ListRestoreTestingSelections", "backup:DeleteRecoveryPoint", "iam:CreateServiceLinkedRole",
        "backup:UpdateRestoreTestingPlan", "backup:UpdateRestoreTestingSelection",
    ])


def _camel(name: str) -> str:
    return "".join(w.capitalize() for w in name.replace("-", "_").split("_"))


def test_every_aws_backup_action_the_code_calls_is_granted(template: dict) -> None:
    """Greps the boto3 calls (``bk.x`` / ``backup().x``) and the CLI operations (``_aws("backup", "x")``) of the M3 code; each must be in the policy."""
    import re

    root = Path(__file__).resolve().parent.parent / "benchmarks" / "recovery"
    called: set[str] = set()
    for f in ("m3_restore_testing.py", "ops.py"):
        text = (root / f).read_text(encoding="utf-8")
        called |= {_camel(m) for m in re.findall(r"\b(?:bk|backup\(\))\.([a-z_]+)\(", text)}
        called |= {_camel(m) for m in re.findall(r'_aws\("backup", "([a-z-]+)"', text)}
    assert {"GetRestoreTestingPlan", "StartBackupJob", "CreateRestoreTestingPlan", "ListRestoreJobs"} <= called, called  # the grep found the code
    granted = {a.split(":", 1)[1] for s in _m3_statements(template) for a in _acts(s) if a.startswith("backup:")}
    assert called - granted == set(), f"called but not granted: {sorted(called - granted)}"
@pytest.mark.parametrize("mutation", [
    "plan-resource-star", "plan-no-request-tag", "manage-no-resource-tag", "passrole-star", "passrole-no-service", "start-backup-any-vault", "sl-role-star",
    "delete-recovery-point-star", "extra-wildcard-action", "write-on-star", "add-fsx", "add-iam-createrole",
])
def test_a_broader_grant_fails_the_checks(template: dict, mutation: str) -> None:
    stmts = copy.deepcopy(_m3_statements(template))
    by_sid = {s["Sid"]: s for s in stmts}
    if mutation == "plan-resource-star":
        by_sid["CreateOnlyTaggedP5m3Plans"]["Resource"] = "*"
    elif mutation == "plan-no-request-tag":
        del by_sid["CreateOnlyTaggedP5m3Plans"]["Condition"]
    elif mutation == "manage-no-resource-tag":
        del by_sid["ManageOnlyTaggedP5m3Plans"]["Condition"]
    elif mutation == "passrole-star":
        by_sid["PassTheRestoreRoleToAwsBackupOnly"]["Resource"] = "*"
    elif mutation == "passrole-no-service":
        del by_sid["PassTheRestoreRoleToAwsBackupOnly"]["Condition"]
    elif mutation == "start-backup-any-vault":
        by_sid["StartBackupJobInTheDefaultVaultOnly"]["Resource"] = {"Sub": "arn:${AWS::Partition}:backup:${AWS::Region}:${AWS::AccountId}:backup-vault:*"}
    elif mutation == "sl-role-star":
        by_sid["CreateTheRestoreTestingServiceLinkedRoleOnly"]["Resource"] = {"Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/*"}
    elif mutation == "delete-recovery-point-star":
        by_sid["DeleteOnlyTaggedFsxRecoveryPoints"]["Condition"] = {"StringEquals": {"aws:ResourceTag/Teardown": "required"}}
    elif mutation == "extra-wildcard-action":
        by_sid["ManageOnlyTaggedP5m3Plans"]["Action"] = [*_acts(by_sid["ManageOnlyTaggedP5m3Plans"]), "backup:*"]
    elif mutation == "write-on-star":
        by_sid["ReadAwsBackupAndConfig"]["Action"] = [*_acts(by_sid["ReadAwsBackupAndConfig"]), "backup:DeleteBackupVault"]
    elif mutation == "add-fsx":
        stmts.append({"Sid": "X", "Effect": "Allow", "Action": "fsx:DeleteBackup", "Resource": "arn:aws:fsx:*:*:backup/*"})
    else:
        stmts.append({"Sid": "X", "Effect": "Allow", "Action": "iam:CreateRole", "Resource": "*"})
    with pytest.raises((AssertionError, KeyError)):  # a missing condition is a KeyError, a wrong one an AssertionError
        check_m3_statements(stmts)
def test_the_restore_role_is_assumed_by_aws_backup_only_carries_the_two_managed_policies_and_is_tagged(template: dict) -> None:
    props = template["Resources"]["RestoreRole"]["Properties"]
    (stmt,) = props["AssumeRolePolicyDocument"]["Statement"]
    assert stmt["Effect"] == "Allow" and stmt["Principal"] == {"Service": "backup.amazonaws.com"} and stmt["Action"] == "sts:AssumeRole"
    managed = json.dumps(props["ManagedPolicyArns"])
    assert managed.count("AWSBackupServiceRolePolicyFor") == 2 and "PolicyForBackup" in managed and "PolicyForRestores" in managed and "Policies" not in props
    tags = {t["Key"] for t in props["Tags"]}
    assert {"Project", "Layer", "Component", "MeasurementId", "Teardown"} <= tags
# -- the schema and the evidence tier of a restore test without a content check -----------------------------------------------------------------------
def test_an_ok_restore_testing_record_needs_no_full_check_but_an_ok_restore_still_does() -> None:
    validate_record(_record())  # the restored volume belongs to AWS Backup and is not mounted, so there is no full_sha256_manifest
    restore = valid_record(checks=[{"name": "quick_check", "ok": True}])
    with pytest.raises(RecordError):
        validate_record(restore)
    backup_restore = valid_record(variant="backup-restore", checks=[{"name": "restore_job_completed", "ok": True}])
    with pytest.raises(RecordError):
        validate_record(backup_restore)
def test_a_restore_testing_group_without_a_content_check_stays_at_the_hypothesis_tier() -> None:
    agg = summarize.build_aggregate([_record(rep=i) for i in (1, 2, 3, 4)], "0" * 64)
    (group,) = agg["groups"].values()
    assert group["n_ok"] == 4 and group["evidence_tier"] == "hypothesis"
# -- delivery: the extra environment lines of the driver instance ----------------------------------------------------------------------------------
def test_extra_env_accepts_only_p5_names_with_plain_values() -> None:
    from benchmarks.recovery import driver_ctl
    ok = ["P5_M3_MID=p5-m3-20261201", f"P5_M3_ROLE_ARN={ROLE_ARN}"]
    assert driver_ctl.extra_env(ok) == ok
    for bad in ("PATH=/tmp", "P5_X=a b", "P5_X=$(id)", "P5_X=a;b", "P5_X=", "P5_x=1", "P5_X=`id`", "P5_X='q'"):
        with pytest.raises(SystemExit):
            driver_ctl.extra_env([bad])
def test_the_instance_script_checks_the_extra_env_again_and_writes_it_into_the_env_file() -> None:
    import re
    import subprocess
    script = (Path(__file__).resolve().parent.parent / "scripts" / "recovery" / "driver-instance.sh").read_text()
    assert subprocess.run(["bash", "-n", "-c", script], check=False).returncode == 0  # noqa: S603, S607
    assert "shift 4" in script and re.search(r"\^P5_\[A-Z0-9_\]\+=\[A-Za-z0-9_:/\.,\+=@-\]\+\$", script)
    assert script.index("bad extra env") < script.index('} > "$ENVF"') and 'for kv in "$@"; do echo "$kv"; done' in script
# -- waiting for the job and for the auto-deletion (run-time paths, with a fake AWS Backup) ---------------------------------------------------------
class _Seq:
    """list-restore-jobs / describe-restore-job answers in order; the last answer repeats."""
    def __init__(self, listed: list[list[dict[str, Any]]], described: list[dict[str, Any]]) -> None:
        self.listed, self.described, self.calls = listed, described, 0
    def list_restore_jobs(self, **k: Any) -> dict[str, Any]:
        self.calls += 1
        return {"RestoreJobs": self.listed[min(self.calls - 1, len(self.listed) - 1)]}
    def describe_restore_job(self, **k: Any) -> dict[str, Any]:
        return self.described[min(self.calls - 1, len(self.described) - 1)]
class WaitStub(m3.M3):
    def __init__(self, backup: Any) -> None:  # noqa: D107 - test double
        self._backup = backup
        self.activity = ""
    def backup(self) -> Any:
        return self._backup
@pytest.fixture
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(m3.time, "sleep", lambda s: None)
    monkeypatch.setattr(m3, "read_with_backoff", lambda call, what: call())
def test_the_wait_returns_the_job_when_it_has_ended_and_no_error_for_a_completed_one(no_sleep) -> None:
    running = _job(Status="RUNNING", CompletionDate=None)
    stub = WaitStub(_Seq([[], [{"RestoreJobId": "job-1"}]], [running, _job()]))
    job, error = stub.wait_restore_job("arn:plan", SCHEDULED)
    assert job is not None and job["Status"] == "COMPLETED" and error is None
def test_a_failed_job_comes_back_with_the_aws_message(no_sleep) -> None:
    stub = WaitStub(_Seq([[{"RestoreJobId": "job-1"}]], [_job(Status="FAILED", StatusMessage="Access denied to KMS key")]))
    job, error = stub.wait_restore_job("arn:plan", SCHEDULED)
    assert job is not None and error == {"code": "restore-job-failed", "source": "aws", "message": "Access denied to KMS key"}
def test_no_job_within_the_start_window_is_an_error_not_an_endless_wait(no_sleep, monkeypatch) -> None:
    clock = iter(range(0, 10**7, m3.JOB_APPEAR_LIMIT_SECONDS // 3))
    monkeypatch.setattr(m3.time, "monotonic", lambda: float(next(clock)))
    job, error = WaitStub(_Seq([[]], [{}])).wait_restore_job("arn:plan", SCHEDULED)
    assert job is None and error is not None and error["code"] == "no-job"
def test_two_jobs_for_one_plan_stop_the_run(no_sleep) -> None:
    with pytest.raises(SystemExit, match="2 restore jobs"):
        WaitStub(_Seq([[{"RestoreJobId": "a"}, {"RestoreJobId": "b"}]], [{}])).wait_restore_job("arn:plan", SCHEDULED)
class _Fsx:
    def __init__(self, answers: list[Any]) -> None:
        self.answers = answers
    def describe_volumes(self, **k: Any) -> dict[str, Any]:
        a = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(a, Exception):
            raise a
        return {"Volumes": a}
class _VolumeNotFound(Exception):
    pass
_VolumeNotFound.__name__ = "VolumeNotFound"
class DeleteStub(WaitStub):
    def __init__(self, backup: Any, fsx: Any) -> None:  # noqa: D107 - test double
        super().__init__(backup)
        self._fsx = fsx
        self.adopted: list[Any] = []
    def fsx(self) -> Any:
        return self._fsx
    def adopt_and_delete(self, i: int, volume: Any) -> None:
        self.adopted.append(volume)
def test_the_auto_deletion_is_seen_when_the_volume_is_gone_and_the_job_says_successful(no_sleep) -> None:
    stub = DeleteStub(_Seq([[]], [_job(DeletionStatus="DELETING"), _job(DeletionStatus="SUCCESSFUL")]), _Fsx([[{"Lifecycle": "CREATED"}], _VolumeNotFound("gone")]))
    seen, adopted = stub.wait_auto_delete(1, _job(), None)
    assert seen is not None and adopted is False and not stub.adopted
def test_a_failed_deletion_status_hands_the_volume_to_the_adoption_path(no_sleep) -> None:
    vol = {"Name": "awsbackup_restore_test_ab12", "VolumeId": "fsvol-0123456789abcdef0"}
    stub = DeleteStub(_Seq([[]], [_job(DeletionStatus="FAILED")]), _Fsx([[{"Lifecycle": "CREATED"}]]))
    seen, adopted = stub.wait_auto_delete(1, _job(), vol)
    assert seen is None and adopted is True and stub.adopted == [vol]
def test_a_volume_that_outlives_the_window_is_adopted_after_the_limit(no_sleep, monkeypatch) -> None:
    clock = iter(range(0, 10**7, m3.DELETE_LIMIT_SECONDS // 2))
    monkeypatch.setattr(m3.time, "monotonic", lambda: float(next(clock)))
    stub = DeleteStub(_Seq([[]], [_job(DeletionStatus="DELETING")]), _Fsx([[{"Lifecycle": "CREATED"}]]))
    seen, adopted = stub.wait_auto_delete(1, _job(), {"Name": "awsbackup_restore_test_x", "VolumeId": "fsvol-0123456789abcdef0"})
    assert seen is None and adopted is True
def test_an_unreadable_volume_that_never_went_away_stops_instead_of_guessing() -> None:
    with pytest.raises(SystemExit, match="cannot be read"):
        m3.M3.adopt_and_delete(object.__new__(m3.M3), 1, None)  # type: ignore[arg-type]
def _adopter(tmp_path: Path) -> m3.M3:
    stub = object.__new__(m3.M3)
    stub.manifest = teardown.Manifest(tmp_path / "m.jsonl", m3.MID)
    stub.results = []
    stub.client = None  # type: ignore[assignment]
    return stub
def test_adoption_refuses_a_restored_volume_without_the_restore_test_tag(tmp_path: Path) -> None:
    vol = {"Name": "awsbackup_restore_test_x", "VolumeId": "fsvol-0123456789abcdef0", "Tags": []}
    with pytest.raises(guards.GuardError, match="tag"):
        _adopter(tmp_path).adopt_and_delete(1, vol)
    with pytest.raises(guards.GuardError, match="restore-test"):
        _adopter(tmp_path).adopt_and_delete(1, {**vol, "Name": "p5m_other", "Tags": [{"Key": "awsbackup-restore-test", "Value": ""}]})
def test_an_adopted_restored_volume_is_deleted_with_skip_final_backup_and_recorded_in_the_manifest(tmp_path: Path, monkeypatch) -> None:
    stub = _adopter(tmp_path)
    ran: list[dict[str, Any]] = []
    monkeypatch.setattr(m3.ops, "execute", lambda op, **k: ran.append(op) or "{}")
    monkeypatch.setattr(stub, "wait_volume_gone", lambda vid: None, raising=False)
    monkeypatch.setattr(stub, "save_results", lambda: None, raising=False)
    vol = {"Name": "awsbackup_restore_test_x", "VolumeId": "fsvol-0123456789abcdef0", "Tags": [{"Key": "awsbackup-restore-test", "Value": "true"}]}
    stub.adopt_and_delete(1, vol)
    assert len(ran) == 1 and "SkipFinalBackup=true" in " ".join(ran[0]["argv"]) and "fsvol-0123456789abcdef0" in ran[0]["argv"]
    (entry,) = stub.manifest.entries()
    assert entry["kind"] == "fsx-volume" and entry["state"] == "created" and entry["deleted_at"] and entry["restore_test"] is True
# -- a failed create-plan or create-selection does not shift the dry-run plan --------------------------------------------------------------------
class _PlansOnly:
    def list_restore_testing_plans(self) -> dict[str, Any]:
        return {"RestoreTestingPlans": []}
class _FailManifest:
    def confirm(self, entry: str, **k: Any) -> None:
        pass
    def plan(self, *a: Any, **k: Any) -> str:
        return "entry"
    def abandon(self, entry: str) -> None:
        pass
    def record_delete(self, entry: str) -> None:
        pass
    def record_done(self, entry: str) -> None:
        pass
class FailStub(m3.M3):
    """_rt with the AWS side replaced: ``fail_label`` is refused by AWS; every step goes through the real plan gate."""
    def __init__(self, fail_label: str) -> None:  # noqa: D107 - test double
        self.fail_label, self.dry, self.order, self.state = fail_label, False, 2, {}
        self.baseline = {"fsxsvm03_users": {"svm_id": SVM_ID}}
        self.state["account_id"], self.role_arn, self.last_load = ACCOUNT, ROLE_ARN, {}
        self.manifest, self.gate, self.errors, self.steps = _FailManifest(), guards.PlanGate(), [], []
    def save_state(self) -> None:
        pass
    def backup(self) -> Any:
        return _PlansOnly()
    def wait_quiet(self) -> dict[str, float]:
        return {}
    def clocks(self) -> dict[str, float]:
        return {}
    def bind(self, symbol: str, real: str) -> None:
        pass
    def exists(self, entry: Any) -> bool:
        return False
    def rt_error(self, i: int, started: Any, error: dict[str, str], clock: Any, at: Any, job: Any) -> None:
        self.errors.append(error["code"])
    def step(self, label: str, op: ops.Op, *, route: str | None = None, guard: Any = None) -> dict[str, Any]:
        if self.dry:
            self.plan.append({"label": label, **op.as_plan()})
            return {"outcome": "ok", "dry": True}
        self.gate.authorize(op.as_plan(), {})  # the real gate: a step out of the plan's order raises GuardError
        self.steps.append(label)
        return {"outcome": "aws-error", "message": "AccessDenied"} if label == self.fail_label else {"outcome": "ok", "out": json.dumps({"RestoreTestingPlanArn": "arn:p"})}
    def finish_rt(self, i: int, started: Any, at: Any, job: Any, volume: Any, deleted: Any, adopted: bool, error: Any, clock: Any, pname: str, check: Any = None) -> None:
        self.errors.append(error["code"])
    def wait_restore_job(self, plan_arn: str, at: Any) -> tuple[None, dict[str, str]]:
        return None, {"code": "no-job", "source": "script", "message": "none"}
def _two_tests_plan(stub: FailStub) -> list[dict[str, Any]]:
    stub.dry, stub.plan = True, []
    stub.MID = m3.MID
    for i in (1, 2):
        stub._rt(i)  # noqa: SLF001
    stub.dry = False
    return stub.plan_ops()
@pytest.mark.parametrize("fail_label", ["g1-rt1-create-plan", "g1-rt1-create-selection"])
def test_a_failed_create_plan_or_selection_leaves_the_next_tests_operations_in_their_planned_place(fail_label: str, monkeypatch) -> None:
    monkeypatch.setattr(m3, "utc_now", lambda: datetime(2026, 12, 1, 5, 0, tzinfo=UTC))
    stub = FailStub(fail_label)
    planned = _two_tests_plan(stub)
    assert len(planned) == 8
    stub.steps = []
    stub.gate.start(stub.gate.register_dry_run(planned))
    stub._rt(1)  # noqa: SLF001
    stub._rt(2)  # noqa: SLF001
    stub.gate.finish()  # every planned operation was executed or skipped on purpose
    assert [s for s in stub.steps if s.startswith("g1-rt2")] == ["g1-rt2-create-plan", "g1-rt2-create-selection", "g1-rt2-delete-selection", "g1-rt2-delete-plan"]
    assert stub.errors == [("create-plan-failed" if fail_label.endswith("plan") else "create-selection-failed"), "no-job"]
class _Gate:
    def __init__(self) -> None:
        self.skipped = 0
    def skip(self, n: int) -> None:
        self.skipped += n
class ResumeStub(DeleteStub):
    def __init__(self, backup: Any, fsx: Any) -> None:  # noqa: D107 - test double
        super().__init__(backup, fsx)
        self.gate = _Gate()
        self.finished: list[Any] = []
        self.creates = 0
    def wait_quiet(self) -> dict[str, float]:
        return {}
    def clocks(self) -> dict[str, float]:
        return {}
    def finish_rt(self, *a: Any) -> None:
        self.finished.append(a)
def test_a_resumed_restore_test_reads_the_existing_job_creates_nothing_and_skips_its_four_planned_operations(no_sleep) -> None:
    stub = ResumeStub(_Seq([[{"RestoreJobId": "job-1"}]], [_job(DeletionStatus="SUCCESSFUL")]), _Fsx([_VolumeNotFound("gone")]))
    stub.rt_resume(1, "p5m3_x_r1", {"plan_arn": "arn:plan", "started": "2026-11-21T22:39:01.690044+00:00", "scheduled_at": "2026-11-21T22:50:00+00:00"})
    assert stub.gate.skipped == 4 and len(stub.finished) == 1
    i, started, at, job = stub.finished[0][:4]
    assert i == 1 and job["Status"] == "COMPLETED" and started.minute == 39 and at.minute == 50


class _CheckHost:
    """The pieces of M3 that content_check touches."""

    def __init__(self, dry: bool, client_up: bool) -> None:
        self.dry, self.client_up, self.state = dry, client_up, {"nfs_dns": "nfs.example"}
        self.steps: list[str] = []
        self.bound: dict[str, str] = {}
        self.skipped: list[int] = []
        self.gate = type("G", (), {"skip": lambda _s, n: self.skipped.append(n)})()

    def ensure_client(self, up: bool, label: str) -> None:
        if self.client_up != up:
            self.steps.append(f"{label}-{'start' if up else 'stop'}-client")
            self.client_up = up

    def ssm(self, label: str, cmds: list[str], **_: Any) -> dict[str, Any]:
        self.steps.append(label)
        return {"cmds": cmds}

    def tool(self, label: str, action: str, root: str, manifest: str, *a: Any, **k: Any) -> dict[str, Any]:
        self.steps.append(label)
        return {"stdout": '{"ok": true, "done_at": "2026-11-29T01:00:30Z"}'}

    def bind(self, sym: str, real: str) -> None:
        self.bound[sym] = real

    last_json = staticmethod(m3.m2.M2.last_json)
    check_steps = m3.M3.check_steps
    content_check = m3.M3.content_check


def test_the_content_check_is_planned_with_a_junction_symbol_and_counts_its_own_steps(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(m3, "CONTENT_CHECK", True)
    h = _CheckHost(dry=True, client_up=False)
    n = h.check_steps()
    h.content_check(1, None)
    assert len(h.steps) == n == 6 and h.steps[0].endswith("-start-client") and h.steps[-1].endswith("-stop-client")
    assert [s.rsplit("-", 1)[-1] for s in h.steps[1:5]] == ["mount", "quick", "full", "umount"]


def test_the_content_check_is_skipped_when_the_restored_volume_is_missing_or_not_a_restore_test_volume(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(m3, "CONTENT_CHECK", True)
    for vol in (None, {"Name": "p5m_m3_g50_v1", "OntapConfiguration": {"JunctionPath": "/p5m_m3_g50_v1"}},
                {"Name": "awsbackup_restore_test_x", "OntapConfiguration": {"JunctionPath": "/elsewhere"}}):
        h = _CheckHost(dry=False, client_up=False)
        out = h.content_check(1, vol)
        assert out is not None and out["done"] is False and h.skipped == [6] and h.steps == [] and h.bound == {}


def test_the_content_check_mounts_read_only_and_binds_the_documented_junction_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(m3, "CONTENT_CHECK", True)
    h = _CheckHost(dry=False, client_up=True)
    seen: list[list[str]] = []
    h.ssm = lambda label, cmds, **k: (h.steps.append(label), seen.append(cmds))[-1] and {}  # type: ignore[method-assign]
    vol = {"Name": "awsbackup_restore_test_abc", "OntapConfiguration": {"JunctionPath": "/awsbackup_restore_test_abc"}}
    out = h.content_check(2, vol, {"CompletionDate": datetime(2026, 11, 29, 1, 0, 0, tzinfo=UTC)})
    assert out is not None and out["done"] is True and out["quick_after_job_completion_seconds"] == 30.0
    assert list(h.bound.values()) == ["/awsbackup_restore_test_abc"] and len(h.steps) == 4
    assert "-o nfsvers=4.1,ro " in seen[0][0] and "<junction-of:" in seen[0][0]


def test_the_g10l2_series_is_one_repetition_of_g10l_on_its_own_volume() -> None:
    import subprocess  # noqa: E401, PLC0415
    import sys
    code = "from benchmarks.recovery import m3_restore_testing as m; print(m.REPS, m.VOL, m.GIB, m.PROFILE, m.plan_name(1), m.CONTENT_CHECK)"
    out = subprocess.run([sys.executable, "-c", code], env={**__import__("os").environ, "P5_M3_SERIES": "g10l2"}, capture_output=True, text=True, check=True).stdout.split()
    assert out[:4] == ["1", "p5m_m3_g10l2_v1", "10", "large-file"] and out[4].endswith("_g10l2_r1") and out[5] == "False"


def test_the_content_check_reads_the_manifest_the_source_stage_wrote(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(m3, "CONTENT_CHECK", True)
    h = _CheckHost(dry=True, client_up=True)
    seen: list[str] = []
    h.tool = lambda label, action, root, manifest, *a, **k: seen.append(manifest) or {"stdout": "{}"}  # type: ignore[method-assign]
    h.content_check(1, None)
    assert seen == [m3.m2.manifest_path(m3.KEY, 1)] * 2


def test_the_g50b_series_is_two_checked_50_gib_repetitions_on_their_own_volume() -> None:
    import os  # noqa: E401, PLC0415
    import subprocess
    import sys
    code = "from benchmarks.recovery import m3_restore_testing as m; print(m.REPS, m.VOL, m.GIB, m.CONTENT_CHECK, m.m2.manifest_path(m.KEY, 1))"
    out = subprocess.run([sys.executable, "-c", code], env={**os.environ, "P5_M3_SERIES": "g50b"}, capture_output=True, text=True, check=True).stdout.split()
    assert out == ["2", "p5m_m3_g50b_v1", "50", "True", "/root/man_g50b.json"]
