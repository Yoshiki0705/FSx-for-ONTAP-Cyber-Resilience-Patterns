"""M2 driver pieces that run without AWS (task 6): the new operations, the shared cost ledger, the restore timing,
the dry-run plan and the order of a restore (the client is stopped while the restore runs)."""
from __future__ import annotations

import json
import time
from typing import Any

import pytest

from benchmarks.recovery import guards, ops
from benchmarks.recovery import m2_backup_restore as m2
from benchmarks.recovery.common import RecordError, validate_record
from tests.recovery_helpers import valid_record

SVM_ID = "svm-0123456789abcdef0"


# -- operations ---------------------------------------------------------------------------------------------------
def test_restore_spells_out_size_efficiency_junction_svm_and_tags() -> None:
    (op,) = ops.fsx_create_volume_from_backup("<uuid-of:b>", "p5m_m2_g1_r1", SVM_ID, 4096, "/p5m_m2_g1_r1", measurement_id=m2.MID)
    text = " ".join(op.argv)
    for need in ("create-volume-from-backup", "SizeInMegabytes=4096", "StorageEfficiencyEnabled=false", "JunctionPath=/p5m_m2_g1_r1", f"StorageVirtualMachineId={SVM_ID}", "MeasurementId"):
        assert need in text
    ops.check_op_is_safe(op.as_plan(), m2.MID)
    ops.assert_real_plan([op.as_plan()])


def test_a_restore_without_the_measurement_tag_is_refused() -> None:
    bad = ops._aws("fsx", "create-volume-from-backup", "--backup-id", "backup-0123456789abcdef0", "--name", "p5m_x")  # noqa: SLF001
    with pytest.raises(guards.GuardError):
        ops.check_op_is_safe(bad.as_plan(), m2.MID)


@pytest.mark.parametrize("builder", [ops.ec2_stop_instance, ops.ec2_start_instance])
def test_stopping_and_starting_the_client_are_real_calls(builder) -> None:
    (op,) = builder("<id:instance-id>")
    ops.assert_real_plan([op.as_plan()])
    ops.check_op_is_safe(op.as_plan(), m2.MID)
    assert "--instance-ids" in op.argv and op.argv[2] in {"stop-instances", "start-instances"}


# -- shared cost ledger ---------------------------------------------------------------------------------------------
def test_the_ledger_refuses_a_block_that_would_pass_the_per_measurement_ceiling_and_spends_nothing(tmp_path) -> None:
    ledger = guards.SharedCostLedger(tmp_path / "l.json")
    ledger.add("p5-m2-x", 9.5)
    with pytest.raises(guards.GuardError, match="one measurement"):
        ledger.check("p5-m2-x", 0.6)
    assert ledger.spent("p5-m2-x") == 9.5
    ledger.check("p5-m2-x", 0.5)  # exactly at the ceiling is allowed


def test_the_ledger_refuses_a_block_that_would_pass_the_cumulative_ceiling(tmp_path) -> None:
    ledger = guards.SharedCostLedger(tmp_path / "l.json")
    for i in range(5):
        ledger.add(f"p5-m{i}-x", 9.9)  # 49.5 in total, each below the per-measurement ceiling
    with pytest.raises(guards.GuardError, match="cumulative"):
        ledger.check("p5-m9-x", 1.0)


def test_the_ledger_is_shared_through_the_file_and_the_seed_is_booked_once(tmp_path) -> None:
    path = tmp_path / "l.json"
    guards.SharedCostLedger(path).seed("p5-m1-x", 0.41)
    guards.SharedCostLedger(path).seed("p5-m1-x", 99.0)
    other = guards.SharedCostLedger(path)
    other.add("p5-m2-x", 1.0)
    assert guards.SharedCostLedger(path).spent() == pytest.approx(1.41)


def test_one_expected_block_is_far_below_the_ceilings() -> None:
    total = sum(m2.cycle_estimate_usd(k) * m2.CYCLES + m2.restore_estimate_usd(k) * m2.REPS for k in m2.ORDER)
    assert 0 < total < 10.0


# -- sizes ------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("key", m2.ORDER)
def test_each_series_fits_in_the_100_gib_limit_and_the_volume_is_at_least_1_5_times_the_data(key) -> None:
    m2.check_ssd_plan(key, restoring=False)
    m2.check_ssd_plan(key, restoring=True)
    gib = m2.PROFILE[key][0]
    assert gib * 1.5 <= m2.peak_ssd_gib(key) <= 100


def test_a_plan_above_the_limit_goes_to_the_approval_gate() -> None:
    with pytest.raises(guards.GuardError):
        guards.check_data_limits(datasets_gib=[50], recovery_queue_gib=0, snapshot_gib=0, clone_gib=0, restored_gib=80)


# -- timing of a restore ------------------------------------------------------------------------------------------------
def _timings(**over: Any) -> dict[str, Any]:
    kw: dict[str, Any] = dict(
        t4=1_000_000.0, t_created=1_000_900.0, mount_start="2026-11-20T03:00:00Z", first_read="2026-11-20T03:00:02Z", quick_done="2026-11-20T03:00:12Z",
        full_done="2026-11-20T03:01:12Z", full_seconds=60.0, call_seconds=3.2, client_start_seconds=95.0, poll_seconds=10,
    )
    kw.update(over)
    return m2.restore_timings(**kw)


def test_s_restore_is_the_wait_until_created_plus_the_time_from_mount_to_t5_and_leaves_out_the_client_start() -> None:
    t = _timings()
    assert t["restore_created_seconds"] == 900.0 and t["mount_to_t5_seconds"] == 12.0 and t["s_restore_seconds"] == 912.0
    assert t["client_start_seconds"] == 95.0 and t["mount_to_first_read_seconds"] == 2.0
    assert t["s_restore_clock_pair"] == ["operator", "client"]
    assert t["timings_error_ms"] == 12_000.0


def test_a_restore_record_is_schema_valid_and_the_client_stop_is_in_the_config() -> None:
    rec = m2.build_record(
        key="g1", variant=m2.VARIANT_RESTORE, rep=1, of=4, order=3, started_at="2026-11-20T02:40:00Z", ended_at="2026-11-20T03:03:00Z", timings=_timings(),
        checks=[{"name": "quick_check", "ok": True}, {"name": "full_sha256_manifest", "ok": True}], result="ok", error=None, env=valid_record()["environment"],
        plan_id="a" * 64, caveats=["x"], purpose="baseline-variance", resources=[{"kind": "fsx-volume", "ref": "p5m_m2_g1_r1"}], cost_usd=0.03,
        config_extra={"client_stop_seconds": 41.0},
    )  # fmt: skip
    validate_record(rec)
    assert rec["config"]["client_stop_seconds"] == 41.0 and rec["config"]["cold"] is True
    assert rec["variance"]["group"] == "m2-backup-restore-1gib-large-file-fsx-api"


def test_a_backup_create_record_is_schema_valid_and_has_its_own_group() -> None:
    rec = m2.build_record(
        key="g10s", variant=m2.VARIANT_BACKUP, rep=2, of=4, order=5, started_at="2026-11-20T02:00:00Z", ended_at="2026-11-20T02:10:00Z",
        timings={"backup_create_seconds": 420.0, "timings_error_ms": 12000.0}, checks=[{"name": "backup_available", "ok": True}], result="ok", error=None,
        env=valid_record()["environment"], plan_id="b" * 64, caveats=[], purpose="new-condition", resources=[{"kind": "fsx-backup", "ref": "p5m_m2_g10s_v2_backup"}], cost_usd=0.1,
    )  # fmt: skip
    validate_record(rec)
    assert rec["variance"]["group"] == "m2-backup-create-10gib-small-file-fsx-api"


def test_a_timing_longer_than_the_run_is_still_refused() -> None:
    rec = m2.build_record(
        key="g1", variant=m2.VARIANT_BACKUP, rep=1, of=4, order=1, started_at="2026-11-20T02:00:00Z", ended_at="2026-11-20T02:00:10Z",
        timings={"backup_create_seconds": 420.0}, checks=[{"name": "backup_available", "ok": True}], result="ok", error=None, env=valid_record()["environment"],
        plan_id="b" * 64, caveats=[], purpose="new-condition", resources=[], cost_usd=0.0,
    )  # fmt: skip
    with pytest.raises(RecordError):
        validate_record(rec)


# -- a driver without AWS ----------------------------------------------------------------------------------------------------
class _Manifest:
    def live(self) -> list[dict[str, Any]]:
        return []

    def created(self) -> list[dict[str, Any]]:
        return []


class DryStub(m2.M2):
    """M2 for a dry-run: no session, no files."""

    def __init__(self, keys: list[str]) -> None:  # noqa: D107 - test double
        self.dry = True
        self.state: dict[str, Any] = {"nfs_dns": "nfs.example", "ami": "ami-0123456789abcdef0"}
        self.plan: list[dict[str, Any]] = []
        self.keys = keys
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


def test_the_dry_run_lists_every_write_of_a_series_in_order() -> None:
    stub = DryStub(["g1"])
    stub.sequence()
    labels = _labels(stub)
    assert [lbl for lbl in labels if lbl.endswith("create-backup")] == [f"g1-v{n}-create-backup" for n in range(1, 5)]
    restores = [n for n, lbl in enumerate(labels) if lbl.endswith("create-volume-from-backup")]
    assert len(restores) == 4
    for n in restores:
        stop = max(j for j in range(n) if labels[j].endswith("-stop-client"))
        start = min(j for j in range(n, len(labels)) if labels[j].endswith("-start-client"))
        assert stop < n < start, "the client is stopped before the restore call and started after it"
        quick = min(j for j in range(n, len(labels)) if labels[j].endswith("-quick"))
        assert start < quick
        assert labels[n + 1].endswith("up-volume-settings"), "the export policy is set right after CREATED, before the client starts"
    assert labels[-1].endswith("final-stop-client")


def test_the_dry_run_deletes_with_skip_final_backup_and_purges_and_tags_every_create() -> None:
    stub = DryStub(["g1"])
    stub.sequence()
    deletes = [x for x in stub.plan if x["label"].endswith("delete-volume")]
    assert len(deletes) == 8  # 4 source volumes and 4 restored volumes
    assert all("SkipFinalBackup=true" in " ".join(x["argv"]) for x in deletes)
    purges = [x for x in stub.plan if x["label"].endswith("purge-queue")]
    assert len(purges) == len(deletes)
    assert all(x["body"]["volume"].startswith("p5m_m2_g1_") for x in purges)
    for x in stub.plan:
        if x["kind"] == "aws-cli" and x["argv"][2] in {"create-volume", "create-backup", "create-volume-from-backup"}:
            assert "MeasurementId" in " ".join(x["argv"])
            assert all(a.startswith("p5m_m2") for a in x["argv"] if a.startswith("p5m_"))


def test_every_series_has_one_restore_source_and_four_restores() -> None:
    stub = DryStub(list(m2.ORDER))
    stub.sequence()
    labels = _labels(stub)
    assert sum(1 for lbl in labels if lbl.endswith("create-backup")) == 4 * 4
    assert sum(1 for lbl in labels if lbl.endswith("create-volume-from-backup")) == 4 * 4
    assert sum(1 for lbl in labels if lbl.endswith("-stop-client")) >= 4 * 4
    assert [lbl.split("-")[0] for lbl in labels if lbl.endswith("g50-v1-create-backup") or lbl.endswith("g1-v1-create-backup")] == ["g50", "g1"]


def test_the_plan_is_the_same_on_a_second_dry_run() -> None:
    a, b = DryStub(["g1", "g10s"]), DryStub(["g1", "g10s"])
    a.sequence()
    b.sequence()
    assert guards.plan_id(a.plan_ops()) == guards.plan_id(b.plan_ops()) and len(a.plan) > 50


# -- client running time (cost ledger) ----------------------------------------------------------------------------------------------
class TimeStub(m2.M2):
    def __init__(self) -> None:  # noqa: D107 - test double
        self.dry = False
        self.state: dict[str, Any] = {}
        self.client_up = False
        self.saved = 0

    def save_state(self) -> None:
        self.saved += 1


def test_running_time_counts_only_the_time_the_client_is_up(monkeypatch) -> None:
    s = TimeStub()
    s._client_up(1000.0)  # noqa: SLF001
    s._client_down(1600.0)  # noqa: SLF001
    s._client_up(5000.0)  # noqa: SLF001
    monkeypatch.setattr(time, "time", lambda: 5200.0)
    assert s.running_seconds() == 800.0
    s._client_down(5300.0)  # noqa: SLF001
    assert s.state["client"]["seconds"] == 900.0 and s.state["client_up"] is False


# -- the order of one restore (decision b) ----------------------------------------------------------------------------------------------
class OrderStub(m2.M2):
    """A real-mode restore with every side effect replaced by a recorder."""

    def __init__(self, log: list[str], *, created_after: str = "CREATED") -> None:  # noqa: D107 - test double
        self.dry = False
        self.log = log
        self.state: dict[str, Any] = {"nfs_dns": "nfs.example"}
        self.baseline = {"fsxsvm03_users": {"svm_id": SVM_ID}, "file_system": {"ssd_capacity_gib": 1024}, "ssd_usage": {"storage_used_ssd_gib_approx": 54}}
        self.order = 0
        self.last_load = {}
        self.record_written = False
        self.client_up = True
        self.created_after = created_after
        self.records: list[dict[str, Any]] = []

        class M:
            def plan(s_, kind, name, **kw):  # noqa: N805
                log.append(f"manifest-plan {name}")
                return "e1"

            def confirm(s_, *a, **k):  # noqa: N805
                log.append("manifest-confirm")

            def abandon(s_, e):  # noqa: N805
                log.append("manifest-abandon")

            def _append(s_, e):  # noqa: N805
                pass

        self.manifest = M()  # type: ignore[assignment]

    def save_state(self) -> None:
        pass

    def env2(self, s: Any, load: Any, clock: Any, vol: Any = None) -> dict[str, Any]:
        return valid_record()["environment"]

    def version_caveats(self, env: Any) -> list[str]:
        return []

    def queue_note(self) -> list[str]:
        return []

    def volume_names(self) -> set[str]:
        return set()

    def wait_quiet(self) -> dict[str, float]:
        self.log.append("gate")
        return {"disk_max": 1.0, "network_max": 1.0}

    def clocks(self) -> dict[str, float]:
        return {}

    def ensure_client(self, up: bool, label: str) -> float | None:
        self.log.append("start-client" if up else "stop-client")
        self.client_up = up
        return 5.0

    def step(self, label: str, op: Any, *, route: str | None = None, guard: Any = None) -> dict[str, Any]:
        self.log.append(f"step {label}")
        return {"outcome": "ok", "out": json.dumps({"Volume": {"VolumeId": "fsvol-0123456789abcdef0"}}), "duration_seconds": 2.0}

    def guard(self, *a: Any) -> None:
        return None

    def bind(self, *a: Any) -> None:
        pass

    def volume_readback(self, vid: str) -> dict[str, Any]:
        return {}

    def wait_restored(self, vid: str) -> tuple[str, float, bool]:
        self.log.append(f"wait-restored client_up={self.client_up}")
        return self.created_after, time.time(), False

    def patch_volume(self, tag: str, s: Any) -> None:
        self.log.append("patch-export-policy")

    def tool(self, label: str, action: str, root: str, manifest: str, params=None, *, extra: str = "", timeout_s: int = 3600) -> dict[str, Any]:
        self.log.append(f"tool {action} client_up={self.client_up}")
        if action == "quick_check":
            return {"stdout": "MOUNT_START 2026-11-20T03:00:00Z\nFIRST_READ 2026-11-20T03:00:01Z\n" + json.dumps({"ok": True, "done_at": "2026-11-20T03:00:09Z"})}
        return {"stdout": json.dumps({"ok": True, "done_at": "2026-11-20T03:01:00Z", "seconds": 50.0})}

    def ssm(self, label: str, commands: list[str], **kw: Any) -> dict[str, Any]:
        self.log.append(f"ssm {label}")
        return {}

    def retire_volume(self, tag: str, name: str) -> None:
        self.log.append(f"retire {name}")

    def retire_if_present(self, tag: str, name: str) -> None:
        self.log.append(f"retire-if-present {name}")

    def write_and_charge(self, rec: dict[str, Any]) -> None:
        self.records.append(rec)
        self.record_written = True
        self.log.append("record")


def _run_restore(stub: OrderStub, monkeypatch) -> None:
    from benchmarks.recovery import guards as g

    monkeypatch.setattr(g, "check_ssd_headroom", lambda **k: None)
    monkeypatch.setattr(m2, "read_with_backoff", lambda call, what: {"Volumes": [{"VolumeId": "fsvol-0123456789abcdef0", "Name": "n", "OntapConfiguration": {"UUID": "u", "SizeInMegabytes": 4096, "StorageEfficiencyEnabled": False}}]})
    stub._restore("g1", 1, m2.series("g1", m2.restored_name("g1", 1)), "g1-r1", m2.vol_name("g1", 1))  # noqa: SLF001


def test_the_client_is_stopped_before_the_restore_call_and_stays_stopped_while_fsx_is_polled(monkeypatch) -> None:
    log: list[str] = []
    stub = OrderStub(log)
    _run_restore(stub, monkeypatch)
    i = {k: next(n for n, v in enumerate(log) if v.startswith(k)) for k in ("stop-client", "gate", "step g1-r1-create-volume-from-backup", "wait-restored", "patch-export-policy", "start-client", "tool quick_check", "tool full_check")}
    assert i["stop-client"] < i["gate"] < i["step g1-r1-create-volume-from-backup"] < i["wait-restored"] < i["patch-export-policy"] < i["start-client"] < i["tool quick_check"] < i["tool full_check"]
    assert "wait-restored client_up=False" in log
    assert log[-1] == "retire p5m_m2_g1_r1" and "record" in log


def test_the_record_excludes_the_client_start_and_keeps_the_stop_as_its_own_interval(monkeypatch) -> None:
    log: list[str] = []
    stub = OrderStub(log)
    _run_restore(stub, monkeypatch)
    (rec,) = stub.records
    assert rec["result"] == "ok" and rec["config"]["client_stop_seconds"] == 5.0 and rec["timings"]["client_start_seconds"] == 5.0
    t = rec["timings"]
    assert t["s_restore_seconds"] == pytest.approx(t["restore_created_seconds"] + 9.0, abs=0.2)


def test_a_restore_that_ends_in_failed_is_an_error_record_and_the_volume_is_retired(monkeypatch) -> None:
    log: list[str] = []
    stub = OrderStub(log, created_after="FAILED")
    _run_restore(stub, monkeypatch)
    (rec,) = stub.records
    assert rec["result"] == "error" and rec["error"]["code"] == "lifecycle-failed" and rec["timings"] == {}
    assert "retire-if-present p5m_m2_g1_r1" in log and "start-client" not in log


# -- the existence check of a backup (teardown verify) ---------------------------------------------------------------------------------------
class _NotFound(Exception):
    pass


class _FsxBackups:
    def __init__(self, found: list[dict[str, Any]] | None) -> None:
        self.found = found
        self.exceptions = type("E", (), {"BackupNotFound": _NotFound})

    def describe_backups(self, BackupIds: list[str]) -> dict[str, Any]:  # noqa: N803
        if self.found is None:
            raise _NotFound()
        return {"Backups": self.found}


def _exists(found: list[dict[str, Any]] | None) -> bool:
    from benchmarks.recovery import m0_capability as m0

    probe = m0.Probe.__new__(m0.Probe)
    probe.sess = type("S", (), {"client": lambda self, name: _FsxBackups(found)})()  # type: ignore[assignment]
    return probe.exists({"kind": "fsx-backup", "name": "p5m_m2_g1_v1_backup", "uuid": "backup-0123456789abcdef0"})


def test_a_backup_is_gone_when_describe_says_not_found_or_deleted_and_present_otherwise() -> None:
    assert _exists(None) is False
    assert _exists([{"Lifecycle": "DELETED"}]) is False
    assert _exists([{"Lifecycle": "AVAILABLE"}]) is True
class _FsxVolumes:
    def __init__(self, listed: list[dict[str, Any]], by_id: list[dict[str, Any]] | None = None) -> None:
        self.listed, self.by_id = listed, by_id
        self.exceptions = type("E", (), {"VolumeNotFound": _NotFound})
    def describe_volumes(self, **kw: Any) -> dict[str, Any]:
        if "VolumeIds" in kw:
            if self.by_id is None:
                raise _NotFound()
            return {"Volumes": self.by_id}
        return {"Volumes": self.listed}
def _volume_probe(client: _FsxVolumes) -> Any:
    from benchmarks.recovery import m0_capability as m0
    probe = m0.Probe.__new__(m0.Probe)
    probe.sess = type("S", (), {"client": lambda self, name: client})()  # type: ignore[assignment]
    probe.fs_id = "fs-0123456789abcdef0"
    return probe
def test_a_volume_in_the_deleted_state_counts_as_gone() -> None:
    entry = {"kind": "fsx-volume", "name": "p5m_m2_g1_v1", "uuid": "fsvol-0123456789abcdef0"}
    assert _volume_probe(_FsxVolumes([], [{"Lifecycle": "DELETED"}])).exists(entry) is False
    assert _volume_probe(_FsxVolumes([], [{"Lifecycle": "CREATED"}])).exists(entry) is True
    assert _volume_probe(_FsxVolumes([], None)).exists(entry) is False
def test_a_planned_volume_is_resolved_by_name_never_abandoned_blind() -> None:
    entry = {"kind": "fsx-volume", "name": "p5m_m2_g50_r1"}
    listed = [{"Name": "p5m_m2_g50_r1", "VolumeId": "fsvol-0123456789abcdef0", "Lifecycle": "CREATED"},
              {"Name": "p5m_m2_g50_r2", "VolumeId": "fsvol-0123456789abcdef1", "Lifecycle": "CREATED"}]
    assert _volume_probe(_FsxVolumes(listed)).find_planned(entry) == {"uuid": "fsvol-0123456789abcdef0"}
    assert _volume_probe(_FsxVolumes([])).find_planned(entry) is None
    assert _volume_probe(_FsxVolumes([{**listed[0], "Lifecycle": "DELETED"}])).find_planned(entry) is None
    with pytest.raises(RuntimeError, match="no name lookup"):
        _volume_probe(_FsxVolumes([])).find_planned({"kind": "fsx-backup", "name": "x"})
