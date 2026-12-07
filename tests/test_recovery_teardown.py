"""Teardown_Manifest, Export gate, ordered teardown, queue purge, not-found twice (Requirement 7, P9)."""

from __future__ import annotations

import itertools
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from benchmarks.recovery import guards, ops
from benchmarks.recovery import teardown as td
from tests.recovery_helpers import UUID_A, UUID_B

MID = "p5-m1-20261120"
SVM = "p5m_svm_src"
T0 = datetime(2026, 11, 20, 1, 0, 0, tzinfo=UTC)


class Clock:
    def __init__(self) -> None:
        self.t = T0

    def now(self) -> datetime:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += timedelta(seconds=seconds)


def new_manifest(tmp_path: Path, clock: Clock) -> td.Manifest:
    return td.Manifest(tmp_path / "teardown-manifest.jsonl", MID, now=clock.now)


def add(manifest: td.Manifest, kind: str, name: str, uuid: str, **extra) -> str:
    eid = manifest.plan(kind, name, **extra)
    manifest.confirm(eid, uuid=uuid, readback=lambda: {"name": name, "uuid": uuid})
    return eid


# ---------------------------------------------------------------------------
# A small simulated file system: it knows what a delete does and what the recovery queue holds.
# ---------------------------------------------------------------------------


class World:
    """Resources by id. Deleting a volume moves it to the recovery queue, as ONTAP does."""

    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.volumes: dict[str, dict] = {}  # uuid or fsvol id -> {name, vserver}
        self.queue: list[dict] = []
        self.backups: set[str] = set()
        self.svms: set[str] = set()
        self.relationships: set[str] = set()
        self.executed: list[dict] = []
        self.counter = itertools.count(100)

    def add_volume(self, key: str, name: str, vserver: str = SVM) -> None:
        self.volumes[key] = {"name": name, "vserver": vserver}

    def _delete_volume(self, key: str) -> None:
        vol = self.volumes.pop(key)
        self.queue.append({"name": f"{vol['name']}_{next(self.counter)}", "vserver": vol["vserver"], "delete_time": self.clock.now().isoformat()})

    def execute(self, op: dict):
        ops.assert_real_plan([op])
        ops.check_op_is_safe(op)
        self.executed.append(op)
        if op["kind"] == "ontap-rest":
            path, method = op["path"], op["method"]
            if method == "DELETE" and path.startswith("/api/storage/volumes/"):
                self._delete_volume(path.rsplit("/", 1)[1])
            elif method == "DELETE" and path.startswith("/api/snapmirror/relationships/"):
                self.relationships.discard(path.rsplit("/", 1)[1])
            elif path == "/api/private/cli/volume/recovery-queue/purge":
                body = op["body"]
                self.queue = [q for q in self.queue if not (q["name"] == body["volume"] and q["vserver"] == body["vserver"])]
        else:
            argv = op["argv"]
            if argv[2] == "delete-volume":
                self._delete_volume(argv[argv.index("--volume-id") + 1])
            elif argv[2] == "delete-backup":
                self.backups.discard(argv[argv.index("--backup-id") + 1])
            elif argv[2] == "delete-storage-virtual-machine":
                svm = argv[argv.index("--storage-virtual-machine-id") + 1]
                if any(q["vserver"] == svm for q in self.queue):
                    raise RuntimeError("the SVM still has a volume in the recovery queue")
                self.svms.discard(svm)

    # backend interface
    def recovery_queue(self, vserver: str) -> list[dict]:
        return [dict(q) for q in self.queue if q["vserver"] == vserver]

    def exists(self, entry: dict) -> bool:
        if entry["kind"] in {"ontap-volume", "fsx-volume", "ontap-clone"}:
            return entry["uuid"] in self.volumes or any(q["name"].startswith(entry["name"] + "_") for q in self.queue)
        if entry["kind"] == "fsx-backup":
            return entry["uuid"] in self.backups
        if entry["kind"] == "svm":
            return entry["uuid"] in self.svms
        if entry["kind"] == "snapmirror":
            return entry["uuid"] in self.relationships
        return False

    def inventory(self) -> dict:
        return {"volumes": 5, "svms": 5, "backups": 5, "ssd_used_gib": 54}


def built(tmp_path: Path):
    clock = Clock()
    world = World(clock)
    m = new_manifest(tmp_path, clock)
    return clock, world, m


# --- manifest ----------------------------------------------------------------------------------------------


def test_plan_is_on_disk_before_the_call_and_confirmed_after(tmp_path) -> None:
    clock, _, m = built(tmp_path)
    seen: dict = {}

    def create():
        seen["on_disk"] = [json.loads(line) for line in m.path.read_text().splitlines()]
        return {"uuid": UUID_A}

    eid = td.create_resource(m, "ontap-volume", "p5m_vol1", create, readback=lambda: {"name": "p5m_vol1", "uuid": UUID_A}, vserver=SVM)
    assert seen["on_disk"][-1]["state"] == "planned" and seen["on_disk"][-1]["name"] == "p5m_vol1"
    entry = {e["entry_id"]: e for e in m.entries()}[eid]
    assert entry["state"] == "created" and entry["uuid"] == UUID_A


def test_a_failed_call_leaves_the_entry_planned(tmp_path) -> None:
    _, _, m = built(tmp_path)

    def boom():
        raise RuntimeError("API failed after the request left")

    with pytest.raises(RuntimeError):
        td.create_resource(m, "ontap-volume", "p5m_vol1", boom, readback=lambda: {}, vserver=SVM)
    assert [e["state"] for e in m.entries()] == ["planned"]


def test_confirm_needs_a_matching_readback(tmp_path) -> None:
    _, _, m = built(tmp_path)
    eid = m.plan("ontap-volume", "p5m_vol1", vserver=SVM)
    with pytest.raises(td.ManifestError):
        m.confirm(eid, uuid=UUID_A, readback=lambda: {"name": "other", "uuid": UUID_A})
    with pytest.raises(td.ManifestError):
        m.confirm(eid, uuid=UUID_A, readback=lambda: {"name": "p5m_vol1", "uuid": UUID_B})
    assert m.entries()[0]["state"] == "planned"


def test_unprefixed_ontap_names_cannot_be_planned(tmp_path) -> None:
    _, _, m = built(tmp_path)
    with pytest.raises(guards.GuardError):
        m.plan("ontap-volume", "vol_prod", vserver=SVM)


def test_planned_entries_are_resolved_on_startup(tmp_path) -> None:
    _, _, m = built(tmp_path)
    a = m.plan("ontap-volume", "p5m_a", vserver=SVM)
    b = m.plan("ontap-volume", "p5m_b", vserver=SVM)
    result = m.recover_planned(lambda e: {"uuid": UUID_A} if e["name"] == "p5m_a" else None)
    states = {e["entry_id"]: e["state"] for e in m.entries()}
    assert states[a] == "created" and states[b] == "abandoned"
    assert dict(result) == {a: "created", b: "abandoned"}


def test_manifest_survives_reopening(tmp_path) -> None:
    clock, _, m = built(tmp_path)
    add(m, "ontap-volume", "p5m_vol1", UUID_A, vserver=SVM)
    m.record_export(["raw/r1.json"])
    again = td.Manifest(m.path, MID, now=clock.now)
    assert again.created()[0]["name"] == "p5m_vol1" and again.export_done


def test_export_needs_at_least_one_artifact(tmp_path) -> None:
    _, _, m = built(tmp_path)
    with pytest.raises(td.ManifestError):
        m.record_export([])
    assert not m.export_done


def test_a_manifest_for_another_measurement_is_refused(tmp_path) -> None:
    clock, _, m = built(tmp_path)
    add(m, "ontap-volume", "p5m_vol1", UUID_A, vserver=SVM)
    with pytest.raises(td.ManifestError):
        td.Manifest(m.path, "p5-m2-20261120", now=clock.now)


# --- plan ---------------------------------------------------------------------------------------------------


def _populate(m: td.Manifest, world: World) -> dict[str, str]:
    ids = {}
    world.svms.add("svm-0123456789abcdef0")
    ids["svm"] = add(m, "svm", "p5m_svm2", "svm-0123456789abcdef0", fsx_id="svm-0123456789abcdef0")
    world.add_volume(UUID_A, "p5m_vol1")
    ids["vol"] = add(m, "ontap-volume", "p5m_vol1", UUID_A, vserver=SVM)
    world.add_volume("fsvol-0123456789abcdef0", "p5m_fsxvol")
    ids["fsx"] = add(m, "fsx-volume", "p5m_fsxvol", "fsvol-0123456789abcdef0", vserver=SVM)
    world.add_volume(UUID_B, "p5m_clone1")
    ids["clone"] = add(m, "ontap-clone", "p5m_clone1", UUID_B, vserver=SVM)
    world.backups.add("backup-0123456789abcdef0")
    ids["backup"] = add(m, "fsx-backup", "p5m-backup", "backup-0123456789abcdef0")
    world.relationships.add("rel-1")
    ids["rel"] = add(m, "snapmirror", "p5m_vol1->p5m_fsxvol", "rel-1", source="p5m_vol1", destination="p5m_fsxvol")
    return ids


def test_plan_is_ordered_by_dependency_and_every_step_is_real(tmp_path) -> None:
    _, world, m = built(tmp_path)
    _populate(m, world)
    plan = td.build_teardown_plan(m)
    ops.assert_real_plan(plan.ops)
    rendered = [ops.render(o) for o in plan.ops]
    first_mirror = next(i for i, r in enumerate(rendered) if "/api/snapmirror/relationships" in r)
    split = next(i for i, r in enumerate(rendered) if "split_initiated" in r)
    first_volume = next(i for i, r in enumerate(rendered) if "delete-volume" in r or "/api/storage/volumes/" in r and r.startswith("DELETE"))
    svm = next(i for i, r in enumerate(rendered) if "delete-storage-virtual-machine" in r)
    backup = next(i for i, r in enumerate(rendered) if "delete-backup" in r)
    assert first_mirror < split < first_volume < svm
    assert backup < svm


def test_every_volume_delete_names_skip_final_backup_and_no_svm_uses_rest(tmp_path) -> None:
    _, world, m = built(tmp_path)
    _populate(m, world)
    plan = td.build_teardown_plan(m)
    for o in plan.ops:
        if o["kind"] == "aws-cli" and o["argv"][2] == "delete-volume":
            assert "SkipFinalBackup=true" in " ".join(o["argv"])
        assert not (o["kind"] == "ontap-rest" and o["method"] == "DELETE" and "/api/svm/svms" in o["path"])
    assert any(o["kind"] == "aws-cli" and o["argv"][2] == "delete-storage-virtual-machine" for o in plan.ops)


def test_svm_without_a_fsx_id_cannot_be_planned_for_deletion(tmp_path) -> None:
    _, _, m = built(tmp_path)
    add(m, "svm", "p5m_svm2", "svm-0123456789abcdef0")
    with pytest.raises(td.ManifestError, match="FSx"):
        td.build_teardown_plan(m)


def test_remaining_resources_are_reported_not_planned(tmp_path) -> None:
    _, _, m = built(tmp_path)
    add(m, "restore-testing-service-role", "AWSServiceRoleForBackup", "role", remaining=True)
    plan = td.build_teardown_plan(m)
    assert plan.ops == [] and [e["name"] for e in plan.remaining] == ["AWSServiceRoleForBackup"]


def test_unknown_kinds_are_refused(tmp_path) -> None:
    _, _, m = built(tmp_path)
    add(m, "mystery", "p5m_x", UUID_A)
    with pytest.raises(td.ManifestError, match="kind"):
        td.build_teardown_plan(m)


def test_teardown_plan_goes_through_the_plan_gate(tmp_path) -> None:
    _, world, m = built(tmp_path)
    _populate(m, world)
    plan = td.build_teardown_plan(m)
    gate = guards.PlanGate()
    pid = gate.register_dry_run(plan.ops)
    assert len(pid) == 64


# --- run ----------------------------------------------------------------------------------------------------------


def test_teardown_is_refused_before_the_export(tmp_path) -> None:
    clock, world, m = built(tmp_path)
    _populate(m, world)
    with pytest.raises(td.ExportMissing):
        td.run_teardown(m, world, world.execute, now=clock.now)
    assert world.executed == []


def test_full_teardown_removes_everything_and_purges_the_queue(tmp_path) -> None:
    clock, world, m = built(tmp_path)
    _populate(m, world)
    m.record_export(["raw/r1.json"])
    report = td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep)
    assert report.stopped_reason is None
    assert world.volumes == {} and world.queue == [] and world.backups == set() and world.svms == set()
    assert len(report.purged) == 3
    assert td.verify_teardown(m, world, now=clock.now, sleep=clock.sleep).complete


def test_snapmirror_is_released_before_volumes_are_deleted(tmp_path) -> None:
    clock, world, m = built(tmp_path)
    _populate(m, world)
    m.record_export(["x"])
    td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep)
    paths = [o.get("path", "") for o in world.executed]
    assert paths.index(next(p for p in paths if p.startswith("/api/snapmirror/"))) < paths.index(next(p for p in paths if p.startswith("/api/storage/volumes/")))


def test_resources_outside_the_manifest_are_never_touched(tmp_path) -> None:
    clock, world, m = built(tmp_path)
    _populate(m, world)
    world.add_volume("11111111-aaaa-bbbb-cccc-dddddddddddd", "p5m_not_in_manifest")
    world.add_volume("22222222-aaaa-bbbb-cccc-dddddddddddd", "existing_prod_vol")
    world.queue.append({"name": "p5m_other_77", "vserver": SVM, "delete_time": T0.isoformat()})
    m.record_export(["x"])
    td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep)
    assert set(world.volumes) == {"11111111-aaaa-bbbb-cccc-dddddddddddd", "22222222-aaaa-bbbb-cccc-dddddddddddd"}
    assert [q["name"] for q in world.queue] == ["p5m_other_77"]


def test_a_failed_delete_stops_and_reports_what_remains(tmp_path) -> None:
    clock, world, m = built(tmp_path)
    _populate(m, world)
    m.record_export(["x"])
    original = world.execute

    def flaky(op):
        if op["kind"] == "aws-cli" and op["argv"][2] == "delete-storage-virtual-machine":
            raise RuntimeError("HTTP 400: still has volumes")
        return original(op)

    report = td.run_teardown(m, world, flaky, now=clock.now, sleep=clock.sleep)
    assert report.stopped_reason and "svm" in report.stopped_reason
    assert any(e["kind"] == "svm" for e in report.remaining)
    verdict = td.verify_teardown(m, world, now=clock.now, sleep=clock.sleep)
    assert not verdict.complete and "p5m_svm2" in verdict.still_present


def test_each_destructive_step_is_checked_against_the_manifest(tmp_path) -> None:
    clock, world, m = built(tmp_path)
    _populate(m, world)
    m.record_export(["x"])
    seen: list[str] = []
    real = guards.check_destructive

    def spy(op, target, created):
        seen.append(op)
        return real(op, target, created)

    td.guards.check_destructive = spy  # type: ignore[attr-defined]
    try:
        td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep)
    finally:
        td.guards.check_destructive = real  # type: ignore[attr-defined]
    assert {"volume-delete", "recovery-queue-purge", "snapmirror-delete", "clone-split", "clone-delete", "backup-delete", "svm-delete"} <= set(seen)


def test_executor_without_skip_final_backup_is_refused(tmp_path) -> None:
    bad = {"kind": "aws-cli", "argv": ["aws", "fsx", "delete-volume", "--volume-id", "fsvol-0123456789abcdef0"]}
    with pytest.raises(guards.GuardError):
        ops.execute(bad, aws_runner=lambda a: "", ontap=None)


# --- recovery queue purge --------------------------------------------------------------------------------------------


def _entry(name="p5m_vol1", deleted_at="2026-11-20T01:00:00+00:00"):
    return {"entry_id": "e1", "kind": "ontap-volume", "name": name, "vserver": SVM, "state": "created", "deleted_at": deleted_at, "uuid": UUID_A}


def _q(name, vserver=SVM, when="2026-11-20T01:00:05+00:00"):
    return {"name": name, "vserver": vserver, "delete_time": when}


NOW = datetime(2026, 11, 20, 1, 1, 0, tzinfo=UTC)


def test_prefix_of_another_name_never_matches() -> None:
    queue = [_q("p5m_vol10_123"), _q("p5m_vol1b_5"), _q("p5m_vol1_17"), _q("p5m_vol1_x")]
    assert td.select_queue_entry(_entry(), queue, NOW)["name"] == "p5m_vol1_17"


def test_two_matches_stop_the_purge() -> None:
    with pytest.raises(td.PurgeAmbiguous):
        td.select_queue_entry(_entry(), [_q("p5m_vol1_17"), _q("p5m_vol1_18")], NOW)


def test_no_match_stops_the_purge() -> None:
    with pytest.raises(td.PurgeAmbiguous):
        td.select_queue_entry(_entry(), [_q("p5m_vol10_1")], NOW)


def test_another_vserver_is_not_a_match() -> None:
    with pytest.raises(td.PurgeAmbiguous):
        td.select_queue_entry(_entry(), [_q("p5m_vol1_17", vserver="other_svm")], NOW)


def test_an_entry_deleted_before_the_recorded_deletion_is_not_a_match() -> None:
    old = _q("p5m_vol1_17", when="2026-11-19T20:00:00+00:00")
    with pytest.raises(td.PurgeAmbiguous):
        td.select_queue_entry(_entry(), [old], NOW)


def test_an_entry_from_the_future_is_not_a_match() -> None:
    with pytest.raises(td.PurgeAmbiguous):
        td.select_queue_entry(_entry(), [_q("p5m_vol1_17", when="2026-11-20T02:00:00+00:00")], NOW)


def test_purge_needs_a_recorded_deletion() -> None:
    with pytest.raises(guards.GuardError):
        td.select_queue_entry({**_entry(), "deleted_at": None}, [_q("p5m_vol1_17")], NOW)


def test_clean_queue_check() -> None:
    td.verify_queue_clean([_q("someone_elses_vol_1")])
    with pytest.raises(td.PurgeAmbiguous):
        td.verify_queue_clean([_q("p5m_vol1_17")])


# --- not-found twice (P9) ----------------------------------------------------------------------------------------------------


def _rounds(ts1: float, ts2: float, results1: dict, results2: dict):
    return [{"ts": ts1, "results": results1}, {"ts": ts2, "results": results2}]


def test_two_clean_rounds_with_the_required_gaps_complete() -> None:
    entries = [{"entry_id": "a"}, {"entry_id": "b"}]
    ok = {"a": True, "b": True}
    assert td.is_teardown_complete(entries, _rounds(100.0, 800.0, ok, ok), teardown_ts=0.0)


def test_one_round_is_not_enough() -> None:
    entries = [{"entry_id": "a"}]
    assert not td.is_teardown_complete(entries, [{"ts": 100.0, "results": {"a": True}}], teardown_ts=0.0)


def test_first_round_must_wait_60_seconds() -> None:
    entries = [{"entry_id": "a"}]
    ok = {"a": True}
    assert not td.is_teardown_complete(entries, _rounds(59.0, 800.0, ok, ok), teardown_ts=0.0)


def test_second_round_must_wait_10_minutes() -> None:
    entries = [{"entry_id": "a"}]
    ok = {"a": True}
    assert not td.is_teardown_complete(entries, _rounds(100.0, 699.0, ok, ok), teardown_ts=0.0)
    assert td.is_teardown_complete(entries, _rounds(100.0, 700.0, ok, ok), teardown_ts=0.0)


def test_an_entry_missing_from_a_round_is_not_found_false() -> None:
    entries = [{"entry_id": "a"}, {"entry_id": "b"}]
    assert not td.is_teardown_complete(entries, _rounds(100.0, 800.0, {"a": True, "b": True}, {"a": True}), teardown_ts=0.0)


@given(st.lists(st.booleans(), min_size=1, max_size=8), st.data())
def test_p9_complete_only_when_every_entry_is_not_found_in_both_rounds(first, data) -> None:
    entries = [{"entry_id": f"e{i}"} for i in range(len(first))]
    second = [data.draw(st.booleans()) for _ in first]
    r1 = {f"e{i}": v for i, v in enumerate(first)}
    r2 = {f"e{i}": v for i, v in enumerate(second)}
    complete = td.is_teardown_complete(entries, _rounds(100.0, 800.0, r1, r2), teardown_ts=0.0)
    assert complete == (all(first) and all(second))


def test_remaining_entries_do_not_block_completion() -> None:
    entries = [{"entry_id": "a"}, {"entry_id": "b", "remaining": True}]
    ok = {"a": True}
    assert td.is_teardown_complete(entries, _rounds(100.0, 800.0, ok, ok), teardown_ts=0.0)


def test_verify_waits_the_required_time(tmp_path) -> None:
    clock, world, m = built(tmp_path)
    _populate(m, world)
    m.record_export(["x"])
    td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep)
    start = clock.now()
    verdict = td.verify_teardown(m, world, now=clock.now, sleep=clock.sleep)
    assert verdict.complete
    assert (clock.now() - start).total_seconds() >= 600
    rounds = m.rounds()
    assert len(rounds) == 2 and rounds[1]["ts"] - rounds[0]["ts"] >= 600


def test_verify_does_not_complete_when_a_resource_is_still_there(tmp_path) -> None:
    clock, world, m = built(tmp_path)
    _populate(m, world)
    m.record_export(["x"])
    td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep)
    world.backups.add("backup-0123456789abcdef0")  # came back, or never went
    verdict = td.verify_teardown(m, world, now=clock.now, sleep=clock.sleep)
    assert not verdict.complete and "p5m-backup" in verdict.still_present


# --- inventory ------------------------------------------------------------------------------------------------------------------------


def test_inventory_comparison() -> None:
    start = {"volumes": 5, "svms": 5, "backups": 5, "ssd_used_gib": 54}
    assert td.compare_inventory(start, dict(start), purged=True).ok
    drift = td.compare_inventory(start, {**start, "volumes": 6}, purged=True)
    assert not drift.ok and "volumes" in drift.differences


def test_without_a_purge_the_inventory_is_not_final() -> None:
    start = {"volumes": 5, "svms": 5, "backups": 5, "ssd_used_gib": 54}
    r = td.compare_inventory(start, dict(start), purged=False)
    assert not r.ok and "12" in r.note


# --- restore-test volumes ----------------------------------------------------------------------------------------------------------------


def test_restore_test_volume_is_adopted_only_when_tagged_and_past_the_window(tmp_path) -> None:
    _, _, m = built(tmp_path)
    vol = {"name": "awsbackup_restore_test_abc123", "id": "fsvol-0123456789abcdef0", "tags": {"awsbackup-restore-test": "true"}}
    with pytest.raises(guards.GuardError):
        td.adopt_restore_test_volume(m, vol, validation_window_passed=False)
    with pytest.raises(guards.GuardError):
        td.adopt_restore_test_volume(m, {**vol, "tags": {}}, validation_window_passed=True)
    with pytest.raises(guards.GuardError):
        td.adopt_restore_test_volume(m, {**vol, "name": "p5m_x"}, validation_window_passed=True)
    eid = td.adopt_restore_test_volume(m, vol, validation_window_passed=True)
    entry = {e["entry_id"]: e for e in m.entries()}[eid]
    assert entry["restore_test"] is True and entry["state"] == "created"


def test_restore_test_volumes_not_in_the_manifest_are_left_alone(tmp_path) -> None:
    clock, world, m = built(tmp_path)
    _populate(m, world)
    world.add_volume("fsvol-restoretest0000000", "awsbackup_restore_test_zzz")
    m.record_export(["x"])
    td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep)
    assert "fsvol-restoretest0000000" in world.volumes


# --- command line ----------------------------------------------------------------------------------------------------------------------------


def test_cli_verify_exit_codes(tmp_path) -> None:
    clock, world, m = built(tmp_path)
    _populate(m, world)
    m.record_export(["x"])
    td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep)
    assert td.main(["--verify", str(m.path), "--measurement-id", MID]) == 1  # no confirmation rounds yet
    td.verify_teardown(m, world, now=clock.now, sleep=clock.sleep)
    assert td.main(["--verify", str(m.path), "--measurement-id", MID]) == 0


def test_cli_verify_fails_on_missing_file(tmp_path) -> None:
    assert td.main(["--verify", str(tmp_path / "nope.jsonl"), "--measurement-id", MID]) == 1


def test_queue_symbols_are_prefix_names() -> None:
    assert re.match(r"^p5m_", td.queue_symbol("p5m_vol1"))


# --- the purge is a job: the entry leaves the queue some seconds later -------------------------------------------------
class SlowPurgeWorld(World):
    """A purge is accepted at once and takes effect after ``delay`` reads of the queue."""

    def __init__(self, clock: Clock, delay: int) -> None:
        super().__init__(clock)
        self.delay_reads = delay
        self.reads_left: dict[str, int] = {}

    def execute(self, op: dict):
        if op["kind"] == "ontap-rest" and op["path"] == "/api/private/cli/volume/recovery-queue/purge":
            ops.assert_real_plan([op])
            self.executed.append(op)
            self.reads_left[op["body"]["volume"]] = self.delay_reads
            return None
        return super().execute(op)

    def recovery_queue(self, vserver: str) -> list[dict]:
        for name in list(self.reads_left):
            if self.reads_left[name] <= 0:
                self.queue = [q for q in self.queue if q["name"] != name]
                del self.reads_left[name]
            else:
                self.reads_left[name] -= 1
        return super().recovery_queue(vserver)


def _one_volume(tmp_path, delay):
    clock = Clock()
    world = SlowPurgeWorld(clock, delay)
    m = new_manifest(tmp_path, clock)
    world.add_volume(UUID_A, "p5m_vol1")
    add(m, "ontap-volume", "p5m_vol1", UUID_A, vserver=SVM)
    m.record_export(["raw/r1.json"])
    return clock, world, m


def test_the_purge_waits_until_the_entry_leaves_the_queue(tmp_path) -> None:
    clock, world, m = _one_volume(tmp_path, delay=3)
    report = td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep)
    assert report.stopped_reason is None, report.stopped_reason
    assert world.queue == [] and len(report.purged) == 1
    assert next(e for e in m.entries() if e["name"] == "p5m_vol1").get("purged_at")


def test_the_purge_gives_up_after_the_timeout_and_does_not_record_it_as_purged(tmp_path) -> None:
    clock, world, m = _one_volume(tmp_path, delay=10**6)
    report = td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep)
    assert report.stopped_reason and "recovery queue still holds" in report.stopped_reason
    assert not next(e for e in m.entries() if e["name"] == "p5m_vol1").get("purged_at")
    assert clock.t - T0 >= timedelta(seconds=td.PURGE_WAIT_SECONDS), "it waited the whole bound before giving up"


def test_a_deleted_entry_is_not_live_so_a_resumed_prep_creates_the_volume_again(tmp_path: Path) -> None:
    clock = Clock()
    m = new_manifest(tmp_path, clock)
    eid = add(m, "fsx-volume", "p5m_m1_g1", "fsvol-0123456789abcdef0", vserver="fsxsvm03")
    assert [e["name"] for e in m.live()] == ["p5m_m1_g1"]
    m.record_delete(eid)
    assert m.live() == [], "a deleted volume must not be taken for an existing one"
    assert [e["name"] for e in m.created()] == ["p5m_m1_g1"], "created() still lists it: destructive guards read it"


def test_the_teardown_plan_leaves_out_entries_that_an_earlier_teardown_finished(tmp_path: Path) -> None:
    """A manifest shared by two series of one measurement: the first series' finished policy must not be deleted again."""
    clock = Clock()
    m = new_manifest(tmp_path, clock)
    old = add(m, "export-policy", "p5m_m1_policy", "47244640260", vserver="fsxsvm03")
    m.record_done(old)
    add(m, "export-policy", "p5m_m1_policy", "47244640261", vserver="fsxsvm03")
    plan = td.build_teardown_plan(m)
    assert [e["uuid"] for e in plan.entries] == ["47244640261"]
# --- verify ignores entries that never had a resource (observed on the M2 manifest: KeyError 'uuid') ---------------
def _abandoned_and_planned(m: td.Manifest) -> None:
    m.abandon(m.plan("fsx-volume", "p5m_m2_g50_r1", vserver=SVM))
def test_verify_skips_abandoned_entries_that_have_no_uuid(tmp_path) -> None:
    clock, world, m = built(tmp_path)
    _populate(m, world)
    _abandoned_and_planned(m)
    m.record_export(["x"])
    td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep)
    verdict = td.verify_teardown(m, world, now=clock.now, sleep=clock.sleep)
    assert verdict.complete and verdict.still_present == []
def test_verify_refuses_to_judge_while_a_planned_entry_is_unresolved(tmp_path) -> None:
    clock, world, m = built(tmp_path)
    _populate(m, world)
    m.plan("fsx-volume", "p5m_m2_g50_r2", vserver=SVM)  # create call may or may not have happened
    m.record_export(["x"])
    td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep)
    with pytest.raises(td.ManifestError, match="p5m_m2_g50_r2"):
        td.verify_teardown(m, world, now=clock.now, sleep=clock.sleep)
def test_the_manifest_only_verify_command_ignores_abandoned_entries(tmp_path) -> None:
    clock, world, m = built(tmp_path)
    _populate(m, world)
    _abandoned_and_planned(m)
    m.record_export(["x"])
    td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep)
    td.verify_teardown(m, world, now=clock.now, sleep=clock.sleep)
    assert td.main(["--verify", str(m.path), "--measurement-id", MID]) == 0
