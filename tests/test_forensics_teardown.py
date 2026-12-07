"""The third pillar's resource kinds in the shared teardown (Requirement 7.1 to 7.3, 7.7; P9; task 2.8)."""
from __future__ import annotations

import itertools
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import benchmarks.forensics  # noqa: F401  (registers the kinds)
from benchmarks.recovery import guards, ops
from benchmarks.recovery import teardown as td
from tests.recovery_helpers import UUID_A, UUID_B

MID = "p6-fm1-20261120"
SVM = "fsxsvm03"
SVM_UUID = "aaaaaaaa-0000-1111-2222-bbbbbbbbbbbb"
T0 = datetime(2026, 11, 20, 1, 0, 0, tzinfo=UTC)


class Clock:
    def __init__(self) -> None:
        self.t = T0

    def now(self) -> datetime:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += timedelta(seconds=seconds)


class World:
    """A small file system: volumes, access points, one audit configuration, and the recovery queue."""

    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.volumes: dict[str, dict] = {}
        self.queue: list[dict] = []
        self.access_points: set[str] = set()
        self.audit_enabled = False
        self.refuse_second_disable = True
        self.audit_present = False
        self.audit_delete_failures = 0  # how many "Final consolidation" failures the next deletes raise
        self.audit_show_lag = 0  # how many shows still find it after a successful delete
        self.executed: list[dict] = []
        self.counter = itertools.count(100)
        self.order: list[str] = []
        self.deleting_aps: set[str] = set()
        self.ap_delete_lag = 0  # how many exists() reads still find an access point after its delete (FSx deletes it asynchronously)
        self.refuse_volume_deletes = 0  # how many volume deletes fail as a job ("associated with ... object store NAS buckets")

    def execute(self, op: dict):
        ops.assert_real_plan([op])
        ops.check_op_is_safe(op)
        self.executed.append(op)
        if op["kind"] == "ssh-cli":
            cmd = op["command"]
            if cmd.startswith("vserver audit delete"):
                if self.audit_delete_failures:
                    self.audit_delete_failures -= 1
                    raise RuntimeError("Job failed: Final consolidation is in progress")
                self.audit_present, self.order = False, [*self.order, "audit-delete"]
            elif cmd.startswith("vserver audit disable"):
                if not self.audit_enabled and self.refuse_second_disable:
                    raise RuntimeError('Cannot disable auditing for Vserver "fsxsvm03". Reason: Auditing is already disabled for this Vserver.')
                self.audit_enabled, self.order = False, [*self.order, "audit-disable"]
            elif cmd.startswith("vserver audit rotate-log"):
                if not self.audit_enabled:  # what ONTAP says (first FM1 teardown)
                    raise RuntimeError('Cannot rotate audit log for Vserver "fsxsvm03". Reason: Auditing is not enabled for this Vserver.')
                self.order.append("audit-rotate")
        elif op["kind"] == "ontap-rest" and op["method"] == "DELETE" and op["path"].startswith("/api/storage/volumes/"):
            key = op["path"].rsplit("/", 1)[1]
            if self.refuse_volume_deletes:
                self.refuse_volume_deletes -= 1
                exc = RuntimeError(f"Cannot delete volume {self.volumes[key]['name']!r} because it is associated with the following object store NAS buckets")
                exc.kind, exc.status_code = "job-failed", 500  # type: ignore[attr-defined]
                raise exc
            if any(self.access_points_of(key)):
                raise RuntimeError("the volume still has an access point; the teardown did not wait")
            vol = self.volumes.pop(key)
            self.order.append(f"volume-delete:{vol['name']}")
            self.queue.append({"name": f"{vol['name']}_{next(self.counter)}", "vserver": SVM, "delete_time": self.clock.now().isoformat()})
        elif op["kind"] == "ontap-rest" and op["path"] == "/api/private/cli/volume/recovery-queue/purge":
            self.queue = [q for q in self.queue if q["name"] != op["body"]["volume"]]
        elif op["kind"] == "aws-cli" and op["argv"][2] == "detach-and-delete-s3-access-point":
            self.access_points.discard(op["argv"][op["argv"].index("--name") + 1])
            if self.ap_delete_lag:
                self.deleting_aps.add(op["argv"][op["argv"].index("--name") + 1])
            self.order.append(f"ap-delete:{op['argv'][op['argv'].index('--name') + 1]}")

    def access_points_of(self, volume_uuid: str) -> list[str]:
        return [a for a in self.deleting_aps if self.volumes.get(volume_uuid, {}).get("name") == "p6f_ap1"]

    # backend interface
    def recovery_queue(self, vserver: str) -> list[dict]:
        return [dict(q) for q in self.queue if q["vserver"] == vserver]

    def audit_exists(self, vserver: str) -> bool:  # noqa: ARG002
        if self.audit_show_lag:  # ONTAP answers 202 to a delete and the show keeps finding it for a while
            self.audit_show_lag -= 1
            return True
        return self.audit_present

    def exists(self, entry: dict) -> bool:
        if entry["kind"] in {"ontap-volume"}:
            return entry["uuid"] in self.volumes or any(q["name"].startswith(entry["name"] + "_") for q in self.queue)
        if entry["kind"] == "s3-access-point":
            if self.ap_delete_lag and entry["name"] not in self.access_points:
                self.ap_delete_lag -= 1
                self.deleting_aps.discard(entry["name"]) if not self.ap_delete_lag else None
                return True
            self.deleting_aps.discard(entry["name"])
            return entry["name"] in self.access_points
        if entry["kind"] == "ontap-vserver-audit":
            return self.audit_present
        return False


def _add(m: td.Manifest, kind: str, name: str, uuid: str, **extra) -> str:
    eid = m.plan(kind, name, **extra)
    m.confirm(eid, uuid=uuid, readback=lambda: {"name": name, "uuid": uuid})
    return eid


@pytest.fixture
def built(tmp_path: Path):
    clock = Clock()
    world = World(clock)
    manifest = td.Manifest(tmp_path / "manifest.jsonl", MID, now=clock.now, prefix="p6f_")
    world.volumes[UUID_A] = {"name": "p6f_ap1"}
    world.volumes[UUID_B] = {"name": "p6f_audit"}
    world.access_points.add("p6f-ap1")
    world.audit_present = world.audit_enabled = True
    # Entries are recorded in creation order: the volumes first, then what depends on them.
    _add(manifest, "ontap-volume", "p6f_audit", UUID_B, vserver=SVM)
    _add(manifest, "ontap-vserver-audit", "p6f_audit", SVM_UUID, vserver=SVM, destination_volume="p6f_audit")
    _add(manifest, "ontap-volume", "p6f_ap1", UUID_A, vserver=SVM)
    _add(manifest, "s3-access-point", "p6f-ap1", "ap-0001", volume="p6f_ap1")
    _add(manifest, "ontap-sacl", "p6f_ap1", UUID_A, vserver=SVM)
    manifest.record_export(["raw/export-0.json"])
    return clock, world, manifest


def _export(artifacts=("raw/audit-final.xml",)):
    return lambda entry: list(artifacts)


# --- order -------------------------------------------------------------------------------------------------------


def test_the_access_point_is_deleted_before_its_volume_and_the_audit_before_its_destination(built) -> None:
    clock, world, m = built
    report = td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep, audit_export=_export())
    assert report.stopped_reason is None, report.stopped_reason
    order = world.order
    assert order.index("ap-delete:p6f-ap1") < order.index("volume-delete:p6f_ap1")
    assert order.index("audit-delete") < order.index("volume-delete:p6f_audit")
    assert order.index("audit-rotate") < order.index("audit-disable") < order.index("audit-delete")
    assert world.queue == []  # each deleted volume's recovery queue entry was purged by exact name


def test_the_plan_lists_the_steps_in_that_order(built) -> None:
    _, _, m = built
    plan = td.build_teardown_plan(m)
    text = [ops.render(o) for o in plan.ops]
    first_volume = next(i for i, line in enumerate(text) if line.startswith("DELETE /api/storage/volumes/"))
    ap = next(i for i, line in enumerate(text) if "detach-and-delete-s3-access-point" in line)
    audit_delete = next(i for i, line in enumerate(text) if "vserver audit delete" in line)
    assert ap < first_volume and audit_delete < first_volume
    assert [e["kind"] for e in plan.entries][:3] == ["s3-access-point", "ontap-vserver-audit", "ontap-sacl"]


def test_deleting_a_volume_under_a_live_access_point_or_audit_is_refused(built) -> None:
    _, _, m = built
    volume = next(e for e in m.created() if e["name"] == "p6f_ap1" and e["kind"] == "ontap-volume")
    with pytest.raises(guards.GuardError, match="access point"):
        td.check_volume_delete_allowed(m, volume)
    audit_volume = next(e for e in m.created() if e["name"] == "p6f_audit" and e["kind"] == "ontap-volume")
    with pytest.raises(guards.GuardError, match="audit configuration"):
        td.check_volume_delete_allowed(m, audit_volume)
    for entry in m.created():
        if entry["kind"] in {"s3-access-point", "ontap-vserver-audit"}:
            m.record_done(entry["entry_id"])
    td.check_volume_delete_allowed(m, volume)
    td.check_volume_delete_allowed(m, audit_volume)


# --- the Export gate ------------------------------------------------------------------------------------------------


def test_without_an_export_nothing_is_torn_down(tmp_path: Path) -> None:
    clock = Clock()
    world = World(clock)
    m = td.Manifest(tmp_path / "m.jsonl", MID, now=clock.now, prefix="p6f_")
    _add(m, "s3-access-point", "p6f-ap1", "ap-0001", volume="p6f_ap1")
    with pytest.raises(td.ExportMissing):
        td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep)
    assert world.executed == []


def test_an_audit_configuration_is_not_torn_down_without_the_final_export(built) -> None:
    clock, world, m = built
    report = td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep)  # no audit_export function
    assert report.stopped_reason and "no export function" in report.stopped_reason
    assert world.audit_present, "the audit configuration (and the log it holds) is still there"
    assert not any(c["command"].startswith("vserver audit delete") for c in world.executed if c["kind"] == "ssh-cli")


def test_an_export_of_nothing_does_not_unlock_the_delete(built) -> None:
    clock, world, m = built
    report = td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep, audit_export=lambda entry: [])
    assert report.stopped_reason and "Export of nothing" in report.stopped_reason
    assert world.audit_present


# --- "Final consolidation is in progress" (Requirement 7.2) -----------------------------------------------------------


def test_a_failed_audit_delete_is_retried_and_the_volume_waits_for_the_show_to_say_not_found(built) -> None:
    clock, world, m = built
    world.audit_delete_failures = 2
    world.audit_show_lag = 2
    report = td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep, audit_export=_export())
    assert report.stopped_reason is None, report.stopped_reason
    deletes = [c for c in world.executed if c["kind"] == "ssh-cli" and c["command"].startswith("vserver audit delete")]
    assert len(deletes) == 3  # two failures, then the one that held
    assert world.order.index("audit-delete") < world.order.index("volume-delete:p6f_audit")
    assert clock.now() - T0 >= timedelta(seconds=td.AUDIT_RETRY_SECONDS * 4)  # waited between attempts and for the show


def test_an_audit_that_the_show_still_finds_blocks_the_volume_delete(built) -> None:
    clock, world, m = built
    world.audit_show_lag = 10_000
    report = td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep, audit_export=_export())
    assert report.stopped_reason and "still finds the configuration" in report.stopped_reason
    assert not any(o.startswith("volume-delete:p6f_audit") for o in world.order)


def test_other_errors_are_not_retried(built) -> None:
    clock, world, m = built

    def execute(op: dict):
        if op["kind"] == "ssh-cli" and op["command"].startswith("vserver audit disable"):
            raise RuntimeError("Permission denied")
        return world.execute(op)

    report = td.run_teardown(m, world, execute, now=clock.now, sleep=clock.sleep, audit_export=_export())
    assert report.stopped_reason and "Permission denied" in report.stopped_reason
    assert clock.now() == T0  # no wait: not a "Final consolidation" failure


def test_the_retry_gives_up_after_the_bound_and_says_so(built) -> None:
    clock, world, m = built
    world.audit_delete_failures = 1000
    report = td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep, audit_export=_export())
    assert report.stopped_reason and td.AUDIT_RETRY_PHRASE in report.stopped_reason


# --- confirmation (P9) and the profile -----------------------------------------------------------------------------------


def test_teardown_is_complete_only_after_two_spaced_not_found_rounds_over_every_entry(built) -> None:
    clock, world, m = built
    td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep, audit_export=_export())
    verdict = td.verify_teardown(m, world, now=clock.now, sleep=clock.sleep)
    # The recovery queue is purged, the access point and audit configuration are gone, the volumes are not in the world.
    assert verdict.complete and verdict.still_present == []
    # A world that still lists the access point is not complete.
    world.access_points.add("p6f-ap1")
    again = td.verify_teardown(m, world, now=clock.now, sleep=clock.sleep)
    assert not again.complete and "p6f-ap1" in again.still_present


def test_names_are_checked_against_the_profile_of_the_manifest(tmp_path: Path) -> None:
    clock = Clock()
    m = td.Manifest(tmp_path / "m.jsonl", MID, now=clock.now, prefix="p6f_")
    with pytest.raises(guards.GuardError):
        m.plan("ontap-volume", "p5m_vol1", vserver=SVM)
    with pytest.raises(guards.GuardError):
        m.plan("s3-access-point", "p6f_ap1")  # the AWS spelling has a hyphen
    with pytest.raises(guards.GuardError):
        m.plan("s3-bucket", "other-bucket")
    m.plan("s3-bucket", "p6f-evidence-copy")
    default = td.Manifest(tmp_path / "d.jsonl", "p5-m1-20261120", now=clock.now)
    with pytest.raises(guards.GuardError):
        default.plan("ontap-volume", "p6f_vol1", vserver=SVM)  # the second pillar's profile refuses the third's names


def test_a_destructive_step_needs_the_manifest_uuid_under_this_profile(built) -> None:
    _, _, m = built
    entry = next(e for e in m.created() if e["kind"] == "s3-access-point")
    wrong = {**entry, "uuid": "ap-9999"}
    with pytest.raises(guards.GuardError):
        td._check_entry_step("s3-access-point-delete", wrong, m.created(), "p6f_")  # noqa: SLF001
    td._check_entry_step("s3-access-point-delete", entry, m.created(), "p6f_")  # noqa: SLF001


def test_the_shared_kinds_keep_their_order_and_the_new_ones_have_a_place() -> None:
    core = ["snapmirror", "ontap-clone", "ontap-volume", "fsx-volume", "fsx-backup", "recovery-point", "svm-peer", "export-policy", "svm", "restore-testing-plan", "stack"]
    assert [k for k in td.KIND_ORDER if k in core] == core
    for kind in ("s3-access-point", "ontap-vserver-audit", "ontap-sacl", "ontap-security-login", "ontap-local-user", "cifs-server", "s3-bucket", "cloudtrail-trail", "nfs-v4-acl-setting"):
        assert kind in td.KIND_ORDER
    assert td.KIND_ORDER.index("cifs-server") < td.KIND_ORDER.index("svm") < td.KIND_ORDER.index("s3-bucket")
    with pytest.raises(td.ManifestError):
        td.register_step_builder("ontap-volume", lambda e, r: [])  # noqa: ARG005
    with pytest.raises(td.ManifestError):
        td.register_step_builder("not-ordered", lambda e, r: [])  # noqa: ARG005


def test_each_new_kind_builds_real_operations(tmp_path: Path) -> None:
    clock = Clock()
    m = td.Manifest(tmp_path / "m.jsonl", MID, now=clock.now, prefix="p6f_")
    payload = tmp_path / "delete.json"
    payload.write_text('{"Objects": [{"Key": "p6f_k0001"}]}', encoding="utf-8")
    _add(m, "ontap-security-login", "p6f_audit_user", SVM_UUID)
    _add(m, "cifs-server", "p6f_cifs1", SVM_UUID)
    _add(m, "s3-bucket", "p6f-evidence-copy", "bucket-1", delete_payload=str(payload))
    _add(m, "cloudtrail-trail", "p6f-fallback-trail", "trail-1")
    _add(m, "nfs-v4-acl-setting", "nfsv4-acl@fsxsvm03", SVM_UUID, previous_acl_enabled=False)
    plan = td.build_teardown_plan(m)
    ops.assert_real_plan(plan.ops)
    for op in plan.ops:
        ops.check_op_is_safe(op)
    text = "\n".join(ops.render(o) for o in plan.ops)
    assert "DELETE /api/security/accounts/<uuid-of:p6f_audit_user>/p6f_audit_user" in text
    assert "aws s3api delete-bucket --bucket p6f-evidence-copy" in text and "aws cloudtrail delete-trail --name p6f-fallback-trail" in text
    assert '"acl_enabled": false' in text
    kinds = [e["kind"] for e in plan.entries]
    assert kinds.index("ontap-security-login") < kinds.index("cifs-server") < kinds.index("s3-bucket") < kinds.index("nfs-v4-acl-setting")


def test_entries_sharing_an_svm_uuid_pass_the_teardown_gate(tmp_path: Path) -> None:
    """The UNIX user and both NFSv4 ACL switches carry fsxsvm03's UUID; the local user and the CIFS server carry p6f_svm1's."""
    import json as _json  # noqa: PLC0415

    from benchmarks.forensics import fm_guards  # noqa: PLC0415
    from benchmarks.recovery import guards as rguards  # noqa: PLC0415
    from benchmarks.recovery import teardown as td  # noqa: PLC0415
    svm03, svm1 = "11111111-2222-3333-4444-aaaaaaaaaaa3", "11111111-2222-3333-4444-aaaaaaaaaaa1"
    rows = [
        ("e1", "nfs-v4-acl-setting", "nfsv4-acl@fsxsvm03", svm03, {"previous_acl_enabled": False}),
        ("e2", "nfs-v4-acl-setting", "nfsv41-acl@fsxsvm03", svm03, {"previous_acl_enabled": False, "version": "4.1"}),
        ("e3", "ontap-unix-user", "p6f_apuser", svm03, {}),
        ("e4", "cifs-server", "p6f_cifs1", svm1, {"vserver": "p6f_svm1"}),
        ("e5", "ontap-local-user", "p6f_apuser", svm1, {"sid": "S-1-5-21-1-2-3-1000"}),
    ]
    path = tmp_path / "teardown-manifest-fm1.jsonl"
    with path.open("w") as f:
        f.write(_json.dumps({"event": "header", "measurement_id": "p6-fm1-20261122"}) + "\n")
        for eid, kind, name, uuid, extra in rows:
            f.write(_json.dumps({"event": "entry", "entry_id": eid, "kind": kind, "name": name, "state": "planned", **extra}) + "\n")
            f.write(_json.dumps({"event": "entry", "entry_id": eid, "state": "created", "uuid": uuid}) + "\n")
    m = td.Manifest(path, "p6-fm1-20261122", prefix="p6f_")
    plan = td.build_teardown_plan(m)
    gate = rguards.PlanGate()
    gate.start(gate.register_dry_run(plan.ops))
    for e in plan.entries:
        for _label, step in td._real_steps(e):  # noqa: SLF001
            for o in step:
                real = o.as_plan()
                fm_guards.check_op(real, created_uuids=[svm03, svm1], client_ids=[], teardown=True)
                gate.authorize(real, plan.bindings)
    assert gate._position == len(plan.ops) == 5  # noqa: SLF001


def test_a_local_user_delete_names_a_manifest_svm_and_a_sid() -> None:
    import pytest  # noqa: PLC0415

    from benchmarks.forensics import fm_guards  # noqa: PLC0415
    from benchmarks.recovery.ops import Op  # noqa: PLC0415
    svm = "11111111-2222-3333-4444-aaaaaaaaaaa1"
    ok = Op("ontap-rest", method="DELETE", path=f"/api/protocols/cifs/local-users/{svm}/S-1-5-21-1-2-3-1000").as_plan()
    fm_guards.check_op(ok, created_uuids=[svm], client_ids=[], teardown=True)
    for bad in (f"/api/protocols/cifs/local-users/{svm}/Administrator", "/api/protocols/cifs/local-users/99999999-8888-7777-6666-5555555555aa/S-1-5-21-1-2-3-1000"):
        with pytest.raises(fm_guards.FmGuardError):
            fm_guards.check_op(Op("ontap-rest", method="DELETE", path=bad).as_plan(), created_uuids=[svm], client_ids=[], teardown=True)



def test_a_teardown_stopped_after_its_disable_takes_the_refused_rotation_as_done(built) -> None:
    clock, world, m = built
    world.audit_enabled = False  # an earlier attempt disabled it and stopped at the rotation
    report = td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep, audit_export=_export())
    assert report.stopped_reason is None, report.stopped_reason
    assert "audit-rotate" not in world.order and world.order.index("audit-delete") < world.order.index("volume-delete:p6f_audit")



def test_the_volume_of_an_access_point_is_deleted_only_after_the_access_point_is_gone(built) -> None:
    clock, world, m = built
    world.ap_delete_lag = 3
    report = td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep, audit_export=_export())
    assert report.stopped_reason is None, report.stopped_reason
    assert world.ap_delete_lag == 0 and "volume-delete:p6f_ap1" in world.order


def test_a_refused_volume_delete_is_sent_again_by_the_next_teardown(built) -> None:
    clock, world, m = built
    world.refuse_volume_deletes = 1
    first = td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep, audit_export=_export())
    assert first.stopped_reason and "object store NAS buckets" in first.stopped_reason
    refused = [e for e in m.entries() if e["name"] == "p6f_ap1" and e["kind"] == "ontap-volume"][0]
    assert refused.get("deleted_at") is None and refused.get("delete_refused_at")
    second = td.run_teardown(m, world, world.execute, now=clock.now, sleep=clock.sleep, audit_export=_export())
    assert second.stopped_reason is None, second.stopped_reason
    assert "volume-delete:p6f_ap1" in world.order and world.queue == []


def test_every_named_step_of_every_registered_kind_is_a_known_destructive_operation() -> None:
    """A builder's step names come from the registry itself, so a new kind cannot reach a real teardown with an unlisted name."""
    sample = {"name": "p6f_x", "vserver": SVM, "sid": "S-1-5-21-1-2-3-1000", "previous_acl_enabled": False, "delete_payload": "/tmp/p6f-x.json"}
    for kind, builder in td._EXTRA_STEP_BUILDERS.items():  # noqa: SLF001
        entry = {**sample, "name": "p6f-x"} if kind in guards.AWS_NAMED_KINDS else sample
        for name, _ops in builder(entry, "11111111-2222-3333-4444-aaaaaaaaaaa1"):
            assert not name or name in guards.DESTRUCTIVE_OPS, f"{kind}: {name!r} is not in DESTRUCTIVE_OPS"
