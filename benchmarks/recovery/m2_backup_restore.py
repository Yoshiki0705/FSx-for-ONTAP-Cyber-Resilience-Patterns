"""M2 driver (task 6): FSx backup creation time and restore from a backup, by data size.

Follows the M1 driver (plan gate, blocks, state, Teardown_Manifest, heartbeat, caffeinate, read retries,
writes never repeated) and adds what M2 needs: FSx API volumes, ``create-backup`` and
``create-volume-from-backup`` with the options spelled out, deletion with ``SkipFinalBackup=true`` and an
exact-name recovery-queue purge in the run itself, and the maintainer's decision (b) of 2026-11-20:
**the Measurement_Client is stopped while a restore runs** and started again for the content checks.

One series ``k`` (g50, g10l, g10s, g1; the largest first) is::

    k:cycle:1     volume v1 -> data -> backup (timed, the restore source) -> delete v1 + purge
    k:restore:1-4 stop client -> quiet gate -> create-volume-from-backup (T4) -> poll FSx (client stopped, <= 4 h)
                  -> CREATED -> export policy -> start client -> mount, first read, quick check (T5), full check
                  -> umount -> delete restored volume + purge
    k:cycle:2-4   three more volumes of the same shape, each backed up once (the spread of the backup time)

Time of a restore. ``S_restore = (CREATED seen - T4) + (T5 - mount start)``. The first part is on the operator
clock (resolution = the poll interval), the second on the client clock. The window between CREATED and the
mount command (export policy, starting the client, SSM dispatch) is the client's and is not in S_restore;
``client_start_seconds`` is recorded as its own interval and ``client_stop_seconds`` in ``config``.

Usage (``P5_PRIVATE_DIR`` must be set)::

    python3 -m benchmarks.recovery.m2_backup_restore dry-run [--stages g50,g10l,g10s,g1]
    python3 -m benchmarks.recovery.m2_backup_restore run --plan-id <sha256>
    python3 -m benchmarks.recovery.m2_backup_restore status | inspect | export | teardown | verify
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import logging
import re
import subprocess  # noqa: S404 - git and aws --version with argument lists
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from benchmarks.recovery import guards, ops, teardown
from benchmarks.recovery import m0_capability as m0
from benchmarks.recovery import m1_measure as m1
from benchmarks.recovery.common import (
    HEARTBEAT_SECONDS,
    TIMESTAMP_RESOLUTION_CAVEAT,
    Heartbeat,
    RecordError,
    iso_utc,
    keep_awake,
    make_group,
    parse_utc,
    private_dir,
    read_with_backoff,
    utc_now,
    write_run_record,
)

logger = logging.getLogger("m2")
MID = "p5-m2-20261120"
STACK = "p5m-m2-20261120-client"
EXPORT_POLICY = "p5m_m2_policy"
SVM = m0.SVM
REPS = 4
CYCLES = 4  # volumes per size: v1 is the restore source, v2 to v4 only give backup-create samples
CLIENT_HOURLY_USD = 0.17  # c7gn.large 0.1574 + EBS about 0.013 per hour (cheap-cost.md, 2026-11-18); an estimate
BACKUP_STORAGE_USD_PER_GIB = 0.05 / 30 * 3  # FSx backup storage, up to 3 days kept (cheap-cost.md)
POLL_SECONDS = 10
RESTORE_WAIT_LIMIT_SECONDS = 4 * 3600  # decision of 2026-11-20: keep the 4-hour limit
BACKUP_WAIT_LIMIT_SECONDS = 4 * 3600
STEP_WAIT_LIMIT_SECONDS = 15 * 60  # instance state, SSM registration, volume deletion
QUEUE_WAIT_LIMIT_SECONDS = 15 * 60
ORDER = ("g50", "g10l", "g10s", "g1")  # the largest first (task 6.1)
PROFILE = {"g50": (50, "large-file"), "g10l": (10, "large-file"), "g10s": (10, "small-file"), "g1": (1, "large-file")}
VARIANT_RESTORE, VARIANT_BACKUP = "backup-restore", "backup-create"
LEDGER_FILE = "cost-ledger.json"


def vol_name(key: str, n: int) -> str:
    """Source volume ``n`` of a series (n=1 is the restore source)."""
    return f"p5m_m2_{key}_v{n}"


def restored_name(key: str, i: int) -> str:
    return f"p5m_m2_{key}_r{i}"


def backup_name(key: str, n: int) -> str:
    """Name of the Teardown_Manifest entry of the backup (a backup has no name of its own)."""
    return f"{vol_name(key, n)}_backup"


def series(key: str, name: str) -> m1.Series:
    gib, profile = PROFILE[key]
    return m1.Series(key, name, gib, profile)


def manifest_path(key: str, n: int) -> str:
    """Client-side file manifest of source volume ``n``; the restored volumes are checked against ``n=1``."""
    return f"/root/man_{key}.json" if n == 1 else f"/root/man_{key}_v{n}.json"


def parse_stages(text: str) -> list[str]:
    keys = [k.strip() for k in text.split(",") if k.strip()]
    for k in keys:
        if k not in PROFILE:
            raise ValueError(f"unknown series {k!r}")
    return keys


def peak_ssd_gib(key: str) -> float:
    """The most SSD this series holds at one time: one volume of ``size_mb`` (the source is deleted and purged before a restore)."""
    return series(key, vol_name(key, 1)).size_mb / 1024


def check_ssd_plan(key: str, *, restoring: bool) -> None:
    """Requirement 5.6: held data (including the restored volume's explicit size) stays within 100 GiB; else the Approval_Gate."""
    size = peak_ssd_gib(key)
    guards.check_data_limits(datasets_gib=[] if restoring else [PROFILE[key][0]], recovery_queue_gib=0.0, snapshot_gib=0.0, clone_gib=0.0,
                             restored_gib=size if restoring else 0.0)  # fmt: skip
    if size > guards.TOTAL_DATA_LIMIT_GIB:
        raise guards.GuardError(f"{key}: volume size {size:g} GiB is above {guards.TOTAL_DATA_LIMIT_GIB} GiB; goes to the Approval_Gate")


def cycle_estimate_usd(key: str) -> float:
    """Expected cost of a cycle block: client hours (write, backup wait, delete) plus backup storage."""
    gib = PROFILE[key][0]
    return round((0.5 + 0.03 * gib) * CLIENT_HOURLY_USD + gib * BACKUP_STORAGE_USD_PER_GIB, 4)


def restore_estimate_usd(key: str) -> float:
    """Expected cost of a restore block: the client runs only for the content checks (the restore is waited out with it stopped)."""
    gib = PROFILE[key][0]
    return round((0.25 + 0.012 * gib) * CLIENT_HOURLY_USD, 4)


def restore_timings(
    *, t4: float, t_created: float, mount_start: str, first_read: str | None, quick_done: str, full_done: str | None, full_seconds: float | None,
    call_seconds: float, client_start_seconds: float | None, poll_seconds: float,
) -> dict[str, Any]:  # fmt: skip
    """Timings of one restore. ``S_restore`` leaves out the client's start (decision b); both parts are single-clock intervals."""
    created = max(0.0, t_created - t4)
    tail = max(0.0, (parse_utc(quick_done) - parse_utc(mount_start)).total_seconds())
    t: dict[str, Any] = {
        "t_restore_call_at": iso_utc(datetime.fromtimestamp(t4, UTC)), "t_created_at": iso_utc(datetime.fromtimestamp(t_created, UTC)),
        "t_mount_start_at": mount_start, "t5_quick_check_done_at": quick_done,
        "restore_created_seconds": round(created, 1), "mount_to_t5_seconds": round(tail, 1),
        "s_restore_seconds": round(created + tail, 1), "s_restore_clock_pair": ["operator", "client"],
        "operator_call_seconds": call_seconds,
        "timings_error_ms": poll_seconds * 1000.0 + 2000.0,
    }  # fmt: skip
    if first_read:
        t["t_first_read_at"] = first_read
        t["mount_to_first_read_seconds"] = round(max(0.0, (parse_utc(first_read) - parse_utc(mount_start)).total_seconds()), 1)
    if full_done:
        t["full_check_done_at"] = full_done
    if full_seconds is not None:
        t["full_check_seconds"] = full_seconds
    if client_start_seconds is not None:
        t["client_start_seconds"] = round(client_start_seconds, 1)
    return t


def build_record(
    *, key: str, variant: str, rep: int, of: int, order: int, started_at: str, ended_at: str, timings: dict[str, Any], checks: list[dict[str, Any]],
    result: str, error: dict[str, str] | None, env: dict[str, Any], plan_id: str, caveats: list[str], purpose: str, resources: list[dict[str, str]],
    cost_usd: float, config_extra: dict[str, Any] | None = None,
) -> dict[str, Any]:  # fmt: skip
    """A schema-shaped Run_Record of M2 (the caller writes it)."""
    gib, profile = PROFILE[key]
    return {
        "schema_version": "1", "measurement_id": MID, "run_id": f"{MID}-{variant}-{gib}gib-{profile}-{key}-r{rep:02d}",
        "measurement": "M2", "variant": variant, "purpose": purpose, "started_at": started_at, "ended_at": ended_at, "environment": env,
        "config": {"size_gib": gib, "route": "fsx-api", "order": order, "cold": rep == 1, "repetition": rep, "of": of, "plan_id": plan_id, "series": key,
                   "cache": "remount" if variant == VARIANT_RESTORE else "none", **(config_extra or {})},  # fmt: skip
        "timings": timings, "result": result, "error": error, "checks": checks, "resources": resources,
        "estimated_cost_usd": round(cost_usd, 4), "caveats": caveats,
        "variance": {"group": make_group("M2", variant, f"{gib}gib", profile, "fsx-api")},
    }


class M2(m1.M1):
    """The M2 sequence on top of the M1 plumbing."""

    MID = MID
    STACK = STACK
    EXPORT_POLICY = EXPORT_POLICY
    STATE_FILE = "state-m2.json"
    RESULTS_FILE = "results-m2.json"
    MANIFEST_FILE = "teardown-manifest-m2.jsonl"
    JOB_TIMEOUT_SECONDS = 4 * 3600
    cost_mark = 0.0

    def __init__(self, dry: bool, keys: list[str], plan_id: str | None = None) -> None:
        super().__init__(dry, [], plan_id, REPS)
        self.keys = keys or list(ORDER)
        self.calls_path = self.base / "calls-m2.jsonl"
        self.shared = guards.SharedCostLedger(private_dir() / "measurements" / "phase5" / LEDGER_FILE)
        self.client_up = bool(self.state.get("client_up", True))
        self.cost_mark = 0.0
        self.last_client_times: dict[str, float] = {}
        if not self.dry:
            m1_state = private_dir() / "measurements" / "phase5" / m0.MID / "state-m1.json"
            m1_spent = float(json.loads(m1_state.read_text()).get("cost_usd", 0.0)) + 0.1 if m1_state.exists() else 0.1
            self.shared.seed(m0.MID, m1_spent)  # M1 and task 4 (an estimate), so the cumulative ceiling sees them

    # -- state helpers ----------------------------------------------------------------------------
    def persist(self) -> None:
        if not self.dry:
            self.save_state()

    def once(self, key: str, fn: Any) -> Any:
        """Run a sub-step of a block once; a resumed block skips the ones that finished. A dry-run lists every one."""
        if self.flag(key):
            return None
        out = fn()
        self.set_flag(key)
        return out

    @property
    def instance(self) -> str:
        return m0._s("instance-id", "id")  # noqa: SLF001

    # -- Measurement_Client: running time and stop/start -----------------------------------------------
    def running_seconds(self) -> float:
        c = self.state.get("client", {})
        total = float(c.get("seconds", 0.0))
        return total + (time.time() - float(c["up_since"]) if c.get("up_since") else 0.0)

    def _client_up(self, now: float) -> None:
        c = self.state.setdefault("client", {})
        if c.get("up_since"):  # up again without a recorded stop (a client replaced without a delete step): count the running interval first
            c["seconds"] = round(float(c.get("seconds", 0.0)) + now - float(c["up_since"]), 1)
        c.update(up_since=now)
        self.state["client_up"] = self.client_up = True
        self.persist()

    def _client_down(self, now: float) -> None:
        c = self.state.setdefault("client", {})
        if c.get("up_since"):
            c["seconds"] = round(float(c.get("seconds", 0.0)) + now - float(c["up_since"]), 1)
        c["up_since"] = None
        self.state["client_up"] = self.client_up = False
        self.persist()

    def instance_state(self) -> str:
        ec2 = self.sess.client("ec2")
        iid = self.swaps()[self.instance]
        r = read_with_backoff(lambda: ec2.describe_instances(InstanceIds=[iid]), "EC2 describe-instances")
        return str(r["Reservations"][0]["Instances"][0]["State"]["Name"])

    def wait_instance(self, want: str) -> None:
        for _ in range(STEP_WAIT_LIMIT_SECONDS // 5):
            if self.instance_state() == want:
                return
            time.sleep(5)
        raise SystemExit(f"the client did not reach {want} within {STEP_WAIT_LIMIT_SECONDS} s")

    def wait_client_online(self) -> None:
        ssm = self.sess.client("ssm")
        iid = self.swaps()[self.instance]
        for _ in range(STEP_WAIT_LIMIT_SECONDS // 10):
            info = read_with_backoff(lambda: ssm.describe_instance_information(Filters=[{"Key": "InstanceIds", "Values": [iid]}]), "SSM describe-instance-information")["InstanceInformationList"]
            if info and info[0]["PingStatus"] == "Online":
                return
            time.sleep(10)
        raise SystemExit("the client did not come online in Session Manager")

    def reconcile_client(self) -> None:
        """Trust the instance's real state over the saved flag (a run can die between the call and the save)."""
        if "<id:instance-id>" not in self.swaps() and self.instance not in self.swaps():
            return
        try:
            real = self.instance_state()
        except Exception as exc:  # noqa: BLE001 - the saved flag stays; the next step then fails visibly
            logger.warning("client state not read: %s", exc)
            return
        up = real in {"running", "pending"}
        if up != self.client_up:
            logger.warning("the client is %s but the state says %s; using the real state", real, "up" if self.client_up else "stopped")
            (self._client_up if up else self._client_down)(time.time())

    def ensure_client(self, up: bool, label: str) -> float | None:
        """Start or stop the client as its own timed step; returns the seconds it took (None when nothing was needed)."""
        if self.client_up == up:
            return None
        op = (ops.ec2_start_instance if up else ops.ec2_stop_instance)(self.instance)[0]
        t0 = time.monotonic()
        res = self.step(f"{label}-{'start' if up else 'stop'}-client", m0.aws_op(*op.argv[1:]), route="cloudformation")
        if self.dry:
            self.client_up = up
            return None
        if res["outcome"] != "ok":
            raise SystemExit(f"client {'start' if up else 'stop'} failed: {res}")
        if up:
            self._client_up(time.time() - (time.monotonic() - t0))
            self.wait_instance("running")
            self.wait_client_online()
        else:
            self.wait_instance("stopped")
            self._client_down(time.time())
        took = round(time.monotonic() - t0, 1)
        self.state.setdefault("client_steps", []).append({"label": label, "to": "up" if up else "stopped", "seconds": took, "at": iso_utc(utc_now())})
        self.persist()
        self.last_client_times["start" if up else "stop"] = took
        return took

    # -- cost -------------------------------------------------------------------------------------------
    def cost_check(self, estimate: float) -> None:
        if not self.dry:
            self.shared.check(self.MID, estimate)

    def cost_begin(self) -> None:
        self.cost_mark = self.running_seconds() if not self.dry else 0.0

    def cost_actual(self, extra_usd: float = 0.0) -> float:
        """Client hours since ``cost_begin`` times the rate, plus ``extra_usd`` (backup storage)."""
        return round((self.running_seconds() - self.cost_mark) / 3600 * CLIENT_HOURLY_USD + extra_usd, 4) if not self.dry else 0.0

    # -- FSx waits ----------------------------------------------------------------------------------------
    def fsx(self) -> Any:
        return self.sess.client("fsx")

    def volume_names(self) -> set[str]:
        fsx = self.fsx()
        vols = read_with_backoff(lambda: fsx.describe_volumes(Filters=[{"Name": "file-system-id", "Values": [self.fs_id]}]), "FSx describe-volumes")["Volumes"]
        return {v["Name"] for v in vols}

    def wait_restored(self, volume_id: str) -> tuple[str, float, bool]:
        """Poll the restored volume every 10 s with the client stopped; returns (Lifecycle, time first seen, timed_out)."""
        fsx = self.fsx()
        started = time.monotonic()
        self.activity = f"waiting for restore of {volume_id} (client stopped, limit {RESTORE_WAIT_LIMIT_SECONDS} s)"
        while True:
            vol = read_with_backoff(lambda: fsx.describe_volumes(VolumeIds=[volume_id]), "FSx describe-volumes")["Volumes"][0]
            seen = time.time()
            if vol["Lifecycle"] in guards.TERMINAL_STATES:
                return vol["Lifecycle"], seen, False
            if time.monotonic() - started >= RESTORE_WAIT_LIMIT_SECONDS:
                return vol["Lifecycle"], seen, True
            time.sleep(POLL_SECONDS)

    def wait_terminal_after_timeout(self, volume_id: str) -> str:
        fsx = self.fsx()
        poll = lambda: read_with_backoff(lambda: fsx.describe_volumes(VolumeIds=[volume_id]), "FSx describe-volumes")["Volumes"][0]["Lifecycle"]  # noqa: E731
        return guards.wait_for_terminal_after_timeout(poll, now=time.monotonic, sleep=time.sleep)

    def wait_backup(self, backup_id: str) -> tuple[str, float]:
        fsx = self.fsx()
        started = time.monotonic()
        self.activity = f"waiting for backup {backup_id} (limit {BACKUP_WAIT_LIMIT_SECONDS} s)"
        while True:
            b = read_with_backoff(lambda: fsx.describe_backups(BackupIds=[backup_id]), "FSx describe-backups")["Backups"][0]
            seen = time.time()
            if b["Lifecycle"] in {"AVAILABLE", "FAILED", "DELETED"}:
                return b["Lifecycle"], seen
            if time.monotonic() - started >= BACKUP_WAIT_LIMIT_SECONDS:
                raise SystemExit(f"backup {backup_id} still {b['Lifecycle']} after {BACKUP_WAIT_LIMIT_SECONDS} s; stop and look")
            time.sleep(POLL_SECONDS)

    def wait_volume_gone(self, volume_id: str) -> None:
        fsx = self.fsx()
        for _ in range(STEP_WAIT_LIMIT_SECONDS // 10):
            try:
                vols = read_with_backoff(lambda: fsx.describe_volumes(VolumeIds=[volume_id]), "FSx describe-volumes")["Volumes"]
            except fsx.exceptions.VolumeNotFound:
                return
            if not vols or vols[0]["Lifecycle"] == "DELETED":
                return
            if vols[0]["Lifecycle"] == "FAILED":
                raise SystemExit(f"deleting {volume_id} ended FAILED; stop and look")
            time.sleep(10)
        raise SystemExit(f"{volume_id} is still there {STEP_WAIT_LIMIT_SECONDS} s after the delete call")

    # -- volumes: create, retire ----------------------------------------------------------------------------
    def create_volume(self, tag: str, s: m1.Series) -> None:
        """FSx API create (CopyTagsToBackups and the Measurement_Tag), then the ONTAP settings and the NFS mount."""
        svm_id = self.baseline["fsxsvm03_users"]["svm_id"]
        ovol = m0._s(s.vol, "ontap-uuid-of")  # noqa: SLF001
        existing = [e for e in self.manifest.live() if e["name"] == s.vol and e["kind"] == "fsx-volume"]
        if existing:
            if not self.dry:
                self.bind(ovol, str(existing[0].get("ontap_uuid") or self.swaps().get(ovol, "")))
        else:
            entry = None
            if not self.dry:
                if s.vol in self.volume_names():
                    raise SystemExit(f"{s.vol} already exists in FSx but not in the manifest; stop and look")
                entry = self.manifest.plan("fsx-volume", s.vol, vserver=SVM)
            vol_op = ops.fsx_create_volume(s.vol, svm_id, s.size_mb, f"/{s.vol}", measurement_id=self.MID)[0]
            r = self.step(f"{tag}-up-fsx-volume", m0.aws_op(*vol_op.argv[1:]), route="fsx-api")  # type: ignore[index]
            if not self.dry:
                if r["outcome"] != "ok":
                    raise SystemExit(f"fsx create-volume failed: {r}")
                vol = self.wait_volume(json.loads(r["out"])["Volume"]["VolumeId"])
                self.adopt_volume(entry, s.vol, vol)
        self.patch_volume(tag, s)

    def adopt_volume(self, entry: str | None, name: str, vol: dict[str, Any]) -> None:
        """Confirm the manifest entry after a read-back and bind the FSx and ONTAP identifiers."""
        fsvol, ou = vol["VolumeId"], vol["OntapConfiguration"]["UUID"]
        self.bind(m0._s(name, "ontap-uuid-of"), ou)  # noqa: SLF001
        self.bind(m0._s(name), fsvol)  # noqa: SLF001
        self.manifest.confirm(entry, uuid=fsvol, readback=lambda: {"name": vol["Name"], "uuid": vol["VolumeId"]})
        self.manifest._append({"event": "entry", "entry_id": entry, "ontap_uuid": ou})  # noqa: SLF001

    def patch_volume(self, tag: str, s: m1.Series) -> None:
        ovol = m0._s(s.vol, "ontap-uuid-of")  # noqa: SLF001
        patch = {"nas": {"export_policy": {"name": self.EXPORT_POLICY}}, "snapshot_policy": {"name": "none"}, "autosize": {"mode": "off"}, "tiering": {"policy": "none"}}
        if not self.dry:
            self.ensure_alive()
        self.step(f"{tag}-up-volume-settings", ops._rest("PATCH", f"/api/storage/volumes/{ovol}", body=patch), route="rest-patch")  # noqa: SLF001

    def retire_volume(self, tag: str, name: str) -> None:
        """Delete through the FSx API with SkipFinalBackup=true, then purge this volume's recovery-queue entry (exact name)."""
        ref = m0._s(name)  # noqa: SLF001
        entry = None
        if not self.dry:
            entry = next((e for e in self.manifest.live() if e["name"] == name and e["kind"] == "fsx-volume"), None)
            if entry is None:
                entry = next(e for e in self.manifest.created() if e["name"] == name and e["kind"] == "fsx-volume")
            if not entry.get("deleted_at"):
                self.manifest.record_delete(entry["entry_id"])
        if not self.dry and entry.get("purged_at"):
            return
        res = self.step(f"{tag}-delete-volume", ops.fsx_delete_volume(ref)[0], route="fsx-api",
                        guard=None if self.dry else self.guard("volume-delete", "fsx-volume", name))  # fmt: skip
        if not self.dry:
            if res["outcome"] != "ok":
                raise SystemExit(f"delete-volume {name} failed: {res}")
            self.wait_volume_gone(self.swaps()[ref])
            fresh = next(e for e in self.manifest.entries() if e["entry_id"] == entry["entry_id"])
            chosen = self.wait_queue_entry(fresh)
            self.bind(teardown.queue_symbol(name), chosen["name"])
        purge = ops.recovery_queue_purge(SVM, teardown.queue_symbol(name))[0]
        res = self.step(f"{tag}-purge-queue", purge, route="rest-patch", guard=None if self.dry else self.guard("recovery-queue-purge", "fsx-volume", name))
        if not self.dry:
            self.wait_queue_clear(name)
            self.manifest.record_purged(entry["entry_id"], chosen["name"])

    def wait_queue_entry(self, entry: dict[str, Any]) -> dict[str, Any]:
        """The one recovery-queue entry ``<name>_<digits>`` of this volume's deletion (it appears some time after the FSx delete)."""
        last: Exception | None = None
        for _ in range(QUEUE_WAIT_LIMIT_SECONDS // 15):
            try:
                return dict(teardown.select_queue_entry(entry, self.queue(), datetime.now(UTC)))
            except teardown.PurgeAmbiguous as exc:
                last = exc
                time.sleep(15)
        raise SystemExit(f"no single recovery-queue entry for {entry['name']} after {QUEUE_WAIT_LIMIT_SECONDS} s: {last}")

    def wait_queue_clear(self, name: str) -> None:
        for _ in range(QUEUE_WAIT_LIMIT_SECONDS // 10):
            try:
                teardown.verify_queue_clean(self.queue(), names=[name])
                return
            except teardown.PurgeAmbiguous:
                time.sleep(10)
        raise SystemExit(f"the recovery queue still holds {name} after the purge")

    # ======================================================================================
    # The sequence
    # ======================================================================================
    def sequence(self) -> None:
        self.order = int(self.state.get("order", 0)) if not self.dry else 0
        digest = hashlib.sha256(m1.dataset.render_client_tool().encode()).hexdigest()[:12]
        if self.block(f"base-{digest}"):
            self.base_block()
            if not self.dry and not self.state.get("client", {}).get("up_since") and not self.state.get("client", {}).get("seconds"):
                self._client_up(time.time())  # the stack was created with a running instance
            self.end(f"base-{digest}")
        if not self.dry:
            self.reconcile_client()
        for key in self.keys:
            check_ssd_plan(key, restoring=False)
            check_ssd_plan(key, restoring=True)
            self.cycle(key, 1)
            for i in range(1, REPS + 1):
                self.restore_rep(key, i)
            for n in range(2, CYCLES + 1):
                self.cycle(key, n)
        self.ensure_client(False, "final")

    # -- one source volume: data, backup, retire --------------------------------------------------------------
    def cycle(self, key: str, n: int) -> None:
        bid = f"{key}:cycle:{n}"
        if not self.block(bid):
            return
        s = series(key, vol_name(key, n))
        bname = backup_name(key, n)
        tag = f"{key}-v{n}"
        self.cost_check(cycle_estimate_usd(key))
        self.cost_begin()
        self.ensure_client(True, tag)
        if not self.dry:
            self.order += 1
            self.state["order"] = self.order
            self.save_state()
            guards.check_ssd_headroom(capacity_gib=self.baseline["file_system"]["ssd_capacity_gib"], used_gib=self.baseline["ssd_usage"]["storage_used_ssd_gib_approx"],
                                      recovery_queue_gib=0.0, planned_gib=s.size_mb / 1024, restore_volume_gib=0.0)  # fmt: skip
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        man = manifest_path(key, n)
        self.once(f"{bid}:volume", lambda: self.create_volume(tag, s))
        self.ssm(f"{tag}-mount", [self.mount_cmd(s, nfs_dns), f"mountpoint -q {s.mnt} && echo mounted"])
        gen = f"{bid}:data"
        if not self.flag(gen):
            if not self.dry:
                self.wait_quiet()
            params = {"profile": s.profile, "file_size_bytes": s.spec.file_size_bytes, "file_count": s.spec.file_count, "files_per_dir": s.spec.files_per_dir,
                      "max_mib_per_s": m1.CLIENT_IO_MIB_S}  # fmt: skip
            res = self.tool(f"{tag}-generate", "generate", f"{s.mnt}/ds", man, params, timeout_s=4 * 3600)
            if not self.dry:
                out = self.last_json(res)
                if not out.get("ok"):
                    raise SystemExit(f"dataset generation failed: {res.get('stdout')} {res.get('stderr')}")
                self.state.setdefault("datasets", {})[s.vol] = {"manifest_sha256": out["manifest_sha256"], "files": out["files"]}
            self.set_flag(gen)
        self.ssm(f"{tag}-sync", ["sync"])
        started = iso_utc(utc_now())
        backup_id, state_, seen, t0 = "", "", 0.0, 0.0
        bflag = f"{bid}:backup"
        if not self.flag(bflag):
            if not self.dry:
                self.wait_quiet()
                bentry = self.manifest.plan("fsx-backup", bname, note="keep until M3 is done")
            started = iso_utc(utc_now())
            t0 = time.time()
            res = self.step(f"{tag}-create-backup", ops.fsx_create_backup(m0._s(s.vol), self.MID)[0], route="fsx-api")  # noqa: SLF001
            if not self.dry:
                if res["outcome"] != "ok":
                    self.manifest.abandon(bentry)
                    raise SystemExit(f"create-backup failed: {res}")
                backup_id = json.loads(res["out"])["Backup"]["BackupId"]
                self.manifest.confirm(bentry, uuid=backup_id, readback=lambda: self.backup_readback(backup_id, s.vol, bname))
                self.bind(m0._s(bname), backup_id)  # noqa: SLF001
                state_, seen = self.wait_backup(backup_id)
                self.state.setdefault("backups", {})[bname] = {"id": backup_id, "state": state_, "seconds": round(seen - t0, 1), "started_at": started}
            self.set_flag(bflag)
        if not self.dry:
            info = self.state["backups"][bname]
            if not self.flag(f"{bid}:record"):
                self.write_backup_record(key, n, s, info)
                self.set_flag(f"{bid}:record")
            if info["state"] != "AVAILABLE":
                raise SystemExit(f"backup {bname} ended {info['state']}; the source volume is kept; stop and look")
        self.ssm(f"{tag}-umount", ["cd /", f"umount {s.mnt} && echo unmounted"])
        self.once(f"{bid}:retire", lambda: self.retire_volume(tag, s.vol))
        self.end(bid)

    def backup_readback(self, backup_id: str, volume: str, name: str) -> dict[str, Any]:
        b = read_with_backoff(lambda: self.fsx().describe_backups(BackupIds=[backup_id]), "FSx describe-backups")["Backups"][0]
        tags = {t["Key"]: t["Value"] for t in b.get("Tags", [])}
        mine = tags.get("MeasurementId") == self.MID and b["Volume"]["Name"] == volume
        return {"name": name if mine else None, "uuid": b["BackupId"]}

    def write_backup_record(self, key: str, n: int, s: m1.Series, info: dict[str, Any]) -> None:
        ended = iso_utc(max(utc_now(), parse_utc(info["started_at"]) + timedelta(seconds=1)))
        ok = info["state"] == "AVAILABLE"
        timings = {"backup_create_seconds": info["seconds"], "timings_error_ms": POLL_SECONDS * 1000.0 + 2000.0} if ok else {}
        spec = s.spec
        env = self.env2(s, self.last_load, {})
        rec = build_record(
            key=key, variant=VARIANT_BACKUP, rep=n, of=CYCLES, order=self.order, started_at=info["started_at"], ended_at=ended, timings=timings,
            checks=[{"name": "backup_available", "ok": ok}], result="ok" if ok else "error",
            error=None if ok else {"code": f"backup-{info['state'].lower()}", "source": "aws", "message": "the backup did not become AVAILABLE"}, env=env,
            plan_id=self.state.get("plan_id", "0" * 64),
            caveats=[f"volume v{n} of 4 of the same shape; each backup is the first (full) backup of its own volume", "backup_create_seconds: operator clock, polled every 10 s",
                     f"dataset {spec.file_count} files; written through one client, then synced", TIMESTAMP_RESOLUTION_CAVEAT, *self.version_caveats(env), *self.queue_note()],
            purpose="new-condition", resources=[{"kind": "fsx-volume", "ref": s.vol}, {"kind": "fsx-backup", "ref": backup_name(key, n)}],
            cost_usd=self.cost_actual(PROFILE[key][0] * BACKUP_STORAGE_USD_PER_GIB),
            config_extra={"volume_size_mb": s.size_mb, "source_volume_n": n},
        )  # fmt: skip
        self.write_and_charge(rec)

    # -- one restore --------------------------------------------------------------------------------------------
    def restore_rep(self, key: str, i: int) -> None:
        bid = f"{key}:restore:{i}"
        if not self.block(bid):
            return
        name = restored_name(key, i)
        s = series(key, name)
        tag = f"{key}-r{i}"
        src = vol_name(key, 1)
        self.cost_check(restore_estimate_usd(key))
        self.cost_begin()
        self.record_written = False
        self.last_client_times = {}
        try:
            self._restore(key, i, s, tag, src)
        finally:
            if self.record_written:
                self.end(bid)

    def _restore(self, key: str, i: int, s: m1.Series, tag: str, src: str) -> None:
        svm_id = self.baseline["fsxsvm03_users"]["svm_id"]
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        bref = m0._s(backup_name(key, 1))  # noqa: SLF001
        stop_s = self.ensure_client(False, tag)  # decision (b): the client is off while the restore runs
        if not self.dry:
            self.order += 1
            self.state["order"] = self.order
            self.save_state()
            check_ssd_plan(key, restoring=True)
            guards.check_ssd_headroom(capacity_gib=self.baseline["file_system"]["ssd_capacity_gib"], used_gib=self.baseline["ssd_usage"]["storage_used_ssd_gib_approx"],
                                      recovery_queue_gib=0.0, planned_gib=0.0, restore_volume_gib=s.size_mb / 1024)  # fmt: skip
            load = self.wait_quiet()
            clock = self.clocks()
            if s.vol in self.volume_names():
                raise SystemExit(f"{s.vol} already exists in FSx; look before repeating")
            entry = self.manifest.plan("fsx-volume", s.vol, vserver=SVM)
        else:
            load, clock, entry = {}, {}, None
        op = ops.fsx_create_volume_from_backup(bref, s.vol, svm_id, s.size_mb, f"/{s.vol}", measurement_id=self.MID)[0]
        started = iso_utc(utc_now())
        t4 = time.time()
        res = self.step(f"{tag}-create-volume-from-backup", m0.aws_op(*op.argv[1:]), route="fsx-api",
                        guard=None if self.dry else self.guard("volume-restore-from-backup", "fsx-backup", backup_name(key, 1)))  # fmt: skip
        if self.dry:
            self._dry_rest(tag, s, key, nfs_dns)
            return
        self.last_load = load
        if res["outcome"] != "ok":
            self.manifest.abandon(entry)
            self.restore_error(key, i, s, started, {"code": str(res.get("outcome")), "source": "aws", "message": str(res.get("message", ""))[:300]}, clock, "error", stop_s)
            return
        vol_id = json.loads(res["out"])["Volume"]["VolumeId"]
        self.manifest.confirm(entry, uuid=vol_id, readback=lambda: self.volume_readback(vol_id))
        self.bind(m0._s(s.vol), vol_id)  # noqa: SLF001
        lifecycle, t_created, timed_out = self.wait_restored(vol_id)
        if timed_out:
            final = self.wait_terminal_after_timeout(vol_id)
            self.restore_error(key, i, s, started, {"code": "timeout", "source": "script", "message": f"not final after {RESTORE_WAIT_LIMIT_SECONDS} s; Lifecycle then {final}"}, clock, "timeout", stop_s)
            self.retire_if_present(tag, s.vol)
            return
        vol = read_with_backoff(lambda: self.fsx().describe_volumes(VolumeIds=[vol_id]), "FSx describe-volumes")["Volumes"][0]
        if lifecycle != "CREATED":
            self.restore_error(key, i, s, started, {"code": f"lifecycle-{lifecycle.lower()}", "source": "aws", "message": "the restored volume did not reach CREATED"}, clock, "error", stop_s)
            self.retire_if_present(tag, s.vol)
            return
        self.bind(m0._s(s.vol, "ontap-uuid-of"), vol["OntapConfiguration"]["UUID"])  # noqa: SLF001
        self.manifest._append({"event": "entry", "entry_id": entry, "ontap_uuid": vol["OntapConfiguration"]["UUID"]})  # noqa: SLF001
        self.patch_volume(tag, s)
        start_s = self.ensure_client(True, tag)
        man = manifest_path(key, 1)
        extra = (f"echo MOUNT_START $(date -u +%Y-%m-%dT%H:%M:%SZ); {self.mount_cmd(s, nfs_dns)}; "
                 f"dd if={s.mnt}/ds/{m1.FIRST_FILE} of=/dev/null bs=1M count=1 status=none && echo FIRST_READ $(date -u +%Y-%m-%dT%H:%M:%SZ)")  # fmt: skip
        qres = self.tool(f"{tag}-quick", "quick_check", f"{s.mnt}/ds", man, extra=extra)
        quick = self.last_json(qres)
        full_res = self.tool(f"{tag}-full", "full_check", f"{s.mnt}/ds", man)
        full = self.last_json(full_res)
        self.ssm(f"{tag}-umount", ["cd /", f"umount {s.mnt} && echo unmounted"])
        out = str(qres.get("stdout", ""))
        ms = re.search(r"MOUNT_START (\S+)", out)
        fr = re.search(r"FIRST_READ (\S+)", out)
        error: dict[str, str] | None = None
        timings: dict[str, Any] = {}
        if ms and quick.get("done_at"):
            timings = restore_timings(t4=t4, t_created=t_created, mount_start=ms.group(1), first_read=fr.group(1) if fr else None, quick_done=quick["done_at"],
                                      full_done=full.get("done_at"), full_seconds=full.get("seconds"), call_seconds=res.get("duration_seconds", 0.0),
                                      client_start_seconds=start_s, poll_seconds=POLL_SECONDS)  # fmt: skip
        else:
            error = {"code": "no-client-times", "source": "script", "message": "the mount start or the quick-check time was not captured"}
        checks = [{"name": "quick_check", "ok": bool(quick.get("ok"))}, {"name": "full_sha256_manifest", "ok": bool(full.get("ok"))}]
        caveats = ["t_created_at is the first poll (every 10 s) that saw CREATED; CREATED and the first read are not assumed equal",
                   "S_restore = (CREATED seen - T4) + (T5 - mount start); the client's start and the export-policy change between CREATED and the mount are not in it",
                   "the client was stopped while the restore ran (decision b); the first read is after a client start, on a fresh mount",
                   f"restored volume: SizeInMegabytes={vol['OntapConfiguration'].get('SizeInMegabytes')} StorageEfficiencyEnabled={vol['OntapConfiguration'].get('StorageEfficiencyEnabled')}"]  # fmt: skip
        self.finish_restore(key, i, s, started, timings, checks, error, clock, caveats, vol, stop_s, start_s)
        self.retire_volume(tag, s.vol)

    def _dry_rest(self, tag: str, s: m1.Series, key: str, nfs_dns: str) -> None:
        """The rest of a restore, listed for the dry-run."""
        self.patch_volume(tag, s)
        self.ensure_client(True, tag)
        man = manifest_path(key, 1)
        extra = (f"echo MOUNT_START $(date -u +%Y-%m-%dT%H:%M:%SZ); {self.mount_cmd(s, nfs_dns)}; "
                 f"dd if={s.mnt}/ds/{m1.FIRST_FILE} of=/dev/null bs=1M count=1 status=none && echo FIRST_READ $(date -u +%Y-%m-%dT%H:%M:%SZ)")  # fmt: skip
        self.tool(f"{tag}-quick", "quick_check", f"{s.mnt}/ds", man, extra=extra)
        self.tool(f"{tag}-full", "full_check", f"{s.mnt}/ds", man)
        self.ssm(f"{tag}-umount", ["cd /", f"umount {s.mnt} && echo unmounted"])
        self.retire_volume(tag, s.vol)

    def volume_readback(self, volume_id: str) -> dict[str, Any]:
        v = read_with_backoff(lambda: self.fsx().describe_volumes(VolumeIds=[volume_id]), "FSx describe-volumes")["Volumes"][0]
        return {"name": v["Name"], "uuid": v["VolumeId"]}

    def retire_if_present(self, tag: str, name: str) -> None:
        if any(e["name"] == name for e in self.manifest.live()):
            self.retire_volume(tag, name)

    def restore_error(self, key: str, i: int, s: m1.Series, started: str, error: dict[str, str], clock: dict[str, float], result: str, stop_s: float | None) -> None:
        checks = [{"name": "set_up", "ok": False}]
        self.finish_restore(key, i, s, started, {}, checks, error, clock, ["the restore did not complete; no timing is recorded"], {}, stop_s, None, result=result)

    def env2(self, s: m1.Series, load: dict[str, float], clock: dict[str, float], vol: dict[str, Any] | None = None) -> dict[str, Any]:
        env = self._env(s, load, clock)
        env["client_running_hours_so_far"] = round(self.running_seconds() / 3600, 3) if not self.dry else 0.0
        if vol:
            cfg = vol.get("OntapConfiguration", {})
            env["restored_volume"] = {"size_megabytes": cfg.get("SizeInMegabytes"), "storage_efficiency_enabled": cfg.get("StorageEfficiencyEnabled"),
                                      "junction_path": cfg.get("JunctionPath")}  # fmt: skip
        return env

    def finish_restore(self, key: str, i: int, s: m1.Series, started: str, timings: dict[str, Any], checks: list[dict[str, Any]], error: dict[str, str] | None,
                       clock: dict[str, float], caveats: list[str], vol: dict[str, Any], stop_s: float | None, start_s: float | None, *, result: str | None = None) -> None:  # fmt: skip
        ok = result is None and error is None and bool(checks) and all(c["ok"] for c in checks)
        ended = iso_utc(max(utc_now(), parse_utc(started) + timedelta(seconds=1)))
        env = self.env2(s, self.last_load, clock, vol)
        rec = build_record(
            key=key, variant=VARIANT_RESTORE, rep=i, of=REPS, order=self.order, started_at=started, ended_at=ended, timings=timings, checks=checks,
            result="ok" if ok else (result or "error"), error=None if ok else (error or {"code": "check-failed", "source": "script", "message": "a check did not match the manifest"}),
            env=env, plan_id=self.state.get("plan_id", "0" * 64),
            caveats=[*caveats, "sample run on one file system; the same backup restored four times, one at a time", TIMESTAMP_RESOLUTION_CAVEAT, *self.version_caveats(env),
                     *self.queue_note()],
            purpose="baseline-variance" if key == "g1" else "new-condition",
            resources=[{"kind": "fsx-volume", "ref": s.vol}, {"kind": "fsx-backup", "ref": backup_name(key, 1)}],
            cost_usd=self.cost_actual(),
            config_extra={"client_stop_seconds": stop_s, "client_start_seconds": start_s, "client_stopped_during_restore": True, "restore_wait_limit_seconds": RESTORE_WAIT_LIMIT_SECONDS,
                          "poll_interval_seconds": POLL_SECONDS, "volume_size_mb": s.size_mb, "source_backup": backup_name(key, 1)},  # fmt: skip
        )
        self.write_and_charge(rec)
        if not ok:
            group = rec["variance"]["group"]
            fails = self.state.setdefault("failures", {})
            fails[group] = fails.get(group, 0) + 1
            self.save_state()
            if fails[group] >= 2:
                raise SystemExit(f"Error Budget: 2 failures in {group}; stopping")

    def write_and_charge(self, rec: dict[str, Any]) -> None:
        """Write the record (a record that fails validation becomes an error record) and book its cost in the shared ledger."""
        try:
            path = write_run_record(self.raw, self.base / "index.jsonl", rec)
        except RecordError as exc:
            rec, path = self._invalid_record(rec, exc)
        self.record_written = True
        self.shared.add(self.MID, rec["estimated_cost_usd"])
        self.state["cost_usd"] = self.shared.spent(self.MID)
        self.save_state()
        logger.info("record %s result=%s timings=%s", path.name, rec["result"], {k: v for k, v in rec["timings"].items() if k.endswith("_seconds")})

    # -- export ----------------------------------------------------------------------------------------------------
    def export(self) -> list[str]:
        backups = read_with_backoff(lambda: self.fsx().describe_backups(Filters=[{"Name": "file-system-id", "Values": [self.fs_id]}]), "FSx describe-backups")["Backups"]
        mine = [b for b in backups if {"Key": "MeasurementId", "Value": self.MID} in b.get("Tags", [])]
        art = {"queue": self.queue(), "volumes": self.svm_volumes(), "backups_mine": mine, "backups_all_count": len(backups), "datasets": self.state.get("datasets", {}),
               "client": self.state.get("client", {}), "client_steps": self.state.get("client_steps", []), "backups": self.state.get("backups", {})}  # fmt: skip
        path = self.base / "export-state-m2.json"
        path.write_text(json.dumps(art, indent=1, default=str))
        files = [str(path), str(self.base / self.RESULTS_FILE), str(self.calls_path), str(self.base / "index.jsonl")]
        self.manifest.record_export([f for f in files if Path(f).exists()])
        return files


def summary(records_dir: Path) -> dict[str, Any]:
    """Median, min, max and n per group of the ok records (a quick look; ``summarize`` is the official one)."""
    import statistics  # noqa: PLC0415

    groups: dict[str, list[float]] = {}
    for f in sorted(records_dir.glob(f"{MID}-*.json")):
        r = json.loads(f.read_text())
        if r["result"] != "ok":
            continue
        v = r["timings"].get("s_restore_seconds", r["timings"].get("backup_create_seconds"))
        if v is not None:
            groups.setdefault(r["variance"]["group"], []).append(float(v))
    return {g: {"n": len(v), "min": min(v), "median": statistics.median(v), "max": max(v)} for g, v in groups.items()}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("command", choices=["dry-run", "run", "inspect", "export", "teardown", "verify", "status"])
    p.add_argument("--stages", default="")
    p.add_argument("--plan-id")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    pr = M2(dry=args.command == "dry-run", keys=parse_stages(args.stages) if args.stages else [], plan_id=args.plan_id)
    try:
        if args.command == "status":
            print(json.dumps({"blocks": pr.state.get("blocks", {}), "cost_usd_m2": pr.state.get("cost_usd"), "cost_usd_all": pr.shared.spent(), "failures": pr.state.get("failures", {}),
                              "client": pr.state.get("client", {}), "client_up": pr.state.get("client_up"), "summary": summary(pr.raw)}, indent=1))  # fmt: skip
        elif args.command == "inspect":
            pr.open_session()
            print(json.dumps({"volumes": pr.svm_volumes(), "queue": pr.queue(), "load": pr.check_load()}, default=str))
        elif args.command in {"dry-run", "run"}:
            pr.dry = True
            if not pr.state.get("ami") or args.command == "dry-run":
                pr.state["ami"] = pr.sess.client("ssm").get_parameter(Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64")["Parameter"]["Value"]
                svm = pr.sess.client("fsx").describe_storage_virtual_machines(StorageVirtualMachineIds=[pr.baseline["fsxsvm03_users"]["svm_id"]])["StorageVirtualMachines"][0]
                pr.state["nfs_dns"] = svm["Endpoints"]["Nfs"]["DNSName"]
                pr.state["git_sha"] = os.environ.get("P5_GIT_SHA") or subprocess.run(["git", "rev-parse", "HEAD"], stdin=subprocess.DEVNULL, capture_output=True, text=True, cwd=m0.REPO, check=False).stdout.strip() or "unknown"  # noqa: S603, S607
                pr.state["aws_cli"] = subprocess.run(["aws", "--version"], stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False).stdout.split()[0]  # noqa: S603, S607
                pr.save_state()
            pr.sequence()
            pid = guards.plan_id(pr.plan_ops())
            text = "\n".join(f"{n + 1:03d} {x['label']}: {ops.render({k: v for k, v in x.items() if k != 'label'})[:240]}" for n, x in enumerate(pr.plan))
            if args.command == "dry-run":
                (pr.base / f"dryrun-m2-{pid[:8]}.txt").write_text(text + f"\nplan_id={pid}\nsteps={len(pr.plan)}\n")
                print(text)
                print(f"plan_id={pid} steps={len(pr.plan)}")
                return 0
            if pid != args.plan_id:
                print(f"plan differs from the dry-run: {pid} != {args.plan_id}", file=sys.stderr)
                return 2
            pr.state["plan_id"] = pid
            pr.save_state()
            pr.gate.start(pr.gate.register_dry_run(pr.plan_ops()))
            pr.dry, pr.plan = False, []
            pr.client_up = bool(pr.state.get("client_up", True))
            pr.open_session()
            pr.client.poll_interval = 2.0  # type: ignore[union-attr]
            pr.state.setdefault("queue_before", pr.queue())
            pr.state.setdefault("volumes_before", pr.svm_volumes())
            pr.state.setdefault("backups_before", len(pr.sess.client("fsx").describe_backups(Filters=[{"Name": "file-system-id", "Values": [pr.fs_id]}])["Backups"]))
            pr.save_state()
            keep_awake()
            beat = Heartbeat(HEARTBEAT_SECONDS, lambda: f"{pr.activity}; blocks started: {[b for b, v in pr.state.get('blocks', {}).items() if v == 'started']}; client_up={pr.client_up}")
            beat.start()
            try:
                pr.sequence()
            finally:
                beat.stop()
            pr.gate.finish()
            print(json.dumps(summary(pr.raw), indent=1))
        elif args.command == "export":
            pr.open_session()
            print(f"exported {pr.export()}")
        elif args.command == "teardown":
            pr.open_session()
            rep = pr.teardown_all()
            print(json.dumps({"executed": len(rep.executed), "purged": rep.purged, "remaining": [e["name"] for e in rep.remaining], "stopped": rep.stopped_reason}))
            return 0 if not rep.stopped_reason else 1
        elif args.command == "verify":
            pr.open_session()
            print(json.dumps({"planned_resolved": pr.manifest.recover_planned(pr.find_planned)}))
            v = teardown.verify_teardown(pr.manifest, pr.backend(), now=lambda: datetime.now(UTC))
            q = [e for e in pr.queue() if str(e["name"]).startswith("p5m_")]
            print(json.dumps({"complete": v.complete, "still_present": v.still_present, "queue_p5m": q}))
            return 0 if v.complete and not q else 1
    finally:
        pr.close_session()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
