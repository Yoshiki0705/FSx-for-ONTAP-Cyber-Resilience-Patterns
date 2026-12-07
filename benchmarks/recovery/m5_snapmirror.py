"""M5 driver (task 9): SnapMirror inside one file system, between two SVMs, with a 24-hour lag distribution.

Runs on the driver instance like M2 and M3 (plan gate, state and blocks, heartbeat, read retries, a write is never repeated, Teardown_Manifest).
It measures two arms against each other, A then B then A then B, four times each (Requirement 15.2, 15.3.3)::

    same-svm   p5m_m5_s01 / p5m_m5_s10 (Measurement_SVM)  --SnapMirror-->  DP volume in the same SVM          the baseline (no SVM peer)
    two-svm    the same sources                           --SnapMirror-->  DP volume in p5m_svm2 (SVM peer)   the new condition

Per arm and repetition and size (1 and 10 GiB): create the DP destination through the FSx API, create the relationship, start the initial transfer
(``POST .../transfers``, as C-14 requires), time the initialisation, write 100 MiB on the source, time the update. The two-svm arm at 1 GiB then runs the
failback chain, each step on its own: quiesce and break, the FSx API's ``VolumeType`` catching up, a write to the destination, a reverse relationship
and its resync, a reverse update, the reverse break, and the resync of the original direction. ``snapmirror failover start`` is never used.

The second SVM exists only between ``svm`` and ``svm-retire`` (the SVM count is 6 for that period only). The 24-hour lag record (``lag``) uses a
same-SVM relationship with a 5-minute schedule and a known 100 MiB write every 5 minutes, sampled from ONTAP every minute, next to the values of
the Observability collector. The collector (Terraform) is applied and destroyed from the maintainer's terminal (``collector`` command), because
the driver role holds no Lambda, IAM or EventBridge rights.

Stages (``--stages``, comma separated, default ``base,source,svm,ab,svm-retire,lag,final``)::

    stack        the client stack only (CloudFormation: run it from the maintainer's terminal; no ONTAP access)
    base         export policy, client packages and tool
    source       the two source volumes (1 and 10 GiB) with their datasets, left mounted
    svm          the SVM count (5), the billing check, p5m_svm2 (FSx API), the SVM peer, an export policy in p5m_svm2
    ab           the alternating measurement
    svm-retire   the SVM peer, then p5m_svm2 through the FSx API (read back)
    lag          the DP volume, the scheduled relationship, the load, the 24 h sampling, ``list-metrics`` (M6.1), the record
    final        the source volumes (SkipFinalBackup=true, queue purge) and the client's unmount

Usage (``P5_PRIVATE_DIR`` and ``P5_M5_MID`` must be set)::

    python3 -m benchmarks.recovery.m5_snapmirror dry-run [--stages ...]
    python3 -m benchmarks.recovery.m5_snapmirror run --plan-id <sha256> [--stages ...]
    python3 -m benchmarks.recovery.m5_snapmirror status | inspect | export | teardown | verify
    python3 -m benchmarks.recovery.m5_snapmirror collector plan|apply|verify|destroy --module-dir <dir> ...   (maintainer's terminal)
"""
from __future__ import annotations

import argparse
import json
import logging
import math
import os
import re
import statistics
import subprocess  # noqa: S404 - terraform, git and aws with argument lists
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from benchmarks.recovery import guards, ops, teardown
from benchmarks.recovery import m0_capability as m0
from benchmarks.recovery import m1_measure as m1
from benchmarks.recovery import m2_backup_restore as m2
from benchmarks.recovery.common import (
    HEARTBEAT_SECONDS,
    TIMESTAMP_RESOLUTION_CAVEAT,
    Heartbeat,
    RecordError,
    iso_utc,
    keep_awake,
    make_group,
    parse_utc,
    read_with_backoff,
    utc_now,
)

logger = logging.getLogger("m5")
PLACEHOLDER_MID = "p5-m5-00000000"
MID = os.environ.get("P5_M5_MID", PLACEHOLDER_MID)
DATE = MID.rsplit("-", 1)[-1]
STACK = f"p5m-m5-{DATE}-client"
EXPORT_POLICY = "p5m_m5_policy"
SVM2_POLICY = "p5m_m5_policy2"
SVM2 = "p5m_svm2"
PEER = "p5m_peer_svm2"
SIZES = (1, 10)
REPS = 4
ARMS = ("same-svm", "two-svm")  # A, B
ROUTE = "rest-patch"
CHAIN_GIB = 1
CHAIN_MODES = ("two-svm-1", "all")
CHAIN_MODE = os.environ.get("P5_M5_CHAIN", "two-svm-1")  # "all": the failback chain on every arm and both sizes (the second run, residual P2-M5-03/04/05)
CHANGE_MIB = 100
POLICY = "MirrorAllSnapshots"
SCHEDULE = "5min"  # AWS's minimum (Requirement 15.6.1)
LAG_HOURS = 24
LAG_SAMPLE_SECONDS = 60
REOPEN_AFTER_AUTH_STOP_SECONDS = 900
LOAD_UNIT = "p5m-lag-load"
LAG_DST = "p5m_m5_lag_dst"
POLL_SECONDS = 2.0
TRANSFER_LIMIT_SECONDS = 3600
VOLUME_TYPE_WAIT_LIMIT_SECONDS = 30 * 60
SVM_LIMIT = 6
SVM_HOURLY_USD = 0.0  # no SVM item in the AmazonFSx Price List (ap-northeast-1, read 2026-11-18); the official page was not read, so this is open, not confirmed
SVM_BILLING_BASIS = "AmazonFSx Price List (ap-northeast-1, read 2026-11-18) has no per-SVM item; the official page was not read; treated as open"
AB_HOURS = 3.0
COLLECTOR_NAME_PREFIX = "p5m-m5"
COLLECTOR_NAMESPACE = "FSxONTAP/SnapMirror"
STAGES_ALL = ("stack", "base", "source", "svm", "ab", "force", "svm-retire", "lag", "final")
FORCE_SRC, FORCE_DST, FORCE_SNAP = "p5m_m5_fsrc", "p5m_m5_fdst", "p5m_force_old"  # the throwaway relationship of the -force observation (Requirement 15.9)
STAGES_DEFAULT = ("base", "source", "svm", "ab", "svm-retire", "lag", "final")
TRANSFER_RUNNING = {"transferring", "finalizing", "preparing", "queued", "checking"}
STAMP = re.compile(r"^(WRITE_START|WRITE_END) (\S+)$", re.M)


def src_name(gib: int) -> str:
    return f"p5m_m5_s{gib:02d}"


def dst_name(arm: str, gib: int, rep: int) -> str:
    return f"p5m_m5_{'a' if arm == 'same-svm' else 'b'}{gib:02d}_r{rep}"


def rel_name(volume: str) -> str:
    return f"p5m_rel_{volume}"


def series(gib: int) -> m1.Series:
    return m1.Series(f"s{gib:02d}", src_name(gib), gib, "large-file")


def parse_stages(text: str) -> list[str]:
    stages = [x.strip() for x in text.split(",") if x.strip()]
    for x in stages:
        if x not in STAGES_ALL:
            raise ValueError(f"unknown stage {x!r}")
    return stages


def chain_applies(arm: str, gib: int, mode: str | None = None) -> bool:
    """Whether a pair runs the failback chain: the first run kept it to two-svm at 1 GiB; ``all`` runs it on every arm and size."""
    mode = CHAIN_MODE if mode is None else mode
    if mode not in CHAIN_MODES:
        raise ValueError(f"P5_M5_CHAIN must be one of {CHAIN_MODES}, not {mode!r}")
    return gib in SIZES and (mode == "all" or (arm == "two-svm" and gib == CHAIN_GIB))


def arm_order(reps: int = REPS) -> list[tuple[int, str]]:
    """A, B, A, B ...: the arms alternate in time so that a time-of-day difference does not sit in one arm (Requirement 15.2)."""
    return [(rep, arm) for rep in range(1, reps + 1) for arm in ARMS]


# ---------------------------------------------------------------------------
# Pure helpers: lag values, distribution, collector comparison, terraform plan
# ---------------------------------------------------------------------------
_ISO = re.compile(r"^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?$")


def parse_iso_duration(text: str | None) -> float | None:
    """``lag_time`` of ONTAP REST is an ISO 8601 duration (``PT8H35M42S``). None for a missing or unreadable value, never 0 as a stand-in."""
    if not text or text in {"P", "PT"}:
        return None
    m = _ISO.match(text)
    if not m:
        return None
    d, h, mi, s = (float(x) if x else 0.0 for x in m.groups())
    return d * 86400 + h * 3600 + mi * 60 + s


def percentile(values: list[float], pct: float) -> float:
    """Nearest-rank percentile (no interpolation: every reported value is an observed one)."""
    if not values:
        raise ValueError("no values")
    ordered = sorted(values)
    rank = max(1, math.ceil(pct / 100 * len(ordered)))
    return ordered[rank - 1]


def distribution(values: list[float]) -> dict[str, float]:
    """Minimum, median, p95 and maximum of the 1-minute lag values (Requirement 15.6.1)."""
    return {"lag_min_seconds": min(values), "lag_median_seconds": statistics.median(values), "lag_p95_seconds": percentile(values, 95), "lag_max_seconds": max(values)}


def collector_comparison(one_minute: list[float], collector: list[float]) -> dict[str, Any]:
    """Whether the collector's 5-minute values lie inside the 1-minute range, and which phase of the sawtooth they favour.
    ``collector_median_rank`` is the share of 1-minute values at or below the collector's median: near 0 means it reads just after an update, near 1 just before the next."""
    if not collector:
        return {"collector_points": 0}
    lo, hi = min(one_minute), max(one_minute)
    med = statistics.median(collector)
    return {"collector_points": len(collector), "collector_within_range": sum(1 for v in collector if lo <= v <= hi) / len(collector),
            "collector_median_seconds": med, "collector_median_rank": round(sum(1 for v in one_minute if v <= med) / len(one_minute), 3)}  # fmt: skip


def terraform_plan_changes(show_json: dict[str, Any]) -> dict[str, int]:
    """Count the actions of ``terraform show -json`` (Task 9.1: create only; no delete, no replace)."""
    counts = {"create": 0, "update": 0, "delete": 0, "replace": 0}
    for rc in show_json.get("resource_changes", []):
        actions = rc["change"]["actions"]
        if "create" in actions and "delete" in actions:
            counts["replace"] += 1
        elif "delete" in actions:
            counts["delete"] += 1
        elif "create" in actions:
            counts["create"] += 1
        elif "update" in actions:
            counts["update"] += 1
    return counts


def plan_is_additive(counts: dict[str, int]) -> bool:
    return counts["delete"] == 0 and counts["replace"] == 0 and counts["update"] == 0 and counts["create"] > 0


def terraform_vars(*, file_system_id: str, management_ip: str, secret_arn: str, vpc_id: str, subnet_ids: list[str], measurement_id: str) -> list[str]:
    """``-var`` arguments of the collector: SnapMirror only (the qtree collector needs a qtree SVM name), a ``p5m-m5`` prefix, the Measurement_Tag on everything."""
    tags = json.dumps({"MeasurementId": measurement_id, "Project": "fsxn-cyber-resilience-patterns", "Layer": "recovery-objectives", "Teardown": "required"}, separators=(",", ":"))
    pairs = [("file_system_id", file_system_id), ("ontap_management_ip", management_ip), ("ontap_credentials_secret_arn", secret_arn), ("vpc_id", vpc_id),
             ("subnet_ids", json.dumps(subnet_ids)), ("name_prefix", COLLECTOR_NAME_PREFIX), ("enable_qtree_collector", "false"), ("tags", tags)]  # fmt: skip
    args: list[str] = []
    for k, v in pairs:
        args += ["-var", f"{k}={v}"]
    return args


def svm_period(created_at: str, deleted_at: str) -> dict[str, Any]:
    """The period in which the SVM count was 6, with its length (Requirement 15.3.3)."""
    return {"svm_count_6_from": created_at, "svm_count_6_until": deleted_at, "svm_count_6_seconds": round((parse_utc(deleted_at) - parse_utc(created_at)).total_seconds(), 1)}


def svm_cost_estimate_usd(hours: float = AB_HOURS) -> float:
    return round(hours * SVM_HOURLY_USD, 4)


def ab_estimate_usd() -> float:
    """One arm of one repetition: the client for about 20 minutes plus the destination volumes' storage (inside the allocated SSD, so nothing extra)."""
    return round(AB_HOURS / (REPS * len(ARMS)) * m2.CLIENT_HOURLY_USD, 4)


def lag_estimate_usd() -> float:
    return round((LAG_HOURS + 1) * m2.CLIENT_HOURLY_USD + 0.5, 4)  # the client runs the load for 24 h; 0.5 for the collector's Lambda, metrics and alarms (cheap-cost.md)


def total_estimate_usd() -> float:
    return round(m2.cycle_estimate_usd("g10l") + REPS * len(ARMS) * ab_estimate_usd() + svm_cost_estimate_usd() + lag_estimate_usd(), 4)


def build_record(
    *, variant: str, measurement: str, gib: int, rep: int, of: int, order: int, started_at: str, ended_at: str, timings: dict[str, Any], checks: list[dict[str, Any]],
    result: str, error: dict[str, str] | None, env: dict[str, Any], plan_id: str, caveats: list[str], resources: list[dict[str, str]], cost_usd: float, route: str = ROUTE,
    config_extra: dict[str, Any] | None = None, purpose: str = "new-condition",
) -> dict[str, Any]:  # fmt: skip
    """A schema-shaped Run_Record of M5 (and of the M6.1 ``list-metrics`` probe)."""
    return {
        "schema_version": "1", "measurement_id": MID, "run_id": f"{MID}-{variant}-{gib}gib-large-file-r{rep:02d}", "measurement": measurement, "variant": variant,
        "purpose": purpose, "started_at": started_at, "ended_at": ended_at, "environment": env,
        "config": {"size_gib": gib, "route": route, "order": order, "cold": rep == 1, "repetition": rep, "of": of, "plan_id": plan_id, "series": f"s{gib:02d}", **(config_extra or {})},
        "timings": timings, "result": result, "error": error, "checks": checks, "resources": resources, "estimated_cost_usd": round(cost_usd, 4), "caveats": caveats,
        "variance": {"group": make_group(measurement, variant, f"{gib}gib", "large-file", route)},
    }  # fmt: skip


class M5(m2.M2):
    """The M5 sequence on top of the M2 plumbing."""
    ORDER_OF_ARMS = "A,B,A,B"

    MID = MID
    STACK = STACK
    EXPORT_POLICY = EXPORT_POLICY
    STATE_FILE = "state-m5.json"
    CFN_ROLE_ARN = os.environ.get("P5_M5_CFN_ROLE_ARN", "")  # the driver stack output SnapMirrorStackRoleArn (EnableSnapMirror=true); empty: the Mac creates the stack
    RESULTS_FILE = "results-m5.json"
    MANIFEST_FILE = "teardown-manifest-m5.jsonl"

    def __init__(self, dry: bool, stages: list[str], plan_id: str | None = None) -> None:
        super().__init__(dry, [], plan_id)
        self.stages = stages or list(STAGES_DEFAULT)
        self.calls_path = self.base / "calls-m5.jsonl"
        self.samples_path = self.base / "lag-samples.jsonl"

    # -- identifiers -------------------------------------------------------------------------------------------------
    @property
    def svm1_id(self) -> str:
        return str(self.baseline["fsxsvm03_users"]["svm_id"])

    @staticmethod
    def svm2_symbol() -> str:
        return f"<fsx-id-of:{SVM2}>"

    def rel_symbol(self, volume: str) -> str:
        return f"<uuid-of:{rel_name(volume)}>"

    # -- existence (teardown --verify) ---------------------------------------------------------------------------------
    def exists(self, entry: dict[str, Any]) -> bool:
        kind = entry["kind"]
        if kind == "svm":
            fsx = self.fsx()
            try:
                svms = read_with_backoff(lambda: fsx.describe_storage_virtual_machines(StorageVirtualMachineIds=[entry["fsx_id"]]), "FSx describe-storage-virtual-machines")["StorageVirtualMachines"]
            except fsx.exceptions.StorageVirtualMachineNotFound:
                return False
            return any(v["Lifecycle"] != "DELETED" for v in svms)
        if kind == "svm-peer":
            return bool(self.get("/svm/peers", {"uuid": entry["uuid"], "fields": "uuid"}).get("records"))
        if kind == "snapmirror":
            return bool(self.get("/snapmirror/relationships", {"uuid": entry["uuid"], "fields": "uuid"}).get("records"))
        if kind == "export-policy":
            try:
                return bool(self.get("/protocols/nfs/export-policies", {"name": entry["name"], "svm.name": entry.get("vserver", m0.SVM)}).get("records"))
            except Exception as exc:  # noqa: BLE001
                if "does not exist" in str(exc):  # the SVM itself is gone (p5m_svm2's policy after the SVM was deleted): so is its policy
                    return False
                raise
        return super().exists(entry)

    def svm_count(self) -> int:
        fsx = self.fsx()
        svms = read_with_backoff(lambda: fsx.describe_storage_virtual_machines(Filters=[{"Name": "file-system-id", "Values": [self.fs_id]}]), "FSx describe-storage-virtual-machines")["StorageVirtualMachines"]
        return sum(1 for v in svms if v["Lifecycle"] != "DELETED")

    # -- ONTAP waits (2 s polls, so the error of a duration is about 2 s) ---------------------------------------------------
    def relationship(self, uuid: str) -> dict[str, Any]:
        return dict(self.get(f"/snapmirror/relationships/{uuid}", {"fields": "state,healthy,lag_time,transfer.state,transfer.end_time"}))

    def wait_transfer(self, uuid: str, since: float) -> tuple[float, dict[str, Any], str | None]:
        """Wait for a transfer that started at ``since`` (epoch) to end in ``success``; returns (time seen, relationship, error code).
        The end time ONTAP reports is compared with ``since`` (5 s of clock difference allowed); if this ONTAP version gives no end time, a transfer
        seen running, or 20 s without a result, stands in for it."""
        t0 = time.monotonic()
        saw_running = False
        while True:
            self.activity = f"waiting for a SnapMirror transfer of {uuid}"
            rec = self.relationship(uuid)
            seen = time.time()
            tr = rec.get("transfer", {})
            end = tr.get("end_time")
            saw_running = saw_running or tr.get("state") in TRANSFER_RUNNING
            fresh = parse_utc(str(end)).timestamp() >= since - 5 if end else (saw_running or time.monotonic() - t0 > 20)
            if tr.get("state") == "success" and fresh and rec.get("state") == "snapmirrored":
                return seen, rec, None
            if tr.get("state") in {"failed", "aborted"} and fresh:
                return seen, rec, f"transfer-{tr['state']}"
            if time.monotonic() - t0 > TRANSFER_LIMIT_SECONDS:
                return seen, rec, "timeout"
            time.sleep(POLL_SECONDS)

    def wait_state(self, uuid: str, want: str) -> tuple[float, str | None]:
        t0 = time.monotonic()
        while True:
            rec = self.relationship(uuid)
            if rec.get("state") == want and rec.get("transfer", {}).get("state") not in TRANSFER_RUNNING:
                return time.time(), None
            if time.monotonic() - t0 > TRANSFER_LIMIT_SECONDS:
                return time.time(), f"timeout-waiting-for-{want}"
            time.sleep(POLL_SECONDS)

    def wait_volume_type(self, volume_id: str, want: str = "RW") -> float | None:
        """Seconds until the FSx API reports the volume as ``want`` (after a break the API keeps saying DP for a while); None at the limit."""
        t0 = time.monotonic()
        while time.monotonic() - t0 < VOLUME_TYPE_WAIT_LIMIT_SECONDS:
            vol = read_with_backoff(lambda: self.fsx().describe_volumes(VolumeIds=[volume_id]), "FSx describe-volumes")["Volumes"][0]
            if vol["OntapConfiguration"].get("OntapVolumeType") == want:
                return round(time.monotonic() - t0, 1)
            time.sleep(5)
        return None

    # -- volumes: the FSx API creates every volume (tagged) ------------------------------------------------------------------
    def create_dp(self, tag: str, name: str, svm: str, size_mb: int) -> float | None:
        """Create a DP destination through the FSx API and wait for CREATED; returns the seconds of the create call to CREATED (operator clock)."""
        entry = None if self.dry else self.manifest.plan("fsx-volume", name, vserver=svm)
        if not self.dry and name in self.volume_names():
            raise SystemExit(f"{name} already exists in FSx; stop and look")
        svm_id = self.svm1_id if svm == m0.SVM else self.svm2_symbol()
        op = ops.fsx_create_dp_volume(name, svm_id, size_mb, measurement_id=MID)[0]
        t0 = time.monotonic()
        res = self.step(f"{tag}-create-dp-volume", m0.aws_op(*op.argv[1:]), route="fsx-api")
        if self.dry:
            return None
        if res["outcome"] != "ok":
            self.manifest.abandon(entry)
            raise SystemExit(f"create-volume (DP) {name} failed: {res}")
        vol = self.wait_volume(json.loads(res["out"])["Volume"]["VolumeId"])
        self.adopt_volume(entry, name, vol)
        return round(time.monotonic() - t0, 1)

    def place(self, op: ops.Op, vserver: str) -> ops.Op:  # noqa: ARG002 - M5X routes an operation of another file system's SVM
        return op

    def retire_in(self, tag: str, name: str, vserver: str) -> None:
        """Delete a volume through the FSx API (SkipFinalBackup=true), then purge exactly its recovery-queue entry in ``vserver``."""
        ref = m0._s(name)  # noqa: SLF001
        entry = None
        if not self.dry:
            entry = next((e for e in self.manifest.live() if e["name"] == name and e["kind"] == "fsx-volume"), None) or next(
                e for e in self.manifest.created() if e["name"] == name and e["kind"] == "fsx-volume")
            if entry.get("purged_at"):
                return
            if not entry.get("deleted_at"):
                self.manifest.record_delete(entry["entry_id"])
        res = self.step(f"{tag}-delete-volume", ops.fsx_delete_volume(ref)[0], route="fsx-api", guard=None if self.dry else self.guard("volume-delete", "fsx-volume", name))
        chosen: dict[str, Any] = {}
        if not self.dry:
            if res["outcome"] != "ok":
                raise SystemExit(f"delete-volume {name} failed: {res}")
            self.wait_volume_gone(self.swaps()[ref])
            chosen = self.wait_queue_entry(next(e for e in self.manifest.entries() if e["entry_id"] == entry["entry_id"]))
            self.bind(teardown.queue_symbol(name), chosen["name"])
        purge = self.place(ops.recovery_queue_purge(vserver, teardown.queue_symbol(name))[0], vserver)
        self.step(f"{tag}-purge-queue", purge, route=ROUTE, guard=None if self.dry else self.guard("recovery-queue-purge", "fsx-volume", name))
        if not self.dry:
            self.wait_queue_clear(name)
            self.manifest.record_purged(entry["entry_id"], chosen["name"])

    # -- relationships --------------------------------------------------------------------------------------------------------
    def create_relationship(self, tag: str, src_svm: str, src: str, dst_svm: str, dst: str, *, schedule: str | None = None) -> float:
        """Create a relationship (an entry of the Manifest, both ends guarded); returns the seconds of the create call."""
        name = rel_name(dst)
        entry = None if self.dry else self.manifest.plan("snapmirror", name, vserver=dst_svm, source=src, destination=dst)
        if not self.dry:
            self.guard_snapmirror("snapmirror-resync", src, dst)()
        t0 = time.monotonic()
        res = self.step(f"{tag}-snapmirror-create", ops.snapmirror_create(src_svm, src, dst_svm, dst, POLICY, schedule)[0], route=ROUTE)
        took = round(time.monotonic() - t0, 1)
        if self.dry:
            return took
        if res["outcome"] != "ok":
            self.manifest.abandon(entry)
            raise SystemExit(f"snapmirror create {src_svm}:{src} -> {dst_svm}:{dst} failed: {res}")
        rec = self.get("/snapmirror/relationships", {"destination.path": f"{dst_svm}:{dst}", "fields": "uuid,state"})["records"]
        if len(rec) != 1:
            self.manifest.abandon(entry)
            raise SystemExit(f"expected one relationship to {dst_svm}:{dst}, found {len(rec)}; stop and look")
        self.manifest.confirm(entry, uuid=rec[0]["uuid"], readback=lambda: {"name": name, "uuid": rec[0]["uuid"]})
        self.bind(self.rel_symbol(dst), rec[0]["uuid"])
        return took

    def guard_snapmirror(self, op_name: str, src: str, dst: str) -> Any:
        def run() -> None:
            guards.check_snapmirror_op(op_name, self.entry_ref("fsx-volume", src), self.entry_ref("fsx-volume", dst), self.manifest.created())
        return run

    def transfer(self, tag: str, dst: str, label: str) -> tuple[float | None, str | None]:
        """Start a transfer on the relationship to ``dst`` and wait for its end; returns (seconds of the call to the end seen, error code)."""
        rel = self.rel_symbol(dst)
        t0 = time.time()
        res = self.step(f"{tag}-{label}", ops.snapmirror_transfer(rel)[0], route=ROUTE)
        if self.dry:
            return None, None
        if res["outcome"] != "ok":
            return None, f"{label}-{res['outcome']}"
        seen, _, err = self.wait_transfer(self.swaps()[rel], t0)
        return (None if err else round(seen - t0, 1)), err

    def patch_state(self, tag: str, rel_key: str, label: str, steps: list[ops.Op], want: str, guard_name: str, guard_src: str, guard_dst: str) -> tuple[float | None, str | None]:
        """Run the PATCH steps of a state change (quiesce, break, resync) and wait for ``want``; returns (seconds, error code)."""
        t0 = time.time()
        for n, op in enumerate(steps):
            res = self.step(f"{tag}-{label}" + (f"-{n + 1}" if len(steps) > 1 else ""), op, route=ROUTE, guard=None if self.dry else self.guard_snapmirror(guard_name, guard_src, guard_dst))
            if self.dry:
                continue
            if res["outcome"] != "ok":
                return None, f"{label}-{res['outcome']}"
            if len(steps) > 1 and n == 0:
                _, err = self.wait_state(self.swaps()[self.rel_symbol(rel_key)], "paused")
                if err:
                    return None, err
        if self.dry:
            return None, None
        seen, err = self.wait_state(self.swaps()[self.rel_symbol(rel_key)], want)
        return (None if err else round(seen - t0, 1)), err

    def delete_relationship(self, tag: str, src_svm: str, src: str, dst_svm: str, dst: str) -> None:
        """Delete from the destination side, then release on the source side (REST and the CLI pass-through), as the manifest orders it."""
        rel = self.rel_symbol(dst)
        entry = None
        if not self.dry:
            entry = next(e for e in self.manifest.created() if e["kind"] == "snapmirror" and e["name"] == rel_name(dst))
            self.manifest.record_delete(entry["entry_id"])
        self.step(f"{tag}-snapmirror-delete-destination", ops.snapmirror_delete(rel, destination_only=True)[0], route=ROUTE,
                  guard=None if self.dry else self.guard_snapmirror("snapmirror-delete", src, dst))  # fmt: skip
        release = ops._rest("DELETE", "/api/private/cli/snapmirror/release", query={"source-path": f"{src_svm}:{src}", "destination-path": f"{dst_svm}:{dst}"})  # noqa: SLF001
        self.step(f"{tag}-snapmirror-release-source", release, route="cli-passthrough", guard=None if self.dry else self.guard_snapmirror("snapmirror-release", src, dst))
        if not self.dry:
            if self.get("/snapmirror/relationships", {"destination.path": f"{dst_svm}:{dst}", "fields": "uuid"}).get("records"):
                raise SystemExit(f"the relationship to {dst_svm}:{dst} is still listed after the delete; stop and look")
            self.manifest.record_done(entry["entry_id"])

    # -- client commands -----------------------------------------------------------------------------------------------------------
    def write_change(self, tag: str, s: m1.Series, rep: int, nfs_dns: str, label: str = "change") -> None:
        """Write 100 MiB of incompressible data on the source (the known change an update carries)."""
        self.ssm(f"{tag}-{label}", [self.mount_cmd(s, nfs_dns), f"dd if=/dev/urandom of={s.mnt}/chg_{label}_{rep}.bin bs=1M count={CHANGE_MIB} conv=fsync status=none", "sync"])

    @staticmethod
    def stamp(name: str) -> str:
        return f"echo {name} $(date -u +%Y-%m-%dT%H:%M:%SZ)"

    # ======================================================================================
    # The sequence
    # ======================================================================================
    def sequence(self) -> None:
        self.order = int(self.state.get("order", 0)) if not self.dry else 0
        if "stack" in self.stages:
            if self.block("stack-create"):
                self.stack_block()
                if not self.dry and not self.state.get("client", {}).get("up_since") and not self.state.get("client", {}).get("seconds"):
                    self._client_up(time.time())
                self.end("stack-create")
            if not self.dry:
                self.reconcile_client()
            self.ensure_client(False, "stack")
        if "base" in self.stages:
            if not self.dry:
                self.reconcile_client()
            self.ensure_client(True, "base")
            if self.block("base"):
                self.base_rest()
                self.end("base")
        if not self.dry:
            self.reconcile_client()
        if "source" in self.stages:
            self.source()
        if "svm" in self.stages:
            self.svm_up()
        if "ab" in self.stages:
            for rep, arm in arm_order():
                self.ab(rep, arm)
        if "force" in self.stages:
            self.force_probe()
        if "svm-retire" in self.stages:
            self.svm_retire()
        if "lag" in self.stages:
            self.lag()
        if "final" in self.stages:
            self.final()

    def source(self) -> None:
        bid = "source"
        if not self.block(bid):
            return
        self.ensure_client(True, "source")
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        for gib in SIZES:
            s, tag = series(gib), f"s{gib:02d}-source"
            self.cost_check(m2.cycle_estimate_usd("g10l" if gib == 10 else "g1"))
            if not self.dry:
                guards.check_ssd_headroom(capacity_gib=self.baseline["file_system"]["ssd_capacity_gib"], used_gib=self.baseline["ssd_usage"]["storage_used_ssd_gib_approx"],
                                          recovery_queue_gib=0.0, planned_gib=s.size_mb / 1024, restore_volume_gib=0.0)  # fmt: skip
            self.once(f"{bid}:{gib}:volume", lambda s=s, tag=tag: self.create_volume(tag, s))
            mounted = self.ssm(f"{tag}-mount", [self.mount_cmd(s, nfs_dns), f"mountpoint -q {s.mnt} && echo mounted"])
            if not self.dry and "mounted" not in str(mounted.get("stdout", "")):
                # A failed mount leaves a local directory; generating there writes to the client's own disk (2026-12-06, twice).
                raise SystemExit(f"{s.mnt} is not a mountpoint after {tag}-mount; stop before writing the dataset")
            gen = f"{bid}:{gib}:data"
            if not self.flag(gen):
                if not self.dry:
                    self.wait_quiet()
                params = {"profile": s.profile, "file_size_bytes": s.spec.file_size_bytes, "file_count": s.spec.file_count, "files_per_dir": s.spec.files_per_dir,
                          "max_mib_per_s": m1.CLIENT_IO_MIB_S}  # fmt: skip
                res = self.tool(f"{tag}-generate", "generate", f"{s.mnt}/ds", s.manifest, params, timeout_s=4 * 3600)
                if not self.dry:
                    out = self.last_json(res)
                    if not out.get("ok"):
                        raise SystemExit(f"dataset generation failed: {res.get('stdout')} {res.get('stderr')}")
                    self.state.setdefault("datasets", {})[s.vol] = {"manifest_sha256": out["manifest_sha256"], "files": out["files"]}
                self.set_flag(gen)
            self.ssm(f"{tag}-sync", ["sync"])
        self.end(bid)

    def svm_up(self) -> None:
        """Count the SVMs (5), check the billing basis against the ceilings, create p5m_svm2 and the SVM peer, add an export policy in p5m_svm2."""
        bid = "svm"
        if not self.block(bid):
            return
        self.cost_check(svm_cost_estimate_usd())
        if not self.dry:
            n = self.svm_count()
            if n != SVM_LIMIT - 1:
                raise SystemExit(f"the file system has {n} SVMs; M5 needs exactly {SVM_LIMIT - 1} (the limit is {SVM_LIMIT}); stop and look")
            self.state["svm_billing"] = {"estimated_usd": svm_cost_estimate_usd(), "basis": SVM_BILLING_BASIS}
        entry = None if self.dry else self.manifest.plan("svm", SVM2, vserver=SVM2)
        op = ops.fsx_create_svm(self.fs_id, SVM2, measurement_id=MID)[0]
        res = self.step("svm2-create", m0.aws_op(*op.argv[1:]), route="fsx-api")
        if not self.dry:
            if res["outcome"] != "ok":
                self.manifest.abandon(entry)
                raise SystemExit(f"create-storage-virtual-machine failed: {res}")
            svm = json.loads(res["out"])["StorageVirtualMachine"]
            svm = self.wait_svm(svm["StorageVirtualMachineId"])
            sid = svm["StorageVirtualMachineId"]
            self.bind(self.svm2_symbol(), sid)
            self.manifest.confirm(entry, uuid=sid, readback=lambda: {"name": svm["Name"], "uuid": sid})
            self.manifest._append({"event": "entry", "entry_id": entry, "fsx_id": sid})  # noqa: SLF001
            self.state["svm2_nfs_dns"] = svm["Endpoints"]["Nfs"]["DNSName"]
            self.state["svm_count_6_from"] = iso_utc(utc_now())
            self.save_state()
        pentry = None if self.dry else self.manifest.plan("svm-peer", PEER, vserver=m0.SVM)
        if not self.dry:
            self.ensure_alive()
        self.step("svm-peer-create", ops.svm_peer_create(m0.SVM, SVM2)[0], route=ROUTE)
        if not self.dry:
            recs = self.get("/svm/peers", {"svm.name": m0.SVM, "peer.svm.name": SVM2, "fields": "uuid,state"})["records"]
            if len(recs) != 1:
                self.manifest.abandon(pentry)
                raise SystemExit(f"expected one SVM peer, found {len(recs)}; stop and look")
            self.wait_peered(recs[0]["uuid"])
            self.manifest.confirm(pentry, uuid=recs[0]["uuid"], readback=lambda: {"name": PEER, "uuid": recs[0]["uuid"]})
            self.bind(f"<uuid-of:{PEER}>", recs[0]["uuid"])
        polentry = None if self.dry else self.manifest.plan("export-policy", SVM2_POLICY, vserver=SVM2)
        body = {"name": SVM2_POLICY, "svm": {"name": SVM2},
                "rules": [{"clients": [{"match": f"{m0._s('client-ip', 'ip')}/32"}], "protocols": ["nfs"], "ro_rule": ["any"], "rw_rule": ["any"], "superuser": ["any"]}]}  # noqa: SLF001
        self.step("svm2-export-policy-create", ops._rest("POST", "/api/protocols/nfs/export-policies", body=body), route=ROUTE)  # noqa: SLF001
        if not self.dry:
            rec = self.get("/protocols/nfs/export-policies", {"name": SVM2_POLICY, "svm.name": SVM2, "fields": "id,name"})["records"]
            self.manifest.confirm(polentry, uuid=str(rec[0]["id"]), readback=lambda: {"name": rec[0]["name"], "uuid": str(rec[0]["id"])})
            self.bind(f"<uuid-of:{SVM2_POLICY}>", str(rec[0]["id"]))
        self.end(bid)

    def wait_svm(self, svm_id: str) -> dict[str, Any]:
        fsx = self.fsx()
        for _ in range(180):
            svm = read_with_backoff(lambda: fsx.describe_storage_virtual_machines(StorageVirtualMachineIds=[svm_id]), "FSx describe-storage-virtual-machines")["StorageVirtualMachines"][0]
            if svm["Lifecycle"] in guards.TERMINAL_STATES:
                if svm["Lifecycle"] != "CREATED":
                    raise SystemExit(f"the SVM ended {svm['Lifecycle']}; stop and look")
                return dict(svm)
            time.sleep(10)
        raise SystemExit("the SVM did not reach CREATED in 30 minutes; stop and look")

    def wait_peered(self, uuid: str) -> None:
        for _ in range(60):
            if self.get(f"/svm/peers/{uuid}", {"fields": "state"}).get("state") == "peered":
                return
            time.sleep(5)
        raise SystemExit("the SVM peer did not reach peered in 5 minutes; stop and look")

    def svm_retire(self) -> None:
        """End of the period with 6 SVMs: the peer first (read until no record), then the SVM through the FSx API, read back until it is gone."""
        bid = "svm-retire"
        if not self.block(bid):
            return
        pentry = sentry = None
        if not self.dry:
            pentry = next((e for e in self.manifest.created() if e["kind"] == "svm-peer" and e["name"] == PEER), None)
            sentry = next((e for e in self.manifest.created() if e["kind"] == "svm" and e["name"] == SVM2), None)
            if pentry is None or sentry is None:
                raise SystemExit("the SVM peer or p5m_svm2 is not in the Manifest; stop and look")
            self.manifest.record_delete(pentry["entry_id"])
        self.step("svm-peer-delete", ops.ontap_delete_svm_peer(f"<uuid-of:{PEER}>")[0], route=ROUTE, guard=None if self.dry else self.guard("svm-peer-delete", "svm-peer", PEER))
        if not self.dry:
            for _ in range(60):
                if not self.get("/svm/peers", {"svm.name": m0.SVM, "peer.svm.name": SVM2, "fields": "uuid"}).get("records"):
                    break
                time.sleep(5)
            else:
                raise SystemExit("the SVM peer is still listed after the delete; stop and look")
            self.manifest.record_done(pentry["entry_id"])
            self.manifest.record_delete(sentry["entry_id"])
        res = self.step("svm2-delete", ops.fsx_delete_svm(self.svm2_symbol())[0], route="fsx-api", guard=None if self.dry else self.guard("svm-delete", "svm", SVM2))
        if not self.dry:
            if res["outcome"] != "ok":
                raise SystemExit(f"delete-storage-virtual-machine failed: {res}")
            self.wait_svm_gone(sentry["fsx_id"])
            self.manifest.record_done(sentry["entry_id"])
            self.state["svm_count_6_until"] = iso_utc(utc_now())
            self.save_state()
        self.end(bid)

    def wait_svm_gone(self, svm_id: str) -> None:
        fsx = self.fsx()
        for _ in range(180):
            try:
                svms = read_with_backoff(lambda: fsx.describe_storage_virtual_machines(StorageVirtualMachineIds=[svm_id]), "FSx describe-storage-virtual-machines")["StorageVirtualMachines"]
            except fsx.exceptions.StorageVirtualMachineNotFound:
                return
            if not svms or svms[0]["Lifecycle"] == "DELETED":
                return
            if svms[0]["Lifecycle"] in {"FAILED", "MISCONFIGURED"}:
                raise SystemExit(f"the SVM is {svms[0]['Lifecycle']}; recover with snapmirror release -force and vserver peer delete (SM-VAL-011); stop and look")
            time.sleep(10)
        raise SystemExit("the SVM is still there 30 minutes after the delete call; stop and look")

    # -- the alternating measurement -----------------------------------------------------------------------------------------------
    def ab(self, rep: int, arm: str) -> None:
        bid = f"ab:{rep}:{arm}"
        if self.state.get("blocks", {}).get(bid) == "started":
            raise SystemExit(f"block {bid} was started and not finished; a pair has no mid-way resume. Look at the Manifest and the relationships, then clear the block by hand")
        if not self.block(bid):
            return
        self.cost_check(ab_estimate_usd())
        self.cost_begin()
        self.ensure_client(True, bid.replace(":", "-"))
        for gib in SIZES:
            self.pair(arm, gib, rep)
        self.end(bid)

    def pair(self, arm: str, gib: int, rep: int) -> None:
        s = series(gib)
        dst = dst_name(arm, gib, rep)
        dst_svm = m0.SVM if arm == "same-svm" else SVM2
        tag = f"{arm}-s{gib:02d}-r{rep}"
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        timings: dict[str, Any] = {}
        error: dict[str, str] | None = None
        started = iso_utc(utc_now())
        clock: dict[str, float] = {}
        if not self.dry:
            self.order += 1
            self.state["order"] = self.order
            self.save_state()
            self.last_load = self.wait_quiet()
            clock = self.clocks()
        dp = self.create_dp(tag, dst, dst_svm, s.size_mb)
        if dp is not None:
            timings["dp_create_seconds"] = dp
        timings["create_relationship_seconds"] = self.create_relationship(tag, m0.SVM, s.vol, dst_svm, dst)
        init, err = self.transfer(tag, dst, "initialize")
        if init is not None:
            timings["initialize_seconds"] = init
        error = self.step_error(error, err, "initialize")
        checks = [{"name": "initialized", "ok": init is not None}]
        if error is None:
            self.write_change(tag, s, rep, nfs_dns)
            upd, err = self.transfer(tag, dst, "update")
            if upd is not None:
                timings["update_seconds"] = upd
            error = self.step_error(error, err, "update")
            checks.append({"name": "updated", "ok": upd is not None})
        chain_ok = None
        if chain_applies(arm, gib) and error is None:
            chain_ok, chain_timings, err = self.failback_chain(tag, s, dst, rep, nfs_dns, dst_svm)
            timings.update(chain_timings)
            error = self.step_error(error, err, "failback")
            checks.append({"name": "failback_completed", "ok": bool(chain_ok)})
        if not self.dry and error is None:
            rec = self.relationship(self.swaps()[self.rel_symbol(dst)])
            checks.append({"name": "relationship_snapmirrored_and_healthy", "ok": rec.get("state") == "snapmirrored" and rec.get("healthy") is True})
        self.delete_relationship(tag, m0.SVM, s.vol, dst_svm, dst)
        self.retire_in(tag, dst, dst_svm)
        if self.dry:
            return
        self.finish_pair(arm, gib, rep, started, timings, checks, error, clock, dst, dst_svm)

    @staticmethod
    def step_error(current: dict[str, str] | None, code: str | None, what: str) -> dict[str, str] | None:
        if current is not None or code is None:
            return current
        return {"code": code, "source": "ontap", "message": f"{what} did not complete: {code}"}

    def find_planned(self, entry: dict[str, Any]) -> dict[str, Any] | None:
        """A planned entry that a stopped attempt left: abandoned when another entry of that kind and name was created later; else the base lookup."""
        if any(e["entry_id"] != entry["entry_id"] and e["kind"] == entry["kind"] and e["name"] == entry["name"] for e in self.manifest.created()):
            return None
        return super().find_planned(entry)

    def svm2_dns(self) -> str:
        """p5m_svm2's NFS DNS name with its SVM id as the symbol: the run swaps it back, so the plan and the run name the same mount (the id is bound)."""
        # The same text in the plan and the run (the run swaps the symbol for the bound SVM id). The plan used to say <svm2-nfs-dns> while the run sent
        # the real name, and the plan gate stopped both M5X runs at the two-SVM chain (2026-11-23, 2026-12-04).
        name = f"{self.svm2_symbol()}.{self.fs_id}.fsx.{m0.REGION}.amazonaws.com"
        if not self.dry:
            real, sid = self.state.get("svm2_nfs_dns"), self.swaps().get(self.svm2_symbol())
            if real and sid and real != name.replace(self.svm2_symbol(), sid):
                raise SystemExit(f"p5m_svm2's NFS DNS name {real!r} is not of the form <svm-id>.<fs-id>.fsx.<region>.amazonaws.com; stop and look")
        return name

    def chain_nas(self, dst_svm: str) -> tuple[str, str]:
        """The NFS name and the export policy through which the chain mounts the writable destination in ``dst_svm``."""
        if dst_svm == m0.SVM:
            return str(self.state.get("nfs_dns", "<nfs-dns>")), self.EXPORT_POLICY
        return self.svm2_dns(), SVM2_POLICY

    def failback_chain(self, tag: str, s: m1.Series, dst: str, rep: int, nfs_dns: str, dst_svm: str = SVM2) -> tuple[bool | None, dict[str, Any], str | None]:
        """Break, write to the destination, reverse relationship, reverse resync, reverse update, reverse break, resync of the original direction.
        Every step has its own time; the destination is mounted through p5m_svm2's NFS endpoint while it is writable. The source is unmounted for
        the chain (its role flips twice) and mounted again at the end."""
        fwd = self.rel_symbol(dst)
        rev_dst = s.vol  # the original source volume is the reverse relationship's destination
        t: dict[str, Any] = {}
        dst_dns, dst_policy = self.chain_nas(dst_svm)
        dvol = m0._s(dst, "ontap-uuid-of")  # noqa: SLF001
        dmnt = f"/mnt/{dst}"
        self.ssm(f"{tag}-chain-umount-source", ["cd /", f"umount {s.mnt} && echo unmounted"])
        quiesce, brk = self.place(ops.snapmirror_quiesce(fwd)[0], dst_svm), self.place(ops.snapmirror_break(fwd)[0], dst_svm)
        v, err = self.patch_state(tag, dst, "break", [quiesce, brk], "broken_off", "snapmirror-break", s.vol, dst)
        if v is not None:
            t["break_seconds"] = v
        if err:
            return None, t, err
        if not self.dry and s.gib == CHAIN_GIB:  # the FSx API took 420 to 1,615 s to report RW in the first run: waited for at 1 GiB only, so the run fits its hours
            vid = self.swaps()[m0._s(dst)]  # noqa: SLF001
            sync = self.wait_volume_type(vid, "RW")
            if sync is not None:
                t["fsx_volume_type_sync_seconds"] = sync
        # the destination is writable: give it a junction path and an export policy of its SVM, mount it, write 100 MiB
        patch = {"nas": {"path": f"/{dst}", "export_policy": {"name": dst_policy}}}
        self.step(f"{tag}-dst-writable", self.place(ops._rest("PATCH", f"/api/storage/volumes/{dvol}", body=patch), dst_svm), route=ROUTE)  # noqa: SLF001
        wres = self.ssm(f"{tag}-dst-write", [f"mkdir -p {dmnt}", f"mountpoint -q {dmnt} || mount -t nfs -o nfsvers=4.1 {dst_dns}:/{dst} {dmnt}", self.stamp("WRITE_START"),
                                             f"dd if=/dev/urandom of={dmnt}/chg_dst_{rep}.bin bs=1M count={CHANGE_MIB} conv=fsync status=none", "sync", self.stamp("WRITE_END")])  # fmt: skip
        if not self.dry:
            stamps = dict(STAMP.findall(str(wres.get("stdout", ""))))
            if "WRITE_START" in stamps and "WRITE_END" in stamps:
                t["dst_write_seconds"] = round(max(0.0, (parse_utc(stamps["WRITE_END"]) - parse_utc(stamps["WRITE_START"])).total_seconds()), 1)
            else:
                return None, t, "dst-write-not-timed"
        # reverse: create, resync, update, break
        rev_name = f"p5m_rev_{dst}"
        rev_entry = None if self.dry else self.manifest.plan("snapmirror", rel_name(rev_name), vserver=m0.SVM, source=dst, destination=rev_dst)
        t0 = time.monotonic()
        res = self.step(f"{tag}-reverse-create", ops.snapmirror_create(dst_svm, dst, m0.SVM, rev_dst, POLICY)[0], route=ROUTE)
        t["reverse_create_seconds"] = round(time.monotonic() - t0, 1)
        if not self.dry:
            if res["outcome"] != "ok":
                self.manifest.abandon(rev_entry)
                return None, t, f"reverse-create-{res['outcome']}"
            recs = self.get("/snapmirror/relationships", {"destination.path": f"{m0.SVM}:{rev_dst}", "fields": "uuid,state"})["records"]
            if len(recs) != 1:
                self.manifest.abandon(rev_entry)
                return None, t, "reverse-relationship-not-found"
            self.manifest.confirm(rev_entry, uuid=recs[0]["uuid"], readback=lambda: {"name": rel_name(rev_name), "uuid": recs[0]["uuid"]})
            self.bind(f"<uuid-of:{rel_name(rev_name)}>", recs[0]["uuid"])
        rev = f"<uuid-of:{rel_name(rev_name)}>"
        resync = ops.snapmirror_resync(rev)[0]
        t0, tt = time.time(), None
        res = self.step(f"{tag}-reverse-resync", resync, route=ROUTE)
        if not self.dry:
            if res["outcome"] != "ok":
                return None, t, f"reverse-resync-{res['outcome']}"
            seen, rec, err = self.wait_transfer(self.swaps()[rev], t0)
            if err:
                return None, t, err
            tt = round(seen - t0, 1)
            t["reverse_resync_seconds"] = tt
        self.ssm(f"{tag}-dst-write-2", [f"dd if=/dev/urandom of={dmnt}/chg_dst2_{rep}.bin bs=1M count={CHANGE_MIB} conv=fsync status=none", "sync"])
        t0 = time.time()
        res = self.step(f"{tag}-reverse-update", ops.snapmirror_transfer(rev)[0], route=ROUTE)
        if not self.dry:
            if res["outcome"] != "ok":
                return None, t, f"reverse-update-{res['outcome']}"
            seen, _, err = self.wait_transfer(self.swaps()[rev], t0)
            if err:
                return None, t, err
            t["reverse_update_seconds"] = round(seen - t0, 1)
        self.ssm(f"{tag}-dst-umount", ["cd /", f"umount {dmnt} && echo unmounted"])
        v, err = self.patch_state(tag, rev_name, "reverse-break", [ops.snapmirror_quiesce(rev)[0], ops.snapmirror_break(rev)[0]], "broken_off", "snapmirror-break", dst, rev_dst)
        if v is not None:
            t["reverse_break_seconds"] = v
        if err:
            return None, t, err
        v, err = self.patch_state(tag, dst, "forward-resync", [self.place(ops.snapmirror_resync(fwd)[0], dst_svm)], "snapmirrored", "snapmirror-resync", s.vol, dst)
        if v is not None:
            t["forward_resync_seconds"] = v
        if err:
            return None, t, err
        # the reverse relationship is no longer needed
        self.delete_reverse(tag, rev_name, dst, rev_dst, dst_svm)
        self.ssm(f"{tag}-chain-mount-source", [self.mount_cmd(s, nfs_dns), f"mountpoint -q {s.mnt} && echo mounted"])
        return True, t, None

    def delete_reverse(self, tag: str, rev_name: str, dst: str, rev_dst: str, dst_svm: str = SVM2) -> None:
        rel = f"<uuid-of:{rel_name(rev_name)}>"
        entry = None
        if not self.dry:
            entry = next(e for e in self.manifest.created() if e["kind"] == "snapmirror" and e["name"] == rel_name(rev_name))
            self.manifest.record_delete(entry["entry_id"])
        self.step(f"{tag}-reverse-delete-destination", ops.snapmirror_delete(rel, destination_only=True)[0], route=ROUTE, guard=None if self.dry else self.guard_snapmirror("snapmirror-delete", dst, rev_dst))
        release = self.place(ops._rest("DELETE", "/api/private/cli/snapmirror/release", query={"source-path": f"{dst_svm}:{dst}", "destination-path": f"{m0.SVM}:{rev_dst}"}), dst_svm)  # noqa: SLF001
        self.step(f"{tag}-reverse-release-source", release, route="cli-passthrough", guard=None if self.dry else self.guard_snapmirror("snapmirror-release", dst, rev_dst))
        if not self.dry:
            self.manifest.record_done(entry["entry_id"])

    def finish_pair(self, arm: str, gib: int, rep: int, started: str, timings: dict[str, Any], checks: list[dict[str, Any]], error: dict[str, str] | None,
                    clock: dict[str, float], dst: str, dst_svm: str) -> None:  # fmt: skip
        ok = error is None and all(c["ok"] for c in checks)
        s = series(gib)
        timings = {**timings, "timings_error_ms": POLL_SECONDS * 1000.0 + 2000.0} if any(k.endswith("_seconds") for k in timings) else timings
        env = self.env2(s, self.last_load, clock)
        env["svm_count_during_measurement"] = SVM_LIMIT if arm in {*ARMS, "cross-fs"} else 5
        caveats = ["initialize_seconds and update_seconds are the operator's POST of the transfer to the poll (2 s) that saw it end in success; the error is about 2 s",
                   f"update: a known {CHANGE_MIB} MiB of incompressible data written on the source before the update",
                   f"the arms were measured in the order {self.ORDER_OF_ARMS} inside the period with {SVM_LIMIT} SVMs" if arm in ARMS else "",
                   "same-svm needs no SVM peer; that it works without one is one observation of another repository, not NetApp's documentation" if arm == "same-svm" else
                   ("two file systems of one Region (cluster peer and SVM peer, intercluster endpoints in the same VPC subnet); the destination file system's own throughput and load are not controlled here"
                    if arm == "cross-fs" else "two SVMs of one cluster: a volume-level relationship (not SVM DR) over an SVM peer with applications snapmirror"),
                   *([("the failback chain ran once per repetition on every arm and at both sizes" if CHAIN_MODE == "all" else
                       f"the failback chain ran once per repetition at {CHAIN_GIB} GiB only"),
                      "the reverse direction follows NetApp's reverse resync procedure (create a relationship from the writable destination back to the source, then resync); "
                      "the REST form of that resync on this ONTAP version is a hypothesis until the first run shows it"] if chain_applies(arm, gib) else []),
                   *([f"fsx_volume_type_sync_seconds: the seconds until the FSx API reported RW after the break; absent when it did not within {VOLUME_TYPE_WAIT_LIMIT_SECONDS} s"
                      + ("" if gib == CHAIN_GIB else f"; not waited for at {gib} GiB (measured at {CHAIN_GIB} GiB only)")]
                     if chain_applies(arm, gib) else []),
                   *([f"repetition {rep} replaces a repetition of this arm that stopped mid-chain (its objects went to the teardown); it ran under its own volume names"]
                     if rep > REPS else []),
                   TIMESTAMP_RESOLUTION_CAVEAT, *self.version_caveats(env), *self.queue_note()]  # fmt: skip
        rec = build_record(
            variant=arm, measurement="M5", gib=gib, rep=rep, of=REPS, order=self.order, started_at=started, ended_at=iso_utc(max(utc_now(), parse_utc(started) + timedelta(seconds=1))),
            timings=timings, checks=checks, result="ok" if ok else "error", error=None if ok else (error or {"code": "check-failed", "source": "script", "message": "a check did not hold"}),
            env=env, plan_id=self.state.get("plan_id", "0" * 64), caveats=[c for c in caveats if c], resources=[{"kind": "fsx-volume", "ref": src_name(gib)}, {"kind": "fsx-volume", "ref": dst}],
            cost_usd=ab_estimate_usd() / 2, config_extra={"arm": arm, "order_of_arms": self.ORDER_OF_ARMS, "destination_svm": dst_svm, "policy": POLICY, "change_mib": CHANGE_MIB,
                                                          "create_via": "fsx-api", "snapmirror_failover_used": False, "failback_chain": chain_applies(arm, gib), "chain_mode": CHAIN_MODE},  # fmt: skip
            purpose="baseline-variance" if arm == "same-svm" else "new-condition",
        )
        self.write_and_charge(rec)
        if not ok:
            fails = self.state.setdefault("failures", {})
            fails[rec["variance"]["group"]] = fails.get(rec["variance"]["group"], 0) + 1
            self.save_state()
            if fails[rec["variance"]["group"]] >= 2:
                raise SystemExit(f"Error Budget: 2 failures in {rec['variance']['group']}; stopping")

    # -- the -force observation (Requirement 15.9, optional, n=1) ------------------------------------------------------------------------
    def snapshot_names(self, ovol_symbol: str) -> list[str]:
        if self.dry:
            return []
        uuid = self.swaps()[ovol_symbol]
        return sorted(r["name"] for r in self.get(f"/storage/volumes/{uuid}/snapshots", {"fields": "name"}).get("records", []))

    @staticmethod
    def outcome(res: dict[str, Any]) -> dict[str, Any]:
        return {k: res.get(k) for k in ("outcome", "http_status", "ontap_code", "message")}

    def force_probe(self) -> None:
        """A throwaway source with a Snapshot taken before its relationship existed, then restored to that Snapshot (older than the SnapMirror
        reference Snapshot): first without ``-force``, then with it when the first is refused; then an update and, when the update fails, a resync."""
        bid = "force"
        if self.state.get("blocks", {}).get(bid) == "started":
            raise SystemExit("block force was started and not finished; read the relationship to p5m_m5_fdst and both volumes, remove what is left, clear the block by hand")
        if not self.block(bid):
            return
        self.cost_check(ab_estimate_usd())
        self.cost_begin()
        self.ensure_client(True, bid)
        s = m1.Series("f01", FORCE_SRC, 1, "large-file")
        tag = "force"
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        started = iso_utc(utc_now())
        clock: dict[str, float] = {}
        if not self.dry:
            self.order += 1
            self.state["order"] = self.order
            self.save_state()
            self.last_load = self.wait_quiet()
            clock = self.clocks()
        ovol = m0._s(FORCE_SRC, "ontap-uuid-of")  # noqa: SLF001
        self.create_volume(tag, s)
        self.ssm(f"{tag}-write-old", [self.mount_cmd(s, nfs_dns), f"dd if=/dev/urandom of={s.mnt}/old.bin bs=1M count={CHANGE_MIB} conv=fsync status=none", "sync"])
        self.step(f"{tag}-snapshot-old", ops.create_snapshot(ovol, FORCE_SNAP)[0], route="rest-post")
        timings: dict[str, Any] = {}
        obs: dict[str, Any] = {"restored_to": FORCE_SNAP, "snapshot_taken": "before the relationship was created"}
        self.create_dp(tag, FORCE_DST, m0.SVM, s.size_mb)
        self.create_relationship(tag, m0.SVM, FORCE_SRC, m0.SVM, FORCE_DST)
        init, err = self.transfer(tag, FORCE_DST, "initialize")
        checks = [{"name": "initialized", "ok": init is not None}]
        self.ssm(f"{tag}-write-new", [f"dd if=/dev/urandom of={s.mnt}/new.bin bs=1M count={CHANGE_MIB} conv=fsync status=none", "sync"])
        upd, err2 = self.transfer(tag, FORCE_DST, "update")
        checks.append({"name": "updated", "ok": upd is not None})
        obs["snapshots_before_restore"] = self.snapshot_names(ovol)
        self.ssm(f"{tag}-umount", ["cd /", f"umount {s.mnt} && echo unmounted"])
        body = {"vserver": m0.SVM, "volume": FORCE_SRC, "snapshot": FORCE_SNAP}
        guard = None if self.dry else self.guard("volume-snapshot-restore", "fsx-volume", FORCE_SRC)
        r1 = self.step(f"{tag}-restore-without-force", ops._rest("POST", "/api/private/cli/volume/snapshot/restore", body=body), route="cli-passthrough", guard=guard)  # noqa: SLF001
        obs["without_force"] = self.outcome(r1)
        if self.dry or r1.get("outcome") != "ok":
            t0 = time.monotonic()
            r2 = self.step(f"{tag}-restore-with-force", ops._rest("POST", "/api/private/cli/volume/snapshot/restore", body={**body, "force": True}),  # noqa: SLF001
                           route="cli-passthrough", guard=guard)  # fmt: skip
            obs["with_force"] = self.outcome(r2)
            if r2.get("outcome") == "ok":
                timings["restore_with_force_seconds"] = round(time.monotonic() - t0, 1)
        obs["force_needed"] = None if self.dry else (r1.get("outcome") != "ok" and obs.get("with_force", {}).get("outcome") == "ok")
        obs["snapshots_after_restore"] = self.snapshot_names(ovol)
        obs["snapshots_removed_by_restore"] = sorted(set(obs["snapshots_before_restore"]) - set(obs["snapshots_after_restore"]))
        rel = self.rel_symbol(FORCE_DST)
        if not self.dry:
            obs["relationship_after_restore"] = self.relationship(self.swaps()[rel])
        t0 = time.time()
        r3 = self.step(f"{tag}-update-after-restore", ops.snapmirror_transfer(rel)[0], route=ROUTE)
        obs["update_after_restore"] = self.outcome(r3)
        e3: str | None = None
        if not self.dry:
            if r3.get("outcome") == "ok":
                seen, rec, e3 = self.wait_transfer(self.swaps()[rel], t0)
                obs["update_after_restore"] |= {"transfer_error": e3, "relationship": rec}
                if e3 is None:
                    timings["update_after_restore_seconds"] = round(seen - t0, 1)
            else:
                e3 = f"update-{r3.get('outcome')}"
        if self.dry or e3:
            v, e4 = self.patch_state(tag, FORCE_DST, "resync-after-restore", [ops.snapmirror_resync(rel)[0]], "snapmirrored", "snapmirror-resync", FORCE_SRC, FORCE_DST)
            obs["resync_after_restore"] = {"seconds": v, "error": e4}
            if v is not None:
                timings["resync_after_restore_seconds"] = v
        self.delete_relationship(tag, m0.SVM, FORCE_SRC, m0.SVM, FORCE_DST)
        self.retire_in(tag, FORCE_DST, m0.SVM)
        self.retire_in(tag, FORCE_SRC, m0.SVM)
        if self.dry:
            self.end(bid)
            return
        checks.append({"name": "restore_outcome_recorded", "ok": "without_force" in obs})
        ok = all(c["ok"] for c in checks) and err is None and err2 is None
        env = self.env2(s, self.last_load, clock)
        rec = build_record(
            variant="force-restore", measurement="M5", gib=1, rep=1, of=1, order=self.order, started_at=started, ended_at=iso_utc(max(utc_now(), parse_utc(started) + timedelta(seconds=1))),
            timings={**timings, "timings_error_ms": POLL_SECONDS * 1000.0 + 2000.0} if timings else timings, checks=checks, result="ok" if ok else "error",
            error=None if ok else {"code": err or err2 or "check-failed", "source": "ontap" if (err or err2) else "script", "message": "the relationship did not initialise or update before the restore"},
            env=env, plan_id=self.state.get("plan_id", "0" * 64),
            caveats=["n=1, one throwaway same-SVM relationship (Requirement 15.9): what ONTAP answered on this version, not a general rule",
                     "the restore ran through the CLI pass-through (volume snapshot restore), first without -force, then with it only when the first was refused",
                     "the update after the restore and, when it failed, the resync are what the relationship did next; their error codes are ONTAP's",
                     TIMESTAMP_RESOLUTION_CAVEAT, *self.version_caveats(env)],
            resources=[{"kind": "fsx-volume", "ref": FORCE_SRC}, {"kind": "fsx-volume", "ref": FORCE_DST}], cost_usd=ab_estimate_usd() / 2, route="cli-passthrough",
            config_extra={"observations": obs, "policy": POLICY, "change_mib": CHANGE_MIB},
            purpose="new-condition",
        )
        self.write_and_charge(rec)
        self.end(bid)

    # -- the 24-hour lag -------------------------------------------------------------------------------------------------------------
    def lag(self) -> None:
        bid = "lag"
        if not self.block(bid):
            return
        self.cost_check(lag_estimate_usd())
        self.cost_begin()
        self.ensure_client(True, "lag")
        s = series(CHAIN_GIB)
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        tag = "lag"
        if not self.dry:
            self.last_load = self.wait_quiet()
        self.once(f"{bid}:dp", lambda: self.create_dp(tag, LAG_DST, m0.SVM, s.size_mb))
        self.once(f"{bid}:relationship", lambda: self.create_relationship(tag, m0.SVM, s.vol, m0.SVM, LAG_DST, schedule=SCHEDULE))
        self.once(f"{bid}:init", lambda: self.transfer(tag, LAG_DST, "initialize"))
        self.once(f"{bid}:metrics", self.list_metrics_block)
        self.once(f"{bid}:load", lambda: self.start_load(s, nfs_dns))
        self.once(f"{bid}:sample", lambda: self.sample_lag(LAG_DST))
        self.once(f"{bid}:record", lambda: self.write_lag_record(s, LAG_DST))
        self.ssm(f"{tag}-stop-load", [f"systemctl stop {LOAD_UNIT} || true"])
        self.once(f"{bid}:delete", lambda: self.delete_relationship(tag, m0.SVM, s.vol, m0.SVM, LAG_DST))
        self.once(f"{bid}:retire", lambda: self.retire_in(tag, LAG_DST, m0.SVM))
        self.end(bid)

    def start_load(self, s: m1.Series, nfs_dns: str) -> None:
        """A known write load: 100 MiB every 5 minutes into four files in turn, as a transient systemd unit on the client (288 cycles = 24 h)."""
        loop = (f"for i in $(seq 1 {LAG_HOURS * 12}); do dd if=/dev/urandom of={s.mnt}/lagload_$((i % 4)).bin bs=1M count={CHANGE_MIB} conv=fsync status=none; sleep 300; done")
        self.ssm("lag-start-load", [self.mount_cmd(s, nfs_dns), f"systemctl stop {LOAD_UNIT} 2>/dev/null || true", f"systemd-run --unit {LOAD_UNIT} /bin/bash -c {json.dumps(loop)}",
                                    self.stamp("WRITE_START")])  # fmt: skip
        if not self.dry:
            self.state["lag_started_at"] = iso_utc(utc_now())
            self.save_state()

    def sample_lag(self, dst: str) -> None:
        """Read ``lag_time`` every minute for 24 hours (resumes from the first sample's time) and append each sample to a file."""
        self.sample_lags([dst])

    def sample_lags(self, dsts: list[str]) -> None:
        """Every minute, read ``lag_time`` of each relationship in ``dsts`` (one row per relationship, keyed by ``dst``) until 24 hours after the load started."""
        if self.dry:
            return
        started = parse_utc(self.state["lag_started_at"])
        end = started + timedelta(hours=LAG_HOURS)
        uuids = {d: self.swaps()[self.rel_symbol(d)] for d in dsts}
        next_at = time.time()
        last_reopen = time.time()
        while utc_now() < end:
            self.activity = f"sampling lag of {len(uuids)} relationship(s) until {iso_utc(end)}"
            auth_stopped = False
            for dst, uuid in uuids.items():
                row: dict[str, Any] = {"at": iso_utc(utc_now()), "dst": dst}
                try:
                    rec = self.relationship(uuid)
                    row |= {"lag_seconds": parse_iso_duration(rec.get("lag_time")), "state": rec.get("state"), "healthy": rec.get("healthy"), "transfer_state": rec.get("transfer", {}).get("state")}
                except Exception as exc:  # noqa: BLE001 - a missed sample is recorded as missing, never invented
                    row["error"] = type(exc).__name__
                    auth_stopped = auth_stopped or type(exc).__name__ == "AuthenticationStop"
                with open(self.samples_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(row) + "\n")
            if auth_stopped and time.time() - last_reopen >= REOPEN_AFTER_AUTH_STOP_SECONDS:
                # the client stops for good after one refused authentication (no retry: a retry loop can lock fsxadmin). Observed: one refusal
                # at 2026-11-24T11:03Z, the same credentials worked at 14:4xZ. Open the session again, once per 15 minutes at most.
                last_reopen = time.time()
                try:
                    self.open_session()
                    logger.warning("reopened the ONTAP session after an authentication stop")
                except Exception as exc:  # noqa: BLE001 - the next sample records the failure again
                    logger.warning("reopening the ONTAP session failed: %s", type(exc).__name__)
            next_at += LAG_SAMPLE_SECONDS
            time.sleep(max(0.0, next_at - time.time()))

    def read_samples(self, dst: str | None = None) -> list[dict[str, Any]]:
        """The samples, of one relationship when ``dst`` is named (a row without ``dst`` is from a run that sampled one relationship)."""
        rows = [json.loads(line) for line in self.samples_path.read_text().splitlines() if line.strip()] if self.samples_path.exists() else []
        return [r for r in rows if dst is None or r.get("dst", dst) == dst]

    def collector_values(self, dst: str, start: datetime, end: datetime, dst_svm: str | None = None) -> tuple[list[float], dict[str, Any]]:
        """The collector's 5-minute SnapMirrorLagSeconds and its CollectorSucceeded failures from CloudWatch (reads only)."""
        dims = [f"Name=FileSystemId,Value={self.fs_id}", f"Name=SourcePath,Value={m0.SVM}:{src_name(CHAIN_GIB)}", f"Name=DestinationPath,Value={dst_svm or m0.SVM}:{dst}"]
        lag = self.aws_json(["aws", "cloudwatch", "get-metric-statistics", "--namespace", COLLECTOR_NAMESPACE, "--metric-name", "SnapMirrorLagSeconds", "--dimensions", *dims,
                             "--start-time", iso_utc(start), "--end-time", iso_utc(end), "--period", "300", "--statistics", "Maximum"])
        hb = self.aws_json(["aws", "cloudwatch", "get-metric-statistics", "--namespace", COLLECTOR_NAMESPACE, "--metric-name", "CollectorSucceeded",
                            "--dimensions", f"Name=FileSystemId,Value={self.fs_id}", "Name=Collector,Value=snapmirror", "--start-time", iso_utc(start), "--end-time", iso_utc(end),
                            "--period", "300", "--statistics", "Minimum"])  # fmt: skip
        pts = sorted(lag.get("Datapoints", []), key=lambda p: p["Timestamp"])
        hbs = hb.get("Datapoints", [])
        expected = int((end - start).total_seconds() // 300)
        return [float(p["Maximum"]) for p in pts], {"collector_failed_points": sum(1 for p in hbs if p["Minimum"] < 1), "collector_missing_points": max(0, expected - len(hbs)), "collector_expected_points": expected}

    def write_lag_record(self, s: m1.Series, dst: str, *, variant: str = "lag-24h", dst_svm: str | None = None,
                         scope: str = "same-SVM relationship, no SVM peer") -> None:
        if self.dry:
            return
        samples = self.read_samples(dst)
        values = [x["lag_seconds"] for x in samples if x.get("lag_seconds") is not None]
        started = parse_utc(self.state["lag_started_at"])
        end = started + timedelta(hours=LAG_HOURS)
        coll, coll_meta = self.collector_values(dst, started, end, dst_svm) if values else ([], {})
        dist = distribution(values) if values else {}
        cmp_ = collector_comparison(values, coll) if values else {}
        checks = [{"name": "samples_at_least_95_percent", "ok": len(samples) >= 0.95 * LAG_HOURS * 60}, {"name": "lag_values_present", "ok": bool(values)},
                  # the first window passed the check above with 1,207 values out of 1,441 attempts: count the samples that carry a value
                  {"name": "values_at_least_95_percent", "ok": len(values) >= 0.95 * LAG_HOURS * 60}]
        ok = all(c["ok"] for c in checks)
        env = self.env2(s, self.last_load, {})
        rec = build_record(
            variant=variant, measurement="M5", gib=CHAIN_GIB, rep=1, of=1, order=self.order + 1, started_at=iso_utc(started), ended_at=iso_utc(max(end, started + timedelta(seconds=1))),
            timings={**dist, "timings_error_ms": LAG_SAMPLE_SECONDS * 1000.0}, checks=checks, result="ok" if ok else "error",
            error=None if ok else {"code": "too-few-samples", "source": "script", "message": f"{len(samples)} samples, {len(values)} with a lag value"}, env=env, plan_id=self.state.get("plan_id", "0" * 64),
            caveats=[f"{len(samples)} one-minute samples of ONTAP REST lag_time (ISO 8601 duration); the distribution is computed from them, not from the collector",
                     f"schedule {SCHEDULE}; a known write of {CHANGE_MIB} MiB every 5 minutes; lag is a sawtooth, near 0 right after an update and near 5 minutes before the next",
                     "the collector's values are CloudWatch maxima of 5-minute periods (read afterwards); they show which phase the default 5-minute collection reads",
                     f"one relationship, one 24-hour window (sample run); {scope}",
                     TIMESTAMP_RESOLUTION_CAVEAT, *self.version_caveats(env)],
            resources=[{"kind": "fsx-volume", "ref": src_name(CHAIN_GIB)}, {"kind": "fsx-volume", "ref": dst}], cost_usd=self.cost_actual(),
            config_extra={"samples": len(samples), "samples_with_value": len(values), "schedule": SCHEDULE, "load_mib_per_5min": CHANGE_MIB, "sample_interval_seconds": LAG_SAMPLE_SECONDS,
                          **cmp_, **coll_meta},  # fmt: skip
            purpose="new-condition",
        )
        self.write_and_charge(rec)

    # -- AWS/FSx list-metrics (M6.1) ----------------------------------------------------------------------------------------------------
    def list_metrics_block(self) -> None:
        if self.dry:
            return
        names, pages = self.list_metrics()
        started = iso_utc(utc_now())
        hits = sorted({n for n in names if re.search(r"snap|mirror|lag", n, re.I)})
        env = self.env2(series(CHAIN_GIB), self.last_load, {})
        rec = build_record(
            variant="freshness-probe", measurement="M6", gib=CHAIN_GIB, rep=1, of=1, order=self.order + 1, started_at=started, ended_at=iso_utc(parse_utc(started) + timedelta(seconds=1)), timings={},
            checks=[{"name": "list_metrics_complete", "ok": True}, {"name": "snap_mirror_lag_names_absent", "ok": not hits}], result="ok", error=None, env=env,
            plan_id=self.state.get("plan_id", "0" * 64), caveats=["aws cloudwatch list-metrics --namespace AWS/FSx while a SnapMirror relationship existed; the result is the list of names, not a claim about other namespaces",
                                                                  TIMESTAMP_RESOLUTION_CAVEAT], resources=[{"kind": "fsx-volume", "ref": src_name(CHAIN_GIB)}], cost_usd=0.0, route="cloudwatch",
            config_extra={"metric_names": len(names), "pages": pages, "names_with_snap_mirror_or_lag": hits, "complete": True},
        )
        self.write_and_charge(rec)

    def list_metrics(self) -> tuple[list[str], int]:
        """All metric names of ``AWS/FSx`` (follows ``NextToken`` to the end; an empty ``--query`` result is not taken as completeness)."""
        if self.dry:
            return [], 0
        names: set[str] = set()
        token: str | None = None
        pages = 0
        while True:
            argv = ["aws", "cloudwatch", "list-metrics", "--namespace", "AWS/FSx", *(["--next-token", token] if token else [])]
            page = read_with_backoff(lambda argv=argv: self.aws_json(argv), "CloudWatch list-metrics")
            pages += 1
            names |= {m["MetricName"] for m in page.get("Metrics", [])}
            token = page.get("NextToken")
            if not token:
                return sorted(names), pages

    # -- final ----------------------------------------------------------------------------------------------------------------------------------
    def final(self) -> None:
        bid = "final"
        if not self.block(bid):
            return
        for gib in SIZES:
            s = series(gib)
            self.ssm(f"s{gib:02d}-final-umount", ["cd /", f"umount {s.mnt} && echo unmounted"])
            self.once(f"{bid}:{gib}:retire", lambda gib=gib: self.retire_in(f"s{gib:02d}-final", src_name(gib), m0.SVM))
        self.ensure_client(False, "final")
        self.end(bid)

    # -- export --------------------------------------------------------------------------------------------------------------------------------------
    def export(self) -> list[str]:
        art = {"volumes": self.svm_volumes(), "queue": self.queue(), "svm_count": self.svm_count(), "svm_period": {k: self.state.get(k) for k in ("svm_count_6_from", "svm_count_6_until")},
               "svm_billing": self.state.get("svm_billing"), "datasets": self.state.get("datasets", {}), "client": self.state.get("client", {}), "relationships": self.get("/snapmirror/relationships", {"fields": "uuid,state,source.path,destination.path,healthy,lag_time"}).get("records", [])}  # fmt: skip
        path = self.base / "export-state-m5.json"
        path.write_text(json.dumps(art, indent=1, default=str))
        files = [str(path), str(self.base / self.RESULTS_FILE), str(self.calls_path), str(self.base / "index.jsonl"), str(self.samples_path)]
        self.manifest.record_export([f for f in files if Path(f).exists()])
        return files


def summary(records_dir: Path) -> dict[str, Any]:
    """Median, min, max and n per group of the ok records (a quick look; ``summarize`` is the official one)."""
    groups: dict[str, list[float]] = {}
    for f in sorted(records_dir.glob(f"{MID}-*.json")):
        r = json.loads(f.read_text())
        v = r["timings"].get("initialize_seconds")
        if r["result"] == "ok" and v is not None:
            groups.setdefault(r["variance"]["group"], []).append(float(v))
    return {g: {"n": len(v), "min": min(v), "median": statistics.median(v), "max": max(v)} for g, v in groups.items()}


# ---------------------------------------------------------------------------
# The collector (Terraform), from the maintainer's terminal
# ---------------------------------------------------------------------------
def _run(argv: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)  # noqa: S603


def collector_main(args: argparse.Namespace) -> int:
    """``collector plan|apply|verify|destroy``. ``plan`` saves the plan and refuses anything but additions; ``apply`` applies only that saved plan;
    ``verify`` reads ``CollectorSucceeded`` of the first two runs and disables the schedule when one is 0; ``destroy`` runs ``terraform destroy``."""
    module = Path(args.module_dir)
    plan_file = Path(args.plan_file)
    if args.action == "plan":
        extra = terraform_vars(file_system_id=args.file_system_id, management_ip=args.management_ip, secret_arn=args.secret_arn, vpc_id=args.vpc_id, subnet_ids=args.subnet_id, measurement_id=MID)
        proc = _run(["terraform", "plan", "-input=false", "-lock=false", f"-out={plan_file}", *extra], module)
        if proc.returncode != 0:
            print(proc.stderr[-800:], file=sys.stderr)
            return 1
        shown = _run(["terraform", "show", "-json", str(plan_file)], module)
        counts = terraform_plan_changes(json.loads(shown.stdout))
        print(json.dumps(counts))
        return 0 if plan_is_additive(counts) else 3
    if args.action == "apply":
        shown = _run(["terraform", "show", "-json", str(plan_file)], module)
        if shown.returncode != 0 or not plan_is_additive(terraform_plan_changes(json.loads(shown.stdout))):
            print("the saved plan is missing or is not additions only; nothing is applied", file=sys.stderr)
            return 3
        if not args.auth_checked:
            print("run `inspect` on the driver (GET /api/cluster once with the secret) and pass --auth-checked", file=sys.stderr)
            return 3
        return _run(["terraform", "apply", "-input=false", str(plan_file)], module).returncode
    if args.action == "verify":
        end = utc_now()
        start = end - timedelta(minutes=20)
        out = subprocess.run(["aws", "cloudwatch", "get-metric-statistics", "--region", m0.REGION, "--namespace", COLLECTOR_NAMESPACE, "--metric-name", "CollectorSucceeded", "--dimensions",  # noqa: S603, S607
                              f"Name=FileSystemId,Value={args.file_system_id}", "Name=Collector,Value=snapmirror", "--start-time", iso_utc(start), "--end-time", iso_utc(end), "--period", "300",
                              "--statistics", "Minimum", "--output", "json"], stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)  # fmt: skip
        pts = sorted(json.loads(out.stdout or "{}").get("Datapoints", []), key=lambda p: p["Timestamp"])
        ok = len(pts) >= 1 and all(p["Minimum"] >= 1 for p in pts[:2])
        print(json.dumps({"points": len(pts), "ok": ok}))
        if not ok and pts:
            subprocess.run(["aws", "events", "disable-rule", "--region", m0.REGION, "--name", f"{COLLECTOR_NAME_PREFIX}-schedule"], stdin=subprocess.DEVNULL, check=False)  # noqa: S603, S607
        return 0 if ok else 1
    if args.action == "destroy":
        extra = terraform_vars(file_system_id=args.file_system_id, management_ip=args.management_ip, secret_arn=args.secret_arn, vpc_id=args.vpc_id, subnet_ids=args.subnet_id, measurement_id=MID)
        return _run(["terraform", "destroy", "-input=false", "-auto-approve", *extra], module).returncode
    return 2


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("command", choices=["dry-run", "run", "inspect", "export", "teardown", "verify", "status", "collector"])
    p.add_argument("action", nargs="?", choices=["plan", "apply", "verify", "destroy"])
    p.add_argument("--stages", default="")
    p.add_argument("--plan-id")
    p.add_argument("--module-dir")
    p.add_argument("--plan-file", default="/tmp/p5-m5.plan")  # noqa: S108
    p.add_argument("--file-system-id")
    p.add_argument("--management-ip")
    p.add_argument("--secret-arn")
    p.add_argument("--vpc-id")
    p.add_argument("--subnet-id", action="append", default=[])
    p.add_argument("--auth-checked", action="store_true")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    if MID == PLACEHOLDER_MID:
        print("P5_M5_MID is not set (the form is p5-m5-<YYYYMMDD>)", file=sys.stderr)
        return 2
    if args.command == "collector":
        if not args.action or not args.module_dir:
            print("collector needs an action and --module-dir", file=sys.stderr)
            return 2
        return collector_main(args)
    pr = M5(dry=args.command == "dry-run", stages=parse_stages(args.stages) if args.stages else [], plan_id=args.plan_id)
    try:
        if args.command == "status":
            print(json.dumps({"blocks": pr.state.get("blocks", {}), "cost_usd_m5": pr.state.get("cost_usd"), "cost_usd_all": pr.shared.spent(), "failures": pr.state.get("failures", {}),
                              "svm_count_6_from": pr.state.get("svm_count_6_from"), "svm_count_6_until": pr.state.get("svm_count_6_until"), "lag_samples": len(pr.read_samples()),
                              "summary": summary(pr.raw)}, indent=1, default=str))  # fmt: skip
        elif args.command == "inspect":
            pr.open_session()
            cluster = pr.get("/cluster", {"fields": "name"})
            print(json.dumps({"cluster": cluster.get("name"), "svm_count": pr.svm_count(), "volumes": pr.svm_volumes(), "queue": pr.queue(), "load": pr.check_load()}, default=str))
        elif args.command in {"dry-run", "run"}:
            pr.dry = True
            if not pr.state.get("ami") or args.command == "dry-run":
                pr.state["ami"] = pr.sess.client("ssm").get_parameter(Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64")["Parameter"]["Value"]
                svm = pr.sess.client("fsx").describe_storage_virtual_machines(StorageVirtualMachineIds=[pr.svm1_id])["StorageVirtualMachines"][0]
                pr.state["nfs_dns"] = svm["Endpoints"]["Nfs"]["DNSName"]
                pr.state["git_sha"] = os.environ.get("P5_GIT_SHA") or subprocess.run(["git", "rev-parse", "HEAD"], stdin=subprocess.DEVNULL, capture_output=True, text=True, cwd=m0.REPO, check=False).stdout.strip() or "unknown"  # noqa: S603, S607
                pr.state["aws_cli"] = subprocess.run(["aws", "--version"], stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False).stdout.split()[0]  # noqa: S603, S607
                pr.save_state()
            pr.sequence()
            pid = guards.plan_id(pr.plan_ops())
            head = [f"# SVM billing: {SVM_BILLING_BASIS}; estimated SVM charge US${svm_cost_estimate_usd()}", f"# arm order: {[f'{r}{a[0]}' for r, a in arm_order()]}"]
            text = "\n".join(head + [f"{n + 1:03d} {x['label']}: {ops.render({k: v for k, v in x.items() if k != 'label'})[:300]}" for n, x in enumerate(pr.plan)])
            if args.command == "dry-run":
                (pr.base / f"dryrun-m5-{pid[:8]}.txt").write_text(text + f"\nplan_id={pid}\nsteps={len(pr.plan)}\n")
                print(text)
                print(f"plan_id={pid} steps={len(pr.plan)} expected_cost_usd={total_estimate_usd()}")
                return 0
            if pid != args.plan_id:
                print(f"plan differs from the dry-run: {pid} != {args.plan_id}", file=sys.stderr)
                return 2
            pr.state["plan_id"] = pid
            pr.save_state()
            pr.gate.start(pr.gate.register_dry_run(pr.plan_ops()))
            pr.dry, pr.plan = False, []
            pr.client_up = bool(pr.state.get("client_up", True))
            if pr.stages != ["stack"]:
                pr.open_session()
                pr.client.poll_interval = 2.0  # type: ignore[union-attr]
                pr.state.setdefault("queue_before", pr.queue())
                pr.state.setdefault("volumes_before", pr.svm_volumes())
                pr.state.setdefault("svm_count_before", pr.svm_count())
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
            q = [e for e in pr.queue() if str(e["name"]).startswith("p5m_m5")]
            n = pr.svm_count()
            print(json.dumps({"complete": v.complete, "still_present": v.still_present, "queue_p5m_m5": q, "svm_count": n}))
            return 0 if v.complete and not q and n == SVM_LIMIT - 1 else 1
    except RecordError as exc:
        print(f"record error: {exc}", file=sys.stderr)
        return 2
    finally:
        pr.close_session()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
