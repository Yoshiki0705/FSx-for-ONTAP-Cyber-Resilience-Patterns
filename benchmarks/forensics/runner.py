"""Executor base of the third pillar's measurements FM1 to FM5, on the second pillar's driver plumbing.
The shape is the second pillar's (``benchmarks/recovery/m2_backup_restore.py`` and ``m3_restore_testing.py``): one
``sequence()`` serves both the dry-run (it only lists the operations) and the run (it executes exactly that list through
``guards.PlanGate``); state and blocks make a restart skip what is done; every created resource enters the
Teardown_Manifest before the call that creates it; a read that loses its connection is retried, a write is never repeated
(it stops the run). What this module adds, on top of the shared code:
* ``step`` checks every operation against ``fm_guards`` (an allow-list of ``p6f_`` writes; no irreversible verb) before the plan
  gate, and sends ONTAP CLI lines through the REST passthrough (``cli_rest``): the driver instance has no SSH.
* the cost ledger is the second pillar's file format (``cost-ledger.json``, US$10 per measurement and US$50 in total). **The
  authoritative ledger lives with the second pillar's driver**; a run refuses to start until the ledger on this instance carries
  the second pillar's entries (synced with ``chain`` / ``driver_ctl pull``; the maximum per key is kept, a value never goes down).
* ``wait_quiet`` (the shared load gate) runs before each measurement block; it reads the whole file system's utilisation from
  CloudWatch and leaves out only this driver's own client commands, so another session's load (the second pillar's) is counted.
* ``session.lock`` (``benchmarks.recovery.ledger.SessionLock``) is held for the length of a run. It is local to this instance: it does
  not stop the second pillar's driver on another instance, and the load gate does that part.
Evidence tiers: the ONTAP CLI passthrough mapping, the REST shapes of the audit file read and the access point request are
``hypothesis`` until the first real run (待機列 #6).
"""
from __future__ import annotations

import json
import logging
import os
import re
import subprocess  # noqa: S404 - git and aws --version with argument lists
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3

from benchmarks.forensics import (
    cli_rest,
    fm_guards,
    profile,
    teardown_kinds,  # noqa: F401 - registers the third pillar's resource kinds
)
from benchmarks.recovery import guards, ops, teardown
from benchmarks.recovery import m0_capability as m0
from benchmarks.recovery import m1_measure as m1
from benchmarks.recovery import m2_backup_restore as m2
from benchmarks.recovery import ontap as ontap_mod
from benchmarks.recovery.common import (
    HEARTBEAT_SECONDS,
    TIMESTAMP_RESOLUTION_CAVEAT,
    Heartbeat,
    RecordError,
    iso_utc,
    keep_awake,
    private_dir,
    read_with_backoff,
    utc_now,
    write_run_record,
)
from benchmarks.recovery.ledger import SessionLock
from benchmarks.recovery.teardown import Manifest

logger = logging.getLogger("p6-fm")
PHASE = "phase6"
GIB_BYTES = 1024**3
PLACEHOLDER_DATE = "00000000"
LEDGER_FILE = "cost-ledger.json"
CLIENT_HOURLY_USD = m2.CLIENT_HOURLY_USD
#: Client running hours per measurement (the design's estimate; ``next-on-fs.md``). ``hypothesis``: not yet measured here.
CLIENT_HOURS = {"FM1": 4.0, "FM2": 3.0, "FM3": 3.0, "FM4": 3.0, "FM5": 6.0}
#: A flat allowance for request charges that the Pricing API did not price for FSx for ONTAP S3 Access Points (task 3.1).
REQUEST_ALLOWANCE_USD = 0.5
ROUND_ALLOWANCE_USD = 0.01
TAG_SETTLE_SECONDS = 60
AUDIT_MESSAGES_CAP = 5000
FILE_READ_BYTES = 1024 * 1024  # ONTAP reads at most 1 MB of file data per request
EMPTY_OK_OPTIONS = frozenset({"log_prefix"})  # a trail without an S3 key prefix writes under AWSLogs/ at the bucket's root
CLOCK_LIMIT_MS = 50.0  # approval #6: above this the measurement waits
AUDIT_PATCH_PLACEHOLDER = {"values": "<audit-current-values>"}
AUDIT_FULL_PCT = 80.0  # the audit destination volume stops the measurement at this utilisation (D-17)
class WriteStop(SystemExit):
    """A write failed. It is not repeated: the run stops and the maintainer looks (the second pillar's rule)."""
class NeedsHuman(guards.GuardError):  # noqa: N818 - a stop that is for the maintainer to resolve
    """The environment is not as the approval assumed (for example an audit configuration already exists)."""
SETTINGS_FILE = "run.json"
def settings_path() -> Path:
    return private_dir() / "measurements" / PHASE / SETTINGS_FILE
def load_settings() -> dict[str, Any]:
    """``run.json`` of the third pillar: the start date, the client and the options the maintainer bound (``driver bind``)."""
    path = settings_path()
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
def save_settings(settings: dict[str, Any]) -> None:
    path = settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(settings, indent=1, sort_keys=True), encoding="utf-8")
    tmp.replace(path)
def estimate_usd(fm: str) -> float:
    """Upper-bound estimate of one measurement: client hours at the shared rate plus the request allowance."""
    return round(CLIENT_HOURS[fm] * CLIENT_HOURLY_USD + REQUEST_ALLOWANCE_USD, 4)
def valid_date(date: str) -> bool:
    return bool(re.fullmatch(r"20\d{6}", date))
def fsx_tag_events_from(lookup: Callable[[str], Any], resource_arn: str) -> list[dict[str, Any]]:
    """The tag and untag events of ``resource_arn`` from ``lookup(event_name)`` (``lookup-events`` output), oldest first."""
    out: list[dict[str, Any]] = []
    for name in ("TagResource", "UntagResource"):
        for item in (lookup(name) or {}).get("Events", []):
            ev = json.loads(item.get("CloudTrailEvent") or "{}")
            if ev.get("eventSource") == "fsx.amazonaws.com" and (ev.get("requestParameters") or {}).get("resourceARN") == resource_arn:
                out.append(ev)
    return sorted(out, key=lambda e: str(e.get("eventTime")))


class FmRun(m2.M2):
    """One measurement (FM1 to FM5) of the third pillar. Subclasses define ``FM``, ``STAGES`` and the stage methods."""
    FM = "FM1"
    STAGES: dict[str, str] = {}  # stage part -> method name
    CLIENT_STAGES: frozenset[str] = frozenset()  # stages that use the Measurement_Client (it is stopped after them)
    PHASE = PHASE
    BASELINE_PHASE = "phase5"
    JOB_TIMEOUT_SECONDS = 1200
    def __init__(self, dry: bool, plan_id: str | None = None, date: str | None = None, options: dict[str, Any] | None = None) -> None:
        fm = self.FM.lower()
        self.settings = load_settings()
        self.date = date or os.environ.get("P6_DATE") or self.settings.get("date") or PLACEHOLDER_DATE
        if not dry and not valid_date(self.date):
            raise RecordError("the start date (YYYYMMDD) is not set: `driver bind --date`, or P6_DATE; the same value for every restart")
        self.MID = profile.measurement_id(self.FM, self.date)
        self.STACK = f"p6f-{fm}-{self.date}-client"
        self.STATE_FILE, self.RESULTS_FILE = f"state-{fm}.json", f"results-{fm}.json"
        self.MANIFEST_FILE = f"teardown-manifest-{fm}.jsonl"
        self.options = dict(options or {})
        m1.M1.__init__(self, dry, [], plan_id, 1)  # not M2.__init__: it opens the second pillar's ledger and seeds it
        self.manifest = Manifest(self.base / self.MANIFEST_FILE, self.MID, prefix=profile.PREFIX)
        self.calls_path = self.base / f"calls-{fm}.jsonl"
        self.shared = guards.SharedCostLedger(private_dir() / "measurements" / PHASE / LEDGER_FILE)
        self.lock = SessionLock(private_dir() / "measurements" / "session.lock")
        self.client_up = bool(self.state.get("client_up", self.settings.get("client_up", False)))  # the stack stage leaves the client stopped
        self.cost_mark = 0.0
        self.last_client_times: dict[str, float] = {}
        self.stage_bounds: dict[str, tuple[int, int]] = {}
        self.artifacts: list[str] = []
        self.client_override: Any = None
    # -- identifiers the guards and the gate read ---------------------------------------------------------------------------------
    def created_uuids(self) -> list[str]:
        out = [str(e["uuid"]) for e in self.manifest.created() if e.get("uuid")]
        out += [str(e["volume_id"]) for e in self.manifest.created() if e.get("volume_id")]
        return [*out, *map(str, self.state.get("fsx_volume_ids", [])), *map(str, self.state.get("p6f_snapshot_uuids", []))]
    def allow_fsx_volume(self, name: str, volume_id: str) -> None:
        """Remember the FSx id of a ``p6f_`` volume of this manifest, so that a call that names the id (an access point, a tag) may target it."""
        if not any(e["name"] == name and e["kind"] in {"ontap-volume", "ontap-clone"} for e in self.manifest.created()):
            raise guards.GuardError(f"{name} is not a created volume of this manifest")
        ids = self.state.setdefault("fsx_volume_ids", [])
        if volume_id not in ids:
            ids.append(volume_id)
            self.save_state()
    def client_ids(self) -> list[str]:
        real = self.swaps().get(self.instance)
        return [real] if real else []
    def audit_patch_policy(self) -> dict[str, Any] | None:
        """The one approved ``PATCH /api/security/audit`` (FM3 only). In a dry-run the plan carries a placeholder body."""
        if self.dry:
            return {"current": AUDIT_PATCH_PLACEHOLDER, "done": False} if self.FM == "FM3" else None
        return self.state.get("audit_patch")
    def cli_runner(self, command: str) -> str:
        assert self.client is not None  # noqa: S101
        return cli_rest.run(self.client, command)
    # -- the gate-wrapped step ------------------------------------------------------------------------------------------------------
    def step(  # type: ignore[override]
        self, label: str, op: ops.Op, *, route: str | None = None, guard: Callable[[], None] | None = None, expect_refusal: bool = False, send_body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """List the operation (dry-run) or run it after the third pillar's guards and the plan gate.
        A read is repeated after a transient connection error. A write is sent once: if it fails, the failure is recorded and
        :class:`WriteStop` ends the run, unless ``expect_refusal`` says the refusal is the thing being measured.
        """
        planned = op.as_plan()
        if self.dry:
            ops.assert_real_plan([planned])
            fm_guards.check_op(planned, dry=True, audit_patch=self.audit_patch_policy())
            self.plan.append({"label": label, **planned})
            return {"label": label, "outcome": "ok", "dry": True}
        real = teardown._swap(op, self.swaps()).as_plan()  # noqa: SLF001
        sent = {**real, "body": dict(send_body)} if send_body is not None else real  # a body only known at run time (the plan carries a symbol for it)
        fm_guards.check_op(sent, created_uuids=self.created_uuids(), client_ids=self.client_ids(), audit_patch=self.audit_patch_policy())
        self.gate.authorize(real, self.bindings())
        res = self.execute(label, sent, planned, route=route, guard=guard)
        if res["outcome"] != "ok" and not expect_refusal and not fm_guards.is_read(real):
            self.state["write_stop"] = {"label": label, "outcome": res["outcome"], "message": res.get("message", "")[:300]}
            self.save_state()
            raise WriteStop(f"write {label!r} failed ({res['outcome']}): {res.get('message', '')[:200]}; it is not repeated")
        return res
    def execute(self, label: str, real: dict[str, Any], planned: dict[str, Any], *, route: str | None, guard: Callable[[], None] | None) -> dict[str, Any]:
        res: dict[str, Any] = {"label": label, "route": route, "op": ops.render(planned), "started_at": iso_utc(utc_now())}
        t0 = time.monotonic()
        read = fm_guards.is_read(real)
        try:
            if guard:
                guard()
            def call() -> Any:
                return ops.execute(real, aws_runner=self.aws_runner, ontap=self.client, ssh_runner=self.cli_runner)
            out = read_with_backoff(call, label) if read else call()
            res.update(outcome="ok", http_status=200 if real["kind"] == "ontap-rest" else None, out=out)
        except ontap_mod.AuthenticationStop:
            raise
        except ontap_mod.OntapError as exc:
            res.update(outcome=exc.kind, http_status=exc.status_code, ontap_code=exc.code, message=str(exc.message)[:300])
        except guards.GuardError as exc:
            res.update(outcome="guard-refused", message=str(exc)[:300])
        except RuntimeError as exc:
            res.update(outcome="aws-error", message=str(exc)[:400])
        res["duration_seconds"] = round(time.monotonic() - t0, 2)
        res["ended_at"] = iso_utc(utc_now())
        self.results.append({k: v for k, v in res.items() if k != "out"} | ({"out_keys": list(res["out"])[:6]} if isinstance(res.get("out"), dict) else {}))
        self.save_results()
        res["op_real"] = real
        return res
    def read_json(self, res: dict[str, Any]) -> Any:
        """The response of a read step as JSON (an ONTAP response is already a dict; an ``aws`` call returns text)."""
        out = res.get("out")
        if isinstance(out, (dict, list)):
            return out
        try:
            return json.loads(out) if out else {}
        except ValueError:
            return {}
    # -- create with the Teardown_Manifest -----------------------------------------------------------------------------------
    def create_entry(
        self, kind: str, name: str, label: str, op: ops.Op, lookup: Callable[[], tuple[str, dict[str, Any]]], *, symbol: str | None = None, **extra: Any
    ) -> str | None:
        """Plan the entry (fsynced), send the creating call once, read the object back, and confirm.
        ``lookup`` returns ``(uuid, readback)`` from a read. If the call fails the entry stays ``planned`` and the run stops
        (:class:`WriteStop`); ``recover_planned`` at the next start asks whether the object exists.
        """
        made = [e for e in self.manifest.created() if e["kind"] == kind and e["name"] == name and not e.get("deleted_at") and not e.get("done_at")]
        if made:  # a resumed block: an earlier attempt made it (the plan of the dry-run, which reads the same manifest, leaves the call out too)
            if symbol and not self.dry:
                self.bind(symbol, str(made[-1]["uuid"]))
            return str(made[-1]["entry_id"])
        if self.dry:
            self.step(label, op)
            return None
        entry = self.manifest.plan(kind, name, **extra)
        self.step(label, op)
        uuid, readback = lookup()
        self.manifest.confirm(entry, uuid=uuid, readback=lambda: readback)
        if symbol:
            self.bind(symbol, uuid)
        return entry
    def volume_lookup(self, name: str, svm: str) -> Callable[[], tuple[str, dict[str, Any]]]:
        def look() -> tuple[str, dict[str, Any]]:
            rec = self.get("/storage/volumes", {"name": name, "svm.name": svm, "fields": "uuid,name"})["records"][0]
            return str(rec["uuid"]), {"name": rec["name"], "uuid": rec["uuid"]}
        return look
    def make_volume(self, name: str, svm: str, size_bytes: int, *, security_style: str = "unix", kind: str = "ontap-volume") -> None:
        from benchmarks.forensics import ops_forensics as fops  # noqa: PLC0415
        op = fops.create_volume(svm, name, size_bytes, f"/{name}", measurement_id=self.MID, security_style=security_style)[0]
        self.create_entry(kind, name, f"create-{name}", op, self.volume_lookup(name, svm), symbol=m0._s(name), vserver=svm)  # noqa: SLF001
    def policy_lookup(self, policy: str, svm: str = "fsxsvm03") -> Callable[[], tuple[str, dict[str, Any]]]:
        def look() -> tuple[str, dict[str, Any]]:
            rec = self.get("/protocols/nfs/export-policies", {"name": policy, "svm.name": svm, "fields": "id,name"})["records"][0]
            return str(rec["id"]), {"name": rec["name"], "uuid": str(rec["id"])}
        return look
    def nfs_acl_enable(self, svm: str, version: str) -> None:
        """Enable the SVM's NFSv4.0 or NFSv4.1 ACL switch (approval 0.1 (c)); the previous value is in the manifest so the teardown puts it back.
        Each measurement enables what its own ACEs need: the teardown of an earlier one has put the switch back by then."""
        from benchmarks.forensics import ops_forensics as fops  # noqa: PLC0415
        name = f"nfsv4-acl@{svm}" if version == "4.0" else f"nfsv41-acl@{svm}"
        if self.held("nfs-v4-acl-setting", name):
            # enabled by a stopped attempt: reading the value again would record "enabled" as the previous value, and the teardown would leave it on
            return
        if self.dry:
            # the run skips a switch this run already enabled (``held`` above); the dry pass has no manifest, so it remembers what it planned.
            # Without this, FM5's prep (which enables the switches in its audit prep and again before the ACEs) planned two PATCHes the run never sent.
            planned = self.__dict__.setdefault("_dry_acl_planned", set())
            if name in planned:
                return
            planned.add(name)
        feature = fops.NFS_ACL_FEATURES[version]
        entry, svm_uuid = None, f"<svm-uuid-of:{svm}>"
        if not self.dry:
            rec = self.get("/protocols/nfs/services", {"svm.name": svm, "fields": f"svm.uuid,protocol.{feature}.acl_enabled"})["records"][0]
            previous = bool(((rec.get("protocol") or {}).get(feature) or {}).get("acl_enabled", False))
            svm_uuid = str(rec["svm"]["uuid"])
            self.bind(f"<svm-uuid-of:{svm}>", svm_uuid)
            entry = self.manifest.plan("nfs-v4-acl-setting", name, previous_acl_enabled=previous, version=version)
        self.step("nfs-acl-enable" if version == "4.0" else "nfs-acl-enable-41", fops.nfs_acl_setting(f"<svm-uuid-of:{svm}>", True, version)[0], route="rest-patch")
        if not self.dry:
            self.manifest.confirm(entry, uuid=svm_uuid, readback=lambda: {"name": name, "uuid": svm_uuid})
    def nfs_acls(self, svm: str) -> None:
        for version in ("4.0", "4.1"):
            self.nfs_acl_enable(svm, version)
    def swaps(self) -> dict[str, str]:
        """The bound symbols and the in-memory passwords (``<secret:NAME>``): a password is swapped in just before the call and never
        reaches the state file. Every measurement that creates an account needs it (FM1's CIFS local user sent the symbol itself without it)."""
        return {**super().swaps(), **self.__dict__.setdefault("_secrets", {})}
    def held(self, kind: str, name: str) -> dict[str, Any] | None:
        """The manifest's live entry of this kind and name: an object an earlier, stopped attempt of this measurement made (None when none).
        A resumed block uses it as it is and sends neither the creating call nor a second record of the previous value."""
        made = [e for e in self.manifest.created() if e["kind"] == kind and e["name"] == name and not e.get("deleted_at") and not e.get("done_at")]
        return dict(made[-1]) if made else None
    def fsx_volume(self, name: str, *, wait_seconds: int = 45 * 60, poll_seconds: int = 30) -> dict[str, Any]:
        """The FSx API's record of a volume made over ONTAP REST. The FSx API lists such a volume only after a delay (about 30 minutes was
        seen in fsxn-lakehouse-integrations; the first FM1 run asked within a minute and found nothing), so this polls before it gives up."""
        deadline = time.monotonic() + wait_seconds
        while True:
            fsx = self.sess.client("fsx")
            for page in fsx.get_paginator("describe_volumes").paginate(Filters=[{"Name": "file-system-id", "Values": [self.fs_id]}]):
                for v in page["Volumes"]:
                    if v["Name"] == name:
                        self.tag_if_untagged(fsx, dict(v))
                        return dict(v)
            if time.monotonic() >= deadline:
                raise NeedsHuman(f"the FSx API does not list volume {name} after {wait_seconds} s")
            self.activity = f"waiting for the FSx API to list {name}"
            time.sleep(poll_seconds)
    def tag_if_untagged(self, fsx: Any, volume: dict[str, Any]) -> None:
        """Give a p6f_ volume made over ONTAP REST the Measurement_Tag in the FSx API. The FSx permissions this measurement uses on a volume
        (CreateAndAttachS3AccessPoint, the FM3 and FM4 tag probes) need that tag, and a volume made over ONTAP has none (the first FM1 run
        was refused). It is metadata of this measurement's own volume, outside the dry-run plan like the M3 restore-test adoption."""
        if not str(volume.get("Name", "")).startswith("p6f_") or any(t.get("Key") == "MeasurementId" for t in volume.get("Tags") or []):
            return
        if self.dry:
            return
        tags = [{"Key": "MeasurementId", "Value": self.MID}, {"Key": "Project", "Value": "fsxn-cyber-resilience-patterns"},
                {"Key": "Layer", "Value": "forensics"}, {"Key": "Component", "Value": "phase6-measurement"}]
        fsx.tag_resource(ResourceARN=volume["ResourceARN"], Tags=tags)
        logger.warning("tagged %s with MeasurementId %s in the FSx API (made over ONTAP REST; outside the dry-run plan)", volume["Name"], self.MID)
        # IAM's view of a just-added resource tag is not immediately stable: FM3's fourth tag probe, 4 s after this tag, was refused
        # ("no identity-based policy allows") while the three before it passed (1 observation). Calls that need the tag wait it out.
        time.sleep(TAG_SETTLE_SECONDS)
    def volume_uuid(self, name: str) -> str:
        return self.swaps()[m0._s(name)]  # noqa: SLF001
    # -- blocks, cost and the load gate ----------------------------------------------------------------------------------
    def cost_check(self, estimate: float) -> None:
        if not self.dry:
            self.shared.check(self.MID, estimate)
    def charge(self, amount: float) -> None:
        if not self.dry:
            self.shared.add(self.MID, amount)
            self.state["cost_usd"] = self.shared.spent(self.MID)
            self.save_state()
    def quiet(self) -> dict[str, float]:
        """The load gate before a measurement: the whole file system's last 15 minutes, own client commands left out."""
        return {} if self.dry else self.wait_quiet()
    def audit_usage_ok(self, volume_name: str) -> float:
        """Utilisation of the audit destination volume in percent; stops the measurement at 80% (D-17)."""
        if self.dry:
            return 0.0
        rec = self.get("/storage/volumes", {"name": volume_name, "fields": "space.size,space.used"})["records"][0]
        pct = round(100.0 * float(rec["space"]["used"]) / float(rec["space"]["size"]), 2)
        if pct >= AUDIT_FULL_PCT:
            raise NeedsHuman(f"the audit destination {volume_name} is {pct}% full (limit {AUDIT_FULL_PCT:g}%); stopped before the destination fills (X2)")
        return pct
    # -- environment of a record ------------------------------------------------------------------------------------------------
    def environment(self, load: dict[str, float], clock: dict[str, float], **extra: Any) -> dict[str, Any]:
        fs, b = self.baseline["file_system"], self.baseline
        env = {
            "ontap_version": self.live_ontap_version(), "region": m0.REGION, "fs_generation": fs["generation"], "fs_deployment": fs["deployment_type"],
            "throughput_capacity_mbps": fs["throughput_capacity_mbps"], "ssd_capacity_gib": fs["ssd_capacity_gib"],
            "ssd_used_gib_before": b["ssd_usage"]["storage_used_ssd_gib_approx"], "recovery_queue_used_gib_before": 0,
            "client_instance_type": "c7gn.large", "client_baseline_gbps": 6.25, "data_shape": {"profile": "none"},
            "storage_efficiency": {"compression": False, "dedupe": False},
            "test_volume": {"snapshot_policy": "none", "autosize": False, "tiering_policy": "none"},
            "background_load": {"file_server_disk_throughput_utilization_max_pct": load.get("disk_max", 0.0), "network_throughput_utilization_max_pct": load.get("network_max", 0.0)},
            "clock_offsets_ms": {k: v for k, v in clock.items() if isinstance(v, (int, float))},
            "script_git_sha": self.state.get("git_sha", "unknown"), "aws_cli_version": self.state.get("aws_cli", "unknown"), "boto3_version": boto3.__version__,
        }  # fmt: skip
        env.update(extra)
        return env
    def record(
        self, *, variant: str, run_id_tail: str, started: datetime, route: str, config: dict[str, Any], timings: dict[str, Any], checks: list[dict[str, Any]],
        group: str, env: dict[str, Any], error: dict[str, str] | None = None, control: bool | None = None, caveats: Sequence[str] = (),
        resources: Sequence[dict[str, str]] = (), result: str | None = None, cost_usd: float = ROUND_ALLOWANCE_USD, purpose: str = "new-condition", variance: dict[str, Any] | None = None,
    ) -> dict[str, Any]:  # fmt: skip
        """Build and write one Run_Record (a record that fails validation becomes an error record, never a skipped one)."""
        ended = iso_utc(max(utc_now(), started + timedelta(seconds=1)))
        ok = error is None and (not checks or all(c["ok"] for c in checks)) and control is not False
        rec: dict[str, Any] = {
            "schema_version": "1", "measurement_id": self.MID, "run_id": f"{self.MID}-{run_id_tail}", "measurement": self.FM, "variant": variant,
            "purpose": purpose, "started_at": iso_utc(started), "ended_at": ended, "environment": env,
            "config": {"route": route, "plan_id": self.state.get("plan_id", "0" * 64), **config}, "timings": timings,
            "result": result or ("ok" if ok else "error"),
            "error": None if (result or ("ok" if ok else "error")) == "ok" else (error or {"code": "check-failed", "source": "script", "message": "a check did not hold"}),
            "checks": checks, "resources": list(resources), "estimated_cost_usd": round(cost_usd, 4),
            "caveats": [*caveats, "sample run on one file system; the same configuration repeated", TIMESTAMP_RESOLUTION_CAVEAT, *self.version_caveats(env)],
            "variance": {"group": group, **(variance or {})},
        }  # fmt: skip
        if control is not None:
            rec["control"] = control
        self.write_and_charge(rec)
        return rec
    def write_and_charge(self, rec: dict[str, Any]) -> None:
        try:
            path = write_run_record(self.raw, self.base / "index.jsonl", rec)
        except RecordError as exc:
            rec, path = self._invalid_record(rec, exc)
        self.record_written = True
        if not self.dry:
            self.shared.add(self.MID, rec["estimated_cost_usd"])
            self.state["cost_usd"] = self.shared.spent(self.MID)
            self.save_state()
        logger.info("record %s result=%s", path.name, rec["result"])
        group = rec["variance"]["group"]
        if rec["result"] != "ok":
            fails = self.state.setdefault("failures", {})
            fails[group] = fails.get(group, 0) + 1
            self.save_state()
            if fails[group] >= 2:
                raise SystemExit(f"Error Budget: 2 failures in {group}; stopping")
    # -- existence, backend and teardown ------------------------------------------------------------------------------------------
    def fsx_tag_events(self, resource_arn: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        """CloudTrail management events ``TagResource`` and ``UntagResource`` of one FSx resource between ``start`` and ``end``.
        FSx's tag events carry no ``Resources`` entry, so ``lookup-events`` by ``ResourceName`` finds none (FM3 and FM4's first runs
        recorded "not recorded" for events that exist); they are looked up by event name and the request's ``resourceARN``."""
        return fsx_tag_events_from(lambda name: self.aws_json(["aws", "cloudtrail", "lookup-events", "--lookup-attributes", f"AttributeKey=EventName,AttributeValue={name}",
                                                               "--start-time", iso_utc(start), "--end-time", iso_utc(end)]), resource_arn)  # fmt: skip
    def audit_messages_since(self, since: datetime) -> list[dict[str, Any]]:
        """Management audit messages from ``since`` on, unsorted. ``order_by=timestamp desc`` sorts the whole log on ONTAP: on the
        verification file system even 20 records took 480 s and the connection was lost (FM3, first run), while a ``timestamp``
        filter returned 500 records in 0.2 s. Our own REST calls are audited too, so a window that fills the cap stops the
        measurement instead of silently dropping records."""
        cap = AUDIT_MESSAGES_CAP
        q = {"timestamp": ">=" + since.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "max_records": str(cap)}
        recs = list(self.get("/security/audit/messages", q).get("records", []))
        if len(recs) >= cap:
            raise NeedsHuman(f"{len(recs)} management audit messages since {q['timestamp'][2:]} reach the read cap {cap}; a narrower window is needed")
        return recs
    def svm_names(self) -> list[str]:
        """The allowed SVMs that exist now. ONTAP answers a query that names a deleted SVM with HTTP 400 ("SVM ... does not exist"),
        and the verify after FM1's teardown, which deletes p6f_svm1, stopped on it."""
        present = {str(r.get("name")) for r in self.get("/svm/svms", {"fields": "name"}).get("records", [])}
        return sorted(n for n in fm_guards.ALLOWED_SVMS if n in present)
    def exists(self, entry: dict[str, Any]) -> bool:
        kind, name = entry["kind"], entry["name"]
        if kind in {"ontap-volume", "ontap-clone"}:
            for svm in self.svm_names():
                if self.get("/storage/volumes", {"name": name, "svm.name": svm, "fields": "uuid"}).get("records"):
                    return True
            return any(q["name"] and str(q["name"]).startswith(name + "_") for q in self.queue())
        if kind == "export-policy":
            return any(self.get("/protocols/nfs/export-policies", {"name": name, "svm.name": s}).get("records") for s in self.svm_names())
        if kind == "s3-access-point":
            found = self.aws_json(["aws", "fsx", "describe-s3-access-point-attachments"]).get("S3AccessPointAttachments", [])
            return any(a.get("Name") == name and a.get("Lifecycle") != "DELETED" for a in found)
        if kind == "ontap-vserver-audit":
            return self.audit_exists(entry["vserver"])
        if kind == "ontap-security-login":
            return bool(self.get("/security/accounts", {"name": name, "fields": "name"}).get("records"))
        if kind == "svm":
            fsx = self.sess.client("fsx")
            try:
                svm = fsx.describe_storage_virtual_machines(StorageVirtualMachineIds=[entry["uuid"]])["StorageVirtualMachines"]
            except fsx.exceptions.StorageVirtualMachineNotFound:  # the FSx API's answer for a deleted SVM (verify after FM1)
                return False
            return any(s["Lifecycle"] != "DELETED" for s in svm)
        if kind == "cifs-server":
            svm = entry.get("vserver", "p6f_svm1")
            return svm in self.svm_names() and bool(self.get("/protocols/cifs/services", {"svm.name": svm, "fields": "name"}).get("records"))
        if kind == "ontap-unix-user":
            return any(r.get("name") == name for r in self.get("/name-services/unix-users", {"name": name, "fields": "name"}).get("records", []))
        if kind == "ontap-local-user":
            return any(str(r.get("name", "")).split("\\")[-1] == name for r in self.get("/protocols/cifs/local-users", {"name": f"*{name}", "fields": "name"}).get("records", []))
        if kind in {"ontap-sacl", "nfs-v4-acl-setting"}:
            return False  # nothing to wait for: the SACL goes with its volume, and the setting is put back in one call
        return super().exists(entry)
    def audit_exists(self, vserver: str) -> bool:
        if vserver not in self.svm_names():  # its SVM was deleted, and a query that names it is refused with HTTP 400
            return False
        recs = self.get("/protocols/audit", {"svm.name": vserver, "fields": "svm.name"}).get("records", [])
        return bool(recs)
    def backend(self) -> Any:
        run = self
        class B:
            def recovery_queue(self, vserver: str) -> list[dict[str, Any]]:
                for _ in range(20):
                    q = [e for e in run.queue() if e["vserver"] == vserver and str(e["name"]).startswith(profile.PREFIX)]
                    if q:
                        return run.queue()
                    time.sleep(15)
                return run.queue()
            def exists(self, entry: dict[str, Any]) -> bool:
                return run.exists(entry)
            def audit_exists(self, vserver: str) -> bool:
                return run.audit_exists(vserver)
        return B()
    def audit_export(self, entry: dict[str, Any]) -> list[str]:
        """Copy the audit destination's files out before the configuration is deleted (called by the shared teardown)."""
        return self.copy_audit_files(entry["destination_volume"], f"final-{entry['vserver']}")
    def copy_audit_files(self, volume_name: str, tag: str) -> list[str]:
        """Download the files of an audit destination volume with the REST file API (``hypothesis``: the response carries the bytes)."""
        from benchmarks.forensics import audit_reader  # noqa: PLC0415
        uuid = self.swaps().get(m0._s(volume_name)) or self.get("/storage/volumes", {"name": volume_name, "fields": "uuid"})["records"][0]["uuid"]  # noqa: SLF001
        listing = self.get(f"/storage/volumes/{uuid}/files", {"fields": "name,size,type", "max_records": "500"})
        out: list[str] = []
        for rec in listing.get("records", []):
            if rec.get("type") != "file":
                continue
            size = int(rec.get("size", 0))
            data = audit_reader.checked_fetch(lambda r=rec: self.read_file_bytes(uuid, r["name"], int(r.get("size", 0))), lambda s=size: s)
            path = self.base / f"audit-{tag}-{rec['name']}".replace("/", "_")
            path.write_bytes(data)
            out.append(str(path))
        if not out:
            raise RuntimeError(f"the audit destination {volume_name} holds no readable file; nothing to export")
        return out
    def audit_events(self, volume_name: str, tag: str) -> list[dict[str, Any]] | None:
        """Every event of the XML files in an audit destination; ``None`` when they cannot be read (the record then says *unknown*)."""
        from benchmarks.forensics import audit_reader  # noqa: PLC0415
        try:
            files = self.copy_audit_files(volume_name, tag)
            self.artifacts.extend(files)
            return [e for f in files if f.endswith(".xml") for e in audit_reader.parse_audit_xml(Path(f).read_bytes())]
        except (RuntimeError, audit_reader.AuditReadError, ontap_mod.OntapError) as exc:
            logger.warning("audit files not read: %s", exc)
            self.state.setdefault("audit_read_failures", []).append({"tag": tag, "error": str(exc)[:200]})
            self.save_state()
            return None
    def audit_files_or_none(self, volume_name: str, tag: str) -> list[str] | None:
        """The audit files copied through the REST file API, or ``None`` when that read does not work here (recorded; the caller has another way)."""
        from benchmarks.forensics import audit_reader  # noqa: PLC0415
        try:
            files = self.copy_audit_files(volume_name, tag)
        except (RuntimeError, audit_reader.AuditReadError, ontap_mod.OntapError) as exc:
            logger.warning("audit files not read through REST: %s", exc)
            self.state.setdefault("audit_read_failures", []).append({"tag": tag, "error": str(exc)[:200]})
            self.save_state()
            return None
        self.artifacts.extend(files)
        return files
    def read_file_bytes(self, volume_uuid: str, name: str, size: int) -> bytes:
        """``GET /storage/volumes/{uuid}/files/{path}`` as file data, in reads of at most 1 MiB (ONTAP's limit per read)."""
        from urllib.parse import quote  # noqa: PLC0415
        assert self.client is not None  # noqa: S101
        out = bytearray()
        while len(out) < size:
            chunk = self.client.read_bytes(f"/storage/volumes/{volume_uuid}/files/{quote(name, safe='')}", {"length": str(min(FILE_READ_BYTES, size - len(out))), "byte_offset": str(len(out))})
            if not chunk:
                break  # a short read: checked_fetch compares the count with the size and refuses it
            out.extend(chunk)
        return bytes(out)
    def teardown_all(self) -> teardown.TeardownReport:
        def execute(step: dict[str, Any]) -> Any:
            fm_guards.check_op(step, created_uuids=self.created_uuids(), client_ids=self.client_ids(), teardown=True)
            try:
                out = ops.execute(step, aws_runner=self.aws_runner, ontap=self.client, ssh_runner=self.cli_runner)
            except ontap_mod.OntapError as exc:
                if exc.status_code == 404 and "/cluster/jobs/" in exc.target and "recovery-queue/purge" in str(step.get("path")):
                    out = {}  # the purge job record can be gone before the first poll; the queue read is the evidence
                else:
                    raise
            if step["kind"] == "ontap-rest" and "recovery-queue/purge" in str(step.get("path")):
                target = step["body"]["volume"]
                for _ in range(30):
                    if not any(q["name"] == target for q in self.queue()):
                        break
                    time.sleep(5)
            self.results.append({"label": "teardown", "op": ops.render(step), "ended_at": iso_utc(utc_now())})
            self.save_results()
            return out
        return teardown.run_teardown(self.manifest, self.backend(), execute, now=lambda: datetime.now(UTC), audit_export=self.audit_export)
    def export(self) -> list[str]:
        """Write the state, the manifest listing and the queue, record the SHA-256 of every artifact, and record the Export."""
        import hashlib  # noqa: PLC0415
        art = {"state": self.state, "queue": self.queue(), "volumes": self.svm_volumes(), "manifest": self.manifest.entries()}
        path = self.base / f"export-state-{self.FM.lower()}.json"
        path.write_text(json.dumps(art, indent=1, default=str, sort_keys=True))
        files = [str(path), str(self.base / self.RESULTS_FILE), str(self.calls_path), str(self.base / "index.jsonl"), *self.artifacts]
        present = [f for f in files if Path(f).exists()]
        sums = {Path(f).name: hashlib.sha256(Path(f).read_bytes()).hexdigest() for f in present}
        sha_path = self.base / "export-sha256.json"
        sha_path.write_text(json.dumps(sums, indent=1, sort_keys=True))
        self.manifest.record_export([*present, str(sha_path)])
        return [*present, str(sha_path)]
    # -- the Measurement_Client ------------------------------------------------------------------------------------------------------
    CLIENT_DIR = "/root/p6f"
    PY = "python3.11"
    def option_symbols(self) -> dict[str, str]:
        """Symbol -> value for what the maintainer binds before a run (``driver bind``); a dry-run keeps the symbols."""
        opts = {**self.settings.get("options", {}), **self.state.get("options", {}), **self.options}
        names = {"client_address": "<client-address>", "allowed_role_arn": "<allowed-role-arn>", "denied_role_arn": "<denied-role-arn>", "ap_arn": "<ap-arn>",
                 "trail_arn": "<trail-arn>", "log_bucket": "<log-bucket>", "log_prefix": "<log-prefix>", "ap_alias": "<ap-alias>"}  # fmt: skip
        return {names[k]: str(v) for k, v in opts.items() if k in names and v}
    def bind_options(self) -> None:
        if self.dry:
            return
        instance = self.settings.get("client", {}).get("instance_id")
        if instance and self.swaps().get(self.instance) != instance:
            self.bind(self.instance, instance)
        for symbol, value in self.option_symbols().items():
            if self.swaps().get(symbol) != value:
                self.bind(symbol, value)
    def option(self, key: str, default: Any = None) -> Any:
        """One option: the command line's, then this measurement's state, then ``run.json``."""
        return {**self.settings.get("options", {}), **self.state.get("options", {}), **self.options}.get(key, default)
    def need_option(self, key: str) -> str:
        """The value of an option in a run; in a dry-run the symbol stands for it."""
        symbols = {"allowed_role_arn": "<allowed-role-arn>", "denied_role_arn": "<denied-role-arn>", "ap_arn": "<ap-arn>", "client_address": "<client-address>",
                   "trail_arn": "<trail-arn>", "log_bucket": "<log-bucket>", "log_prefix": "<log-prefix>"}  # fmt: skip
        if self.dry:
            return symbols[key]
        value = {**self.settings.get("options", {}), **self.state.get("options", {}), **self.options}.get(key)
        if value == "" and key in EMPTY_OK_OPTIONS:
            return value
        if not value:
            raise NeedsHuman(f"option {key!r} is not set: bind it first (`driver bind --{key.replace('_', '-')} ...`); the Measurement_Client and its roles come from the maintainer's terminal")
        return str(value)
    def ssm(self, label: str, commands: list[str], *, expect_ok: bool = True, timeout_s: int = 900) -> dict[str, Any]:
        """``Probe.ssm`` keeping the whole output (SSM returns up to 24,000 characters; the shared one keeps the last 1,500)."""
        self.ensure_client(True, label)
        # ``set -e``: without it SSM reports the status of the last command, and a failed nfs4_setfacl followed by a good umount read as Success
        params = json.dumps({"commands": ["set -e", *commands], "executionTimeout": [str(timeout_s)]})
        op = m0.aws_op("ssm", "send-command", "--instance-ids", m0._s("instance-id", "id"), "--document-name", "AWS-RunShellScript",  # noqa: SLF001
                       "--parameters", params, "--timeout-seconds", "900", "--comment", "p6f forensics measurement")  # fmt: skip
        sent_at = time.time()
        res = self.step(label, op, route="cloudformation")
        if self.dry:
            return res
        cmd_id = json.loads(res["out"])["Command"]["CommandId"]
        instance = self.swaps()[m0._s("instance-id", "id")]  # noqa: SLF001
        self.activity = f"waiting for SSM command {cmd_id} ({label}, limit {timeout_s} s)"
        for _ in range(timeout_s // 4 + 30):
            time.sleep(4)
            try:
                inv = read_with_backoff(lambda: self.aws_json(["aws", "ssm", "get-command-invocation", "--command-id", cmd_id, "--instance-id", instance]), f"SSM get-command-invocation {cmd_id}")
            except RuntimeError as exc:
                logger.debug("SSM poll failed (%s); retrying", exc)
                continue
            if inv["Status"] in {"Success", "Failed", "Cancelled", "TimedOut"}:
                res.update(ssm_status=inv["Status"], stdout=inv.get("StandardOutputContent", "")[-20000:], stderr=inv.get("StandardErrorContent", "")[-2000:], client_ok=inv["Status"] == "Success")
                self.last_ssm_end = time.time()
                self.own_io.append((sent_at, self.last_ssm_end))
                self.results[-1].update(ssm_status=inv["Status"], client_ok=res["client_ok"])
                self.save_results()
                if expect_ok and not res["client_ok"]:
                    raise WriteStop(f"client command {label} ended {inv['Status']}: {res['stderr'][-300:]} {res['stdout'][-300:]}")
                return res
        res["client_ok"] = False
        return res
    def client_action(self, label: str, action: str, params: dict[str, Any], *, timeout_s: int = 3600) -> tuple[dict[str, Any], dict[str, Any]]:
        """Run one ``client_probe.py`` action over SSM and return ``(step result, the JSON line it printed)``."""
        import shlex  # noqa: PLC0415
        cmd = f"{self.PY} {self.CLIENT_DIR}/client_probe.py {action} {shlex.quote(json.dumps(params, sort_keys=True))}"
        res = self.ssm(label, [cmd], timeout_s=timeout_s)
        if self.dry:
            return res, {}
        out = self.last_json(res)
        if not res.get("client_ok") or not out.get("ok", False):
            raise WriteStop(f"client action {label} failed: {str(res.get('stderr', ''))[-200:]} {str(res.get('stdout', ''))[-200:]}")
        return res, out
    def install_client_tool(self, tag: str) -> None:
        """Copy ``client_probe.py`` and ``evidence.py`` to the client (once per content digest)."""
        import base64  # noqa: PLC0415
        import hashlib  # noqa: PLC0415
        here = Path(__file__).resolve().parent
        files = {name: (here / name).read_text(encoding="utf-8") for name in ("client_probe.py", "evidence.py")}
        digest = hashlib.sha256("".join(files[k] for k in sorted(files)).encode()).hexdigest()[:12]
        if self.flag(f"client-tool-{digest}"):
            return
        cmds = [f"mkdir -p {self.CLIENT_DIR} /mnt/p6f /tmp/p6f", "command -v mount.nfs >/dev/null || dnf install -y nfs-utils >/dev/null 2>&1",
                f"command -v {self.PY} >/dev/null || dnf install -y python3.11 python3.11-pip >/dev/null 2>&1", f"{self.PY} -c 'import boto3' 2>/dev/null || {self.PY} -m pip install -q boto3 >/dev/null 2>&1"]  # fmt: skip
        for name, text in files.items():
            cmds.append(f"echo {base64.b64encode(text.encode()).decode()} | base64 -d > {self.CLIENT_DIR}/{name}")
        cmds.append(f"{self.PY} -c \"import ast,sys; [ast.parse(open('{self.CLIENT_DIR}/'+n).read()) for n in ('client_probe.py','evidence.py')]; print('tool ok')\"")
        self.ssm(f"{tag}-client-tool", cmds)
        self.set_flag(f"client-tool-{digest}")
    def client_clock_ms(self, tag: str) -> float | None:
        """The client's clock offset from chrony in ms. Above the approved 50 ms the measurement does not start (approval #6): it stops for the maintainer.
        One look, not a loop: a retry would be an operation the dry-run did not list, and the plan gate refuses those.
        """
        _, out = self.client_action(f"{tag}-chrony", "chrony", {})
        if self.dry:
            return None
        offset = float(out["offset_ms"])
        if abs(offset) > CLOCK_LIMIT_MS:
            raise NeedsHuman(f"the client's clock is {offset:.1f} ms off chrony (limit {CLOCK_LIMIT_MS:g} ms); the time measurements do not start. Wait for chrony and run the stage again")
        return offset
    def flag(self, key: str) -> bool:
        return bool(self.state.get("flags", {}).get(key)) or key in self.__dict__.setdefault("_dry_flags", set())
    def set_flag(self, key: str) -> None:
        """Record a finished sub-step. A dry-run keeps it in memory, so that it lists a repeated sub-step once, as the run executes it once."""
        if self.dry:
            self.__dict__.setdefault("_dry_flags", set()).add(key)
        else:
            super().set_flag(key)
    def nfs_dns(self, svm: str) -> str:
        """The NFS endpoint of an SVM; a symbol in a dry-run, bound to the real name (from the FSx API) in a run."""
        symbol = f"<nfs-dns-{svm}>"
        if self.dry:
            return symbol
        if self.swaps().get(symbol) is None:
            svms = self.sess.client("fsx").describe_storage_virtual_machines(Filters=[{"Name": "file-system-id", "Values": [self.fs_id]}])["StorageVirtualMachines"]
            mine = [s for s in svms if s["Name"] == svm]
            if not mine:
                raise RuntimeError(f"FSx has no SVM named {svm}")
            self.bind(symbol, mine[0]["Endpoints"]["Nfs"]["DNSName"])
        return symbol
    def stage_client(self, up: bool, label: str) -> None:
        """Start the Measurement_Client at the start of a stage and stop it at the end (the client is billed by the hour)."""
        if not self.dry:
            self.reconcile_client()
        self.ensure_client(up, label)
    # -- sequence and the run lifecycle -------------------------------------------------------------------------------------------
    def stage_names(self) -> list[str]:
        return [f"{self.FM.lower()}:{part}" for part in self.STAGES]
    def sequence(self, stages: Sequence[str] | None = None) -> None:  # type: ignore[override]
        """Run (or list) the chosen stages in the order they are defined. ``stages`` are ``fm1:prep``-style names."""
        chosen = list(stages) if stages else self.stage_names()
        if not self.dry:
            self.reconcile_client()
        unknown = [s for s in chosen if s not in self.stage_names()]
        if unknown:
            raise RecordError(f"unknown stage(s) for {self.FM}: {unknown}")
        for part, method in self.STAGES.items():
            name = f"{self.FM.lower()}:{part}"
            if name in chosen:
                start = len(self.plan)
                self.cost_begin()
                try:
                    getattr(self, method)()
                    if part in self.CLIENT_STAGES:
                        self.ensure_client(False, f"{part}-end")  # stopped between stages: the client is billed by the hour
                finally:
                    self.charge(self.cost_actual())  # the client's running hours at the shared rate, also when the stage stopped
                self.stage_bounds[name] = (start, len(self.plan))
    def stage_plan_ids(self) -> dict[str, str]:
        """Plan id per stage, from the operations the dry sequence listed (a stage with no operation left has none)."""
        ids = {}
        for name, (a, b) in self.stage_bounds.items():
            if b > a:
                ids[name] = guards.plan_id([{k: v for k, v in x.items() if k != "label"} for x in self.plan[a:b]])
        return ids
    def plan_ops(self) -> list[dict[str, Any]]:
        return [{k: v for k, v in x.items() if k != "label"} for x in self.plan]
    def prepare_run(self, plan_id: str, ontap_session: bool = True) -> None:
        """The checks that stand between a verified dry-run and the first write."""
        planned = self.plan_ops()
        self.dry, self.plan = False, []
        self.__dict__.pop("_dry_flags", None)
        self.__dict__.pop("_dry_seen", None)
        self.require_synced_ledger()
        self.cost_check(estimate_usd(self.FM))
        self.release_own_stale_lock()
        self.lock.acquire(self.MID)
        self.state["plan_id"] = plan_id
        self.git_facts()
        self.save_state()
        self.bind_options()
        self.gate.start(self.gate.register_dry_run(planned))
        if ontap_session:
            self.open_session()
            self.client.poll_interval = 2.0  # type: ignore[union-attr]
            self.recover_planned()
    def release_own_lock_on_exit(self) -> None:
        """Release the lock this process holds when its run ends, stopped or not. The sequencer stops the chain at a failed step,
        so the lock adds nothing after the process ends, and a lock left behind made the next step refuse to start: FM5 stopped at
        a read-only check holding it, and FM4's morning step, the next morning, found it and did not run."""
        held = self.lock.holder()
        if held and held.get("measurement_id") == self.MID and held.get("pid") == os.getpid():
            self.lock.release(self.MID)
    def release_own_stale_lock(self) -> bool:
        """Release the lock when this measurement's own earlier process holds it and is gone (a stopped run keeps the lock).
        Another measurement's lock, or a live holder, is never touched (those are the maintainer's)."""
        held = self.lock.holder()
        if held and held.get("measurement_id") == self.MID and self.lock.holder_process_alive() is False:
            self.lock.release(self.MID)
            return True
        return False
    def require_synced_ledger(self) -> None:
        """Refuse to start before the authoritative ledger (the second pillar's) is on this instance.
        The ledger is kept per driver instance and merged by the maximum per key. Without the second pillar's entries the US$50 cap
        would see only this instance's spending, so a missing or empty ledger stops the run.
        """
        path = private_dir() / "measurements" / PHASE / LEDGER_FILE
        entries = json.loads(path.read_text()).get("measurements_usd", {}) if path.exists() else {}
        if not any(str(k).startswith("p5-") for k in entries):
            raise guards.GuardError(
                f"{path} holds no second-pillar entry: pull the authoritative ledger first (the second pillar's driver bucket; "
                "`driver_ctl pull`, or the chain's pull-peer) so that the US$50 cap is shared"
            )
    def recover_planned(self) -> None:
        for entry_id, name in self.manifest.recover_planned(lambda e: {"name": e["name"]} if self.exists(e) else None):
            logger.warning("planned entry %s (%s) was found after a restart", entry_id, name)
    def finish_run(self) -> None:
        self.gate.finish()
        self.lock.release(self.MID)
    def run_stages(self, stages: Sequence[str], plan_id: str) -> None:
        """The run: keep the instance awake, a heartbeat, the sequence and the gate's end check. ``prepare_run`` has run."""
        keep_awake()
        beat = Heartbeat(HEARTBEAT_SECONDS, lambda: f"{self.activity}; blocks started: {[b for b, v in self.state.get('blocks', {}).items() if v == 'started']}; client_up={self.client_up}")
        beat.start()
        try:
            self.sequence(stages)
        finally:
            beat.stop()
        self.finish_run()
    def git_facts(self) -> None:
        """The commit and the AWS CLI version for the records; an unreadable one is ``unknown``, never a guess."""
        if not self.state.get("git_sha"):
            try:
                sha = subprocess.run(["git", "rev-parse", "HEAD"], stdin=subprocess.DEVNULL, capture_output=True, text=True, cwd=m0.REPO, check=False).stdout.strip()  # noqa: S603, S607
            except OSError:
                sha = ""
            self.state["git_sha"] = os.environ.get("P5_GIT_SHA") or sha or "unknown"
        if not self.state.get("aws_cli"):
            try:
                out = subprocess.run(["aws", "--version"], stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False).stdout.split()  # noqa: S603, S607
            except OSError:
                out = []
            self.state["aws_cli"] = out[0] if out else "unknown"
        self.save_state()
