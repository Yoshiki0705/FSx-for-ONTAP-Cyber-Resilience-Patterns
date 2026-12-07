"""M1 driver (task 5): Snapshot restore, restore-file, ``.snapshot`` copy and FlexClone on the Verification_FS.

One run does what the dry-run listed and nothing else (``guards.PlanGate``). The sequence is cut
into blocks (``<series>:prep``, ``<series>:restore:2`` ...). A finished block is recorded in the state
file, so a run that stopped (for example when the Session Manager forward dropped) continues with
the blocks that are left: the dry-run of the resumed run lists only those, and its plan id is the
one to pass to ``run``. Before it writes, a block reads the state it depends on again.

ONTAP calls go through the operator's Session Manager forward (design D-10: the client never holds the
ONTAP credentials). ``RecoveryOntapClient`` reopens a dropped forward for reads and never repeats a
write; ``ensure_alive`` makes the connection fresh right before each timed write.

Usage (``P5_PRIVATE_DIR`` must be set)::

    python3 -m benchmarks.recovery.m1_measure dry-run --stages g1:restore,g1:restore-file
    python3 -m benchmarks.recovery.m1_measure run --stages ... --plan-id <sha256>
    python3 -m benchmarks.recovery.m1_measure export | teardown | verify | status
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import logging
import os
import re
import statistics
import subprocess  # noqa: S404 - runs sntp and the aws CLI with argument lists
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from collections.abc import Mapping
from typing import Any

import boto3

from benchmarks.recovery import dataset, guards, ops, teardown
from benchmarks.recovery import m0_capability as m0
from benchmarks.recovery.common import (
    HEARTBEAT_SECONDS,
    TIMESTAMP_RESOLUTION_CAVEAT,
    Heartbeat,
    RecordError,
    iso_utc,
    keep_awake,
    make_group,
    parse_utc,
    utc_now,
    write_run_record,
)

logger = logging.getLogger("m1")
MID = m0.MID
RUN = os.environ.get("P5_M1_RUN", "")  # "" for the first run; "-r2" for a later run with its own state, client stack and manifest
if RUN and not re.fullmatch(r"-r[0-9]", RUN):
    raise SystemExit(f"P5_M1_RUN must look like -r2, not {RUN!r}")
SVM = m0.SVM
SNAP = "p5m_s1"
POLICY = m0.POLICY
STACK = m0.STACK.replace("-client", f"{RUN}-client") if RUN else m0.STACK  # a later run has its own client stack (p5m-m1-20261118-r2-client)
GIB = 1024**3
REPS = 4
EXPORT_POLICY = "p5m_m1_policy"
CLIENT_HOURLY_USD = 0.15  # upper-bound rate for c7gn.large + EBS in ap-northeast-1; an estimate, not a bill
QUIET_WAIT_LIMIT_SECONDS = 3 * 3600
METRIC_DELAY_SECONDS = 180
TOOL = "/root/p5m_client.py"
PY = "python3.11"
CLIENT_IO_MIB_S = dataset.io_limit_mib_s(128)


@dataclass(frozen=True)
class Series:
    """One Test_Volume with one dataset."""

    key: str
    vol: str
    gib: int
    profile: str  # large-file | small-file

    @property
    def spec(self) -> dataset.DatasetSpec:
        return dataset.large_file_spec(self.gib) if self.profile == "large-file" else dataset.small_file_spec(self.gib)

    @property
    def size_mb(self) -> int:
        # volume size: 1.5x the data, plus room for the 10% rewrite and the Snapshot (design: at least 1.5x)
        return max(4096, int(self.gib * 1.6 * 1024))

    @property
    def mnt(self) -> str:
        return f"/mnt/{self.vol}"

    @property
    def manifest(self) -> str:
        return f"/root/man_{self.vol}.json"

    @property
    def one(self) -> str:
        return f"/root/one_{self.vol}.json"


SERIES = {
    "g1": Series("g1", "p5m_m1_g1", 1, "large-file"),
    "g10l": Series("g10l", "p5m_m1_g10l", 10, "large-file"),
    "g10s": Series("g10s", "p5m_m1_g10s", 10, "small-file"),
    "g50": Series("g50", "p5m_m1_g50", 50, "large-file"),
    # The two 10 GiB groups again on one ONTAP release: in the first run two of each group's four clones fell during or after the
    # 9.18.1P6 -> 9.19.1P4 upgrade (2026-11-19). Own volumes; run with P5_M1_RUN set so the state and manifest are this run's own.
    "g10l2": Series("g10l2", "p5m_m1_g10l2", 10, "large-file"),
    "g10s2": Series("g10s2", "p5m_m1_g10s2", 10, "small-file"),
}
FIRST_FILE = "d00000/f0000000.bin"
VARIANT = {"restore": "volume-snapshot-restore", "restore-file": "restore-file", "snapdir-copy": "snapshot-dir-copy", "clone": "flexclone-create"}


def parse_stages(text: str) -> list[tuple[str, str]]:
    """``g1:restore,alt10:restore`` to ``[(series, op), ...]``; ``alt10`` is the alternating 10 GiB pair."""
    out: list[tuple[str, str]] = []
    for item in text.split(","):
        key, _, op = item.strip().partition(":")
        if key == "stack" and not op:  # the client stack only (the maintainer's terminal; the driver runs the rest with the stack flag set)
            out.append(("stack", ""))
            continue
        if (key not in SERIES and key != "alt10") or op not in VARIANT:
            raise ValueError(f"unknown stage {item!r}")
        out.append((key, op))
    return out


def mutation_error(mutated: dict[str, Any], pre_check: dict[str, Any]) -> dict[str, str] | None:
    """A restore proves nothing unless the data was changed first and the check saw the change."""
    if not mutated.get("ok"):
        return {"code": "mutation-failed", "source": "script", "message": "the mutate command did not report success"}
    if pre_check.get("ok") is not False or int(pre_check.get("mismatches", 0)) < 1:
        return {"code": "mutation-not-detected", "source": "script", "message": "the check before the restore did not see the change"}
    return None


def build_record(
    *, series: Series, op: str, rep: int, order: int, of: int, route: str, started_at: str, ended_at: str, timings: dict[str, Any],
    checks: list[dict[str, Any]], result: str, error: dict[str, str] | None, env: dict[str, Any], plan_id: str, caveats: list[str],
    purpose: str, resources: list[dict[str, str]],
) -> dict[str, Any]:  # fmt: skip
    """A schema-shaped Run_Record for one repetition (the caller writes it)."""
    elapsed = max(1.0, (parse_utc(ended_at) - parse_utc(started_at)).total_seconds())
    return {
        "schema_version": "1", "measurement_id": MID,
        "run_id": f"{MID}{RUN}-{VARIANT[op]}-{series.gib}gib-{series.profile}-{series.key}-r{rep:02d}",  # a later run (-r2) writes its own names; records are never overwritten
        "measurement": "M1", "variant": VARIANT[op], "purpose": purpose, "started_at": started_at, "ended_at": ended_at,
        "environment": env,
        "config": {"size_gib": series.gib, "route": route, "order": order, "cold": rep == 1, "repetition": rep, "of": of, "plan_id": plan_id,
                   "cache": "remount", "series": series.key},  # fmt: skip
        "timings": timings, "result": result, "error": error, "checks": checks, "resources": resources,
        "estimated_cost_usd": round(elapsed / 3600 * CLIENT_HOURLY_USD, 4), "caveats": caveats,
        "variance": {"group": make_group("M1", VARIANT[op], f"{series.gib}gib", series.profile, route)},
    }


class M1(m0.Probe):
    """The M1 sequence on top of the probe plumbing (session, plan gate, manifest, SSM, waits)."""

    EXPORT_POLICY = EXPORT_POLICY
    STACK = STACK
    STATE_FILE = f"state-m1{RUN}.json"
    RESULTS_FILE = f"results-m1{RUN}.json"
    MANIFEST_FILE = f"teardown-manifest-m1{RUN}.jsonl"
    JOB_TIMEOUT_SECONDS = 4 * 3600

    def __init__(self, dry: bool, stages: list[tuple[str, str]], plan_id: str | None = None, reps: int = REPS) -> None:
        super().__init__(dry, plan_id)
        self.stages, self.reps = stages, reps
        self.order = 0
        self.ledger = guards.CostLedger()
        self.ledger.spent = float(self.state.get("cost_usd", 0.1))  # task 4 spent under US$0.1 (estimate)
        self.calls_path = self.base / "calls-m1.jsonl"
        self.last_load: dict[str, float] = {}
        self.record_written = False

    # -- blocks (resume) -----------------------------------------------------------------------
    def done(self, bid: str) -> bool:
        return self.state.get("blocks", {}).get(bid) == "done"

    def mark(self, bid: str, status: str) -> None:
        self.state.setdefault("blocks", {})[bid] = status
        self.save_state()

    def block(self, bid: str) -> bool:
        """True when the block still has to run. A finished block is left out of the plan (and of the run)."""
        if self.done(bid):
            return False
        if self.dry:
            seen = self.__dict__.setdefault("_dry_seen", set())
            if bid in seen:  # the real run marks it done after the first stage, so the plan lists it once
                return False
            seen.add(bid)
        else:
            self.mark(bid, "started")
        return True

    def end(self, bid: str) -> None:
        if not self.dry:
            self.mark(bid, "done")

    def flag(self, key: str) -> bool:
        return bool(self.state.get("flags", {}).get(key))

    def set_flag(self, key: str) -> None:
        if not self.dry:
            self.state.setdefault("flags", {})[key] = True
            self.save_state()

    # -- ONTAP helpers -----------------------------------------------------------------------------
    def ensure_alive(self) -> None:
        """A cheap read right before a write, so that a dropped forward is found (and reopened) before the write is sent."""
        assert self.client is not None  # noqa: S101
        self.client.request("GET", "/cluster", query={"fields": "name"})

    def save_call(self, label: str) -> dict[str, Any]:
        assert self.client is not None  # noqa: S101
        call = dict(self.client.last_call) | {"label": label}
        with open(self.calls_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(call, ensure_ascii=False) + "\n")
        return call

    def wait_quiet(self) -> dict[str, float]:
        """Background-load gate on the 15 minutes right before the measurement; wait while it is not quiet.

        CloudWatch publishes a minute some 2 to 3 minutes late, so the window cannot show the client's own
        last I/O before then. The first look is made ``METRIC_DELAY_SECONDS`` after the last client command.
        """
        lag = METRIC_DELAY_SECONDS - (time.time() - self.last_ssm_end)
        if lag > 0:
            time.sleep(lag)
        started = time.monotonic()
        last, last_logged = "", float("-inf")
        self.activity = "waiting for a quiet window"
        while True:
            try:
                load = self.check_load()
                self.last_load = load
                return load
            except guards.WaitRequired as exc:
                if str(exc) != last or time.monotonic() - last_logged >= HEARTBEAT_SECONDS:
                    logger.info("waiting for a quiet window: %s (%d min so far)", exc, (time.monotonic() - started) // 60)
                    last, last_logged = str(exc), time.monotonic()
                if time.monotonic() - started > QUIET_WAIT_LIMIT_SECONDS:
                    raise
                time.sleep(60)

    def clocks(self) -> dict[str, float]:
        """Offsets between the three clocks, in ms, and the error bound that goes with them."""
        out: dict[str, float] = {}
        t0 = time.time()
        try:
            data = self.get("/private/cli/cluster/date", {"fields": "date"})
            t1 = time.time()
            rec = (data.get("records") or [data])[0]
            when = datetime.fromisoformat(str(rec["date"]))
            out["operator_vs_ontap"] = round((when.timestamp() - (t0 + t1) / 2) * 1000, 1)
            out["operator_vs_ontap_rtt"] = round((t1 - t0) * 1000, 1)
        except Exception as exc:  # noqa: BLE001 - an unreadable clock is recorded as missing, never invented
            logger.warning("ONTAP clock not read: %s", exc)
        try:
            proc = subprocess.run(["sntp", "time.aws.com"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15, check=False)  # noqa: S603, S607
            m = re.search(r"([+-]\d+\.\d+)\s+\+/-", proc.stdout)
            if m:
                out["operator_vs_ntp"] = round(float(m.group(1)) * 1000, 1)
        except (OSError, subprocess.SubprocessError):
            pass
        return out

    @staticmethod
    def error_ms(clock: dict[str, float]) -> float:
        """Bound on a cross-clock interval: two 1 s timestamps, the ONTAP offset read and the operator's NTP offset."""
        if "operator_vs_ontap" not in clock:
            return 5000.0
        return round(2000.0 + clock.get("operator_vs_ontap_rtt", 2000.0) / 2 + abs(clock.get("operator_vs_ntp", 1000.0)), 1)

    def queue_note(self) -> list[str]:
        q = self.queue()
        mine = [e for e in q if e["vserver"] == SVM]
        return [f"recovery_queue_entries_total={len(q)}", f"recovery_queue_entries_{SVM}={len(mine)}"]

    # -- client (SSM) helpers -----------------------------------------------------------------
    def tool(self, label: str, action: str, root: str, manifest: str, params: dict[str, Any] | None = None, *, extra: str = "", timeout_s: int = 3600) -> dict[str, Any]:
        arg = f" {json.dumps(json.dumps(params))}" if params else ""
        cmds = [*([extra] if extra else []), f"{PY} {TOOL} {action} {root} {manifest}{arg}"]
        return self.ssm(label, cmds, timeout_s=timeout_s)

    @staticmethod
    def last_json(res: dict[str, Any]) -> dict[str, Any]:
        for line in reversed(str(res.get("stdout", "")).strip().splitlines()):
            if line.startswith("{"):
                try:
                    return json.loads(line)
                except ValueError:
                    continue
        return {}

    def mount_cmd(self, s: Series, nfs_dns: str) -> str:
        return f"mkdir -p {s.mnt}; mountpoint -q {s.mnt} || mount -t nfs -o nfsvers=4.1 {nfs_dns}:/{s.vol} {s.mnt}"

    # ======================================================================================
    # The sequence
    # ======================================================================================
    def sequence(self) -> None:
        self.order = int(self.state.get("order", 0)) if not self.dry else 0
        if self.stages == [("stack", "")]:
            self.stack_block()
            return
        digest = hashlib.sha256(dataset.render_client_tool().encode()).hexdigest()[:12]
        if self.block(f"base-{digest}"):
            self.base_block()
            self.end(f"base-{digest}")
        for key, op in self.stages:
            if key == "alt10":
                for s in (SERIES["g10l"], SERIES["g10s"]):
                    self.prep(s)
                for rep in range(1, self.reps + 1):
                    for s in (SERIES["g10l"], SERIES["g10s"]):
                        self.rep(s, op, rep)
                continue
            s = SERIES[key]
            self.prep(s)
            if op == "restore-file":
                self.dir_refusal(s)
            for rep in range(1, self.reps + 1):
                self.rep(s, op, rep)
            if op == "clone":
                self.clone_finish(s)

    # -- base: stack, export policy, client tool --------------------------------------------------
    def base_block(self) -> None:
        self.stack_block()
        self.base_rest()

    CFN_ROLE_ARN = ""  # a driver that may only create the client stack through a CloudFormation service role (M5 on the driver) sets this

    def cfn_role_args(self) -> list[str]:
        return ["--role-arn", self.CFN_ROLE_ARN] if self.CFN_ROLE_ARN else []

    def stack_block(self) -> None:
        """The CloudFormation part of the base block (the only part that needs the maintainer's CloudFormation permissions)."""
        b = self.baseline
        sub = b["client_placement"]["recommended_subnet"].split(" ")[0]
        sg = b["client_placement"]["recommended_security_group"].split(" ")[0]
        ami = self.state.get("ami", "<ami>")
        params = [f"ParameterKey=MeasurementId,ParameterValue={self.MID}", f"ParameterKey=SubnetId,ParameterValue={sub}",
                  f"ParameterKey=SecurityGroupId,ParameterValue={sg}", f"ParameterKey=AmiId,ParameterValue={ami}"]  # fmt: skip
        stack_op = m0.aws_op("cloudformation", "create-stack", "--stack-name", self.STACK, "--template-body", "file://templates/recovery-measurement-client.yaml",
                             "--parameters", *params, "--capabilities", "CAPABILITY_NAMED_IAM", *self.cfn_role_args(), "--tags", *ops._tag_items(self.MID))  # fmt: skip
        if not self.flag("stack"):
            entry = None if self.dry else self.manifest.plan("stack", self.STACK)
            r = self.step("up-stack", stack_op, route="cloudformation")
            if not self.dry:
                if r["outcome"] != "ok":
                    raise SystemExit(f"stack create failed: {r}")
                self.wait_stack()
                self.manifest.confirm(entry, uuid=self.state["stack_id"], readback=lambda: {"name": self.STACK, "uuid": self.state["stack_id"]})
            self.set_flag("stack")

    def base_rest(self) -> None:
        """Export policy, client packages and client tool (ONTAP REST and SSM; nothing here needs CloudFormation)."""
        if not self.flag("export-policy"):
            body = {"name": self.EXPORT_POLICY, "svm": {"name": SVM},
                    "rules": [{"clients": [{"match": f"{m0._s('client-ip', 'ip')}/32"}], "protocols": ["nfs"], "ro_rule": ["any"], "rw_rule": ["any"], "superuser": ["any"]}]}  # fmt: skip
            entry = None if self.dry else self.manifest.plan("export-policy", self.EXPORT_POLICY, vserver=SVM)
            if not self.dry:
                self.ensure_alive()
            self.step("up-export-policy", ops._rest("POST", "/api/protocols/nfs/export-policies", body=body), route="rest-patch")  # noqa: SLF001
            if not self.dry:
                rec = self.get("/protocols/nfs/export-policies", {"name": self.EXPORT_POLICY, "svm.name": SVM, "fields": "id,name"})["records"]
                self.manifest.confirm(entry, uuid=str(rec[0]["id"]), readback=lambda: {"name": rec[0]["name"], "uuid": str(rec[0]["id"])})
                self.bind(m0._s(self.EXPORT_POLICY), str(rec[0]["id"]))
            self.set_flag("export-policy")
        if not self.flag("client-install"):
            self.ssm("client-install", ["command -v mount.nfs >/dev/null || dnf install -y nfs-utils >/dev/null 2>&1",
                                        f"command -v {PY} >/dev/null || dnf install -y python3.11 >/dev/null 2>&1", f"{PY} --version"])  # fmt: skip
            self.set_flag("client-install")
        # the client tool is copied again whenever its source changed (the flag carries the digest)
        source = dataset.render_client_tool()
        digest = hashlib.sha256(source.encode()).hexdigest()[:12]
        if not self.flag(f"tool-{digest}"):
            blob = base64.b64encode(source.encode()).decode()
            self.ssm("client-stage-tool", [f"echo {blob} | base64 -d > {TOOL}", f"{PY} -c \"import ast; ast.parse(open('{TOOL}').read()); print('tool ok')\""])  # fmt: skip
            self.set_flag(f"tool-{digest}")

    # -- per-series preparation --------------------------------------------------------------------
    def prep(self, s: Series) -> None:
        bid = f"{s.key}:prep"
        if not self.block(bid):
            return
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        svm_id = self.baseline["fsxsvm03_users"]["svm_id"]
        ovol = m0._s(s.vol, "ontap-uuid-of")  # noqa: SLF001
        existing = [e for e in self.manifest.live() if e["name"] == s.vol]
        if existing:  # a resumed block: the volume is already there; read it again instead of creating
            if not self.dry:
                self.bind(ovol, str(existing[0].get("ontap_uuid") or self.swaps().get(ovol, "")))
        else:
            entry = None
            if not self.dry:
                self.ensure_alive()
                if self.get("/storage/volumes", {"name": s.vol, "svm.name": SVM, "fields": "uuid"}).get("records"):
                    raise SystemExit(f"{s.vol} already exists in ONTAP but not in the manifest; stop and look")
                entry = self.manifest.plan("fsx-volume", s.vol, vserver=SVM)
            vol_op = ops.fsx_create_volume(s.vol, svm_id, s.size_mb, f"/{s.vol}", measurement_id=MID)[0]
            r = self.step(f"{s.key}-up-fsx-volume", m0.aws_op(*vol_op.argv[1:]), route="fsx-api")  # type: ignore[index]
            if not self.dry:
                if r["outcome"] != "ok":
                    raise SystemExit(f"fsx create-volume failed: {r}")
                vol = self.wait_volume(json.loads(r["out"])["Volume"]["VolumeId"])
                ou = vol["OntapConfiguration"]["UUID"]
                self.bind(ovol, ou)
                fsvol = vol["VolumeId"]
                self.manifest.confirm(entry, uuid=fsvol, readback=lambda: {"name": s.vol, "uuid": fsvol})
                self.manifest._append({"event": "entry", "entry_id": entry, "ontap_uuid": ou})  # noqa: SLF001
        patch = {"nas": {"export_policy": {"name": EXPORT_POLICY}}, "snapshot_policy": {"name": "none"}, "autosize": {"mode": "off"}, "tiering": {"policy": "none"}}
        if not self.dry:
            self.ensure_alive()
        self.step(f"{s.key}-up-volume-settings", ops._rest("PATCH", f"/api/storage/volumes/{ovol}", body=patch), route="rest-patch")  # noqa: SLF001
        self.ssm(f"{s.key}-mount", [self.mount_cmd(s, nfs_dns), f"mountpoint -q {s.mnt} && echo mounted"])
        if s.key not in self.state.get("datasets", {}):
            if not self.dry:
                self.wait_quiet()
            params = {"profile": s.profile, "file_size_bytes": s.spec.file_size_bytes, "file_count": s.spec.file_count,
                      "files_per_dir": s.spec.files_per_dir, "max_mib_per_s": CLIENT_IO_MIB_S}  # fmt: skip
            res = self.tool(f"{s.key}-generate", "generate", f"{s.mnt}/ds", s.manifest, params, timeout_s=4 * 3600)
            if not self.dry:
                out = self.last_json(res)
                if not out.get("ok"):
                    raise SystemExit(f"dataset generation failed: {res.get('stdout')} {res.get('stderr')}")
                self.state.setdefault("datasets", {})[s.key] = {"manifest_sha256": out["manifest_sha256"], "files": out["files"]}
                self.save_state()
        self.tool(f"{s.key}-extract-one", "extract_one", f"{s.mnt}/ds", s.manifest, {"path": FIRST_FILE, "out": s.one})
        if not self.flag(f"{s.key}-snapshot"):
            if not self.dry:
                self.wait_quiet()
                self.ensure_alive()
            self.step(f"{s.key}-snapshot-create", ops.create_snapshot(ovol, SNAP)[0], route="rest-patch")
            self.set_flag(f"{s.key}-snapshot")
        self.end(bid)

    # -- repetitions --------------------------------------------------------------------------------
    def rep(self, s: Series, op: str, rep: int) -> None:
        bid = f"{s.key}:{op}:{rep}"
        if not self.block(bid):
            return
        if not self.dry:
            self.order += 1
            self.state["order"] = self.order
            self.save_state()
        self.record_written = False
        try:
            {"restore": self.rep_restore, "restore-file": self.rep_restore_file, "snapdir-copy": self.rep_snapdir, "clone": self.rep_clone}[op](s, rep)
        finally:
            if self.record_written:  # the repetition has its record (ok or error); a resumed run must not repeat it
                self.end(bid)

    def live_ontap_version(self) -> str:
        """``GET /cluster`` version, read for each record: an NDU in the maintenance window can change it mid-run.

        The 5.5 run of 2026-11-19 crossed an NDU (9.18.1P6 to 9.19.1P4) while the records copied the baseline.
        A failed read gives ``unknown`` (the record says so) instead of the baseline value.
        """
        if self.dry or getattr(self, "client", None) is None:
            return str(self.baseline["ontap"]["version"])
        try:
            self.ensure_alive()
            full = str(((self.client.request("GET", "/cluster", query={"fields": "version"}) or {}).get("version") or {}).get("full") or "")
        except Exception as exc:  # noqa: BLE001 - a read for the record; the run goes on and the record says unknown
            logger.warning("ONTAP version not read for the record: %s", exc)
            return "unknown"
        return full.split(":", 1)[0].strip() or "unknown"

    def version_caveats(self, env: Mapping[str, Any]) -> list[str]:
        """Caveats when the recorded version is not the environment baseline's."""
        live, base = env.get("ontap_version"), self.baseline["ontap"]["version"]
        if live == "unknown":
            return ["ontap_version not read for this record (GET /cluster failed)"]
        if live != base:
            return [f"ontap_version {live} differs from the environment baseline {base}"]
        return []

    def _env(self, s: Series, load: dict[str, float], clock: dict[str, float]) -> dict[str, Any]:
        fs, b = self.baseline["file_system"], self.baseline
        spec = s.spec
        return {
            "ontap_version": self.live_ontap_version(), "region": m0.REGION, "fs_generation": fs["generation"], "fs_deployment": fs["deployment_type"],
            "throughput_capacity_mbps": fs["throughput_capacity_mbps"], "ssd_capacity_gib": fs["ssd_capacity_gib"],
            "ssd_used_gib_before": b["ssd_usage"]["storage_used_ssd_gib_approx"], "recovery_queue_used_gib_before": 0,
            "client_instance_type": "c7gn.large", "client_baseline_gbps": 6.25,
            "data_shape": {"profile": s.profile, "file_size_mib": spec.file_size_bytes / (1024 * 1024), "file_count": spec.file_count, "incompressible": True},
            "storage_efficiency": {"compression": False, "dedupe": False},
            "test_volume": {"snapshot_policy": "none", "autosize": False, "tiering_policy": "none"},
            "background_load": {"file_server_disk_throughput_utilization_max_pct": load.get("disk_max", 0.0), "network_throughput_utilization_max_pct": load.get("network_max", 0.0)},
            "clock_offsets_ms": {k: v for k, v in clock.items() if isinstance(v, (int, float))},
            "script_git_sha": self.state.get("git_sha", "unknown"), "aws_cli_version": self.state.get("aws_cli", "unknown"), "boto3_version": boto3.__version__,
        }  # fmt: skip

    def _finish(self, s: Series, op: str, rep: int, route: str, started: str, timings: dict[str, Any], checks: list[dict[str, Any]], error: dict[str, str] | None,
                clock: dict[str, float], extra_caveats: list[str]) -> None:  # fmt: skip
        ok = error is None and bool(checks) and all(c["ok"] for c in checks)
        ended = iso_utc(max(utc_now(), parse_utc(started) + timedelta(seconds=1)))
        err_ms = self.error_ms(clock)
        if "s_restore_seconds" in timings or "clone_create_seconds" in timings:
            timings = {**timings, "timings_error_ms": err_ms}
        purpose = "baseline-variance" if (s.key == "g1" and op == "restore") else "new-condition"
        env = self._env(s, self.last_load, clock)
        rec = build_record(
            series=s, op=op, rep=rep, order=self.order, of=self.reps, route=route, started_at=started, ended_at=ended, timings=timings, checks=checks,
            result="ok" if ok else "error", error=error if not ok else None, env=env, plan_id=self.state.get("plan_id", "0" * 64),
            caveats=[*extra_caveats, *self.version_caveats(env), *self.queue_note(), "sample run on one file system; same configuration repeated",
                     "T4 and T5 are 1 s timestamps from two clocks (ONTAP, client); timings_error_ms bounds the cross-clock interval",
                     TIMESTAMP_RESOLUTION_CAVEAT],
            purpose=purpose, resources=[{"kind": "ontap-volume", "ref": s.vol}, {"kind": "ontap-snapshot", "ref": SNAP}],
        )  # fmt: skip
        if not ok and error is None:
            rec["error"] = {"code": "check-failed", "source": "script", "message": "a check did not match the manifest"}
        try:
            path = write_run_record(self.raw, self.base / "index.jsonl", rec)
        except RecordError as exc:
            # The ONTAP side effects have happened; a record that fails validation must not stop the run before the
            # clean-up of this repetition. It becomes an error record, without the timings that failed.
            ok = False
            rec, path = self._invalid_record(rec, exc)
        self.record_written = True
        self.ledger.reserve(rec["estimated_cost_usd"])
        self.state["cost_usd"] = round(self.ledger.spent, 4)
        self.save_state()
        logger.info("record %s result=%s timings=%s", path.name, rec["result"], {k: v for k, v in timings.items() if k.endswith("_seconds")})
        group = rec["variance"]["group"]
        fails = self.state.setdefault("failures", {})
        if not ok:
            fails[group] = fails.get(group, 0) + 1
            self.save_state()
            if fails[group] >= 2:
                raise SystemExit(f"Error Budget: 2 failures in {group}; stopping")

    def _invalid_record(self, rec: dict[str, Any], exc: RecordError) -> tuple[dict[str, Any], Path]:
        """An error record for a record that failed validation; when that fails too, a file outside the chain."""
        logger.error("record %s failed validation: %s", rec["run_id"], exc)
        fallback = copy.deepcopy(rec)
        fallback.update(result="error", error={"code": "record-invalid", "source": "script", "message": str(exc)[:200]})
        dropped = {k: v for k, v in rec["timings"].items() if k.endswith("_seconds")}
        fallback["timings"] = {k: v for k, v in rec["timings"].items() if not k.endswith("_seconds")}
        fallback["caveats"] = [*rec["caveats"], f"the original timings failed validation and were dropped: {json.dumps(dropped, sort_keys=True)}"]
        try:
            return fallback, write_run_record(self.raw, self.base / "index.jsonl", fallback)
        except RecordError as exc2:
            logger.error("the fallback record %s failed validation too: %s", rec["run_id"], exc2)
            target = self.base / "raw-invalid-unwritten" / f"{rec['run_id']}.json"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps(rec, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
            return fallback, target
    def _timed_restore_call(self, step_label: str, op_obj: ops.Op, s: Series, guard_name: str) -> tuple[dict[str, Any], dict[str, Any]]:
        """The write that is timed: a fresh connection, the call, and its call record."""
        if self.dry:
            return self.step(step_label, op_obj, route="rest-patch"), {}
        assert self.client is not None  # noqa: S101
        self.client.poll_interval = 0.5
        self.ensure_alive()
        res = self.step(step_label, op_obj, route="rest-patch", guard=self.guard(guard_name, "fsx-volume", s.vol))
        return res, self.save_call(step_label)

    def _t5_and_full(self, label: str, root: str, manifest: str, mount_extra: str) -> tuple[dict[str, Any], dict[str, Any]]:
        quick = self.last_json(self.tool(f"{label}-quick", "quick_check", root, manifest, extra=mount_extra))
        full = self.last_json(self.tool(f"{label}-full", "full_check", root, manifest))
        return quick, full

    def resumed_setup(self, tag: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
        """The recorded mutate and pre-check of an interrupted repetition, when ``resume_setup`` names this one.

        A process that died after the umount (while it waited for a quiet window) left the volume mutated and
        unmounted. Running ``mutate`` again would fail on the files the first run deleted, so the set-up is read
        from the recorded results instead; the same ``mutation_error`` rule then judges it.
        """
        if self.state.get("resume_setup") != tag:
            return None
        found = {e["label"]: e for e in self.results if e.get("label") in {f"{tag}-mutate", f"{tag}-pre-check", f"{tag}-umount"} and e.get("ssm_status")}
        for step in ("mutate", "pre-check", "umount"):
            if f"{tag}-{step}" not in found:
                raise RuntimeError(f"resume_setup={tag} but no finished {step} is recorded in the results; clear the mark and let the repetition start over")
        if found[f"{tag}-umount"]["ssm_status"] != "Success":
            raise RuntimeError(f"resume_setup={tag} but the umount did not succeed")
        return self.last_json(found[f"{tag}-mutate"]), self.last_json(found[f"{tag}-pre-check"])

    def rep_restore(self, s: Series, rep: int) -> None:
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        ovol = m0._s(s.vol, "ontap-uuid-of")  # noqa: SLF001
        tag = f"{s.key}-restore-{rep}"
        resumed = self.resumed_setup(tag)
        if resumed is not None:
            mutated, pre = resumed
        else:
            mutated = self.last_json(self.tool(f"{tag}-mutate", "mutate", f"{s.mnt}/ds", s.manifest, {"seed": rep}))
            pre = self.last_json(self.tool(f"{tag}-pre-check", "quick_check", f"{s.mnt}/ds", s.manifest))
            self.ssm(f"{tag}-umount", ["cd /", f"umount {s.mnt} && echo unmounted"])
        load, clock, started = {}, {}, ""
        if not self.dry and (bad := mutation_error(mutated, pre)):
            self.fail_rep(s, "restore", rep, bad)
            return
        if not self.dry:
            load = self.wait_quiet()
            clock = self.clocks()
            started = iso_utc(utc_now())
        op_obj = ops.snapshot_restore(SVM, s.vol, ovol, SNAP, "rest-patch")[0]
        res, call = self._timed_restore_call(f"{tag}-restore", op_obj, s, "volume-snapshot-restore")
        if resumed is not None and not self.dry:
            self.state.pop("resume_setup", None)  # the restore was sent: a later reset must not skip the set-up again
            self.save_state()
        quick, full = self._t5_and_full(tag, f"{s.mnt}/ds", s.manifest, self.mount_cmd(s, nfs_dns))
        if self.dry:
            return
        self.last_load = load
        timings, error = self._restore_timings(call, quick, full, started)
        if res["outcome"] != "ok":
            error = {"code": str(res.get("ontap_code") or res["outcome"]), "source": "ontap", "message": str(res.get("message", ""))[:300]}
        checks = [{"name": "quick_check", "ok": bool(quick.get("ok"))}, {"name": "full_sha256_manifest", "ok": bool(full.get("ok"))}]
        self._finish(s, "restore", rep, "rest-patch", started, timings, checks, error, clock,
                     [f"http_status={call.get('http_status')}", "remount_after_restore=true", "load_gate_other_sessions_15min",
                      *(["set_up_from_an_interrupted_run=true"] if resumed is not None else [])])  # fmt: skip

    def fail_rep(self, s: Series, op: str, rep: int, error: dict[str, str]) -> None:
        """A repetition that could not be set up: an error record, no measurement, no restore."""
        now = iso_utc(utc_now())
        self._finish(s, op, rep, "rest-patch", now, {}, [{"name": "set_up", "ok": False}], error, {}, ["the repetition was not measured"])

    @staticmethod
    def _restore_timings(call: dict[str, Any], quick: dict[str, Any], full: dict[str, Any], started: str) -> tuple[dict[str, Any], dict[str, str] | None]:
        t: dict[str, Any] = {}
        if call.get("job_start_time") and call.get("job_end_time"):
            js, je = parse_utc(str(call["job_start_time"])), parse_utc(str(call["job_end_time"]))
            t["t_ontap_job_start_at"], t["t_ontap_job_end_at"] = iso_utc(js), iso_utc(je)
            t["ontap_job_seconds"] = max(0.0, (je - js).total_seconds())
            if quick.get("done_at"):
                t["t5_quick_check_done_at"] = quick["done_at"]
                t["s_restore_seconds"] = max(0.0, (parse_utc(quick["done_at"]) - js).total_seconds())
                t["s_restore_clock_pair"] = ["ontap", "client"]
        if call.get("duration_seconds") is not None:
            t["operator_call_seconds"] = call["duration_seconds"]
        if full.get("done_at"):
            t["full_check_done_at"] = full["done_at"]
            t["full_check_seconds"] = full.get("seconds", 0.0)
        error = None if t.get("s_restore_seconds") is not None else {"code": "no-job-times", "source": "ontap", "message": "the job record carried no start/end time"}
        return t, error

    def rep_restore_file(self, s: Series, rep: int) -> None:
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        ovol = m0._s(s.vol, "ontap-uuid-of")  # noqa: SLF001
        tag = f"{s.key}-restorefile-{rep}"
        out_dir = f"{s.mnt}/out"
        self.ssm(f"{tag}-clean", [self.mount_cmd(s, nfs_dns), f"rm -rf {out_dir}", f"mkdir -p {out_dir}/d00000", "sync", "cd /", f"umount {s.mnt} && echo unmounted"])
        load, clock, started = {}, {}, ""
        if not self.dry:
            load = self.wait_quiet()
            clock = self.clocks()
            started = iso_utc(utc_now())
        op_obj = ops.restore_file(SVM, s.vol, ovol, SNAP, f"/ds/{FIRST_FILE}", f"/out/{FIRST_FILE}", "rest-patch")[0]
        res, call = self._timed_restore_call(f"{tag}-restore-file", op_obj, s, "restore-file")
        quick, full = self._t5_and_full(tag, f"{s.mnt}/out", s.one, self.mount_cmd(s, nfs_dns))
        if self.dry:
            return
        self.last_load = load
        timings, error = self._restore_timings(call, quick, full, started)
        if res["outcome"] != "ok":
            error = {"code": str(res.get("ontap_code") or res["outcome"]), "source": "ontap", "message": str(res.get("message", ""))[:300]}
        checks = [{"name": "quick_check", "ok": bool(quick.get("ok"))}, {"name": "full_sha256_manifest", "ok": bool(full.get("ok"))}]
        self._finish(s, "restore-file", rep, "rest-patch", started, timings, checks, error, clock, [f"http_status={call.get('http_status')}", "one file of the dataset, restored inside the same volume"])

    def dir_refusal(self, s: Series) -> None:
        """5.3: pass a directory to restore-file once and keep ONTAP's answer (n=1; documented behaviour)."""
        bid = f"{s.key}:dir-refusal"
        if not self.block(bid):
            return
        ovol = m0._s(s.vol, "ontap-uuid-of")  # noqa: SLF001
        op_obj = ops.restore_file(SVM, s.vol, ovol, SNAP, "/ds/d00000", "/out_dir_refusal", "rest-patch")[0]
        if not self.dry:
            self.ensure_alive()
        res = self.step(f"{s.key}-restore-file-directory", op_obj, route="rest-patch", guard=None if self.dry else self.guard("restore-file", "fsx-volume", s.vol))
        if not self.dry:
            self.state.setdefault("dir_refusal", {})[s.key] = {k: res.get(k) for k in ("outcome", "http_status", "ontap_code", "message")}
            self.save_state()
        self.end(bid)

    def rep_snapdir(self, s: Series, rep: int) -> None:
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        tag = f"{s.key}-snapcopy-{rep}"
        out_dir = f"{s.mnt}/out"
        self.ssm(f"{tag}-clean", [self.mount_cmd(s, nfs_dns), f"rm -rf {out_dir}", f"mkdir -p {out_dir}/d00000", "sync", "cd /", f"umount {s.mnt} && echo unmounted", self.mount_cmd(s, nfs_dns)])
        load, started = {}, ""
        if not self.dry:
            load = self.wait_quiet()
            started = iso_utc(utc_now())
        src, dst = f"{s.mnt}/.snapshot/{SNAP}/ds/{FIRST_FILE}", f"{out_dir}/{FIRST_FILE}"
        res = self.ssm(f"{tag}-copy", [f"S=$(date +%s.%N); cp {src} {dst}; RC=$?; sync; E=$(date +%s.%N); echo \"RESULT rc=$RC start=$S end=$E\""])
        full = self.last_json(self.tool(f"{tag}-full", "full_check", out_dir, s.one))
        if self.dry:
            return
        self.last_load = load
        m = re.search(r"RESULT rc=(\d+) start=([\d.]+) end=([\d.]+)", str(res.get("stdout", "")))
        error, timings = None, {}
        if m and m.group(1) == "0":
            timings["s_restore_seconds"] = round(float(m.group(3)) - float(m.group(2)), 3)
            timings["s_restore_clock_pair"] = ["client", "client"]
        else:
            error = {"code": "cp-failed", "source": "script", "message": str(res.get("stdout", ""))[-200:]}
        if full.get("done_at"):
            timings["full_check_done_at"] = full["done_at"]
            timings["full_check_seconds"] = full.get("seconds", 0.0)
        checks = [{"name": "full_sha256_manifest", "ok": bool(full.get("ok"))}]
        self._finish(s, "snapdir-copy", rep, "rest-patch", started, timings, checks, error, {}, ["copy from .snapshot on a freshly remounted NFS client; copy is not throttled", "single clock (client)"])

    def rep_clone(self, s: Series, rep: int) -> None:
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        name = f"{s.vol}_c{rep}"
        tag = f"{s.key}-clone-{rep}"
        load, clock, started = {}, {}, ""
        if not self.dry:
            load = self.wait_quiet()
            clock = self.clocks()
            started = iso_utc(utc_now())
        op_obj = ops.flexclone_create(SVM, name, s.vol, SNAP)[0]
        entry = None
        if not self.dry:
            if self.get("/storage/volumes", {"name": name, "svm.name": SVM, "fields": "uuid"}).get("records"):
                raise SystemExit(f"{name} already exists; look before repeating")
            entry = self.manifest.plan("ontap-clone", name, vserver=SVM)
            self.client.poll_interval = 0.5  # type: ignore[union-attr]
            self.ensure_alive()
        res = self.step(f"{tag}-create", op_obj, route="rest-patch")
        call = self.save_call(f"{tag}-create") if not self.dry else {}
        if not self.dry:
            rec = self.get("/storage/volumes", {"name": name, "svm.name": SVM, "fields": "uuid,name,clone.is_flexclone"})["records"]
            listed = bool(rec and rec[0].get("clone", {}).get("is_flexclone"))
            if rec:
                self.manifest.confirm(entry, uuid=rec[0]["uuid"], readback=lambda: {"name": name, "uuid": rec[0]["uuid"]})
                self.bind(m0._s(name, "ontap-uuid-of"), rec[0]["uuid"])  # noqa: SLF001
            else:
                self.manifest.abandon(entry)
        mnt = f"/mnt/{name}"
        # T5: mounted, readable and writable (a 1 MiB file written and read back), on the client clock
        rw = ["mkdir -p " + mnt, f"mountpoint -q {mnt} || mount -t nfs -o nfsvers=4.1 {nfs_dns}:/{name} {mnt}", f"{PY} {TOOL} quick_check {mnt}/ds {s.manifest}",
              f"dd if=/dev/urandom of={mnt}/rw_test.bin bs=1M count=1 status=none && sync && test \"$(wc -c < {mnt}/rw_test.bin)\" = 1048576 && echo RW_OK",
              f"rm -f {mnt}/rw_test.bin", f"{PY} -c \"from datetime import datetime,timezone; print(datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))\""]  # fmt: skip
        rw_res = self.ssm(f"{tag}-mount-rw", rw)
        full = self.last_json(self.tool(f"{tag}-full", "full_check", f"{mnt}/ds", s.manifest))
        self.ssm(f"{tag}-umount", ["cd /", f"umount {mnt} && echo unmounted"])
        if self.dry:
            return
        self.last_load = load
        out = str(rw_res.get("stdout", ""))
        quick = self.last_json(rw_res)
        t5 = out.strip().splitlines()[-1] if out.strip() else ""
        timings: dict[str, Any] = {}
        error = None
        if call.get("job_start_time") and call.get("job_end_time") and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", t5):
            js, je = parse_utc(str(call["job_start_time"])), parse_utc(str(call["job_end_time"]))
            timings.update(t_ontap_job_start_at=iso_utc(js), t_ontap_job_end_at=iso_utc(je), ontap_job_seconds=max(0.0, (je - js).total_seconds()),
                           t5_quick_check_done_at=t5, clone_create_seconds=max(0.0, (parse_utc(t5) - js).total_seconds()), clone_create_clock_pair=["ontap", "client"])  # fmt: skip
        else:
            error = {"code": "no-job-times", "source": "ontap", "message": "job times or the client time were not captured"}
        if call.get("duration_seconds") is not None:
            timings["operator_call_seconds"] = call["duration_seconds"]
        if full.get("done_at"):
            timings["full_check_done_at"] = full["done_at"]
            timings["full_check_seconds"] = full.get("seconds", 0.0)
        if res["outcome"] != "ok":
            error = {"code": str(res.get("ontap_code") or res["outcome"]), "source": "ontap", "message": str(res.get("message", ""))[:300]}
        elif not listed:
            error = {"code": "not-listed-as-flexclone", "source": "ontap", "message": "the new volume is not in the is_flexclone list"}
        elif rw_res.get("outcome") != "ok":
            error = {"code": str(rw_res.get("outcome")), "source": "aws", "message": str(rw_res.get("message", ""))[:300]}
        checks = [{"name": "quick_check", "ok": "RW_OK" in out and bool(quick.get("ok"))}, {"name": "full_sha256_manifest", "ok": bool(full.get("ok"))},
                  {"name": "listed_as_flexclone", "ok": listed}]  # fmt: skip
        self._finish(s, "clone", rep, "rest-patch", started, timings, checks, error, clock,
                     [f"http_status={call.get('http_status')}", "clone_create_seconds includes the SSM dispatch time between the job end and the client command"])  # fmt: skip

    def clone_finish(self, s: Series) -> None:
        """Split, wait and delete each clone of the series (Requirement 7.8); the queue entries are purged by the teardown."""
        bid = f"{s.key}:clone-finish"
        if not self.block(bid):
            return
        for rep in range(1, self.reps + 1):
            name = f"{s.vol}_c{rep}"
            ref = m0._s(name, "ontap-uuid-of")  # noqa: SLF001
            if not self.dry:
                # A name can appear twice in the Manifest (a repetition repeated after its clone was removed): only an
                # entry that still exists counts, so the earlier, deleted entry must not hide the new clone.
                if not any(e["name"] == name for e in self.manifest.live()):
                    continue  # never created, or already deleted
                self.ensure_alive()
            self.step(f"{name}-split", ops.flexclone_split(ref)[0], route="rest-patch", guard=None if self.dry else self.guard("clone-split", "ontap-clone", name))
            if not self.dry:
                self.wait_split(self.swaps()[ref])
                for e in self.manifest.live():
                    if e["name"] == name:
                        self.manifest.record_delete(e["entry_id"])
            self.step(f"{name}-delete", ops.ontap_delete_volume(ref)[0], route="rest-patch", guard=None if self.dry else self.guard("clone-delete", "ontap-clone", name))
        self.end(bid)

    # -- export ------------------------------------------------------------------------------
    def export(self) -> list[str]:
        """ONTAP state that the records do not carry: queue, volumes, snapshots, jobs and the call log."""
        snaps = {}
        for s in SERIES.values():
            uuid = self.swaps().get(m0._s(s.vol, "ontap-uuid-of"))  # noqa: SLF001
            if uuid and self.exists({"kind": "ontap-volume", "name": s.vol}):
                snaps[s.vol] = self.get(f"/storage/volumes/{uuid}/snapshots", {"fields": "name,create_time,size"})
        art = {"queue": self.queue(), "volumes": self.svm_volumes(), "snapshots": snaps,
               "clones": self.get("/storage/volumes", {"svm.name": SVM, "clone.is_flexclone": "true", "fields": "name,clone.is_flexclone"}),
               "dir_refusal": self.state.get("dir_refusal", {}), "datasets": self.state.get("datasets", {})}  # fmt: skip
        path = self.base / f"export-ontap-state-m1{RUN}.json"
        path.write_text(json.dumps(art, indent=1, default=str))
        files = [str(path), str(self.base / self.RESULTS_FILE), str(self.calls_path), str(self.base / "index.jsonl")]
        self.manifest.record_export([f for f in files if Path(f).exists()])
        return files


def summary(records_dir: Path) -> dict[str, Any]:
    """Median, min, max and n per group from the written records (a quick look; ``summarize`` is the official one)."""
    groups: dict[str, list[float]] = {}
    for f in sorted(records_dir.glob(f"{MID}-*.json")):
        r = json.loads(f.read_text())
        if r["measurement"] != "M1" or r["variant"] == "capability-probe" or r["result"] != "ok":
            continue
        t = r["timings"]
        v = t.get("s_restore_seconds", t.get("clone_create_seconds"))
        if v is not None:
            groups.setdefault(r["variance"]["group"], []).append(float(v))
    return {g: {"n": len(v), "min": min(v), "median": statistics.median(v), "max": max(v)} for g, v in groups.items()}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("command", choices=["dry-run", "run", "inspect", "export", "teardown", "verify", "status"])
    p.add_argument("--stages", default="")
    p.add_argument("--plan-id")
    p.add_argument("--reps", type=int, default=REPS)
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    stages = parse_stages(args.stages) if args.stages else []
    pr = M1(dry=args.command == "dry-run", stages=stages, plan_id=args.plan_id, reps=args.reps)
    try:
        if args.command == "status":
            print(json.dumps({"blocks": pr.state.get("blocks", {}), "cost_usd": pr.state.get("cost_usd"), "failures": pr.state.get("failures", {}), "summary": summary(pr.raw)}, indent=1))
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
            text = "\n".join(f"{i + 1:03d} {x['label']}: {ops.render({k: v for k, v in x.items() if k != 'label'})[:240]}" for i, x in enumerate(pr.plan))
            if args.command == "dry-run":
                (pr.base / f"dryrun-m1-{pid[:8]}.txt").write_text(text + f"\nplan_id={pid}\nsteps={len(pr.plan)}\n")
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
            pr.open_session()
            pr.client.poll_interval = 2.0  # type: ignore[union-attr]
            pr.state.setdefault("queue_before", pr.queue())
            pr.state.setdefault("volumes_before", pr.svm_volumes())
            pr.state.setdefault("backups_before", len(pr.sess.client("fsx").describe_backups(Filters=[{"Name": "file-system-id", "Values": [pr.fs_id]}])["Backups"]))
            pr.save_state()
            keep_awake()
            beat = Heartbeat(HEARTBEAT_SECONDS, lambda: f"{pr.activity}; blocks started: {[b for b, v in pr.state.get('blocks', {}).items() if v == 'started']}")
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
            v = teardown.verify_teardown(pr.manifest, pr.backend(), now=lambda: datetime.now(UTC))
            q = [e for e in pr.queue() if str(e["name"]).startswith("p5m_")]
            print(json.dumps({"complete": v.complete, "still_present": v.still_present, "queue_p5m": q}))
            return 0 if v.complete and not q else 1
    finally:
        pr.close_session()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
