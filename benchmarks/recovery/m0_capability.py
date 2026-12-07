"""Capability probe driver for task 4 of the recovery-objectives spec (one run on the Verification_FS).

Probes, once each on throw-away ``p5m_`` resources, whether ``fsxadmin`` can run the ONTAP operations
the later measurements need, and by which path (REST, CLI passthrough). Every write is built as data,
shown as a dry-run, and executed only as that exact list (``guards.PlanGate``). Destructive calls
need a ``created`` manifest entry with the same UUID. A refusal is recorded as a result.

Usage (``P5_PRIVATE_DIR`` must be set):
    python3 -m benchmarks.recovery.m0_capability dry-run
    python3 -m benchmarks.recovery.m0_capability run --plan-id <sha256 from the dry-run>
    python3 -m benchmarks.recovery.m0_capability teardown
    python3 -m benchmarks.recovery.m0_capability verify
"""
from __future__ import annotations

import argparse
import contextlib
import json
import logging
import math
import os
import re
import signal
import subprocess  # noqa: S404 - runs the aws CLI with an argument list, never a shell
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import urllib3
from botocore.config import Config as BotoConfig

from benchmarks.recovery import guards, ops, teardown
from benchmarks.recovery import ontap as ontap_mod
from benchmarks.recovery.common import (
    iso_utc,
    parse_utc,
    private_dir,
    read_with_backoff,
    utc_now,
    write_run_record,
)
from benchmarks.recovery.teardown import Manifest

logger = logging.getLogger("m0")
REGION = "ap-northeast-1"
SVM = "fsxsvm03"
MID = "p5-m1-20261118"
STACK = "p5m-m1-20261118-client"
POLICY = "p5m_probe_policy"
VOL = "p5m_probe"
CLONE = "p5m_probe_clone"
DST = "p5m_probe_dst"
SNAP = "p5m_snap1"
GIB = 1024**3
LOCAL_PORT = 18443
BASTION = os.environ.get("P5_BASTION_ID", "<bastion-instance-id>")  # the SSM port-forward host; read from the baseline when unset
REPO = Path(__file__).resolve().parents[2]
AWS_CONNECT_TIMEOUT = 10
AWS_READ_TIMEOUT = 120
AWS_CALL_DEADLINE = 900  # whole aws CLI process; job polling is bounded separately
# Services this driver only reads from may retry a timed-out call. The others also issue writes
# (create-stack, send-command, delete-volume), which are never repeated: one attempt, then the error.
_READ_ONLY_SERVICES = frozenset({"cloudwatch", "secretsmanager"})
class _TimeoutSession(boto3.Session):
    """``boto3.Session`` whose clients all carry a connect and a read timeout."""
    def client(self, service_name: str, *args: Any, **kwargs: Any) -> Any:  # type: ignore[override]
        kwargs.setdefault("config", BotoConfig(
            connect_timeout=AWS_CONNECT_TIMEOUT, read_timeout=AWS_READ_TIMEOUT,
            retries={"mode": "standard", "total_max_attempts": 3 if service_name in _READ_ONLY_SERVICES else 1},
        ))  # fmt: skip
        return super().client(service_name, *args, **kwargs)
def _with_cli_timeouts(argv: list[str]) -> list[str]:
    """``aws <timeouts> ...``; other commands pass through unchanged."""
    if argv and argv[0] == "aws":
        return [argv[0], "--cli-connect-timeout", str(AWS_CONNECT_TIMEOUT), "--cli-read-timeout", str(AWS_READ_TIMEOUT), *argv[1:]]
    return argv


class _Group:
    """A child started in its own process group, so that stopping it also stops the plug-in it spawns."""

    def __init__(self, argv: list[str]) -> None:
        self.p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)  # noqa: S603

    def terminate(self) -> None:
        """Stop the process group; fall back to the leader when the group cannot be signalled.

        On macOS, ``killpg`` returned EPERM after the forward's session ended on its own
        (2026-11-18, the 50 GiB run). The leader is then stopped directly.
        """
        try:
            os.killpg(self.p.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        except PermissionError:
            with contextlib.suppress(ProcessLookupError):
                self.p.terminate()

    def kill(self) -> None:
        """SIGKILL the group; fall back to the leader when the group cannot be signalled."""
        try:
            os.killpg(self.p.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        except PermissionError:
            with contextlib.suppress(ProcessLookupError):
                self.p.kill()

    def wait(self, timeout: float | None = None) -> int:
        return self.p.wait(timeout=timeout)


def _spawn_group(argv: list[str]) -> _Group:
    return _Group(argv)


def _s(name: str, kind: str = "uuid-of") -> str:
    return f"<{kind}:{name}>"


def aws_op(*argv: str) -> ops.Op:
    """An ``aws`` call with the Region and JSON output spelled out (the same in dry-run and run)."""
    return ops.Op("aws-cli", argv=("aws", *argv, "--region", REGION, "--output", "json"))


class Probe:
    """Runs (or only lists) the probe sequence."""

    MID = MID  # the measurement id; a driver for another measurement overrides it
    STACK = STACK
    PHASE = "phase5"  # directory under measurements/ for this driver's state; the third pillar uses "phase6"
    BASELINE_PHASE = "phase5"  # where environment-baseline.json lives (both pillars measure the same file system)
    STATE_FILE = "state.json"
    RESULTS_FILE = "results.json"
    MANIFEST_FILE = "teardown-manifest.jsonl"

    def __init__(self, dry: bool, plan_id: str | None = None) -> None:
        self.dry = dry
        self.base = private_dir() / "measurements" / self.PHASE / self.MID
        self.raw = self.base / "raw"
        self.state_path = self.base / self.STATE_FILE
        self.base.mkdir(parents=True, exist_ok=True)
        self.state: dict[str, Any] = json.loads(self.state_path.read_text()) if self.state_path.exists() else {}
        self.baseline = json.loads((private_dir() / "measurements" / self.BASELINE_PHASE / "environment-baseline.json").read_text())
        global BASTION  # noqa: PLW0603
        if BASTION.startswith("<") and self.baseline.get("bastion_candidates"):
            BASTION = str(self.baseline["bastion_candidates"][0]["id"])
        self.fs_id = self.baseline["file_system"]["id"]
        self.mgmt = self.baseline["file_system"]["management_endpoint_dns"]
        self.manifest = Manifest(self.base / self.MANIFEST_FILE, self.MID)
        self.plan: list[dict[str, Any]] = []
        self.results: list[dict[str, Any]] = (
            json.loads((self.base / self.RESULTS_FILE).read_text()) if (self.base / self.RESULTS_FILE).exists() else []
        )
        self.gate = guards.PlanGate()
        self.plan_id = plan_id
        self.client: ontap_mod.RecoveryOntapClient | None = None
        self.fwd: ontap_mod.PortForward | None = None
        self.sess = _TimeoutSession(region_name=REGION)
        self.activity = "idle"
        self.last_ssm_end = 0.0  # wall-clock time (time.time) when the last client command finished
        self.own_io: list[tuple[float, float]] = []  # (start, end) wall-clock of each client command, left out of the load gate

    # -- plumbing -----------------------------------------------------------------------------
    def save_state(self) -> None:
        self.state_path.write_text(json.dumps(self.state, indent=1, sort_keys=True))

    def save_results(self) -> None:
        (self.base / self.RESULTS_FILE).write_text(json.dumps(self.results, indent=1, ensure_ascii=False))

    def swaps(self) -> dict[str, str]:
        """Symbol to real value, for everything created so far."""
        return {k: v for k, v in self.state.get("symbols", {}).items()}

    def bindings(self) -> dict[str, str]:
        return {v: k for k, v in self.swaps().items()}

    def bind(self, symbol: str, real: str) -> None:
        self.state.setdefault("symbols", {})[symbol] = real
        self.save_state()

    def aws_json(self, argv: list[str]) -> Any:
        proc = subprocess.run(  # noqa: S603
            [*_with_cli_timeouts(argv), "--region", REGION, "--output", "json"],
            capture_output=True, text=True, cwd=REPO, check=False, timeout=AWS_CALL_DEADLINE, stdin=subprocess.DEVNULL,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"aws call failed rc={proc.returncode}: {proc.stderr.strip()[:300]}")
        return json.loads(proc.stdout) if proc.stdout.strip() else {}

    def aws_runner(self, argv: list[str]) -> str:
        # A write is never repeated: no CLI retries, and a timeout is an error, not a retry.
        proc = subprocess.run(  # noqa: S603
            _with_cli_timeouts(argv), capture_output=True, text=True, cwd=REPO, check=False,
            timeout=AWS_CALL_DEADLINE, env={**os.environ, "AWS_MAX_ATTEMPTS": "1"}, stdin=subprocess.DEVNULL,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"aws rc={proc.returncode}: {proc.stderr.strip()[:400]}")
        return proc.stdout

    # -- the gate-wrapped write ---------------------------------------------------------------
    def step(self, label: str, op: ops.Op, *, route: str | None = None, guard: Callable[[], None] | None = None,
             bindings: dict[str, str] | None = None) -> dict[str, Any]:
        """List the operation (dry-run) or run it after the plan gate and the safety checks.

        ``bindings`` (real value -> symbol) override the state's for this operation only: one real value can stand for two symbols (an SVM peer
        has the same UUID on both clusters, and the plan names each side by its own symbol).
        """
        planned = op.as_plan()
        if self.dry:
            ops.assert_real_plan([planned])
            ops.check_op_is_safe(planned, self.MID)
            self.plan.append({"label": label, **planned})
            return {"label": label, "outcome": "ok", "dry": True}
        real = teardown._swap(op, self.swaps()).as_plan()  # noqa: SLF001
        self.gate.authorize(real, {**self.bindings(), **(bindings or {})})
        res: dict[str, Any] = {"label": label, "route": route, "op": ops.render(planned), "started_at": iso_utc(utc_now())}
        t0 = time.monotonic()
        try:
            if guard:
                guard()
            out = ops.execute(real, aws_runner=self.aws_runner, ontap=self.client, ontap_gate=getattr(self, "gate_client", None))
            res.update(outcome="ok", http_status=200 if real["kind"] == "ontap-rest" else None)
            res["out"] = out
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

    # -- ONTAP session ------------------------------------------------------------------------
    @staticmethod
    def direct_mode() -> bool:
        """True on the driver instance (``P5_ONTAP_MODE=direct``): no port forward, the instance role reads one secret."""
        return os.environ.get("P5_ONTAP_MODE") == "direct"
    def _fingerprint(self) -> str:
        return self.baseline["management_certificate"]["sha256_fingerprint"]
    def _read_password(self) -> str:
        sm = self.sess.client("secretsmanager")
        if self.direct_mode():
            # The role may read exactly one secret, named by ARN; ListSecrets is not granted. The
            # secret is still checked against the file system by its tag or description.
            arn = os.environ.get("P5_SECRET_ARN", "")
            if not arn.startswith("arn:"):
                raise RuntimeError("P5_SECRET_ARN is required in direct mode")
            described = sm.describe_secret(SecretId=arn)
            ontap_mod.select_secret([described], self.fs_id)
            return json.loads(sm.get_secret_value(SecretId=arn)["SecretString"])["password"]
        listed = sm.list_secrets(Filters=[{"Key": "tag-key", "Values": ["FileSystemId"]}])["SecretList"]
        secret = ontap_mod.select_secret(listed, self.fs_id)
        return json.loads(sm.get_secret_value(SecretId=secret["ARN"])["SecretString"])["password"]
    def open_session(self) -> None:
        password = self._read_password()
        if self.direct_mode():
            pool = ontap_mod.build_direct_pool(self.mgmt, self._fingerprint())
            endpoint = self.mgmt
        else:
            argv = ontap_mod.port_forward_command(BASTION, self.mgmt, local_port=LOCAL_PORT, region=REGION)
            self.fwd = ontap_mod.PortForward(argv, port=LOCAL_PORT, spawn=_spawn_group)
            self.fwd.start()
            pool = ontap_mod.build_pinned_pool(self.mgmt, LOCAL_PORT, self._fingerprint())
            endpoint = f"127.0.0.1:{LOCAL_PORT}"
        self.client = ontap_mod.RecoveryOntapClient(
            management_endpoint=endpoint,
            secret_arn="unused",
            credentials={"username": "fsxadmin", "password": password},
            http=pool,
            job_timeout_seconds=self.JOB_TIMEOUT_SECONDS,
            reconnect=self.reopen_forward,
        )
        del password
        o = self.baseline["ontap"]
        self.client.verify_cluster({"name": o["cluster_name"], "uuid": o["cluster_uuid"], "version": o["version"]})
    JOB_TIMEOUT_SECONDS = 1200

    def reopen_forward(self) -> Any:
        """Open the Session Manager forward again after it dropped; returns the new pinned pool.

        Only reads call this (the client never repeats a write). The cluster identity is checked
        again by the caller's next ``verify_cluster``-style read; here the pool is simply rebuilt.
        """
        if self.direct_mode():
            logger.warning("rebuilding the direct connection pool")
            return ontap_mod.build_direct_pool(self.mgmt, self._fingerprint())
        logger.warning("reopening the Session Manager port forward")
        if self.fwd:
            with contextlib.suppress(RuntimeError):
                self.fwd.stop()
        argv = ontap_mod.port_forward_command(BASTION, self.mgmt, local_port=LOCAL_PORT, region=REGION)
        self.fwd = ontap_mod.PortForward(argv, port=LOCAL_PORT, spawn=_spawn_group)
        self.fwd.start()
        return ontap_mod.build_pinned_pool(self.mgmt, LOCAL_PORT, self.baseline["management_certificate"]["sha256_fingerprint"])

    def close_session(self) -> None:
        """Close the forward. A listener that stays open is logged, not raised: the run's own result must not be hidden by it."""
        if self.fwd:
            try:
                self.fwd.stop()
            except RuntimeError as exc:
                logger.error("%s; stop it by hand (lsof -iTCP:%d -sTCP:LISTEN)", exc, LOCAL_PORT)
            self.fwd = None

    def get(self, path: str, query: dict[str, str] | None = None) -> dict[str, Any]:
        assert self.client is not None
        try:
            return self.client.request("GET", path, None, query)
        except (urllib3.exceptions.HTTPError, ConnectionError):
            # The Session Manager forward can drop after some minutes. A GET is safe to repeat.
            logger.warning("port forward dropped; reopening and repeating the read")
            self.close_session()
            self.open_session()
            return self.client.request("GET", path, None, query)  # type: ignore[union-attr]

    def queue(self, getter: Callable[..., dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        """Recovery queue of the Measurement_SVM as ``{name, vserver, delete_time}`` (``getter``: another cluster's read)."""
        data = (getter or self.get)("/private/cli/volume/recovery-queue", {"fields": "vserver,volume,delete_time", "max_records": "500"})
        out = []
        for rec in data.get("records", []):
            out.append(
                {
                    "name": rec.get("volume") or rec.get("name"),
                    "vserver": rec.get("vserver"),
                    "delete_time": rec.get("deletion_request_time") or rec.get("delete_time") or iso_utc(utc_now()),
                    "delete_time_source": "ontap" if rec.get("deletion_request_time") or rec.get("delete_time") else "read-time",
                    "raw_keys": sorted(rec),
                }
            )
        return out

    # -- background load, state reads -------------------------------------------------------
    def check_load(self) -> dict[str, float]:
        cw = self.sess.client("cloudwatch")
        end = datetime.now(UTC)
        start = end - timedelta(minutes=16)
        series: dict[str, dict[float, float]] = {}
        for metric, key in (("FileServerDiskThroughputUtilization", "disk"), ("NetworkThroughputUtilization", "network")):
            resp = read_with_backoff(lambda metric=metric: cw.get_metric_statistics(
                Namespace="AWS/FSx", MetricName=metric, Dimensions=[{"Name": "FileSystemId", "Value": self.fs_id}],
                StartTime=start, EndTime=end, Period=60, Statistics=["Maximum"],
            ), f"CloudWatch {metric}")  # fmt: skip
            series[key] = {p["Timestamp"].timestamp(): p["Maximum"] for p in resp["Datapoints"]}
        stamps = sorted(set(series["disk"]) | set(series["network"]))
        points = [{"epoch": t, "disk": series["disk"].get(t, 0.0), "network": series["network"].get(t, 0.0)} for t in stamps]
        judged = guards.check_background_load_window(points, end.timestamp(), self.own_io)
        return {"disk_max": judged["disk_max"], "network_max": judged["network_max"], "minutes_left_out_own_io": judged["minutes_left_out_own_io"]}

    def svm_volumes(self) -> list[str]:
        d = self.get("/storage/volumes", {"svm.name": SVM, "fields": "name", "max_records": "500"})
        return sorted(r["name"] for r in d.get("records", []))

    # -- client (SSM) -----------------------------------------------------------------------
    def ssm(self, label: str, commands: list[str], *, expect_ok: bool = True, timeout_s: int = 900) -> dict[str, Any]:
        params = json.dumps({"commands": commands, "executionTimeout": [str(timeout_s)]}) if timeout_s != 900 else json.dumps({"commands": commands})
        op = aws_op("ssm", "send-command", "--instance-ids", _s("instance-id", "id"), "--document-name", "AWS-RunShellScript",
                    "--parameters", params, "--timeout-seconds", "900", "--comment", "p5m capability probe")  # fmt: skip
        sent_at = time.time()
        res = self.step(label, op, route="cloudformation")
        if self.dry:
            return res
        if res["outcome"] != "ok":
            return res
        cmd_id = json.loads(res["out"])["Command"]["CommandId"]
        instance = self.swaps()[_s("instance-id", "id")]
        self.activity = f"waiting for SSM command {cmd_id} ({label}, limit {timeout_s} s)"
        for _ in range(timeout_s // 4 + 30):
            time.sleep(4)
            try:
                inv = read_with_backoff(
                    lambda: self.aws_json(["aws", "ssm", "get-command-invocation", "--command-id", cmd_id, "--instance-id", instance]),
                    f"SSM get-command-invocation {cmd_id}",
                )
            except RuntimeError as exc:
                logger.debug("SSM poll failed (%s); retrying", exc)
                continue
            if inv["Status"] in {"Success", "Failed", "Cancelled", "TimedOut"}:
                res["ssm_status"] = inv["Status"]
                res["stdout"] = inv.get("StandardOutputContent", "")[-1500:]
                res["stderr"] = inv.get("StandardErrorContent", "")[-600:]
                res["client_ok"] = inv["Status"] == "Success"
                self.last_ssm_end = time.time()
                self.own_io.append((sent_at, self.last_ssm_end))
                self.results[-1].update(ssm_status=inv["Status"], stdout=res["stdout"], stderr=res["stderr"], client_ok=res["client_ok"])
                self.save_results()
                return res
        res["client_ok"] = False
        return res

    # -- guards for destructive ops ---------------------------------------------------------
    def entry_ref(self, kind: str, name: str) -> guards.ResourceRef:
        for e in self.manifest.created():
            if e["kind"] == kind and e["name"] == name:
                return guards.ResourceRef(kind, name, e["uuid"])
        raise guards.GuardError(f"{kind} {name!r} is not a created manifest entry")

    def guard(self, op_name: str, kind: str, name: str) -> Callable[[], None]:
        def run() -> None:
            guards.check_destructive(op_name, self.entry_ref(kind, name), self.manifest.created())

        return run

    # ======================================================================================
    # The sequence (the same code lists the plan and runs it)
    # ======================================================================================
    def sequence(self) -> None:  # noqa: C901, PLR0915 - one linear script, kept flat on purpose
        b = self.baseline
        sub = b["client_placement"]["recommended_subnet"].split(" ")[0]
        sg = b["client_placement"]["recommended_security_group"].split(" ")[0]
        svm_id = b["fsxsvm03_users"]["svm_id"]
        ami = self.state.get("ami", "<ami>")
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        mnt = f"mount -t nfs -o nfsvers=4.1 {nfs_dns}:/{VOL} /mnt/p5m"
        mount_cmds = ["mkdir -p /mnt/p5m", f"mountpoint -q /mnt/p5m || {mnt}", "mountpoint -q /mnt/p5m && echo mounted"]
        verify_cmds = ["cd /mnt/p5m", "sha256sum -c /root/p5m_manifest.txt"]
        modify_cmds = [
            "cd /mnt/p5m", "dd if=/dev/urandom of=data1.bin bs=1M count=64 conv=notrunc status=none", "sync",
            "if sha256sum -c /root/p5m_manifest.txt >/dev/null 2>&1; then echo STILL_EQUAL; exit 1; fi", "echo MODIFIED",
        ]  # fmt: skip
        umount_cmds = ["cd /", "umount /mnt/p5m && echo unmounted"]
        ovol, oclone = _s(VOL, "ontap-uuid-of"), _s(CLONE, "ontap-uuid-of")
        rel = _s("p5m_rel1")

        # ---- up ---------------------------------------------------------------------------
        params = [f"ParameterKey=MeasurementId,ParameterValue={MID}", f"ParameterKey=SubnetId,ParameterValue={sub}",
                  f"ParameterKey=SecurityGroupId,ParameterValue={sg}", f"ParameterKey=AmiId,ParameterValue={ami}"]  # fmt: skip
        stack_op = aws_op("cloudformation", "create-stack", "--stack-name", STACK, "--template-body", "file://templates/recovery-measurement-client.yaml",
                          "--parameters", *params, "--capabilities", "CAPABILITY_NAMED_IAM", "--tags", *ops._tag_items(MID))  # fmt: skip
        entry = None if self.dry else self.manifest.plan("stack", STACK)
        r = self.step("up-stack", stack_op, route="cloudformation")
        if not self.dry:
            if r["outcome"] != "ok":
                raise SystemExit(f"stack create failed: {r}")
            self.wait_stack()
            self.manifest.confirm(entry, uuid=self.state["stack_id"], readback=lambda: {"name": STACK, "uuid": self.state["stack_id"]})

        policy_body = {
            "name": POLICY, "svm": {"name": SVM},
            "rules": [{"clients": [{"match": f"{_s('client-ip', 'ip')}/32"}], "protocols": ["nfs"], "ro_rule": ["any"], "rw_rule": ["any"], "superuser": ["any"]}],
        }  # fmt: skip
        entry = None if self.dry else self.manifest.plan("export-policy", POLICY, vserver=SVM)
        r = self.step("up-export-policy", ops._rest("POST", "/api/protocols/nfs/export-policies", body=policy_body), route="rest-patch")  # noqa: SLF001
        if not self.dry:
            rec = self.get("/protocols/nfs/export-policies", {"name": POLICY, "svm.name": SVM, "fields": "id,name"})["records"]
            self.manifest.confirm(entry, uuid=str(rec[0]["id"]), readback=lambda: {"name": rec[0]["name"], "uuid": str(rec[0]["id"])})
            self.bind(_s(POLICY), str(rec[0]["id"]))

        entry = None if self.dry else self.manifest.plan("fsx-volume", VOL, vserver=SVM)
        vol_op = ops.fsx_create_volume(VOL, svm_id, 4096, f"/{VOL}", measurement_id=MID)[0]
        r = self.step("up-fsx-volume", aws_op(*vol_op.argv[1:]), route="fsx-api")  # type: ignore[index]
        if not self.dry:
            if r["outcome"] != "ok":
                raise SystemExit(f"fsx create-volume failed: {r}")
            vol = self.wait_volume(json.loads(r["out"])["Volume"]["VolumeId"])
            ou = vol["OntapConfiguration"]["UUID"]
            self.bind(_s(VOL, "ontap-uuid-of"), ou)
            fsvol = vol["VolumeId"]
            self.manifest.confirm(entry, uuid=fsvol, readback=lambda: {"name": VOL, "uuid": fsvol})
            self.manifest._append({"event": "entry", "entry_id": entry, "ontap_uuid": ou})  # noqa: SLF001
            rec = self.get("/storage/volumes", {"name": VOL, "svm.name": SVM, "fields": "uuid,name"})["records"]
            assert rec and rec[0]["uuid"] == ou, "ONTAP volume UUID differs from the FSx API UUID"  # noqa: S101

        patch = {"nas": {"export_policy": {"name": POLICY}}, "snapshot_policy": {"name": "none"}, "autosize": {"mode": "off"}, "tiering": {"policy": "none"}}
        self.step("up-volume-settings", ops._rest("PATCH", f"/api/storage/volumes/{ovol}", body=patch), route="rest-patch")  # noqa: SLF001

        # ---- client: mount, write, manifest ---------------------------------------------------
        self.ssm("client-install-mount", ["command -v mount.nfs >/dev/null || dnf install -y nfs-utils >/dev/null 2>&1", *mount_cmds])
        write_cmds = [
            "cd /mnt/p5m", "rm -f data1.bin",
            "for i in $(seq 0 15); do dd if=/dev/urandom of=data1.bin bs=1M count=64 seek=$((i*64)) conv=notrunc status=none; sleep 1; done",
            "sync", "sha256sum data1.bin | tee /root/p5m_manifest.txt",
        ]  # fmt: skip
        if not self.dry:
            self.guard_load()
        self.ssm("client-write-1gib", write_cmds)
        self.step("snapshot-create", ops.create_snapshot(ovol, SNAP)[0], route="rest-patch")

        # ---- (a) volume snapshot restore, REST then CLI passthrough -----------------------------
        for route in ("rest-patch", "cli-passthrough"):
            self.ssm(f"client-modify-before-{route}", modify_cmds)
            self.ssm(f"client-umount-before-{route}", umount_cmds)
            self.step(f"volume-snapshot-restore-{route}", ops.snapshot_restore(SVM, VOL, ovol, SNAP, route)[0], route=route,
                      guard=None if self.dry else self.guard("volume-snapshot-restore", "fsx-volume", VOL))  # fmt: skip
            self.ssm(f"client-verify-after-restore-{route}", [*mount_cmds, *verify_cmds])

        # ---- (b) restore-file --------------------------------------------------------------------
        self.ssm("client-umount-before-restore-file", umount_cmds)
        for route, dst in (("rest-patch", "/data1_restored_rest.bin"), ("cli-passthrough", "/data1_restored_cli.bin")):
            self.step(f"restore-file-{route}", ops.restore_file(SVM, VOL, ovol, SNAP, "/data1.bin", dst, route)[0], route=route,
                      guard=None if self.dry else self.guard("restore-file", "fsx-volume", VOL))  # fmt: skip
        self.ssm("client-verify-restored-files", [*mount_cmds, "cd /mnt/p5m",
                 "for f in data1_restored_rest.bin data1_restored_cli.bin; do test -f $f && test \"$(sha256sum $f | cut -d' ' -f1)\" = \"$(cut -d' ' -f1 /root/p5m_manifest.txt)\" && echo $f OK || echo $f MISSING_OR_DIFFERENT; done"])  # fmt: skip

        # ---- (c) FlexClone ------------------------------------------------------------------------
        entry = None if self.dry else self.manifest.plan("ontap-clone", CLONE, vserver=SVM)
        self.step("flexclone-create", ops.flexclone_create(SVM, CLONE, VOL, SNAP)[0], route="rest-patch")
        if not self.dry:
            rec = self.get("/storage/volumes", {"name": CLONE, "svm.name": SVM, "fields": "uuid,name,clone.is_flexclone,nas.path"})["records"]
            if rec and rec[0].get("clone", {}).get("is_flexclone"):
                self.manifest.confirm(entry, uuid=rec[0]["uuid"], readback=lambda: {"name": CLONE, "uuid": rec[0]["uuid"]})
                self.bind(_s(CLONE, "ontap-uuid-of"), rec[0]["uuid"])
            else:
                self.manifest.abandon(entry)
                self.results.append({"label": "flexclone-listed-as-flexclone", "outcome": "not-listed", "records": len(rec)})
        self.ssm("client-clone-mount-verify", [
            "mkdir -p /mnt/p5mc", f"mountpoint -q /mnt/p5mc || mount -t nfs -o nfsvers=4.1 {nfs_dns}:/{CLONE} /mnt/p5mc",
            "cd /mnt/p5mc", "sha256sum -c /root/p5m_manifest.txt", "cd /", "umount /mnt/p5mc && echo unmounted"])  # fmt: skip
        self.step("flexclone-split", ops.flexclone_split(oclone)[0], route="rest-patch",
                  guard=None if self.dry else self.guard("clone-split", "ontap-clone", CLONE))  # fmt: skip
        if not self.dry:
            self.wait_split(self.swaps()[oclone])
            for e in self.manifest.created():
                if e["name"] == CLONE:
                    self.manifest.record_delete(e["entry_id"])
        self.step("flexclone-delete", ops.ontap_delete_volume(oclone)[0], route="rest-patch",
                  guard=None if self.dry else self.guard("clone-delete", "ontap-clone", CLONE))  # fmt: skip

        # ---- (d) SnapMirror inside the Measurement_SVM ------------------------------------------
        entry = None if self.dry else self.manifest.plan("ontap-volume", DST, vserver=SVM)
        dst_body = {"name": DST, "svm": {"name": SVM}, "size": 4 * GIB, "type": "dp", "aggregates": [{"name": "aggr1"}],
                    "comment": f"p5m MeasurementId={MID} Teardown=required"}  # fmt: skip
        guards.check_name_prefix(DST)
        self.step("snapmirror-dst-volume-create", ops._rest("POST", "/api/storage/volumes", body=dst_body), route="rest-patch")  # noqa: SLF001
        if not self.dry:
            rec = self.get("/storage/volumes", {"name": DST, "svm.name": SVM, "fields": "uuid,name,type"})["records"]
            if rec:
                self.manifest.confirm(entry, uuid=rec[0]["uuid"], readback=lambda: {"name": DST, "uuid": rec[0]["uuid"]})
                self.bind(_s(DST, "ontap-uuid-of"), rec[0]["uuid"])
            else:
                self.manifest.abandon(entry)
        entry = None if self.dry else self.manifest.plan("snapmirror", "p5m_rel1", vserver=SVM, source=VOL, destination=DST)
        self.step("snapmirror-create", ops.snapmirror_create(SVM, VOL, SVM, DST)[0], route="rest-patch")
        if not self.dry:
            rec = self.get("/snapmirror/relationships", {"destination.path": f"{SVM}:{DST}", "fields": "uuid,state"})["records"]
            if rec:
                self.manifest.confirm(entry, uuid=rec[0]["uuid"], readback=lambda: {"name": "p5m_rel1", "uuid": rec[0]["uuid"]})
                self.bind(rel, rec[0]["uuid"])
            else:
                self.manifest.abandon(entry)

        def sm(op_name: str) -> Callable[[], None] | None:
            return None if self.dry else self.snapmirror_guard(op_name)

        self.step("snapmirror-initialize", ops._rest("PATCH", f"/api/snapmirror/relationships/{rel}", body={"state": "snapmirrored"}), route="rest-patch", guard=sm("snapmirror-resync"))  # noqa: SLF001
        if not self.dry:
            self.wait_relationship(self.swaps()[rel], "snapmirrored")
        self.snapmirror_tail()

    def snapmirror_tail(self) -> None:
        """SnapMirror update to release, then the last unmount. Also run alone to resume after a dropped forward."""
        rel = _s("p5m_rel1")

        def sm(op_name: str) -> Callable[[], None] | None:
            return None if self.dry else self.snapmirror_guard(op_name)

        self.step("snapmirror-update", ops.snapmirror_transfer(rel)[0], route="rest-patch")
        if not self.dry:
            time.sleep(20)
        self.step("snapmirror-quiesce", ops._rest("PATCH", f"/api/snapmirror/relationships/{rel}", body={"state": "paused"}), route="rest-patch", guard=sm("snapmirror-break"))  # noqa: SLF001
        if not self.dry:
            self.wait_relationship(self.swaps()[rel], "paused")
        self.step("snapmirror-break", ops.snapmirror_break(rel)[0], route="rest-patch", guard=sm("snapmirror-break"))
        if not self.dry:
            self.wait_relationship(self.swaps()[rel], "broken_off")
        self.step("snapmirror-resync", ops.snapmirror_resync(rel)[0], route="rest-patch", guard=sm("snapmirror-resync"))
        if not self.dry:
            self.wait_relationship(self.swaps()[rel], "snapmirrored")
        self.step("snapmirror-delete-destination", ops.snapmirror_delete(rel, destination_only=True)[0], route="rest-patch", guard=sm("snapmirror-delete"))
        self.step("snapmirror-release-source-rest", ops.snapmirror_delete(rel, destination_only=False)[0], route="rest-patch", guard=sm("snapmirror-release"))
        release = ops._rest("DELETE", "/api/private/cli/snapmirror/release", query={"source-path": f"{SVM}:{VOL}", "destination-path": f"{SVM}:{DST}"})  # noqa: SLF001
        self.step("snapmirror-release-source-cli", release, route="cli-passthrough", guard=sm("snapmirror-release"))
        self.ssm("client-final-umount", ["cd /", "umount /mnt/p5m && echo unmounted"])

    def snapmirror_guard(self, op_name: str) -> Callable[[], None]:
        def run() -> None:
            guards.check_snapmirror_op(
                op_name, self.entry_ref("fsx-volume", VOL), self.entry_ref("ontap-volume", DST), self.manifest.created()
            )

        return run

    # -- waits ------------------------------------------------------------------------------
    def wait_stack(self) -> None:
        cf = self.sess.client("cloudformation")
        for _ in range(90):
            st = read_with_backoff(lambda: cf.describe_stacks(StackName=self.STACK), "CloudFormation describe-stacks")["Stacks"][0]
            if st["StackStatus"] == "CREATE_COMPLETE":
                self.state["stack_id"] = st["StackId"]
                outputs = {o["OutputKey"]: o["OutputValue"] for o in st.get("Outputs", [])}
                self.bind(_s("instance-id", "id"), outputs["InstanceId"])
                ec2 = self.sess.client("ec2")
                ip = ec2.describe_instances(InstanceIds=[outputs["InstanceId"]])["Reservations"][0]["Instances"][0]["PrivateIpAddress"]
                self.bind(_s("client-ip", "ip"), ip)
                self.state["client_ip"] = ip
                self.save_state()
                break
            if st["StackStatus"].endswith(("FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_IN_PROGRESS")):
                raise SystemExit(f"stack ended in {st['StackStatus']}")
            time.sleep(10)
        ssm = self.sess.client("ssm")
        for _ in range(60):
            info = ssm.describe_instance_information(Filters=[{"Key": "InstanceIds", "Values": [outputs["InstanceId"]]}])["InstanceInformationList"]
            if info and info[0]["PingStatus"] == "Online":
                return
            time.sleep(10)
        raise SystemExit("the client did not come online in Session Manager")

    def wait_volume(self, volume_id: str) -> dict[str, Any]:
        fsx = self.sess.client("fsx")
        for _ in range(120):
            vol = read_with_backoff(lambda: fsx.describe_volumes(VolumeIds=[volume_id]), "FSx describe-volumes")["Volumes"][0]
            if vol["Lifecycle"] in guards.TERMINAL_STATES:
                if vol["Lifecycle"] != "CREATED":
                    raise SystemExit(f"volume ended in {vol['Lifecycle']}")
                return vol
            time.sleep(10)
        raise SystemExit("volume did not reach CREATED")

    def wait_split(self, uuid: str) -> None:
        for _ in range(120):
            rec = self.get(f"/storage/volumes/{uuid}", {"fields": "clone.is_flexclone,clone.split_complete_percent,clone.split_initiated"})
            clone = rec.get("clone", {})
            if not clone.get("is_flexclone") or clone.get("split_complete_percent") == 100:
                return
            time.sleep(5)

    def wait_relationship(self, uuid: str, want: str) -> None:
        for _ in range(90):
            rec = self.get(f"/snapmirror/relationships/{uuid}", {"fields": "state,transfer.state,healthy"})
            if rec.get("state") == want and rec.get("transfer", {}).get("state") in (None, "success", "aborted", "failed"):
                return
            time.sleep(5)

    def guard_load(self) -> None:
        load = self.check_load()
        self.state["load_before"] = load
        self.save_state()

    # -- teardown backend -----------------------------------------------------------------------
    def backend(self) -> Any:
        probe = self

        class B:
            def recovery_queue(self, vserver: str) -> list[dict[str, Any]]:
                for _ in range(20):
                    q = [e for e in probe.queue() if e["vserver"] == vserver and str(e["name"]).startswith("p5m_")]
                    if q:
                        return probe.queue()
                    time.sleep(15)
                return probe.queue()

            def exists(self, entry: dict[str, Any]) -> bool:
                return probe.exists(entry)

        return B()

    def exists(self, entry: dict[str, Any]) -> bool:
        kind, name = entry["kind"], entry["name"]
        if kind == "stack":
            try:
                st = self.sess.client("cloudformation").describe_stacks(StackName=self.state["stack_id"])["Stacks"][0]
                return st["StackStatus"] != "DELETE_COMPLETE"
            except Exception as exc:  # noqa: BLE001
                if "does not exist" in str(exc):
                    return False
                raise
        if kind == "fsx-backup":
            fsx = self.sess.client("fsx")
            try:
                found = read_with_backoff(lambda: fsx.describe_backups(BackupIds=[entry["uuid"]]), "FSx describe-backups")["Backups"]
            except fsx.exceptions.BackupNotFound:
                return False
            return any(b["Lifecycle"] != "DELETED" for b in found)
        if kind == "fsx-volume":
            try:
                vols = read_with_backoff(lambda: self.sess.client("fsx").describe_volumes(VolumeIds=[entry["uuid"]]), "FSx describe-volumes")["Volumes"]
            except self.sess.client("fsx").exceptions.VolumeNotFound:
                return False
            return any(v.get("Lifecycle") != "DELETED" for v in vols)
        if kind in {"ontap-volume", "ontap-clone"}:
            return bool(self.get("/storage/volumes", {"name": name, "svm.name": SVM, "fields": "uuid"}).get("records")) or any(
                q["name"] and str(q["name"]).startswith(name + "_") for q in self.queue()
            )
        if kind == "export-policy":
            return bool(self.get("/protocols/nfs/export-policies", {"name": name, "svm.name": SVM}).get("records"))
        if kind == "snapmirror":
            return bool(self.get("/snapmirror/relationships", {"destination.path": f"{SVM}:{DST}"}).get("records"))
        raise RuntimeError(f"no existence check for {kind}")


    def find_planned(self, entry: dict[str, Any]) -> dict[str, Any] | None:
        """Look a ``planned`` entry up by name: ``{"uuid": ...}`` if its resource exists, else None (the entry is abandoned).

        Only FSx volumes are resolved here (the one kind that was left planned by a refused create call); any other kind
        raises, so an unresolved planned entry is never abandoned without a look.
        """
        if entry["kind"] != "fsx-volume":
            raise RuntimeError(f"no name lookup for a planned {entry['kind']} entry {entry['name']!r}")
        fsx = self.sess.client("fsx")
        vols = read_with_backoff(lambda: fsx.describe_volumes(Filters=[{"Name": "file-system-id", "Values": [self.fs_id]}]), "FSx describe-volumes")["Volumes"]
        hits = [v for v in vols if v.get("Name") == entry["name"] and v.get("Lifecycle") != "DELETED"]
        return {"uuid": hits[0]["VolumeId"]} if hits else None
    def plan_ops(self) -> list[dict[str, Any]]:
        """The plan without labels, in order."""
        return [{k: v for k, v in x.items() if k != "label"} for x in self.plan]

    def make_records(self) -> list[Path]:
        """One Run_Record per ONTAP operation result (variant capability-probe)."""
        env_src = self.baseline
        fs = env_src["file_system"]
        written: list[Path] = []
        for n, r in enumerate(x for x in self.results if x.get("label") and x.get("started_at")):
            ok = r.get("outcome") == "ok" and r.get("client_ok", True)
            rec = {
                "schema_version": "1", "measurement_id": MID, "run_id": f"{MID}-probe-{n + 1:02d}-{r['label'].lower()[:40]}",
                "measurement": "M1", "variant": "capability-probe", "purpose": "capability-probe",
                "started_at": r["started_at"],
                # timestamps have 1-second resolution; keep ended_at no earlier than started_at + the measured duration
                "ended_at": iso_utc(max(parse_utc(r["ended_at"]), parse_utc(r["started_at"]) + timedelta(seconds=math.ceil(r["duration_seconds"])))),
                "environment": {
                    "ontap_version": env_src["ontap"]["version"], "region": REGION, "fs_generation": fs["generation"],
                    "fs_deployment": fs["deployment_type"], "throughput_capacity_mbps": fs["throughput_capacity_mbps"],
                    "ssd_capacity_gib": fs["ssd_capacity_gib"], "ssd_used_gib_before": env_src["ssd_usage"]["storage_used_ssd_gib_approx"],
                    "recovery_queue_used_gib_before": 0, "client_instance_type": "c7gn.large", "client_baseline_gbps": 6.25,
                    "data_shape": {"profile": "large-file", "file_size_mib": 1024, "file_count": 1, "incompressible": True},
                    "storage_efficiency": {"compression": False, "dedupe": False},
                    "test_volume": {"snapshot_policy": "none", "autosize": False, "tiering_policy": "none"},
                    "background_load": {"file_server_disk_throughput_utilization_max_pct": self.state.get("load_before", {}).get("disk_max", 0),
                                        "network_throughput_utilization_max_pct": self.state.get("load_before", {}).get("network_max", 0)},
                    "clock_offsets_ms": {}, "script_git_sha": self.state.get("git_sha", "unknown"),
                    "aws_cli_version": self.state.get("aws_cli", "unknown"), "boto3_version": boto3.__version__,
                },
                "config": {"route": r.get("route") or "rest-patch", "operation": r["label"], "plan_id": self.state.get("plan_id", "0" * 64)},
                "timings": {"operation_seconds": r["duration_seconds"]},
                "result": "ok" if ok else "error",
                "error": None if ok else {"code": str(r.get("ontap_code") or r.get("outcome")), "source": "ontap" if r.get("http_status") else "aws",
                                          "message": (r.get("message") or r.get("ssm_status") or r.get("stderr") or "")[:300]},
                "checks": [{"name": "call_accepted_and_job_success", "ok": True}] if ok else [],
                "resources": [], "estimated_cost_usd": 0.0,
                "caveats": ["capability probe, 1 run; not a timing sample", f"http_status={r.get('http_status')}", f"outcome={r.get('outcome')}"],
                "variance": {"group": "m1-capability-probe", "n": 1},
            }
            written.append(write_run_record(self.raw, self.base / "index.jsonl", rec))
        return written

    def teardown_all(self) -> teardown.TeardownReport:
        fsx = self.sess.client("fsx")

        def execute(step: dict[str, Any]) -> Any:
            op_obj = ops.Op(kind=step["kind"], method=step.get("method"), path=step.get("path"), query=step.get("query"),
                            body=step.get("body"), argv=tuple(step["argv"]) if "argv" in step else None, command=step.get("command"),
                            target=step.get("target"))  # fmt: skip
            try:
                out = ops.execute(op_obj.as_plan(), aws_runner=self.aws_runner, ontap=self.client, ontap_gate=getattr(self, "gate_client", None))
            except ontap_mod.OntapError as exc:
                # The purge job record can be gone before the first poll (observed: 404 on /api/cluster/jobs/<id>).
                # The queue read after the purge (verify_queue_clean) is the evidence, so only this case is tolerated.
                if exc.status_code == 404 and step.get("method") == "DELETE" and re.match(r"/api/(svm|cluster)/peers/", str(step.get("path"))):
                    # the first delete of a peer removes the record on both clusters; the second finds nothing (read back by ``verify``)
                    self.results.append({"label": "teardown-peer-already-gone", "op": ops.render(step), "ended_at": iso_utc(utc_now())})
                    self.save_results()
                    out = {}
                elif exc.status_code == 404 and "/cluster/jobs/" in exc.target and "recovery-queue/purge" in str(step.get("path")):
                    self.results.append({"label": "teardown-purge-job-record-gone", "op": ops.render(step), "ended_at": iso_utc(utc_now())})
                    self.save_results()
                    out = {}
                else:
                    raise
            if step["kind"] == "ontap-rest" and "recovery-queue/purge" in str(step.get("path")):
                target = step["body"]["volume"]
                for _ in range(30):  # the purge is a job; the entry leaves the queue after about 20 s
                    if not any(q["name"] == target for q in self.queue()):
                        break
                    time.sleep(5)
            if step["kind"] == "aws-cli" and step["argv"][1:3] == ["fsx", "delete-volume"]:
                vid = step["argv"][step["argv"].index("--volume-id") + 1]
                for _ in range(90):
                    try:
                        vols = read_with_backoff(lambda: fsx.describe_volumes(VolumeIds=[vid]), "FSx describe-volumes")["Volumes"]
                    except fsx.exceptions.VolumeNotFound:
                        return out
                    if not vols or vols[0]["Lifecycle"] == "DELETED":
                        return out
                    time.sleep(10)
            self.results.append({"label": "teardown", "op": ops.render(step), "ended_at": iso_utc(utc_now())})
            self.save_results()
            return out

        return teardown.run_teardown(self.manifest, self.backend(), execute, now=lambda: datetime.now(UTC))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("command", choices=["dry-run", "run", "tail", "inspect", "export", "teardown", "verify", "records"])
    p.add_argument("--plan-id")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    pr = Probe(dry=args.command == "dry-run", plan_id=args.plan_id)
    try:
        if args.command == "inspect":
            pr.open_session()
            print(json.dumps({"volumes": pr.svm_volumes(), "queue": pr.queue(), "load": pr.check_load()}, default=str))
        elif args.command in {"dry-run", "run"}:
            pr.dry = True
            if args.command == "dry-run":
                pr.state["ami"] = pr.sess.client("ssm").get_parameter(Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64")["Parameter"]["Value"]
                svm = pr.sess.client("fsx").describe_storage_virtual_machines(StorageVirtualMachineIds=[pr.baseline["fsxsvm03_users"]["svm_id"]])["StorageVirtualMachines"][0]
                pr.state["nfs_dns"] = svm["Endpoints"]["Nfs"]["DNSName"]
                pr.save_state()
            pr.sequence()
            pid = guards.plan_id(pr.plan_ops())
            text = "\n".join(f"{i + 1:02d} {x['label']}: {ops.render({k: v for k, v in x.items() if k != 'label'})}" for i, x in enumerate(pr.plan))
            if args.command == "dry-run":
                pr.state["plan_id"] = pid
                pr.save_state()
                (pr.base / "dryrun-task4.txt").write_text(text + f"\nplan_id={pid}\nsteps={len(pr.plan)}\n")
                print(text)
                print(f"plan_id={pid} steps={len(pr.plan)}")
                return 0
            if pid != args.plan_id:
                print(f"plan differs from the dry-run: {pid} != {args.plan_id}", file=sys.stderr)
                return 2
            pr.gate.start(pr.gate.register_dry_run(pr.plan_ops()))
            pr.dry = False
            pr.open_session()
            pr.state["queue_before"] = pr.queue()
            pr.state["volumes_before"] = pr.svm_volumes()
            pr.state["backups_before"] = len(pr.sess.client("fsx").describe_backups(Filters=[{"Name": "file-system-id", "Values": [pr.fs_id]}])["Backups"])
            pr.save_state()
            pr.sequence()
            pr.gate.finish()
            pr.state["backups_after"] = len(pr.sess.client("fsx").describe_backups(Filters=[{"Name": "file-system-id", "Values": [pr.fs_id]}])["Backups"])
            pr.save_state()
        elif args.command == "tail":
            # Resume after the first run stopped when its port forward dropped (state is in state.json and the manifest).
            pr.dry = True
            pr.snapmirror_tail()
            pid = guards.plan_id(pr.plan_ops())
            print(f"tail plan_id={pid} steps={len(pr.plan)}")
            for x in pr.plan:
                print(" ", x["label"], ops.render({k: v for k, v in x.items() if k != "label"})[:200])
            if pid != args.plan_id:
                return 0 if not args.plan_id else 2
            pr.gate.start(pr.gate.register_dry_run(pr.plan_ops()))
            pr.dry = False
            pr.open_session()
            rel_uuid = pr.swaps()[_s("p5m_rel1")]
            pr.wait_relationship(rel_uuid, "snapmirrored")
            pr.snapmirror_tail()
            pr.gate.finish()
            pr.state["backups_after"] = len(pr.sess.client("fsx").describe_backups(Filters=[{"Name": "file-system-id", "Values": [pr.fs_id]}])["Backups"])
            pr.save_state()
        elif args.command == "export":
            pr.open_session()
            art = {"queue": pr.queue(), "volumes": pr.svm_volumes(), "snapmirror": pr.get("/snapmirror/relationships", {"fields": "uuid,state"}),
                   "comment_probe_snapshots": pr.get(f"/storage/volumes/{pr.swaps().get(_s(VOL, 'ontap-uuid-of'))}/snapshots", {"fields": "name,comment"})}  # fmt: skip
            (pr.base / "export-ontap-state.json").write_text(json.dumps(art, indent=1, default=str))
            written = pr.make_records()
            pr.manifest.record_export([str(pr.base / "export-ontap-state.json"), str(pr.base / "results.json"), *map(str, written)])
            print(f"exported {len(written)} records")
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
        elif args.command == "records":
            print(len(pr.make_records()))
    finally:
        pr.close_session()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
