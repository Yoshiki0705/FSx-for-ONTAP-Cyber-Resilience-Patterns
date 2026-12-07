"""Restore from the logically air-gapped vault of gate (c): time per data size, content check, delete (Requirement 18 (c); P2-A-06).

The gate copied a backup of 1, 10, 50 and 120 GiB four times each into ``p5-gate-20261121-lag-vault``. The vault owner restores each
recovery point directly (AWS Backup documents a restore from the owning account) as a new volume ``p5m_lag_<size>_r<n>`` in SVM
``fsxsvm03`` of the verification file system, then:

* times the restore job (``CreationDate`` -> ``CompletionDate`` on AWS's clock, and the operator's wall time on one clock),
* mounts the volume read-only on the gate client and checks it: every round gets a structure check (file count and sizes);
  round 4, whose manifest the gate client still holds (each gate round regenerated random data over the last), gets a full
  SHA-256 check against that manifest,
* deletes the volume through the FSx API (``SkipFinalBackup=true``), only the one this restore created (by its ID).

Points are taken in order of their ``DeleteAt``; a point closer than ``MIN_MARGIN_SECONDS`` to it is refused. One restore at a time.
State: ``lag-restore-state.json`` next to the records; a restart resumes the job it started (by its ID, or by the idempotency token).
Run on the maintainer's terminal: ``python -m benchmarks.recovery.gate_lag_restore run --keys s01-r1,s10-r1``.
"""
from __future__ import annotations

import argparse
import json
import os
import logging
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from benchmarks.recovery.common import baseline_value, private_dir

logger = logging.getLogger("p5-lag-restore")
REGION = "ap-northeast-1"
VAULT = "p5-gate-20261121-lag-vault"
MID = "p5-gate-20261121"
SVM_NAME = "fsxsvm03"
FILE_SYSTEM_ID = os.environ.get("P5_FS_ID", "<verification-fs-id>")  # the verification file system; main() reads the baseline when unset
GATE_CLIENT_STACK = "p5-gate-20261121-client"
ROLE_NAME_PREFIX = "p5-gate-20261121-base-BackupRole-"
PY, TOOL = "python3.11", "/root/p5m_gate_client.py"  # the gate client's dataset tool (benchmarks/recovery/gate_lag.py)
SIZES_GIB = {"s01": 1, "s10": 10, "s50": 50, "s120": 120}
MIN_MARGIN_SECONDS = 1800
POLL_SECONDS = 20
JOB_LIMIT_SECONDS = 6 * 3600
FILE_BYTES = 1024**3


class Refused(RuntimeError):
    """A precondition does not hold; nothing was sent."""


def utc_now() -> datetime:
    return datetime.now(UTC)


def iso(t: datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_time(v: Any) -> datetime:
    """An AWS CLI time (ISO text with offset, or epoch seconds) as aware UTC."""
    if isinstance(v, (int, float)):
        return datetime.fromtimestamp(float(v), tz=UTC)
    return datetime.fromisoformat(str(v).replace("Z", "+00:00")).astimezone(UTC)


def base_dir() -> Path:
    return private_dir() / "measurements" / "phase5" / MID


def volume_name(group: str, rnd: int) -> str:
    if group not in SIZES_GIB or not 1 <= rnd <= 4:
        raise ValueError(f"unknown point {group} r{rnd}")
    return f"p5m_lag_{group}_r{rnd}"


def restore_metadata(group: str, rnd: int, svm_id: str, source: dict[str, Any]) -> dict[str, str]:
    """``start-restore-job --metadata`` for an FSx for ONTAP volume (AWS Backup: Name and OntapConfiguration).

    The size, efficiency and tiering are the source volume's (from ``get-recovery-point-restore-metadata``); the SVM and junction path
    are the verification file system's.
    """
    if not svm_id.startswith("svm-"):
        raise ValueError(f"{svm_id!r} is not an SVM id")
    src = json.loads(source["OntapConfiguration"]) if isinstance(source.get("OntapConfiguration"), str) else dict(source.get("OntapConfiguration") or {})
    name = volume_name(group, rnd)
    cfg = {
        "JunctionPath": f"/{name}",
        "SizeInMegabytes": int(src["SizeInMegabytes"]),
        "StorageEfficiencyEnabled": bool(src.get("StorageEfficiencyEnabled", False)),
        "StorageVirtualMachineId": svm_id,
        "TieringPolicy": src.get("TieringPolicy") or {"Name": "NONE"},
    }
    return {"Name": name, "OntapConfiguration": json.dumps(cfg, sort_keys=True)}


def order_points(points: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Points of the vault with their group and round: rounds are numbered by creation time within a group, the list is in DeleteAt order."""
    by_group: dict[str, list[dict[str, Any]]] = {}
    for p in points:
        by_group.setdefault(p["group"], []).append(p)
    out = []
    for group, items in by_group.items():
        for n, p in enumerate(sorted(items, key=lambda x: parse_time(x["created"])), start=1):
            out.append({**p, "round": n, "key": f"{group}-r{n}"})
    return sorted(out, key=lambda x: parse_time(x["delete_at"]))


def check_margin(point: dict[str, Any], now: datetime, estimate_seconds: float) -> None:
    left = (parse_time(point["delete_at"]) - now).total_seconds()
    if left < estimate_seconds + MIN_MARGIN_SECONDS:
        raise Refused(f"{point['key']}: {left:.0f} s left before the point expires; the restore and check need about {estimate_seconds:.0f} s plus {MIN_MARGIN_SECONDS} s")


def estimate_seconds(group: str) -> float:
    """A conservative guess before the first restore of a size is measured (V7: 1 GiB in 1,362 s through a RAM share)."""
    return 1800 + SIZES_GIB[group] * 90


def structure_ok(listing: str, group: str) -> dict[str, Any]:
    """``find -printf '%s %p'`` output: the files are the gate's ``d*/f*.bin`` of 1 GiB each, as many as the size in GiB."""
    rows = [line.split(" ", 1) for line in listing.splitlines() if line.strip() and line.strip().endswith(".bin")]
    sizes = [int(r[0]) for r in rows]
    want = SIZES_GIB[group]
    return {"files": len(sizes), "expected_files": want, "all_1_gib": all(s == FILE_BYTES for s in sizes), "ok": len(sizes) == want and all(s == FILE_BYTES for s in sizes)}


def job_seconds(job: dict[str, Any]) -> float | None:
    if not job.get("CompletionDate") or not job.get("CreationDate"):
        return None
    return round((parse_time(job["CompletionDate"]) - parse_time(job["CreationDate"])).total_seconds(), 1)


# ---------------------------------------------------------------------------
# AWS and the client (CLI subprocesses: boto3's SSO refresh stopped long Mac runs before)
# ---------------------------------------------------------------------------
def aws(argv: list[str], *, check: bool = True) -> Any:
    proc = subprocess.run(["aws", *argv, "--region", REGION, "--output", "json"], stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)  # noqa: S603, S607
    if proc.returncode != 0:
        if check:
            raise RuntimeError(f"aws {' '.join(argv[:2])} rc={proc.returncode}: {proc.stderr.strip()[-400:]}")
        return None
    return json.loads(proc.stdout) if proc.stdout.strip() else {}


def gate_client_id() -> str:
    res = aws(["cloudformation", "describe-stack-resources", "--stack-name", GATE_CLIENT_STACK])
    ids = [r["PhysicalResourceId"] for r in res["StackResources"] if r["ResourceType"] == "AWS::EC2::Instance"]
    if len(ids) != 1:
        raise Refused(f"{GATE_CLIENT_STACK} has {len(ids)} instances")
    return ids[0]


def ssm(instance: str, commands: list[str], timeout_s: int) -> dict[str, Any]:
    params = json.dumps({"commands": ["set -e", *commands], "executionTimeout": [str(timeout_s)]})
    cmd = aws(["ssm", "send-command", "--instance-ids", instance, "--document-name", "AWS-RunShellScript", "--parameters", params, "--comment", "p5m lag restore check"])
    cid = cmd["Command"]["CommandId"]
    deadline = time.monotonic() + timeout_s + 120
    while time.monotonic() < deadline:
        time.sleep(5)
        inv = aws(["ssm", "get-command-invocation", "--command-id", cid, "--instance-id", instance], check=False)
        if inv and inv.get("Status") in {"Success", "Failed", "Cancelled", "TimedOut"}:
            return {"status": inv["Status"], "stdout": inv.get("StandardOutputContent", "")[-20000:], "stderr": inv.get("StandardErrorContent", "")[-2000:]}
    return {"status": "Unknown", "stdout": "", "stderr": "no final status"}


def role_arn() -> str:
    roles = aws(["iam", "list-roles", "--query", f"Roles[?starts_with(RoleName, '{ROLE_NAME_PREFIX}')].Arn"])
    if len(roles) != 1:
        raise Refused(f"{len(roles)} roles start with {ROLE_NAME_PREFIX}")
    return str(roles[0])


def svm_info() -> tuple[str, str]:
    svms = aws(["fsx", "describe-storage-virtual-machines", "--filters", f"Name=file-system-id,Values={FILE_SYSTEM_ID}"])["StorageVirtualMachines"]
    mine = [s for s in svms if s["Name"] == SVM_NAME]
    if len(mine) != 1:
        raise Refused(f"{SVM_NAME} not found once on the verification file system")
    return str(mine[0]["StorageVirtualMachineId"]), str(mine[0]["Endpoints"]["Nfs"]["DNSName"])


def vault_points() -> list[dict[str, Any]]:
    rps = aws(["backup", "list-recovery-points-by-backup-vault", "--backup-vault-name", VAULT])["RecoveryPoints"]
    out = []
    for rp in rps:
        md = aws(["backup", "get-recovery-point-restore-metadata", "--backup-vault-name", VAULT, "--recovery-point-arn", rp["RecoveryPointArn"]])["RestoreMetadata"]
        group = str(md.get("Name", "")).replace("p5m_gate_", "")
        if group not in SIZES_GIB:
            continue
        out.append({"group": group, "arn": rp["RecoveryPointArn"], "status": rp.get("Status"), "created": rp["CreationDate"],
                    "delete_at": rp["CalculatedLifecycle"]["DeleteAt"], "source_metadata": md})  # fmt: skip
    return order_points(out)


# ---------------------------------------------------------------------------
# One restore
# ---------------------------------------------------------------------------
def purge_queue(script: str, name: str) -> dict[str, Any]:
    """Run the maintainer's purge script for one recovery-queue entry of ``name`` (``<script> <volume-name>``; it prints a JSON line).

    A volume deleted through the FSx API stays in ONTAP's recovery queue for 12 hours and keeps its SSD; the first batch did not purge,
    so the queue filled the SSD tier and three restores failed (2026-11-28). The script runs on the maintainer's terminal (it needs the
    management endpoint), so it is a parameter, not part of this module."""
    proc = subprocess.run([script, name], stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False, timeout=600)  # noqa: S603
    last = [ln for ln in proc.stdout.splitlines() if ln.startswith("{")]
    out = json.loads(last[-1]) if last else {}
    return {"rc": proc.returncode, **out}


class Run:
    purge_script: str = ""
    attempt: int = 1

    def __init__(self) -> None:
        self.base = base_dir()
        self.raw = self.base / "raw"
        self.state_path = self.base / "lag-restore-state.json"
        self.state: dict[str, Any] = json.loads(self.state_path.read_text()) if self.state_path.exists() else {"points": {}}

    def save(self) -> None:
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, indent=1, sort_keys=True, default=str))
        tmp.replace(self.state_path)

    def record_path(self, key: str) -> Path:
        return self.raw / f"lag-restore-{key}.json"

    def one(self, point: dict[str, Any], svm_id: str, nfs_dns: str, role: str, client: str) -> None:
        key, group, rnd = point["key"], point["group"], point["round"]
        if self.record_path(key).exists():
            logger.info("%s already recorded", key)
            return
        st = self.state["points"].setdefault(key, {})
        if point["status"] != "COMPLETED":
            raise Refused(f"{key}: recovery point status {point['status']}")
        name = volume_name(group, rnd)
        if not st.get("job_id"):
            check_margin(point, utc_now(), estimate_seconds(group))
            md = restore_metadata(group, rnd, svm_id, point["source_metadata"])
            st.update(t0=iso(utc_now()), name=name, rp_arn=point["arn"], metadata=md)
            self.save()
            started = aws(["backup", "start-restore-job", "--recovery-point-arn", point["arn"], "--iam-role-arn", role, "--resource-type", "FSx",
                           "--idempotency-token", f"{MID}-{key}" + (f"-a{self.attempt}" if self.attempt > 1 else ""), "--metadata", json.dumps(md)])  # fmt: skip
            st["job_id"] = started["RestoreJobId"]
            st["attempt"] = self.attempt
            st["t_started"] = iso(utc_now())
            self.save()
            logger.info("%s restore job %s started", key, st["job_id"])
        job = self.wait_job(st)
        if job["Status"] != "COMPLETED":
            self.write_record(point, st, job, None, error={"stage": "restore", "status": job["Status"], "message": job.get("StatusMessage")})
            return
        vol_id = str(job["CreatedResourceArn"]).rsplit("/", 1)[-1]
        vol = aws(["fsx", "describe-volumes", "--volume-ids", vol_id])["Volumes"][0]
        if vol["Name"] != name or not vol_id.startswith("fsvol-"):
            raise Refused(f"{key}: the restored volume is {vol['Name']} ({vol_id}), not {name}")
        st.update(volume_id=vol_id, volume_lifecycle_at_job_end=vol["Lifecycle"])
        self.save()
        if not st.get("check"):
            st["check"] = self.check(client, nfs_dns, name, group, rnd)
            self.save()
        if not st.get("deleted_at"):
            aws(["fsx", "delete-volume", "--volume-id", vol_id, "--ontap-configuration", "SkipFinalBackup=true"])
            st["deleted_at"] = iso(utc_now())
            self.save()
        st["gone_at"] = self.wait_gone(vol_id)
        self.save()
        if self.purge_script and not st.get("purge"):
            st["purge"] = purge_queue(self.purge_script, name)
            self.save()
        self.write_record(point, st, job, st["check"])

    def wait_job(self, st: dict[str, Any]) -> dict[str, Any]:
        deadline = time.monotonic() + JOB_LIMIT_SECONDS
        while True:
            job = aws(["backup", "describe-restore-job", "--restore-job-id", st["job_id"]])
            if job["Status"] in {"COMPLETED", "FAILED", "ABORTED"}:
                st["t_job_seen_done"] = st.get("t_job_seen_done") or iso(utc_now())
                st["job"] = job
                self.save()
                return job
            if time.monotonic() > deadline:
                raise RuntimeError(f"restore job {st['job_id']} not done after {JOB_LIMIT_SECONDS} s")
            time.sleep(POLL_SECONDS)

    def wait_gone(self, vol_id: str) -> str | None:
        for _ in range(90):
            out = aws(["fsx", "describe-volumes", "--volume-ids", vol_id], check=False)
            if out is None or not out.get("Volumes"):
                return iso(utc_now())
            time.sleep(POLL_SECONDS)
        return None

    def check(self, client: str, nfs_dns: str, name: str, group: str, rnd: int) -> dict[str, Any]:
        mnt = f"/mnt/{name}"
        manifest = f"/root/p5m_gate_{group}.manifest.json"
        cmds = [f"mkdir -p {mnt}", f"mountpoint -q {mnt} || mount -t nfs -o nfsvers=4.1,ro {nfs_dns}:/{name} {mnt}",
                f"echo LISTING; find {mnt}/ds -type f -printf '%s %P\\n'; echo END"]  # fmt: skip
        full = rnd == 4
        if full:  # the gate client's manifest is round 4's
            cmds.append(f"echo FULL; {PY} {TOOL} full_check {mnt}/ds {manifest} || true")
        cmds += ["cd /", f"umount {mnt}", f"rmdir {mnt}"]
        t0 = utc_now()
        res = ssm(client, cmds, timeout_s=max(1800, SIZES_GIB[group] * 60))
        t1 = utc_now()
        out = res["stdout"]
        listing = out.split("LISTING", 1)[-1].split("END", 1)[0] if "LISTING" in out else ""
        structure = structure_ok(listing, group)
        full_result = None
        if full and "FULL" in out:
            tail = [line for line in out.split("FULL", 1)[-1].splitlines() if line.strip().startswith("{")]
            full_result = json.loads(tail[-1]) if tail else None
        return {"ssm_status": res["status"], "structure": structure, "full_check": full_result, "full_check_applicable": full,
                "started_at": iso(t0), "ended_at": iso(t1), "seconds": round((t1 - t0).total_seconds(), 1), "stderr": res["stderr"][-500:]}  # fmt: skip

    def write_record(self, point: dict[str, Any], st: dict[str, Any], job: dict[str, Any], check: dict[str, Any] | None, error: dict[str, Any] | None = None) -> None:
        ok = error is None and check is not None and check["structure"]["ok"] and (not check["full_check_applicable"] or bool((check["full_check"] or {}).get("ok")))
        rec = {
            "schema": "p5-gate-lag-restore/1", "mid": MID, "run": point["key"], "group": point["group"], "round": point["round"], "data_gib": SIZES_GIB[point["group"]],
            "result": "ok" if ok else "error", "error": error,
            "recovery_point": {"created": point["created"], "delete_at": point["delete_at"], "arn_suffix": point["arn"][-12:]},
            "restore": {"job": job, "job_seconds": job_seconds(job), "operator_t0": st.get("t0"), "operator_started": st.get("t_started"),
                        "operator_seen_done": st.get("t_job_seen_done"),
                        "operator_seconds": round((parse_time(st["t_job_seen_done"]) - parse_time(st["t0"])).total_seconds(), 1) if st.get("t_job_seen_done") else None,
                        "metadata": st.get("metadata")},
            "target": {"file_system": "verification (first generation, SINGLE_AZ_1, 128 MBps, AWS managed key)", "svm": SVM_NAME, "volume_lifecycle_at_job_end": st.get("volume_lifecycle_at_job_end")},
            "check": check, "deleted_at": st.get("deleted_at"), "gone_at": st.get("gone_at"), "recovery_queue_purge": st.get("purge"), "attempt": st.get("attempt", 1),
            "caveats": [
                "job_seconds is AWS Backup's CreationDate to CompletionDate; operator_seconds is the maintainer's clock from before the call to the poll that saw the end (20 s poll)",
                "rounds 1 to 3 are checked for file count and size only: each gate round regenerated random data and only round 4's manifest is kept",
                "one restore at a time; other sessions' load on the verification file system is not controlled",
                "sample run on one file system; the restore target is the verification file system, not the gate file system the backup came from",
            ],
        }  # fmt: skip
        self.raw.mkdir(parents=True, exist_ok=True)
        path = self.record_path(point["key"])
        if path.exists():
            raise RuntimeError(f"{path.name} exists; records are never overwritten")
        path.write_text(json.dumps(rec, indent=1, sort_keys=True, default=str) + "\n")
        logger.info("record %s result=%s job_seconds=%s", path.name, rec["result"], rec["restore"]["job_seconds"])


PROBE_VOLUME = "p5m_lag_cmkprobe"


def cmk_probe(point: dict[str, Any], cmk_id: str) -> int:
    """P2-A-08 (approved 2026-11-28): with the source file system's customer managed key pending deletion, does a restore from the LAG vault start?

    The key's deletion is scheduled beforehand by the maintainer (``kms schedule-key-deletion``); this refuses to run unless the key reads
    ``PendingDeletion``. One restore of ``point`` into the verification file system as ``p5m_lag_cmkprobe``; when it completes, the volume is deleted.
    The record keeps the key state, the recovery point's own key, the job status and its message.
    """
    raw = base_dir() / "raw"
    out = raw / "lag-restore-cmk-probe.json"
    if out.exists():
        logger.info("the probe is already recorded")
        return 0
    key = aws(["kms", "describe-key", "--key-id", cmk_id])["KeyMetadata"]
    if key["KeyState"] != "PendingDeletion":
        raise Refused(f"the key is {key['KeyState']}, not PendingDeletion; schedule its deletion first")
    rp = aws(["backup", "describe-recovery-point", "--backup-vault-name", VAULT, "--recovery-point-arn", point["arn"]])
    svm_id, _ = svm_info()
    md = restore_metadata(point["group"], point["round"], svm_id, point["source_metadata"])
    md["Name"] = PROBE_VOLUME
    cfg = json.loads(md["OntapConfiguration"]) if isinstance(md.get("OntapConfiguration"), str) else md["OntapConfiguration"]
    cfg["JunctionPath"] = f"/{PROBE_VOLUME}"
    md["OntapConfiguration"] = json.dumps(cfg) if isinstance(md.get("OntapConfiguration"), str) else cfg
    t0 = utc_now()
    try:
        started = aws(["backup", "start-restore-job", "--recovery-point-arn", point["arn"], "--iam-role-arn", role_arn(), "--resource-type", "FSx",
                       "--idempotency-token", f"{MID}-cmk-probe", "--metadata", json.dumps(md)])  # fmt: skip
    except RuntimeError as exc:  # refused at the API: that is the observation
        rec = {"probe": "P2-A-08", "point": point["key"], "started_at": iso(t0), "start_refused": str(exc)[:600], "key_state": key["KeyState"],
               "key_deletion_date": str(key.get("DeletionDate")), "recovery_point_key": rp.get("EncryptionKeyArn"), "recovery_point_key_type": rp.get("EncryptionKeyType")}  # fmt: skip
        out.write_text(json.dumps(rec, indent=1, default=str))
        return 0
    st: dict[str, Any] = {"job_id": started["RestoreJobId"]}
    job = Run().wait_job(st)
    rec = {"probe": "P2-A-08", "point": point["key"], "started_at": iso(t0), "job_id": st["job_id"], "status": job["Status"], "status_message": job.get("StatusMessage"),
           "job_seconds": job_seconds(job), "key_state": key["KeyState"], "key_deletion_date": str(key.get("DeletionDate")),
           "recovery_point_key": rp.get("EncryptionKeyArn"), "recovery_point_key_type": rp.get("EncryptionKeyType"), "ended_at": iso(utc_now())}  # fmt: skip
    if job["Status"] == "COMPLETED" and job.get("CreatedResourceArn"):
        vol_id = str(job["CreatedResourceArn"]).rsplit("/", 1)[-1]
        vol = aws(["fsx", "describe-volumes", "--volume-ids", vol_id])["Volumes"][0]
        if vol["Name"] != PROBE_VOLUME:
            raise Refused(f"the restored volume is {vol['Name']}, not {PROBE_VOLUME}")
        aws(["fsx", "delete-volume", "--volume-id", vol_id, "--ontap-configuration", "SkipFinalBackup=true"])
        rec["volume_id"], rec["deleted_at"] = vol_id, iso(utc_now())
        rec["gone_at"] = Run().wait_gone(vol_id)
        if Run.purge_script:
            rec["purge"] = purge_queue(Run.purge_script, PROBE_VOLUME)
    out.write_text(json.dumps(rec, indent=1, default=str))
    logger.info("probe recorded: %s", rec.get("status"))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=["plan", "run", "cmk-probe"])
    ap.add_argument("--cmk", default="", help="cmk-probe: the key id whose deletion was scheduled")
    ap.add_argument("--purge-script", default="", help="script run with the volume name after each delete, to purge its recovery-queue entry")
    ap.add_argument("--attempt", type=int, default=1, help="2 or more: a new idempotency token for a point whose earlier job failed (its state is cleared by hand)")
    ap.add_argument("--keys", default="", help="comma-separated keys (s01-r1,...); default: every point in DeleteAt order")
    ap.add_argument("--not-after", default="", help="ISO UTC time after which no new restore starts (a started one is finished)")
    args = ap.parse_args(argv)
    global FILE_SYSTEM_ID  # noqa: PLW0603
    if FILE_SYSTEM_ID.startswith("<"):
        FILE_SYSTEM_ID = baseline_value("file_system", "id")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    points = vault_points()
    if args.keys:
        wanted = [k for k in args.keys.split(",") if k]
        points = [p for k in wanted for p in points if p["key"] == k]
    if args.command == "plan":
        for p in points:
            print(p["key"], p["delete_at"], p["status"])
        return 0
    if args.command == "cmk-probe":
        if len(points) != 1 or not args.cmk:
            print("cmk-probe needs exactly one --keys point and --cmk", file=sys.stderr)
            return 2
        Run.purge_script = args.purge_script
        try:
            return cmk_probe(points[0], args.cmk)
        except Refused as exc:
            logger.error("refused: %s", exc)
            return 3
    Run.purge_script, Run.attempt = args.purge_script, args.attempt
    run = Run()
    svm_id, dns = svm_info()
    role, client = role_arn(), gate_client_id()
    not_after = parse_time(args.not_after) if args.not_after else None
    for p in points:
        started = bool(run.state["points"].get(p["key"], {}).get("job_id"))
        if not_after and utc_now() > not_after and not started and not run.record_path(p["key"]).exists():
            logger.info("not starting %s: past %s (another measurement needs the file system)", p["key"], args.not_after)
            return 0
        try:
            run.one(p, svm_id, dns, role, client)
        except Refused as exc:
            logger.error("refused: %s", exc)
            return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
