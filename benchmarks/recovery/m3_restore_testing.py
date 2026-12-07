"""M3 driver (task 7): AWS Backup restore testing of an FSx for ONTAP volume.
Runs on the driver instance like M2 (plan gate, state and blocks, Teardown_Manifest, read retries, a write is never repeated)
and reuses the M2 plumbing (client stop and start, FSx volumes, recovery-queue purge). What is new:
* the recovery point is made **by AWS Backup** (``backup start-backup-job``). A backup made through the FSx API
  (``fsx create-backup``, what M2 does) is not an AWS Backup recovery point (2026-11-20, read-only: the Default vault held 0
  recovery points while the file system had 6 FSx backups, and ``list-recovery-points-by-resource`` rejects an FSx backup ARN),
  so M3 cannot select M2's backups.
* one restore testing plan and one selection per repetition (a schedule a few minutes ahead, the start window at its 1-hour minimum),
  the job found with ``list-restore-jobs --by-restore-testing-plan-arn``, the selection and the plan deleted after the job ends,
  the restored ``awsbackup_restore_test_`` volume only read (``describe-volumes``) and left to AWS Backup's auto-deletion; only a
  volume that outlives the validation window and carries the ``awsbackup-restore-test`` tag is adopted into the manifest and deleted.
Stages (``--stages``, comma separated, default ``source,rt,final``)::
    stack   the client stack only, then the client is stopped (needs CloudFormation: run it from the maintainer's terminal; no ONTAP access,
            no file-system write). Its state is pushed to the driver, which runs ``base`` and the rest.
    base    the export policy, the client packages and the client tool (the driver instance; the client is started first when it is stopped)
    source  volume p5m_m3_g1_v1 + 1 GiB of data -> AWS Backup backup job (timed) -> recovery point in the Manifest -> client stopped
    rt      four times: plan -> selection -> wait for the restore job -> read it -> delete selection and plan -> wait for the auto-deletion
    final   delete the source volume (SkipFinalBackup=true) and purge its queue entry; no ``awsbackup_restore_test_`` volume may remain
Usage (``P5_PRIVATE_DIR`` and ``P5_M3_MID`` must be set)::
    python3 -m benchmarks.recovery.m3_restore_testing dry-run --role-arn <arn> [--stages ...]
    python3 -m benchmarks.recovery.m3_restore_testing run --role-arn <arn> --plan-id <sha256> [--stages ...]
    python3 -m benchmarks.recovery.m3_restore_testing status | inspect | export | teardown | verify
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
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

logger = logging.getLogger("m3")
PLACEHOLDER_MID = "p5-m3-00000000"
MID = os.environ.get("P5_M3_MID", PLACEHOLDER_MID)
DATE = MID.rsplit("-", 1)[-1]
STACK = f"p5m-m3-{DATE}-client"
EXPORT_POLICY = "p5m_m3_policy"
# The series (M2's key and shape, so the two can be put side by side as signs, not a comparison). g1 is the first run; g10l and g50 add the
# data sizes M2 measured (maintainer approval 2026-11-28; the restore-testing fee per job is above the per-item cap). One series per run.
KEY = os.environ.get("P5_M3_SERIES", "g1")
if KEY not in ("g1", "g10l", "g10l2", "g50", "g50b"):
    raise SystemExit(f"P5_M3_SERIES must be g1, g10l, g10l2, g50 or g50b, not {KEY!r}")
# g10l2: g10l's fourth repetition again, with its own source volume and recovery point (approved 2026-11-29). g10l's r4 found no job: its plan
# ran 24.6 h after the recovery point was made, outside the one-day selection window, and the teardown had already removed the source.
BASE = {"g10l2": "g10l", "g50b": "g50"}.get(KEY, KEY)
GIB, PROFILE = m2.PROFILE[BASE]
SUFFIX = "" if KEY == "g1" else f"-{KEY}"
VOL = f"p5m_m3_{KEY}_v1"
VAULT = "Default"
# g50b: two more 50 GiB repetitions on their own source volume and recovery point. g50's r1 and r2 restored but could not be checked (a wrong
# manifest path, fixed 2026-12-01), and g50's final stage deletes its source; with g50b the content check of 50 GiB reaches n=4
REPS = 1 if KEY == "g10l2" else 2 if KEY == "g50b" else 4
VARIANT_RT, VARIANT_BACKUP = "restore-testing", "backup-create"
ROUTE = "aws-backup"
START_WINDOW_HOURS = 1  # the documented minimum (1 to 168)
SELECTION_WINDOW_DAYS = 1
VALIDATION_WINDOW_HOURS = 1  # 0 to 168; 1 leaves time to read the restored volume before AWS Backup deletes it
SCHEDULE_LEAD_MINUTES = 10
JOB_APPEAR_LIMIT_SECONDS = (SCHEDULE_LEAD_MINUTES + 1 + START_WINDOW_HOURS * 60 + 30) * 60  # schedule + start window + 30 minutes
JOB_FINISH_LIMIT_SECONDS = 4 * 3600
DELETE_LIMIT_SECONDS = (VALIDATION_WINDOW_HOURS + 2) * 3600
BACKUP_JOB_LIMIT_SECONDS = 4 * 3600
POLL_SECONDS = 30
# Residual P2-M3-03: read the restored volume inside the validation window. AWS Backup names it awsbackup_restore_test_* with the junction path
# /<name> (documented inferred metadata) and the SVM's default export policy; fsxsvm03's default policy allows every client (read 2026-11-28), so the
# client mounts it read-only and nothing of AWS Backup's volume is changed. On from the g50 series; the earlier series did not mount it.
CONTENT_CHECK = os.environ.get("P5_M3_CONTENT_CHECK", "1" if BASE == "g50" else "0") == "1"
CHECK_MNT = "/mnt/p5m_m3_rtchk"
RESTORE_TEST_FEE_USD = 1.80  # AWS Pricing API, AWSBackup, ap-northeast-1, usage type APN1-RT-RecoveryPoint-FixedFee, published 2026-11-16, read 2026-11-20
RESTORED_VOLUME_USD = 0.02 * GIB  # an allowance per GiB for the restored volume and the backup storage; the Pricing API listed no FSx for ONTAP per-GB restore price
TERMINAL_JOB = ("COMPLETED", "FAILED", "ABORTED")
TERMINAL_BACKUP = ("COMPLETED", "FAILED", "EXPIRED", "ABORTED", "PARTIAL")
CLIENT_HOURLY_USD = m2.CLIENT_HOURLY_USD
def series() -> m1.Series:
    return m1.Series(KEY, VOL, GIB, PROFILE)
def plan_name(i: int) -> str:
    """``p5m3_<date>_r<i>``: alphanumerics and underscores, at most 50, and the prefix the driver role's IAM resource pattern allows."""
    return f"p5m3_{DATE}_r{i}" if KEY == "g1" else f"p5m3_{DATE}_{KEY}_r{i}"
def selection_name(i: int) -> str:
    return f"p5m3_{DATE}_sel{i}" if KEY == "g1" else f"p5m3_{DATE}_{KEY}_sel{i}"
def recovery_point_entry_name() -> str:
    return f"{VOL}_recovery_point"
def arn_symbol(name: str) -> str:
    return f"<arn-of:{name}>"
def cron_symbol(name: str) -> str:
    return f"<cron:{name}>"
def schedule_expression(now: datetime, lead_minutes: int = SCHEDULE_LEAD_MINUTES) -> tuple[str, datetime]:
    """A daily cron a few minutes ahead (``cron(min hour * * ? *)``, UTC) and the instant it names. The plan is deleted before it can fire twice."""
    at = now.replace(second=0, microsecond=0) + timedelta(minutes=lead_minutes + 1)
    return f"cron({at.minute} {at.hour} * * ? *)", at
def source_estimate_usd() -> float:
    return round((0.5 + 0.03 * GIB) * CLIENT_HOURLY_USD + GIB * m2.BACKUP_STORAGE_USD_PER_GIB, 4)
def rt_estimate_usd() -> float:
    return round(RESTORE_TEST_FEE_USD + RESTORED_VOLUME_USD, 4)
def total_estimate_usd() -> float:
    return round(source_estimate_usd() + REPS * rt_estimate_usd(), 4)
def _ts(value: Any) -> datetime:
    """A boto3 timestamp (aware datetime) or an epoch number as an aware UTC datetime."""
    if isinstance(value, datetime):
        return value.astimezone(UTC)
    return datetime.fromtimestamp(float(value), UTC)
def volume_id_of(arn: str) -> str:
    return arn.rsplit("/", 1)[-1]
def job_timings(job: dict[str, Any], *, plan_created: datetime, scheduled_at: datetime, deleted_seen: datetime | None) -> dict[str, Any]:
    """Timings of one restore testing job. All of them are AWS Backup's own timestamps except ``scheduled_at`` (the cron instant, UTC).
    ``restore_job_seconds`` is the job's creation to completion; ``start_wait_seconds`` is the schedule to the job's creation (the start window).
    The two are never added: the wait is the plan's, not the restore's.
    """
    created, done = _ts(job["CreationDate"]), _ts(job["CompletionDate"]) if job.get("CompletionDate") else None
    t: dict[str, Any] = {"t_plan_created_at": iso_utc(plan_created), "t_scheduled_at": iso_utc(scheduled_at), "t_job_created_at": iso_utc(created),
                         "start_wait_seconds": round(max(0.0, (created - scheduled_at).total_seconds()), 1), "timings_error_ms": 1000.0}  # fmt: skip
    if done is not None:
        t["t_job_completed_at"] = iso_utc(done)
        t["restore_job_seconds"] = round(max(0.0, (done - created).total_seconds()), 1)
        if deleted_seen is not None:
            t["t_auto_deleted_seen_at"] = iso_utc(deleted_seen)
            t["delete_after_completion_seconds"] = round(max(0.0, (deleted_seen - done).total_seconds()), 1)
    return t
def override_observed(volume: dict[str, Any] | None, svm_id: str) -> bool | None:
    """Whether the restored volume sits in the SVM that the override named; None when the volume could not be read."""
    if not volume:
        return None
    return volume.get("OntapConfiguration", {}).get("StorageVirtualMachineId") == svm_id
def build_record(
    *, variant: str, rep: int, of: int, order: int, started_at: str, ended_at: str, timings: dict[str, Any], checks: list[dict[str, Any]],
    result: str, error: dict[str, str] | None, env: dict[str, Any], plan_id: str, caveats: list[str], resources: list[dict[str, str]], cost_usd: float,
    config_extra: dict[str, Any] | None = None, run_id: str | None = None,
) -> dict[str, Any]:  # fmt: skip
    """A schema-shaped Run_Record of M3 (the caller writes it)."""
    return {
        "schema_version": "1", "measurement_id": MID, "run_id": run_id or f"{MID}-{variant}-{GIB}gib-{PROFILE}-{KEY}-r{rep:02d}",
        "measurement": "M3", "variant": variant, "purpose": "new-condition", "started_at": started_at, "ended_at": ended_at, "environment": env,
        "config": {"size_gib": GIB, "route": ROUTE, "order": order, "cold": rep == 1, "repetition": rep, "of": of, "plan_id": plan_id, "series": KEY, **(config_extra or {})},
        "timings": timings, "result": result, "error": error, "checks": checks, "resources": resources, "estimated_cost_usd": round(cost_usd, 4),
        "caveats": caveats, "variance": {"group": make_group("M3", variant, f"{GIB}gib", PROFILE, ROUTE)},
    }  # fmt: skip
def parse_stages(text: str) -> list[str]:
    stages = [x.strip() for x in text.split(",") if x.strip()]
    for x in stages:
        if x not in {"stack", "base", "source", "rt", "final"}:
            raise ValueError(f"unknown stage {x!r}")
    return stages
class M3(m2.M2):
    """The M3 sequence on top of the M2 plumbing."""
    MID = MID
    STACK = STACK
    EXPORT_POLICY = EXPORT_POLICY
    # one state, results file and manifest per series: a later series starts with its own client stack and export policy (the first one's were torn down)
    STATE_FILE = f"state-m3{SUFFIX}.json"
    RESULTS_FILE = f"results-m3{SUFFIX}.json"
    MANIFEST_FILE = f"teardown-manifest-m3{SUFFIX}.jsonl"
    def __init__(self, dry: bool, stages: list[str], role_arn: str, plan_id: str | None = None) -> None:
        super().__init__(dry, [], plan_id)
        self.stages = stages or ["source", "rt", "final"]
        self.role_arn = role_arn
        self.calls_path = self.base / "calls-m3.jsonl"
    # -- AWS Backup reads ------------------------------------------------------------------------------------
    def backup(self) -> Any:
        return self.sess.client("backup")
    def not_found(self, exc: BaseException) -> bool:
        return type(exc).__name__ == "ResourceNotFoundException" or "ResourceNotFoundException" in str(exc)
    @property
    def vault_arn(self) -> str:
        return f"arn:aws:backup:{m0.REGION}:{self.account_id()}:backup-vault:{VAULT}"
    def account_id(self) -> str:
        if "account_id" not in self.state:
            self.state["account_id"] = self.sess.client("sts").get_caller_identity()["Account"]
            self.save_state()
        return str(self.state["account_id"])
    def find_planned(self, entry: dict[str, Any]) -> dict[str, Any] | None:
        """Resolve a ``planned`` restore-testing plan or selection by name (other kinds go to the base class).

        AWS Backup names are unique, so when another entry of the same kind and name was created later (a resumed repetition),
        the earlier one never made a resource and is abandoned without a lookup that would bind it to the later resource.
        """
        kind, name = entry["kind"], entry["name"]
        if kind not in {"restore-testing-plan", "restore-testing-selection"}:
            return super().find_planned(entry)
        if any(e["entry_id"] != entry["entry_id"] and e["kind"] == kind and e["name"] == name for e in self.manifest.created()):
            return None
        bk = self.backup()
        try:
            if kind == "restore-testing-plan":
                got = read_with_backoff(lambda: bk.get_restore_testing_plan(RestoreTestingPlanName=name), "Backup get-restore-testing-plan")
                return {"uuid": got["RestoreTestingPlan"]["RestoreTestingPlanArn"]}
            read_with_backoff(lambda: bk.get_restore_testing_selection(RestoreTestingPlanName=entry["plan"], RestoreTestingSelectionName=name), "Backup get-restore-testing-selection")
            return {"uuid": f"{entry['plan']}/{name}"}
        except Exception as exc:  # noqa: BLE001
            if self.not_found(exc):
                return None
            raise
    # -- existence (used by teardown --verify) ------------------------------------------------------------------
    def exists(self, entry: dict[str, Any]) -> bool:
        kind, name = entry["kind"], entry["name"]
        bk = self.backup()
        try:
            if kind == "restore-testing-plan":
                read_with_backoff(lambda: bk.get_restore_testing_plan(RestoreTestingPlanName=name), "Backup get-restore-testing-plan")
                return True
            if kind == "restore-testing-selection":
                read_with_backoff(lambda: bk.get_restore_testing_selection(RestoreTestingPlanName=entry["plan"], RestoreTestingSelectionName=name), "Backup get-restore-testing-selection")
                return True
            if kind == "recovery-point":
                rp = read_with_backoff(lambda: bk.describe_recovery_point(BackupVaultName=entry["vault"], RecoveryPointArn=entry["arn"]), "Backup describe-recovery-point")
                return rp.get("Status") != "EXPIRED"  # a deleted recovery point stays listed as EXPIRED for a few minutes
        except Exception as exc:  # noqa: BLE001
            if self.not_found(exc):
                return False
            raise
        return super().exists(entry)
    # -- the source: volume, data, AWS Backup backup job -------------------------------------------------------------
    def source(self) -> None:
        bid = f"{KEY}:source"
        if not self.block(bid):
            return
        s = series()
        tag = f"{KEY}-v1"
        self.cost_check(source_estimate_usd())
        self.cost_begin()
        self.ensure_client(True, tag)
        if not self.dry:
            self.order += 1
            self.state["order"] = self.order
            self.save_state()
            m2.check_ssd_plan(BASE, restoring=False)
            guards.check_ssd_headroom(capacity_gib=self.baseline["file_system"]["ssd_capacity_gib"], used_gib=self.baseline["ssd_usage"]["storage_used_ssd_gib_approx"],
                                      recovery_queue_gib=0.0, planned_gib=s.size_mb / 1024, restore_volume_gib=0.0)  # fmt: skip
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        man = m2.manifest_path(KEY, 1)
        self.once(f"{bid}:volume", lambda: self.create_volume(tag, s))
        self.once(f"{bid}:arn", lambda: self.bind_volume_arn(s.vol))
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
        self.ssm(f"{tag}-umount", ["cd /", f"umount {s.mnt} && echo unmounted"])
        self.once(f"{bid}:backup", lambda: self.start_backup(tag, s))
        if not self.dry and not self.flag(f"{bid}:record"):
            self.write_backup_record(s)
            self.set_flag(f"{bid}:record")
        self.ensure_client(False, f"{tag}-after-backup")
        self.end(bid)
    def bind_volume_arn(self, name: str) -> None:
        if self.dry:
            return
        vol = read_with_backoff(lambda: self.fsx().describe_volumes(VolumeIds=[self.swaps()[m0._s(name)]]), "FSx describe-volumes")["Volumes"][0]  # noqa: SLF001
        self.bind(arn_symbol(name), vol["ResourceARN"])
    def start_backup(self, tag: str, s: m1.Series) -> None:
        """Back the volume up through AWS Backup and wait for the job; the recovery point enters the Manifest as the job reports it."""
        entry = None if self.dry else self.manifest.plan("recovery-point", recovery_point_entry_name(), vault=VAULT, arn="", note="made by AWS Backup for M3; deleted at teardown")
        op = ops.backup_start_backup_job(arn_symbol(s.vol), VAULT, self.role_arn, measurement_id=MID)[0]
        if not self.dry:
            self.wait_quiet()
        started = utc_now()
        res = self.step(f"{tag}-start-backup-job", m0.aws_op(*op.argv[1:]), route=ROUTE)
        if self.dry:
            return
        if res["outcome"] != "ok":
            self.manifest.abandon(entry)
            raise SystemExit(f"start-backup-job failed: {res}")
        job_id = json.loads(res["out"])["BackupJobId"]
        job = self.wait_backup_job(job_id)
        info = {"job_id": job_id, "state": job["State"], "message": job.get("StatusMessage", ""), "message_category": job.get("MessageCategory", ""), "started_at": iso_utc(started),
                "created": iso_utc(_ts(job["CreationDate"])), "completed": iso_utc(_ts(job["CompletionDate"])) if job.get("CompletionDate") else None,
                "seconds": round((_ts(job["CompletionDate"]) - _ts(job["CreationDate"])).total_seconds(), 1) if job.get("CompletionDate") else None,
                "recovery_point_id": volume_id_of(job["RecoveryPointArn"]) if job.get("RecoveryPointArn") else None}  # fmt: skip
        info["jobs_completed_last_30d"], info["jobs_completed_success_last_30d"] = self.count_completed_jobs()
        self.state["backup_job"] = info
        if job["State"] != "COMPLETED" or not job.get("RecoveryPointArn"):
            self.manifest.abandon(entry)
            self.save_state()
            return
        arn = job["RecoveryPointArn"]
        self.manifest.confirm(entry, uuid=arn, readback=lambda: {"name": recovery_point_entry_name(), "uuid": arn})
        self.manifest._append({"event": "entry", "entry_id": entry, "arn": arn})  # noqa: SLF001
        self.bind(arn_symbol(recovery_point_entry_name()), arn)
        self.state["recovery_point"] = {"arn_ref": arn_symbol(recovery_point_entry_name()), "id": info["recovery_point_id"]}
        self.save_state()
    def wait_backup_job(self, job_id: str) -> dict[str, Any]:
        bk = self.backup()
        started = time.monotonic()
        self.activity = f"waiting for backup job {job_id} (limit {BACKUP_JOB_LIMIT_SECONDS} s)"
        while True:
            job = read_with_backoff(lambda: bk.describe_backup_job(BackupJobId=job_id), "Backup describe-backup-job")
            if job["State"] in TERMINAL_BACKUP:
                return dict(job)
            if time.monotonic() - started >= BACKUP_JOB_LIMIT_SECONDS:
                raise SystemExit(f"backup job {job_id} still {job['State']} after {BACKUP_JOB_LIMIT_SECONDS} s; stop and look")
            time.sleep(POLL_SECONDS)
    def count_completed_jobs(self) -> tuple[int, int]:
        """Open item O-17: ``COMPLETED`` against ``COMPLETED`` with the ``SUCCESS`` message category (the gap is 'completed with issues'). Reads only."""
        bk = self.backup()
        def count(**kw: Any) -> int:
            n, token = 0, None
            while True:
                page = read_with_backoff(lambda: bk.list_backup_jobs(**kw, **({"NextToken": token} if token else {})), "Backup list-backup-jobs")
                n += len(page.get("BackupJobs", []))
                token = page.get("NextToken")
                if not token:
                    return n
        return count(ByState="COMPLETED"), count(ByState="COMPLETED", ByMessageCategory="SUCCESS")
    def write_backup_record(self, s: m1.Series) -> None:
        info = self.state["backup_job"]
        ok = info["state"] == "COMPLETED" and info["seconds"] is not None
        started = info["started_at"]
        ended = iso_utc(max(utc_now(), datetime.fromisoformat(started.replace("Z", "+00:00")) + timedelta(seconds=1)))
        env = self.env2(s, self.last_load, {})
        rec = build_record(
            variant=VARIANT_BACKUP, rep=1, of=1, order=self.order, started_at=started, ended_at=ended, env=env, plan_id=self.state.get("plan_id", "0" * 64),
            timings={"backup_create_seconds": info["seconds"], "timings_error_ms": 1000.0} if ok else {}, checks=[{"name": "backup_job_completed", "ok": ok}],
            result="ok" if ok else "error", error=None if ok else {"code": f"backup-job-{str(info['state']).lower()}", "source": "aws", "message": str(info["message"])[:300]},
            caveats=["backup_create_seconds is the AWS Backup job's creation to completion (service timestamps), not the operator's poll",
                     "one backup job: this is the recovery point the four restore tests use, not a repeated measurement",
                     f"backup jobs in the last 30 days: {info['jobs_completed_last_30d']} COMPLETED, {info['jobs_completed_success_last_30d']} COMPLETED with category SUCCESS (O-17)",
                     TIMESTAMP_RESOLUTION_CAVEAT, *self.version_caveats(env)],
            resources=[{"kind": "fsx-volume", "ref": s.vol}, {"kind": "recovery-point", "ref": recovery_point_entry_name()}],
            cost_usd=self.cost_actual(GIB * m2.BACKUP_STORAGE_USD_PER_GIB), config_extra={"backup_job_id": info["job_id"], "vault": VAULT, "message_category": info["message_category"]},
            run_id=f"{MID}-{VARIANT_BACKUP}-{GIB}gib-{PROFILE}-{KEY}-r01",
        )  # fmt: skip
        self.write_and_charge(rec)
        if not ok:
            raise SystemExit(f"the backup job ended {info['state']}: {info['message']}; the source volume is kept; stop and look")
    # -- one restore test ---------------------------------------------------------------------------------------------
    def rt(self, i: int) -> None:
        bid = f"{KEY}:rt:{i}"
        if not self.block(bid):
            return
        self.cost_check(rt_estimate_usd())
        self.record_written = False
        try:
            self._rt(i)
        finally:
            if self.record_written:
                self.end(bid)
    def _rt(self, i: int) -> None:
        pname, sname = plan_name(i), selection_name(i)
        svm_id = self.baseline["fsxsvm03_users"]["svm_id"]
        sel_arns = [arn_symbol(VOL)]
        cron = cron_symbol(pname)
        plan_op = ops.backup_create_restore_testing_plan(pname, cron, self.vault_arn, start_window_hours=START_WINDOW_HOURS, selection_window_days=SELECTION_WINDOW_DAYS, measurement_id=MID)[0]
        sel_op = ops.backup_create_restore_testing_selection(pname, sname, self.role_arn, sel_arns, svm_id, validation_window_hours=VALIDATION_WINDOW_HOURS)[0]
        del_sel = ops.backup_delete_restore_testing_selection(pname, sname)[0]
        del_plan = ops.backup_delete_restore_testing_plan(pname)[0]
        tag = f"{KEY}-rt{i}"
        if self.dry:
            self.step(f"{tag}-create-plan", m0.aws_op(*plan_op.argv[1:]), route=ROUTE)
            self.step(f"{tag}-create-selection", m0.aws_op(*sel_op.argv[1:]), route=ROUTE)
            self.step(f"{tag}-delete-selection", m0.aws_op(*del_sel.argv[1:]), route=ROUTE)
            self.step(f"{tag}-delete-plan", m0.aws_op(*del_plan.argv[1:]), route=ROUTE)
            self.content_check(i, None)
            return
        resume = (self.state.get("rt_resume") or {}).get(str(i))
        if resume:
            self.rt_resume(i, pname, resume)
            return
        self.order += 1
        self.state["order"] = self.order
        self.save_state()
        if any(p["RestoreTestingPlanName"].startswith("p5m3_") for p in self.backup().list_restore_testing_plans().get("RestoreTestingPlans", [])):
            raise SystemExit("a p5m3_ restore testing plan already exists; stop and look (plans run on a schedule)")
        load = self.wait_quiet()
        self.last_load = load
        clock = self.clocks()
        sched, at = schedule_expression(utc_now())
        self.bind(cron, sched)
        started = utc_now()
        pentry = self.manifest.plan("restore-testing-plan", pname)
        res = self.step(f"{tag}-create-plan", m0.aws_op(*plan_op.argv[1:]), route=ROUTE)
        if res["outcome"] != "ok":
            self.manifest.abandon(pentry)
            self.gate.skip(3)  # create-selection, delete-selection and delete-plan of this test are never run; the next test's create-plan is still operation N+4 of the plan
            self.rt_error(i, started, {"code": "create-plan-failed", "source": "aws", "message": str(res.get("message", ""))[:300]}, clock, at, None)
            return
        plan_arn = json.loads(res["out"])["RestoreTestingPlanArn"]
        self.manifest.confirm(pentry, uuid=plan_arn, readback=lambda: self.plan_readback(pname, plan_arn))
        sentry = self.manifest.plan("restore-testing-selection", sname, plan=pname)
        res = self.step(f"{tag}-create-selection", m0.aws_op(*sel_op.argv[1:]), route=ROUTE)
        job: dict[str, Any] | None = None
        volume: dict[str, Any] | None = None
        deleted_seen: datetime | None = None
        adopted = False
        error: dict[str, str] | None = None
        try:
            if res["outcome"] != "ok":
                self.manifest.abandon(sentry)
                error = {"code": "create-selection-failed", "source": "aws", "message": str(res.get("message", ""))[:300]}
            else:
                self.manifest.confirm(sentry, uuid=f"{pname}/{sname}", readback=lambda: {"name": sname, "uuid": f"{pname}/{sname}"})
                job, error = self.wait_restore_job(plan_arn, at)
                if job is not None:
                    volume = self.read_restored_volume(job)
        finally:
            self.delete_plan_and_selection(tag, pentry, sentry, pname, sname, del_sel, del_plan, selection_made=res["outcome"] == "ok")
        check = self.content_check(i, volume if job is not None and job.get("Status") == "COMPLETED" else None, job)
        if job is not None and job.get("Status") == "COMPLETED":
            deleted_seen, adopted = self.wait_auto_delete(i, job, volume)
        self.finish_rt(i, started, at, job, volume, deleted_seen, adopted, error, clock, pname, check)
    def check_steps(self) -> int:
        """How many planned steps one content check has: the client's start and stop when it is down, plus mount, quick, full and umount."""
        return 4 + (0 if self.client_up else 2)

    def content_check(self, i: int, volume: dict[str, Any] | None, job: dict[str, Any] | None = None) -> dict[str, Any] | None:
        """Mount AWS Backup's restored volume read-only, run the quick and the full SHA-256 check against the source manifest, unmount.
        Planned in the dry run (the junction path is a symbol); skipped with the gate when the job did not complete or the volume cannot be read."""
        if not CONTENT_CHECK:
            return None
        tag = f"{KEY}-rt{i}-check"
        sym = f"<junction-of:{plan_name(i)}>"
        s = series()
        if not self.dry:
            path = ((volume or {}).get("OntapConfiguration") or {}).get("JunctionPath") or ""
            if volume is None or not guards.is_restore_test_volume(volume.get("Name", "")) or path != f"/{volume.get('Name')}":
                self.gate.skip(self.check_steps())
                return {"done": False, "reason": "no completed job or no readable restored volume" if volume is None else f"unexpected name or junction path {path!r}"}
            self.bind(sym, path)
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        was_up = self.client_up
        self.ensure_client(True, tag)
        mount = f"mkdir -p {CHECK_MNT}; mountpoint -q {CHECK_MNT} || mount -t nfs -o nfsvers=4.1,ro {nfs_dns}:{sym} {CHECK_MNT}"
        self.ssm(f"{tag}-mount", [mount, f"mountpoint -q {CHECK_MNT} && echo mounted"])
        man = m2.manifest_path(KEY, 1)  # the manifest the source stage wrote (not Series.manifest, which names another file; fixed 2026-12-01)
        quick = self.last_json(self.tool(f"{tag}-quick", "quick_check", f"{CHECK_MNT}/ds", man))
        full = self.last_json(self.tool(f"{tag}-full", "full_check", f"{CHECK_MNT}/ds", man, timeout_s=4 * 3600))
        self.ssm(f"{tag}-umount", ["cd /", f"umount {CHECK_MNT} && echo unmounted"])
        if not was_up:  # back to the state before the check, so the step count is the one check_steps() gives
            self.ensure_client(False, tag)
        if self.dry:
            return None
        out: dict[str, Any] = {"done": True, "quick": quick, "full": full}
        if job and job.get("CompletionDate") and quick.get("done_at"):
            out["quick_after_job_completion_seconds"] = round((parse_utc(quick["done_at"]) - _ts(job["CompletionDate"])).total_seconds(), 1)
        return out

    def rt_resume(self, i: int, pname: str, r: dict[str, Any]) -> None:
        """Record a restore test whose plan and selection were created and deleted by an earlier process that died before it wrote the record.

        ``state["rt_resume"][str(i)]`` carries ``plan_arn``, ``started`` (the instant before create-plan) and ``scheduled_at`` (the cron instant), copied from the Manifest.
        Nothing is created or deleted: the job is read from AWS Backup, the restored volume is waited for as usual, and the record is written. The four planned
        operations of the test are passed over. The clocks are read now, not at the test's start, and the record says so.
        """
        self.gate.skip(4 + (self.check_steps() if CONTENT_CHECK else 0))  # a resumed test is not mounted: its validation window may have passed
        self.last_load = self.wait_quiet()
        clock = self.clocks()
        at = datetime.fromisoformat(r["scheduled_at"])
        job, error = self.wait_restore_job(r["plan_arn"], at)
        volume = self.read_restored_volume(job) if job is not None else None
        deleted_seen, adopted = (None, False)
        if job is not None and job.get("Status") == "COMPLETED":
            deleted_seen, adopted = self.wait_auto_delete(i, job, volume)
        self.finish_rt(i, datetime.fromisoformat(r["started"]), at, job, volume, deleted_seen, adopted, error, clock, pname)
    def plan_readback(self, pname: str, arn: str) -> dict[str, Any]:
        p = read_with_backoff(lambda: self.backup().get_restore_testing_plan(RestoreTestingPlanName=pname), "Backup get-restore-testing-plan")["RestoreTestingPlan"]
        return {"name": p["RestoreTestingPlanName"], "uuid": p["RestoreTestingPlanArn"]}
    def wait_restore_job(self, plan_arn: str, scheduled_at: datetime) -> tuple[dict[str, Any] | None, dict[str, str] | None]:
        """Wait for the one restore job of the plan to appear (the start window randomises it) and to end."""
        bk = self.backup()
        t0 = time.monotonic()
        job_id: str | None = None
        while True:
            self.activity = f"waiting for the restore testing job of {plan_arn.rsplit(':', 1)[-1]} (scheduled {iso_utc(scheduled_at)}, job {job_id or 'not started'})"
            jobs = read_with_backoff(lambda: bk.list_restore_jobs(ByRestoreTestingPlanArn=plan_arn), "Backup list-restore-jobs").get("RestoreJobs", [])
            if len(jobs) > 1:
                raise SystemExit(f"{len(jobs)} restore jobs for one plan with one protected resource; stop and look")
            if jobs:
                job_id = jobs[0]["RestoreJobId"]
                job = read_with_backoff(lambda: bk.describe_restore_job(RestoreJobId=job_id), "Backup describe-restore-job")
                if job["Status"] in TERMINAL_JOB:
                    status = {"COMPLETED": None}.get(job["Status"], {"code": f"restore-job-{job['Status'].lower()}", "source": "aws", "message": str(job.get("StatusMessage", ""))[:300]})
                    return dict(job), status
                if time.monotonic() - t0 >= JOB_APPEAR_LIMIT_SECONDS + JOB_FINISH_LIMIT_SECONDS:
                    return dict(job), {"code": "timeout", "source": "script", "message": f"job {job['Status']} after {JOB_FINISH_LIMIT_SECONDS} s"}
            elif time.monotonic() - t0 >= JOB_APPEAR_LIMIT_SECONDS:
                return None, {"code": "no-job", "source": "script", "message": f"no restore job within {JOB_APPEAR_LIMIT_SECONDS} s of the plan's creation"}
            time.sleep(POLL_SECONDS)
    def read_restored_volume(self, job: dict[str, Any]) -> dict[str, Any] | None:
        """Read the volume AWS Backup restored (read only). None when it has no volume ARN or is already gone."""
        arn = job.get("CreatedResourceArn")
        if not arn:
            return None
        fsx = self.fsx()
        try:
            return dict(read_with_backoff(lambda: fsx.describe_volumes(VolumeIds=[volume_id_of(arn)]), "FSx describe-volumes")["Volumes"][0])
        except Exception as exc:  # noqa: BLE001
            if type(exc).__name__ == "VolumeNotFound":
                return None
            raise
    def delete_plan_and_selection(self, tag: str, pentry: str, sentry: str, pname: str, sname: str, del_sel: Any, del_plan: Any, *, selection_made: bool) -> None:
        """The selection first, then the plan; a repeating schedule would restore again. Each deletion is read back."""
        if selection_made:
            self.manifest.record_delete(sentry)
            r = self.step(f"{tag}-delete-selection", m0.aws_op(*del_sel.argv[1:]), route=ROUTE)
            if r["outcome"] != "ok":
                raise SystemExit(f"delete-restore-testing-selection failed: {r}; the plan keeps its schedule; delete it by hand")
            self.manifest.record_done(sentry)
        else:
            self.gate.skip(1)  # the selection was never created, so its planned delete is not run; the plan delete keeps its place
        self.manifest.record_delete(pentry)
        r = self.step(f"{tag}-delete-plan", m0.aws_op(*del_plan.argv[1:]), route=ROUTE)
        if r["outcome"] != "ok":
            raise SystemExit(f"delete-restore-testing-plan failed: {r}; the plan keeps its schedule; delete it by hand")
        self.manifest.record_done(pentry)
        if self.exists({"kind": "restore-testing-plan", "name": pname}):
            raise SystemExit(f"{pname} is still readable after the delete call; stop and look")
    def wait_auto_delete(self, i: int, job: dict[str, Any], volume: dict[str, Any] | None) -> tuple[datetime | None, bool]:
        """Read until AWS Backup reports the restored volume deleted. After the window plus 2 hours, a volume that carries the restore-test tag is adopted and deleted."""
        bk, fsx = self.backup(), self.fsx()
        t0 = time.monotonic()
        arn = job.get("CreatedResourceArn")
        while True:
            self.activity = f"waiting for AWS Backup to delete the restored volume of job {job['RestoreJobId']}"
            cur = read_with_backoff(lambda: bk.describe_restore_job(RestoreJobId=job["RestoreJobId"]), "Backup describe-restore-job")
            gone = True
            if arn:
                try:
                    vols = read_with_backoff(lambda: fsx.describe_volumes(VolumeIds=[volume_id_of(arn)]), "FSx describe-volumes")["Volumes"]
                    gone = not vols or vols[0]["Lifecycle"] == "DELETED"
                except Exception as exc:  # noqa: BLE001
                    if type(exc).__name__ != "VolumeNotFound":
                        raise
            if gone and cur.get("DeletionStatus") in {"SUCCESSFUL", None, ""}:
                return utc_now(), False
            if cur.get("DeletionStatus") == "FAILED" or time.monotonic() - t0 >= DELETE_LIMIT_SECONDS:
                self.adopt_and_delete(i, volume)
                return None, True
            time.sleep(POLL_SECONDS)
    def adopt_and_delete(self, i: int, volume: dict[str, Any] | None) -> None:
        """The restored volume is still there after the validation window: check the name and the tag, adopt it into the Manifest, delete it (SkipFinalBackup=true).
        Whether this happens is not known in advance, so the call is not a step of the dry-run plan; it runs through the same safety checks and the Manifest guard.
        Its recovery-queue entry is not purged (the name is not a ``p5m_`` name).
        """
        if volume is None:
            raise SystemExit("AWS Backup did not delete the restored volume and it cannot be read; stop and look")
        tags = {t["Key"]: t["Value"] for t in volume.get("Tags", [])}
        entry = teardown.adopt_restore_test_volume(self.manifest, {"name": volume["Name"], "id": volume["VolumeId"], "tags": tags}, validation_window_passed=True)
        op = ops.fsx_delete_volume(volume["VolumeId"])[0].as_plan()
        ops.check_op_is_safe(op)
        self.guard("volume-delete", "fsx-volume", volume["Name"])()
        self.manifest.record_delete(entry)
        logger.warning("adopting and deleting the restored volume %s (outside the dry-run plan)", volume["Name"])
        try:
            out = ops.execute(op, aws_runner=self.aws_runner, ontap=self.client)
        except RuntimeError as exc:
            raise SystemExit(f"delete of the adopted restored volume failed: {exc}") from exc
        self.results.append({"label": f"{KEY}-rt{i}-unplanned-delete-restored-volume", "op": ops.render(op), "ended_at": iso_utc(utc_now()), "out_keys": list(json.loads(out))[:6] if out else []})
        self.save_results()
        self.wait_volume_gone(volume["VolumeId"])
    def rt_error(self, i: int, started: datetime, error: dict[str, str], clock: dict[str, float], at: datetime, job: dict[str, Any] | None) -> None:
        if CONTENT_CHECK:
            self.gate.skip(self.check_steps())  # the plan was not created, so its content check never runs
        self.finish_rt(i, started, at, job, None, None, False, error, clock, plan_name(i))
    def finish_rt(self, i: int, started: datetime, at: datetime, job: dict[str, Any] | None, volume: dict[str, Any] | None, deleted_seen: datetime | None, adopted: bool,
                  error: dict[str, str] | None, clock: dict[str, float], pname: str, check: dict[str, Any] | None = None) -> None:  # fmt: skip
        svm_id = self.baseline["fsxsvm03_users"]["svm_id"]
        done = bool(job and job.get("Status") == "COMPLETED" and job.get("CompletionDate") and error is None)
        ok = done
        timings = job_timings(job, plan_created=started, scheduled_at=at, deleted_seen=deleted_seen) if done and job else {}
        checks = [{"name": "restore_job_completed", "ok": done}]
        if check is not None:
            checks += [{"name": "restored_volume_quick_check", "ok": bool(check.get("done") and (check.get("quick") or {}).get("ok"))},
                       {"name": "full_sha256_manifest", "ok": bool(check.get("done") and (check.get("full") or {}).get("ok"))}]
            ok = ok and all(c["ok"] for c in checks)
            if done and not ok and error is None:
                error = {"code": "content-check-failed", "source": "script", "message": str(check.get("reason") or "the quick or the full check of the restored volume did not hold")[:300]}
        last = [t for t in (started, _ts(job["CompletionDate"]) if job and job.get("CompletionDate") else None, deleted_seen) if t]
        ended = iso_utc(max([utc_now(), *last]))
        env = self.env2(series(), self.last_load, clock)
        seen = override_observed(volume, svm_id)
        rec = build_record(
            variant=VARIANT_RT, rep=i, of=REPS, order=self.order, started_at=iso_utc(started), ended_at=ended, timings=timings, checks=checks, result="ok" if ok else "error",
            error=None if ok else (error or {"code": "job-not-completed", "source": "aws", "message": "the restore job did not complete"}),
            env=env, plan_id=self.state.get("plan_id", "0" * 64),
            caveats=["restore_job_seconds is the restore job's creation to completion (AWS Backup timestamps); start_wait_seconds (the schedule to the job's creation) is the start window and is not in it",
                     ("the restored volume (AWS Backup's) was mounted read-only through its documented junction path and the SVM's default export policy inside the validation window, "
                      "and checked against the source manifest (quick, then full SHA-256); nothing of it was changed; quick_after_job_completion_seconds pairs AWS Backup's clock with the client's"
                      if check is not None else
                      "the restored volume is AWS Backup's and was not mounted: no content check (full_sha256_manifest) was possible, so this is the job time, not S_restore"),
                     ("g10l's fourth repetition run again on its own source volume and recovery point (g10l's own r4 found no job: its plan ran outside the one-day selection window); "
                      "the other three g10l repetitions restored one recovery point" if KEY == "g10l2" else
                      "two more 50 GiB repetitions on their own source volume and recovery point (g50's r1 and r2 could not be content-checked)" if KEY == "g50b" else
                      "one backup job made the recovery point; each repetition restores that same recovery point once, through its own plan"),
                     f"validation window {VALIDATION_WINDOW_HOURS} h, start window {START_WINDOW_HOURS} h, selection window {SELECTION_WINDOW_DAYS} day",
                     "ExpectedCompletionTimeMinutes is a reference value, not the measurement",
                     *(["the restored volume outlived the validation window; it was adopted and deleted by the script and its recovery-queue entry was not purged"] if adopted else []),
                     *(["resumed after the process that created the plan stopped before it wrote the record: the plan and selection were created and deleted by that process (Manifest), "
                        "the job timings are AWS Backup's, and the environment clocks were read at the resume, not at the start of the test"] if str(i) in (self.state.get("rt_resume") or {}) else []),
                     TIMESTAMP_RESOLUTION_CAVEAT, *self.version_caveats(env), *self.queue_note()],
            resources=[{"kind": "restore-testing-plan", "ref": pname}, {"kind": "recovery-point", "ref": recovery_point_entry_name()}], cost_usd=rt_estimate_usd() if job else 0.0,
            config_extra={"plan_name": pname, "start_window_hours": START_WINDOW_HOURS, "selection_window_days": SELECTION_WINDOW_DAYS, "validation_window_hours": VALIDATION_WINDOW_HOURS,
                          "restore_job_id": job.get("RestoreJobId") if job else None, "job_status": job.get("Status") if job else None,
                          "job_deletion_status": job.get("DeletionStatus") if job else None, "job_percent_done": job.get("PercentDone") if job else None,
                          "expected_completion_minutes": job.get("ExpectedCompletionTimeMinutes") if job else None, "backup_size_bytes": job.get("BackupSizeInBytes") if job else None,
                          "override_storage_virtual_machine_id": "applied" if seen else ("not-applied" if seen is False else "not-observed"),
                          "auto_deleted_by_aws_backup": bool(deleted_seen is not None and not adopted) if done else None, "restored_volume_name_prefix_ok": bool(volume and guards.is_restore_test_volume(volume.get("Name", ""))) if volume else None,
                          "recovery_point_id": (self.state.get("recovery_point") or {}).get("id"),
                          **({"content_check": check} if check is not None else {})},
        )  # fmt: skip
        self.write_and_charge(rec)
        if not ok:
            fails = self.state.setdefault("failures", {})
            group = rec["variance"]["group"]
            fails[group] = fails.get(group, 0) + 1
            self.save_state()
            if fails[group] >= 2:
                raise SystemExit(f"Error Budget: 2 failures in {group}; stopping")
    # -- final -----------------------------------------------------------------------------------------------------------
    def final(self) -> None:
        bid = f"{KEY}:final"
        if not self.block(bid):
            return
        self.once(f"{bid}:retire", lambda: self.retire_volume(f"{KEY}-final", VOL))
        if not self.dry:
            left = sorted(n for n in self.volume_names() if guards.is_restore_test_volume(n))
            self.state["restore_test_volumes_left"] = left
            self.save_state()
            if left:
                logger.warning("restore-test volumes still present (AWS Backup owns them; read only): %s", left)
        self.ensure_client(False, "final")
        self.end(bid)
    # -- the sequence --------------------------------------------------------------------------------------------------------
    def sequence(self) -> None:
        self.order = int(self.state.get("order", 0)) if not self.dry else 0
        if "stack" in self.stages:
            if self.block("stack-create"):
                self.stack_block()
                if not self.dry and not self.state.get("client", {}).get("up_since") and not self.state.get("client", {}).get("seconds"):
                    self._client_up(time.time())  # the stack was created with a running instance
                self.end("stack-create")
            if not self.dry:
                self.reconcile_client()
            self.ensure_client(False, "stack")  # nothing needs the client until the driver runs ``base``
        if "base" in self.stages:
            if not self.dry:
                self.reconcile_client()
            self.ensure_client(True, "base")
            digest = hashlib.sha256(m1.dataset.render_client_tool().encode()).hexdigest()[:12]
            if self.block(f"base-{digest}"):
                self.base_block()
                if not self.dry and not self.state.get("client", {}).get("up_since") and not self.state.get("client", {}).get("seconds"):
                    self._client_up(time.time())
                self.end(f"base-{digest}")
        if not self.dry:
            self.reconcile_client()
        if "source" in self.stages:
            self.source()
        if "rt" in self.stages:
            for i in range(1, REPS + 1):
                self.rt(i)
        if "final" in self.stages:
            self.final()
    # -- export ------------------------------------------------------------------------------------------------------------------
    def export(self) -> list[str]:
        bk = self.backup()
        jobs = []
        for name in (plan_name(i) for i in range(1, REPS + 1)):
            arn = next((e.get("uuid") for e in self.manifest.entries() if e["kind"] == "restore-testing-plan" and e["name"] == name and e.get("uuid")), None)
            if arn:
                jobs += read_with_backoff(lambda: bk.list_restore_jobs(ByRestoreTestingPlanArn=arn), "Backup list-restore-jobs").get("RestoreJobs", [])
        art = {"restore_jobs": jobs, "backup_job": self.state.get("backup_job", {}), "recovery_points": read_with_backoff(lambda: bk.list_recovery_points_by_backup_vault(BackupVaultName=VAULT), "Backup list-recovery-points").get("RecoveryPoints", []),
               "protected_resources": read_with_backoff(lambda: bk.list_protected_resources(), "Backup list-protected-resources").get("Results", []), "volumes": self.svm_volumes(), "queue": self.queue(),
               "restore_test_volumes_left": self.state.get("restore_test_volumes_left", []), "client": self.state.get("client", {}), "datasets": self.state.get("datasets", {})}  # fmt: skip
        path = self.base / f"export-state-m3{SUFFIX}.json"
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
        v = r["timings"].get("restore_job_seconds", r["timings"].get("backup_create_seconds"))
        if r["result"] == "ok" and v is not None:
            groups.setdefault(r["variance"]["group"], []).append(float(v))
    return {g: {"n": len(v), "min": min(v), "median": statistics.median(v), "max": max(v)} for g, v in groups.items()}
def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("command", choices=["dry-run", "run", "inspect", "export", "teardown", "verify", "status"])
    p.add_argument("--stages", default="")
    p.add_argument("--plan-id")
    p.add_argument("--role-arn", default=os.environ.get("P5_M3_ROLE_ARN", ""))
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    if MID == PLACEHOLDER_MID:
        print("P5_M3_MID is not set (the form is p5-m3-<YYYYMMDD>)", file=sys.stderr)
        return 2
    stages = parse_stages(args.stages) if args.stages else []
    if args.command in {"dry-run", "run"} and ({"source", "rt"} & set(stages or ["source", "rt"])) and not re.fullmatch(r"arn:aws:iam::\d{12}:role/[A-Za-z0-9+=,.@_/-]+", args.role_arn):
        print("--role-arn (or P5_M3_ROLE_ARN) must be the IAM role ARN of the restore role (the stack output RestoreRoleArn)", file=sys.stderr)
        return 2
    pr = M3(dry=args.command == "dry-run", stages=stages, role_arn=args.role_arn, plan_id=args.plan_id)
    try:
        if args.command == "status":
            print(json.dumps({"blocks": pr.state.get("blocks", {}), "cost_usd_m3": pr.state.get("cost_usd"), "cost_usd_all": pr.shared.spent(), "failures": pr.state.get("failures", {}),
                              "backup_job": pr.state.get("backup_job"), "summary": summary(pr.raw)}, indent=1, default=str))  # fmt: skip
        elif args.command == "inspect":
            pr.open_session()
            bk = pr.backup()
            print(json.dumps({"volumes": pr.svm_volumes(), "queue": pr.queue(), "plans": bk.list_restore_testing_plans().get("RestoreTestingPlans", []),
                              "recovery_points": bk.list_recovery_points_by_backup_vault(BackupVaultName=VAULT).get("RecoveryPoints", []), "load": pr.check_load()}, default=str))  # fmt: skip
        elif args.command in {"dry-run", "run"}:
            pr.dry = True
            if not pr.state.get("ami") or args.command == "dry-run":
                pr.state["ami"] = pr.sess.client("ssm").get_parameter(Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64")["Parameter"]["Value"]
                svm = pr.sess.client("fsx").describe_storage_virtual_machines(StorageVirtualMachineIds=[pr.baseline["fsxsvm03_users"]["svm_id"]])["StorageVirtualMachines"][0]
                pr.state["nfs_dns"] = svm["Endpoints"]["Nfs"]["DNSName"]
                pr.state["git_sha"] = os.environ.get("P5_GIT_SHA") or subprocess.run(["git", "rev-parse", "HEAD"], stdin=subprocess.DEVNULL, capture_output=True, text=True, cwd=m0.REPO, check=False).stdout.strip() or "unknown"  # noqa: S603, S607
                pr.state["aws_cli"] = subprocess.run(["aws", "--version"], stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False).stdout.split()[0]  # noqa: S603, S607
                pr.state["account_id"] = pr.sess.client("sts").get_caller_identity()["Account"]
                pr.save_state()
            pr.sequence()
            pid = guards.plan_id(pr.plan_ops())
            head = [f"# protected resource of every selection: {arn_symbol(VOL)} = the ResourceARN of the volume {VOL}, which the 'source' stage creates (bound at run time; explicit ARN, no wildcard, no tag condition)",
                    f"# recovery-point vault: {pr.vault_arn}"]  # fmt: skip
            text = "\n".join(head + [f"{n + 1:03d} {x['label']}: {ops.render({k: v for k, v in x.items() if k != 'label'})[:300]}" for n, x in enumerate(pr.plan)])
            if args.command == "dry-run":
                (pr.base / f"dryrun-m3-{pid[:8]}.txt").write_text(text + f"\nplan_id={pid}\nsteps={len(pr.plan)}\n")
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
            if stages != ["stack"]:  # the stack stage (maintainer's terminal) neither reads nor writes the file system; the driver takes the "before" counts at its own start
                pr.open_session()
                pr.client.poll_interval = 2.0  # type: ignore[union-attr]
                pr.state.setdefault("queue_before", pr.queue())
                pr.state.setdefault("volumes_before", pr.svm_volumes())
                pr.state.setdefault("backups_before", len(pr.sess.client("fsx").describe_backups(Filters=[{"Name": "file-system-id", "Values": [pr.fs_id]}])["Backups"]))
                pr.state.setdefault("recovery_points_before", len(pr.backup().list_recovery_points_by_backup_vault(BackupVaultName=VAULT).get("RecoveryPoints", [])))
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
            left = sorted(n for n in pr.volume_names() if guards.is_restore_test_volume(n))
            print(json.dumps({"complete": v.complete, "still_present": v.still_present, "queue_p5m": q, "restore_test_volumes": left}))
            return 0 if v.complete and not q and not left else 1
    except RecordError as exc:
        print(f"record error: {exc}", file=sys.stderr)
        return 2
    finally:
        pr.close_session()
    return 0
if __name__ == "__main__":
    raise SystemExit(main())
