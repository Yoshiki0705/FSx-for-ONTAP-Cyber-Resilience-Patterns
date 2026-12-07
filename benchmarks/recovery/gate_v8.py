"""Gate experiment V8, repetitions 2 and 3: a backup of a volume on a file system encrypted with the AWS managed key, copied to the
logically air-gapped vault (the negative side of the key requirement [E-009]; repetition 1 ran on 2026-11-21, n=1).

One short-lived stack from ``templates/recovery-gate-base.yaml`` (``KeyMode=aws-managed``) holds the file system, its SVM, a standard
vault and the backup role. For each repetition: an AWS Backup backup job of one ``p5m_gate_v8`` volume into the standard vault, then a
``start-copy-job`` into the gate's logically air-gapped vault; both jobs are read to their end and recorded in ``raw/v8-r<n>.json``.
The teardown is part of the run, so the file system cannot outlive it unnoticed (repetition 1's did, by about 8 hours): the standard
vault's recovery points, the volume (``SkipFinalBackup=true``), the stack; then a read that nothing is left.
Run: ``python -m benchmarks.recovery.gate_v8 run --template <path to recovery-gate-base.yaml> --subnet <id> --sg <id>``.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from benchmarks.recovery.gate_lag_restore import Refused, aws, base_dir, iso, parse_time

logger = logging.getLogger("p5-v8")
STACK = "p5-gate-20261121-v8b"
MID = "p5-gate-20261121"
VOLUME = "p5m_gate_v8"
STD_VAULT = "p5-gate-20261121-v8b-std"
LAG_VAULT = "p5-gate-20261121-lag-vault"
REPETITIONS = (2, 3)
LAG_RETENTION_DAYS = 7  # the gate's logically air-gapped vault: MinRetentionDays = MaxRetentionDays = 7
POLL = 20


def stack_parameters(subnet: str, sg: str) -> list[str]:
    """The parameters of repetition 1's stack, with this stack's own vault name and name suffix."""
    values = {"SvmName": "p5m_gate_svm", "ProjectName": "fsxn-cyber-resilience-patterns", "SecurityGroupId": sg, "KeyMode": "aws-managed", "StorageCapacityGiB": "1024",
              "SubnetId": subnet, "ThroughputCapacity": "128", "StandardVaultName": STD_VAULT, "MeasurementId": MID, "FsNameSuffix": "v8b"}  # fmt: skip
    return [f"ParameterKey={k},ParameterValue={v}" for k, v in values.items()]


def outcome(copy_job: dict[str, Any]) -> str:
    """``refused-kms`` is the expected result (the copy of a backup that is not under a customer managed key is refused)."""
    if copy_job.get("State") == "FAILED" and copy_job.get("MessageCategory") == "KMS_KEY_ERROR":
        return "refused-kms"
    return "copied" if copy_job.get("State") == "COMPLETED" else f"other:{copy_job.get('State')}"


def wait(kind: str, job_id: str, limit: int = 3 * 3600) -> dict[str, Any]:
    deadline = time.monotonic() + limit
    while True:
        out = aws(["backup", f"describe-{kind}-job", f"--{kind}-job-id", job_id])
        job = out.get("CopyJob", out) if kind == "copy" else out
        if job.get("State") in {"COMPLETED", "FAILED", "ABORTED", "EXPIRED", "PARTIAL"}:
            return job
        if time.monotonic() > deadline:
            raise RuntimeError(f"{kind} job {job_id} not done after {limit} s")
        time.sleep(POLL)


def outputs() -> dict[str, str]:
    st = aws(["cloudformation", "describe-stacks", "--stack-name", STACK])["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in st.get("Outputs", [])}


def run(template: Path, subnet: str, sg: str) -> int:
    raw = base_dir() / "raw"
    if all((raw / f"v8-r{n}.json").exists() for n in REPETITIONS):
        logger.info("both repetitions recorded")
        return 0
    if aws(["cloudformation", "describe-stacks", "--stack-name", STACK], check=False) is None:
        aws(["cloudformation", "create-stack", "--stack-name", STACK, "--template-body", f"file://{template}", "--capabilities", "CAPABILITY_IAM",
             "--parameters", *stack_parameters(subnet, sg), "--tags", f"Key=MeasurementId,Value={MID}", "Key=Project,Value=fsxn-cyber-resilience-patterns", "Key=Teardown,Value=required"])  # fmt: skip
        logger.info("stack %s creating", STACK)
    subprocess_wait(["cloudformation", "wait", "stack-create-complete", "--stack-name", STACK])
    out = outputs()
    fs_id, svm_id, role, std = out["FileSystemId"], out["SvmId"], out["BackupRoleArn"], out["StandardVaultName"]
    if std != STD_VAULT:
        raise Refused(f"the stack's vault is {std}, not {STD_VAULT}")
    fs = aws(["fsx", "describe-file-systems", "--file-system-ids", fs_id])["FileSystems"][0]
    if "aws/fsx" not in str(fs.get("KmsKeyId", "")) and fs.get("KmsKeyId"):
        alias = aws(["kms", "list-aliases", "--key-id", fs["KmsKeyId"]])["Aliases"]
        if not any(a["AliasName"] == "alias/aws/fsx" for a in alias):
            raise Refused("the file system is not encrypted with the AWS managed key; V8 needs that key")
    vols = [v for v in aws(["fsx", "describe-volumes", "--filters", f"Name=file-system-id,Values={fs_id}"])["Volumes"] if v["Name"] == VOLUME]
    if not vols:
        aws(["fsx", "create-volume", "--volume-type", "ONTAP", "--name", VOLUME, "--ontap-configuration",
             json.dumps({"StorageVirtualMachineId": svm_id, "JunctionPath": f"/{VOLUME}", "SizeInMegabytes": 1024, "SecurityStyle": "UNIX", "SnapshotPolicy": "none", "StorageEfficiencyEnabled": False}),
             "--tags", f"Key=MeasurementId,Value={MID}", "Key=Project,Value=fsxn-cyber-resilience-patterns"])  # fmt: skip
    vol = None
    for _ in range(90):
        vols = [v for v in aws(["fsx", "describe-volumes", "--filters", f"Name=file-system-id,Values={fs_id}"])["Volumes"] if v["Name"] == VOLUME]
        if vols and vols[0]["Lifecycle"] == "CREATED":
            vol = vols[0]
            break
        time.sleep(POLL)
    if vol is None:
        raise RuntimeError(f"{VOLUME} did not become CREATED")
    lag_arn = aws(["backup", "describe-backup-vault", "--backup-vault-name", LAG_VAULT])["BackupVaultArn"]
    for n in REPETITIONS:
        path = raw / f"v8-r{n}.json"
        if path.exists():
            continue
        t1 = datetime.now(UTC)
        bjob_id = aws(["backup", "start-backup-job", "--backup-vault-name", STD_VAULT, "--resource-arn", vol["ResourceARN"], "--iam-role-arn", role,
                       "--lifecycle", "DeleteAfterDays=1", "--idempotency-token", f"{MID}-v8-r{n}-backup-b"])["BackupJobId"]  # fmt: skip
        bjob = wait("backup", bjob_id)
        rec: dict[str, Any] = {"schema": "p5-gate-v8/1", "mid": MID, "run": f"v8-r{n}", "repetition": n, "volume_gib": 1, "key": "AWS managed key (alias/aws/fsx)",
                               "backup": {"job": bjob, "operator_t1": iso(t1)}}  # fmt: skip
        if bjob.get("State") == "COMPLETED":
            t2 = datetime.now(UTC)
            cjob_id = aws(["backup", "start-copy-job", "--recovery-point-arn", bjob["RecoveryPointArn"], "--source-backup-vault-name", STD_VAULT,
                           "--destination-backup-vault-arn", lag_arn, "--iam-role-arn", role, "--idempotency-token", f"{MID}-v8-r{n}-copy-b",
                           # the vault accepts 7 days only: without this the copy inherits the backup's 1 day and is refused for the retention
                           # (INVALID_LIFECYCLE) before the key is considered, which is not V8's question (first attempt of 2026-11-28)
                           "--lifecycle", f"DeleteAfterDays={LAG_RETENTION_DAYS}"])["CopyJobId"]  # fmt: skip
            cjob = wait("copy", cjob_id)
            rec["copy"] = {"job": cjob, "operator_t2": iso(t2),
                           "seconds": round((parse_time(cjob["CompletionDate"]) - parse_time(cjob["CreationDate"])).total_seconds(), 1) if cjob.get("CompletionDate") else None}
            rec["result"] = outcome(cjob)
        else:
            rec["result"] = f"backup-{bjob.get('State')}"
        rec["caveats"] = ["the volume holds no written data; the copy refusal depends on the key, not on the data (repetition 1 had the same shape)",
                          "sample run on one short-lived first-generation file system (SINGLE_AZ_1, 128 MBps)"]
        raw.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(rec, indent=1, sort_keys=True, default=str) + "\n")
        logger.info("v8-r%s %s", n, rec["result"])
    teardown(fs_id, vol["VolumeId"])
    return 0


def subprocess_wait(argv: list[str]) -> None:
    import subprocess  # noqa: PLC0415
    subprocess.run(["aws", *argv, "--region", "ap-northeast-1"], stdin=subprocess.DEVNULL, check=True)  # noqa: S603, S607


def teardown(fs_id: str, vol_id: str) -> None:
    for rp in aws(["backup", "list-recovery-points-by-backup-vault", "--backup-vault-name", STD_VAULT])["RecoveryPoints"]:
        aws(["backup", "delete-recovery-point", "--backup-vault-name", STD_VAULT, "--recovery-point-arn", rp["RecoveryPointArn"]])
    for _ in range(60):
        if not aws(["backup", "list-recovery-points-by-backup-vault", "--backup-vault-name", STD_VAULT])["RecoveryPoints"]:
            break
        time.sleep(POLL)
    if aws(["fsx", "describe-volumes", "--volume-ids", vol_id], check=False):
        aws(["fsx", "delete-volume", "--volume-id", vol_id, "--ontap-configuration", "SkipFinalBackup=true"])
    for _ in range(90):
        if not aws(["fsx", "describe-volumes", "--volume-ids", vol_id], check=False):
            break
        time.sleep(POLL)
    aws(["cloudformation", "delete-stack", "--stack-name", STACK])
    subprocess_wait(["cloudformation", "wait", "stack-delete-complete", "--stack-name", STACK])
    left = aws(["fsx", "describe-file-systems", "--file-system-ids", fs_id], check=False)
    logger.info("teardown: stack deleted; the file system %s", "is gone" if not left else "still listed")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=["run"])
    ap.add_argument("--template", required=True, type=Path)
    ap.add_argument("--subnet", required=True)
    ap.add_argument("--sg", required=True)
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    return run(args.template, args.subnet, args.sg)


if __name__ == "__main__":
    sys.exit(main())
