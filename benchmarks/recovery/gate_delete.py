"""Delete the gate file system after M5X (the maintainer's approval, 2026-11-23): its volumes, its SVM, then the file system.

The gate file system served gate (c) (copies into the logically air-gapped vault) and M5X (the cross-file-system SnapMirror destination). The
third pillar does not use it, so it is deleted as soon as M5X is torn down. The recovery points in the standard and the air-gapped vaults are AWS
Backup's and stay; the file system's own automatic backups go with it (FSx DeleteFileSystem documentation).

FSx for ONTAP refuses DeleteFileSystem while volumes or SVMs exist (the DeleteFileSystem documentation: "first delete all the volumes and storage
virtual machines"), so the order is: every non-root volume (SkipFinalBackup), the SVM (its root volume goes with it), the file system. Nothing is
deleted unless every object carries the expected names and the file system carries the gate's MeasurementId tag; anything else stops the run first.

Usage (``P5_GATE_FS_ID`` set, the driver role's DeleteGateFileSystem statement)::

    python3 -m benchmarks.recovery.gate_delete dry-run | run | verify
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from collections.abc import Callable
from typing import Any

logger = logging.getLogger("gate-delete")
GATE_MID = os.environ.get("P5_GATE_MID", "p5-gate-20261121")  # the M5X second run uses a new gate file system (p5-gate-20261202)
SVM_NAME = "p5m_gate_svm"
VOLUME_PREFIXES = ("p5m_gate_", "p5m_m5x_")
POLL_SECONDS = 20
WAIT_LIMIT_SECONDS = 3600


class Refused(RuntimeError):
    """Something on the file system is not the gate's; nothing was deleted."""


def not_found(exc: BaseException) -> bool:
    return type(exc).__name__ in {"FileSystemNotFound", "VolumeNotFound", "StorageVirtualMachineNotFound"} or "NotFound" in type(exc).__name__


def inventory(fsx: Any, fs_id: str) -> dict[str, Any]:
    """The file system, its SVMs and volumes, checked against the gate's names and tag. Raises Refused on anything else."""
    try:
        fs = fsx.describe_file_systems(FileSystemIds=[fs_id])["FileSystems"][0]
    except Exception as exc:
        if not_found(exc):
            return {"file_system": None, "svms": [], "volumes": []}
        raise
    tags = {t["Key"]: t["Value"] for t in fs.get("Tags", [])}
    if tags.get("MeasurementId") != GATE_MID:
        raise Refused(f"{fs_id} does not carry MeasurementId={GATE_MID}")
    flt = [{"Name": "file-system-id", "Values": [fs_id]}]
    svms = fsx.describe_storage_virtual_machines(Filters=flt)["StorageVirtualMachines"]  # DELETING ones stay listed until they are gone
    vols = fsx.describe_volumes(Filters=flt)["Volumes"]
    if [s["Name"] for s in svms if s["Name"] != SVM_NAME]:
        raise Refused(f"SVMs other than {SVM_NAME}: {[s['Name'] for s in svms]}")
    roots = {f"{SVM_NAME}_root"}
    data = [v for v in vols if v["Name"] not in roots]
    other = [v["Name"] for v in data if not v["Name"].startswith(VOLUME_PREFIXES)]
    if other:
        raise Refused(f"volumes outside {VOLUME_PREFIXES}: {other}")
    return {"file_system": fs, "svms": svms, "volumes": data}


def plan(inv: dict[str, Any]) -> list[str]:
    if inv["file_system"] is None:
        return []
    return ([f"delete-volume {v['Name']} ({v['VolumeId']}) SkipFinalBackup=true" for v in inv["volumes"]]
            + [f"delete-storage-virtual-machine {s['Name']} ({s['StorageVirtualMachineId']})" for s in inv["svms"]]
            + [f"delete-file-system {inv['file_system']['FileSystemId']}"])  # fmt: skip


def wait_gone(check: Callable[[], bool], what: str, sleep: Callable[[float], None], now: Callable[[], float]) -> None:
    t0 = now()
    while not check():
        if now() - t0 > WAIT_LIMIT_SECONDS:
            raise RuntimeError(f"{what} still present after {WAIT_LIMIT_SECONDS} s")
        sleep(POLL_SECONDS)


def run(fsx: Any, fs_id: str, *, sleep: Callable[[float], None] = time.sleep, now: Callable[[], float] = time.monotonic) -> list[str]:
    """Delete in order and wait for each kind to be gone; returns what was sent."""
    inv = inventory(fsx, fs_id)
    sent: list[str] = []
    if inv["file_system"] is None:
        return sent
    for v in [v for v in inv["volumes"] if v.get("Lifecycle") != "DELETING"]:
        fsx.delete_volume(VolumeId=v["VolumeId"], OntapConfiguration={"SkipFinalBackup": True})
        sent.append(f"delete-volume {v['Name']}")
    wait_gone(lambda: not inventory(fsx, fs_id)["volumes"], "the gate volumes", sleep, now)
    for s in [s for s in inv["svms"] if s.get("Lifecycle") != "DELETING"]:
        fsx.delete_storage_virtual_machine(StorageVirtualMachineId=s["StorageVirtualMachineId"])
        sent.append(f"delete-storage-virtual-machine {s['Name']}")
    wait_gone(lambda: not inventory(fsx, fs_id)["svms"], "the gate SVM", sleep, now)
    fsx.delete_file_system(FileSystemId=fs_id)
    sent.append(f"delete-file-system {fs_id}")
    wait_gone(lambda: inventory(fsx, fs_id)["file_system"] is None, "the gate file system", sleep, now)
    return sent


def main(argv: list[str] | None = None, fsx: Any = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=["dry-run", "run", "verify"])
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    fs_id = os.environ.get("P5_GATE_FS_ID", "")
    if not fs_id.startswith("fs-"):
        print("P5_GATE_FS_ID is not set", file=sys.stderr)
        return 2
    if fsx is None:
        import boto3  # noqa: PLC0415

        fsx = boto3.client("fsx", region_name=os.environ.get("AWS_DEFAULT_REGION", "ap-northeast-1"))
    try:
        if args.command == "dry-run":
            print(json.dumps({"plan": plan(inventory(fsx, fs_id))}, indent=1))
        elif args.command == "run":
            print(json.dumps({"sent": run(fsx, fs_id)}))
        else:
            gone = inventory(fsx, fs_id)["file_system"] is None
            print(json.dumps({"complete": gone, "still_present": [] if gone else [fs_id]}))
            return 0 if gone else 1
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
