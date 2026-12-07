"""M2, Requirement 12.3 once more: when does a volume restored from an FSx backup become readable, against its ``CREATED``?

The first M2 run stopped the client during each restore (decision (b)), so the first read came about 21 s after ``CREATED`` and the two
could not be told apart. Here the client keeps trying while the restore runs:

* one 1 GiB large-file source volume ``p5m_m2r_src`` in ``fsxsvm03``, written by the gate client with the dataset tool (its manifest
  stays on the client), one FSx backup of it (``create-backup``),
* four times: ``create-volume-from-backup`` (T_request) as ``p5m_m2r_r<n>``; the maintainer's terminal polls the FSx API every 5 s for
  ``CREATED`` (T_created, 5 s resolution); the client tries ``mount`` every 1 s and, once mounted, the quick check (head and tail hashes)
  every 1 s (T_first_read, T_quick_ok), then the full SHA-256 check (T_full_ok); the volume is then deleted (``SkipFinalBackup=true``).
* then the backup and the source volume are deleted.

The operator's and the client's clocks both follow the Amazon Time Sync Service (chrony); the record keeps each time with its clock.
Run from the maintainer's terminal: ``python -m benchmarks.recovery.m2_readable run``.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from datetime import UTC, datetime
from typing import Any

from benchmarks.recovery.common import baseline_value, private_dir
from benchmarks.recovery.gate_lag_restore import Refused, aws, gate_client_id, iso, parse_time, ssm, svm_info

logger = logging.getLogger("p5-m2r")
MID = "p5-m2-20261120"
SRC = "p5m_m2r_src"
REPS = 4
PY, TOOL = "python3.11", "/root/p5m_gate_client.py"
MANIFEST = "/root/p5m_m2r.manifest.json"
GIB = 1024**3
POLL = 5


def base() -> Any:
    return private_dir() / "measurements" / "phase5" / MID


def client_probe_commands(dns: str, name: str, limit_s: int) -> list[str]:
    """One client command: try the mount every second, then the quick check every second, then the full check; print UTC times."""
    mnt = f"/mnt/{name}"
    loop = (
        f"mkdir -p {mnt}; T0=$(date -u +%s.%N); MOUNTED=; QUICK=; end=$(( $(date +%s) + {limit_s} )); "
        f"while [ $(date +%s) -lt $end ]; do "
        f"if [ -z \"$MOUNTED\" ]; then if mount -t nfs -o nfsvers=4.1,ro,soft,timeo=10,retrans=1 {dns}:/{name} {mnt} 2>/dev/null; then MOUNTED=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ); echo MOUNTED $MOUNTED; fi; fi; "
        f"if [ -n \"$MOUNTED\" ] && [ -z \"$QUICK\" ]; then if [ -s {mnt}/ds/d00000/f0000000.bin ]; then echo FIRST_READ $(date -u +%Y-%m-%dT%H:%M:%S.%NZ); "
        f"if {PY} {TOOL} quick_check {mnt}/ds {MANIFEST} >/tmp/m2r_quick.json 2>/dev/null; then QUICK=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ); echo QUICK_OK $QUICK; break; fi; fi; fi; "
        f"sleep 1; done; "
        # residual P2-M2-06: the full check reads after an unmount, a drop of the client's page cache and a new mount, so no byte comes from the client's cache
        f"cd /; umount {mnt} || true; sync; echo 3 > /proc/sys/vm/drop_caches; echo CACHE_DROPPED $(date -u +%Y-%m-%dT%H:%M:%S.%NZ); "
        f"mount -t nfs -o nfsvers=4.1,ro {dns}:/{name} {mnt}; "
        f"echo FULL_START $(date -u +%Y-%m-%dT%H:%M:%S.%NZ); {PY} {TOOL} full_check {mnt}/ds {MANIFEST} || true; echo FULL_END $(date -u +%Y-%m-%dT%H:%M:%S.%NZ); "
        f"cd /; umount {mnt} || true; rmdir {mnt} || true"
    )
    return [loop]


def parse_probe(stdout: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for line in stdout.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] in {"MOUNTED", "FIRST_READ", "QUICK_OK", "CACHE_DROPPED", "FULL_START", "FULL_END"}:
            out.setdefault(parts[0].lower(), parts[1])
        elif line.strip().startswith("{") and '"action"' in line:
            try:
                out["full_check"] = json.loads(line)
            except ValueError:
                pass
    return out


def utc(text: str) -> datetime:
    """An ISO UTC time with up to nine fraction digits (``date +%N``) or an offset, as an aware datetime (microseconds)."""
    t = text.strip().replace("Z", "+00:00")
    if "." in t:
        head, rest = t.split(".", 1)
        frac = rest[: len(rest) - len(rest.lstrip("0123456789"))]  # the leading digits only; the offset follows them
        tz = rest[len(frac):] or "+00:00"
        t = f"{head}.{frac[:6].ljust(6, '0')}{tz}"
    return parse_time(t)


def seconds(a: str | None, b: str | None) -> float | None:
    if not a or not b:
        return None
    return round((utc(b) - utc(a)).total_seconds(), 2)


def volume(name: str, fs_id: str) -> dict[str, Any] | None:
    vols = [v for v in aws(["fsx", "describe-volumes", "--filters", f"Name=file-system-id,Values={fs_id}"])["Volumes"] if v["Name"] == name and v["Lifecycle"] != "DELETING"]
    return vols[0] if vols else None


def wait_volume(name: str, fs_id: str, limit: int = 4 * 3600) -> tuple[dict[str, Any], str]:
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        v = volume(name, fs_id)
        if v and v["Lifecycle"] == "CREATED":
            return v, iso(datetime.now(UTC))
        if v and v["Lifecycle"] in {"FAILED", "MISCONFIGURED"}:
            raise RuntimeError(f"{name} is {v['Lifecycle']}")
        time.sleep(POLL)
    raise RuntimeError(f"{name} not CREATED in {limit} s")


def delete_volume(v: dict[str, Any]) -> None:
    if not v["Name"].startswith("p5m_m2r_"):
        raise Refused(f"{v['Name']} is not this measurement's volume")
    aws(["fsx", "delete-volume", "--volume-id", v["VolumeId"], "--ontap-configuration", "SkipFinalBackup=true"])
    for _ in range(120):
        if not aws(["fsx", "describe-volumes", "--volume-ids", v["VolumeId"]], check=False):
            return
        time.sleep(POLL)


def run() -> int:
    b = base()
    raw = b / "raw"
    state_path = b / "readable-state.json"
    state: dict[str, Any] = json.loads(state_path.read_text()) if state_path.exists() else {}
    def save() -> None:
        state_path.write_text(json.dumps(state, indent=1, sort_keys=True, default=str))
    fs_id = baseline_value("file_system", "id")
    svm_id, dns = svm_info()
    client = gate_client_id()
    src = volume(SRC, fs_id)
    if not src:
        aws(["fsx", "create-volume", "--volume-type", "ONTAP", "--name", SRC, "--ontap-configuration",
             json.dumps({"StorageVirtualMachineId": svm_id, "JunctionPath": f"/{SRC}", "SizeInMegabytes": 4096, "SecurityStyle": "UNIX", "SnapshotPolicy": "none", "StorageEfficiencyEnabled": False}),
             "--tags", f"Key=MeasurementId,Value={MID}", "Key=Project,Value=fsxn-cyber-resilience-patterns", "Key=Teardown,Value=required"])  # fmt: skip
        src, _ = wait_volume(SRC, fs_id)
    if not state.get("written"):
        res = ssm(client, [f"mkdir -p /mnt/{SRC}", f"mountpoint -q /mnt/{SRC} || mount -t nfs -o nfsvers=4.1 {dns}:/{SRC} /mnt/{SRC}", f"rm -rf /mnt/{SRC}/ds",
                           f"{PY} {TOOL} generate /mnt/{SRC}/ds {MANIFEST} '{json.dumps({'profile': 'large-file', 'file_size_bytes': GIB, 'file_count': 1, 'files_per_dir': 1000, 'max_mib_per_s': 64})}'",
                           "sync", "cd /", f"umount /mnt/{SRC}"], timeout_s=1800)  # fmt: skip
        if res["status"] != "Success":
            raise RuntimeError(f"the dataset was not written: {res['stderr']}")
        state["written"] = iso(datetime.now(UTC))
        save()
    if not state.get("backup_id"):
        bk = aws(["fsx", "create-backup", "--volume-id", src["VolumeId"], "--tags", f"Key=MeasurementId,Value={MID}", "Key=Name,Value=p5m_m2r_backup"])["Backup"]
        state["backup_id"] = bk["BackupId"]
        save()
    for _ in range(720):
        bk = aws(["fsx", "describe-backups", "--backup-ids", state["backup_id"]])["Backups"][0]
        if bk["Lifecycle"] == "AVAILABLE":
            break
        time.sleep(POLL)
    for n in range(1, REPS + 1):
        path = raw / f"{MID}-readable-1gib-large-file-r{n:02d}.json"
        if path.exists():
            continue
        name = f"p5m_m2r_r{n}"
        t_request = datetime.now(UTC)
        aws(["fsx", "create-volume-from-backup", "--backup-id", state["backup_id"], "--name", name, "--ontap-configuration",
             json.dumps({"StorageVirtualMachineId": svm_id, "JunctionPath": f"/{name}", "SizeInMegabytes": 4096, "StorageEfficiencyEnabled": False}),
             "--tags", f"Key=MeasurementId,Value={MID}", "Key=Teardown,Value=required"])  # fmt: skip
        # the client starts trying at once (in parallel with the operator's CREATED poll): send-command returns immediately
        params = json.dumps({"commands": ["set -e", *client_probe_commands(dns, name, 4 * 3600)], "executionTimeout": [str(5 * 3600)]})
        cid = aws(["ssm", "send-command", "--instance-ids", client, "--document-name", "AWS-RunShellScript", "--parameters", params, "--comment", "p5m m2 readable probe"])["Command"]["CommandId"]
        vol, t_created = wait_volume(name, fs_id)
        inv = None
        for _ in range(5 * 720):
            inv = aws(["ssm", "get-command-invocation", "--command-id", cid, "--instance-id", client], check=False)
            if inv and inv.get("Status") in {"Success", "Failed", "Cancelled", "TimedOut"}:
                break
            time.sleep(POLL)
        probe = parse_probe((inv or {}).get("StandardOutputContent", ""))
        t_req = iso(t_request)
        rec = {
            "schema": "p5-m2-readable/1", "mid": MID, "run_id": path.stem, "repetition": n, "of": REPS, "data_gib": 1, "profile": "large-file",
            "times": {"request": t_req, "created_seen": t_created, "mounted": probe.get("mounted"), "first_read": probe.get("first_read"),
                      "quick_ok": probe.get("quick_ok"), "cache_dropped": probe.get("cache_dropped"), "full_start": probe.get("full_start"), "full_end": probe.get("full_end")},
            "seconds": {"request_to_created_seen": seconds(t_req, t_created), "created_seen_to_first_read": seconds(t_created, probe.get("first_read")),
                        "request_to_first_read": seconds(t_req, probe.get("first_read")), "request_to_quick_ok": seconds(t_req, probe.get("quick_ok")),
                        "full_check_seconds": seconds(probe.get("full_start"), probe.get("full_end"))},
            "full_check": probe.get("full_check"), "client_status": (inv or {}).get("Status"),
            "result": "ok" if probe.get("quick_ok") and (probe.get("full_check") or {}).get("ok") else "error",
            "caveats": ["created_seen is the operator's 5 s poll of the FSx API (it can be up to 5 s late); the client's times have 1 s steps (its retry loop)",
                        "the operator's clock and the client's clock both follow chrony (Amazon Time Sync Service); their difference is not measured here",
                        "first generation SINGLE_AZ_1, 128 MBps, ONTAP 9.19.1P4; one backup restored four times (not four backups)",
                        "the full check ran after an unmount, a drop of the client's page cache (drop_caches=3) and a new mount, so its bytes came from the file system, not the client's cache"],
        }  # fmt: skip
        raw.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n")
        logger.info("%s %s created->first_read %s s", path.name, rec["result"], rec["seconds"]["created_seen_to_first_read"])
        delete_volume(vol)
    aws(["fsx", "delete-backup", "--backup-id", state["backup_id"]], check=False)
    src = volume(SRC, fs_id)
    if src:
        delete_volume(src)
    state["torn_down"] = iso(datetime.now(UTC))
    save()
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=["run"])
    ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    return run()


if __name__ == "__main__":
    sys.exit(main())
