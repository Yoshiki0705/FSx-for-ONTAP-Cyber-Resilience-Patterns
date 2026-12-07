"""Stand-alone tool of the Measurement_Client (stdlib and, for ``s3-probes``, boto3; no credentials of its own).
The driver copies this file and ``evidence.py`` to ``/root/p6f/`` once (through SSM Run Command) and then calls it with short commands::
    python3.11 /root/p6f/client_probe.py <action> '<json params>'
Every action prints one JSON line last (``{"ok": ..., ...}``). Times are the client's clock, ISO 8601 UTC with milliseconds, taken just
before the request is sent and just after the response returns; the driver compares them with the sources' own times.
Actions: ``s3-probes`` (FM1), ``nfs-ops`` (FM2), ``chrony`` (the clock check), ``hash-tree`` / ``verify-tree`` / ``tamper`` /
``log-op`` (FM5). Nothing here deletes anything outside the directories named in the parameters, which are under ``/mnt/p6f`` or ``/tmp/p6f``.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess  # noqa: S404 - fixed argument lists
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ALLOWED_ROOTS = ("/mnt/p6f", "/tmp/p6f", "/var/tmp/p6f")  # noqa: S108 - the client's own scratch directories (/tmp is a RAM tmpfs on the client)
def _roots() -> tuple[str, ...]:
    return tuple(x for r in ALLOWED_ROOTS for x in (r, os.path.realpath(r)))
def now_iso() -> str:
    t = time.time()
    return datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{int((t % 1) * 1000):03d}Z"
def under_roots(path: str) -> str:
    real = os.path.realpath(path)
    if not any(real == r or real.startswith(r + "/") for r in _roots()):
        raise SystemExit(f"{path!r} is outside {ALLOWED_ROOTS}")
    return real
def timed(fn: Any) -> tuple[str, str, Any, str | None]:
    """``(sent, returned, result, error_code)``; an AWS or OS error is data, not an exception."""
    sent = now_iso()
    try:
        result, code = fn(), None
    except Exception as exc:  # noqa: BLE001 - the error code is what the probe records
        result = None
        resp = getattr(exc, "response", None)
        code = (resp or {}).get("Error", {}).get("Code") if isinstance(resp, dict) else None
        code = code or type(exc).__name__
    return sent, now_iso(), result, code
def s3_probes(p: dict[str, Any]) -> dict[str, Any]:
    """The 11 operations of one FM1 round, with the allowed and the denied role (Requirement 10.1)."""
    import boto3  # noqa: PLC0415

    sts = boto3.client("sts", region_name=p["region"])
    def client(role_arn: str, name: str) -> Any:
        c = sts.assume_role(RoleArn=role_arn, RoleSessionName=name)["Credentials"]
        return boto3.client("s3", region_name=p["region"], aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"], aws_session_token=c["SessionToken"])
    allowed, denied = client(p["allowed_role_arn"], f"p6f-{p['prefix']}-a"), client(p["denied_role_arn"], f"p6f-{p['prefix']}-d")
    ap, pre = p["ap_arn"], p["prefix"]
    key, mpu = f"{pre}_obj", f"{pre}_mpu"
    out: list[dict[str, Any]] = []
    def run(op: str, principal: str, k: str, fn: Any) -> None:
        sent, returned, res, code = timed(fn)
        nbytes = len(res["Body"].read()) if isinstance(res, dict) and "Body" in res and res["Body"] else None
        out.append({"op": op, "principal": principal, "key": k, "sent_at": sent, "returned_at": returned, "error_code": code, "bytes": nbytes})
    body = os.urandom(4096)
    run("PutObject", "allowed", key, lambda: allowed.put_object(Bucket=ap, Key=key, Body=body))
    def multipart() -> None:
        up = allowed.create_multipart_upload(Bucket=ap, Key=mpu)["UploadId"]
        parts = [{"ETag": allowed.upload_part(Bucket=ap, Key=mpu, UploadId=up, PartNumber=n, Body=os.urandom(5 * 1024 * 1024))["ETag"], "PartNumber": n} for n in (1, 2, 3)]
        allowed.complete_multipart_upload(Bucket=ap, Key=mpu, UploadId=up, MultipartUpload={"Parts": parts})
    run("MultipartUpload", "allowed", mpu, multipart)
    run("GetObject", "allowed", key, lambda: allowed.get_object(Bucket=ap, Key=key))
    run("RangeGetObject", "allowed", key, lambda: allowed.get_object(Bucket=ap, Key=key, Range="bytes=0-99"))
    run("HeadObject", "allowed", key, lambda: allowed.head_object(Bucket=ap, Key=key))
    run("ListObjectsV2", "allowed", pre, lambda: allowed.list_objects_v2(Bucket=ap, Prefix=pre))
    run("GetObject404", "allowed", f"{pre}_absent", lambda: allowed.get_object(Bucket=ap, Key=f"{pre}_absent"))
    run("DeniedListObjectsV2", "denied", pre, lambda: denied.list_objects_v2(Bucket=ap, Prefix=pre))
    run("DeniedGetObject", "denied", key, lambda: denied.get_object(Bucket=ap, Key=key))
    run("DeleteObject", "allowed", key, lambda: allowed.delete_object(Bucket=ap, Key=key))
    run("DeleteObject", "allowed", mpu, lambda: allowed.delete_object(Bucket=ap, Key=mpu))
    return {"ok": True, "ops": out}
def nfs_ops(p: dict[str, Any]) -> dict[str, Any]:
    """Create, write, read, rename, delete, chmod, chown and stat on one NFS mount, one unique file name per operation (FM2)."""
    root = Path(under_roots(p["mount"]))
    pre = p["prefix"]
    a, b = root / f"{pre}_a", root / f"{pre}_b"
    out: list[dict[str, Any]] = []
    def run(op: str, path: Path, fn: Any) -> None:
        sent, returned, _, code = timed(fn)
        out.append({"op": op, "key": path.name, "sent_at": sent, "returned_at": returned, "error_code": code})
    run("create", a, lambda: a.touch())
    run("write", a, lambda: a.write_bytes(os.urandom(4096)))
    run("read", a, lambda: a.read_bytes())
    run("rename", b, lambda: a.rename(b))
    run("chmod", b, lambda: os.chmod(b, 0o640))
    run("chown", b, lambda: os.chown(b, p.get("uid", 0), p.get("gid", 0)))
    run("stat", b, lambda: os.stat(b))
    run("delete", b, lambda: b.unlink())
    denied = root / f"{pre}_denied"
    denied.write_bytes(b"x")
    os.chmod(denied, 0o600)
    uid = int(p.get("denied_uid", 65534))
    def denied_read() -> None:
        pid = os.fork()
        if pid == 0:
            try:
                os.setuid(uid)
                denied.read_bytes()
                os._exit(0)
            except OSError:
                os._exit(13)
        _, status = os.waitpid(pid, 0)
        if os.waitstatus_to_exitcode(status) != 13:
            raise PermissionError("the read was expected to be refused")
    sent, returned, _, code = timed(denied_read)
    out.append({"op": "denied-read", "key": denied.name, "sent_at": sent, "returned_at": returned, "error_code": code})
    denied.unlink()
    return {"ok": True, "ops": out}
def nfs_writes(p: dict[str, Any]) -> dict[str, Any]:
    """``count`` unique files written ``gap_seconds`` apart, with the file's own modification time read back (FM4)."""
    root = Path(under_roots(p["mount"]))
    out: list[dict[str, Any]] = []
    for i in range(1, int(p["count"]) + 1):
        f = root / f"{p['prefix']}_w{i:03d}"
        sent, returned, _, code = timed(lambda f=f: f.write_bytes(os.urandom(512)))
        mtime = datetime.fromtimestamp(os.stat(f).st_mtime, UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        out.append({"op": "write", "key": f.name, "sent_at": sent, "returned_at": returned, "error_code": code, "mtime": mtime})
        time.sleep(float(p.get("gap_seconds", 3)))
    for i in range(1, int(p["count"]) + 1):
        (root / f"{p['prefix']}_w{i:03d}").unlink()
    return {"ok": True, "ops": out}
CHRONY_LIMIT_MS = 50.0  # the approved limit (approval #6); the driver checks the same value
CHRONY_WAIT_SECONDS = 900
CHRONY_POLL_SECONDS = 15
def chrony(p: dict[str, Any]) -> dict[str, Any]:
    """The clock offset from ``chronyc tracking``. A client just started is still slewing (the first FM1 round read -54 ms), so this
    reads again every 15 s for up to 15 minutes until the offset is within the limit, and returns the last reading either way."""
    deadline = time.monotonic() + float(p.get("wait_seconds", CHRONY_WAIT_SECONDS))
    samples: list[float] = []
    while True:
        text = subprocess.run(["chronyc", "tracking"], capture_output=True, text=True, timeout=20, check=False).stdout  # noqa: S603, S607
        m = re.search(r"System time\s*:\s*([0-9.]+) seconds (fast|slow)", text)
        if not m:
            return {"ok": False, "error": "chronyc tracking printed no system time"}
        ms = round(float(m.group(1)) * 1000 * (1 if m.group(2) == "fast" else -1), 3)
        samples.append(ms)
        if abs(ms) <= CHRONY_LIMIT_MS or time.monotonic() >= deadline:
            return {"ok": True, "offset_ms": ms, "readings": len(samples), "first_offset_ms": samples[0], "text": text[:600]}
        time.sleep(CHRONY_POLL_SECONDS)
def _evidence() -> Any:
    sys.path.insert(0, str(HERE))
    import evidence  # noqa: PLC0415

    return evidence
def hash_tree(p: dict[str, Any]) -> dict[str, Any]:
    ev = _evidence()
    root = under_roots(p["root"])
    t0 = time.monotonic()
    manifest = ev.build_manifest(root, clock_source=p["clock_source"], source=p["source"])
    seconds = round(time.monotonic() - t0, 3)
    out = Path(under_roots(p["manifest_out"]))
    out.write_text(json.dumps(manifest, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    sums = out.with_suffix(".sha256")
    sums.write_bytes(ev.render_sha256sum(manifest))
    total = sum(int(f.get("size", 0)) for f in manifest["files"])
    return {"ok": True, "root_sha256": manifest["root_sha256"], "files": len(manifest["files"]), "bytes": total, "hash_seconds": seconds,
            "manifest_sha256": hashlib.sha256(out.read_bytes()).hexdigest(), "created_at": manifest["created_at"]}  # fmt: skip
def verify_tree(p: dict[str, Any]) -> dict[str, Any]:
    ev = _evidence()
    manifest = json.loads(Path(under_roots(p["manifest"])).read_text(encoding="utf-8"))
    t0 = time.monotonic()
    res = ev.verify_manifest(manifest, under_roots(p["root"]))
    return {"ok": True, "verified": bool(res.ok), "root_ok": bool(res.root_ok), "modified": len(res.modified), "missing": len(res.missing), "extra": len(res.extra),
            "verify_seconds": round(time.monotonic() - t0, 3)}  # fmt: skip
def tamper(p: dict[str, Any]) -> dict[str, Any]:
    """Copy a few files of the clone to scratch, build a manifest, change one thing, verify: the verdict must be 'not ok' (Requirement 13.5)."""
    ev = _evidence()
    scratch = Path(under_roots(p["scratch"]))
    shutil.rmtree(scratch, ignore_errors=True)
    scratch.mkdir(parents=True)
    src = Path(under_roots(p["root"]))
    files = sorted(f for f in src.rglob("*") if f.is_file())[: int(p.get("files", 5))]
    for f in files:
        shutil.copy2(f, scratch / f.name)
    manifest = ev.build_manifest(str(scratch), clock_source="client", source={"kind": "tamper-scratch"})
    results = {"control_unchanged_ok": bool(ev.verify_manifest(manifest, str(scratch)).ok)}
    victim = scratch / files[0].name
    # one byte changed in place and put back; the files are 1 GiB each, so nothing reads a whole file into memory (a 1 GiB read and a
    # 1 GiB rewrite into a RAM /tmp killed the process on a 4 GiB client, 2026-11-30)
    with open(victim, "r+b") as fh:
        first = fh.read(1)
        fh.seek(0)
        fh.write(bytes([first[0] ^ 1]))
    results["flip_one_byte_detected"] = not ev.verify_manifest(manifest, str(scratch)).ok
    with open(victim, "r+b") as fh:
        fh.write(first)
    aside = scratch.parent / f"{scratch.name}_aside_{victim.name}"
    victim.rename(aside)
    results["delete_detected"] = not ev.verify_manifest(manifest, str(scratch)).ok
    aside.rename(victim)
    (scratch / f"{files[0].name}_added").write_bytes(b"x")
    results["add_detected"] = not ev.verify_manifest(manifest, str(scratch)).ok
    shutil.rmtree(scratch, ignore_errors=True)
    return {"ok": True, **results}
def log_op(p: dict[str, Any]) -> dict[str, Any]:
    ev = _evidence()
    entry = ev.append_entry(Path(under_roots(p["log"])), actor_ref=p["actor_ref"], role=p["role"], action=p["action"], target=p["target"], target_sha256=p["target_sha256"])
    return {"ok": True, "entry_sha256": entry["entry_sha256"], "seq": entry["seq"]}
ACTIONS = {"s3-probes": s3_probes, "nfs-ops": nfs_ops, "nfs-writes": nfs_writes, "chrony": chrony, "hash-tree": hash_tree, "verify-tree": verify_tree, "tamper": tamper, "log-op": log_op}
def main(argv: list[str]) -> int:
    action = argv[1]
    params = json.loads(argv[2]) if len(argv) > 2 else {}
    if action not in ACTIONS:
        print(json.dumps({"ok": False, "error": f"unknown action {action}"}))
        return 2
    print(json.dumps(ACTIONS[action](params)))
    return 0
if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
