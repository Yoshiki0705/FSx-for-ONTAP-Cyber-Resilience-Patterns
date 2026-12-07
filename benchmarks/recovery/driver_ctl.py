"""Maintainer-side control of the driver instance (code delivery, state sync, commands).

Runs on the maintainer's machine with the SSO session. The driver instance has no SSO: its role
reads one secret and the AWS actions the driver uses. Code and state travel through the stack's
private bucket; the code tarball hash is sent over SSM (a different channel from S3) and checked
on the instance before anything is extracted.

Usage (``P5_PRIVATE_DIR`` must be set; bucket and instance come from the driver stack outputs)::

    python -m benchmarks.recovery.driver_ctl package
    python -m benchmarks.recovery.driver_ctl install  --stack S --mid MID --secret-arn ARN [--env P5_KEY=VALUE ...]
    python -m benchmarks.recovery.driver_ctl push     --stack S --mid MID
    python -m benchmarks.recovery.driver_ctl exec     --stack S -- dry-run MID module stages
    python -m benchmarks.recovery.driver_ctl pull     --stack S --mid MID
    python -m benchmarks.recovery.driver_ctl logs     --stack S --unit p5-m2 [--lines 40]

``--phase phase6`` (default ``phase5``) selects the third pillar: the tarball also carries
``benchmarks/forensics``, state and records go under ``measurements/phase6``, and the driver reads the
cluster identity and certificate fingerprint from ``measurements/phase5/environment-baseline.json``
(the same file system). The same template, instance script and secret scope serve both pillars; each
pillar has its own stack (the role's tag condition is the stack's MeasurementId).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import subprocess  # noqa: S404 - aws CLI with an argument list, never a shell
import sys
import tarfile
import time
from pathlib import Path

from benchmarks.recovery.common import REPO_ROOT, private_dir

REGION = "ap-northeast-1"
PHASES = ("phase5", "phase6")
BASELINE_PHASE = "phase5"  # the cluster identity and certificate pin are recorded once, for both pillars
PACKAGE_PATHS = ("benchmarks/__init__.py", "benchmarks/recovery", "solutions/__init__.py", "solutions/shared", "scripts/check_sensitive_patterns.py", "scripts/recovery", "templates/recovery-measurement-client.yaml")
PHASE_EXTRA_PATHS = {
    "phase5": (),
    "phase6": ("benchmarks/forensics", "docs/agent/recovery-point-record.schema.json"),
}
EXCLUDE_PARTS = {"__pycache__", "results", ".pytest_cache"}
INSTANCE_SCRIPT = "/opt/p5/code/current/scripts/recovery/driver-instance.sh"
EXTRA_ENV = re.compile(r"P5_[A-Z0-9_]+=[A-Za-z0-9_:/.,+=@-]+")  # extra lines of /etc/p5/driver.env (M3: P5_M3_MID, P5_M3_ROLE_ARN); no shell metacharacter
def extra_env(items: list[str]) -> list[str]:
    """Validate ``--env KEY=VALUE`` items; the instance script checks them again before it writes them."""
    for item in items:
        if not EXTRA_ENV.fullmatch(item):
            raise SystemExit(f"--env {item!r} is not P5_<NAME>=<value> with only letters, digits and _:/.,+=@-")
    return items


def _aws(*argv: str, capture: bool = True) -> str:
    proc = subprocess.run(["aws", *argv, "--region", REGION], capture_output=capture, text=True, check=False, stdin=subprocess.DEVNULL)  # noqa: S603, S607
    if proc.returncode != 0:
        raise SystemExit(f"aws {' '.join(argv[:2])} failed: {proc.stderr.strip()[:400]}")
    return proc.stdout


def stack_outputs(stack: str) -> dict[str, str]:
    """``{OutputKey: OutputValue}`` of the driver stack."""
    out = json.loads(_aws("cloudformation", "describe-stacks", "--stack-name", stack, "--query", "Stacks[0].Outputs", "--output", "json"))
    return {o["OutputKey"]: o["OutputValue"] for o in out}


def package(dest_dir: Path, phase: str = "phase5") -> tuple[Path, str]:
    """Build a reproducible tarball of the files the driver needs; return it and its SHA-256."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    files: list[Path] = []
    for rel in (*PACKAGE_PATHS, *PHASE_EXTRA_PATHS[phase]):
        path = REPO_ROOT / rel
        if path.is_file():
            files.append(path)
        else:
            files += [f for f in sorted(path.rglob("*")) if f.is_file() and not (EXCLUDE_PARTS & set(f.relative_to(REPO_ROOT).parts)) and f.suffix != ".pyc"]
    tmp = dest_dir / "code.tar"
    with tarfile.open(tmp, "w") as tar:
        for f in files:
            info = tar.gettarinfo(str(f), arcname=str(f.relative_to(REPO_ROOT)))
            info.mtime, info.uid, info.gid, info.uname, info.gname = 0, 0, 0, "", ""
            with f.open("rb") as fh:
                tar.addfile(info, fh)
    gz = dest_dir / "code.tar.gz"
    with tmp.open("rb") as src, gz.open("wb") as raw:
        import gzip

        with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as out:
            out.write(src.read())
    tmp.unlink()
    return gz, hashlib.sha256(gz.read_bytes()).hexdigest()


def send(instance: str, commands: list[str], *, wait: bool = True, timeout: int = 1500) -> dict[str, str]:
    """Run shell commands on the instance through SSM Run Command; return Status, stdout and stderr."""
    params = json.dumps({"commands": commands, "executionTimeout": [str(timeout)]})
    cid = json.loads(_aws("ssm", "send-command", "--instance-ids", instance, "--document-name", "AWS-RunShellScript", "--parameters", params, "--query", "Command.CommandId", "--output", "json"))
    if not wait:
        return {"Status": "Sent", "CommandId": cid}
    deadline = time.monotonic() + timeout + 60
    while time.monotonic() < deadline:
        time.sleep(3)
        proc = subprocess.run(["aws", "ssm", "get-command-invocation", "--command-id", cid, "--instance-id", instance, "--region", REGION, "--output", "json"], capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL)  # noqa: S603, S607
        if proc.returncode != 0:
            continue  # the invocation is not visible yet
        inv = json.loads(proc.stdout)
        if inv["Status"] in {"Success", "Failed", "Cancelled", "TimedOut"}:
            return {"Status": inv["Status"], "stdout": inv.get("StandardOutputContent", ""), "stderr": inv.get("StandardErrorContent", ""), "CommandId": cid}
    raise SystemExit("the command did not finish in time")


def _filters(mid: str, phase: str = "phase5") -> list[str]:
    if phase != "phase5":  # records of one measurement only; the baseline and the shared cost ledger stay with phase5
        return ["--exclude", "*", "--include", f"{mid}/*"]
    return ["--exclude", "*", "--include", "environment-baseline.json", "--include", "cost-ledger.json", "--include", f"{mid}/*"]
def _baseline_only() -> list[str]:
    return ["--exclude", "*", "--include", "environment-baseline.json"]
def _on_instance(phase: str, command: str) -> str:
    """Prefix an instance-script call with the phase it works on (the default needs no prefix)."""
    return command if phase == "phase5" else f"P5_PHASE=measurements/{phase} {command}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=["package", "install", "push", "pull", "exec", "logs"])
    ap.add_argument("--stack")
    ap.add_argument("--mid")
    ap.add_argument("--secret-arn")
    ap.add_argument("--phase", choices=PHASES, default="phase5")
    ap.add_argument("--env", action="append", default=[], help="extra P5_KEY=VALUE line for /etc/p5/driver.env (repeatable)")
    ap.add_argument("--unit", default="p5-m2")
    ap.add_argument("--lines", type=int, default=40)
    ap.add_argument("rest", nargs="*")
    args = ap.parse_args(argv)
    work = private_dir() / "measurements" / "phase5" / "driver-package"
    if args.command == "package":
        gz, sha = package(work, args.phase)
        print(f"{gz} sha256={sha}")
        return 0
    out = stack_outputs(args.stack)
    bucket, instance = out["ArtifactBucketName"], out["InstanceId"]
    priv_phase = private_dir() / "measurements" / args.phase
    s3_phase = f"s3://{bucket}/private/measurements/{args.phase}"
    if args.command == "install":
        if not re.fullmatch(r"arn:aws:secretsmanager:[a-z0-9-]+:\d{12}:secret:[A-Za-z0-9/_+=.@-]+", args.secret_arn or ""):
            # an empty value once went in from a file /tmp had lost: the driver then could not reach ONTAP at all
            print("--secret-arn must be the full ARN of the file system's fsxadmin secret", file=sys.stderr)
            return 2
        gz, sha = package(work, args.phase)
        _aws("s3", "cp", str(gz), f"s3://{bucket}/code/{sha}.tar.gz", "--only-show-errors", capture=False)
        git_sha = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=False, cwd=REPO_ROOT, stdin=subprocess.DEVNULL).stdout.strip() or "unknown"  # noqa: S603, S607
        cmds = [
            "set -euo pipefail",
            f"aws s3 cp s3://{bucket}/code/{sha}.tar.gz /tmp/code.tar.gz --only-show-errors",
            f"echo '{sha}  /tmp/code.tar.gz' | sha256sum -c -",
            f"mkdir -p /opt/p5/code/{sha}",
            f"tar xzf /tmp/code.tar.gz -C /opt/p5/code/{sha}",
            _on_instance(args.phase, f"bash /opt/p5/code/{sha}/scripts/recovery/driver-instance.sh setup {sha} {bucket} {shlex.quote(args.secret_arn)} {git_sha} " + " ".join(shlex.quote(x) for x in extra_env(args.env))),
        ]
        res = send(instance, cmds)
        print(json.dumps({"status": res["Status"], "code_sha256": sha, "git_sha": git_sha}))
        print(res["stdout"][-1500:], res["stderr"][-1500:], sep="\n")
        return 0 if res["Status"] == "Success" else 1
    if args.command == "push":
        _aws("s3", "sync", str(priv_phase), s3_phase, "--only-show-errors", *_filters(args.mid, args.phase), capture=False)
        if args.phase != BASELINE_PHASE:  # read-only on the instance: the pin and the identity come from the shared baseline
            _aws("s3", "sync", str(private_dir() / "measurements" / BASELINE_PHASE), f"s3://{bucket}/private/measurements/{BASELINE_PHASE}", "--only-show-errors", *_baseline_only(), capture=False)
        res = send(instance, [_on_instance(args.phase, f"bash {INSTANCE_SCRIPT} pull-state {bucket}")])
        print(res["Status"], res["stderr"][-500:])
        return 0 if res["Status"] == "Success" else 1
    if args.command == "pull":
        res = send(instance, [_on_instance(args.phase, f"bash {INSTANCE_SCRIPT} sync-now {bucket}")])
        if res["Status"] != "Success":
            print(res["stderr"][-500:], file=sys.stderr)
            return 1
        _aws("s3", "sync", s3_phase, str(priv_phase), "--only-show-errors", *_filters(args.mid, args.phase), capture=False)
        (work / "logs").mkdir(parents=True, exist_ok=True)
        _aws("s3", "sync", f"s3://{bucket}/logs", str(work / "logs"), "--only-show-errors", capture=False)
        return 0
    if args.command == "exec":
        rest = args.rest[1:] if args.rest and args.rest[0] == "--" else args.rest
        res = send(instance, [_on_instance(args.phase, f"bash {INSTANCE_SCRIPT} " + " ".join(shlex.quote(x) for x in rest))])
        print(res["stdout"][-12000:])
        print(res["stderr"][-1500:], file=sys.stderr)
        return 0 if res["Status"] == "Success" else 1
    if args.command == "logs":
        res = send(instance, [f"tail -n {int(args.lines)} /var/p5/logs/{shlex.quote(args.unit)}.log", f"systemctl is-active {shlex.quote(args.unit)}.service || true"])
        print(res["stdout"])
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
