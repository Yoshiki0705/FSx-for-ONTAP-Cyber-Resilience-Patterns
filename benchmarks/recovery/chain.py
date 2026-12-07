"""Unattended chain on the M3 driver instance: wait for M2, tear down M2's FSx part, run M3, stop M3's client.

Runs as the systemd unit ``p5-chain`` (see ``driver-instance.sh install-chain``). It needs neither the maintainer's terminal nor SSO.

1. wait: reads only M2's ``state-m2.json`` from M2's artifact bucket (read-only grant) every ``poll_seconds`` and logs every five minutes. M2 counts as
   finished when every block of its plan is ``done`` and its client is stopped, and the state stayed the same for ``settle_seconds``. Nothing is written
   to the file system before that. After ``max_wait_seconds`` the chain stops (exit 3) and touches nothing.
2. M2 teardown (what the driver role can do): copy M2's records, merge the cost ledger (maximum per key), mark the CloudFormation stack entries as
   remaining (the Mac deletes stacks), ``export``, ``teardown``, ``verify`` twice at least ten minutes apart, then read the volumes and backups again.
3. M3: two dry-runs; M3 starts (its own unit ``p5-m3``) only when both plan ids are equal. The chain follows the unit and the state file, then stops
   M3's client.

Exit codes: 0 finished; 3 stopped on purpose (the reason is in ``chain-state.json`` and the log; a restart does not retry it, delete the state file or
set ``phase`` after looking); anything else is an unexpected error and systemd restarts the unit (every phase can be entered again: the teardown skips what
is gone, the dry-run reads, a started M3 is only watched).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess  # noqa: S404 - argument lists only, never a shell
import sys
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from benchmarks.recovery import m2_backup_restore as m2
from benchmarks.recovery.teardown import Manifest

EXIT_STOP = 3
LOG_EVERY_SECONDS = 300
VERIFY_GAP_SECONDS = 660  # verify needs two rounds at least ten minutes apart
M2_MODULE = "benchmarks.recovery.m2_backup_restore"
M3_MODULE = "benchmarks.recovery.m3_restore_testing"
M3_UNIT = "p5-m3"
M3_STAGES = "base,source,rt,final"
PLAN_ID = re.compile(r"^plan_id=([0-9a-f]{64})(?:\s|$)", re.M)  # the driver prints "plan_id=<id> steps=<n> ..." as its last line


def expected_m2_blocks() -> list[str]:
    """Every block M2's plan runs (the base block, whose id carries a digest, is not listed)."""
    out: list[str] = []
    for key in m2.ORDER:
        out += [f"{key}:cycle:{n}" for n in range(1, m2.CYCLES + 1)]
        out += [f"{key}:restore:{i}" for i in range(1, m2.REPS + 1)]
    return out


def expected_m3_blocks() -> list[str]:
    from benchmarks.recovery import m3_restore_testing as m3  # noqa: PLC0415 - reads P5_M3_MID at import

    return [f"{m3.KEY}:source", *(f"{m3.KEY}:rt:{i}" for i in range(1, m3.REPS + 1)), f"{m3.KEY}:final"]


def m2_finished(state: dict[str, Any] | None) -> tuple[bool, str]:
    """True when every M2 block is done and the client is stopped; the second value says what is missing."""
    if not state:
        return False, "M2 state not readable"
    blocks = state.get("blocks", {})
    missing = [b for b in expected_m2_blocks() if blocks.get(b) != "done"]
    if missing:
        started = [b for b, v in blocks.items() if v == "started"]
        return False, f"{len(missing)} of {len(expected_m2_blocks())} blocks not done (running: {started or 'none'})"
    if state.get("client_up", False):
        return False, "all blocks done, the client is still up"
    return True, "all blocks done, client stopped"


def m3_finished(state: dict[str, Any] | None) -> tuple[bool, str]:
    if not state:
        return False, "M3 state not readable"
    blocks = state.get("blocks", {})
    missing = [b for b in expected_m3_blocks() if blocks.get(b) != "done"]
    return (not missing), (f"not done: {missing}" if missing else "all blocks done")


def merge_ledger(local: dict[str, Any], peer: dict[str, Any]) -> dict[str, Any]:
    """Union of the two cost ledgers; a value is never lowered (the peer's M2 total only grows)."""
    merged = dict(local.get("measurements_usd", {}))
    for key, value in peer.get("measurements_usd", {}).items():
        merged[key] = max(float(value), float(merged.get(key, 0.0)))
    return {**local, "measurements_usd": dict(sorted(merged.items()))}


def parse_plan_id(text: str) -> str | None:
    found = PLAN_ID.findall(text)
    return found[-1] if found else None


class Env(Protocol):
    def now(self) -> float: ...
    def sleep(self, seconds: float) -> None: ...
    def log(self, message: str) -> None: ...
    def peer_state(self) -> dict[str, Any] | None: ...
    def run(self, argv: list[str]) -> tuple[int, str]: ...


@dataclass
class Config:
    phase_dir: Path
    logs_dir: Path
    script: str
    peer_bucket: str
    file_system_id: str
    m3_client_stack: str
    peer_mid: str = "p5-m2-20261120"
    m3_mid: str = "p5-m3-20261120"
    poll_seconds: int = 300
    settle_seconds: int = 900
    max_wait_seconds: int = 72 * 3600
    verify_gap_seconds: int = VERIFY_GAP_SECONDS
    extra: dict[str, Any] = field(default_factory=dict)


class Stop(Exception):  # noqa: N818 - control flow: a deliberate stop with a recorded reason
    def __init__(self, phase: str, why: str) -> None:
        super().__init__(why)
        self.phase, self.why = phase, why


class Chain:
    def __init__(self, env: Env, cfg: Config) -> None:
        self.env, self.cfg = env, cfg
        self.state_path = cfg.phase_dir / "chain-state.json"
        self.m3_state_path = cfg.phase_dir / cfg.m3_mid / "state-m3.json"

    # -- state --------------------------------------------------------------------------------------------------------------------
    def load(self) -> dict[str, Any]:
        return json.loads(self.state_path.read_text()) if self.state_path.exists() else {}

    def save(self, **kw: Any) -> dict[str, Any]:
        st = self.load() | kw
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(st, indent=1, sort_keys=True))
        tmp.replace(self.state_path)
        return st

    def cli(self, *args: str) -> list[str]:
        return ["bash", self.cfg.script, *args]

    def sh(self, argv: list[str], phase: str, what: str, *, ok: tuple[int, ...] = (0,)) -> str:
        rc, out = self.env.run(argv)
        self.env.log(f"{what}: rc={rc}")
        if rc not in ok:
            self.env.log(f"{what} output tail: {out[-800:]}")
            raise Stop(f"failed:{phase}", f"{what} returned {rc}")
        return out

    def m3_state(self) -> dict[str, Any] | None:
        try:
            return json.loads(self.m3_state_path.read_text())
        except (OSError, ValueError):
            return None

    # -- phases -------------------------------------------------------------------------------------------------------------------
    def run(self) -> int:
        st = self.load()
        phase = st.get("phase", "waiting")
        if phase == "done":
            self.env.log("chain already done")
            return 0
        if phase.startswith("failed") or phase == "wait-expired":
            self.env.log(f"chain stopped earlier at {phase}; not retrying (see chain-state.json)")
            return EXIT_STOP
        try:
            if phase == "waiting":
                if "stack" not in {k for k, v in (self.m3_state() or {}).get("flags", {}).items() if v}:
                    raise Stop("failed:precondition", "M3 state has no 'stack' flag: run the stack stage from the Mac and push the state first")
                self.wait_for_m2()
                phase = "m2-teardown"
            if phase == "m2-teardown":
                self.save(phase=phase)
                self.m2_teardown()
                phase = "m2-verify"
            if phase == "m2-verify":
                self.save(phase=phase)
                self.m2_verify()
                phase = "m3-dryrun"
            if phase == "m3-dryrun":
                self.save(phase=phase)
                self.m3_dryruns()
                phase = "m3-run"
            if phase == "m3-run":
                self.save(phase=phase)
                self.m3_run()
                phase = "m3-stop-client"
            if phase == "m3-stop-client":
                self.save(phase=phase)
                self.stop_m3_client()
            self.save(phase="done")
            self.env.log("chain done")
            return 0
        except Stop as stop:
            self.save(phase=stop.phase, reason=stop.why)
            self.env.log(f"STOP {stop.phase}: {stop.why}")
            return EXIT_STOP

    def wait_for_m2(self) -> None:
        st = self.load()
        started = float(st.get("wait_started") or self.env.now())
        self.save(phase="waiting", wait_started=started)
        first: float | None = None
        last_sig = ""
        last_log = -1e9
        while True:
            state = self.env.peer_state()
            ok, why = m2_finished(state)
            now = self.env.now()
            if ok:
                sig = json.dumps({"blocks": (state or {}).get("blocks"), "client_up": (state or {}).get("client_up")}, sort_keys=True)
                if first is None or sig != last_sig:
                    first, last_sig = now, sig
                    self.env.log(f"M2 complete ({why}); settling for {self.cfg.settle_seconds} s")
                if now - first >= self.cfg.settle_seconds:
                    self.env.log("M2 complete and unchanged for the settle time; starting the M2 teardown")
                    return
            else:
                first = None
                if now - last_log >= LOG_EVERY_SECONDS:
                    self.env.log(f"waiting for M2: {why}")
            if now - last_log >= LOG_EVERY_SECONDS:
                last_log = now
            if now - started > self.cfg.max_wait_seconds:
                raise Stop("wait-expired", f"M2 did not finish within {self.cfg.max_wait_seconds} s; nothing was written")
            self.env.sleep(self.cfg.poll_seconds)

    def m2_teardown(self) -> None:
        c = self.cfg
        self.sh(self.cli("pull-peer", c.peer_bucket, c.peer_mid), "m2-teardown", "pull M2 records")
        ledger, peer = c.phase_dir / "cost-ledger.json", c.phase_dir / "cost-ledger.peer.json"
        if peer.exists():
            local = json.loads(ledger.read_text()) if ledger.exists() else {}
            ledger.write_text(json.dumps(merge_ledger(local, json.loads(peer.read_text())), indent=1))
            self.env.log("cost ledger merged (maximum per key)")
        manifest = Manifest(c.phase_dir / c.peer_mid / "teardown-manifest-m2.jsonl", c.peer_mid)
        left_for_mac = []
        for e in manifest.created():
            if e["kind"] == "stack":
                if not e.get("remaining"):
                    manifest.mark_remaining(e["entry_id"])
                left_for_mac.append(e["name"])
        self.env.log(f"stack entries left for the Mac: {left_for_mac}")
        self.sh(self.cli("cli", M2_MODULE, "export"), "m2-teardown", "M2 export")
        self.sh(self.cli("cli", M2_MODULE, "teardown"), "m2-teardown", "M2 teardown")

    def m2_verify(self) -> None:
        c = self.cfg
        verify = self.cli("cli", M2_MODULE, "verify")
        rc, out = self.env.run(verify)
        first = self.last_json(out)
        self.env.log(f"M2 verify round 1: rc={rc} {first}")
        if not first:  # no JSON line at all: the command crashed; keep its last lines (the empty {} hid a KeyError once)
            self.env.log(f"M2 verify round 1 output tail: {out[-800:]}")
        if first.get("still_present") or first.get("queue_p5m"):
            raise Stop("failed:m2-verify", f"resources still present after the teardown: {first}")
        self.env.sleep(c.verify_gap_seconds)
        rc, out = self.env.run(verify)
        second = self.last_json(out)
        self.env.log(f"M2 verify round 2: rc={rc} {second}")
        if not second:
            self.env.log(f"M2 verify round 2 output tail: {out[-800:]}")
        if rc != 0 or not second.get("complete"):
            raise Stop("failed:m2-verify", f"second verification not complete: {second}")
        vols = self.last_json(self.sh(["aws", "fsx", "describe-volumes", "--filters", f"Name=file-system-id,Values={c.file_system_id}", "--query",
                                       "Volumes[?starts_with(Name,'p5m_m2_')].[Name,Lifecycle]", "--output", "json"], "m2-verify", "list M2 volumes"), default=[])
        backs = self.last_json(self.sh(["aws", "fsx", "describe-backups", "--filters", f"Name=file-system-id,Values={c.file_system_id}", "--query",
                                        f"Backups[?Tags[?Key=='MeasurementId' && Value=='{c.peer_mid}']].BackupId", "--output", "json"], "m2-verify", "list M2 backups"), default=[])
        left_v = [v for v in vols if not (isinstance(v, list) and len(v) > 1 and v[1] == "DELETED")]
        if left_v or backs:
            raise Stop("failed:m2-verify", f"M2 volumes {left_v} or backups {backs} still exist")
        self.env.log("M2 volumes and backups: none left (stacks remain for the Mac)")

    @staticmethod
    def last_json(text: str, default: Any = None) -> Any:
        for line in reversed(text.strip().splitlines()):
            line = line.strip()
            if line[:1] in "{[":
                try:
                    return json.loads(line)
                except ValueError:
                    continue
        # a pretty-printed document
        try:
            return json.loads(text)
        except ValueError:
            return {} if default is None else default

    def m3_dryruns(self) -> None:
        c = self.cfg
        plans = []
        for n in (1, 2):
            self.sh(self.cli("dry-run", c.m3_mid, M3_MODULE, M3_STAGES), "m3-dryrun", f"M3 dry-run {n}")
            text = self.env_read(c.logs_dir / f"dryrun-{c.m3_mid}.txt")
            plans.append(parse_plan_id(text))
        self.env.log(f"M3 plan ids: {plans}")
        if not plans[0] or plans[0] != plans[1]:
            raise Stop("failed:m3-dryrun", f"the two dry-runs disagree or gave no plan id: {plans}")
        self.save(plan_id=plans[0])

    def env_read(self, path: Path) -> str:
        reader = getattr(self.env, "read_text", None)
        return reader(path) if reader else path.read_text()

    def m3_run(self) -> None:
        c = self.cfg
        st = self.load()
        if not st.get("m3_started"):
            self.sh(self.cli("run", M3_UNIT, M3_MODULE, st["plan_id"], M3_STAGES), "m3-run", "start M3")
            self.save(m3_started=True, m3_started_at=datetime.now(UTC).isoformat())
        last_log = -1e9
        while True:
            rc, out = self.env.run(["systemctl", "is-active", f"{M3_UNIT}.service"])
            if rc != 0:
                break
            if self.env.now() - last_log >= LOG_EVERY_SECONDS:
                last_log = self.env.now()
                self.env.log(f"M3 unit active; blocks done: {[b for b, v in (self.m3_state() or {}).get('blocks', {}).items() if v == 'done']}")
            self.env.sleep(c.poll_seconds)
        ok, why = m3_finished(self.m3_state())
        self.env.log(f"M3 unit ended ({out.strip()}): {why}")
        if not ok:
            raise Stop("failed:m3-run", f"the M3 unit ended but {why}; read /var/p5/logs/{M3_UNIT}.log; M3 writes are never re-sent")

    def stop_m3_client(self) -> None:
        iid = self.sh(["aws", "cloudformation", "describe-stacks", "--stack-name", self.cfg.m3_client_stack, "--query",
                       "Stacks[0].Outputs[?OutputKey=='InstanceId'].OutputValue", "--output", "text"], "m3-stop-client", "read M3 client instance").strip()
        self.sh(["aws", "ec2", "stop-instances", "--instance-ids", iid], "m3-stop-client", "stop M3 client")


class RealEnv:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg

    def now(self) -> float:
        return time.time()

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)

    def log(self, message: str) -> None:
        print(f"{datetime.now(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')} chain: {message}", flush=True)

    def peer_state(self) -> dict[str, Any] | None:
        key = f"s3://{self.cfg.peer_bucket}/private/measurements/phase5/{self.cfg.peer_mid}/state-m2.json"
        proc = subprocess.run(["aws", "s3", "cp", key, "-", "--only-show-errors"], capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=120)  # noqa: S603, S607
        if proc.returncode != 0:
            self.log(f"peer state read failed: {proc.stderr.strip()[:200]}")
            return None
        try:
            return json.loads(proc.stdout)
        except ValueError:
            return None

    def run(self, argv: list[str]) -> tuple[int, str]:
        proc = subprocess.run(argv, capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=8 * 3600)  # noqa: S603
        return proc.returncode, proc.stdout + proc.stderr

    def read_text(self, path: Path) -> str:
        return Path(path).read_text()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=["run", "status"])
    ap.add_argument("--peer-bucket", required=True)
    ap.add_argument("--m3-client-stack", required=True)
    ap.add_argument("--file-system-id", required=True)
    ap.add_argument("--settle-seconds", type=int, default=900)
    ap.add_argument("--max-wait-hours", type=float, default=72.0)
    args = ap.parse_args(argv)
    mid = os.environ.get("P5_M3_MID", "")
    if not re.fullmatch(r"p5-m3-\d{8}", mid):
        print("P5_M3_MID must be set (p5-m3-<YYYYMMDD>)", file=sys.stderr)
        return 2
    priv = Path(os.environ["P5_PRIVATE_DIR"])
    cfg = Config(phase_dir=priv / "measurements" / "phase5", logs_dir=Path(os.environ.get("P5_LOGS_DIR", "/var/p5/logs")),
                 script=os.environ.get("P5_INSTANCE_SCRIPT", "/opt/p5/code/current/scripts/recovery/driver-instance.sh"), peer_bucket=args.peer_bucket,
                 file_system_id=args.file_system_id, m3_client_stack=args.m3_client_stack, m3_mid=mid, settle_seconds=args.settle_seconds,
                 max_wait_seconds=int(args.max_wait_hours * 3600))
    c = Chain(RealEnv(cfg), cfg)
    if args.command == "status":
        print(json.dumps(c.load(), indent=1))
        return 0
    return c.run()


if __name__ == "__main__":
    raise SystemExit(main())
