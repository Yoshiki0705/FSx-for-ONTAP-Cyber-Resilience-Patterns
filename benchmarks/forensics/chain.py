"""Unattended chain on the third pillar's driver: wait for M3 (second pillar), take over its cost ledger, run FM units one after another.
The pattern is the second pillar's ``benchmarks/recovery/chain.py`` (M2 -> M3 on the M3 driver): a state file (``chain-state.json``) records the phase, every
phase can be entered again after a restart, a deliberate stop exits with 3 (systemd does not restart it), and nothing is written to the file system
before the peer has finished.
1. wait: reads only the peer's ``state-m3.json`` (read-only grant on the peer driver's bucket) every ``poll_seconds`` and logs every five minutes. M3 counts as
   finished when every block of its plan is ``done`` and its client is stopped, and the state stayed the same for ``settle_seconds``. After ``max_wait_seconds``
   the chain stops (exit 3) and touches nothing.
2. ledger: the peer's ``cost-ledger.json`` is merged into this instance's ledger (the maximum per key; a value never goes down), so that the US$10 per
   measurement and US$50 in total caps are shared. **The authoritative ledger is the second pillar's driver's**: an executor refuses to start without it.
3. units, in order: for each ``fmN`` unit: (bind the ``period``), two dry-runs that must give the same plan id, the run as its own systemd unit ``p6-<fm>``, a
   dry-run after it that must list nothing left (``stages=0``), then ``export``, ``teardown`` and ``verify`` twice at least ten minutes apart.
Units that need the maintainer first (the roles stack and the access point ARN of FM1, a morning and an evening for FM4) stop with exit 3 when an option is
not bound; they are not part of the default chain. A unit is written ``fm4:clock,fm4:offsets,fm4:windows@morning``; units are separated by ``+``.
Exit codes: 0 finished; 3 stopped on purpose (the reason is in ``chain-state.json`` and the log; a restart does not retry it); anything else is an unexpected
error and systemd restarts the unit.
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

EXIT_STOP = 3
LOG_EVERY_SECONDS = 300
VERIFY_GAP_SECONDS = 660  # verify needs two rounds at least ten minutes apart
DRIVER_MODULE = "benchmarks.forensics.driver"
PEER_MODULE_KEY, PEER_REPS = "g1", 4  # M3's blocks: ``g1:source``, ``g1:rt:1`` to ``g1:rt:4``, ``g1:final`` (the second pillar's constants)
PLAN_ID = re.compile(r"^plan_id=([0-9a-f]{64}) stages=(\d+)\s*$", re.M)
UNIT_SPEC = re.compile(r"^fm[1-5](?::[a-z0-9-]+)?(?:,fm[1-5](?::[a-z0-9-]+)?)*(?:@(?:morning|evening))?$")
DEFAULT_UNITS = "fm2+fm3+fm5"  # the units that need nothing bound but the client and the options of ``driver bind``
def expected_peer_blocks() -> list[str]:
    return [f"{PEER_MODULE_KEY}:source", *(f"{PEER_MODULE_KEY}:rt:{i}" for i in range(1, PEER_REPS + 1)), f"{PEER_MODULE_KEY}:final"]
def peer_finished(state: dict[str, Any] | None) -> tuple[bool, str]:
    """True when every block of the peer's M3 is done and its client is stopped; the second value says what is missing."""
    if not state:
        return False, "peer state not readable"
    blocks = state.get("blocks", {})
    missing = [b for b in expected_peer_blocks() if blocks.get(b) != "done"]
    if missing:
        return False, f"{len(missing)} of {len(expected_peer_blocks())} blocks not done (running: {[b for b, v in blocks.items() if v == 'started'] or 'none'})"
    if state.get("client_up", False):
        return False, "all blocks done, the client is still up"
    return True, "all blocks done, client stopped"
def merge_ledger(local: dict[str, Any], peer: dict[str, Any]) -> dict[str, Any]:
    """Union of the two cost ledgers; a value is never lowered (the peer's total only grows). Same rule as the second pillar's chain."""
    merged = dict(local.get("measurements_usd", {}))
    for key, value in peer.get("measurements_usd", {}).items():
        merged[key] = max(float(value), float(merged.get(key, 0.0)))
    return {**local, "measurements_usd": dict(sorted(merged.items()))}
def parse_plan(text: str) -> tuple[str, int] | None:
    found = PLAN_ID.findall(text)
    return (found[-1][0], int(found[-1][1])) if found else None
@dataclass(frozen=True)
class Unit:
    fm: str
    stages: tuple[str, ...]
    period: str | None = None
    @property
    def name(self) -> str:
        return f"p6-{self.fm}"
def parse_units(text: str) -> list[Unit]:
    """``fm2+fm3+fm4:clock,fm4:offsets@morning`` -> units. Every stage belongs to one measurement per unit; anything else is refused."""
    units = []
    for part in text.split("+"):
        if not UNIT_SPEC.fullmatch(part):
            raise ValueError(f"bad unit {part!r}")
        body, _, period = part.partition("@")
        stages = tuple(body.split(","))
        fms = {s.split(":")[0] for s in stages}
        if len(fms) != 1:
            raise ValueError(f"a unit runs one measurement: {part!r}")
        units.append(Unit(fms.pop(), stages, period or None))
    return units
class Env(Protocol):
    def now(self) -> float: ...
    def sleep(self, seconds: float) -> None: ...
    def log(self, message: str) -> None: ...
    def peer_state(self) -> dict[str, Any] | None: ...
    def peer_ledger(self) -> dict[str, Any] | None: ...
    def run(self, argv: list[str]) -> tuple[int, str]: ...
    def read_text(self, path: Path) -> str: ...
@dataclass
class Config:
    phase_dir: Path
    logs_dir: Path
    script: str
    peer_bucket: str
    units: list[Unit]
    peer_mid: str = "p5-m3-20261120"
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
    # -- state ---------------------------------------------------------------------------------------------------------------
    def load(self) -> dict[str, Any]:
        return json.loads(self.state_path.read_text()) if self.state_path.exists() else {}
    def save(self, **kw: Any) -> dict[str, Any]:
        st = self.load() | kw
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(st, indent=1, sort_keys=True))
        tmp.replace(self.state_path)
        return st
    def cli(self, *args: str) -> list[str]:
        return ["bash", self.cfg.script, *args]
    def driver(self, *args: str) -> list[str]:
        return self.cli("p6-cli", *args)
    def sh(self, argv: list[str], phase: str, what: str, *, ok: tuple[int, ...] = (0,)) -> str:
        rc, out = self.env.run(argv)
        self.env.log(f"{what}: rc={rc}")
        if rc not in ok:
            self.env.log(f"{what} output tail: {out[-800:]}")
            raise Stop(f"failed:{phase}", f"{what} returned {rc}")
        return out
    # -- phases --------------------------------------------------------------------------------------------------------------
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
                self.wait_for_peer()
                phase = "ledger"
            if phase == "ledger":
                self.save(phase=phase)
                self.take_ledger()
                phase = "unit-0"
            index = int(phase.split("-")[1]) if phase.startswith("unit-") else len(self.cfg.units)
            for i in range(index, len(self.cfg.units)):
                self.save(phase=f"unit-{i}")
                self.run_unit(i, self.cfg.units[i])
            self.save(phase="done")
            self.env.log("chain done")
            return 0
        except Stop as stop:
            self.save(phase=stop.phase, reason=stop.why)
            self.env.log(f"STOP {stop.phase}: {stop.why}")
            return EXIT_STOP
    def wait_for_peer(self) -> None:
        st = self.load()
        started = float(st.get("wait_started") or self.env.now())
        self.save(phase="waiting", wait_started=started)
        first: float | None = None
        last_sig = ""
        last_log = -1e9
        while True:
            state = self.env.peer_state()
            ok, why = peer_finished(state)
            now = self.env.now()
            if ok:
                sig = json.dumps({"blocks": (state or {}).get("blocks"), "client_up": (state or {}).get("client_up")}, sort_keys=True)
                if first is None or sig != last_sig:
                    first, last_sig = now, sig
                    self.env.log(f"M3 complete ({why}); settling for {self.cfg.settle_seconds} s")
                if now - first >= self.cfg.settle_seconds:
                    self.env.log("M3 complete and unchanged for the settle time; the units start")
                    return
            else:
                first = None
                if now - last_log >= LOG_EVERY_SECONDS:
                    self.env.log(f"waiting for M3: {why}")
            if now - last_log >= LOG_EVERY_SECONDS:
                last_log = now
            if now - started > self.cfg.max_wait_seconds:
                raise Stop("wait-expired", f"M3 did not finish within {self.cfg.max_wait_seconds} s; nothing was written")
            self.env.sleep(self.cfg.poll_seconds)
    def take_ledger(self) -> None:
        peer = self.env.peer_ledger()
        if not peer or not peer.get("measurements_usd"):
            raise Stop("failed:ledger", "the peer's cost ledger is not readable or has no entry: the US$50 cap cannot be shared")
        path = self.cfg.phase_dir / "cost-ledger.json"
        local = json.loads(self.env.read_text(path)) if path.exists() else {}
        merged = merge_ledger(local, peer)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(merged, indent=1, sort_keys=True))
        self.env.log(f"cost ledger merged (maximum per key): {merged['measurements_usd']}")
    # -- one unit --------------------------------------------------------------------------------------------------------------
    def plan(self, unit: Unit, tag: str) -> tuple[str, int]:
        mid = f"p6-{unit.fm}-{tag}"
        self.sh(self.cli("dry-run", mid, DRIVER_MODULE, ",".join(unit.stages)), f"{unit.name}-dryrun", f"{unit.name} dry-run {tag}")
        parsed = parse_plan(self.env.read_text(self.cfg.logs_dir / f"dryrun-{mid}.txt"))
        if parsed is None:
            raise Stop(f"failed:{unit.name}-dryrun", f"the dry-run of {unit.name} printed no plan id")
        return parsed
    def run_unit(self, index: int, unit: Unit) -> None:
        key = f"unit_{index}"
        done = self.load().get(key, {})
        if unit.period and not done.get("bound"):
            self.sh(self.driver("bind", "--period", unit.period), f"{unit.name}-bind", f"bind period {unit.period}")
            self.save(**{key: {**done, "bound": True}})
        a, b = self.plan(unit, "dry-a"), self.plan(unit, "dry-b")
        self.env.log(f"{unit.name} plan ids: {a[0][:12]} {b[0][:12]}")
        if a != b:
            raise Stop(f"failed:{unit.name}-dryrun", f"the two dry-runs disagree: {a} {b}")
        if a[1] > 0:
            if not self.load().get(key, {}).get("started"):
                self.sh(self.cli("run", unit.name, DRIVER_MODULE, a[0], ",".join(unit.stages)), f"{unit.name}-run", f"start {unit.name}")
                self.save(**{key: {**self.load().get(key, {}), "started": True, "plan_id": a[0], "started_at": datetime.now(UTC).isoformat()}})
            self.follow(unit)
            left = self.plan(unit, "after")
            if left[1] > 0:
                raise Stop(f"failed:{unit.name}-run", f"{unit.name} ended with {left[1]} stage(s) not done; read /var/p5/logs/{unit.name}.log (a write is never sent again)")
        if not self.load().get(key, {}).get("torn_down"):
            self.teardown(unit)
            self.save(**{key: {**self.load().get(key, {}), "torn_down": True}})
    def follow(self, unit: Unit) -> None:
        last_log = -1e9
        while True:
            rc, out = self.env.run(["systemctl", "is-active", f"{unit.name}.service"])
            if rc != 0:
                self.env.log(f"{unit.name} unit ended ({out.strip()})")
                return
            if self.env.now() - last_log >= LOG_EVERY_SECONDS:
                last_log = self.env.now()
                self.env.log(f"{unit.name} unit active")
            self.env.sleep(self.cfg.poll_seconds)
    def last_json(self, text: str) -> dict[str, Any]:
        for line in reversed(text.strip().splitlines()):
            if line.strip().startswith("{"):
                try:
                    return json.loads(line)
                except ValueError:
                    continue
        return {}
    def teardown(self, unit: Unit) -> None:
        """Export (SHA-256 of every artifact), the manifest-driven teardown, and the not-found confirmation twice, at least ten minutes apart."""
        fm = ["--fm", unit.fm]
        self.sh(self.driver("export", *fm), f"{unit.name}-teardown", f"{unit.name} export")
        self.sh(self.driver("teardown", *fm), f"{unit.name}-teardown", f"{unit.name} teardown")
        rc, out = self.env.run(self.driver("verify", *fm))
        first = self.last_json(out)
        self.env.log(f"{unit.name} verify round 1: rc={rc} {first}")
        if first.get("still_present") or first.get("queue_p6f"):
            raise Stop(f"failed:{unit.name}-verify", f"resources still present after the teardown: {first}")
        self.env.sleep(self.cfg.verify_gap_seconds)
        rc, out = self.env.run(self.driver("verify", *fm))
        second = self.last_json(out)
        self.env.log(f"{unit.name} verify round 2: rc={rc} {second}")
        if rc != 0 or not second.get("complete"):
            raise Stop(f"failed:{unit.name}-verify", f"second verification not complete: {second}")
class RealEnv:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
    def now(self) -> float:
        return time.time()
    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)
    def log(self, message: str) -> None:
        print(f"{datetime.now(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')} p6-chain: {message}", flush=True)
    def _s3_json(self, key: str) -> dict[str, Any] | None:
        proc = subprocess.run(["aws", "s3", "cp", f"s3://{self.cfg.peer_bucket}/{key}", "-", "--only-show-errors"], capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=120)  # noqa: S603, S607
        if proc.returncode != 0:
            self.log(f"peer read failed ({key}): {proc.stderr.strip()[:200]}")
            return None
        try:
            return json.loads(proc.stdout)
        except ValueError:
            return None
    def peer_state(self) -> dict[str, Any] | None:
        return self._s3_json(f"private/measurements/phase5/{self.cfg.peer_mid}/state-m3.json")
    def peer_ledger(self) -> dict[str, Any] | None:
        return self._s3_json("private/measurements/phase5/cost-ledger.json")
    def run(self, argv: list[str]) -> tuple[int, str]:
        proc = subprocess.run(argv, capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=12 * 3600)  # noqa: S603
        return proc.returncode, proc.stdout + proc.stderr
    def read_text(self, path: Path) -> str:
        return Path(path).read_text()
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=["run", "status"])
    ap.add_argument("--peer-bucket", required=True)
    ap.add_argument("--peer-mid", default="p5-m3-20261120")
    ap.add_argument("--units", default=DEFAULT_UNITS)
    ap.add_argument("--settle-seconds", type=int, default=900)
    ap.add_argument("--max-wait-hours", type=float, default=72.0)
    args = ap.parse_args(argv)
    if not re.fullmatch(r"p5-m3-\d{8}", args.peer_mid):
        print("--peer-mid must be the second pillar's M3 measurement id (p5-m3-<YYYYMMDD>)", file=sys.stderr)
        return 2
    try:
        units = parse_units(args.units)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    priv = Path(os.environ["P5_PRIVATE_DIR"])
    cfg = Config(phase_dir=priv / "measurements" / "phase6", logs_dir=Path(os.environ.get("P5_LOGS_DIR", "/var/p5/logs")),
                 script=os.environ.get("P5_INSTANCE_SCRIPT", "/opt/p5/code/current/scripts/recovery/driver-instance.sh"), peer_bucket=args.peer_bucket, units=units,
                 peer_mid=args.peer_mid, settle_seconds=args.settle_seconds, max_wait_seconds=int(args.max_wait_hours * 3600))  # fmt: skip
    chain = Chain(RealEnv(cfg), cfg)
    if args.command == "status":
        print(json.dumps(chain.load(), indent=1))
        return 0
    return chain.run()
if __name__ == "__main__":
    raise SystemExit(main())
