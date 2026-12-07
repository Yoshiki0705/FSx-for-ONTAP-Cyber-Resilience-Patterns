"""Unattended sequence on the driver instance: M3 finish handling, M4 stages, M5 stages, then the third pillar's FM1 to FM5, strictly one step at a time.
Runs as the systemd unit ``p5-seq`` (see ``driver-instance.sh install-seq``). The pattern is ``chain.py`` / ``benchmarks/forensics/chain.py``.
Every step is: wait for the previous step (its state file has no started block and its client is stopped; bounded, logged every five minutes), two dry-runs
that must give the same plan id, the run as its own systemd unit, wait for that unit to end, ``export``, ``teardown``, ``verify`` twice with a gap (not found).
M3 is already running under its own unit ``p5-m3``: its step only waits for it, then exports, tears down and verifies.
The M5 ``stack`` stage runs on the driver when ``P5_M5_CFN_ROLE_ARN`` is set (the driver role may then create the ``p5m-m5-*`` client stack through the CloudFormation service role, ``EnableSnapMirror=true``).
Without it the step needs the Mac and stops with ``needs-mac:<stage>`` and is skipped on
re-entry once the state file shows the stage done. Before every step the shared cost ledger (``cost-ledger.json``) must be below the US$50 total.
``seq-state.json`` holds the phase, the step and the reason. Exit codes: 0 finished; 3 stopped on purpose (``needs-mac:<stage>`` resumes at that step on the next
start, ``failed:<step>`` is never retried); anything else is unexpected and systemd restarts the unit, which resumes at the recorded step.
"""
from __future__ import annotations
import argparse
import json
import os
import re
import subprocess  # noqa: S404 - argument lists only, never a shell
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from benchmarks.forensics.chain import Unit, parse_units
from benchmarks.recovery.chain import M3_MODULE, M3_UNIT, expected_m3_blocks
EXIT_STOP = 3
PLAN_LINE = re.compile(r"^plan_id=([0-9a-f]{64})(?:\s+(?:stages|steps)=(\d+))?", re.M)  # recovery: "steps=<n>", forensics: "stages=<n>"
LOG_EVERY_SECONDS = 300
VERIFY_GAP_SECONDS = 660
TOTAL_CAP_USD = 50.0
MAX_RETRIES = 2  # a step whose module asks to run again (retry_requested in its state, e.g. the M4 EC2 capacity fallback)
M4_MODULE = "benchmarks.recovery.m4_clean_rebuild"
M5_MODULE = "benchmarks.recovery.m5_snapmirror"
M5X_MODULE = "benchmarks.recovery.m5x_crossfs"
GATE_DELETE_MODULE = "benchmarks.recovery.gate_delete"
P6_MODULE = "benchmarks.forensics.driver"
M4_STAGES = ("g10l", "g1", "g50")
M5_STAGES = "base,source,svm,ab,svm-retire,lag,final"
M5X_STAGES = "base,source,svm,peer,abc,lags,peer-retire,svm-retire,final"
# FM4 once in the evening and once in the morning, with nothing between: a kept FM4 holds the SVM's one audit configuration overnight,
# and FM5, placed between them in the first run, stopped on it ("an audit configuration already exists on fsxsvm03")
FM_UNITS = "fm1+fm2+fm3+fm4:clock,fm4:offsets@evening+fm4:offsets,fm4:windows@morning+fm5"
@dataclass(frozen=True)
class Step:
    name: str
    module: str
    stages: str
    unit: str
    state_rel: str  # state file under phase_dir ("" = none to read)
    kind: str = "recovery"  # recovery | external (already running, only waited for) | mac (a stage only the Mac can run) | forensics | gate-delete
    fm: str = ""
    client_key: str = ""  # the stage the Mac runs, for ``needs-mac:<stage>``
    period: str = ""  # forensics: "morning" or "evening" (FM4 runs its offsets once in each); the step waits for that time of day (JST) and binds it
    keep: bool = False  # forensics: a later step of the same measurement follows, so this one is neither exported nor torn down
def build_steps(m3_mid: str, m4_mid: str, m5_mid: str, p6_mid: str, fm_units: list[Unit], m5x_mid: str = "") -> list[Step]:
    steps = [Step("m3", M3_MODULE, "", M3_UNIT, f"{m3_mid}/state-m3.json", kind="external")]
    steps += [Step(f"m4-{s}", M4_MODULE, s, f"p5-m4-{s}", f"{m4_mid}/state-m4.json") for s in M4_STAGES]
    if not m5x_mid:  # M5X contains M5's arms, its failback chain and its same-SVM lag; with M5X there is no separate M5
        steps.append(Step("m5-stack", M5_MODULE, "stack", "p5-m5-stack", f"{m5_mid}/state-m5.json", kind="mac", client_key="stack"))
        steps.append(Step("m5", M5_MODULE, M5_STAGES, "p5-m5", f"{m5_mid}/state-m5.json"))
    if m5x_mid:  # the cross-file-system SnapMirror (a second MeasurementId, its own client stack), after M5 and before the third pillar
        steps.append(Step("m5x-stack", M5X_MODULE, "stack", "p5-m5x-stack", f"{m5x_mid}/state-m5x.json", kind="mac", client_key="stack"))
        steps.append(Step("m5x", M5X_MODULE, M5X_STAGES, "p5-m5x", f"{m5x_mid}/state-m5x.json"))
        # the gate file system served gate (c) and M5X only; it is deleted once M5X is torn down (maintainer approval 2026-11-23)
        steps.append(Step("gate-delete", GATE_DELETE_MODULE, "", "", "", kind="gate-delete"))
    for n, u in enumerate(fm_units):
        later = any(v.fm == u.fm for v in fm_units[n + 1:])
        if later:
            nxt = fm_units[n + 1]
            if nxt.fm != u.fm:  # a kept step keeps its audit configuration and volumes; another measurement cannot run in between
                raise ValueError(f"{u.fm} is kept after {u.name}, so its next step must follow at once; {nxt.fm} is placed in between")
        steps.append(Step(f"{u.fm}@{u.period}" if u.period else u.fm, P6_MODULE, ",".join(u.stages), u.name, f"{p6_mid.replace('{fm}', u.fm)}/state-{u.fm}.json",
                          kind="forensics", fm=u.fm, period=u.period or "", keep=later))  # fmt: skip
    return steps
# Times of day (JST, hours [start, end)) of the two FM4 periods.
PERIOD_HOURS_JST = {"morning": (6, 11), "evening": (17, 23)}
def seconds_until_period(period: str, now_epoch: float) -> float:
    """Seconds from ``now_epoch`` until the period's JST window opens (0 inside the window)."""
    start, end = PERIOD_HOURS_JST[period]
    jst = (now_epoch + 9 * 3600) % 86400 / 3600
    if start <= jst < end:
        return 0.0
    return ((start - jst) % 24) * 3600
def parse_plan(text: str) -> tuple[str, int] | None:
    found = PLAN_LINE.findall(text)
    return (found[-1][0], int(found[-1][1] or 1)) if found else None
def bound_values_in_plan(text: str, state: dict[str, Any]) -> list[str]:
    """Symbols whose bound real value appears in the dry-run text as a whole token (the plan must hold the symbol, as the run's gate does)."""
    return [sym for sym, real in (state.get("symbols") or {}).items()
            if isinstance(real, str) and len(real) >= 6 and re.search(rf"(?<![0-9A-Za-z]){re.escape(real)}(?![0-9A-Za-z])", text)]
def state_complete(state: dict[str, Any] | None) -> tuple[bool, str]:
    """True when no block is started, at least one is done and the client is stopped."""
    if not state:
        return False, "state not readable"
    blocks = state.get("blocks", {})
    running = [b for b, v in blocks.items() if v == "started"]
    if running:
        return False, f"blocks running: {running}"
    if state.get("client_up", False):
        return False, "the client is still up"
    if not any(v == "done" for v in blocks.values()):
        return False, "no block done"
    return True, "no block running, client stopped"
def m3_complete(state: dict[str, Any] | None) -> tuple[bool, str]:
    ok, why = state_complete(state)
    if not ok:
        return ok, why
    missing = [b for b in expected_m3_blocks() if (state or {}).get("blocks", {}).get(b) != "done"]
    return (False, f"{len(missing)} M3 blocks not done") if missing else (True, why)
def stage_done(state: dict[str, Any] | None, stage: str) -> bool:
    """True when the Mac has run ``stage`` (a done block named for it, or the flag the driver sets)."""
    if not state:
        return False
    if (state.get("flags") or {}).get(stage):
        return True
    return any(v == "done" and stage in b for b, v in state.get("blocks", {}).items())
def merge_ledgers(*ledgers: dict[str, Any] | None) -> dict[str, Any]:
    """The measurements of several ledgers, merged by key with the larger value (each driver and each pillar keeps its own file)."""
    merged: dict[str, float] = {}
    base: dict[str, Any] = {}
    for led in ledgers:
        if not led:
            continue
        base = base or {k: v for k, v in led.items() if k != "measurements_usd"}
        for k, v in led.get("measurements_usd", {}).items():
            merged[k] = max(float(v), float(merged.get(k, 0.0)))
    return {**base, "measurements_usd": merged}


def sync_forensics_ledger(phase_dir: Path) -> dict[str, Any]:
    """Write the second pillar's entries into the third pillar's ledger, merged by the maximum; the FM runner refuses to start without them."""
    def load(path: Path) -> dict[str, Any] | None:
        try:
            return dict(json.loads(path.read_text()))
        except (OSError, ValueError):
            return None
    p6 = phase_dir.parent / "phase6" / "cost-ledger.json"
    merged = merge_ledgers(load(phase_dir / "cost-ledger.json"), load(phase_dir / "cost-ledger.peer.json"), load(p6))
    p6.parent.mkdir(parents=True, exist_ok=True)
    tmp = p6.with_suffix(".tmp")
    tmp.write_text(json.dumps(merged, indent=1, sort_keys=True))
    owner = p6.parent.stat()
    try:  # the sequence runs as root and the FM runner as the p5 user, which charges into this file
        os.chown(tmp, owner.st_uid, owner.st_gid)
    except PermissionError:
        pass
    tmp.replace(p6)
    return merged


def ledger_total(ledger: dict[str, Any] | None) -> float:
    return float(sum(float(v) for v in (ledger or {}).get("measurements_usd", {}).values()))
class Env(Protocol):
    def now(self) -> float: ...
    def sleep(self, seconds: float) -> None: ...
    def log(self, message: str) -> None: ...
    def run(self, argv: list[str]) -> tuple[int, str]: ...
    def read_text(self, path: Path) -> str: ...
    def read_state(self, rel: str) -> dict[str, Any] | None: ...
    def read_ledger(self) -> dict[str, Any] | None: ...
@dataclass
class Config:
    phase_dir: Path
    logs_dir: Path
    script: str
    steps: list[Step]
    poll_seconds: int = 300
    max_wait_seconds: int = 72 * 3600
    verify_gap_seconds: int = VERIFY_GAP_SECONDS
    cap_usd: float = TOTAL_CAP_USD
    extra: dict[str, Any] = field(default_factory=dict)
class Stop(Exception):  # noqa: N818 - control flow: a deliberate stop with a recorded reason
    def __init__(self, phase: str, why: str) -> None:
        super().__init__(why)
        self.phase, self.why = phase, why
class Sequence:
    def __init__(self, env: Env, cfg: Config) -> None:
        self.env, self.cfg = env, cfg
        self.state_path = cfg.phase_dir / "seq-state.json"
    def load(self) -> dict[str, Any]:
        return json.loads(self.state_path.read_text()) if self.state_path.exists() else {}
    def save(self, **kw: Any) -> dict[str, Any]:
        st = self.load() | kw
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(st, indent=1, sort_keys=True))
        tmp.replace(self.state_path)
        return st
    def mark(self, step: Step, **kw: Any) -> None:
        steps = dict(self.load().get("steps", {}))
        steps[step.name] = {**steps.get(step.name, {}), **kw}
        self.save(steps=steps)
    def flag(self, step: Step, key: str) -> Any:
        return self.load().get("steps", {}).get(step.name, {}).get(key)
    def cli(self, *args: str) -> list[str]:
        return ["bash", self.cfg.script, *args]
    def tool(self, step: Step, *args: str) -> list[str]:
        """One driver subcommand (export, teardown, verify) of the step's module."""
        if step.kind == "forensics":
            return self.cli("p6-cli", *args, "--fm", step.fm)
        return self.cli("cli", step.module, *args)
    def sh(self, argv: list[str], step: Step, what: str) -> str:
        rc, out = self.env.run(argv)
        self.env.log(f"{what}: rc={rc}")
        if rc != 0:
            self.env.log(f"{what} output tail: {out[-800:]}")
            raise Stop(f"failed:{step.name}", f"{what} returned {rc}")
        return out
    # -- the sequence --------------------------------------------------------------------------------------------------------
    def run(self) -> int:
        st = self.load()
        phase = st.get("phase", "start")
        if phase == "done":
            self.env.log("sequence already done")
            return 0
        if phase.startswith("failed"):
            self.env.log(f"sequence stopped earlier at {phase}; not retrying (see seq-state.json)")
            return EXIT_STOP
        names = [s.name for s in self.cfg.steps]
        first = names.index(st["step"]) if st.get("step") in names else 0
        try:
            for i in range(first, len(self.cfg.steps)):
                step = self.cfg.steps[i]
                if self.flag(step, "complete"):
                    continue
                self.save(phase="running", step=step.name, reason="")
                self.check_ledger(step)
                self.run_step(i, step)
                self.mark(step, complete=True)
            self.save(phase="done", step="", reason="")
            self.env.log("sequence done")
            return 0
        except Stop as stop:
            self.save(phase=stop.phase, reason=stop.why)
            self.env.log(f"STOP {stop.phase}: {stop.why}")
            return EXIT_STOP
    def check_ledger(self, step: Step) -> None:
        total = ledger_total(self.env.read_ledger())
        self.env.log(f"cost ledger before {step.name}: US${total:.2f} of US${self.cfg.cap_usd:.0f}")
        if total >= self.cfg.cap_usd:
            raise Stop(f"failed:{step.name}", f"the shared cost ledger is at US${total:.2f}, the total cap is US${self.cfg.cap_usd:.0f}; nothing was started")
    def run_step(self, index: int, step: Step) -> None:
        if step.kind == "mac":
            if stage_done(self.env.read_state(step.state_rel), step.client_key):
                self.env.log(f"{step.name}: the stage is already done; nothing to start")
                return
            if not self.cfg.extra.get("stack_on_driver"):
                raise Stop(f"needs-mac:{step.client_key}", f"{step.name}: run the {step.client_key} stage from the Mac and push the state, then start p5-seq again")
            # The driver role may create the client stack through the CloudFormation service role (P5_M5_CFN_ROLE_ARN is set): run the stage here.
            # No teardown after it: the stack is what the later stages use; the M5 ``final`` stage and the M5 teardown remove it.
            self.wait_previous(index)
            self.start_and_follow(step)
            if not stage_done(self.env.read_state(step.state_rel), step.client_key):
                raise Stop(f"failed:{step.name}", f"{step.unit} ended but the {step.client_key} stage is not recorded as done; read /var/p5/logs/{step.unit}.log")
            return
        if step.kind == "gate-delete":
            self.wait_previous(index)
            self.sh(self.cli("cli", step.module, "run"), step, "gate-delete run")
            rc, out = self.env.run(self.cli("cli", step.module, "verify"))
            res = self.last_json(out)
            self.env.log(f"gate-delete verify: rc={rc} {res}")
            if rc != 0 or not res.get("complete"):
                raise Stop(f"failed:{step.name}", f"the gate file system is still listed: {res}")
            return
        if step.kind == "external":
            self.wait_external(step)
        else:
            self.wait_previous(index)
            if step.kind == "forensics":
                merged = sync_forensics_ledger(self.cfg.phase_dir)
                self.env.log(f"{step.name}: shared cost ledger written for the third pillar ({len(merged['measurements_usd'])} entries)")
            if step.period and not self.flag(step, "started"):
                self.wait_for_period(step)
                self.sh(self.cli("p6-cli", "bind", "--period", step.period), step, f"{step.name} bind period")
            self.start_and_follow(step)
        if step.keep:
            self.env.log(f"{step.name}: a later step of {step.fm} follows; no export or teardown now")
            return
        self.teardown(step)
    def wait_previous(self, index: int) -> None:
        prev = next((s for s in reversed(self.cfg.steps[:index]) if s.state_rel and s.kind != "mac"), None)
        if prev is None or self.flag(prev, "complete"):  # finished by this sequence (the M4 stages share one state file, so its client flag is the next stage's)
            return
        self.wait_until(lambda: state_complete(self.env.read_state(prev.state_rel)) if self.env.read_state(prev.state_rel) is not None else (True, "no state file to read"),
                        f"the previous step {prev.name}")
    def wait_for_period(self, step: Step) -> None:
        """Sleep until the step's time of day (JST) begins; logged once, then every hour."""
        while (left := seconds_until_period(step.period, self.env.now())) > 0:
            self.env.log(f"{step.name}: waiting {left / 3600:.1f} h for the {step.period} window (JST {PERIOD_HOURS_JST[step.period][0]:02d}:00)")
            self.env.sleep(min(left, 3600))

    def wait_external(self, step: Step) -> None:
        def done() -> tuple[bool, str]:
            bucket = self.cfg.extra.get("m3_bucket")
            if bucket:  # M3 runs on another driver: bring its state and ledger here (read only; ``pull-peer``) before every look
                rc, out = self.env.run(self.cli("pull-peer", str(bucket), step.state_rel.split("/")[0]))
                if rc != 0:
                    self.env.log(f"pull of the M3 state from s3://{bucket} returned {rc}: {out[-300:]}")
            ok, why = m3_complete(self.env.read_state(step.state_rel))
            if not ok:
                return ok, why
            rc, out = self.env.run(["systemctl", "is-active", f"{step.unit}.service"])
            return (True, why) if rc != 0 else (False, f"{step.unit} unit still {out.strip() or 'active'}")
        self.wait_until(done, step.name)
    def wait_until(self, check: Any, what: str) -> None:
        started = float(self.load().get("wait_started") or self.env.now())
        self.save(wait_started=started)
        last_log = -1e9
        while True:
            ok, why = check()
            if ok:
                self.env.log(f"{what} complete ({why})")
                self.save(wait_started=0)
                return
            if self.env.now() - last_log >= LOG_EVERY_SECONDS:
                last_log = self.env.now()
                self.env.log(f"waiting for {what}: {why}")
            if self.env.now() - started > self.cfg.max_wait_seconds:
                raise Stop(f"failed:{what.split()[-1]}", f"{what} did not complete within {self.cfg.max_wait_seconds} s; nothing was started")
            self.env.sleep(self.cfg.poll_seconds)
    def plan(self, step: Step, tag: str) -> tuple[str, int]:
        mid = f"p5-seq-{step.name.replace('@', '-')}-{tag}"
        self.sh(self.cli("dry-run", mid, step.module, step.stages), step, f"{step.name} dry-run {tag}")
        text = self.env.read_text(self.cfg.logs_dir / f"dryrun-{mid}.txt")
        parsed = parse_plan(text)
        if parsed is None:
            raise Stop(f"failed:{step.name}", f"the dry-run of {step.name} printed no plan id")
        leaked = bound_values_in_plan(text, (self.env.read_state(step.state_rel) or {}) if step.state_rel else {})
        if leaked:  # the run turns a bound value into its symbol before the gate compares, so this operation would be refused mid-run
            raise Stop(f"failed:{step.name}", f"the dry-run plan of {step.name} holds the real value of {leaked}; it would differ from the run. Fix the plan before starting")
        return parsed
    def start_and_follow(self, step: Step) -> None:
        if not self.flag(step, "started"):
            a, b = self.plan(step, "dry-a"), self.plan(step, "dry-b")
            self.env.log(f"{step.name} plan ids: {a[0][:12]} {b[0][:12]}")
            if a != b:
                raise Stop(f"failed:{step.name}", f"the two dry-runs disagree: {a} {b}")
            self.sh(self.cli("run", step.unit, step.module, a[0], step.stages), step, f"start {step.name}")
            self.mark(step, started=True, plan_id=a[0], started_at=datetime.now(UTC).isoformat())
        last_log = -1e9
        while True:
            rc, out = self.env.run(["systemctl", "is-active", f"{step.unit}.service"])
            if rc != 0:
                self.env.log(f"{step.unit} unit ended ({out.strip()})")
                break
            if self.env.now() - last_log >= LOG_EVERY_SECONDS:
                last_log = self.env.now()
                self.env.log(f"{step.unit} unit active")
            self.env.sleep(self.cfg.poll_seconds)
        if step.kind != "forensics":
            asked = (self.env.read_state(step.state_rel) or {}).get("retry_requested")
            done = int(self.flag(step, "retries") or 0)
            if asked and done < MAX_RETRIES:
                self.env.log(f"{step.unit} asked to run again ({asked}); retry {done + 1} of {MAX_RETRIES} with new dry-runs")
                self.mark(step, started=False, retries=done + 1)
                self.start_and_follow(step)
                return
        if step.kind == "forensics":
            left = self.plan(step, "after")
            if left[1] > 0:
                raise Stop(f"failed:{step.name}", f"{step.unit} ended with {left[1]} stage(s) not done; read /var/p5/logs/{step.unit}.log (a write is never sent again)")
        else:
            ok, why = state_complete(self.env.read_state(step.state_rel))
            if not ok:
                raise Stop(f"failed:{step.name}", f"{step.unit} ended but {why}; read /var/p5/logs/{step.unit}.log (a write is never sent again)")
    def last_json(self, text: str) -> dict[str, Any]:
        for line in reversed(text.strip().splitlines()):
            if line.strip().startswith("{"):
                try:
                    return json.loads(line)
                except ValueError:
                    continue
        return {}
    @staticmethod
    def leftovers(result: dict[str, Any]) -> bool:
        return bool(result.get("still_present")) or any(v for k, v in result.items() if k.startswith("queue_"))
    def teardown(self, step: Step) -> None:
        """Export, teardown, then ``verify`` twice at least ``verify_gap_seconds`` apart; nothing may be found."""
        if not self.flag(step, "torn_down"):
            self.sh(self.tool(step, "export"), step, f"{step.name} export")
            self.sh(self.tool(step, "teardown"), step, f"{step.name} teardown")
            self.mark(step, torn_down=True)
        rc, out = self.env.run(self.tool(step, "verify"))
        first = self.last_json(out)
        self.env.log(f"{step.name} verify round 1: rc={rc} {first}")
        if self.leftovers(first):
            raise Stop(f"failed:{step.name}", f"resources still present after the teardown: {first}")
        self.env.sleep(self.cfg.verify_gap_seconds)
        rc, out = self.env.run(self.tool(step, "verify"))
        second = self.last_json(out)
        self.env.log(f"{step.name} verify round 2: rc={rc} {second}")
        if rc != 0 or not second.get("complete") or self.leftovers(second):
            raise Stop(f"failed:{step.name}", f"second verification not complete: {second}")
class RealEnv:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
    def now(self) -> float:
        return time.time()
    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)
    def log(self, message: str) -> None:
        print(f"{datetime.now(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')} p5-seq: {message}", flush=True)
    def run(self, argv: list[str]) -> tuple[int, str]:
        proc = subprocess.run(argv, capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=12 * 3600)  # noqa: S603
        return proc.returncode, proc.stdout + proc.stderr
    def read_text(self, path: Path) -> str:
        return Path(path).read_text()
    def _json(self, path: Path) -> dict[str, Any] | None:
        try:
            return json.loads(path.read_text())
        except (OSError, ValueError):
            return None
    def read_state(self, rel: str) -> dict[str, Any] | None:
        return self._json(self.cfg.phase_dir / rel)
    def read_ledger(self) -> dict[str, Any] | None:
        """This driver's ledger merged by key (the larger value) with the M2/M3 ledger pulled from the peer bucket, when there is one."""
        own = self._json(self.cfg.phase_dir / "cost-ledger.json")
        peer = self._json(self.cfg.phase_dir / "cost-ledger.peer.json")
        forensics = self._json(self.cfg.phase_dir.parent / "phase6" / "cost-ledger.json")  # the third pillar charges there
        if peer is None and forensics is None:
            return own
        return merge_ledgers(own, peer, forensics)
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=["run", "status"])
    ap.add_argument("--m3-mid", default=os.environ.get("P5_M3_MID", ""))
    ap.add_argument("--m4-mid", default=os.environ.get("P5_M4_MID", ""))
    ap.add_argument("--m5-mid", default=os.environ.get("P5_M5_MID", ""))
    ap.add_argument("--m5x-mid", default=os.environ.get("P5_M5X_MID", ""), help="MeasurementId of the cross-file-system SnapMirror (p5-m5-<YYYYMMDD>, not M5's); empty: the step is left out")
    ap.add_argument("--p6-mid", default="../phase6/p6-forensics-00000000", help="directory of the forensics state files, relative to the phase5 directory; {fm} is replaced by the measurement (../phase6/p6-{fm}-20261122)")
    ap.add_argument("--units", default=FM_UNITS)
    ap.add_argument("--max-wait-hours", type=float, default=72.0)
    args = ap.parse_args(argv)
    for flag, value, pat in (("--m3-mid", args.m3_mid, r"p5-m3-\d{8}"), ("--m4-mid", args.m4_mid, r"p5-m4-\d{8}"), ("--m5-mid", args.m5_mid, r"p5-m5-\d{8}")):
        if not re.fullmatch(pat, value):
            print(f"{flag} must match {pat}", flush=True)
            return 2
    if args.m5x_mid and (not re.fullmatch(r"p5-m5-\d{8}", args.m5x_mid) or args.m5x_mid == args.m5_mid):
        print("--m5x-mid must match p5-m5-<YYYYMMDD> and differ from --m5-mid", flush=True)
        return 2
    try:
        units = parse_units(args.units)
    except ValueError as exc:
        print(str(exc), flush=True)
        return 2
    priv = Path(os.environ["P5_PRIVATE_DIR"])
    cfg = Config(phase_dir=priv / "measurements" / "phase5", logs_dir=Path(os.environ.get("P5_LOGS_DIR", "/var/p5/logs")),
                 script=os.environ.get("P5_INSTANCE_SCRIPT", "/opt/p5/code/current/scripts/recovery/driver-instance.sh"),
                 steps=build_steps(args.m3_mid, args.m4_mid, args.m5_mid, args.p6_mid, units, args.m5x_mid), max_wait_seconds=int(args.max_wait_hours * 3600),
                 extra={"stack_on_driver": bool(os.environ.get("P5_M5_CFN_ROLE_ARN")), "m3_bucket": os.environ.get("P5_SEQ_M3_BUCKET", "")})  # fmt: skip
    seq = Sequence(RealEnv(cfg), cfg)
    if args.command == "status":
        print(json.dumps(seq.load(), indent=1))
        return 0
    return seq.run()
if __name__ == "__main__":
    raise SystemExit(main())
