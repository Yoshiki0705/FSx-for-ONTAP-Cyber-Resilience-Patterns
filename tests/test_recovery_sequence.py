"""The unattended sequence (M3 finish, M4 stages, M5 stages, FM1 to FM5): order, stops, resume, Mac-only stage, cost cap. Time and commands are injected."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from benchmarks.recovery import chain as rchain
from benchmarks.recovery import sequence as seq

PID = "a" * 64
M3, M4, M5, P6 = "p5-m3-20261120", "p5-m4-20261120", "p5-m5-20261120", "p6"
def m3_done() -> dict[str, Any]:
    return {"blocks": {b: "done" for b in rchain.expected_m3_blocks()}, "client_up": False}
class FakeEnv:
    def __init__(self, tmp: Path, *, ledger: float = 3.0, mac_done: bool = False) -> None:
        self.t = 0.0
        self.logs = tmp / "logs"
        self.logs.mkdir(exist_ok=True)
        self.ran: list[list[str]] = []
        self.messages: list[str] = []
        self.slept: list[float] = []
        self.states: dict[str, dict[str, Any]] = {f"{M3}/state-m3.json": m3_done()}
        if mac_done:
            self.states[f"{M5}/state-m5.json"] = {"blocks": {"g1:stack-create": "done"}, "client_up": False}
        self.ledger = ledger
        self.plan_ids: list[str] = []  # scripted ids for the dry-runs (empty: always PID)
        self.fail: dict[str, int] = {}  # substring of a command -> rc
        self.active: dict[str, int] = {}
        self.verify_calls: dict[str, int] = {}
    def now(self) -> float:
        return self.t
    def sleep(self, s: float) -> None:
        self.slept.append(s)
        self.t += s
    def log(self, m: str) -> None:
        self.messages.append(m)
    def read_text(self, p: Path) -> str:
        return Path(p).read_text()
    def read_state(self, rel: str) -> dict[str, Any] | None:
        return self.states.get(rel)
    def read_ledger(self) -> dict[str, Any] | None:
        return {"measurements_usd": {"p5-m2-20261120": self.ledger}}
    def run(self, argv: list[str]) -> tuple[int, str]:
        self.ran.append(argv)
        joined = " ".join(argv)
        for key, rc in self.fail.items():
            if key in joined:
                return rc, "boom"
        if argv[:2] == ["systemctl", "is-active"]:
            unit = argv[2]
            self.active[unit] = self.active.get(unit, 0) + 1
            return (0, "active") if self.active[unit] == 1 and unit != "p5-m3.service" else (3, "inactive")
        if "dry-run" in argv:
            mid = argv[argv.index("dry-run") + 1]
            pid = self.plan_ids.pop(0) if self.plan_ids else PID
            n = 0 if mid.endswith("-after") else 3
            (self.logs / f"dryrun-{mid}.txt").write_text(f"001 x\nplan_id={pid} stages={n}\n")
            return 0, ""
        if "run" in argv and argv[argv.index("run") - 1].endswith(".sh"):
            for rel in list(self.states) + [f"{M4}/state-m4.json", f"{M5}/state-m5.json"]:
                if (argv[3].startswith("p5-m4") and "m4" in rel) or (argv[3].startswith("p5-m5") and "m5" in rel):
                    block = "g1:stack-create" if argv[3] == "p5-m5-stack" else "b"
                    self.states[rel] = {"blocks": {**(self.states.get(rel) or {}).get("blocks", {}), block: "done"}, "client_up": False}
            return 0, ""
        if argv[-1] == "verify" or (len(argv) > 2 and "verify" in argv):
            key = joined
            self.verify_calls[key] = self.verify_calls.get(key, 0) + 1
            ok = self.verify_calls[key] >= 2
            return (0 if ok else 1), json.dumps({"complete": ok, "still_present": [], "queue_p5m": []})
        return 0, ""
def make(tmp: Path, env: FakeEnv, units: str = "fm1+fm2", on_driver: bool = False) -> seq.Sequence:
    cfg = seq.Config(phase_dir=tmp / "phase5", logs_dir=env.logs, script="driver-instance.sh", steps=seq.build_steps(M3, M4, M5, P6, seq.parse_units(units)),
                     poll_seconds=10, max_wait_seconds=100, verify_gap_seconds=700, extra={"stack_on_driver": on_driver})
    return seq.Sequence(env, cfg)  # type: ignore[arg-type]
def state(tmp: Path) -> dict[str, Any]:
    return json.loads((tmp / "phase5" / "seq-state.json").read_text())
def test_steps_run_in_the_fixed_order_one_at_a_time(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path, mac_done=True)
    assert make(tmp_path, env).run() == 0
    assert state(tmp_path)["phase"] == "done"
    starts = [a[3] for a in env.ran if a[:2] == ["bash", "driver-instance.sh"] and a[2] == "run"]
    assert starts == ["p5-m4-g10l", "p5-m4-g1", "p5-m4-g50", "p5-m5", "p6-fm1", "p6-fm2"]  # M3 is never started; the Mac-only stack is not started either
    flat = [" ".join(a) for a in env.ran]
    teardowns = [i for i, f in enumerate(flat) if f.endswith(" teardown") or " teardown --fm" in f]
    starts_at = [i for i, f in enumerate(flat) if " run p5-" in f or " run p6-" in f]
    assert len(teardowns) == 7
    # step k+1 is started only after step k's teardown: the i-th start lies between teardown i and teardown i+1
    for k, at in enumerate(starts_at):
        assert teardowns[k] < at < teardowns[k + 1]
    assert flat.count("bash driver-instance.sh cli benchmarks.recovery.m3_restore_testing verify") == 2 and 700 in env.slept
def test_two_dry_runs_with_different_plan_ids_stop_before_the_run(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path)
    env.plan_ids = ["a" * 64, "b" * 64]
    assert make(tmp_path, env).run() == seq.EXIT_STOP
    assert state(tmp_path)["phase"] == "failed:m4-g10l" and "disagree" in state(tmp_path)["reason"]
    assert not [a for a in env.ran if len(a) > 2 and a[2] == "run"]
    assert make(tmp_path, env).run() == seq.EXIT_STOP  # no automatic retry
    assert not [a for a in env.ran if len(a) > 2 and a[2] == "run"]
def test_a_failing_command_stops_with_the_step_and_the_reason(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path)
    env.fail["m4_clean_rebuild export"] = 1
    assert make(tmp_path, env).run() == seq.EXIT_STOP
    st = state(tmp_path)
    assert st["phase"] == "failed:m4-g10l" and "export returned 1" in st["reason"]
    assert not [a for a in env.ran if a[2:4] == ["run", "p5-m4-g1"]]
def test_resume_continues_at_the_recorded_step_without_repeating_a_start(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path, mac_done=True)
    s = make(tmp_path, env)
    s.save(phase="running", step="m4-g50", steps={"m3": {"complete": True}, "m4-g10l": {"complete": True}, "m4-g1": {"complete": True}})
    assert s.run() == 0
    starts = [a[3] for a in env.ran if len(a) > 3 and a[2] == "run"]
    assert starts == ["p5-m4-g50", "p5-m5", "p6-fm1", "p6-fm2"]
    # a step started before the restart is only followed, never started again
    env2 = FakeEnv(tmp_path / "x" if (tmp_path / "x").mkdir() is None else tmp_path, mac_done=True)
    s2 = make(tmp_path / "x", env2)
    s2.save(phase="running", step="m4-g10l", steps={"m3": {"complete": True}, "m4-g10l": {"started": True}})
    s2.run()
    assert "p5-m4-g10l" not in [a[3] for a in env2.ran if len(a) > 3 and a[2] == "run"]
def test_the_mac_only_stage_stops_with_needs_mac_and_resumes_after_the_mac(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path)
    assert make(tmp_path, env).run() == seq.EXIT_STOP
    st = state(tmp_path)
    assert st["phase"] == "needs-mac:stack" and st["step"] == "m5-stack"
    assert not [a for a in env.ran if len(a) > 3 and a[2] == "run" and a[3] in {"p5-m5", "p6-fm1"}]
    env.states[f"{M5}/state-m5.json"] = {"blocks": {"g1:stack-create": "done"}, "client_up": False}
    assert make(tmp_path, env).run() == 0  # the Mac ran the stage: the sequence resumes there
    starts = [a[3] for a in env.ran if len(a) > 3 and a[2] == "run"]
    assert starts.count("p5-m4-g10l") == 1 and "p5-m5" in starts
def test_the_cost_ledger_at_the_cap_stops_before_the_step(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path, ledger=50.0)
    assert make(tmp_path, env).run() == seq.EXIT_STOP
    st = state(tmp_path)
    assert st["phase"] == "failed:m3" and "cap" in st["reason"]
    assert env.ran == []
def test_a_previous_step_that_never_completes_stops_with_nothing_started(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path)
    env.states[f"{M3}/state-m3.json"] = {"blocks": {}, "client_up": True}
    assert make(tmp_path, env).run() == seq.EXIT_STOP
    assert state(tmp_path)["phase"].startswith("failed") and not [a for a in env.ran if len(a) > 2 and a[2] == "run"]
    assert any(m.startswith("waiting for") for m in env.messages)

def test_the_m5_stack_stage_runs_on_the_driver_when_the_role_allows_it_and_is_not_torn_down(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path)
    assert make(tmp_path, env, on_driver=True).run() == 0
    starts = [a[3] for a in env.ran if len(a) > 3 and a[2] == "run"]
    assert starts == ["p5-m4-g10l", "p5-m4-g1", "p5-m4-g50", "p5-m5-stack", "p5-m5", "p6-fm1", "p6-fm2"]
    flat = [" ".join(a) for a in env.ran]
    stack_at = next(i for i, f in enumerate(flat) if " run p5-m5-stack " in f)
    m5_at = next(i for i, f in enumerate(flat) if " run p5-m5 " in f)
    assert not [f for f in flat[stack_at:m5_at] if f.endswith(" teardown") or f.endswith(" export")]  # the stack is what the later stages use
    assert [a for a in env.ran if "dry-run" in a and a[3].startswith("p5-seq-m5-stack")]


def test_the_m5_stack_stage_that_ends_without_being_recorded_stops_with_a_failure(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path)
    env.fail["m5_snapmirror stack"] = 1  # the run is refused
    assert make(tmp_path, env, on_driver=True).run() == seq.EXIT_STOP
    assert state(tmp_path)["phase"] == "failed:m5-stack"


def test_without_the_service_role_the_stack_stage_still_needs_the_mac(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path)
    assert make(tmp_path, env, on_driver=False).run() == seq.EXIT_STOP
    assert state(tmp_path)["phase"] == "needs-mac:stack"


def test_m3_on_another_driver_is_pulled_before_every_look_and_the_wait_logs_it(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path)
    env.states.pop(f"{M3}/state-m3.json")  # nothing pulled yet
    s = make(tmp_path, env)
    s.cfg.extra["m3_bucket"] = "peer-bucket"
    assert s.run() == seq.EXIT_STOP  # waits until max_wait: the state never appears
    pulls = [a for a in env.ran if a[2:3] == ["pull-peer"]]
    assert pulls and pulls[0][3:] == ["peer-bucket", M3] and len(pulls) >= 2
    assert any(m.startswith("waiting for m3") and "state not readable" in m for m in env.messages)


def test_the_ledger_read_merges_the_peer_ledger_by_the_larger_value(tmp_path: Path) -> None:
    cfg = seq.Config(phase_dir=tmp_path, logs_dir=tmp_path, script="x", steps=[])
    (tmp_path / "cost-ledger.json").write_text(json.dumps({"measurements_usd": {"a": 1.0, "b": 5.0}}))
    (tmp_path / "cost-ledger.peer.json").write_text(json.dumps({"measurements_usd": {"a": 2.0, "c": 7.0}}))
    merged = seq.RealEnv(cfg).read_ledger()
    assert merged is not None and merged["measurements_usd"] == {"a": 2.0, "b": 5.0, "c": 7.0}
    assert seq.ledger_total(merged) == 14.0
def test_the_forensics_state_path_takes_the_measurement_into_the_directory_name() -> None:
    from benchmarks.forensics.chain import parse_units
    from benchmarks.recovery.sequence import build_steps
    steps = build_steps("p5-m3-20261120", "p5-m4-20261122", "p5-m5-20261122", "../phase6/p6-{fm}-20261122", parse_units("fm1+fm2"))
    assert [s.state_rel for s in steps if s.kind == "forensics"] == ["../phase6/p6-fm1-20261122/state-fm1.json", "../phase6/p6-fm2-20261122/state-fm2.json"]
class RetryEnv(FakeEnv):
    """The first M4 g10l run ends asking to run again (the EC2 capacity fallback); the second one finishes."""
    def __init__(self, tmp: Path, asks: int = 1) -> None:
        super().__init__(tmp, mac_done=True)
        self.asks = asks
    def run(self, argv: list[str]) -> tuple[int, str]:
        if "run" in argv and argv[argv.index("run") - 1].endswith(".sh") and argv[3] == "p5-m4-g10l" and self.asks > 0:
            self.asks -= 1
            self.ran.append(argv)
            self.states[f"{M4}/state-m4.json"] = {"blocks": {"g10l:reattach-and-restore:1": "started"}, "client_up": False, "retry_requested": "EC2 capacity"}
            self.active.pop("p5-m4-g10l.service", None)
            return 0, ""
        if "run" in argv and argv[argv.index("run") - 1].endswith(".sh") and argv[3] == "p5-m4-g10l":
            self.ran.append(argv)
            self.states[f"{M4}/state-m4.json"] = {"blocks": {"g10l:reattach-and-restore:1": "done"}, "client_up": False}  # the module clears retry_requested at its start
            return 0, ""
        return super().run(argv)
def test_a_step_that_asks_to_run_again_is_planned_and_started_again_up_to_the_limit(tmp_path: Path) -> None:
    env = RetryEnv(tmp_path)
    assert make(tmp_path, env).run() == 0
    starts = [a[3] for a in env.ran if a[:2] == ["bash", "driver-instance.sh"] and a[2] == "run"]
    assert starts[:2] == ["p5-m4-g10l", "p5-m4-g10l"] and any("asked to run again" in m for m in env.messages)
    assert state(tmp_path)["steps"]["m4-g10l"]["retries"] == 1
def test_a_step_that_keeps_asking_stops_after_the_limit(tmp_path: Path) -> None:
    env = RetryEnv(tmp_path, asks=5)
    assert make(tmp_path, env).run() == seq.EXIT_STOP
    starts = [a[3] for a in env.ran if a[:2] == ["bash", "driver-instance.sh"] and a[2] == "run"]
    assert starts.count("p5-m4-g10l") == 1 + seq.MAX_RETRIES and state(tmp_path)["phase"] == "failed:m4-g10l"
def test_a_step_does_not_wait_for_a_previous_step_the_sequence_completed(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path, mac_done=True)
    sq = make(tmp_path, env)
    g1 = next(i for i, s in enumerate(sq.cfg.steps) if s.name == "m4-g1")
    env.states[f"{M4}/state-m4.json"] = {"blocks": {"g1:setup": "started"}, "client_up": True}  # the next stage's client, in the shared file
    sq.mark(sq.cfg.steps[g1 - 1], complete=True)
    sq.wait_previous(g1)
    assert not [m for m in env.messages if m.startswith("waiting for")]
def test_fm4_runs_once_in_the_evening_and_once_in_the_morning_and_only_the_last_one_is_torn_down() -> None:
    steps = seq.build_steps(M3, M4, M5, P6, seq.parse_units(seq.FM_UNITS))
    fm = [(s.name, s.period, s.keep) for s in steps if s.kind == "forensics"]
    assert fm == [("fm1", "", False), ("fm2", "", False), ("fm3", "", False), ("fm4@evening", "evening", True), ("fm4@morning", "morning", False), ("fm5", "", False)]
    assert len({s.name for s in steps}) == len(steps)
def test_the_period_window_is_in_jst() -> None:
    from datetime import datetime, timezone  # noqa: PLC0415
    at = lambda h, m=0: datetime(2026, 11, 25, h, m, tzinfo=timezone.utc).timestamp()  # noqa: E731
    assert seq.seconds_until_period("evening", at(9)) == 0  # 18:00 JST
    assert seq.seconds_until_period("evening", at(14)) == 18 * 3600  # 23:00 JST -> 17:00 JST next day
    assert seq.seconds_until_period("morning", at(20)) == 1 * 3600  # 05:00 JST -> 06:00 JST
    assert seq.seconds_until_period("morning", at(23)) == 0  # 08:00 JST
def test_a_period_step_waits_for_its_window_binds_the_period_and_a_kept_step_is_not_torn_down(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path, mac_done=True)
    env.t = 14 * 3600.0  # 23:00 JST
    cfg = seq.Config(phase_dir=tmp_path / "phase5", logs_dir=env.logs, script="driver-instance.sh",
                     steps=seq.build_steps(M3, M4, M5, P6, seq.parse_units("fm4:clock,fm4:offsets@evening+fm4:offsets,fm4:windows@morning")),
                     poll_seconds=10, max_wait_seconds=10**7, verify_gap_seconds=700, extra={"stack_on_driver": False})
    assert seq.Sequence(env, cfg).run() == 0  # type: ignore[arg-type]
    flat = [" ".join(a) for a in env.ran]
    binds = [i for i, f in enumerate(flat) if "p6-cli bind --period" in f]
    assert [flat[i].split()[-1] for i in binds] == ["evening", "morning"]
    assert any("waiting" in m and "evening window" in m for m in env.messages) and any("no export or teardown now" in m for m in env.messages)
    teardowns = [f for f in flat if " teardown --fm fm4" in f]
    assert len(teardowns) == 1 and flat.index(teardowns[0]) > binds[1]
def test_with_m5x_the_gate_file_system_is_deleted_after_m5x_and_before_the_forensics_steps(tmp_path: Path) -> None:
    steps = seq.build_steps(M3, M4, M5, P6, seq.parse_units("fm1+fm2"), "p5-m5-20261125")
    names = [s.name for s in steps]
    assert names.index("m5x") < names.index("gate-delete") < names.index("fm1")
    assert "gate-delete" not in [s.name for s in seq.build_steps(M3, M4, M5, P6, seq.parse_units("fm1"))]
def test_a_plan_that_holds_a_bound_value_stops_before_the_run(tmp_path: Path) -> None:
    assert seq.bound_values_in_plan("mount svm-0123456789abcdef1.fs-1.example:/v", {"symbols": {"<fsx-id-of:p5m_svm2>": "svm-0123456789abcdef1"}}) == ["<fsx-id-of:p5m_svm2>"]
    assert seq.bound_values_in_plan("mount <fsx-id-of:p5m_svm2>.fs-1.example:/v --region ap-northeast-1", {"symbols": {"<fsx-id-of:p5m_svm2>": "svm-0123456789abcdef1", "<index:x>": "1"}}) == []
    env = FakeEnv(tmp_path, mac_done=True)
    env.states[f"{M4}/state-m4.json"] = {"symbols": {"<id:instance-id>": "i-0123456789abcdef0"}}
    orig = env.run
    def run(argv: list[str]) -> tuple[int, str]:
        rc, out = orig(argv)
        if "dry-run" in argv:
            mid = argv[argv.index("dry-run") + 1]
            (env.logs / f"dryrun-{mid}.txt").write_text("001 ssm --instance-ids i-0123456789abcdef0\nplan_id=" + PID + " stages=3\n")
        return rc, out
    env.run = run  # type: ignore[method-assign]
    assert make(tmp_path, env).run() == seq.EXIT_STOP
    assert "holds the real value" in state(tmp_path)["reason"] and not [a for a in env.ran if len(a) > 2 and a[2] == "run"]
def test_the_third_pillar_ledger_gets_the_second_pillars_entries_merged_by_the_maximum(tmp_path: Path) -> None:
    p5 = tmp_path / "phase5"
    p5.mkdir()
    (p5 / "cost-ledger.json").write_text(json.dumps({"measurements_usd": {"p5-m4-20261122": 2.0, "p5-m5-20261123": 3.0}}))
    p6 = tmp_path / "phase6"
    p6.mkdir()
    (p6 / "cost-ledger.json").write_text(json.dumps({"measurements_usd": {"p6-fm1-20261122": 0.4, "p5-m4-20261122": 1.0}}))
    merged = seq.sync_forensics_ledger(p5)
    assert merged["measurements_usd"] == {"p5-m4-20261122": 2.0, "p5-m5-20261123": 3.0, "p6-fm1-20261122": 0.4}
    assert json.loads((p6 / "cost-ledger.json").read_text())["measurements_usd"] == merged["measurements_usd"]
    assert seq.ledger_total(seq.RealEnv(seq.Config(phase_dir=p5, logs_dir=tmp_path, script="x", steps=[])).read_ledger()) == 5.4



def test_no_other_measurement_runs_between_two_steps_of_a_kept_measurement() -> None:
    import pytest  # noqa: PLC0415

    from benchmarks.forensics.chain import parse_units  # noqa: PLC0415
    from benchmarks.recovery import sequence as seq  # noqa: PLC0415
    args = ("p5-m3-20261120", "p5-m4-20261122", "p5-m5-20261122", "../phase6/p6-{fm}-20261122")
    names = [s.name for s in seq.build_steps(*args, parse_units(seq.FM_UNITS)) if s.kind == "forensics"]
    assert names == ["fm1", "fm2", "fm3", "fm4@evening", "fm4@morning", "fm5"]
    with pytest.raises(ValueError, match="fm5 is placed in between"):
        seq.build_steps(*args, parse_units("fm1+fm2+fm3+fm4:clock,fm4:offsets@evening+fm5+fm4:offsets,fm4:windows@morning"))
