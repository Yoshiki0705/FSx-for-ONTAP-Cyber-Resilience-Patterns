"""The unattended chain after M3 on the third pillar's driver (same pattern as the second pillar's chain)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from benchmarks.forensics import chain

PID = "a" * 64
M3_DONE = {"blocks": {b: "done" for b in chain.expected_peer_blocks()}, "client_up": False}
class FakeEnv:
    """A scripted world: peer state/ledger, command results by prefix, and a clock that only ``sleep`` moves."""
    def __init__(self, tmp_path: Path, *, peer: list[dict[str, Any] | None] | None = None, ledger: dict[str, Any] | None = None) -> None:
        self.t = 0.0
        self.logs = tmp_path / "logs"
        self.logs.mkdir(exist_ok=True)
        self.peer = peer if peer is not None else [M3_DONE]
        self.ledger = ledger if ledger is not None else {"measurements_usd": {"p5-m2-20261120": 2.5, "p5-m3-20261120": 1.2}}
        self.ran: list[list[str]] = []
        self.slept: list[float] = []
        self.messages: list[str] = []
        self.results: dict[str, Any] = {}
        self.plan_after_run: dict[str, int] = {}
        self.active_polls = 2
    def now(self) -> float:
        return self.t
    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.t += seconds
    def log(self, message: str) -> None:
        self.messages.append(message)
    def peer_state(self) -> dict[str, Any] | None:
        return self.peer.pop(0) if len(self.peer) > 1 else self.peer[0]
    def peer_ledger(self) -> dict[str, Any] | None:
        return self.ledger
    def read_text(self, path: Path) -> str:
        return Path(path).read_text()
    def run(self, argv: list[str]) -> tuple[int, str]:
        self.ran.append(argv)
        joined = " ".join(argv)
        if argv[:2] == ["systemctl", "is-active"]:
            self.active_polls -= 1
            return (0, "active") if self.active_polls > 0 else (3, "inactive")
        if "dry-run" in argv:
            mid, stages = argv[3], argv[5]
            n = self.plan_after_run.get(stages, 3)
            (self.logs / f"dryrun-{mid}.txt").write_text(f"001 x\nplan_id={self.results.get('plan_id', PID)} stages={n}\n")
            return 0, ""
        for prefix, value in self.results.items():
            if prefix != "plan_id" and prefix in joined:
                return value
        if "verify" in joined:
            return 0, json.dumps({"complete": True, "still_present": [], "queue_p6f": []})
        return 0, ""
def cfg(tmp_path: Path, env: FakeEnv, units: str = "fm3") -> chain.Config:
    return chain.Config(phase_dir=tmp_path / "phase6", logs_dir=env.logs, script="driver-instance.sh", peer_bucket="peer-bucket", units=chain.parse_units(units), settle_seconds=60, poll_seconds=10,
                        max_wait_seconds=1000, verify_gap_seconds=700)  # fmt: skip
# -- pure parts ----------------------------------------------------------------------------------------------------------
def test_the_peer_is_finished_only_when_every_block_is_done_and_its_client_is_stopped() -> None:
    assert chain.peer_finished(M3_DONE) == (True, "all blocks done, client stopped")
    assert not chain.peer_finished(None)[0]
    partial = {"blocks": {**M3_DONE["blocks"], "g1:rt:3": "started"}, "client_up": True}
    ok, why = chain.peer_finished(partial)
    assert not ok and "g1:rt:3" in why
    assert not chain.peer_finished({**M3_DONE, "client_up": True})[0]
def test_the_ledger_merge_takes_the_maximum_per_key_and_never_lowers_a_value() -> None:
    merged = chain.merge_ledger({"measurements_usd": {"p5-m2-20261120": 3.0, "p6-fm2-20261121": 0.4}}, {"measurements_usd": {"p5-m2-20261120": 2.5, "p5-m3-20261120": 1.2}})
    assert merged["measurements_usd"] == {"p5-m2-20261120": 3.0, "p5-m3-20261120": 1.2, "p6-fm2-20261121": 0.4}
def test_units_name_one_measurement_each_and_a_period_is_only_morning_or_evening() -> None:
    units = chain.parse_units("fm2+fm4:clock,fm4:offsets@evening")
    assert [(u.fm, u.stages, u.period) for u in units] == [("fm2", ("fm2",), None), ("fm4", ("fm4:clock", "fm4:offsets"), "evening")]
    for bad in ("fm6", "fm2,fm3", "fm4@noon", "fm2;rm", "", "fm2+"):
        with pytest.raises(ValueError):
            chain.parse_units(bad)
def test_the_plan_line_is_read_from_the_last_matching_line() -> None:
    assert chain.parse_plan(f"plan_id={'b' * 64} stages=2\nnoise\nplan_id={PID} stages=0\n") == (PID, 0)
    assert chain.parse_plan("no plan here") is None
# -- the chain -----------------------------------------------------------------------------------------------------------------
def test_the_chain_waits_for_m3_takes_the_ledger_runs_the_unit_and_tears_it_down(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path, peer=[None, {"blocks": {}, "client_up": True}, M3_DONE])
    c = chain.Chain(env, cfg(tmp_path, env))
    env.plan_after_run = {}
    # after the unit ended the dry-run must list nothing left
    original_run = env.run
    started = {"flag": False}
    def run(argv: list[str]) -> tuple[int, str]:
        if "run" in argv[:3] and "p6-fm3" in argv:
            started["flag"] = True
        if "dry-run" in argv and started["flag"]:
            env.plan_after_run = {"fm3": 0}
        return original_run(argv)
    env.run = run  # type: ignore[method-assign]
    assert c.run() == 0
    state = json.loads((tmp_path / "phase6" / "chain-state.json").read_text())
    assert state["phase"] == "done" and state["unit_0"]["started"] and state["unit_0"]["torn_down"]
    ledger = json.loads((tmp_path / "phase6" / "cost-ledger.json").read_text())["measurements_usd"]
    assert ledger["p5-m2-20261120"] == 2.5 and ledger["p5-m3-20261120"] == 1.2
    flat = [" ".join(a) for a in env.ran]
    assert not any(" run " in f for f in flat[: next(i for i, f in enumerate(flat) if "dry-run" in f)])  # nothing was started before the dry-runs
    order = [next(i for i, f in enumerate(flat) if key in f) for key in ("dry-run", "run p6-fm3", "export", "teardown")]
    assert order == sorted(order)
    assert sum("verify" in f for f in flat) == 2 and 700 in env.slept  # two rounds with the gap between them
def test_nothing_is_started_when_m3_does_not_finish_in_time(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path, peer=[{"blocks": {}, "client_up": True}])
    assert chain.Chain(env, cfg(tmp_path, env)).run() == chain.EXIT_STOP
    assert env.ran == [] and json.loads((tmp_path / "phase6" / "chain-state.json").read_text())["phase"] == "wait-expired"
    assert not (tmp_path / "phase6" / "cost-ledger.json").exists()
    assert chain.Chain(env, cfg(tmp_path, env)).run() == chain.EXIT_STOP  # a restart does not retry it
    assert env.ran == []
def test_m3_that_is_finished_then_changes_again_has_to_settle_again(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path, peer=[M3_DONE, {"blocks": {}, "client_up": True}, M3_DONE])
    env.plan_after_run = {"fm3": 0}
    assert chain.Chain(env, cfg(tmp_path, env)).run() == 0
    settling = [m for m in env.messages if "settling" in m]
    assert len(settling) == 2  # it finished, went back to running, and had to settle again
def test_a_missing_peer_ledger_stops_the_chain_before_any_unit(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path, ledger={})
    assert chain.Chain(env, cfg(tmp_path, env)).run() == chain.EXIT_STOP
    state = json.loads((tmp_path / "phase6" / "chain-state.json").read_text())
    assert state["phase"] == "failed:ledger" and not [a for a in env.ran if "dry-run" in a]
def test_two_dry_runs_that_disagree_stop_the_unit_and_start_nothing(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path)
    calls = {"n": 0}
    original = env.run
    def run(argv: list[str]) -> tuple[int, str]:
        if "dry-run" in argv:
            calls["n"] += 1
            env.results["plan_id"] = ("a" if calls["n"] == 1 else "b") * 64
        return original(argv)
    env.run = run  # type: ignore[method-assign]
    assert chain.Chain(env, cfg(tmp_path, env)).run() == chain.EXIT_STOP
    assert not [a for a in env.ran if "p6-fm3" in a and "run" in a[:3]]
    assert json.loads((tmp_path / "phase6" / "chain-state.json").read_text())["phase"] == "failed:p6-fm3-dryrun"
def test_a_unit_that_ends_with_work_left_stops_the_chain_and_a_restart_does_not_resend(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path)  # the dry-run after the run still lists 3 stages
    assert chain.Chain(env, cfg(tmp_path, env)).run() == chain.EXIT_STOP
    state = json.loads((tmp_path / "phase6" / "chain-state.json").read_text())
    assert state["phase"] == "failed:p6-fm3-run" and "a write is never sent again" in state["reason"]
    runs = [a for a in env.ran if a[2:3] == ["run"]]
    assert len(runs) == 1
    assert chain.Chain(env, cfg(tmp_path, env)).run() == chain.EXIT_STOP and len([a for a in env.ran if a[2:3] == ["run"]]) == 1
def test_a_period_unit_binds_the_period_before_its_dry_run(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path)
    env.plan_after_run = {"fm4:clock,fm4:offsets": 0}
    chain.Chain(env, cfg(tmp_path, env, "fm4:clock,fm4:offsets@morning")).run()
    flat = [" ".join(a) for a in env.ran]
    bind = next(i for i, f in enumerate(flat) if "bind --period morning" in f)
    assert bind < next(i for i, f in enumerate(flat) if "dry-run" in f)
def test_a_unit_whose_plan_is_already_empty_is_not_run_again(tmp_path: Path) -> None:
    env = FakeEnv(tmp_path)
    env.plan_after_run = {"fm3": 0}
    assert chain.Chain(env, cfg(tmp_path, env)).run() == 0
    assert not [a for a in env.ran if a[2:3] == ["run"]]  # every block was done: the plan lists nothing
def test_the_install_command_and_the_unit_arguments_are_checked_before_use(tmp_path: Path) -> None:
    script = (Path(__file__).resolve().parents[1] / "scripts" / "recovery" / "driver-instance.sh").read_text()
    assert "p6-install-chain)" in script and "benchmarks.forensics.chain" in script and "RestartPreventExitStatus=3" in script
    assert "[[ $peer_bucket =~" in script.split("p6-install-chain)", 1)[1].split("cat >", 1)[0]
    assert chain.main(["run", "--peer-bucket", "b-bucket", "--units", "fm2;rm"]) == 2
    assert chain.main(["run", "--peer-bucket", "b-bucket", "--peer-mid", "p5-m2-20261120"]) == 2
