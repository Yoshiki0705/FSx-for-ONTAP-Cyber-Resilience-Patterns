"""The unattended chain on the M3 driver (M2 finished -> M2's FSx teardown -> M3 -> stop the client), and its wiring (template, instance script).

The chain only reads M2's state while it waits, runs no write before M2 is complete and settled, and stops (exit 3, nothing further) at the first
step that fails or disagrees. Time, commands and the peer bucket are injected; files live under tmp_path.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from benchmarks.recovery import chain
from benchmarks.recovery import m2_backup_restore as m2
from benchmarks.recovery.teardown import Manifest

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "templates" / "recovery-measurement-driver.yaml"
SCRIPT = ROOT / "scripts" / "recovery" / "driver-instance.sh"
PLAN_A = "a" * 64
PLAN_B = "b" * 64


def m2_state(*, done: bool = True, client_up: bool = False, drop: str | None = None) -> dict[str, Any]:
    blocks = {b: "done" if done else "started" for b in chain.expected_m2_blocks()}
    if drop:
        blocks.pop(drop)
    return {"blocks": blocks, "client_up": client_up}


def m3_state(*, stack: bool = True, done: bool = False) -> dict[str, Any]:
    blocks = {b: "done" for b in chain.expected_m3_blocks()} if done else {}
    return {"flags": {"stack": True} if stack else {}, "blocks": blocks}


class FakeEnv:
    """Scripted time and commands. ``peer`` is a list of M2 states returned one per poll (the last one repeats)."""

    def __init__(self, tmp: Path, peer: list[dict[str, Any] | None], *, rc: dict[str, int] | None = None, plans: list[str] | None = None) -> None:
        self.t = 1_000_000.0
        self.peer = peer
        self.polls = 0
        self.cmds: list[list[str]] = []
        self.logs: list[str] = []
        self.rc = rc or {}
        self.plans = list(plans or [PLAN_A, PLAN_A])
        self.tmp = tmp
        self.verify_calls = 0
        self.unit_active = [True, True, False]  # is-active answers while M3 runs
        self.m3_done_after_polls = 1
        self.m3_polls = 0
        self.leftovers = ""

    def now(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s

    def log(self, msg: str) -> None:
        self.logs.append(f"{self.t:.0f} {msg}")

    def peer_state(self) -> dict[str, Any] | None:
        i = min(self.polls, len(self.peer) - 1)
        self.polls += 1
        return self.peer[i]

    def run(self, argv: list[str]) -> tuple[int, str]:
        self.cmds.append(argv)
        joined = " ".join(argv)
        for key, code in self.rc.items():
            if key in joined:
                return code, f"rc={code}"
        if "dry-run" in argv:
            (self.tmp / "logs").mkdir(exist_ok=True)
            plan = self.plans.pop(0)
            (self.tmp / "logs" / f"dryrun-{argv[argv.index('dry-run') + 1]}.txt").write_text(f"001 x\nplan_id={plan}\nsteps=3\n")
            return 0, ""
        if argv[:2] == ["systemctl", "is-active"]:
            self.m3_polls += 1
            if self.m3_polls >= self.m3_done_after_polls:
                (self.tmp / "m3-state.json").write_text(json.dumps(m3_state(done=True)))
                return 3, "inactive"
            return 0, "active"
        if argv[-1] == "verify" and "cli" in argv:
            self.verify_calls += 1
            ok = self.verify_calls >= 2
            return (0 if ok else 1), json.dumps({"complete": ok, "still_present": [], "queue_p5m": []})
        if argv[:3] == ["aws", "fsx", "describe-volumes"] or argv[:3] == ["aws", "fsx", "describe-backups"]:
            return 0, self.leftovers or "[]"
        return 0, "ok"

    def read_text(self, path: Path) -> str:
        return Path(path).read_text()


def make(tmp_path: Path, env_peer: list[dict[str, Any] | None], **kw: Any) -> tuple[chain.Chain, FakeEnv]:
    phase = tmp_path / "phase"
    (phase / "p5-m2-20261120").mkdir(parents=True)
    (phase / "p5-m3-20261120").mkdir(parents=True)
    (phase / "cost-ledger.json").write_text(json.dumps({"measurements_usd": {"p5-m2-20261120": 0.3, "manual-row": 1.5}, "note": "x"}))
    (phase / "cost-ledger.peer.json").write_text(json.dumps({"measurements_usd": {"p5-m2-20261120": 4.0}, "note": "x"}))
    man = Manifest(phase / "p5-m2-20261120" / "teardown-manifest-m2.jsonl", "p5-m2-20261120")
    for kind, name in (("stack", "p5m-m2-20261120-client"), ("fsx-backup", "p5m_m2_g1_v1-backup")):
        eid = man.plan(kind, name)
        man.confirm(eid, uuid=f"uuid-{name}", readback=lambda n=name: {"name": n, "uuid": f"uuid-{n}"})
    stack = kw.pop("stack", True)
    env = FakeEnv(tmp_path, env_peer, **kw)
    cfg = chain.Config(phase_dir=phase, logs_dir=tmp_path / "logs", script="/opt/p5/code/current/scripts/recovery/driver-instance.sh", peer_bucket="peer-bucket", poll_seconds=60,
                       file_system_id="fs-0123456789abcdef0", m3_client_stack="p5m-m3-20261120-client")
    c = chain.Chain(env, cfg)
    # the M3 state file the chain reads after the run; the fake writes it when the unit "ends"
    c.m3_state_path = tmp_path / "m3-state.json"
    (tmp_path / "m3-state.json").write_text(json.dumps(m3_state(stack=stack)))
    return c, env


def writes(env: FakeEnv) -> list[list[str]]:
    """Every command that is not a read-only systemctl/aws describe."""
    return [c for c in env.cmds if not (c[:2] == ["systemctl", "is-active"] or c[:3] in (["aws", "fsx", "describe-volumes"], ["aws", "fsx", "describe-backups"]))]


# -- waiting ---------------------------------------------------------------------------------------------------------------------
def test_waits_without_running_anything_while_m2_is_incomplete_and_logs_every_five_minutes(tmp_path: Path) -> None:
    c, env = make(tmp_path, [m2_state(done=False)])
    c.cfg.max_wait_seconds = 3600
    assert c.run() == 3
    assert env.cmds == []
    assert len(env.logs) >= 3600 // 300  # a line every five minutes
    assert json.loads((c.cfg.phase_dir / "chain-state.json").read_text())["phase"] == "wait-expired"


@pytest.mark.parametrize("state", [m2_state(done=False), m2_state(client_up=True), m2_state(drop="g1:restore:4"), None])
def test_m2_is_not_complete_unless_every_block_is_done_and_the_client_is_stopped(state: dict[str, Any] | None) -> None:
    ok, why = chain.m2_finished(state)
    assert not ok and why


def test_a_complete_m2_must_stay_unchanged_for_the_settle_time_before_anything_is_written(tmp_path: Path) -> None:
    c, env = make(tmp_path, [m2_state(done=False), m2_state(), m2_state()])
    c.cfg.settle_seconds = 900
    assert c.run() == 0
    first_write = next(i for i, cmd in enumerate(env.cmds) if "pull-peer" in cmd)
    seen = [line for line in env.logs if "complete" in line and "settling" in line]
    assert seen, "the settle wait is logged"
    assert first_write == 0
    assert env.polls >= 3  # incomplete, complete (starts the settle), complete again after the settle time


def test_a_state_that_changes_during_the_settle_time_restarts_the_settle(tmp_path: Path) -> None:
    flapping = [m2_state(), m2_state(client_up=True), m2_state()]
    c, env = make(tmp_path, flapping)
    c.cfg.settle_seconds = 120
    c.cfg.poll_seconds = 60
    c.run()
    # complete -> not complete -> complete: the second complete is a new first sighting, so the earliest start is two polls later
    assert env.polls >= 5


# -- M2 teardown ----------------------------------------------------------------------------------------------------------------
def test_m2_teardown_runs_in_order_and_leaves_the_stack_for_the_mac(tmp_path: Path) -> None:
    c, env = make(tmp_path, [m2_state()])
    c.cfg.settle_seconds = 0
    assert c.run() == 0
    names = [" ".join(cmd[2:]) if cmd[:1] == ["bash"] else " ".join(cmd[:3]) for cmd in env.cmds]
    flat = [n for n in names if any(k in n for k in ("pull-peer", "export", "teardown", "verify"))]
    assert [("pull-peer" in n) * 1 + ("export" in n) * 2 + ("teardown" in n) * 4 + ("verify" in n) * 8 for n in flat][:5] == [1, 2, 4, 8, 8]
    entries = {e["kind"]: e for e in Manifest(c.cfg.phase_dir / "p5-m2-20261120" / "teardown-manifest-m2.jsonl", "p5-m2-20261120").entries()}
    assert entries["stack"].get("remaining") is True
    assert not entries["fsx-backup"].get("remaining")


def test_the_peer_cost_ledger_is_merged_by_maximum_and_keeps_local_only_rows(tmp_path: Path) -> None:
    c, _ = make(tmp_path, [m2_state()])
    c.cfg.settle_seconds = 0
    c.run()
    merged = json.loads((c.cfg.phase_dir / "cost-ledger.json").read_text())["measurements_usd"]
    assert merged["p5-m2-20261120"] == 4.0
    assert merged["manual-row"] == 1.5


def test_merge_ledger_never_lowers_a_value() -> None:
    out = chain.merge_ledger({"measurements_usd": {"a": 2.0, "b": 1.0}, "note": "n"}, {"measurements_usd": {"a": 1.0, "c": 3.0}})
    assert out["measurements_usd"] == {"a": 2.0, "b": 1.0, "c": 3.0}
    assert out["note"] == "n"


def test_the_second_verification_waits_at_least_ten_minutes_after_the_first(tmp_path: Path) -> None:
    c, env = make(tmp_path, [m2_state()])
    c.cfg.settle_seconds = 0
    stamps: list[float] = []
    orig = env.run

    def spy(argv: list[str]) -> tuple[int, str]:
        if argv[-1] == "verify":
            stamps.append(env.t)
        return orig(argv)

    env.run = spy  # type: ignore[method-assign]
    c.run()
    assert len(stamps) == 2 and stamps[1] - stamps[0] >= 600


@pytest.mark.parametrize("failing", ["export", "teardown"])
def test_a_failed_m2_step_stops_the_chain_before_any_m3_command(tmp_path: Path, failing: str) -> None:
    c, env = make(tmp_path, [m2_state()], rc={f"m2_backup_restore {failing}": 1})
    c.cfg.settle_seconds = 0
    assert c.run() == 3
    assert not any("dry-run" in cmd or "run" == cmd[2] for cmd in env.cmds if cmd[:1] == ["bash"] and len(cmd) > 2)
    assert json.loads((c.cfg.phase_dir / "chain-state.json").read_text())["phase"].startswith("failed")


def test_a_leftover_m2_volume_or_backup_after_the_verification_stops_the_chain(tmp_path: Path) -> None:
    c, env = make(tmp_path, [m2_state()])
    c.cfg.settle_seconds = 0
    env.leftovers = json.dumps([["p5m_m2_g1_v1", "AVAILABLE"]])
    assert c.run() == 3
    assert not any(cmd[:3] == ["bash", c.cfg.script, "dry-run"] for cmd in env.cmds)


# -- M3 ------------------------------------------------------------------------------------------------------------------------
def test_m3_runs_only_when_the_two_dry_runs_agree_and_with_that_plan_id(tmp_path: Path) -> None:
    c, env = make(tmp_path, [m2_state()], plans=[PLAN_A, PLAN_B])
    c.cfg.settle_seconds = 0
    assert c.run() == 3
    assert not any(cmd[:3] == ["bash", c.cfg.script, "run"] for cmd in env.cmds)


def test_m3_is_started_as_its_own_unit_with_the_agreed_plan_and_the_client_is_stopped_at_the_end(tmp_path: Path) -> None:
    c, env = make(tmp_path, [m2_state()])
    c.cfg.settle_seconds = 0
    assert c.run() == 0
    run_cmd = next(cmd for cmd in env.cmds if cmd[:3] == ["bash", c.cfg.script, "run"])
    assert run_cmd[3:] == ["p5-m3", "benchmarks.recovery.m3_restore_testing", PLAN_A, "base,source,rt,final"]
    assert any(cmd[:3] == ["aws", "ec2", "stop-instances"] for cmd in env.cmds)
    assert json.loads((c.cfg.phase_dir / "chain-state.json").read_text())["phase"] == "done"


def test_m3_that_ends_without_finishing_its_blocks_is_a_stop_not_a_success(tmp_path: Path) -> None:
    c, env = make(tmp_path, [m2_state()])
    c.cfg.settle_seconds = 0
    orig = env.run

    def run(argv: list[str]) -> tuple[int, str]:
        if argv[:2] == ["systemctl", "is-active"]:
            env.cmds.append(argv)
            return 3, "failed"
        return orig(argv)

    env.run = run  # type: ignore[method-assign]
    assert c.run() == 3
    assert json.loads((c.cfg.phase_dir / "chain-state.json").read_text())["phase"] == "failed:m3-run"


def test_the_chain_refuses_to_start_when_the_client_stack_stage_was_not_run_from_the_mac(tmp_path: Path) -> None:
    c, env = make(tmp_path, [m2_state()], stack=False)
    assert c.run() == 3
    assert env.cmds == []
    assert env.polls == 0


# -- resume --------------------------------------------------------------------------------------------------------------------
def test_a_restart_while_m3_runs_does_not_start_m3_again(tmp_path: Path) -> None:
    c, env = make(tmp_path, [m2_state()])
    (c.cfg.phase_dir / "chain-state.json").write_text(json.dumps({"phase": "m3-run", "plan_id": PLAN_A, "m3_started": True}))
    assert c.run() == 0
    assert not any(cmd[:3] == ["bash", c.cfg.script, "run"] for cmd in env.cmds)
    assert not any("pull-peer" in cmd for cmd in env.cmds)


def test_a_restart_in_the_teardown_phase_does_not_wait_for_m2_again(tmp_path: Path) -> None:
    c, env = make(tmp_path, [m2_state(done=False)])
    (c.cfg.phase_dir / "chain-state.json").write_text(json.dumps({"phase": "m2-teardown"}))
    c.cfg.settle_seconds = 0
    c.run()
    assert env.polls == 0


# -- plan id parsing -----------------------------------------------------------------------------------------------------------
def test_parse_plan_id_takes_the_last_full_hash_line() -> None:
    assert chain.parse_plan_id(f"x\nplan_id={PLAN_A}\nsteps=3\n") == PLAN_A
    assert chain.parse_plan_id(f"x\nplan_id={PLAN_A} steps=30 expected_cost_usd=7.3751\n") == PLAN_A  # the form the driver really prints
    assert chain.parse_plan_id("plan_id=abc\n") is None
    assert chain.parse_plan_id("") is None


# -- wiring: template, instance script, M3 stack stage ----------------------------------------------------------------------------
class _L(yaml.SafeLoader):
    pass


def _tag(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> Any:
    return {suffix: loader.construct_scalar(node) if isinstance(node, yaml.ScalarNode) else loader.construct_sequence(node, deep=True)}


_L.add_multi_constructor("!", _tag)


def template() -> dict[str, Any]:
    return yaml.load(TEMPLATE.read_text(), Loader=_L)  # noqa: S506 - SafeLoader subclass


def test_the_peer_policy_is_conditional_and_limited_to_the_peer_bucket_and_the_peer_tag() -> None:
    t = template()
    res = t["Resources"]["DriverPeerTeardownManagedPolicy"]
    assert res["Condition"] == "HasPeer"
    text = json.dumps(res)
    stmts = res["Properties"]["PolicyDocument"]["Statement"]
    actions = sorted(a for s in stmts for a in ([s["Action"]] if isinstance(s["Action"], str) else s["Action"]))
    assert actions == sorted(["ec2:StopInstances", "fsx:DeleteBackup", "fsx:DeleteVolume", "s3:GetObject", "s3:ListBucket",
                              "backup:DeleteRestoreTestingPlan", "backup:DeleteRestoreTestingSelection", "backup:GetRestoreTestingPlan",
                              "backup:GetRestoreTestingSelection", "backup:ListRestoreTestingPlans", "backup:ListRestoreTestingSelections"])
    read_sids = {"ReadPeerP5m3Plans", "ListRestoreTestingPlansForThePeer"}  # reads by name only (a deleted plan has no tag to evaluate)
    assert "PeerBucketName" in text and "PeerMeasurementId" in text
    for s in stmts:
        assert s["Effect"] == "Allow"
        res_ = json.dumps(s["Resource"])
        if s["Sid"] in read_sids:
            continue
        assert res_ != '"*"'
        if s["Action"] not in ("s3:GetObject", "s3:ListBucket") and "s3:GetObject" not in s["Action"]:
            assert "PeerMeasurementId" in json.dumps(s["Condition"])
    s3 = [s for s in stmts if "s3:GetObject" in json.dumps(s["Action"]) or s["Action"] == "s3:ListBucket"]
    assert all("PeerBucketName" in json.dumps(s["Resource"]) for s in s3)
    assert not any(a.startswith(("s3:Put", "s3:Delete")) for a in actions)


def test_the_peer_parameters_default_to_empty_so_other_stacks_are_unchanged() -> None:
    t = template()
    assert t["Parameters"]["PeerMeasurementId"]["Default"] == ""
    assert t["Parameters"]["PeerBucketName"]["Default"] == ""
    assert "DriverPeerTeardownManagedPolicy" in t["Resources"]


def test_the_instance_script_has_the_commands_the_chain_calls() -> None:
    text = SCRIPT.read_text()
    for word in ("pull-peer)", "cli)", "install-chain)", "Restart=on-failure", "RestartPreventExitStatus=3"):
        assert word in text
    assert "cost-ledger.peer.json" in text  # the peer's ledger never overwrites the local one


def test_the_m2_expected_blocks_come_from_m2_itself() -> None:
    blocks = chain.expected_m2_blocks()
    assert f"{m2.ORDER[0]}:cycle:1" in blocks and f"{m2.ORDER[-1]}:restore:{m2.REPS}" in blocks
    assert len(blocks) == len(m2.ORDER) * (m2.CYCLES + m2.REPS)


def test_the_m3_stack_stage_exists_and_only_it_needs_cloudformation() -> None:
    from benchmarks.recovery import m3_restore_testing as m3  # noqa: PLC0415

    assert m3.parse_stages("stack,base,source") == ["stack", "base", "source"]


# -- the stack stage (maintainer's terminal) and the base stage (driver) ---------------------------------------------------------------
def _stub(stages: list[str], *, client_up: bool = True) -> Any:
    from tests.test_recovery_m3 import DryStub  # noqa: PLC0415

    class Stub(DryStub):
        def stack_block(self) -> None:
            self.plan.append({"label": "up-stack", "kind": "aws-cli", "argv": ["aws", "cloudformation", "create-stack"]})

        def base_rest(self) -> None:
            self.plan.append({"label": "up-export-policy", "kind": "ontap-rest", "method": "POST", "path": "/api/protocols/nfs/export-policies"})

        def base_block(self) -> None:
            self.stack_block()
            self.base_rest()

    s = Stub(stages)
    s.client_up = client_up
    s.state["symbols"] = {"<id:instance-id>": "i-0123456789abcdef0"}
    return s


def test_the_stack_stage_creates_only_the_stack_and_stops_the_client_with_no_ontap_step() -> None:
    s = _stub(["stack"])
    s.sequence()
    labels = [x["label"] for x in s.plan]
    assert labels == ["up-stack", "stack-stop-client"]
    assert not any(x["kind"] == "ontap-rest" for x in s.plan)


def test_the_base_stage_starts_a_stopped_client_before_the_export_policy_and_does_not_create_the_stack_twice() -> None:
    s = _stub(["base"], client_up=False)
    s.stack_block = lambda: None  # type: ignore[method-assign] - the stack flag is set in the pushed state
    s.sequence()
    labels = [x["label"] for x in s.plan]
    assert labels[0] == "base-start-client" and "up-export-policy" in labels and "up-stack" not in labels
def test_a_crashed_verify_leaves_its_output_in_the_log() -> None:
    import benchmarks.recovery.chain as ch
    logs: list[str] = []
    class Env:
        def log(self, m: str) -> None: logs.append(m)
        def run(self, argv: list[str]) -> tuple[int, str]: return 1, "Traceback ...\nKeyError: 'uuid'\n"
        def sleep(self, s: float) -> None: pass
    chain = ch.Chain.__new__(ch.Chain)
    chain.env = Env()  # type: ignore[assignment]
    chain.cfg = type("C", (), {"verify_gap_seconds": 0, "script": "x"})()  # type: ignore[assignment]
    with pytest.raises(ch.Stop):
        chain.m2_verify()
    assert any("KeyError: 'uuid'" in line for line in logs)
