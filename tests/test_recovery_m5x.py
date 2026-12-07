"""M5X (cross-file-system SnapMirror) pieces that run without AWS: routing to the gate cluster, the cluster-peer operations, the passphrase staying out of the plan,
the Teardown_Manifest's steps for the new kinds, the sequence step, and the driver role's two extra statements (scoped to the gate secret and the gate file system)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from benchmarks.recovery import guards, ops, teardown
from benchmarks.recovery import m5x_crossfs as m5x
from benchmarks.recovery import sequence as seq

TEMPLATE = Path(__file__).resolve().parent.parent / "templates" / "recovery-measurement-driver.yaml"
SRC_IPS, GATE_IPS = ["10.0.1.10", "10.0.2.10"], ["10.0.1.20", "10.0.2.20"]


class _Client:
    def __init__(self, name: str) -> None:
        self.name, self.calls = name, []

    def request(self, method: str, path: str, body: Any = None, query: Any = None, **_: Any) -> dict[str, Any]:
        self.calls.append((method, path))
        return {}


def test_an_operation_for_the_gate_goes_to_the_gate_client_and_never_to_the_other_cluster() -> None:
    mine, gate = _Client("mine"), _Client("gate")
    ops.execute(ops.on_gate(ops.snapmirror_transfer("u1")[0]).as_plan(), aws_runner=lambda a: "", ontap=mine, ontap_gate=gate)
    ops.execute(ops.snapmirror_transfer("u2")[0].as_plan(), aws_runner=lambda a: "", ontap=mine, ontap_gate=gate)
    assert [c[1] for c in gate.calls] == ["/snapmirror/relationships/u1/transfers"] and [c[1] for c in mine.calls] == ["/snapmirror/relationships/u2/transfers"]
    with pytest.raises(RuntimeError):  # a gate operation with no gate client is refused, not sent to the verification file system
        ops.execute(ops.on_gate(ops.snapmirror_transfer("u3")[0]).as_plan(), aws_runner=lambda a: "", ontap=mine, ontap_gate=None)
    assert len(mine.calls) == 1


def test_the_target_is_part_of_the_plan_and_changes_the_plan_id() -> None:
    plain, gated = ops.snapmirror_transfer("<uuid-of:r>")[0].as_plan(), ops.on_gate(ops.snapmirror_transfer("<uuid-of:r>")[0]).as_plan()
    assert "target" not in plain and gated["target"] == "gate"
    assert guards.plan_id([plain]) != guards.plan_id([gated])


def test_the_cluster_peer_uses_the_passphrase_symbol_and_the_plan_never_holds_a_passphrase() -> None:
    op = ops.cluster_peer_create(SRC_IPS, target="gate")[0].as_plan()
    assert op["method"] == "POST" and op["path"] == "/api/cluster/peers" and op["target"] == "gate"
    assert op["body"]["remote"]["ip_addresses"] == SRC_IPS and op["body"]["authentication"]["passphrase"] == ops.CLUSTER_PEER_PASSPHRASE
    assert op["body"]["encryption"]["proposed"] == "tls_psk"
    ops.assert_real_plan([op])
    ops.check_op_is_safe(op)
    for bad in ([], ["not-an-ip"], ["10.0.1.1; rm"]):
        with pytest.raises(ValueError):
            ops.cluster_peer_create(bad, target=None)


def test_the_passphrase_is_in_memory_only_and_alphanumeric() -> None:
    p = m5x.new_passphrase()
    assert len(p) == 16 and p.isalnum() and p != m5x.new_passphrase()
    assert "passphrase" not in json.dumps(m5x.STAGES_ALL)


def test_the_svm_peer_names_the_peer_cluster_and_is_accepted_on_the_other_side() -> None:
    ask = ops.svm_peer_create_remote("p5m_gate_svm", "fsxsvm03", "FsxId0src", target="gate")[0].as_plan()
    assert ask["body"]["peer"] == {"cluster": {"name": "FsxId0src"}, "svm": {"name": "fsxsvm03"}} and ask["body"]["applications"] == ["snapmirror"] and ask["target"] == "gate"
    acc = ops.svm_peer_accept("<uuid-of:x>", target=None)[0].as_plan()
    assert acc["method"] == "PATCH" and acc["body"] == {"state": "peered"} and "target" not in acc


def _entry(kind: str, name: str, **extra: Any) -> dict[str, Any]:
    return {"kind": kind, "name": name, "uuid": f"{name}-gate-uuid", "entry_id": "e1", "state": "created", **extra}


def test_the_teardown_of_a_cluster_peer_deletes_both_records_and_comes_after_the_svm_peer_and_volumes() -> None:
    steps = teardown._real_steps(_entry("cluster-peer", "p5m_xpeer_cluster", src_uuid="src-uuid", target="gate"))  # noqa: SLF001
    plan = [o.as_plan() for _, s in steps for o in s]
    assert [(o["method"], o.get("target"), o["path"]) for o in plan] == [("DELETE", "gate", "/api/cluster/peers/p5m_xpeer_cluster-gate-uuid"), ("DELETE", None, "/api/cluster/peers/src-uuid")]
    order = teardown.KIND_ORDER
    assert order.index("snapmirror") < order.index("fsx-volume") < order.index("svm-peer") < order.index("cluster-peer") < order.index("svm")


def test_a_cross_file_system_relationship_is_deleted_on_the_gate_and_released_on_the_source() -> None:
    e = _entry("snapmirror", "p5m_rel_d", target="gate", source_path="fsxsvm03:p5m_m5_s01", destination_path="p5m_gate_svm:p5m_m5x_c01_r1")
    plan = [o.as_plan() for _, s in teardown._step_ops(e) for o in s]  # noqa: SLF001
    assert plan[0]["target"] == "gate" and plan[0]["method"] == "DELETE" and "target" not in plan[1]
    assert plan[1]["query"] == {"source-path": "fsxsvm03:p5m_m5_s01", "destination-path": "p5m_gate_svm:p5m_m5x_c01_r1"}


def test_the_queue_purge_of_a_gate_volume_goes_to_the_gate_cluster() -> None:
    class M:
        prefix = "p5m_"

        def created(self) -> list[dict[str, Any]]:
            return [_entry("fsx-volume", "p5m_m5x_c01_r1", vserver="p5m_gate_svm", target="gate", deleted_at="t", fsx_id="")]

    purge = [o for o in teardown.build_teardown_plan(M()).ops if "recovery-queue/purge" in str(o.get("path"))]  # type: ignore[arg-type]
    assert len(purge) == 1 and purge[0]["target"] == "gate"


def test_the_arms_alternate_a_b_c_and_the_gate_volume_name_keeps_the_prefix() -> None:
    order = m5x.arm_order(2)
    assert [a for _, a in order] == ["same-svm", "two-svm", "cross-fs"] * 2 and [r for r, _ in order] == [1, 1, 1, 2, 2, 2]
    guards.check_name_prefix(m5x.xdst_name(10, 4))
    assert m5x.parse_stages("peer,abc") == ["peer", "abc"]
    with pytest.raises(ValueError):
        m5x.parse_stages("ab")


def test_with_m5x_the_sequence_runs_no_separate_m5_and_m5x_comes_before_the_forensics_steps() -> None:
    from benchmarks.forensics.chain import parse_units

    base = seq.build_steps("p5-m3-20261120", "p5-m4-20261122", "p5-m5-20261122", "../phase6/p6-{fm}-20261122", parse_units("fm1+fm2"))
    assert not [s for s in base if s.name.startswith("m5x")] and [s.name for s in base if s.name.startswith("m5")] == ["m5-stack", "m5"]
    steps = seq.build_steps("p5-m3-20261120", "p5-m4-20261122", "p5-m5-20261122", "../phase6/p6-{fm}-20261122", parse_units("fm1+fm2"), "p5-m5-20261125")
    names = [s.name for s in steps]
    assert "m5" not in names and "m5-stack" not in names
    assert names.index("m4-g50") < names.index("m5x-stack") < names.index("m5x") < names.index("fm1")
    x = steps[names.index("m5x")]
    assert x.module == seq.M5X_MODULE and x.state_rel == "p5-m5-20261125/state-m5x.json" and x.stages == seq.M5X_STAGES


# -- the driver role's extra rights ---------------------------------------------------------------------------------------------------------
class _Loader(yaml.SafeLoader):
    pass


_Loader.add_multi_constructor("!", lambda loader, suffix, node: {suffix: loader.construct_scalar(node) if isinstance(node, yaml.ScalarNode) else (loader.construct_sequence(node, deep=True) if isinstance(node, yaml.SequenceNode) else loader.construct_mapping(node, deep=True))})


@pytest.fixture(scope="module")
def template() -> dict[str, Any]:
    return yaml.load(TEMPLATE.read_text(encoding="utf-8"), Loader=_Loader)  # noqa: S506


def _acts(stmt: dict[str, Any]) -> list[str]:
    a = stmt["Action"]
    return [a] if isinstance(a, str) else list(a)


def test_the_gate_policy_reads_one_secret_and_creates_volumes_on_one_file_system_only(template: dict[str, Any]) -> None:
    res = template["Resources"]["DriverCrossFsManagedPolicy"]
    assert res["Condition"] == "CrossFsEnabled" and res["Properties"]["Roles"] == [{"Ref": "DriverRole"}]
    stmts = res["Properties"]["PolicyDocument"]["Statement"]
    secret = [s for s in stmts if any(a.startswith("secretsmanager:") for a in _acts(s))]
    assert len(secret) == 1 and secret[0]["Resource"] == {"Ref": "GateFsxAdminSecretArn"} and set(_acts(secret[0])) == {"secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"}
    other = [s for s in stmts if s not in secret]
    create = [s for s in other if _acts(s) == ["fsx:CreateVolume"]]
    delete = [s for s in other if s not in create]
    assert len(create) == 1 and "file-system/${GateFileSystemId}" in json.dumps(create[0]["Resource"])
    assert len(delete) == 1 and set(_acts(delete[0])) == {"fsx:DeleteVolume", "fsx:DeleteStorageVirtualMachine", "fsx:DeleteFileSystem"}
    for r in delete[0]["Resource"]:  # the volumes and the SVM of the gate file system only
        arn = r["Sub"]
        assert arn.endswith(("file-system/${GateFileSystemId}", "volume/${GateFileSystemId}/*", "storage-virtual-machine/${GateFileSystemId}/*"))
    for s in stmts:
        text = json.dumps(s["Resource"]).replace("${GateFileSystemId}/*", "")
        assert s["Effect"] == "Allow" and "*" not in text and not any(a.endswith("*") for a in _acts(s))


def test_no_other_statement_of_the_driver_stack_can_read_the_gate_secret_or_names_the_gate_file_system(template: dict[str, Any]) -> None:
    for name, res in template["Resources"].items():
        if name == "DriverCrossFsManagedPolicy":
            continue
        assert "GateFsxAdminSecretArn" not in json.dumps(res) and "GateFileSystemId" not in json.dumps(res), name
    for p in ("GateFileSystemId", "GateFsxAdminSecretArn"):
        assert template["Parameters"][p]["Default"] == ""  # off unless both are given
    assert template["Conditions"]["CrossFsEnabled"] == {"Fn::And": [{"Fn::Not": [{"Fn::Equals": [{"Ref": "GateFileSystemId"}, ""]}]}, {"Fn::Not": [{"Fn::Equals": [{"Ref": "GateFsxAdminSecretArn"}, ""]}]}]} or "And" in template["Conditions"]["CrossFsEnabled"]


def test_lags_plans_the_same_svm_and_the_cross_file_system_relationship_in_one_window() -> None:
    x = object.__new__(m5x.M5X)
    x.dry, x.state, x.plan = True, {"nfs_dns": "nfs.example"}, []
    steps: list[tuple[str, dict[str, Any]]] = []
    ssm: list[str] = []
    x.block = lambda bid: True  # type: ignore[method-assign]
    x.end = x.cost_begin = x.list_metrics_block = lambda *a: None  # type: ignore[method-assign]
    x.cost_check = x.ensure_client = lambda *a, **k: None  # type: ignore[method-assign]
    x.once = lambda bid, fn: fn()  # type: ignore[method-assign]
    x.step = lambda label, op, **k: steps.append((label, op.as_plan())) or {"outcome": "ok"}  # type: ignore[method-assign]
    x.ssm = lambda label, cmds, **k: ssm.append(label) or {}  # type: ignore[method-assign]
    x.create_dp = lambda tag, name, svm, size: steps.append((f"dp {name} {svm}", {}))  # type: ignore[method-assign]
    x.create_relationship = lambda tag, a, src, b, dst, schedule=None: steps.append((f"rel {dst} {schedule}", {})) or 0.0  # type: ignore[method-assign]
    x.delete_relationship = lambda tag, a, src, b, dst: steps.append((f"del {dst}", {}))  # type: ignore[method-assign]
    x.retire_in = lambda tag, dst, svm: steps.append((f"retire {dst} {svm}", {}))  # type: ignore[method-assign]
    sampled: list[list[str]] = []
    x.sample_lags = lambda dsts: sampled.append(list(dsts))  # type: ignore[method-assign]
    x.lags()
    labels = [lbl for lbl, _ in steps]
    from benchmarks.recovery import m5_snapmirror as m5  # noqa: PLC0415
    assert labels[0].startswith(f"dp {m5.LAG_DST} ") and labels[1] == "lags-create-dp-volume"
    assert f"rel {m5.LAG_DST} 5min" in labels
    create = next(op for lbl, op in steps if lbl == "lags-snapmirror-create")
    assert create.get("target") == "gate" and create["body"]["transfer_schedule"] == {"name": "5min"}
    assert create["body"]["destination"]["path"] == f"{m5x.GATE_SVM}:{m5x.XLAG_DST}"
    assert sampled == [[m5.LAG_DST, m5x.XLAG_DST]] and ssm == ["lag-start-load", "lags-stop-load"]
    assert labels[-2:] == [f"retire {m5.LAG_DST} {m5x.m0.SVM}", f"retire {m5x.XLAG_DST} {m5x.GATE_SVM}"]
    assert m5x.STAGES_DEFAULT.index("abc") < m5x.STAGES_DEFAULT.index("lags") < m5x.STAGES_DEFAULT.index("peer-retire")
    assert seq.M5X_STAGES.split(",") == list(m5x.STAGES_DEFAULT)


def test_samples_of_two_relationships_are_read_back_per_relationship(tmp_path: Path) -> None:
    x = object.__new__(m5x.M5X)
    x.samples_path = tmp_path / "lag-samples.jsonl"
    x.samples_path.write_text("\n".join(json.dumps(r) for r in [{"at": "t1", "dst": "a", "lag_seconds": 1}, {"at": "t1", "dst": "b", "lag_seconds": 2}, {"at": "t0", "lag_seconds": 9}]))
    assert [r["lag_seconds"] for r in x.read_samples("a")] == [1, 9] and [r["lag_seconds"] for r in x.read_samples("b")] == [2, 9] and len(x.read_samples()) == 3


def test_the_cluster_peer_waits_read_only_the_record_of_the_other_cluster() -> None:
    """The verification file system has peers of its own; a wait over all records never sees exactly one and timed out on the first run."""
    x = object.__new__(m5x.M5X)
    x.dry, x.state = False, {"gate_cluster": {"name": "FsxIdGATE", "uuid": "g"}, "blocks": {}}
    x.fs_id, x.baseline = "fs-src", {"ontap": {"cluster_name": "FsxIdSRC"}}
    waits: list[tuple[str, dict[str, str]]] = []

    class _M:
        def plan(self, *a: Any, **k: Any) -> str:
            return "e1"
        def confirm(self, *a: Any, **k: Any) -> None:
            pass
        def _append(self, *a: Any, **k: Any) -> None:
            pass
    x.manifest = _M()  # type: ignore[assignment]
    x.block = lambda bid: True  # type: ignore[method-assign]
    x.end = x.save_state = x.ensure_alive = lambda *a: None  # type: ignore[method-assign]
    x.bind = lambda *a: None  # type: ignore[method-assign]
    x.intercluster_ips = lambda fs: ["10.0.0.1", "10.0.0.2"]  # type: ignore[method-assign]
    x.step = lambda *a, **k: {"outcome": "ok"}  # type: ignore[method-assign]
    x.gate_get = lambda path, q=None: {"records": []}  # type: ignore[method-assign]
    x.get = lambda path, q=None: {"records": []}  # type: ignore[method-assign]
    x.svm_peer_record = lambda *a: {"uuid": "u"}  # type: ignore[method-assign]

    def wait(getter: Any, path: str, query: dict[str, str], want: str, what: str) -> dict[str, Any]:
        waits.append((path, query))
        return {"uuid": "u"}
    x.wait_peer_state = wait  # type: ignore[method-assign]
    x.peer()
    cluster = [q for p, q in waits if p == "/cluster/peers"]
    assert [q.get("name") for q in cluster] == ["FsxIdSRC", "FsxIdGATE"]


def test_the_gate_dp_volume_create_matches_its_plan_after_the_svm_id_is_bound() -> None:
    sid = "svm-0123456789abcdef2"
    planned: list[dict[str, Any]] = []
    real_steps: list[dict[str, Any]] = []
    binds: dict[str, str] = {}
    for dry in (True, False):
        x = object.__new__(m5x.M5X)
        x.dry, x._passphrase = dry, None
        x.state = {"symbols": dict(binds), "gate_svm_id": sid}
        x.manifest = type("M", (), {"plan": lambda self, *a, **k: "e1", "abandon": lambda self, *a: None})()  # type: ignore[assignment]
        x.bind = lambda sym, real, x=x: x.state["symbols"].__setitem__(sym, real)  # type: ignore[method-assign]
        out = planned if dry else real_steps
        x.step = lambda label, op, out=out, x=x, **k: out.append(teardown._swap(op, x.swaps()).as_plan()) or {"outcome": "error"}  # type: ignore[method-assign]  # noqa: SLF001
        if dry:
            x.create_dp_gate("t", "p5m_m5x_c01_r1", 4096)
        else:
            with pytest.raises(SystemExit):
                x.create_dp_gate("t", "p5m_m5x_c01_r1", 4096)
        binds = x.state["symbols"]
    assert sid in json.dumps(real_steps) and sid not in json.dumps(planned)
    assert guards._symbolize(real_steps[0], {v: k for k, v in binds.items()}) == planned[0]  # noqa: SLF001


def test_a_peer_with_the_same_uuid_on_both_clusters_matches_both_planned_deletes() -> None:
    """ONTAP gives an SVM peer one UUID on both clusters; the state binds that value to the source symbol, so the gate-side delete needs its own."""
    uuid = "e899414a-e73d-11f1-92b6-4f220bcba87f"
    entry = {"kind": "svm-peer", "name": "p5m_xpeer_svm", "uuid": uuid, "src_uuid": uuid, "target": "gate", "entry_id": "e1"}
    planned = [o.as_plan() for _n, step in teardown._step_ops(entry) for o in step]  # noqa: SLF001
    state_bindings = {uuid: "<uuid-of:p5m_xpeer_svm-src>"}
    sides = [{uuid: "<uuid-of:p5m_xpeer_svm>"}, {uuid: "<uuid-of:p5m_xpeer_svm-src>"}]
    gate = guards.PlanGate()
    gate.start(gate.register_dry_run(planned))
    for n, (_name, step) in enumerate(teardown._real_steps(entry)):  # noqa: SLF001
        for op in step:
            gate.authorize(op.as_plan(), {**state_bindings, **sides[n]})
    with pytest.raises(guards.GuardError):  # the state's bindings alone refuse the gate-side delete (the failure of 2026-11-24T19:42Z)
        g2 = guards.PlanGate()
        g2.start(g2.register_dry_run(planned))
        g2.authorize(teardown._real_steps(entry)[0][1][0].as_plan(), state_bindings)  # noqa: SLF001


def test_a_planned_gate_volume_left_by_a_refused_attempt_is_abandoned_when_a_later_one_was_created() -> None:
    x = object.__new__(m5x.M5X)
    x.manifest = type("M", (), {"created": lambda self: [{"entry_id": "e9", "kind": "fsx-volume", "name": "p5m_m5x_c01_r1", "state": "created"}]})()  # type: ignore[assignment]
    assert x.find_planned({"entry_id": "e4", "kind": "fsx-volume", "name": "p5m_m5x_c01_r1", "target": "gate"}) is None


def _dry_chain_host(cls: Any, state: dict[str, Any]) -> tuple[Any, list[tuple[str, dict[str, Any]]], list[tuple[str, list[str]]]]:
    x = object.__new__(cls)
    x.dry, x.state, x.plan = True, state, []
    steps: list[tuple[str, dict[str, Any]]] = []
    ssm: list[tuple[str, list[str]]] = []
    x.step = lambda label, op, **k: steps.append((label, op.as_plan())) or {"outcome": "ok"}  # type: ignore[method-assign]
    x.ssm = lambda label, cmds, **k: ssm.append((label, list(cmds))) or {}  # type: ignore[method-assign]
    return x, steps, ssm


def test_the_cross_file_system_failback_chain_sends_each_step_to_the_cluster_that_holds_its_relationship() -> None:
    from benchmarks.recovery import m5_snapmirror as m5  # noqa: PLC0415
    x, steps, ssm = _dry_chain_host(m5x.M5X, {"nfs_dns": "nfs.example", "gate_nfs_dns": "gate-nfs.example"})
    dst = m5x.xdst_name(1, 1)
    ok, _, err = x.failback_chain("t", m5.series(1), dst, 1, "nfs.example", m5x.GATE_SVM)
    assert ok is True and err is None
    where = {lbl: op.get("target") for lbl, op in steps}
    # the forward relationship lives on the gate (its destination): quiesce, break, the destination's PATCH, the forward resync, the reverse's release
    for lbl in ("t-break-1", "t-break-2", "t-dst-writable", "t-forward-resync", "t-reverse-release-source"):
        assert where[lbl] == "gate", lbl
    # the reverse relationship's destination is the verification file system's source volume
    for lbl in ("t-reverse-create", "t-reverse-resync", "t-reverse-update", "t-reverse-break-1", "t-reverse-break-2", "t-reverse-delete-destination"):
        assert where[lbl] is None, lbl
    ops_by = dict(steps)
    assert ops_by["t-dst-writable"]["body"]["nas"]["export_policy"]["name"] == m5x.GATE_POLICY
    assert ops_by["t-reverse-create"]["body"]["source"]["path"] == f"{m5x.GATE_SVM}:{dst}"
    assert ops_by["t-reverse-release-source"]["query"]["source-path"] == f"{m5x.GATE_SVM}:{dst}"
    write = next(c for lbl, c in ssm if lbl == "t-dst-write")
    assert any(f".fsx.ap-northeast-1.amazonaws.com:/{dst}" in c and "<gate-svm-id>." in c for c in write)  # the same text the run sends


def test_the_same_svm_failback_chain_stays_on_the_verification_file_system_with_its_own_export_policy() -> None:
    from benchmarks.recovery import m5_snapmirror as m5  # noqa: PLC0415
    x, steps, ssm = _dry_chain_host(m5.M5, {"nfs_dns": "nfs.example"})
    dst = m5.dst_name("same-svm", 10, 2)
    ok, _, _ = x.failback_chain("t", m5.series(10), dst, 2, "nfs.example", m5.m0.SVM)
    assert ok is True and all(op.get("target") is None for _, op in steps)
    ops_by = dict(steps)
    assert ops_by["t-dst-writable"]["body"]["nas"]["export_policy"]["name"] == m5.EXPORT_POLICY
    assert ops_by["t-reverse-create"]["body"]["source"]["path"] == f"{m5.m0.SVM}:{dst}"
    assert ops_by["t-reverse-release-source"]["query"]["source-path"] == f"{m5.m0.SVM}:{dst}"
    assert any(f"nfs.example:/{dst}" in c for c in next(c for lbl, c in ssm if lbl == "t-dst-write"))


def test_chain_applies_keeps_the_first_runs_scope_by_default_and_covers_every_arm_with_all() -> None:
    from benchmarks.recovery import m5_snapmirror as m5  # noqa: PLC0415
    assert m5.chain_applies("two-svm", 1, "two-svm-1") and not m5.chain_applies("two-svm", 10, "two-svm-1") and not m5.chain_applies("same-svm", 1, "two-svm-1")
    assert all(m5.chain_applies(a, g, "all") for a in ("same-svm", "two-svm", "cross-fs") for g in (1, 10))
    with pytest.raises(ValueError):
        m5.chain_applies("two-svm", 1, "some")


def test_the_gate_export_policy_is_deleted_on_the_gate_cluster() -> None:
    steps = teardown._real_steps(_entry("export-policy", m5x.GATE_POLICY, target="gate", vserver=m5x.GATE_SVM))  # noqa: SLF001
    plan = [o.as_plan() for _, s in steps for o in s]
    assert [(o["method"], o.get("target")) for o in plan] == [("DELETE", "gate")]
    plain = teardown._real_steps(_entry("export-policy", "p5m_m5_policy2"))  # noqa: SLF001
    assert [o.as_plan().get("target") for _, s in plain for o in s] == [None]


def test_the_force_observation_plans_both_restores_the_update_and_the_resync_on_a_throwaway_pair() -> None:
    from benchmarks.recovery import m5_snapmirror as m5  # noqa: PLC0415
    x, steps, ssm = _dry_chain_host(m5.M5, {"nfs_dns": "nfs.example"})
    calls: list[str] = []
    x.block = lambda bid: True  # type: ignore[method-assign]
    x.end = x.cost_begin = lambda *a: None  # type: ignore[method-assign]
    x.cost_check = x.ensure_client = lambda *a, **k: None  # type: ignore[method-assign]
    x.create_volume = lambda tag, s: calls.append(f"vol {s.vol}")  # type: ignore[method-assign]
    x.create_dp = lambda tag, name, svm, size: calls.append(f"dp {name}")  # type: ignore[method-assign]
    x.create_relationship = lambda tag, a, src, b, dst, schedule=None: calls.append(f"rel {src} {dst}") or 0.0  # type: ignore[method-assign]
    x.delete_relationship = lambda tag, a, src, b, dst: calls.append(f"del {dst}")  # type: ignore[method-assign]
    x.retire_in = lambda tag, name, svm: calls.append(f"retire {name}")  # type: ignore[method-assign]
    x.force_probe()
    labels = [lbl for lbl, _ in steps]
    by = dict(steps)
    assert labels.index("force-snapshot-old") < labels.index("force-initialize") < labels.index("force-restore-without-force") < labels.index("force-restore-with-force")
    assert by["force-restore-without-force"]["body"] == {"vserver": m5.m0.SVM, "volume": m5.FORCE_SRC, "snapshot": m5.FORCE_SNAP}
    assert by["force-restore-with-force"]["body"]["force"] is True
    assert labels.index("force-restore-with-force") < labels.index("force-update-after-restore") < labels.index("force-resync-after-restore")
    assert calls == [f"vol {m5.FORCE_SRC}", f"dp {m5.FORCE_DST}", f"rel {m5.FORCE_SRC} {m5.FORCE_DST}", f"del {m5.FORCE_DST}", f"retire {m5.FORCE_DST}", f"retire {m5.FORCE_SRC}"]
    assert m5.FORCE_SRC.startswith("p5m_") and m5.FORCE_SNAP.startswith("p5m_")
    assert "force" not in m5.STAGES_DEFAULT and "force" in m5x.STAGES_ALL and "force" not in m5x.STAGES_DEFAULT


def test_a_pair_stopped_mid_chain_is_replaced_by_an_extra_repetition_with_new_names() -> None:
    x = object.__new__(m5x.M5X)
    x.state = {"blocks": {"ab:1:same-svm": "done", "ab:1:two-svm": "started"}}
    order = x.pair_order()
    assert (1, "two-svm") not in order and order[-1] == (5, "two-svm") and len(order) == len(m5x.arm_order())
    from benchmarks.recovery import m5_snapmirror as m5  # noqa: PLC0415
    assert m5.dst_name("two-svm", 1, 5) == "p5m_m5_b01_r5" != m5.dst_name("two-svm", 1, 1)
