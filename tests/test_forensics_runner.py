"""The executor base and the driver's run path: plan gate, state, ledger caps, lock, read retry, write stop (design D-4; P3, P8, P11)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from benchmarks.forensics import driver, fm_guards, runner
from benchmarks.forensics import fm3_admin_audit as fm3
from benchmarks.forensics import ops_forensics as fops
from benchmarks.forensics.runner import NeedsHuman, WriteStop
from benchmarks.recovery import common, guards, ops
from benchmarks.recovery.ops import Op
from tests.forensics_fm_helpers import CLIENT, FakeOntap, make_private, no_aws, ontap_error, real_instance  # noqa: F401

ALL_STAGES = [n for fm in driver.FM_CLASSES for n in driver.stage_names(fm)]
NO_OPERATION = {"fm3:ems", "fm4:windows", "fm5:decision"}  # read-only or local stages: nothing to plan
# -- the plan ----------------------------------------------------------------------------------------------------------
def test_every_stage_of_every_measurement_plans_with_real_operations_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_private(tmp_path, monkeypatch)
    instances, ids, chosen = driver.build_plans(["all"])
    assert set(chosen) == set(driver.FM_CLASSES) and set(ids) == set(ALL_STAGES) - NO_OPERATION
    for inst in instances.values():
        ops.assert_real_plan(inst.plan_ops())  # no echo, no stub
        for op in inst.plan_ops():
            fm_guards.check_op(op, dry=True, audit_patch=inst.audit_patch_policy())
            text = json.dumps(op)
            assert not re.search(r"snaplock|snapshot[-_]locking|expiry", text, re.I)
            if op["kind"] == "ontap-rest" and op["method"] != "GET" and op["path"] == "/api/storage/volumes":
                assert op["body"]["name"].startswith("p6f_")
def test_the_dry_run_is_deterministic_and_the_last_line_is_the_plan_id(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    make_private(tmp_path, monkeypatch)
    lines = []
    for _ in range(2):
        assert driver.main(["dry-run"]) == 0
        lines.append(capsys.readouterr().out.strip().splitlines()[-1])
    assert lines[0] == lines[1] and re.fullmatch(r"plan_id=[0-9a-f]{64} stages=17", lines[0])  # FM5 has a "big" stage (100 GiB) since 2026-11-28
def test_a_stage_that_is_done_has_no_plan_and_a_restart_lists_only_what_is_left(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_private(tmp_path, monkeypatch)
    _, before, _ = driver.build_plans(["fm3:capability"])
    inst = fm3.FM3(dry=False)
    inst.mark("fm3:capability", "done")
    _, after, _ = driver.build_plans(["fm3:capability"])
    assert "fm3:capability" in before and after == {}
# -- the run is refused unless the plan id of a dry-run is given --------------------------------------------------------------
def test_run_refuses_without_the_plan_id_or_with_another_one_and_sends_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    make_private(tmp_path, monkeypatch)
    fake = FakeOntap()
    monkeypatch.setattr(runner.FmRun, "open_session", lambda self: setattr(self, "client", fake))
    assert driver.main(["run", "--stages", "fm3:capability"]) == 2
    assert driver.main(["run", "--stages", "fm3:capability", "--plan-id", "0" * 64]) == 2
    assert "differs from the dry-run" in capsys.readouterr().err
    assert driver.main(["run", "--stages", "fm9:x", "--plan-id", "0" * 64]) == 2
    assert fake.calls == [] and not (tmp_path / "private" / "measurements" / "session.lock").exists()
# -- shared ledger and caps ---------------------------------------------------------------------------------------------------
def test_a_run_does_not_start_without_the_second_pillars_ledger(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_private(tmp_path, monkeypatch, ledger={"p6-fm3-20261121": 0.1})  # this instance's own entry only
    inst = fm3.FM3(dry=True)
    inst.sequence(["fm3:capability"])
    with pytest.raises(guards.GuardError, match="second-pillar entry"):
        inst.prepare_run("f" * 64, ontap_session=False)
    assert not (tmp_path / "private" / "measurements" / "session.lock").exists()
@pytest.mark.parametrize(("ledger", "why"), [({"p5-m2-20261120": 2.0, "p6-fm3-20261121": 9.9}, "for one measurement"), ({"p5-m2-20261120": 49.9}, "cumulative")])
def test_the_ten_and_fifty_dollar_caps_stop_a_run_before_anything_is_sent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ledger: dict[str, float], why: str) -> None:
    make_private(tmp_path, monkeypatch, ledger=ledger)
    inst = fm3.FM3(dry=True)
    inst.sequence(["fm3:capability"])
    with pytest.raises(guards.GuardError, match=why):
        inst.prepare_run("f" * 64, ontap_session=False)
def test_the_estimate_is_client_hours_at_the_shared_rate_plus_an_allowance() -> None:
    assert runner.estimate_usd("FM5") == pytest.approx(6 * runner.CLIENT_HOURLY_USD + runner.REQUEST_ALLOWANCE_USD)
    assert sum(runner.estimate_usd(f) for f in runner.CLIENT_HOURS) < 10 * len(runner.CLIENT_HOURS)
def test_a_record_books_its_cost_in_the_shared_ledger_with_the_per_measurement_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    priv = make_private(tmp_path, monkeypatch)
    inst = real_instance(fm3.FM3, FakeOntap(), ["fm3:capability"])
    inst.charge(0.25)
    data = json.loads((priv / "measurements" / "phase6" / "cost-ledger.json").read_text())["measurements_usd"]
    assert data["p6-fm3-20261121"] == pytest.approx(0.25) and data["p5-m2-20261120"] == 2.0
# -- the lock --------------------------------------------------------------------------------------------------------------------
def test_the_session_lock_is_taken_once_and_a_second_run_of_another_measurement_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_private(tmp_path, monkeypatch)
    real_instance(fm3.FM3, FakeOntap(), ["fm3:capability"])
    other = fm3.FM3.__mro__[1]  # FmRun: any other measurement id
    from benchmarks.forensics.fm2_file_audit import FM2  # noqa: PLC0415
    second = FM2(dry=True)
    second.sequence(["fm2:prep"])
    with pytest.raises(guards.GuardError, match="session.lock is held"):
        second.prepare_run("f" * 64, ontap_session=False)
    assert other is runner.FmRun
# -- guards in a run -----------------------------------------------------------------------------------------------------------
def test_a_run_refuses_a_target_outside_p6f_and_an_irreversible_verb_before_any_request(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_private(tmp_path, monkeypatch)
    fake = FakeOntap()
    inst = real_instance(fm3.FM3, fake, ["fm3:capability"])
    for op in (
        Op("ontap-rest", method="DELETE", path="/api/storage/volumes/99999999-8888-7777-6666-5555555555aa"),
        Op("ontap-rest", method="POST", path="/api/storage/volumes", body={"name": "p5m_x", "svm": {"name": "fsxsvm03"}}),
        Op("ontap-rest", method="POST", path="/api/storage/volumes", body={"name": "p6f_x", "svm": {"name": "fsxsvm03"}, "snaplock": {"type": "compliance"}}),
        Op("ssh-cli", command="volume create -vserver fsxsvm03 -volume p6f_x -snaplock-type compliance"),
        Op("aws-cli", argv=("aws", "fsx", "delete-file-system", "--file-system-id", "fs-0123456789abcdef0")),
    ):
        with pytest.raises(guards.GuardError):
            inst.step("x", op)
    assert fake.writes() == []
def test_an_operation_that_is_not_the_next_one_of_the_plan_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_private(tmp_path, monkeypatch)
    fake = FakeOntap()
    inst = real_instance(fm3.FM3, fake, ["fm3:capability"])
    with pytest.raises(guards.GuardError, match="differs from the dry-run plan"):
        inst.step("x", Op("ontap-rest", method="GET", path="/api/cluster", query={"fields": "uuid"}))  # a read, but not the plan's next step
    assert fake.calls == []
# -- reads are retried, writes are not -----------------------------------------------------------------------------------------
def test_a_read_that_loses_its_connection_is_repeated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_private(tmp_path, monkeypatch)
    monkeypatch.setattr(common, "TRANSIENT_BACKOFF_SECONDS", 0)
    fake = FakeOntap()
    attempts: list[int] = []
    def flaky(body: Any, query: Any) -> dict[str, Any]:
        attempts.append(1)
        if len(attempts) == 1:
            raise ConnectionError("connection reset")
        return {"name": "c"}
    fake.routes[("GET", "/cluster")] = flaky
    inst = real_instance(fm3.FM3, fake, ["fm3:capability"])
    res = inst.step("capability-control-cluster", Op("ontap-rest", method="GET", path="/api/cluster", query={"fields": "name"}))
    assert res["outcome"] == "ok" and len(attempts) == 2
def test_a_write_that_fails_is_not_repeated_and_stops_the_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_private(tmp_path, monkeypatch)
    fake = FakeOntap()
    fake.routes[("POST", "/storage/volumes")] = ontap_error()
    monkeypatch.setattr(fm3.FM3, "quiet", lambda self: {})
    inst = real_instance(fm3.FM3, fake, ["fm3:probes"])
    with pytest.raises(WriteStop, match="not repeated"):
        inst.stage_probes()
    posts = [c for c in fake.calls if c[0] == "POST"]
    assert len(posts) == 1  # sent once
    entries = inst.manifest.entries()
    assert [e["state"] for e in entries] == ["planned"] and entries[0]["name"] == "p6f_mgmt1"  # the entry is in the manifest before the call, for recovery
    assert inst.state["write_stop"]["label"].startswith("create-p6f_mgmt1")
    assert inst.state.get("blocks", {}).get("fm3:probes-prep") == "started"  # not done: a restart does not skip it silently
# -- FM3: the one approved PATCH ----------------------------------------------------------------------------------------------
def _audit_routes(fake: FakeOntap, current: dict[str, Any], patch: Any) -> None:
    fake.routes[("GET", "/security/audit/messages")] = {"records": []}
    fake.routes[("GET", "/security/audit")] = current
    fake.routes[("PATCH", "/security/audit")] = patch
    fake.routes[("GET", "/cluster")] = {"name": "c", "version": {"full": "NetApp Release 9.18.1P6: x"}}
@pytest.mark.parametrize("accepted", [True, False])
def test_the_noop_patch_is_sent_once_with_the_current_values_and_the_answer_is_recorded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, accepted: bool) -> None:
    priv = make_private(tmp_path, monkeypatch)
    fake = FakeOntap()
    current = {"cli": True, "http": False, "ontapi": False, "snmp": False}
    _audit_routes(fake, current, {} if accepted else ontap_error(400, "validation", "262179"))
    inst = real_instance(fm3.FM3, fake, ["fm3:capability"])
    inst.run_stages(["fm3:capability"], "f" * 64)
    patches = [c for c in fake.calls if c[0] == "PATCH"]
    assert len(patches) == 1 and patches[0][2] == current  # one write, the values just read (not the placeholder)
    assert inst.state["audit_patch"]["done"] is True
    recs = {p.name: json.loads(p.read_text()) for p in (priv / "measurements" / "phase6" / "p6-fm3-20261121" / "raw").glob("*.json")}
    noop = next(r for n, r in recs.items() if "noop-patch" in n)
    names = {c["name"] for c in noop["checks"]}
    assert ("patch_accepted" if accepted else "patch_refused") in names and "settings_unchanged" in names
    assert noop["variant"] == "capability-noop-patch" and noop["control"] is True and noop["result"] == "ok"
    assert (priv / "measurements" / "session.lock").exists() is False  # released at the end
    # a restart has nothing left of the stage: the PATCH cannot be sent twice
    _, after, _ = driver.build_plans(["fm3:capability"])
    assert after == {}
def test_a_restart_after_the_patch_was_sent_but_before_it_was_recorded_does_not_send_it_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    priv = make_private(tmp_path, monkeypatch)
    current = {"cli": True, "http": False}
    first = fm3.FM3(dry=False)
    first.state["audit_patch"] = {"current": current, "done": False, "sent": True}  # the run died after the PATCH went out, before ``done`` was saved
    first.save_state()
    instances, ids, _ = driver.build_plans(["fm3:capability"])
    assert not [o for o in instances["fm3"].plan_ops() if o.get("method") == "PATCH" and o["path"] == "/api/security/audit"]  # the plan of a restart has no PATCH
    fake = FakeOntap()
    _audit_routes(fake, current, {})
    inst = real_instance(fm3.FM3, fake, ["fm3:capability"])
    inst.run_stages(["fm3:capability"], "f" * 64)
    assert [c for c in fake.calls if c[0] == "PATCH"] == []  # sent once in the earlier run, never again
    assert inst.state["audit_patch"]["current"] == current and inst.state["audit_patch"]["done"] is True
    noop = next(json.loads(p.read_text()) for p in (priv / "measurements" / "phase6" / "p6-fm3-20261121" / "raw").glob("*noop-patch*.json"))
    assert "patch_result_unknown" in {c["name"] for c in noop["checks"]}
def test_a_second_patch_is_refused_by_the_guard_even_if_the_plan_listed_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_private(tmp_path, monkeypatch)
    fake = FakeOntap()
    inst = real_instance(fm3.FM3, fake, ["fm3:capability"])
    inst.state["audit_patch"] = {"current": {"cli": True}, "done": True}
    with pytest.raises(guards.GuardError, match="once"):
        fm_guards.check_op(fops.security_audit_patch({"cli": True})[0].as_plan(), audit_patch=inst.audit_patch_policy())
def test_the_patch_is_planned_only_in_fm3(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_private(tmp_path, monkeypatch)
    instances, _, _ = driver.build_plans(["all"])
    carriers = {fm for fm, inst in instances.items() if any(o["kind"] == "ontap-rest" and o["method"] == "PATCH" and o["path"] == "/api/security/audit" for o in inst.plan_ops())}
    assert carriers == {"fm3"}
# -- a stop that is for the maintainer -------------------------------------------------------------------------------------------------
def test_an_existing_audit_configuration_stops_fm1_before_anything_is_created(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_private(tmp_path, monkeypatch, options={"ap_arn": "arn:aws:s3:ap-northeast-1:123456789012:accesspoint/p6f-ap1"})
    from benchmarks.forensics.fm1_s3ap import FM1  # noqa: PLC0415
    fake = FakeOntap()
    fake.routes[("GET", "/protocols/audit")] = {"records": [{"svm": {"name": "fsxsvm03"}}]}
    inst = real_instance(FM1, fake, ["fm1:prep"])
    with pytest.raises(NeedsHuman, match="already exists"):
        inst.stage_prep()
    assert fake.writes() == [] and inst.manifest.entries() == []
def test_bind_checks_the_shape_and_writes_run_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    make_private(tmp_path, monkeypatch)
    assert driver.main(["bind", "--client-instance-id", "i-0aaaaaaaaaaaaaaaa", "--period", "evening", "--client-up", "yes"]) == 0
    settings = runner.load_settings()
    assert settings["client"]["instance_id"] == "i-0aaaaaaaaaaaaaaaa" and settings["options"]["period"] == "evening" and settings["client_up"] is True
    assert settings["options"]["client_address"] == "10.0.0.5"  # earlier values are kept
    for bad in (["--client-instance-id", "not-an-instance"], ["--period", "noon"], ["--ap-arn", "arn:aws:s3:::bucket"], ["--date", "2026-11-21"]):
        assert driver.main(["bind", *bad]) == 2
    capsys.readouterr()
    assert runner.load_settings() == settings  # a refused value changes nothing
def test_the_client_start_is_part_of_the_plan_when_the_client_is_stopped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_private(tmp_path, monkeypatch)
    instances, _, _ = driver.build_plans(["fm2:prep"])
    plan = instances["fm2"].plan_ops()
    starts = [i for i, o in enumerate(plan) if o["kind"] == "aws-cli" and o["argv"][2] == "start-instances"]
    stops = [i for i, o in enumerate(plan) if o["kind"] == "aws-cli" and o["argv"][2] == "stop-instances"]
    first_command = next(i for i, o in enumerate(plan) if o["kind"] == "aws-cli" and o["argv"][2] == "send-command")
    assert starts and stops and starts[0] < first_command < stops[-1]
    assert all(o["argv"][o["argv"].index("--instance-ids") + 1] == "<id:instance-id>" for o in plan if o["kind"] == "aws-cli" and "--instance-ids" in o["argv"])
    assert CLIENT.startswith("i-")
# -- the client's clock and cost ----------------------------------------------------------------------------------------------
def test_a_client_clock_beyond_fifty_milliseconds_stops_the_measurement_instead_of_looping(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_private(tmp_path, monkeypatch)
    inst = real_instance(fm3.FM3, FakeOntap(), ["fm3:capability"])
    monkeypatch.setattr(inst, "client_action", lambda *a, **k: ({}, {"ok": True, "offset_ms": 51.0}))
    with pytest.raises(NeedsHuman, match="50 ms"):
        inst.client_clock_ms("t")
    monkeypatch.setattr(inst, "client_action", lambda *a, **k: ({}, {"ok": True, "offset_ms": -49.9}))
    assert inst.client_clock_ms("t") == -49.9
def test_the_clients_running_hours_are_booked_in_the_ledger_when_a_stage_ends_even_if_it_stopped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    priv = make_private(tmp_path, monkeypatch)
    inst = real_instance(fm3.FM3, FakeOntap(), ["fm3:capability"])
    inst.state["client"] = {"seconds": 0.0, "up_since": None}
    def stage() -> None:
        inst.state["client"] = {"seconds": 7200.0, "up_since": None}  # two hours of the client
        raise NeedsHuman("a stop")
    monkeypatch.setattr(inst, "stage_capability", stage)
    monkeypatch.setattr(inst, "reconcile_client", lambda: None)
    with pytest.raises(NeedsHuman):
        inst.sequence(["fm3:capability"])
    booked = json.loads((priv / "measurements" / "phase6" / "cost-ledger.json").read_text())["measurements_usd"]["p6-fm3-20261121"]
    assert booked == pytest.approx(2 * runner.CLIENT_HOURLY_USD, abs=0.01)
# -- the teardown may delete what the executors create, and nothing else ----------------------------------------------------------
def test_the_teardown_plan_of_every_kind_the_executors_create_passes_the_guards(tmp_path: Path) -> None:
    from benchmarks.forensics import teardown_kinds  # noqa: F401, PLC0415
    from benchmarks.recovery import teardown  # noqa: PLC0415
    manifest = teardown.Manifest(tmp_path / "m.jsonl", "p6-fm1-20261121", prefix="p6f_")
    ids: list[str] = []
    def add(kind: str, name: str, uuid: str, **extra: Any) -> None:
        entry = manifest.plan(kind, name, **extra)
        manifest.confirm(entry, uuid=uuid, readback=lambda: {"name": name, "uuid": uuid})
        ids.append(uuid)
    add("ontap-vserver-audit", "p6f_audit", "aaaaaaaa-1111-2222-3333-4444444444aa", vserver="fsxsvm03", destination_volume="p6f_audit")
    add("s3-access-point", "p6f-ap1", "arn:aws:s3:ap-northeast-1:123456789012:accesspoint/p6f-ap1", volume="p6f_ap1")
    add("ontap-volume", "p6f_ap1", "bbbbbbbb-1111-2222-3333-4444444444aa", vserver="fsxsvm03")
    add("ontap-volume", "p6f_ev_c1_1", "cccccccc-1111-2222-3333-4444444444aa", vserver="fsxsvm03", clone_of="p6f_ev1")
    add("export-policy", "p6f_fm1_rw", "12884901890", vserver="fsxsvm03")
    add("ontap-security-login", "p6f_audit_user", "dddddddd-1111-2222-3333-4444444444aa")
    add("nfs-v4-acl-setting", "nfsv4-acl@fsxsvm03", "eeeeeeee-1111-2222-3333-4444444444aa", previous_acl_enabled=False)
    add("svm", "p6f_svm1", "svm-0123456789abcdef0", fsx_id="svm-0123456789abcdef0")
    plan = teardown.build_teardown_plan(manifest)
    assert plan.ops
    texts = [json.dumps(o) for o in plan.ops]
    assert not any("split_initiated" in t for t in texts)  # an evidence clone is deleted as it is
    for op in plan.ops:
        fm_guards.check_op(op, created_uuids=ids, teardown=True, dry=True)
    # the same operations are refused outside a teardown, and against an object the manifest did not create
    refused = 0
    for op in plan.ops:
        if op["kind"] != "ontap-rest" or op["method"] not in {"DELETE", "POST"}:
            continue
        try:
            fm_guards.check_op(op, created_uuids=ids, dry=True)
        except guards.GuardError:
            refused += 1
    assert refused >= 1
    with pytest.raises(guards.GuardError):
        fm_guards.check_op(Op("ontap-rest", method="DELETE", path="/api/protocols/nfs/export-policies/999").as_plan(), created_uuids=ids, teardown=True)
# -- creating objects: the manifest first, the symbol after the read-back ---------------------------------------------------------
def test_a_created_volume_and_the_audit_configuration_enter_the_manifest_before_the_call_and_are_confirmed_after(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_private(tmp_path, monkeypatch)
    from benchmarks.forensics.fm1_s3ap import CONFIG_A, FM1  # noqa: PLC0415
    fake = FakeOntap()
    seen_planned: list[list[str]] = []
    def post_volume(body: Any, query: Any) -> dict[str, Any]:
        seen_planned.append([e["state"] for e in inst.manifest.entries()])  # what the manifest held when the POST was sent
        return {}
    fake.routes[("POST", "/storage/volumes")] = post_volume
    vol_uuid, svm_uuid = "11111111-aaaa-bbbb-cccc-00000000000a", "22222222-aaaa-bbbb-cccc-00000000000b"
    fake.routes[("GET", "/storage/volumes")] = {"records": [{"uuid": vol_uuid, "name": "p6f_audit"}]}
    fake.routes[("GET", "/svm/svms")] = {"records": [{"uuid": svm_uuid}]}
    fake.routes[("POST", "/private/cli/vserver/audit")] = {}
    fake.routes[("GET", "/private/cli/vserver/audit")] = {"records": [{"audit_guarantee": True}]}
    inst = real_instance(FM1, fake, ["fm1:prep"])
    # replay the plan up to the audit block: the first three operations of fm1:prep are the audit read, the volume and the audit configuration
    inst.step("read-audit-config", fops.audit_read()[0])
    inst.make_volume(CONFIG_A.audit_volume, CONFIG_A.svm, 10 * 1024**3)
    inst.audit_block(CONFIG_A)
    assert seen_planned == [["planned"]]  # the entry existed (planned) when the volume POST was sent
    states = {e["kind"]: (e["state"], e["uuid"]) for e in inst.manifest.entries()}
    assert states == {"ontap-volume": ("created", vol_uuid), "ontap-vserver-audit": ("created", svm_uuid)}
    assert inst.swaps()["<uuid-of:p6f_audit>"] == vol_uuid
    assert [c[:2] for c in fake.writes()] == [("POST", "/storage/volumes"), ("POST", "/private/cli/vserver/audit"), ("POST", "/private/cli/vserver/audit/enable")]
    audit_post = next(c for c in fake.writes() if c[1] == "/private/cli/vserver/audit")
    assert audit_post[2]["rotate_limit"] == "0" and audit_post[2]["format"] == "xml" and audit_post[2]["destination"] == "/p6f_audit"  # nothing is deleted by rotation


def test_fm5_pins_the_log_digest_with_a_symbol_in_the_plan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import json as _json  # noqa: PLC0415

    from benchmarks.forensics import fm5_preservation as fm5  # noqa: PLC0415
    make_private(tmp_path, monkeypatch)
    instances, ids, _ = driver.build_plans(["fm5:pin"])
    plan = instances["fm5"].plan
    tags = [o for o in plan if o.get("kind") == "aws-cli" and "tag-resource" in o.get("argv", [])]
    assert "fm5:pin" in ids and len(tags) == 1
    text = _json.dumps(tags[0])
    assert f"Key={fm5.PIN_TAG},Value=<fm5-pin-sha>" in text and "<volume-arn>" in text


def test_fm5_runs_its_100_gib_stage_after_the_flow_and_before_the_teardown_steps() -> None:
    from benchmarks.forensics import fm5_preservation as fm5  # noqa: PLC0415
    parts = list(fm5.FM5.STAGES)
    assert parts.index("flow") < parts.index("big") < parts.index("tamper") and "big" in fm5.FM5.CLIENT_STAGES
    s = fm5.series("100")
    assert s.gib == 100 and s.vol == "p6f_ev100" and fm5.reps("100") == fm5.BIG_REPS == 2 and fm5.reps("10") == fm5.REPS


def test_fm4_snapshot_names_differ_between_the_two_periods() -> None:
    from benchmarks.forensics import fm4_time as fm4  # noqa: PLC0415
    ev = {fm4.snapshot_name("evening", i) for i in range(1, fm4.DEDICATED + 1)}
    mo = {fm4.snapshot_name("morning", i) for i in range(1, fm4.DEDICATED + 1)}
    assert fm4.snapshot_name("evening", 1) == "p6f_t4_s01" and not ev & mo and all(n.startswith("p6f_") for n in ev | mo)


def test_a_dry_pass_plans_each_acl_switch_once_like_the_run() -> None:
    from benchmarks.forensics import fm5_preservation as fm5  # noqa: PLC0415
    x = object.__new__(fm5.FM5)
    x.dry, x.plan = True, []
    labels: list[str] = []
    x.held = lambda kind, name: None  # type: ignore[method-assign]
    x.step = lambda label, op, **k: labels.append(label) or {"outcome": "ok"}  # type: ignore[method-assign]
    x.nfs_acls("fsxsvm03")
    x.nfs_acls("fsxsvm03")
    assert labels == ["nfs-acl-enable", "nfs-acl-enable-41"]


def test_fm5_deletes_snapshots_by_uuid_symbol_and_never_counts_a_404_as_a_refusal() -> None:
    from benchmarks.forensics import fm5_preservation as fm5  # noqa: PLC0415
    x = object.__new__(fm5.FM5)
    x.dry = True
    assert x.snap_ref("p6f_ev1", "p6f_ev_k1_1") == "<snap-uuid-of:p6f_ev_k1_1>"
    op = fm5.fops.delete_snapshot("<uuid-of:p6f_ev1>", x.snap_ref("p6f_ev1", "p6f_ev_k1_1"))[0].as_plan()
    assert op["path"].endswith("/snapshots/<snap-uuid-of:p6f_ev_k1_1>")
    seen: list[dict] = []
    x.results = [{"label": "fm5-1-1-del-ctl", "outcome": "ok"}, {"label": "fm5-1-1-del-parent", "outcome": "not-found", "http_status": 404}]
    x.state = {"flows": {}}
    x.environment = lambda *a, **k: {}  # type: ignore[method-assign]
    x.last_load = {}
    x.record = lambda **k: seen.append(k)  # type: ignore[method-assign]
    x.write_hold_record(fm5.utc_now())
    assert seen[0]["control"] is False and seen[0]["checks"][1]["name"] == "parent_snapshot_delete_mixed"


def test_fm5_a_resumed_flow_uses_new_names_that_dry_passes_and_later_stages_agree_on() -> None:
    from benchmarks.forensics import fm5_preservation as fm5  # noqa: PLC0415
    x = object.__new__(fm5.FM5)
    x.state = {"blocks": {"fm5:flow:1:1": "started"}}
    assert x.attempt_of("fm5:flow:1:1") == 2 and fm5.snap_names("1", 1, 2)["clone"] == "p6f_ev_c1_1_a2"
    x.state = {"blocks": {"fm5:flow:1:1": "done"}, "flow_attempts": {"fm5:flow:1:1": 2}}
    assert x.attempt_of("fm5:flow:1:1") == 2 and fm5.log_name("1", 1, 2) == "integrity-1-1_a2.log"
    assert fm5.snap_names("1", 1) == fm5._snap_names("1", 1) and fm5.log_name("1", 1) == "integrity-1-1.log"
    assert all(v.startswith("p6f_") and len(v) <= 64 for v in fm5.snap_names("100", 2, 3).values())


def test_every_variant_the_code_writes_is_in_the_run_record_schema() -> None:
    import glob  # noqa: E401, PLC0415
    import json
    import re
    from pathlib import Path  # noqa: PLC0415
    root = Path(__file__).resolve().parent.parent
    enum = set(json.loads((root / "benchmarks/recovery/schemas/run-record.schema.json").read_text())["properties"]["variant"]["enum"])
    used: set[str] = set()
    for f in glob.glob(str(root / "benchmarks/forensics/*.py")) + glob.glob(str(root / "benchmarks/recovery/*.py")):
        used |= set(re.findall(r'variant="([a-z0-9-]+)"', Path(f).read_text()))
    assert used and used <= enum, sorted(used - enum)
