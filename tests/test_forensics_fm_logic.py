"""What each measurement concludes from what it reads: matching, records the schema accepts, tamper checks, the Decision_Record hand-over."""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from benchmarks.forensics import client_probe, decision_record, evidence, sanitize, summarize
from benchmarks.forensics import fm1_s3ap as fm1
from benchmarks.forensics import fm2_file_audit as fm2
from benchmarks.forensics import fm3_admin_audit as fm3
from benchmarks.forensics import fm4_time as fm4
from benchmarks.forensics import fm5_preservation as fm5
from benchmarks.recovery import common
from tests.forensics_fm_helpers import FakeOntap, make_private, no_aws, real_instance  # noqa: F401

T0 = (datetime.now(UTC) - timedelta(hours=1)).replace(microsecond=400000)  # an hour ago: a record's elapsed time must cover its intervals
def iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"
def probe(op: str = "GetObject", key: str = "p6f_k0001_obj", offset: float = 0.0, error: str | None = None) -> dict[str, Any]:
    return {"op": op, "principal": "allowed", "key": key, "sent_at": iso(T0 + timedelta(seconds=offset)), "returned_at": iso(T0 + timedelta(seconds=offset + 0.2)), "error_code": error, "bytes": None}
def trail_event(name: str, key: str, at: datetime) -> dict[str, Any]:
    return {"eventName": name, "eventTime": at.strftime("%Y-%m-%dT%H:%M:%SZ"), "requestParameters": {"key": key}, "userIdentity": {"type": "AssumedRole"}, "_file": "f1"}
def audit_event(key: str, at: datetime) -> dict[str, Any]:
    return {"EventName": "x", "time_utc": at, "time_digits": 9, "data": {"ObjectName": f"/p6f_ap1/{key}", "SubjectUnixUid": "1000"}}
# -- FM1 --------------------------------------------------------------------------------------------------------------------
def test_fm1_matches_by_event_name_key_time_and_one_event_per_operation() -> None:
    get, rng = probe("GetObject"), probe("RangeGetObject", offset=5.0)
    events = [trail_event("GetObject", get["key"], T0), trail_event("GetObject", get["key"], T0 + timedelta(seconds=5)), trail_event("HeadObject", get["key"], T0)]
    assert len(fm1.match_cloudtrail(get, events)) == 2  # by name, key and time alone the two GetObjects of one key are both candidates ...
    got = fm1.match_round([get, rng], events)  # ... so a round gives each event to one operation only
    assert got[fm1._id(get)] == [events[0]] and got[fm1._id(rng)] == [events[1]]  # noqa: SLF001
    assert fm1.match_round([get, probe("HeadObject", offset=0.1)], events)[fm1._id(probe("HeadObject", offset=0.1))][0]["eventName"] == "HeadObject"  # noqa: SLF001
    assert fm1.match_cloudtrail(probe("GetObject", offset=60.0), events) == []
    assert fm1.match_cloudtrail(probe("HeadObject", key="p6f_k0001_other"), events) == []
def test_fm1_audit_events_are_matched_by_object_name_and_time() -> None:
    op = probe("PutObject")
    events = [audit_event(op["key"], T0 + timedelta(seconds=0.1)), audit_event(op["key"], T0 + timedelta(minutes=5)), audit_event("p6f_k0009_obj", T0)]
    assert len(fm1.match_audit(op, events)) == 1
def test_fm1_the_control_needs_put_and_get_succeeding_and_recorded() -> None:
    put, get = probe("PutObject"), probe("GetObject", offset=1.0)
    ct = {fm1._id(put): [{"eventName": "PutObject"}], fm1._id(get): [{"eventName": "GetObject"}]}  # noqa: SLF001
    assert fm1.control_held([put, get], ct)
    assert not fm1.control_held([put, get], {fm1._id(put): ct[fm1._id(put)]})  # the GetObject was not recorded  # noqa: SLF001
    assert not fm1.control_held([put, {**get, "error_code": "AccessDenied"}], ct)
    assert not fm1.control_held([put], ct)
def test_fm1_the_check_names_are_the_outcome_and_an_unread_audit_file_is_unknown_not_absent() -> None:
    op = probe("HeadObject")
    assert [c["name"] for c in fm1.observations(op, [{"x": 1}], [])] == ["cloudtrail_recorded", "ontap_audit_not_recorded", "call_succeeded"]
    assert [c["name"] for c in fm1.observations(op, [], None)] == ["cloudtrail_not_recorded", "call_succeeded"]  # None: the audit file was not read
    assert all(c["ok"] for c in fm1.observations(probe("DeniedGetObject", error="AccessDenied"), [], []))
def test_fm1_probe_records_pass_the_schema_the_sanitizer_and_the_summarizer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    priv = make_private(tmp_path, monkeypatch)
    fake = FakeOntap()
    fake.routes[("GET", "/cluster")] = {"version": {"full": "NetApp Release 9.18.1P6: x"}}
    inst = real_instance(fm1.FM1, fake, ["fm1:prep"])
    env = inst.environment({"disk_max": 1.0, "network_max": 1.0}, {"client_chrony": 3.1}, audit={"format": "xml", "destination_volume_gib": 10, "rotate_size_mb": 100, "rotate_limit": 0, "audit_guarantee": True},
                           cloudtrail={"trail_kind": "existing", "selector": "AWS::S3::AccessPoint", "log_file_validation": True})  # fmt: skip
    started = T0
    for n in (1, 2, 3):  # three identical rounds
        o = probe("HeadObject", key=f"p6f_k000{n}_obj")
        ct = [trail_event("HeadObject", o["key"], T0)]
        au = [audit_event(o["key"], T0 + timedelta(seconds=0.1))]
        inst.write_probe_record(fm1.CONFIG_A, n, o, ct, au, True, started, started, {"f1": T0 + timedelta(minutes=3)}, env, 1.5, {}, 3.1)
    raw = sorted((priv / "measurements" / "phase6" / "p6-fm1-20261121" / "raw").glob("*.json"))
    assert len(raw) == 3
    records = [json.loads(p.read_text()) for p in raw]
    for rec in records:
        common.validate_record(rec)
        assert rec["variant"] == "ap-probe" and rec["control"] is True and {"control_ok", "cloudtrail_recorded", "ontap_audit_recorded"} <= {c["name"] for c in rec["checks"]}
        assert rec["timings"]["cloudtrail_delivery_seconds"] == pytest.approx(180.4, abs=0.1)  # the file's LastModified minus eventTime
        sanitize.assert_public(sanitize.sanitize_record(rec))
    tier, _, detail = summarize.content_tier(records)
    assert tier == "verified" and detail["n_ok"] == 3  # three runs, the control held, all the same
    two_and_a_split = [*records[:2], {**records[2], "checks": [c if c["name"] != "ontap_audit_recorded" else {"name": "ontap_audit_not_recorded", "ok": True} for c in records[2]["checks"]]}]
    assert summarize.content_tier(two_and_a_split)[0] == "hypothesis"  # a round that disagrees stops the claim
def test_fm1_a_round_whose_control_failed_is_an_error_record_that_does_not_count(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    priv = make_private(tmp_path, monkeypatch)
    fake = FakeOntap()
    inst = real_instance(fm1.FM1, fake, ["fm1:prep"])
    env = inst.environment({}, {})
    o = probe("HeadObject")
    inst.write_probe_record(fm1.CONFIG_A, 1, o, [], [], False, T0, T0, {}, env, 0.0, {}, None)
    rec = json.loads(next((priv / "measurements" / "phase6" / "p6-fm1-20261121" / "raw").glob("*.json")).read_text())
    assert rec["result"] == "error" and rec["error"]["code"] == "control-failed" and not summarize.counts_as_ok(rec)
# -- FM2 --------------------------------------------------------------------------------------------------------------------
def test_fm2_uid_address_and_failure_are_read_from_the_log_and_never_assumed() -> None:
    # the shape of ONTAP's log (FM2's saved files): the UID is the Uid attribute of SubjectUnix, whose text is empty
    e = {"data": {"ObjectName": "/p6f_nfs1/f", "SubjectUnix": "", "SubjectIP": "10.0.0.5"}, "data_attributes": {"SubjectUnix": {"Uid": "1000", "Gid": "1000"}}, "Result": "Audit Failure"}
    assert fm2.has_uid(e) and fm2.has_address(e, "10.0.0.5") and fm2.failure_recorded([e])
    bare = {"data": {"ObjectName": "/p6f_nfs1/f", "SubjectUnix": ""}, "Result": "Audit Success"}
    assert not fm2.has_uid(bare) and not fm2.has_address(bare, "10.0.0.5") and not fm2.failure_recorded([bare])
    assert not fm2.has_address(bare, "")  # an unset address never matches everything
def test_fm2_records_pass_the_schema(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    priv = make_private(tmp_path, monkeypatch)
    inst = real_instance(fm2.FM2, FakeOntap(), ["fm2:prep"])
    env = inst.environment({}, {})
    op = {"op": "write", "key": "p6f_n301_a", "sent_at": iso(T0), "returned_at": iso(T0 + timedelta(seconds=0.1)), "error_code": None}
    events = [{"time_utc": T0 + timedelta(seconds=0.05), "time_digits": 9, "data": {"ObjectName": "/p6f_nfs1/p6f_n301_a", "SubjectUnix": ""}, "data_attributes": {"SubjectUnix": {"Uid": "1000"}}}]
    inst.write_op_record("v3", 1, op, events, True, T0, T0, 12.5, env, "10.0.0.5", 1.0, {}, 2.0, [])
    rec = json.loads(next((priv / "measurements" / "phase6" / "p6-fm2-20261121" / "raw").glob("*.json")).read_text())
    common.validate_record(rec)
    names = {c["name"] for c in rec["checks"]}
    assert rec["variant"] == "nfs-audit-v3" and {"control_ok", "audit_recorded", "uid_present", "client_address_absent"} <= names and rec["timings"]["audit_readable_seconds"] == 12.5
    assert "SubjectUnix.Uid" in rec["config"]["fields_observed"]["ontap_audit"]
# -- FM3 --------------------------------------------------------------------------------------------------------------------
def test_fm3_records_with_the_token_and_settings_comparison() -> None:
    recs = [{"input": "volume modify -comment p6f comment r1"}, {"input": "volume show"}]
    assert fm3.records_with("p6f comment r1", recs) == [recs[0]]
    assert fm3.same_settings({"cli": True, "_links": {"a": 1}}, {"cli": True})
    assert not fm3.same_settings({"cli": True}, {"cli": False})
    assert fm3.settings_of({"cli": True, "_links": {}}) == {"cli": True}
# -- FM4 --------------------------------------------------------------------------------------------------------------------
def test_fm4_difference_is_signed_against_the_middle_of_the_call() -> None:
    assert fm4.signed_difference(T0 + timedelta(seconds=1.1), T0, T0 + timedelta(seconds=0.2)) == pytest.approx(1.0)
    assert fm4.signed_difference(T0 - timedelta(seconds=0.4), T0, T0 + timedelta(seconds=0.2)) == pytest.approx(-0.5)
def test_fm4_a_window_is_a_formula_with_n_and_the_maximum_and_is_never_an_upper_bound() -> None:
    short = fm4.window_for([0.5, -2.0, 1.0], 1.0, 1e-6)
    assert short["window_seconds"] == pytest.approx(3.000001) and short["n"] == 3 and short["is_upper_bound"] is False
    assert "n < 20" in short["note"] and "not an upper bound" in short["note"]
    enough = fm4.window_for([0.1 * i for i in range(20)], 1.0, 1.0)
    assert enough["enough_observations"] is True and "n < 20" not in enough["note"] and enough["window_seconds"] == pytest.approx(3.9)
def test_fm4_pair_samples_come_from_records_that_have_both_sources(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()
    both = {"result": "ok", "timings": {"cloudtrail_event_time_at": "2026-11-21T01:00:00Z", "ontap_audit_event_time_at": "2026-11-21T01:00:02.500Z"}}
    only_one = {"result": "ok", "timings": {"cloudtrail_event_time_at": "2026-11-21T01:00:00Z"}}
    errored = {"result": "error", "timings": {"cloudtrail_event_time_at": "2026-11-21T01:00:00Z", "ontap_audit_event_time_at": "2026-11-21T01:00:09Z"}}
    (raw / "a.json").write_text(json.dumps(both))
    (raw / "b.json").write_text(json.dumps(only_one))
    (raw / "e.json").write_text(json.dumps(errored))
    assert fm4.pair_differences_from_fm1(raw) == [2.5]
    # the ONTAP side of a record whose round could not read the audit files comes from the offline re-reading next to it
    (tmp_path / "reanalysis").mkdir()
    (raw / "c.json").write_text(json.dumps({"run_id": "r-c", "result": "ok", "timings": {"cloudtrail_event_time_at": "2026-11-21T01:00:00Z"}}))
    (tmp_path / "reanalysis" / "r-c.json").write_text(json.dumps({"ontap_audit": "recorded", "ontap_audit_event_time_at": "2026-11-21T00:59:59.250000+00:00"}))
    (raw / "d.json").write_text(json.dumps({"run_id": "r-d", "result": "ok", "timings": {"cloudtrail_event_time_at": "2026-11-21T01:00:00Z"}}))
    (tmp_path / "reanalysis" / "r-d.json").write_text(json.dumps({"ontap_audit": "not_recorded", "ontap_audit_event_time_at": None}))
    assert fm4.pair_differences_from_fm1(raw) == [2.5, -0.75]
def test_fm4_needs_a_period_for_the_dedicated_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_private(tmp_path, monkeypatch)
    inst = fm4.FM4(dry=False)
    with pytest.raises(Exception, match="morning"):
        inst.period()
    inst.options["period"] = "evening"
    assert inst.period() == "evening"
def test_fm4_a_pair_record_carries_the_statistics_in_its_variance(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    priv = make_private(tmp_path, monkeypatch)
    inst = real_instance(fm4.FM4, FakeOntap(), ["fm4:clock"])
    values = [0.5 + i * 0.01 for i in range(20)]
    inst.write_pair_record("snapshot", "snapshot", "morning", T0, fm4.stats(values), inst.environment({}, {}), True, [])
    rec = json.loads(next((priv / "measurements" / "phase6" / "p6-fm4-20261121" / "raw").glob("*.json")).read_text())
    common.validate_record(rec)
    assert rec["variance"]["n"] == 20 and rec["variance"]["max"] == pytest.approx(0.69) and rec["config"]["period"] == "morning"
# -- FM5 --------------------------------------------------------------------------------------------------------------------
def _log(tmp_path: Path, n: int = 3) -> list[dict[str, Any]]:
    path = tmp_path / "integrity.log"
    for i in range(n):
        evidence.append_entry(path, actor_ref="<actor>", role="investigator", action=("create", "copy", "verify")[i % 3], target=f"t{i}", target_sha256="a" * 64)
    return fm5.log_entries(path.read_text())
def test_fm5_every_change_to_the_log_is_noticed_and_the_unchanged_log_is_the_control(tmp_path: Path) -> None:
    got = fm5.tamper_log_checks(_log(tmp_path))
    assert got["control_unchanged_ok"] and got["log_rewrite_detected"] and got["log_line_removed_detected"] and got["log_last_line_removed_detected_with_pin"]
    assert got["log_last_line_removed_detected_without_pin"] is False  # the chain alone cannot see a cut at the end: the pin is what catches it
def test_fm5_names_and_sizes() -> None:
    assert fm5.snap_names("1", 2) == {"data": "p6f_ev_s1_2", "audit": "p6f_ev_a1_2", "ctl": "p6f_ev_k1_2", "clone": "p6f_ev_c1_2"}
    assert all(n.startswith("p6f_") for label in fm5.SIZES for n in fm5.snap_names(label, 1).values()) and fm5.SIZES == {"1": 1, "10": 10}
def test_fm5_the_decision_record_needs_basis_tier_and_validates_against_the_second_pillars_schema() -> None:
    record = fm5.example_decision("b" * 64, "2026-11-21T01:00:00Z", None, "c" * 64)
    decision_record.validate_record(record)
    assert record["suspected_compromise_window"]["basis_tier"] == "hypothesis" and record["authored_by"] == "pillar3" and record["preservation"]["snapshot_locked_for_investigation"] is False
    assert all(r["ref"].count("<") == 1 or r["ref"].startswith(("evidence", "audit")) for r in record["evidence_refs"])
    bad = {**record, "suspected_compromise_window": {k: v for k, v in record["suspected_compromise_window"].items() if k != "basis_tier"}}
    with pytest.raises(decision_record.DecisionRecordError):
        decision_record.validate_record(bad)
def test_fm5_a_window_from_one_environment_is_never_more_than_a_hypothesis() -> None:
    windows = {"pairs": {"cloudtrail_vs_ontap_audit_s3_access_point": {"enough_observations": True, "window_seconds": 4.2}}}
    assert fm5.window_basis(windows) == (4.2, "hypothesis") and fm5.window_basis(None)[1] == "hypothesis"
def test_fm5_decision_stage_writes_a_validated_example_from_the_flow_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    priv = make_private(tmp_path, monkeypatch)
    inst = real_instance(fm5.FM5, FakeOntap(), ["fm5:decision"])
    inst.state["flows"] = {"1-1": {"root_sha256": "d" * 64, "snapshot_created_at": "2026-11-21T01:00:00Z", "audit_sha256": "e" * 64}}
    inst.stage_decision()
    out = priv / "measurements" / "phase6" / "p6-fm5-20261121" / "decision-record-example.json"
    decision_record.validate_record(json.loads(out.read_text()))
    assert inst.state["decision_record"]["missing_basis_tier_rejected"] is True
# -- the client's tool ---------------------------------------------------------------------------------------------------------
@pytest.fixture
def client_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "p6f"
    root.mkdir()
    monkeypatch.setattr(client_probe, "ALLOWED_ROOTS", (str(root),))
    return root
def test_the_client_tool_refuses_a_path_outside_its_roots(client_root: Path, tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        client_probe.under_roots(str(tmp_path / "elsewhere"))
    assert client_probe.under_roots(str(client_root / "x")).endswith("/x")
def test_the_client_tool_hash_verify_and_tamper_agree_with_the_evidence_module(client_root: Path) -> None:
    tree = client_root / "clone"
    tree.mkdir()
    for i in range(6):
        (tree / f"f{i}.bin").write_bytes(bytes([i]) * (100 + i))
    out = client_probe.hash_tree({"root": str(tree), "manifest_out": str(client_root / "m.json"), "clock_source": "test", "source": {"kind": "flexclone", "ref": "<c>"}})
    manifest = json.loads((client_root / "m.json").read_text())
    assert out["root_sha256"] == manifest["root_sha256"] == evidence.compute_root_sha256(manifest) and out["files"] == 6 and (client_root / "m.sha256").exists()
    assert client_probe.verify_tree({"root": str(tree), "manifest": str(client_root / "m.json")})["verified"] is True
    (tree / "f0.bin").write_bytes(b"changed")
    assert client_probe.verify_tree({"root": str(tree), "manifest": str(client_root / "m.json")})["verified"] is False
    (tree / "f0.bin").write_bytes(bytes([0]) * 100)
    got = client_probe.tamper({"root": str(tree), "scratch": str(client_root / "scratch"), "files": 3})
    assert got["control_unchanged_ok"] and got["flip_one_byte_detected"] and got["delete_detected"] and got["add_detected"]
def test_the_client_tool_log_op_chains_and_the_standalone_digest_rule_matches_the_shared_one(client_root: Path) -> None:
    for action in ("create", "copy"):
        client_probe.log_op({"log": str(client_root / "l.log"), "actor_ref": "<actor>", "role": "investigator", "action": action, "target": "t", "target_sha256": "a" * 64})
    assert evidence.verify_log(client_root / "l.log").ok
    sample = {"b": [1, "日本"], "a": None}
    import hashlib  # noqa: PLC0415
    standalone = hashlib.sha256(json.dumps(sample, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    assert common.canonical_json_sha256(sample) == standalone  # the rule the client's fallback copy implements
def test_the_client_tool_nfs_writes_are_timed_one_by_one_and_removed(client_root: Path) -> None:
    out = client_probe.nfs_writes({"mount": str(client_root), "prefix": "p6f_w", "count": 3, "gap_seconds": 0})
    assert [o["op"] for o in out["ops"]] == ["write"] * 3 and not list(client_root.iterdir())
    assert all(o["mtime"].endswith("Z") and o["sent_at"] <= o["returned_at"] for o in out["ops"])



def test_the_parser_keeps_attribute_values_and_rename_and_unlink_match_by_their_path_fields() -> None:
    from benchmarks.forensics import audit_reader  # noqa: PLC0415
    xml = (b'<Events xmlns="http://www.netapp.com/schemas/ONTAP/2007/AuditLog"><Event><System><EventID>4663</EventID><EventName>Rename Object</EventName>'
           b'<Source>NFSv3</Source><Result>Audit Success</Result><TimeCreated SystemTime="2026-11-26T03:56:58.608268863Z"/></System><EventData>'
           b'<Data Name="SubjectIP" IPVersion="4">10.0.0.5</Data><Data Name="SubjectUnix" Uid="0" Gid="0" Local="false"></Data>'
           b'<Data Name="OldPath">(p6f_nfs1);/p6f_n301_a</Data><Data Name="NewPath">(p6f_nfs1);/p6f_n301_b</Data></EventData></Event>'
           b'<Event><System><EventID>4663</EventID><EventName>Unlink Object</EventName><Source>NFSv3</Source><Result>Audit Success</Result>'
           b'<TimeCreated SystemTime="2026-11-26T03:56:58.608300000Z"/></System><EventData><Data Name="SubjectUnix" Uid="0" Gid="0" Local="false"></Data>'
           b'<Data Name="FileName">(p6f_nfs1);/p6f_n301_b</Data></EventData></Event></Events>')
    ev = audit_reader.parse_audit_xml(xml)
    assert audit_reader.unix_uid(ev[0]) == "0" and ev[0]["data"]["SubjectIP"] == "10.0.0.5"
    assert [e["EventName"] for e in audit_reader.select_by_path(ev, "p6f_n301_b")] == ["Rename Object", "Unlink Object"]
    assert "SubjectUnix.Uid" in audit_reader.observed_fields(ev) and "OldPath" in audit_reader.observed_fields(ev)


def test_fm3_a_login_record_is_a_message_whose_user_is_the_account() -> None:
    msgs = [{"user": "fsxadmin", "input": "POST /api/security/accounts : {\"name\": \"p6f_audit_user\"}", "state": "success"},
            {"user": "p6f_audit_user", "input": "Login Attempt", "state": "error"}]
    assert fm3.login_records("p6f_audit_user", msgs) == [msgs[1]]
    assert fm3.records_with("p6f_audit_user", msgs) == msgs  # the old match also took fsxadmin's create
