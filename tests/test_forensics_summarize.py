"""Aggregation rules for content and timing groups, and the check of published numbers (P11, P12; task 2.9)."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from benchmarks.forensics import summarize as fs
from benchmarks.recovery import common
from tests.forensics_helpers import MID, fm1_record

GROUP = "fm1-ap-probe-headobject-s3-access-point"


def _rec(i: int, **over):
    rec = fm1_record(run_id=f"{MID}-ap-probe-head-r{i:02d}", **over)
    rec["variance"] = {**rec["variance"], "group": over.get("group", GROUP)} if "group" not in over else rec["variance"]
    return rec


def _content(n: int, mutate=None):
    out = []
    for i in range(1, n + 1):
        rec = _rec(i)
        if mutate:
            mutate(i, rec)
        common.validate_record(rec)
        out.append(rec)
    return out


# --- P11: content groups ----------------------------------------------------------------------------------------------


def test_four_agreeing_controlled_runs_are_verified() -> None:
    agg = fs.build_aggregate(_content(4), "x")
    entry = agg["groups"][GROUP]
    assert (entry["evidence_tier"], entry["n_ok"], entry["n_attempted"], entry["distinct_outcomes"]) == ("verified", 4, 4, 1)
    assert entry["tier_note"] == "" and "ontap_audit_not_recorded" in entry["check_names"]


def test_a_split_group_is_never_verified_and_says_it_split() -> None:
    def flip(i, rec):
        if i == 3:  # the third run saw the record in ONTAP's audit log: the observation differs
            rec["checks"] = [c for c in rec["checks"] if c["name"] != "ontap_audit_not_recorded"] + [{"name": "ontap_audit_recorded", "ok": True}]

    entry = fs.build_aggregate(_content(4, flip), "x")["groups"][GROUP]
    assert entry["evidence_tier"] == "hypothesis" and entry["distinct_outcomes"] == 2
    assert "割れた" in entry["tier_note"]


def test_a_difference_in_observed_fields_also_splits_the_group() -> None:
    def other_fields(i, rec):
        if i == 2:
            rec["config"]["fields_observed"] = {"cloudtrail": ["eventName"], "ontap_audit": []}

    assert fs.build_aggregate(_content(3, other_fields), "x")["groups"][GROUP]["evidence_tier"] == "hypothesis"


def test_a_run_whose_control_failed_never_counts_as_ok() -> None:
    def no_control(i, rec):
        if i == 4:
            rec["result"] = "error"
            rec["error"] = {"code": "ControlMissing", "source": "script"}
            rec["control"] = False
            rec["checks"] = [{"name": "control_ok", "ok": False}]

    records = _content(4, no_control)
    assert [fs.counts_as_ok(r) for r in records] == [True, True, True, False]
    entry = fs.build_aggregate(records, "x")["groups"][GROUP]
    assert entry["n_ok"] == 3 and entry["n_attempted"] == 4 and entry["evidence_tier"] == "hypothesis"  # three of four is not "all of them"


def test_a_record_marked_ok_without_a_control_check_is_not_counted() -> None:
    rec = fm1_record()
    rec["checks"] = [c for c in rec["checks"] if c["name"] != "control_ok"]
    common.validate_record(rec)  # the schema allows it; the aggregator does not trust it
    assert not fs.counts_as_ok(rec)
    rec = fm1_record()
    rec["control"] = False
    assert not fs.counts_as_ok(rec)


def test_two_runs_are_not_enough_and_none_is_open() -> None:
    assert fs.build_aggregate(_content(2), "x")["groups"][GROUP]["evidence_tier"] == "hypothesis"
    only_failed = _content(2, lambda i, rec: rec.update(result="error", error={"code": "X", "source": "script"}, control=False, checks=[{"name": "control_ok", "ok": False}]))
    assert fs.build_aggregate(only_failed, "x")["groups"][GROUP]["evidence_tier"] == "open"


def test_excluded_runs_do_not_count_and_are_reported() -> None:
    def exclude(i, rec):
        if i == 4:
            rec["excluded_reason"] = "throughput_capacity_mbps changed"

    entry = fs.build_aggregate(_content(4, exclude), "x")["groups"][GROUP]
    assert entry["excluded"] == 1 and entry["n_ok"] == 3 and entry["n_attempted"] == 3 and entry["evidence_tier"] == "verified"


# --- timing groups --------------------------------------------------------------------------------------------------------


def test_a_timing_group_reports_min_median_max_and_a_tier() -> None:
    group = "fm1-ap-cloudtrail-delivery-s3-access-point"
    recs = []
    for i, seconds in enumerate([151.0, 188.0, 190.5, 241.0], start=1):
        rec = fm1_record(run_id=f"{MID}-ap-delivery-r{i:02d}", variant="ap-cloudtrail-delivery")
        rec["variance"]["group"] = group
        rec["timings"]["cloudtrail_delivery_seconds"] = seconds
        recs.append(rec)
    entry = fs.build_aggregate(recs, "x")["groups"][group]
    assert (entry["min"], entry["median"], entry["max"], entry["n"] if "n" in entry else entry["n_ok"]) == (151.0, 189.25, 241.0, 4)
    assert entry["metric"] == "cloudtrail_delivery_seconds" and entry["evidence_tier"] == "verified"


# --- P12: the check ----------------------------------------------------------------------------------------------------------


def _aggregate_file(tmp_path: Path) -> Path:
    agg = fs.build_aggregate(_content(4), "x")
    path = tmp_path / "phase6-test.json"
    path.write_text(json.dumps(agg), encoding="utf-8")
    return path


def test_check_passes_for_a_matching_number_and_fails_for_a_changed_one(tmp_path: Path) -> None:
    agg = tmp_path / "phase6-test.json"
    entry = {"measurement": "FM1", "variant": "ap-cloudtrail-delivery", "metric": "cloudtrail_delivery_seconds", "n_ok": 4, "n": 4, "min": 151.0, "median": 189.25, "max": 241.0}
    agg.write_text(json.dumps({"groups": {"fm1-delivery": entry}}), encoding="utf-8")
    doc = tmp_path / "doc.md"
    doc.write_text("中央値は 189.25<!-- p6:fm1-delivery:median --> 秒、n=4<!-- p6:fm1-delivery:n -->。\n", encoding="utf-8")
    assert fs.run_check([agg], [doc]) == []
    doc.write_text("中央値は 190.25<!-- p6:fm1-delivery:median --> 秒。\n", encoding="utf-8")
    problems = fs.run_check([agg], [doc])
    assert len(problems) == 1 and "190.25" in problems[0]
    doc.write_text("1.0<!-- p6:no-such-group:max -->\n", encoding="utf-8")
    assert "not in the aggregate" in fs.run_check([agg], [doc])[0]


def test_content_groups_can_be_cited_by_n(tmp_path: Path) -> None:
    agg = _aggregate_file(tmp_path)
    doc = tmp_path / "doc.md"
    doc.write_text(f"4<!-- p6:{GROUP}:n --> 回\n", encoding="utf-8")
    assert fs.run_check([agg], [doc]) == []
    doc.write_text(f"5<!-- p6:{GROUP}:n --> 回\n", encoding="utf-8")
    assert fs.run_check([agg], [doc])


def test_check_reads_no_private_directory_and_exits_nonzero_on_a_mismatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("P5_PRIVATE_DIR", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))  # no .private/ anywhere near
    assert fs.main(["--check", "--aggregate", str(_aggregate_file(tmp_path)), "--docs"]) == 0
    doc = tmp_path / "doc.md"
    doc.write_text(f"9<!-- p6:{GROUP}:n -->\n", encoding="utf-8")
    assert fs.main(["--check", "--aggregate", str(_aggregate_file(tmp_path)), "--docs", str(doc)]) == 1
    assert fs.main(["--check", "--aggregate", str(tmp_path / "none-*.json"), "--docs"]) in (0, 1)  # a missing path is an error, not a crash


def test_check_with_no_aggregate_and_no_document_is_clean() -> None:
    assert fs.run_check([], []) == []


def test_a_group_name_in_two_aggregates_is_refused(tmp_path: Path) -> None:
    a, b = tmp_path / "phase6-a.json", tmp_path / "phase6-b.json"
    for p in (a, b):
        p.write_text(json.dumps({"groups": {"g": {"n": 1}}}), encoding="utf-8")
    with pytest.raises(fs.CheckError):
        fs.merged_aggregate([a, b])


# --- build and refuse (P4) ----------------------------------------------------------------------------------------------------


def test_build_writes_only_identifier_free_json(tmp_path: Path) -> None:
    out = tmp_path / "phase6.json"
    fs.write_aggregate(out, fs.build_aggregate(_content(4), "x"))
    text = out.read_text(encoding="utf-8")
    assert "p6f" not in text and "123456789012" not in text and "arn:" not in text
    assert json.loads(text)["groups"][GROUP]["evidence_tier"] == "verified"


def test_build_refuses_an_aggregate_that_carries_an_identifier(tmp_path: Path) -> None:
    agg = fs.build_aggregate(_content(4), "x")
    poisoned = copy.deepcopy(agg)
    poisoned["groups"][GROUP]["tier_note"] = "see arn:aws:fsx:ap-northeast-1:123456789012:volume/fs-0123456789abcdef0"
    out = tmp_path / "phase6.json"
    with pytest.raises(fs.sanitize.SanitizeError):
        fs.write_aggregate(out, poisoned)
    assert not out.exists()


# --- superseded attempts, clock groups, secondary metrics --------------------------------------------------------------------


def test_a_repetition_run_again_replaces_the_failed_attempt() -> None:
    records = _content(4)
    failed = copy.deepcopy(records[0])
    failed.update(result="error", error={"code": "ControlMissing", "source": "script"}, control=False, checks=[{"name": "control_ok", "ok": False}])
    records[0]["run_id"] = f"{failed['run_id']}-a2"
    entry = fs.build_aggregate([failed, *records], "x")["groups"][GROUP]
    assert (entry["n_attempted"], entry["n_ok"], entry["superseded"], entry["evidence_tier"]) == (4, 4, 1, "verified")
    assert fs.superseded_run_ids([failed, *records]) == {failed["run_id"]}


def test_an_earlier_attempt_that_counts_as_ok_is_kept_as_a_measurement() -> None:
    records = _content(4)
    again = copy.deepcopy(records[0])
    again["run_id"] = f"{records[0]['run_id']}-a2"
    entry = fs.build_aggregate([*records, again], "x")["groups"][GROUP]
    assert (entry["n_attempted"], entry["superseded"]) == (5, 0)


def test_without_a_later_attempt_a_failed_run_still_counts_as_attempted() -> None:
    records = _content(4)
    records[0].update(result="error", error={"code": "X", "source": "script"}, control=False, checks=[{"name": "control_ok", "ok": False}])
    entry = fs.build_aggregate(records, "x")["groups"][GROUP]
    assert (entry["n_attempted"], entry["superseded"], entry["evidence_tier"]) == (4, 0, "hypothesis")


def _clock_pair(group: str, stats: dict[str, float]) -> dict:
    rec = fm1_record(run_id=f"{MID}-clock-pair-{group}", variant="clock-pair")
    rec["variance"] = {"group": group, **stats}
    rec["checks"] = [{"name": "control_ok", "ok": True}, {"name": "snapshot_observed", "ok": True}]
    return rec


def test_a_clock_pair_group_takes_the_operations_statistics_from_the_run() -> None:
    rec = _clock_pair("fm4-pair", {"min": -1.92, "median": -1.46, "max": -1.0, "n": 20})
    entry = fs.build_aggregate([rec], "x")["groups"]["fm4-pair"]
    assert (entry["min"], entry["median"], entry["max"], entry["n"], entry["n_ok"]) == (-1.92, -1.46, -1.0, 20, 1)
    assert entry["metric"] == "clock_difference_seconds" and entry["median_of"] == "operations"
    assert entry["evidence_tier"] == "verified" and "再現未確認" in entry["tier_note"]


def test_a_clock_offset_group_reports_each_difference_in_milliseconds() -> None:
    rec = fm1_record(run_id=f"{MID}-clock-offset-r01", variant="clock-offset")
    rec["variance"] = {"group": "fm4-offset"}
    rec["config"]["time_differences_ms"] = {"operator_vs_ontap": -54.6, "client_chrony": 0.0}
    rec["checks"] = [{"name": "control_ok", "ok": True}]
    entry = fs.build_aggregate([rec], "x")["groups"]["fm4-offset"]
    assert entry["metrics"]["operator_vs_ontap_ms"]["median"] == -54.6 and entry["n_ok"] == 1


def test_s_total_is_the_primary_metric_and_the_steps_are_secondary(tmp_path: Path) -> None:
    recs = []
    for i, (s1, total) in enumerate([(4.0, 90.0), (4.2, 100.0), (4.4, 83.0)], start=1):
        rec = fm1_record(run_id=f"{MID}-flow-r{i:02d}", variant="evidence-flow")
        rec["variance"]["group"] = "fm5-flow"
        rec["timings"] = {"s1_snapshot_seconds": s1, "s_total_seconds": total}
        recs.append(rec)
    agg = fs.build_aggregate(recs, "x")
    entry = agg["groups"]["fm5-flow"]
    assert entry["metric"] == "s_total_seconds" and entry["median"] == 90.0
    assert entry["metrics"]["s1_snapshot_seconds"]["median"] == 4.2
    path = tmp_path / "phase6-flow.json"
    path.write_text(json.dumps(agg), encoding="utf-8")
    doc = tmp_path / "doc.md"
    doc.write_text("4.2<!-- p6:fm5-flow@s1_snapshot_seconds:median -->\n", encoding="utf-8")
    assert fs.run_check([path], [doc]) == []
    doc.write_text("4.3<!-- p6:fm5-flow@s1_snapshot_seconds:median -->\n1<!-- p6:fm5-flow@nope:max -->\n", encoding="utf-8")
    assert len(fs.run_check([path], [doc])) == 2


def test_a_reanalysis_replaces_the_cloudtrail_side_only_while_the_raw_file_is_unchanged(tmp_path: Path) -> None:
    import hashlib

    raw, re_dir = tmp_path / "raw", tmp_path / "reanalysis"
    raw.mkdir()
    re_dir.mkdir()
    records = _content(3)
    for r in records:
        (raw / f"{r['run_id']}.json").write_text(json.dumps(r), encoding="utf-8")
    first = records[0]
    body = {"reanalysis_of": first["run_id"], "original_file": f"{first['run_id']}.json",
            "original_sha256": hashlib.sha256((raw / f"{first['run_id']}.json").read_bytes()).hexdigest(), "fields_observed": ["eventName"], "ct_events_matched": 1}  # fmt: skip
    (re_dir / f"{first['run_id']}.ct.json").write_text(json.dumps(body), encoding="utf-8")
    out, meta = fs.apply_reanalysis(records, raw, re_dir)
    assert out[0]["config"]["fields_observed"]["cloudtrail"] == ["eventName"] and fs.REANALYSIS_CAVEAT in out[0]["caveats"]
    assert records[0]["config"]["fields_observed"]["cloudtrail"] != ["eventName"]  # the input is not changed
    assert meta["files"] == 1 and meta["records_changed"] == 1
    (raw / f"{first['run_id']}.json").write_text("{}", encoding="utf-8")
    with pytest.raises(common.RecordError):
        fs.apply_reanalysis(records, raw, re_dir)


def test_an_audit_reanalysis_replaces_the_ontap_checks_and_unknown_changes_nothing(tmp_path: Path) -> None:
    import hashlib

    raw, re_dir = tmp_path / "raw", tmp_path / "reanalysis"
    raw.mkdir()
    re_dir.mkdir()
    recs = _content(2)
    for r in recs:
        r["checks"] = [{"name": "control_ok", "ok": True}, {"name": "audit_not_recorded", "ok": True}]
        r["variant"] = "nfs-audit-v3"
        (raw / f"{r['run_id']}.json").write_text(json.dumps(r), encoding="utf-8")
    for r, state in zip(recs, ("recorded", "unknown"), strict=True):
        body = {"reanalysis_of": r["run_id"], "original_file": f"{r['run_id']}.json", "ontap_audit": state, "uids": ["0"], "client_address_present": True,
                "fields_observed": ["SubjectUnix"], "audit_events_matched": 1,
                "original_sha256": hashlib.sha256((raw / f"{r['run_id']}.json").read_bytes()).hexdigest()}  # fmt: skip
        (re_dir / f"{r['run_id']}.json").write_text(json.dumps(body), encoding="utf-8")
    out, meta = fs.apply_reanalysis(recs, raw, re_dir)
    assert sorted(c["name"] for c in out[0]["checks"]) == ["audit_recorded", "client_address_present", "control_ok", "uid_present"]
    assert [c["name"] for c in out[1]["checks"]] == ["control_ok", "audit_not_recorded"] and meta["records_changed"] == 1


def test_a_login_reanalysis_replaces_the_login_check(tmp_path: Path) -> None:
    recs = _content(1)
    recs[0]["checks"] = [{"name": "control_ok", "ok": True}, {"name": "login_audited", "ok": True}]
    (tmp_path / "fm3-login.json").write_text(json.dumps({"rows": [{"run_id": recs[0]["run_id"], "login_audited": False}]}), encoding="utf-8")
    out, _ = fs.apply_reanalysis(recs, tmp_path, tmp_path)
    assert [c["name"] for c in out[0]["checks"]] == ["control_ok", "login_not_audited"] and fs.LOGIN_REANALYSIS_CAVEAT in out[0]["caveats"]
