"""Aggregation, the published-number check and the source verification (Requirement 6.6, 6.8, P12)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from benchmarks.recovery import common
from benchmarks.recovery import summarize as sm
from tests.recovery_helpers import FS_ID, valid_record

GROUP = "m1-volume-snapshot-restore-10gib-large-rest-patch"


def write_runs(tmp_path: Path, values: list[float], *, group: str = GROUP, **over) -> tuple[Path, Path]:
    raw, index = tmp_path / "raw", tmp_path / "index.jsonl"
    for i, v in enumerate(values, start=1):
        rec = valid_record(run_id=f"p5-m1-20261120-vsr-10gib-large-r{i:02d}", variance={"group": group}, **over)
        rec["timings"] = {"s_restore_seconds": v, "full_check_seconds": 90.0}
        rec["config"]["order"] = i
        common.write_run_record(raw, index, rec)
    return raw, index


def test_build_computes_group_statistics_and_tier(tmp_path) -> None:
    raw, index = write_runs(tmp_path, [30.0, 31.0, 32.0, 33.0])
    agg = sm.build_aggregate(sm.load_records(raw, index), common.index_sha256(index))
    g = agg["groups"][GROUP]
    assert (g["n"], g["min"], g["median"], g["max"], g["n_ok"], g["n_attempted"]) == (4, 30.0, 31.5, 33.0, 4, 4)
    assert g["evidence_tier"] == "verified" and g["metric"] == "s_restore_seconds"
    assert agg["source_index_sha256"] == common.index_sha256(index)


def test_a_single_run_is_verified_with_a_reproduction_caveat(tmp_path) -> None:
    raw, index = write_runs(tmp_path, [30.0])
    g = sm.build_aggregate(sm.load_records(raw, index), "x")["groups"][GROUP]
    assert g["evidence_tier"] == "verified" and "n=1" in g["tier_note"]


def test_a_probe_without_a_control_is_a_hypothesis(tmp_path) -> None:
    raw, index = write_runs(tmp_path, [1.0, 1.1, 1.2], variant="capability-probe", purpose="capability-probe", checks=[{"name": "listed", "ok": True}])
    g = sm.build_aggregate(sm.load_records(raw, index), "x")["groups"][GROUP]
    assert g["evidence_tier"] == "hypothesis"


def test_a_probe_with_a_control_is_verified(tmp_path) -> None:
    raw, index = write_runs(
        tmp_path, [1.0, 1.1, 1.2], variant="capability-probe", purpose="capability-probe", checks=[{"name": "listed", "ok": True}], control=True
    )
    assert sm.build_aggregate(sm.load_records(raw, index), "x")["groups"][GROUP]["evidence_tier"] == "verified"


def test_excluded_and_failed_runs_are_counted_not_averaged(tmp_path) -> None:
    raw, index = tmp_path / "raw", tmp_path / "index.jsonl"
    for i, (res, val, excl) in enumerate([("ok", 30.0, None), ("ok", 31.0, None), ("error", None, None), ("ok", 99.0, "maintenance window overlap"), ("ok", 32.0, None)], start=1):
        rec = valid_record(run_id=f"p5-m1-20261120-vsr-10gib-large-r{i:02d}", variance={"group": GROUP})
        rec["timings"] = {} if val is None else {"s_restore_seconds": val}
        if res == "error":
            rec.update(result="error", checks=[], error={"code": "1638480", "source": "ontap"})
        if excl:
            rec["excluded_reason"] = excl
        common.write_run_record(raw, index, rec)
    g = sm.build_aggregate(sm.load_records(raw, index), "x")["groups"][GROUP]
    assert (g["n_attempted"], g["n_ok"], g["excluded"], g["max"]) == (5, 3, 1, 32.0)


def test_uncontrolled_points_stay_out_of_every_group(tmp_path) -> None:
    raw, index = write_runs(tmp_path, [30.0, 31.0, 32.0, 33.0])
    rec = valid_record(run_id="p5-m1-20261120-vsr-10gib-large-r09", variance={"group": GROUP}, caveats=["configuration not controlled"])
    rec["timings"] = {"s_restore_seconds": 150.0}
    common.write_run_record(raw, index, rec)
    agg = sm.build_aggregate(sm.load_records(raw, index), "x")
    assert agg["groups"][GROUP]["max"] == 33.0 and agg["groups"][GROUP]["n"] == 4
    assert len(agg["extra_points"]) == 1


def test_a_broken_chain_refuses_the_aggregate(tmp_path) -> None:
    raw, index = write_runs(tmp_path, [30.0, 31.0, 32.0])
    lines = index.read_text().splitlines()
    index.write_text("\n".join([lines[0], lines[2]]) + "\n")
    with pytest.raises(common.ChainError):
        sm.load_records(raw, index)


def test_the_aggregate_is_public_clean_and_written(tmp_path) -> None:
    raw, index = write_runs(tmp_path, [30.0, 31.0, 32.0, 33.0])
    out = tmp_path / "results" / "phase5-test.json"
    sm.write_aggregate(out, sm.build_aggregate(sm.load_records(raw, index), common.index_sha256(index)))
    text = out.read_text()
    assert FS_ID not in text and "p5-m1-20261120" not in text


def test_a_record_that_leaks_does_not_become_an_aggregate(tmp_path) -> None:
    from benchmarks.recovery import sanitize

    with pytest.raises(sanitize.SanitizeError):
        sm.write_aggregate(tmp_path / "x.json", {"groups": {GROUP: {"note": FS_ID}}})
    assert not (tmp_path / "x.json").exists()


# --- P12: published numbers -----------------------------------------------------------------------------


def _aggregate(tmp_path: Path) -> Path:
    raw, index = write_runs(tmp_path, [30.0, 31.0, 32.0, 33.0])
    out = tmp_path / "results" / "phase5-test.json"
    sm.write_aggregate(out, sm.build_aggregate(sm.load_records(raw, index), common.index_sha256(index)))
    return out


def _doc(tmp_path: Path, median: str = "31.5") -> Path:
    doc = tmp_path / "doc.md"
    doc.write_text(
        "| size | median (s) | runs |\n|---|---|---|\n"
        f"| 10 GiB | {median}<!-- p5:{GROUP}:median --> | 4<!-- p5:{GROUP}:n --> |\n"
        f"Range {30.0}<!-- p5:{GROUP}:min --> to 33.0<!-- p5:{GROUP}:max -->\n",
        encoding="utf-8",
    )
    return doc


def test_matching_documents_pass(tmp_path) -> None:
    assert sm.run_check([_aggregate(tmp_path)], [_doc(tmp_path)]) == []


def test_one_changed_number_fails(tmp_path) -> None:
    problems = sm.run_check([_aggregate(tmp_path)], [_doc(tmp_path, median="31.6")])
    assert len(problems) == 1 and "31.6" in problems[0]


def test_unknown_group_fails(tmp_path) -> None:
    doc = tmp_path / "d.md"
    doc.write_text("5.0<!-- p5:m9-nothing:median -->\n")
    assert sm.run_check([_aggregate(tmp_path)], [doc])


def test_rounding_follows_the_digits_written(tmp_path) -> None:
    doc = tmp_path / "d.md"
    doc.write_text(f"32<!-- p5:{GROUP}:median -->\n")  # 31.5 rounds to 32 at zero decimals
    assert sm.run_check([_aggregate(tmp_path)], [doc]) == []


def test_numbers_without_annotation_are_not_checked(tmp_path) -> None:
    doc = tmp_path / "d.md"
    doc.write_text("The restore took 999 seconds.\n")
    assert sm.run_check([_aggregate(tmp_path)], [doc]) == []


def test_check_works_without_the_private_directory(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("P5_PRIVATE_DIR", raising=False)
    agg, doc = _aggregate(tmp_path), _doc(tmp_path)
    assert sm.main(["--check", "--aggregate", str(agg), "--docs", str(doc)]) == 0


def test_check_exit_code_is_non_zero_on_a_mismatch(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("P5_PRIVATE_DIR", raising=False)
    assert sm.main(["--check", "--aggregate", str(_aggregate(tmp_path)), "--docs", str(_doc(tmp_path, "40.0"))]) == 1


def test_default_check_passes_when_nothing_is_published_yet(monkeypatch) -> None:
    monkeypatch.delenv("P5_PRIVATE_DIR", raising=False)
    assert sm.main(["--check"]) == 0


def test_check_does_not_import_the_raw_loader(tmp_path, monkeypatch) -> None:
    agg, doc = _aggregate(tmp_path), _doc(tmp_path)
    monkeypatch.setattr(sm, "load_records", lambda *a, **k: pytest.fail("--check must not read raw records"))
    assert sm.run_check([agg], [doc]) == []


def test_the_same_group_in_two_aggregates_is_refused(tmp_path) -> None:
    a = _aggregate(tmp_path)
    b = tmp_path / "results" / "phase5-test2.json"
    b.write_text(a.read_text())
    with pytest.raises(sm.CheckError):
        sm.merged_aggregate([a, b])


# --- verify-source ------------------------------------------------------------------------------------------------


def test_verify_source_accepts_the_matching_aggregate(tmp_path) -> None:
    raw, index = write_runs(tmp_path, [30.0, 31.0, 32.0, 33.0])
    out = tmp_path / "results" / "phase5-test.json"
    sm.write_aggregate(out, sm.build_aggregate(sm.load_records(raw, index), common.index_sha256(index)))
    assert sm.verify_source(out, raw, index) == []


def test_verify_source_detects_an_edited_aggregate(tmp_path) -> None:
    raw, index = write_runs(tmp_path, [30.0, 31.0, 32.0, 33.0])
    out = tmp_path / "results" / "phase5-test.json"
    sm.write_aggregate(out, sm.build_aggregate(sm.load_records(raw, index), common.index_sha256(index)))
    data = json.loads(out.read_text())
    data["groups"][GROUP]["median"] = 12.0
    out.write_text(json.dumps(data))
    assert sm.verify_source(out, raw, index)


def test_verify_source_detects_a_new_record_after_the_aggregate(tmp_path) -> None:
    raw, index = write_runs(tmp_path, [30.0, 31.0, 32.0, 33.0])
    out = tmp_path / "results" / "phase5-test.json"
    sm.write_aggregate(out, sm.build_aggregate(sm.load_records(raw, index), common.index_sha256(index)))
    rec = valid_record(run_id="p5-m1-20261120-vsr-10gib-large-r99", variance={"group": GROUP})
    common.write_run_record(raw, index, rec)
    assert sm.verify_source(out, raw, index)


# --- the filtering command line ------------------------------------------------------------------------------------------


def test_command_line_filters_and_requires_n(tmp_path, monkeypatch, capsys) -> None:
    base = tmp_path / "measurements" / "phase5" / "p5-m1-20261120"
    base.mkdir(parents=True)
    raw, index = base / "raw", base / "index.jsonl"
    for i, v in enumerate([30.0, 31.0, 32.0, 33.0], start=1):
        rec = valid_record(run_id=f"p5-m1-20261120-vsr-10gib-large-r{i:02d}", variance={"group": GROUP})
        rec["timings"] = {"s_restore_seconds": v}
        common.write_run_record(raw, index, rec)
    monkeypatch.setenv("P5_PRIVATE_DIR", str(tmp_path))
    args = ["--measurement", "M1", "--variant", "volume-snapshot-restore", "--size", "10gib"]
    assert sm.main(args) == 0
    assert sm.main(args + ["--min-n", "5"]) == 1
    assert sm.main(["--measurement", "M1", "--size", "50gib"]) == 1  # nothing recorded for that size
    capsys.readouterr()


def test_a_later_run_is_its_own_group_and_secondary_metrics_are_annotatable(tmp_path) -> None:
    from benchmarks.recovery import summarize as s  # noqa: PLC0415
    base = {"measurement_id": "p5-m1-20261118", "measurement": "M1", "variant": "volume-snapshot-restore", "result": "ok", "checks": [{"name": "full_sha256_manifest", "ok": True}],
            "variance": {"group": "m1-volume-snapshot-restore-1gib-large-file-rest-patch"}, "caveats": []}
    recs = [{**base, "run_id": f"p5-m1-20261118-volume-snapshot-restore-1gib-large-file-g1-r0{i}", "timings": {"s_restore_seconds": 2.0, "operator_call_seconds": 0.6}} for i in (1, 2, 3)]
    recs += [{**base, "run_id": f"p5-m1-20261118-r2-volume-snapshot-restore-1gib-large-file-g1-r0{i}", "timings": {"s_restore_seconds": 1.0, "operator_call_seconds": 0.5}} for i in (1, 2, 3)]
    assert s.group_key(recs[0]) == base["variance"]["group"] and s.group_key(recs[3]) == base["variance"]["group"] + "-r2"
    by = {}
    for r in recs:
        by.setdefault(s.group_key(r), []).append(r)
    assert sorted(len(v) for v in by.values()) == [3, 3]
    m = s.secondary_metrics(by[base["variance"]["group"] + "-r2"], "s_restore_seconds")
    assert m == {"operator_call_seconds": {"n": 3, "min": 0.5, "median": 0.5, "max": 0.5}}
    doc = tmp_path / "d.md"
    g = base["variance"]["group"] + "-r2"
    doc.write_text(f"x 0.5<!-- p5:{g}@operator_call_seconds:median --> y 0.9<!-- p5:{g}@operator_call_seconds:max --> z 1<!-- p5:{g}@nope:n -->")
    agg = {"groups": {g: {"n": 3, "metrics": m}}}
    problems = s.check_documents(agg, [doc])
    assert len(problems) == 2 and "differs" in problems[0] and "no metric nope" in problems[1]


def test_extra_points_get_their_own_hypothesis_groups_and_a_later_run_its_suffix() -> None:
    import copy as _copy

    from benchmarks.recovery import summarize as sm

    recs = []
    for i, secs in enumerate([40.0, 50.0, 60.0, 70.0], start=1):
        r = _copy.deepcopy(valid_record())
        r["run_id"] = f"p5-m5-20261129-cross-fs-1gib-large-file-r{i:02d}"
        r["measurement_id"] = "p5-m5-20261129"
        r["variance"] = {"group": "m5-cross-fs-1gib-large-file-rest-patch"}
        r["timings"] = {"initialize_seconds": secs}
        r["caveats"] = ["the destination file system's own throughput and load are not controlled here"]
        recs.append(r)
    agg = sm.build_aggregate(recs, "x")
    assert agg["groups"] == {}
    g = agg["extra_groups"]["m5-cross-fs-1gib-large-file-rest-patch-run2"]
    assert (g["median"], g["n_ok"], g["evidence_tier"]) == (55.0, 4, "hypothesis")
