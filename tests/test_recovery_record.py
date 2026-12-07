"""Run_Record schema, common helpers, and the index.jsonl chain (Requirement 6, P5, P8)."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from benchmarks.recovery import common
from tests.recovery_helpers import valid_record


def test_valid_record_passes() -> None:
    common.validate_record(valid_record())


@pytest.mark.parametrize(
    "mutate",
    [
        lambda r: r.pop("environment"),
        lambda r: r.pop("checks"),
        lambda r: r.update(started_at="2026-11-20 01:00:12"),
        lambda r: r.update(started_at="2026-11-20T01:00:12+09:00"),
        lambda r: r.update(unknown_key=1),
        lambda r: r.update(result="PASS"),
        lambda r: r.update(variant="made-up"),
        lambda r: r["config"].update(route="ssh"),
        lambda r: r["timings"].update(s_restore_seconds=-1),
        lambda r: r["timings"].update(s_restore_seconds=None),
        lambda r: r["timings"].update(bogus=3),
        lambda r: r["environment"].pop("clock_offsets_ms"),
        lambda r: r["variance"].update(extra=1),
        lambda r: r.update(run_id="Bad Run"),
    ],
)
def test_invalid_records_are_rejected(mutate) -> None:
    rec = valid_record()
    mutate(rec)
    with pytest.raises(common.RecordError):
        common.validate_record(rec)


def test_ok_with_empty_checks_is_rejected() -> None:
    with pytest.raises(common.RecordError):
        common.validate_record(valid_record(checks=[]))


def test_ok_with_a_failed_check_is_rejected() -> None:
    rec = valid_record(checks=[{"name": "quick_check", "ok": True}, {"name": "full_sha256_manifest", "ok": False}])
    with pytest.raises(common.RecordError):
        common.validate_record(rec)


@pytest.mark.parametrize(
    "variant",
    ["volume-snapshot-restore", "backup-restore", "reattach", "reattach-and-restore", "restore-file"],
)
def test_restore_and_rebuild_ok_needs_full_hash_check(variant: str) -> None:
    quick_only = valid_record(variant=variant, checks=[{"name": "quick_check", "ok": True}])
    with pytest.raises(common.RecordError):
        common.validate_record(quick_only)


def test_non_restore_variant_may_be_ok_without_full_hash() -> None:
    rec = valid_record(variant="flexclone-create", checks=[{"name": "clone_listed", "ok": True}])
    common.validate_record(rec)


def test_error_result_may_have_empty_checks() -> None:
    rec = valid_record(result="error", checks=[], error={"code": "1638480", "source": "ontap"})
    common.validate_record(rec)


def test_build_timings_drops_unmeasured_intervals() -> None:
    t = common.build_timings({"s_restore_seconds": 3.5, "s_accept_seconds": None, "full_check_done_at": None})
    assert t == {"s_restore_seconds": 3.5}


def test_zero_is_kept_only_when_measured() -> None:
    assert common.build_timings({"s_restore_seconds": 0.0}) == {"s_restore_seconds": 0.0}


@given(
    st.dictionaries(
        st.sampled_from(["s_restore_seconds", "s_accept_seconds", "s_rebuild_seconds", "full_check_seconds"]),
        st.one_of(st.none(), st.floats(min_value=0, max_value=1e4, allow_nan=False)),
    )
)
def test_p8_timings_have_no_placeholder_keys(raw) -> None:
    built = common.build_timings(raw)
    assert all(v is not None for v in built.values())
    assert set(built) == {k for k, v in raw.items() if v is not None}
    assert all(v >= 0 for v in built.values())


def test_p8_segments_cannot_exceed_elapsed() -> None:
    rec = valid_record()
    rec["timings"] = {"s_restore_seconds": 200.0, "s_accept_seconds": 100.0}  # elapsed is 208 s
    with pytest.raises(common.RecordError):
        common.validate_record(rec)


def test_p8_single_interval_cannot_exceed_elapsed() -> None:
    rec = valid_record()
    rec["timings"] = {"s_restore_seconds": 500.0}
    with pytest.raises(common.RecordError):
        common.validate_record(rec)


def test_group_name_is_built_mechanically() -> None:
    g = common.make_group("M1", "volume-snapshot-restore", "10GiB", "Large-File", "rest-patch")
    assert g == "m1-volume-snapshot-restore-10gib-large-file-rest-patch"
    assert common.make_group("M5", "same-svm", "1gib", "none", "cli-passthrough").startswith("m5-same-svm-")


def test_group_rejects_unknown_parts() -> None:
    with pytest.raises(common.RecordError):
        common.make_group("M9", "x", "1gib", "none", "rest-patch")


def test_measurement_tag_values() -> None:
    tags = common.measurement_tags("p5-m1-20261120")
    assert tags == {
        "Project": "fsxn-cyber-resilience-patterns",
        "Layer": "recovery-objectives",
        "Component": "phase5-measurement",
        "MeasurementId": "p5-m1-20261120",
        "Teardown": "required",
    }
    assert common.tags_cli_shorthand(tags).count("Key=") == 5


def test_measurement_id_format() -> None:
    assert common.measurement_id("M3", "20261121") == "p5-m3-20261121"
    with pytest.raises(common.RecordError):
        common.measurement_id("M7", "20261121")


# --- P5_PRIVATE_DIR ---------------------------------------------------------


def test_private_dir_unset_is_refused(monkeypatch) -> None:
    monkeypatch.delenv("P5_PRIVATE_DIR", raising=False)
    with pytest.raises(common.RecordError, match="P5_PRIVATE_DIR"):
        common.private_dir()


def test_private_dir_inside_the_checkout_is_refused(monkeypatch) -> None:
    inside = common.REPO_ROOT / ".private"
    monkeypatch.setenv("P5_PRIVATE_DIR", str(inside))
    with pytest.raises(common.RecordError, match="worktree"):
        common.private_dir()


def test_private_dir_relative_is_refused(monkeypatch) -> None:
    monkeypatch.setenv("P5_PRIVATE_DIR", ".private")
    with pytest.raises(common.RecordError, match="absolute"):
        common.private_dir()


def test_private_dir_outside_is_accepted(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("P5_PRIVATE_DIR", str(tmp_path))
    assert common.private_dir() == tmp_path


def test_private_dir_in_a_worktree_directory_is_refused(monkeypatch, tmp_path: Path) -> None:
    wt = tmp_path / ".kiro-worktrees" / "x" / ".private"
    wt.mkdir(parents=True)
    monkeypatch.setenv("P5_PRIVATE_DIR", str(wt))
    with pytest.raises(common.RecordError, match="worktree"):
        common.private_dir()


# --- index.jsonl chain --------------------------------------------------------


def _write_three(tmp_path: Path) -> Path:
    raw = tmp_path / "raw"
    index = tmp_path / "index.jsonl"
    for i in range(3):
        rec = valid_record(run_id=f"p5-m1-20261120-volume-snapshot-restore-10gib-large-r0{i + 1}")
        common.write_run_record(raw, index, rec)
    return index


def test_chain_of_written_records_verifies(tmp_path: Path) -> None:
    index = _write_three(tmp_path)
    assert len(common.verify_index_chain(index, tmp_path / "raw")) == 3


def test_chain_detects_a_deleted_middle_entry(tmp_path: Path) -> None:
    index = _write_three(tmp_path)
    lines = index.read_text().splitlines()
    index.write_text("\n".join([lines[0], lines[2]]) + "\n")
    with pytest.raises(common.ChainError):
        common.verify_index_chain(index, tmp_path / "raw")


def test_chain_detects_a_substituted_record(tmp_path: Path) -> None:
    index = _write_three(tmp_path)
    victim = next((tmp_path / "raw").glob("*r02*.json"))
    data = json.loads(victim.read_text())
    data["estimated_cost_usd"] = 9.99
    victim.write_text(json.dumps(data))
    with pytest.raises(common.ChainError):
        common.verify_index_chain(index, tmp_path / "raw")


def test_chain_detects_a_missing_file(tmp_path: Path) -> None:
    index = _write_three(tmp_path)
    next((tmp_path / "raw").glob("*r01*.json")).unlink()
    with pytest.raises(common.ChainError):
        common.verify_index_chain(index, tmp_path / "raw")


def test_chain_detects_a_removed_first_entry(tmp_path: Path) -> None:
    index = _write_three(tmp_path)
    lines = index.read_text().splitlines()
    index.write_text("\n".join(lines[1:]) + "\n")
    with pytest.raises(common.ChainError):
        common.verify_index_chain(index, tmp_path / "raw")


def test_write_run_record_refuses_an_invalid_record(tmp_path: Path) -> None:
    bad = valid_record(checks=[])
    with pytest.raises(common.RecordError):
        common.write_run_record(tmp_path / "raw", tmp_path / "index.jsonl", bad)
    assert not (tmp_path / "index.jsonl").exists()


def test_write_run_record_refuses_to_overwrite(tmp_path: Path) -> None:
    rec = valid_record()
    common.write_run_record(tmp_path / "raw", tmp_path / "index.jsonl", rec)
    with pytest.raises(common.RecordError, match="exists"):
        common.write_run_record(tmp_path / "raw", tmp_path / "index.jsonl", copy.deepcopy(rec))


def test_index_entry_hash_covers_the_file(tmp_path: Path) -> None:
    index = _write_three(tmp_path)
    first = json.loads(index.read_text().splitlines()[0])
    body = (tmp_path / "raw" / first["file"]).read_bytes()
    assert first["sha256"] == hashlib.sha256(body).hexdigest()
    assert first["prev_entry_sha256"] is None


def test_index_sha256_is_the_file_digest(tmp_path: Path) -> None:
    index = _write_three(tmp_path)
    assert common.index_sha256(index) == hashlib.sha256(index.read_bytes()).hexdigest()


def test_environment_helper_marks_missing_values(monkeypatch) -> None:
    env = common.tool_versions(runner=lambda argv: "aws-cli/2.99.0 Python/3.12" if argv[0] == "aws" else "abc123\n")
    assert env["aws_cli_version"].startswith("aws-cli/2.99")
    assert env["script_git_sha"] == "abc123"
    assert env["boto3_version"]
def test_p8_allows_the_one_second_timestamp_resolution() -> None:
    """A sub-second interval can exceed the elapsed time computed from whole-second timestamps by under 1 s."""
    rec = valid_record(started_at="2026-11-20T01:00:12Z", ended_at="2026-11-20T01:00:13Z")
    rec["timings"] = {"operator_call_seconds": 1.307}
    common.validate_record(rec)
    rec["timings"] = {"operator_call_seconds": 2.5}
    with pytest.raises(common.RecordError):
        common.validate_record(rec)
