"""The gate aggregate: groups from the gate's own record shapes, ok only with the checks, and no identifier in the output."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from benchmarks.recovery import extra_summarize as gs
from benchmarks.recovery import sanitize


def _job(a: str, b: str, state: str = "COMPLETED") -> dict:
    return {"CreationDate": a, "CompletionDate": b, "State": state, "BackupVaultArn": "arn:aws:backup:ap-northeast-1:123456789012:backup-vault:v"}


def _write(raw: Path, name: str, body: dict) -> None:
    (raw / name).write_text(json.dumps(body), encoding="utf-8")


def _lag(full_ok: bool | None, result: str = "ok", seconds: float = 1280.0) -> dict:
    full = None if full_ok is None else {"ok": full_ok, "mismatches": 0 if full_ok else 2, "extra": 0}
    return {"schema": "p5-gate-lag-restore/1", "result": result, "restore": {"job_seconds": seconds, "operator_seconds": seconds + 5},
            "check": {"structure": {"ok": True}, "full_check": full, "full_check_applicable": full_ok is not None}}  # fmt: skip


def test_groups_from_the_gate_records(tmp_path: Path) -> None:
    for k in range(1, 5):
        _write(tmp_path, f"s10-r{k}.json", {"backup": {"job": _job("2026-11-21T23:21:00+00:00", "2026-11-21T23:29:00+00:00")},
                                             "copy": {"job": _job("2026-11-21T23:30:00+00:00", "2026-11-21T23:44:00+00:00")}})  # fmt: skip
        _write(tmp_path, f"lag-restore-s10-r{k}.json", _lag(True if k == 4 else None, seconds=1280.0 + k))
    agg = gs.build(tmp_path)
    b = agg["groups"]["gate-backup-s10"]
    assert (b["n_ok"], b["median"], b["metrics"]["copy_job_seconds"]["median"], b["evidence_tier"]) == (4, 480.0, 840.0, "verified")
    lag = agg["groups"]["gate-lag-restore-s10"]
    assert (lag["n_ok"], lag["n_full_check"], lag["median"]) == (4, 1, 1282.5)
    assert sanitize.scan_public(agg) == []


def test_a_restore_whose_full_check_failed_is_not_ok(tmp_path: Path) -> None:
    for k in range(1, 4):
        _write(tmp_path, f"lag-restore-s01-r{k}.json", _lag(None))
    _write(tmp_path, "lag-restore-s01-r4.json", _lag(False))
    lag = gs.build(tmp_path)["groups"]["gate-lag-restore-s01"]
    assert (lag["n_attempted"], lag["n_ok"], lag["evidence_tier"]) == (4, 3, "hypothesis")


def test_write_refuses_an_identifier(tmp_path: Path) -> None:
    out = tmp_path / "phase5-gate.json"
    with pytest.raises(ValueError):
        sanitize.write_public(out, {"groups": {"g": {"tier_note": "fs-0123456789abcdef0"}}})
    assert not out.exists()


def test_readable_group_needs_the_full_check(tmp_path: Path) -> None:
    for k, full_ok in enumerate([True, True, True, False], start=1):
        _write(tmp_path, f"m2-readable-1gib-large-file-r{k:02d}.json", {
            "schema": "p5-m2-readable/1", "result": "ok", "data_gib": 1, "profile": "large-file",
            "full_check": {"ok": full_ok, "mismatches": 0 if full_ok else 1, "extra": 0},
            "seconds": {"request_to_first_read": 290.0 + k, "created_seen_to_first_read": -10.0 - k, "full_check_seconds": 1.1}})  # fmt: skip
    g = gs.build_readable(tmp_path)["groups"]["m2-readable-1gib-large-file"]
    assert (g["n_attempted"], g["n_ok"], g["median"], g["evidence_tier"]) == (4, 3, 292.0, "hypothesis")
    assert g["metrics"]["created_seen_to_first_read_seconds"]["median"] == -12.0 and "full_check_seconds" in g["metrics"]
