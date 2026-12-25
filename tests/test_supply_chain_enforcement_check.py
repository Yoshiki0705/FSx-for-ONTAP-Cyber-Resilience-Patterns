"""Tests for the daily ruleset ``enforcement`` check (``bypass_check --enforcement-check``).

The ``gh`` output is replaced by a fake runner. The list response carries ``enforcement``; the
fixtures pin that shape, so the check needs no per-ID GET.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from supply_chain import bypass_check as bc

REPO = "example-owner/example-repo"
NOW = datetime(2026, 12, 25, 0, 30, tzinfo=UTC)
LIST_PATH = f"repos/{REPO}/rulesets"


def _listing(*enforcements: object, missing: bool = False) -> dict[str, tuple[int, str, str]]:
    items: list[dict[str, object]] = []
    for index, value in enumerate(enforcements):
        item: dict[str, object] = {"id": index + 1, "name": f"rs-{index + 1}", "target": "branch"}
        if not missing:
            item["enforcement"] = value
        items.append(item)
    return {LIST_PATH: (0, json.dumps(items), "")}


def _runner(table: dict[str, tuple[int, str, str]], seen: list[Sequence[str]] | None = None):
    def run(args: Sequence[str]) -> tuple[int, str, str]:
        if seen is not None:
            seen.append(args)
        return table.get(args[0], (1, "", "unexpected path " + args[0]))

    return run


def _state(table: dict[str, tuple[int, str, str]]) -> dict[str, object]:
    return bc.check_repository_enforcement(REPO, _runner(table))


def test_all_active_is_healthy() -> None:
    result = _state(_listing("active", "active"))
    assert result["state"] == bc.HEALTHY
    assert result["enforcement_findings"] == []


def test_disabled_fails() -> None:
    result = _state(_listing("active", "disabled"))
    assert result["state"] == bc.FAILED
    assert result["enforcement_findings"] == [{"ruleset_name": "rs-2", "enforcement": "disabled"}]


def test_evaluate_fails() -> None:
    assert _state(_listing("evaluate"))["state"] == bc.FAILED


def test_missing_enforcement_is_error() -> None:
    assert _state(_listing("active", missing=True))["state"] == bc.ERROR


@pytest.mark.parametrize("value", ["deleted", "", "ACTIVE", None, True, 1])
def test_unknown_enforcement_is_error(value: object) -> None:
    result = _state(_listing(value))
    assert result["state"] == bc.ERROR
    assert "enforcement" in str(result["reason"])


def test_403_is_error() -> None:
    result = _state({LIST_PATH: (1, "", "gh: Resource not accessible (HTTP 403)")})
    assert result["state"] == bc.ERROR


def test_not_json_or_not_a_list_is_error() -> None:
    assert _state({LIST_PATH: (0, "<html>", "")})["state"] == bc.ERROR
    assert _state({LIST_PATH: (0, "{}", "")})["state"] == bc.ERROR
    assert _state({LIST_PATH: (0, "[1]", "")})["state"] == bc.ERROR


def test_no_rulesets_is_not_applicable() -> None:
    report = bc.run_enforcement_check([REPO], _runner({LIST_PATH: (0, "[]", "")}), NOW)
    assert report["repositories"][0]["state"] == bc.NOT_APPLICABLE  # type: ignore[index]
    assert report["healthy"] is True


def test_disabled_fails_the_report_even_though_the_bypass_check_sees_nothing() -> None:
    """A disabled ruleset with empty bypass_actors passes the bypass_actors comparison; this check catches it."""
    detail = {"id": 1, "name": "rs-1", "bypass_actors": [], "enforcement": "disabled"}
    table = {**_listing("disabled"), f"{LIST_PATH}/1": (0, json.dumps(detail), "")}
    bypass_only = bc.check_repository(REPO, [], _runner(table))
    assert bypass_only["findings"] == []  # no bypass finding
    report = bc.run_enforcement_check([REPO], _runner(table), NOW)
    assert report["healthy"] is False
    assert report["state"] == "failed"
    assert report["enforcement_not_active_count"] == 1


def test_error_makes_the_report_unhealthy() -> None:
    report = bc.run_enforcement_check([REPO], _runner({}), NOW)
    assert report["healthy"] is False
    assert report["counts"]["error"] == 1  # type: ignore[index]


def test_report_shape_and_dates() -> None:
    report = bc.run_enforcement_check([], _runner({}), NOW)
    assert report["checked_at"] == "2026-12-25T00:30:00Z"
    assert report["next_check_due"] == "2026-12-26T12:30:00Z"  # 36 hours
    assert {"checked_at", "next_check_due", "healthy", "state", "counts", "repositories"} <= set(report)


def test_only_get_list_paths_are_requested() -> None:
    seen: list[Sequence[str]] = []
    bc.run_enforcement_check([REPO], _runner(_listing("active"), seen), NOW)
    assert seen == [[LIST_PATH]]  # one GET, no flags such as -X or --method, no per-ID call


def test_overdue_boundary_for_the_daily_report() -> None:
    report = bc.run_enforcement_check([REPO], _runner(_listing("active")), NOW)
    due = NOW + timedelta(hours=bc.ENFORCEMENT_CHECK_HOURS)
    days = bc.ENFORCEMENT_MAX_REPORT_AGE_DAYS
    assert bc.report_problems(report, due, days) == []
    assert bc.report_problems(report, due + timedelta(seconds=1), days) == ["next_check_due has passed"]
    assert bc.report_problems(report, NOW + timedelta(days=1), days) == []


def test_failed_daily_report_is_a_problem_when_read_back() -> None:
    report = bc.run_enforcement_check([REPO], _runner(_listing("disabled")), NOW)
    assert "the last check state is failed" in bc.report_problems(report, NOW, bc.ENFORCEMENT_MAX_REPORT_AGE_DAYS)


def test_main_enforcement_check_writes_report_and_exit_code(tmp_path: Path) -> None:
    report_file = tmp_path / "enforcement-report.json"

    def run(args: Sequence[str]) -> tuple[int, str, str]:
        assert args[0].endswith("/rulesets")
        return 0, json.dumps([{"id": 1, "name": "rs", "enforcement": "disabled"}]), ""

    code = bc.main(["--enforcement-check", "--report-file", str(report_file)], now=NOW, runner=run)
    data = json.loads(report_file.read_text())
    assert code == 1  # no allowlist was needed
    assert data["check"] == "enforcement"
    assert data["healthy"] is False
    assert len(data["repositories"]) >= 1


def test_main_enforcement_check_exits_zero_when_all_active(tmp_path: Path) -> None:
    def run(args: Sequence[str]) -> tuple[int, str, str]:
        return 0, json.dumps([{"id": 1, "name": "rs", "enforcement": "active"}]), ""

    assert bc.main(["--enforcement-check", "--report-file", str(tmp_path / "r.json")], now=NOW, runner=run) == 0


def test_main_enforcement_overdue_check(tmp_path: Path) -> None:
    path = tmp_path / "enforcement-report.json"
    path.write_text(json.dumps(bc.run_enforcement_check([REPO], _runner(_listing("active")), NOW)))
    assert bc.main(["--enforcement-overdue-check", str(path)], now=NOW + timedelta(hours=24)) == 0
    assert bc.main(["--enforcement-overdue-check", str(path)], now=NOW + timedelta(hours=37)) == 1
    assert bc.main(["--enforcement-overdue-check", str(tmp_path / "missing.json")], now=NOW) == 1


@given(value=st.text().filter(lambda v: v != "active"))
def test_only_active_is_ever_healthy(value: str) -> None:
    report = bc.run_enforcement_check([REPO], _runner(_listing(value)), NOW)
    assert report["healthy"] is False
