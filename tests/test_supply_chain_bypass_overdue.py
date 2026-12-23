"""Tests for the overdue check of the monthly bypass report (``bypass_check.report_problems``)."""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from supply_chain import bypass_check as bc

CHECKED = datetime(2026, 12, 1, 0, 30, tzinfo=UTC)
DUE = CHECKED + timedelta(days=bc.NEXT_CHECK_DAYS)


def _stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _report(**changes: object) -> dict[str, object]:
    report: dict[str, object] = {
        "checked_at": _stamp(CHECKED),
        "next_check_due": _stamp(DUE),
        "healthy": True,
        "state": "ok",
    }
    report.update(changes)
    return report


def test_on_time_healthy_report_has_no_problem() -> None:
    assert bc.report_problems(_report(), CHECKED + timedelta(days=1)) == []


def test_pending_is_not_a_problem() -> None:
    assert bc.report_problems(_report(state="pending"), CHECKED + timedelta(days=1)) == []


def test_due_boundary() -> None:
    assert bc.report_problems(_report(), DUE - timedelta(seconds=1)) == []
    assert bc.report_problems(_report(), DUE) == []  # exactly due is still on time
    assert bc.report_problems(_report(), DUE + timedelta(seconds=1)) == ["next_check_due has passed"]


def test_failed_state_is_a_problem() -> None:
    problems = bc.report_problems(_report(state="failed", healthy=True), CHECKED)
    assert problems == ["the last check state is failed"]


def test_unhealthy_is_a_problem() -> None:
    assert bc.report_problems(_report(healthy=False), CHECKED) == ["the last check is not healthy"]


def test_error_state_is_a_problem() -> None:
    assert bc.report_problems(_report(state="error", healthy=False), CHECKED)


def test_missing_healthy_is_a_problem() -> None:
    report = _report()
    del report["healthy"]
    assert bc.report_problems(report, CHECKED)


def test_future_checked_at_is_not_flagged() -> None:
    now = CHECKED - timedelta(days=3)
    assert bc.report_problems(_report(), now) == []


def test_old_checked_at_is_caught_when_next_check_due_is_broken() -> None:
    old = _report(next_check_due="not a time")
    assert bc.report_problems(old, CHECKED + timedelta(days=40)) == ["next_check_due is missing or not a UTC time"]
    problems = bc.report_problems(old, CHECKED + timedelta(days=40, seconds=1))
    assert "checked_at is older than 40 days" in problems


def test_old_checked_at_is_caught_when_next_check_due_is_far_in_the_future() -> None:
    far = _report(next_check_due=_stamp(CHECKED + timedelta(days=3650)))
    assert bc.report_problems(far, CHECKED + timedelta(days=40)) == []
    assert bc.report_problems(far, CHECKED + timedelta(days=41)) == ["checked_at is older than 40 days"]


@pytest.mark.parametrize("bad", [None, 5, "", "2026-12-01", "2026-12-01T00:30:00+09:00"])
def test_broken_timestamps_are_problems(bad: object) -> None:
    assert bc.report_problems(_report(next_check_due=bad), CHECKED)
    assert bc.report_problems(_report(checked_at=bad), CHECKED)


@pytest.mark.parametrize("not_a_report", [None, [], "x", 3])
def test_non_object_report_is_a_problem(not_a_report: object) -> None:
    assert bc.report_problems(not_a_report, CHECKED) == ["report is not a JSON object"]


def test_naive_now_is_rejected() -> None:
    with pytest.raises(ValueError):
        bc.report_problems(_report(), datetime(2026, 12, 2))


@given(
    offset=st.integers(min_value=-60 * 86400, max_value=120 * 86400),
    shift=st.integers(min_value=-5 * 365 * 86400, max_value=5 * 365 * 86400),
)
def test_verdict_is_unchanged_when_everything_shifts_in_time(offset: int, shift: int) -> None:
    delta = timedelta(seconds=shift)
    now = CHECKED + timedelta(seconds=offset)
    shifted = _report(checked_at=_stamp(CHECKED + delta), next_check_due=_stamp(DUE + delta))
    assert bool(bc.report_problems(_report(), now)) == bool(bc.report_problems(shifted, now + delta))


@given(offset=st.integers(min_value=-60 * 86400, max_value=120 * 86400))
def test_problem_iff_late_by_either_rule(offset: int) -> None:
    now = CHECKED + timedelta(seconds=offset)
    expected = offset > bc.NEXT_CHECK_DAYS * 86400 or offset > bc.MAX_REPORT_AGE_DAYS * 86400
    assert bool(bc.report_problems(_report(), now)) == expected


def test_overdue_check_exit_codes(tmp_path: Path) -> None:
    path = tmp_path / "bypass-report.json"
    now = CHECKED + timedelta(days=1)
    assert bc.overdue_check(path, now) == 1  # missing
    path.write_text("{not json", encoding="utf-8")
    assert bc.overdue_check(path, now) == 1  # unreadable
    path.write_bytes(b"\xff\xfe")
    assert bc.overdue_check(path, now) == 1  # not UTF-8
    path.write_text(json.dumps(_report()), encoding="utf-8")
    assert bc.overdue_check(path, now) == 0
    assert bc.overdue_check(path, DUE + timedelta(seconds=1)) == 1  # past due
    path.write_text(json.dumps(_report(state="failed", healthy=False)), encoding="utf-8")
    assert bc.overdue_check(path, now) == 1


def test_main_overdue_option_needs_no_allowlist(tmp_path: Path) -> None:
    path = tmp_path / "bypass-report.json"
    path.write_text(json.dumps(_report()), encoding="utf-8")
    assert bc.main(["--overdue-check", str(path)], now=CHECKED + timedelta(days=1)) == 0
    assert bc.main(["--overdue-check", str(path)], now=DUE + timedelta(days=1)) == 1
    with pytest.raises(SystemExit):
        bc.main([], now=CHECKED)
