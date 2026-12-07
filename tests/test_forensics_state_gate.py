"""FSx state gate (Requirement 3.6; task 2.12)."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from benchmarks.forensics import state_gate as sg
from benchmarks.forensics import summarize as fsum
from benchmarks.recovery import common
from tests.forensics_helpers import fm1_record

FS = {
    "StorageCapacity": 1024,
    "Lifecycle": "AVAILABLE",
    "OntapConfiguration": {"ThroughputCapacity": 128, "WeeklyMaintenanceStartTime": "4:16:00"},
    "AdministrativeActions": [{"AdministrativeActionType": "FILE_SYSTEM_UPDATE", "Status": "COMPLETED"}],
}
# 2026-11-19 is a Thursday (weekday 4): 16:00 UTC is the maintenance start the Verification_FS reports.
START = datetime(2026, 11, 19, 1, 0, tzinfo=UTC)
END = START + timedelta(minutes=30)
WEEKLY = "4:16:00"


def _state(**over):
    state = sg.read_state(FS, "9.18.1P6")
    state.update(over)
    return state


def test_an_unchanged_file_system_is_not_excluded() -> None:
    verdict = sg.evaluate(_state(), _state(), START, END, "4:16:00")
    assert verdict == {"excluded": False, "excluded_reason": None}  # the control


@pytest.mark.parametrize(
    ("item", "end_value"),
    [("ThroughputCapacity", 256), ("StorageCapacity", 1100), ("Lifecycle", "UPDATING"), ("PendingAdministrativeAction", True), ("OntapVersion", "9.18.1P7")],
)
def test_a_change_of_any_compared_item_excludes_and_names_it(item: str, end_value) -> None:
    verdict = sg.evaluate(_state(), _state(**{item: end_value}), START, END, WEEKLY)
    assert verdict["excluded"] is True
    assert item in verdict["excluded_reason"]
    assert sg.differing_items(_state(), _state(**{item: end_value})) == [item]


def test_two_changed_items_are_both_named() -> None:
    verdict = sg.evaluate(_state(), _state(ThroughputCapacity=256, StorageCapacity=2048), START, END, WEEKLY)
    assert "ThroughputCapacity" in verdict["excluded_reason"] and "StorageCapacity" in verdict["excluded_reason"]


def test_a_missing_item_counts_as_a_difference() -> None:
    end = _state()
    del end["Lifecycle"]
    assert sg.differing_items(_state(), end) == ["Lifecycle"]


def test_a_pending_action_is_read_from_the_administrative_actions() -> None:
    busy = {**FS, "AdministrativeActions": [{"Status": "COMPLETED"}, {"Status": "IN_PROGRESS"}]}
    assert sg.read_state(busy, "9.18.1P6")["PendingAdministrativeAction"] is True
    assert sg.read_state(FS, "9.18.1P6")["PendingAdministrativeAction"] is False
    with pytest.raises(sg.StateGateError):
        sg.read_state({"Lifecycle": "AVAILABLE"}, "9.18.1P6")


@pytest.mark.parametrize(
    ("start", "end", "expected"),
    [
        (datetime(2026, 11, 19, 15, 30, tzinfo=UTC), datetime(2026, 11, 19, 16, 10, tzinfo=UTC), True),   # ends inside the window
        (datetime(2026, 11, 19, 16, 30, tzinfo=UTC), datetime(2026, 11, 19, 17, 0, tzinfo=UTC), True),    # starts inside the window
        (datetime(2026, 11, 19, 15, 0, tzinfo=UTC), datetime(2026, 11, 19, 18, 0, tzinfo=UTC), True),     # spans the whole window
        (datetime(2026, 11, 19, 12, 0, tzinfo=UTC), datetime(2026, 11, 19, 13, 0, tzinfo=UTC), False),
        (datetime(2026, 11, 19, 17, 30, tzinfo=UTC), datetime(2026, 11, 19, 18, 0, tzinfo=UTC), False),   # after the (assumed 60 minute) window
        (datetime(2026, 11, 26, 15, 59, tzinfo=UTC), datetime(2026, 11, 26, 16, 0, tzinfo=UTC), True),    # next week's window, touching its start
        (datetime(2026, 11, 22, 23, 0, tzinfo=UTC), datetime(2026, 11, 23, 1, 0, tzinfo=UTC), False),     # across a week boundary, away from the window
    ],
)
def test_overlap_with_the_weekly_window(start: datetime, end: datetime, expected: bool) -> None:
    assert sg.maintenance_overlaps(start, end, WEEKLY) is expected


def test_the_window_that_starts_the_week_is_found_from_the_previous_week() -> None:
    assert sg.maintenance_overlaps(datetime(2026, 11, 22, 23, 30, tzinfo=UTC), datetime(2026, 11, 23, 0, 10, tzinfo=UTC), "1:00:00") is True  # Sunday night into Monday 00:00


def test_an_overlap_with_the_window_excludes_with_that_reason() -> None:
    verdict = sg.evaluate(_state(), _state(), datetime(2026, 11, 19, 15, 50, tzinfo=UTC), datetime(2026, 11, 19, 16, 20, tzinfo=UTC), WEEKLY)
    assert verdict == {"excluded": True, "excluded_reason": "maintenance-window"}


def test_malformed_input_is_an_error() -> None:
    for bad in ("", "8:00:00", "4:24:00", "4:16:60", "Thursday"):
        with pytest.raises(sg.StateGateError):
            sg.maintenance_overlaps(START, END, bad)
    with pytest.raises(sg.StateGateError):
        sg.maintenance_overlaps(START.replace(tzinfo=None), END, WEEKLY)
    with pytest.raises(sg.StateGateError):
        sg.maintenance_overlaps(END, START, WEEKLY)


def test_an_excluded_record_validates_and_leaves_the_aggregate_count() -> None:
    verdict = sg.evaluate(_state(), _state(ThroughputCapacity=256), START, END, WEEKLY)
    marked = sg.apply_to_record(fm1_record(), verdict)
    common.validate_record(marked)
    assert "ThroughputCapacity" in marked["excluded_reason"]
    assert "excluded_reason" not in sg.apply_to_record(fm1_record(), {"excluded": False, "excluded_reason": None})
    groups = {r["variance"]["group"] for r in [marked]}
    assert fsum.build_aggregate([marked], "x")["groups"][groups.pop()]["excluded"] == 1
    assert not fsum.counts_as_ok(marked)
