"""FSx state gate: a measurement is excluded if the file system changed under it (Requirement 3.6; task 2.12).

At the start and at the end of a measurement the file system's ``ThroughputCapacity``, ``StorageCapacity``,
``Lifecycle``, whether an administrative action is pending, and the ONTAP version are read. If any item differs between the two reads,
or the measurement's time range overlaps the weekly maintenance window, the measurement is left out of the aggregate and the record
says why (``excluded_reason``: the name of the item that differed, or ``maintenance-window``). Excluding is not deleting: the raw record
stays, and the aggregate counts it under ``excluded``.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

ITEMS = ("ThroughputCapacity", "StorageCapacity", "Lifecycle", "PendingAdministrativeAction", "OntapVersion")
# FSx's weekly maintenance start is "d:HH:MM" in UTC, d from 1 (Monday) to 7 (Sunday). The length of the window is not read from
# the API; 60 minutes is assumed (longer than the 30 minutes the service documents for other file systems), so that a doubtful overlap
# errs towards excluding. ``hypothesis``: confirm the length for this file system type before relying on a narrower value.
DEFAULT_WINDOW_MINUTES = 60
_WEEKLY = re.compile(r"^([1-7]):([01]\d|2[0-3]):([0-5]\d)$")
_ACTIVE_ACTIONS = frozenset({"PENDING", "IN_PROGRESS"})


class StateGateError(ValueError):
    """A state or window that cannot be read."""


def read_state(file_system: Mapping[str, Any], ontap_version: str) -> dict[str, Any]:
    """The compared items from one ``describe-file-systems`` entry and the ONTAP version read from the cluster.

    ``PendingAdministrativeAction`` is ``True`` if any administrative action of the file system is ``PENDING`` or ``IN_PROGRESS``.
    """
    ontap = file_system.get("OntapConfiguration") or {}
    try:
        state = {
            "ThroughputCapacity": ontap["ThroughputCapacity"],
            "StorageCapacity": file_system["StorageCapacity"],
            "Lifecycle": file_system["Lifecycle"],
        }
    except KeyError as exc:
        raise StateGateError(f"describe-file-systems carries no {exc.args[0]}") from exc
    state["PendingAdministrativeAction"] = any(a.get("Status") in _ACTIVE_ACTIONS for a in file_system.get("AdministrativeActions") or [])
    state["OntapVersion"] = ontap_version
    return state


def differing_items(start: Mapping[str, Any], end: Mapping[str, Any]) -> list[str]:
    """Names of the items whose value differs between the two reads (a missing item counts as different)."""
    return [name for name in ITEMS if start.get(name) != end.get(name) or name not in start or name not in end]


def maintenance_overlaps(started: datetime, ended: datetime, weekly_start: str, window_minutes: int = DEFAULT_WINDOW_MINUTES) -> bool:
    """Whether ``[started, ended]`` (UTC) touches the weekly window that begins at ``weekly_start`` (``d:HH:MM``).

    Raises:
        StateGateError: On a malformed ``weekly_start``, a naive datetime or an end before the start.
    """
    m = _WEEKLY.match(weekly_start or "")
    if not m:
        raise StateGateError("the weekly maintenance start is d:HH:MM with d from 1 to 7")
    if started.tzinfo is None or ended.tzinfo is None:
        raise StateGateError("times are UTC and carry their zone")
    if ended < started:
        raise StateGateError("the measurement ended before it started")
    weekday, hour, minute = int(m.group(1)), int(m.group(2)), int(m.group(3))
    started, ended = started.astimezone(UTC), ended.astimezone(UTC)
    # Walk the windows that could touch the range: the week of the start, the week before and the week after.
    first_monday = (started - timedelta(days=started.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
    for week in (-1, 0, 1):
        begin = first_monday + timedelta(weeks=week, days=weekday - 1, hours=hour, minutes=minute)
        if begin <= ended and started <= begin + timedelta(minutes=window_minutes):
            return True
    return False


def evaluate(
    start_state: Mapping[str, Any],
    end_state: Mapping[str, Any],
    started: datetime,
    ended: datetime,
    weekly_maintenance_start: str,
    *,
    window_minutes: int = DEFAULT_WINDOW_MINUTES,
) -> dict[str, Any]:
    """``{"excluded": bool, "excluded_reason": str | None}`` for one measurement."""
    differing = differing_items(start_state, end_state)
    if differing:
        return {"excluded": True, "excluded_reason": "file system changed during the measurement: " + ", ".join(differing)}
    if maintenance_overlaps(started, ended, weekly_maintenance_start, window_minutes):
        return {"excluded": True, "excluded_reason": "maintenance-window"}
    return {"excluded": False, "excluded_reason": None}


def apply_to_record(record: Mapping[str, Any], verdict: Mapping[str, Any]) -> dict[str, Any]:
    """A copy of the record with ``excluded_reason`` set when the verdict excludes it (a non-excluded record is returned unchanged)."""
    out = copy.deepcopy(dict(record))
    if verdict["excluded"]:
        out["excluded_reason"] = verdict["excluded_reason"]
    return out
