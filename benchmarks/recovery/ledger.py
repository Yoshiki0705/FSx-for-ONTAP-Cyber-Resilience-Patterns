"""Shared cost ledger and session lock for the second and third pillars (Requirement 3.2, 5.1, 27.3; P8).

``guards.CostLedger`` keeps a running total in memory, so two measurement scripts (or two
sessions) cannot see each other's spending. Both pillars share one US$50 ceiling, so the total lives in
an append-only file, ``<P5_PRIVATE_DIR>/measurements/cost-ledger.jsonl``:

    {"measurement_id": "p6-fm1-20261120", "estimated_usd": 0.7, "formula": "...", "recorded_at": "..."}

* A reservation reads the whole file, checks the per-run and cumulative ceilings, and appends one line,
  all under an exclusive ``flock`` on a sibling lock file. The line is written with one ``os.write`` on an
  ``O_APPEND`` descriptor and fsynced, so a crash leaves a whole line or none.
* The total never decreases: there is no API that removes or edits a row. A correction is a new row
  (a negative row is refused; to retire an over-estimate, record the actual cost as a new measurement
  entry and note the over-estimate in ``decisions.md``).
* A line that does not parse is an error, not something to skip: a ledger that is silently short lets the
  ceiling be passed.

``session.lock`` keeps two measurements from running on the same file system at once. It is taken with
``O_EXCL`` and records who holds it. It is never taken over automatically: a stale lock (the holder's
process is gone) is reported to the maintainer, who removes it.
"""

from __future__ import annotations

import fcntl
import json
import logging
import os
import socket
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from benchmarks.recovery import guards
from benchmarks.recovery.common import iso_utc

logger = logging.getLogger(__name__)

LEDGER_NAME = "cost-ledger.jsonl"
LOCK_NAME = "session.lock"


class LedgerError(guards.GuardError):
    """The ledger cannot be read as written (a broken line, a negative amount)."""


class LockHeld(guards.GuardError):  # noqa: N818 - a refusal: another measurement holds the lock
    """Another measurement holds ``session.lock``; this one does not start."""


def measurements_dir(private_dir: Path) -> Path:
    """The directory both pillars use for the ledger and the lock."""
    return Path(private_dir) / "measurements"


# ---------------------------------------------------------------------------
# Ledger
# ---------------------------------------------------------------------------


class SharedCostLedger(guards.CostLedger):
    """A :class:`~benchmarks.recovery.guards.CostLedger` whose total is read from, and recorded in, a file.

    Args:
        path: ``cost-ledger.jsonl`` (created on the first reservation).
        per_run_limit: Ceiling for one measurement's estimate.
        total_limit: Ceiling for the sum of every row.
        now: Clock (replaced in tests).
    """

    def __init__(
        self,
        path: Path,
        per_run_limit: float = guards.PER_RUN_COST_LIMIT_USD,
        total_limit: float = guards.TOTAL_COST_LIMIT_USD,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        super().__init__(per_run_limit, total_limit)
        self.path = Path(path)
        self._now = now or (lambda: datetime.now(UTC))
        self.spent = self.total()

    # -- reading ----------------------------------------------------------------------------

    def rows(self) -> list[dict[str, Any]]:
        """Every row, in order.

        Raises:
            LedgerError: On a line that is not a JSON object with a measurement id and a non-negative amount.
        """
        if not self.path.exists():
            return []
        out: list[dict[str, Any]] = []
        for number, line in enumerate(self.path.read_bytes().splitlines(), start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                amount = row["estimated_usd"]
                ok = isinstance(row["measurement_id"], str) and isinstance(amount, (int, float)) and not isinstance(amount, bool)
            except (ValueError, KeyError, TypeError) as exc:
                raise LedgerError(f"{self.path.name} line {number} cannot be read ({type(exc).__name__})") from exc
            if not ok or amount < 0:
                raise LedgerError(f"{self.path.name} line {number} is not a measurement id and a non-negative amount")
            out.append(row)
        return out

    def total(self) -> float:
        """Sum of every row (the cumulative estimate)."""
        return float(sum(float(r["estimated_usd"]) for r in self.rows()))

    # -- writing ----------------------------------------------------------------------------

    @contextmanager
    def _exclusive(self) -> Iterator[None]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path.with_name(self.path.name + ".flock"), "ab") as lock_fh:
            fcntl.flock(lock_fh, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_fh, fcntl.LOCK_UN)

    def reserve(self, amount_usd: float, measurement_id: str | None = None, formula: str = "") -> None:  # type: ignore[override]
        """Check both ceilings against the file's total and, if they hold, append one row.

        A refusal writes nothing. ``measurement_id`` is required here (the in-memory parent does not need
        one), because a row without an owner cannot be reconciled later.

        Raises:
            GuardError: If the amount is negative, above the per-run ceiling, or would pass the total ceiling.
        """
        if not measurement_id:
            raise guards.GuardError("a ledger row needs the measurement id it belongs to")
        if amount_usd < 0:
            raise guards.GuardError("a cost estimate cannot be negative")
        with self._exclusive():
            self.spent = self.total()
            if amount_usd > self.per_run_limit:
                raise guards.GuardError(f"per-run estimate US${amount_usd:g} is above US${self.per_run_limit:g}; confirm with the maintainer")
            if self.spent + amount_usd > self.total_limit:
                raise guards.GuardError(
                    f"cumulative estimate US${self.spent + amount_usd:g} would pass US${self.total_limit:g}; confirm with the maintainer"
                )
            self._append({"measurement_id": measurement_id, "estimated_usd": float(amount_usd), "formula": formula, "recorded_at": iso_utc(self._now())})
            self.spent += amount_usd

    def _append(self, row: Mapping[str, Any]) -> None:
        data = (json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            written = os.write(fd, data)
            if written != len(data):  # a short write would leave half a line; fail loudly rather than continue
                raise LedgerError("short write to the cost ledger")
            os.fsync(fd)
        finally:
            os.close(fd)


def seed_if_missing(path: Path, rows: list[Mapping[str, Any]], *, now: Callable[[], datetime] | None = None) -> bool:
    """Write the initial rows only when the ledger does not exist yet (the maintainer confirms them by hand).

    Returns:
        ``True`` if the file was created, ``False`` if it already existed (nothing is changed).
    """
    path = Path(path)
    if path.exists():
        return False
    ledger = SharedCostLedger(path, per_run_limit=float("inf"), now=now)
    for row in rows:
        ledger.reserve(float(row["estimated_usd"]), str(row["measurement_id"]), str(row.get("formula", "")))
    return True


# ---------------------------------------------------------------------------
# Session lock
# ---------------------------------------------------------------------------


class SessionLock:
    """``session.lock``: one measurement at a time on the Verification_FS.

    Args:
        path: Lock file (``<P5_PRIVATE_DIR>/measurements/session.lock``).
        now: Clock.
    """

    def __init__(self, path: Path, now: Callable[[], datetime] | None = None) -> None:
        self.path = Path(path)
        self._now = now or (lambda: datetime.now(UTC))

    def holder(self) -> dict[str, Any] | None:
        """Who holds the lock, or ``None``. An unreadable lock file is reported as a holder of unknown identity."""
        if not self.path.exists():
            return None
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {"measurement_id": "unknown"}
        except (OSError, ValueError):
            return {"measurement_id": "unknown"}

    def acquire(self, measurement_id: str) -> None:
        """Take the lock, or refuse.

        Raises:
            LockHeld: If the lock file exists, whoever wrote it. The message names the holder; a stale lock is
                for the maintainer to remove.
        """
        self.path.parent.mkdir(parents=True, exist_ok=True)
        body = json.dumps(
            {"measurement_id": measurement_id, "started_at": iso_utc(self._now()), "pid": os.getpid(), "host": socket.gethostname()},
            sort_keys=True,
        ).encode("utf-8")
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            held = self.holder() or {}
            raise LockHeld(
                f"session.lock is held by {held.get('measurement_id', 'unknown')} since {held.get('started_at', 'unknown')}; "
                "not started (a stale lock is removed by the maintainer, never taken over)"
            ) from None
        try:
            os.write(fd, body)
            os.fsync(fd)
        finally:
            os.close(fd)

    def release(self, measurement_id: str) -> None:
        """Release the lock this measurement holds.

        Raises:
            LockHeld: If someone else holds it (nothing is removed).
        """
        held = self.holder()
        if held is None:
            return
        if held.get("measurement_id") != measurement_id:
            raise LockHeld(f"session.lock belongs to {held.get('measurement_id')}, not {measurement_id}; left in place")
        self.path.unlink()

    def holder_process_alive(self) -> bool | None:
        """Whether the holder's process exists on this host; ``None`` when the holder is on another host or unknown."""
        held = self.holder()
        if not held or held.get("host") != socket.gethostname() or not isinstance(held.get("pid"), int):
            return None
        try:
            os.kill(held["pid"], 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True
