"""Clock offsets, per-source time differences and the Correlation_Window (design D-11, Requirement 14; P5, P6).

Sign rules (stated once, used everywhere):

* Clock offset of a source against a reference: ``source time - reference time``. A positive value means the
  source's clock reads later.
* Distance of a source's time to a Probe_Action's interval (sent to returned, on the client's clock): the
  source time minus the nearest end of the interval; ``0`` when the time falls inside the interval. Negative:
  the source stamped the operation earlier than it was sent. Positive: later than the response.
* Difference of a pair of sources: ``time in B - time in A`` for the same Probe_Action.

The window is ``max(|difference|) + resolution A + resolution B`` over the observed pairs. It is the largest
difference seen plus the resolutions, **not** an upper bound on every future difference: it is reported with
``n`` and the maximum, and a window from fewer than ``MIN_RELIABLE_N`` pairs is flagged.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from benchmarks.recovery.variance import group_stats

MIN_RELIABLE_N = 20  # design D-11: the pair that fixes a window gets a dedicated run of at least 20 operations


class CorrelationError(ValueError):
    """Times that cannot be compared (a negative round trip, an empty set, a negative resolution)."""


def _aware(*moments: datetime) -> None:
    if any(m.tzinfo is None for m in moments):
        raise CorrelationError("naive datetime: every time here is UTC and carries its zone")


def _delta(later: datetime, earlier: datetime) -> float:
    """``later - earlier`` in seconds, computed on the datetimes (exact to the microsecond; epoch floats are not)."""
    _aware(later, earlier)
    return (later - earlier).total_seconds()


@dataclass(frozen=True)
class ClockOffset:
    """A source's clock against the client's, from one round trip.

    Attributes:
        offset_seconds: ``source time - midpoint of the round trip``.
        uncertainty_seconds: ``round_trip / 2 + resolution`` (never below half the round trip).
    """

    offset_seconds: float
    uncertainty_seconds: float


def clock_offset(sent: datetime, returned: datetime, source_time: datetime, resolution_seconds: float) -> ClockOffset:
    """Offset of a source clock from one round trip ``[sent, returned]`` on the client's clock.

    The source read its clock somewhere inside the round trip, so the midpoint is the best single guess and the
    half-width plus the source's own resolution is the uncertainty.

    Raises:
        CorrelationError: If the round trip is negative or the resolution is negative.
    """
    round_trip = _delta(returned, sent)
    if round_trip < 0:
        raise CorrelationError("the response was stamped before the request")
    if resolution_seconds < 0:
        raise CorrelationError("a resolution cannot be negative")
    return ClockOffset(_delta(source_time, sent) - round_trip / 2.0, round_trip / 2.0 + resolution_seconds)


def distance_to_interval(source_time: datetime, sent: datetime, returned: datetime) -> float:
    """Signed distance (seconds) from ``source_time`` to ``[sent, returned]``; ``0`` inside the interval."""
    if _delta(returned, sent) < 0:
        raise CorrelationError("the response was stamped before the request")
    if source_time < sent:
        return _delta(source_time, sent)
    if source_time > returned:
        return _delta(source_time, returned)
    return 0.0


def summarise(values: Sequence[float]) -> dict[str, float]:
    """``n``, ``min``, ``median``, ``max`` of a non-empty set (the shape of a Variance_Baseline)."""
    if not values:
        raise CorrelationError("no observations")
    return group_stats(values)


def pair_differences(times_a: Sequence[datetime], times_b: Sequence[datetime]) -> list[float]:
    """``B - A`` in seconds for the same Probe_Actions, in order. The two sequences must be the same length."""
    if len(times_a) != len(times_b):
        raise CorrelationError("two sources must have observed the same operations")
    return [_delta(b, a) for a, b in zip(times_a, times_b, strict=True)]


def correlation_window(differences: Sequence[float], resolution_a_seconds: float, resolution_b_seconds: float) -> dict[str, Any]:
    """The window for a pair of sources and what it rests on.

    Returns:
        ``window_seconds``, ``max_abs_difference_seconds``, ``resolution_sum_seconds``, ``n``, ``is_upper_bound``
        (always ``False``) and ``enough_observations`` (``n >= MIN_RELIABLE_N``).

    Raises:
        CorrelationError: On no observations or a negative resolution.
    """
    if not differences:
        raise CorrelationError("no observations")
    if resolution_a_seconds < 0 or resolution_b_seconds < 0:
        raise CorrelationError("a resolution cannot be negative")
    largest = max(abs(d) for d in differences)
    resolutions = resolution_a_seconds + resolution_b_seconds
    return {
        "window_seconds": largest + resolutions,
        "max_abs_difference_seconds": largest,
        "resolution_sum_seconds": resolutions,
        "n": len(differences),
        "is_upper_bound": False,
        "enough_observations": len(differences) >= MIN_RELIABLE_N,
    }
