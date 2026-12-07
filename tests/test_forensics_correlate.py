"""Clock offset, distance to an interval and the Correlation_Window (Requirement 14.3 to 14.7; P5, P6)."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import given
from hypothesis import strategies as st

from benchmarks.forensics import correlate as c

T0 = datetime(2026, 11, 20, 1, 0, 0, tzinfo=UTC)
SECONDS = st.floats(min_value=-30, max_value=30, allow_nan=False, allow_infinity=False)
RES = st.floats(min_value=0, max_value=2, allow_nan=False)


def _at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


# --- P5 ------------------------------------------------------------------------------------------


@given(diffs=st.lists(SECONDS, min_size=1, max_size=40), ra=RES, rb=RES)
def test_p5_window_is_at_least_the_resolutions_and_the_largest_difference(diffs, ra, rb) -> None:
    w = c.correlation_window(diffs, ra, rb)
    assert w["window_seconds"] >= ra + rb - 1e-12
    assert w["window_seconds"] >= max(abs(d) for d in diffs) - 1e-12
    assert w["window_seconds"] == pytest.approx(max(abs(d) for d in diffs) + ra + rb)
    assert w["n"] == len(diffs) and w["is_upper_bound"] is False


@given(diffs=st.lists(SECONDS, min_size=1, max_size=40), ra=RES, rb=RES)
def test_p5_swapping_the_sources_changes_only_the_sign(diffs, ra, rb) -> None:
    forward = c.correlation_window(diffs, ra, rb)
    swapped = c.correlation_window([-d for d in diffs], rb, ra)
    assert forward["window_seconds"] == pytest.approx(swapped["window_seconds"])


def test_the_window_flags_a_small_n_and_names_itself_not_an_upper_bound() -> None:
    assert c.correlation_window([1.0, -2.0, 0.5, 1.5], 1.0, 1.0)["enough_observations"] is False
    assert c.correlation_window([1.0] * 20, 1.0, 1.0)["enough_observations"] is True


def test_the_window_refuses_empty_input_and_negative_resolutions() -> None:
    with pytest.raises(c.CorrelationError):
        c.correlation_window([], 1.0, 1.0)
    with pytest.raises(c.CorrelationError):
        c.correlation_window([1.0], -1.0, 1.0)


def test_pair_differences_use_b_minus_a_and_require_equal_lengths() -> None:
    a = [_at(0), _at(10)]
    b = [_at(1.5), _at(9)]
    assert c.pair_differences(a, b) == [1.5, -1.0]
    with pytest.raises(c.CorrelationError):
        c.pair_differences(a, b[:1])


# --- P6 ------------------------------------------------------------------------------------------


MICRO = st.integers(min_value=0, max_value=20_000_000).map(lambda n: n / 1e6)  # whole microseconds: datetime holds no finer


@given(rtt=MICRO, where=st.integers(min_value=-5_000_000, max_value=25_000_000).map(lambda n: n / 1e6), res=RES)
def test_p6_uncertainty_is_at_least_half_the_round_trip_and_includes_the_resolution(rtt, where, res) -> None:
    off = c.clock_offset(_at(0), _at(rtt), _at(where), res)
    assert off.uncertainty_seconds >= rtt / 2 - 1e-12
    assert off.uncertainty_seconds == pytest.approx(rtt / 2 + res)
    assert off.offset_seconds == pytest.approx(where - rtt / 2)


@given(short=MICRO, extra=MICRO, res=RES)
def test_p6_a_longer_round_trip_never_gives_a_smaller_uncertainty(short, extra, res) -> None:
    a = c.clock_offset(_at(0), _at(short), _at(1), res)
    b = c.clock_offset(_at(0), _at(short + extra), _at(1), res)
    assert b.uncertainty_seconds >= a.uncertainty_seconds - 1e-12


def test_a_negative_round_trip_and_naive_times_are_refused() -> None:
    with pytest.raises(c.CorrelationError):
        c.clock_offset(_at(5), _at(1), _at(2), 1.0)
    with pytest.raises(c.CorrelationError):
        c.clock_offset(datetime(2026, 11, 20, 1, 0, 0), _at(1), _at(2), 1.0)  # noqa: DTZ001 - the point of the test
    with pytest.raises(c.CorrelationError):
        c.clock_offset(_at(0), _at(1), _at(2), -0.1)


# --- distance to the interval ------------------------------------------------------------------


@pytest.mark.parametrize(("source", "expected"), [(-1.5, -1.5), (0.0, 0.0), (0.4, 0.0), (1.0, 0.0), (1.25, 0.25), (3.0, 2.0)])
def test_distance_to_the_probe_interval_is_signed_and_zero_inside(source: float, expected: float) -> None:
    assert c.distance_to_interval(_at(source), _at(0), _at(1)) == pytest.approx(expected)


def test_distance_keeps_whole_second_stamps_honest() -> None:
    """A source with 1 s resolution stamps 01:02:03 for an operation sent at 01:02:03.412 and returned at .615."""
    sent, returned = datetime(2026, 11, 20, 1, 2, 3, 412000, tzinfo=UTC), datetime(2026, 11, 20, 1, 2, 3, 615000, tzinfo=UTC)
    stamp = datetime(2026, 11, 20, 1, 2, 3, tzinfo=UTC)
    assert c.distance_to_interval(stamp, sent, returned) == pytest.approx(-0.412)  # truncation shows as an early stamp, not as skew


def test_summaries_have_the_variance_baseline_shape() -> None:
    assert c.summarise([3.0, 1.0, 2.0]) == {"n": 3, "min": 1.0, "median": 2.0, "max": 3.0}
    with pytest.raises(c.CorrelationError):
        c.summarise([])
