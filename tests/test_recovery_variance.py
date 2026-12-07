"""Variance_Baseline and comparison rules (Requirement 4, P1, P2, design D-3, D-14)."""

from __future__ import annotations

import random

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from benchmarks.recovery import variance as v

floats = st.floats(min_value=0.1, max_value=1e5, allow_nan=False, allow_infinity=False)


# --- P1 ---------------------------------------------------------------------


@given(st.lists(floats, min_size=1, max_size=40), st.randoms())
def test_p1_stats_are_ordered_and_permutation_free(values, rnd) -> None:
    s = v.group_stats(values)
    assert s["min"] <= s["median"] <= s["max"]
    assert s["n"] == len(values)
    shuffled = list(values)
    rnd.shuffle(shuffled)
    assert v.group_stats(shuffled) == s


def test_stats_of_nothing_is_refused() -> None:
    with pytest.raises(ValueError):
        v.group_stats([])


# --- P2 ---------------------------------------------------------------------


def test_disjoint_4v4_alternated_is_a_difference() -> None:
    r = v.compare_groups([10, 11, 12, 13], [20, 21, 22, 23], alternated=True)
    assert r.verdict == "difference"
    assert r.median_ratio == pytest.approx(21.5 / 11.5, rel=1e-6)


def test_disjoint_3v3_is_only_a_sign() -> None:
    r = v.compare_groups([10, 11, 12], [20, 21, 22], alternated=True)
    assert r.verdict == "sign"
    assert "10%" in r.note


def test_disjoint_4v4_not_alternated_is_only_a_sign() -> None:
    assert v.compare_groups([10, 11, 12, 13], [20, 21, 22, 23], alternated=False).verdict == "sign"


def test_one_group_below_4_is_only_a_sign_even_if_alternated() -> None:
    assert v.compare_groups([10, 11, 12, 13], [20, 21, 22], alternated=True).verdict == "sign"


def test_fewer_than_3_is_insufficient() -> None:
    assert v.compare_groups([1, 2], [50, 60, 70, 80], alternated=True).verdict == "insufficient"
    assert v.compare_groups([1], [50], alternated=True).verdict == "insufficient"


def test_overlapping_ranges_are_within_variance() -> None:
    assert v.compare_groups([10, 12, 14, 16], [15, 17, 19, 21], alternated=True).verdict == "within-variance"


def test_touching_ranges_count_as_overlap() -> None:
    assert v.compare_groups([10, 11, 12, 13], [13, 14, 15, 16], alternated=True).verdict == "within-variance"


@given(st.lists(floats, min_size=3, max_size=12), st.lists(floats, min_size=3, max_size=12), st.booleans())
def test_p2_comparison_is_symmetric(a, b, alt) -> None:
    ab = v.compare_groups(a, b, alternated=alt)
    ba = v.compare_groups(b, a, alternated=alt)
    assert ab.verdict == ba.verdict


@given(st.lists(floats, min_size=4, max_size=12), st.lists(floats, min_size=4, max_size=12))
def test_p2_a_difference_needs_disjoint_ranges(a, b) -> None:
    r = v.compare_groups(a, b, alternated=True)
    disjoint = max(a) < min(b) or max(b) < min(a)
    assert (r.verdict == "difference") == disjoint


@given(st.lists(floats, min_size=1, max_size=12), st.lists(floats, min_size=1, max_size=12))
def test_p2_no_difference_when_a_group_has_fewer_than_4(a, b) -> None:
    if len(a) >= 4 and len(b) >= 4:
        return
    assert v.compare_groups(a, b, alternated=True).verdict != "difference"


def test_overlapping_groups_never_claim_a_difference_with_noise() -> None:
    rng = random.Random(7)
    for _ in range(200):
        a = [rng.gauss(100, 10) for _ in range(4)]
        b = [rng.gauss(100, 10) for _ in range(4)]
        r = v.compare_groups(a, b, alternated=True)
        if not (max(a) < min(b) or max(b) < min(a)):
            assert r.verdict == "within-variance"


# --- alternation ---------------------------------------------------------------


def _rec(order: int | None, start: str) -> dict:
    cfg = {} if order is None else {"order": order}
    return {"config": cfg, "started_at": start}


def test_alternation_detected_from_order() -> None:
    a = [_rec(1, "2026-11-20T01:00:00Z"), _rec(3, "2026-11-20T01:10:00Z"), _rec(5, "2026-11-20T01:20:00Z"), _rec(7, "2026-11-20T01:30:00Z")]
    b = [_rec(2, "2026-11-20T01:05:00Z"), _rec(4, "2026-11-20T01:15:00Z"), _rec(6, "2026-11-20T01:25:00Z"), _rec(8, "2026-11-20T01:35:00Z")]
    assert v.is_alternated(a, b) is True


def test_group_by_group_is_not_alternated() -> None:
    a = [_rec(i, f"2026-11-20T01:0{i}:00Z") for i in (1, 2, 3, 4)]
    b = [_rec(i, f"2026-11-20T02:0{i}:00Z") for i in (5, 6, 7, 8)]
    assert v.is_alternated(a, b) is False


def test_missing_order_is_not_alternated() -> None:
    a = [_rec(None, "2026-11-20T01:00:00Z")] * 4
    b = [_rec(None, "2026-11-20T01:05:00Z")] * 4
    assert v.is_alternated(a, b) is False


# --- size dependence (Requirement 4.8) -------------------------------------------


def _points(sigma: float, fixed: float = 5.0, per_gib: float = 2.0, sizes=(1, 10, 50)):
    pts = []
    for s in sizes:
        base = fixed + per_gib * s
        pts += [(s, base + d) for d in (sigma, -sigma, sigma, -sigma)]
    return pts


def test_clean_linear_points_pass() -> None:
    fit = v.judge_fit(_points(0.0))
    assert fit.accepted is True
    assert fit.fixed == pytest.approx(5.0)
    assert fit.seconds_per_gib == pytest.approx(2.0)


def test_three_points_are_never_fitted() -> None:
    assert v.judge_fit([(1, 7.0), (10, 25.0), (50, 105.0)]).accepted is False


def test_fewer_than_4_per_size_is_refused() -> None:
    pts = [(1, 7.0), (1, 7.1), (1, 7.0), (10, 25.0), (10, 25.1), (10, 25.2), (10, 25.0), (50, 105.0), (50, 105.1), (50, 105.0), (50, 105.0)]
    assert v.judge_fit(pts).accepted is False


def test_fit_is_rejected_when_fixed_part_is_negative() -> None:
    # Points on a line with a negative intercept: the fixed part is meaningless.
    assert v.judge_fit(_points(0.0, fixed=-40.0)).accepted is False


def test_fit_is_rejected_when_not_linear() -> None:
    pts = []
    for s, val in ((1, 5.0), (10, 6.0), (50, 400.0)):
        pts += [(s, val + d) for d in (0.01, -0.01, 0.01, -0.01)]
    assert v.judge_fit(pts).accepted is False


@settings(max_examples=60)
@given(st.floats(min_value=0, max_value=30), st.floats(min_value=0, max_value=30))
def test_larger_variance_never_makes_the_fit_easier_to_accept(s1, s2) -> None:
    lo, hi = sorted((s1, s2))
    if v.judge_fit(_points(hi)).accepted:
        assert v.judge_fit(_points(lo)).accepted


def test_noise_eventually_rejects_the_fit() -> None:
    assert v.judge_fit(_points(0.0)).accepted
    assert not v.judge_fit(_points(40.0)).accepted


# --- clocks (D-14, Requirement 6.3) -----------------------------------------------


def test_interval_with_small_error_is_usable() -> None:
    assert v.interval_usable(interval_seconds=31.4, error_ms=63, max_offset_ms=51).usable


def test_error_over_5_percent_is_unusable() -> None:
    r = v.interval_usable(interval_seconds=1.0, error_ms=60, max_offset_ms=1)
    assert not r.usable and "5%" in r.reason


def test_interval_below_10x_offset_is_below_resolution() -> None:
    r = v.interval_usable(interval_seconds=0.4, error_ms=1, max_offset_ms=50)
    assert not r.usable and "resolution" in r.reason


def test_boundary_values_are_usable() -> None:
    assert v.interval_usable(interval_seconds=1.0, error_ms=50, max_offset_ms=100).usable


# --- evidence tier (Requirement 6.8) ----------------------------------------------


def test_n3_with_full_check_and_control_is_verified() -> None:
    assert v.evidence_tier(n_ok=4, full_check_ok=True, has_control=True) == ("verified", "")


def test_n1_is_verified_with_a_reproduction_caveat() -> None:
    tier, note = v.evidence_tier(n_ok=1, full_check_ok=True, has_control=True)
    assert tier == "verified" and "n=1" in note and "再現未確認" in note


def test_without_control_is_a_hypothesis() -> None:
    assert v.evidence_tier(n_ok=4, full_check_ok=True, has_control=False)[0] == "hypothesis"


def test_failed_full_check_is_a_hypothesis() -> None:
    assert v.evidence_tier(n_ok=4, full_check_ok=False, has_control=True)[0] == "hypothesis"


def test_no_successful_run_is_open() -> None:
    assert v.evidence_tier(n_ok=0, full_check_ok=False, has_control=False)[0] == "open"


@given(st.integers(0, 30), st.booleans(), st.booleans())
def test_tier_is_always_one_of_the_four_words(n, full, ctl) -> None:
    assert v.evidence_tier(n, full, ctl)[0] in {"documented", "verified", "hypothesis", "open"}


# --- grouping of run records ---------------------------------------------------------


def test_group_records_counts_attempts_and_exclusions() -> None:
    recs = []
    for i, (res, val) in enumerate([("ok", 30.0), ("ok", 31.0), ("error", None), ("ok", 33.0), ("ok", 32.0)]):
        timings = {} if val is None else {"s_restore_seconds": val}
        recs.append(
            {
                "result": res,
                "timings": timings,
                "variance": {"group": "m1-x"},
                "excluded_reason": "maintenance window overlap" if i == 3 else None,
                "config": {},
            }
        )
    out = v.group_records(recs, metric="s_restore_seconds")
    g = out["m1-x"]
    assert g["n_attempted"] == 5
    assert g["n_ok"] == 3
    assert g["excluded"] == 1
    assert (g["min"], g["max"]) == (30.0, 32.0)
