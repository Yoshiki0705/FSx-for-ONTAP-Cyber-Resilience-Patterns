"""Variance_Baseline and the comparison rules (Requirement 4, design D-3 and D-14).

The rules are deliberately conservative. A difference is claimed only when both groups have
at least four runs, the runs were measured alternately, and the min-to-max ranges do not
overlap. Fewer runs or a non-alternating order give a "sign" at most.
"""

from __future__ import annotations

import math
import statistics
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

MIN_RUNS_FOR_BASELINE = 3
MIN_RUNS_FOR_COMPARISON = 4
CLOCK_ERROR_SHARE = 0.05  # provisional (Requirement 6.3)
CLOCK_RESOLUTION_FACTOR = 10  # provisional (Requirement 6.3)

# Two-sided 95% Student t critical values for df = 1..30. Beyond that, 2.0 is used (conservative).
_T95 = (
    12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228,
    2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086,
    2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042,
)  # fmt: skip


def group_stats(values: Sequence[float]) -> dict[str, float]:
    """Return ``n``, ``min``, ``median`` and ``max`` of a non-empty group (P1)."""
    if not values:
        raise ValueError("an empty group has no statistics")
    ordered = sorted(values)
    return {"n": len(ordered), "min": ordered[0], "median": statistics.median(ordered), "max": ordered[-1]}


@dataclass(frozen=True)
class Comparison:
    """Outcome of comparing two groups.

    Attributes:
        verdict: ``difference``, ``sign``, ``within-variance`` or ``insufficient``.
        median_ratio: Larger median over smaller median (symmetric), or ``None`` if undefined.
        note: Reader-facing explanation in Japanese.
        a_range: Min and max of the first group.
        b_range: Min and max of the second group.
    """

    verdict: str
    median_ratio: float | None
    note: str
    a_range: tuple[float, float]
    b_range: tuple[float, float]


def _chance_of_disjoint(na: int, nb: int) -> float:
    """Probability that two groups of these sizes give disjoint ranges by chance (no ties)."""
    return 2.0 / math.comb(na + nb, na)


def compare_groups(a: Sequence[float], b: Sequence[float], *, alternated: bool) -> Comparison:
    """Compare two groups by range overlap (P2).

    Args:
        a: Run values of the first group.
        b: Run values of the second group.
        alternated: Whether the two groups were measured A, B, A, B (see :func:`is_alternated`).

    Returns:
        A :class:`Comparison`. The result is symmetric in ``a`` and ``b``.
    """
    if not a or not b:
        raise ValueError("both groups need at least one value")
    sa, sb = group_stats(a), group_stats(b)
    ra, rb = (sa["min"], sa["max"]), (sb["min"], sb["max"])
    lo, hi = sorted((sa["median"], sb["median"]))
    ratio = hi / lo if lo > 0 else None
    if sa["n"] < MIN_RUNS_FOR_BASELINE or sb["n"] < MIN_RUNS_FOR_BASELINE:
        return Comparison("insufficient", ratio, "回数が 3 回未満のため比較に使わない（再現未確認）", ra, rb)
    disjoint = ra[1] < rb[0] or rb[1] < ra[0]
    if not disjoint:
        return Comparison("within-variance", ratio, "ばらつきの範囲内", ra, rb)
    chance = _chance_of_disjoint(int(sa["n"]), int(sb["n"]))
    if sa["n"] >= MIN_RUNS_FOR_COMPARISON and sb["n"] >= MIN_RUNS_FOR_COMPARISON and alternated:
        return Comparison("difference", ratio, f"範囲が重ならない（偶然に起きる確率は約 {chance * 100:.1f}%）", ra, rb)
    reason = "交互に測っていない" if not alternated else "どちらかが 4 回未満"
    return Comparison(
        "sign", ratio, f"差の兆候。偶然に起きる確率が {chance * 100:.0f}%（{reason}）。主張に使わない", ra, rb
    )


def is_alternated(records_a: Sequence[Mapping[str, Any]], records_b: Sequence[Mapping[str, Any]]) -> bool:
    """Whether two groups were measured in an A, B, A, B order.

    Needs ``config.order`` on every record. The merged order must alternate strictly between
    the groups and the two groups' time spans must overlap.
    """
    labelled: list[tuple[int, str]] = []
    for label, recs in (("a", records_a), ("b", records_b)):
        for rec in recs:
            order = (rec.get("config") or {}).get("order")
            if not isinstance(order, int):
                return False
            labelled.append((order, label))
    if not records_a or not records_b:
        return False
    labelled.sort()
    if len({o for o, _ in labelled}) != len(labelled):
        return False
    labels = [lab for _, lab in labelled]
    if any(x == y for x, y in zip(labels, labels[1:], strict=False)):
        return False
    starts_a = sorted(r["started_at"] for r in records_a)
    starts_b = sorted(r["started_at"] for r in records_b)
    return max(starts_a[0], starts_b[0]) <= min(starts_a[-1], starts_b[-1])


@dataclass(frozen=True)
class FitResult:
    """Outcome of fitting ``seconds = fixed + size_gib * seconds_per_gib`` to run points."""

    accepted: bool
    reason: str
    fixed: float | None = None
    seconds_per_gib: float | None = None
    fixed_ci_low: float | None = None

    @property
    def speed_mib_per_s(self) -> float | None:
        """Throughput implied by the slope, or ``None`` when no slope was fitted."""
        if not self.seconds_per_gib or self.seconds_per_gib <= 0:
            return None
        return 1024.0 / self.seconds_per_gib


def judge_fit(points: Iterable[tuple[float, float]]) -> FitResult:
    """Least-squares fit over every run's point, accepted only under Requirement 4.8's rules.

    The fit is accepted when there are at least three sizes with at least four runs each, the
    fitted value at every size lies inside that size's min-to-max range, and the 95% confidence
    interval of the fixed part does not reach below zero. A fit through three median points
    would have one degree of freedom and pass more easily the noisier the data, so it is not
    offered.
    """
    by_size: dict[float, list[float]] = defaultdict(list)
    for size, value in points:
        by_size[float(size)].append(float(value))
    if len(by_size) < 3:
        return FitResult(False, "fewer than three sizes")
    if any(len(vals) < MIN_RUNS_FOR_COMPARISON for vals in by_size.values()):
        return FitResult(False, "fewer than four runs at some size")
    xs = [s for s, vals in by_size.items() for _ in vals]
    ys = [y for vals in by_size.values() for y in vals]
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True)) / sxx
    intercept = my - slope * mx
    sse = sum((y - (intercept + slope * x)) ** 2 for x, y in zip(xs, ys, strict=True))
    df = n - 2
    s = math.sqrt(sse / df)
    se_intercept = s * math.sqrt(1.0 / n + mx**2 / sxx)
    t = _T95[df - 1] if df <= len(_T95) else 2.0
    ci_low = intercept - t * se_intercept
    eps = 1e-9
    for size, vals in by_size.items():
        predicted = intercept + slope * size
        if not (min(vals) - eps <= predicted <= max(vals) + eps):
            return FitResult(False, f"fitted value at {size:g} GiB is outside that size's range", intercept, slope, ci_low)
    if ci_low < -eps:
        return FitResult(False, "the confidence interval of the fixed part reaches below zero", intercept, slope, ci_low)
    return FitResult(True, "accepted", intercept, slope, ci_low)


@dataclass(frozen=True)
class IntervalUsability:
    """Whether a cross-clock interval may be used in a comparison."""

    usable: bool
    reason: str


def interval_usable(*, interval_seconds: float, error_ms: float, max_offset_ms: float) -> IntervalUsability:
    """Apply D-14: error within 5% of the interval and interval at least 10x the largest offset."""
    if error_ms / 1000.0 > CLOCK_ERROR_SHARE * interval_seconds:
        return IntervalUsability(False, "clock error is above 5% of the interval")
    if interval_seconds < CLOCK_RESOLUTION_FACTOR * max_offset_ms / 1000.0:
        return IntervalUsability(False, "interval is below the clock resolution (under 10x the recorded offset)")
    return IntervalUsability(True, "usable")


def evidence_tier(n_ok: int, full_check_ok: bool, has_control: bool) -> tuple[str, str]:
    """Decide the evidence tier mechanically (Requirement 6.8).

    Returns:
        ``(tier, note)``. The tier is one of ``verified``, ``hypothesis`` or ``open``; the
        aggregator never assigns ``documented`` because that tier comes from vendor text.
    """
    if n_ok <= 0:
        return "open", ""
    if not full_check_ok or not has_control:
        return "hypothesis", ""
    if n_ok >= MIN_RUNS_FOR_BASELINE:
        return "verified", ""
    return "verified", f"n={n_ok}、再現未確認"


def group_records(records: Iterable[Mapping[str, Any]], *, metric: str) -> dict[str, dict[str, Any]]:
    """Aggregate run records per ``variance.group`` for one timing ``metric`` (P1).

    Only ``result == "ok"`` records without ``excluded_reason`` that carry the metric count in
    the statistics. ``n_attempted`` and ``excluded`` are reported next to ``n_ok``.
    """
    buckets: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for rec in records:
        buckets[rec["variance"]["group"]].append(rec)
    out: dict[str, dict[str, Any]] = {}
    for group, recs in buckets.items():
        usable = [
            r
            for r in recs
            if r["result"] == "ok" and not r.get("excluded_reason") and metric in r.get("timings", {})
        ]
        entry: dict[str, Any] = {
            "n_attempted": len(recs),
            "n_ok": len(usable),
            "excluded": sum(1 for r in recs if r.get("excluded_reason")),
        }
        if usable:
            entry.update(group_stats([r["timings"][metric] for r in usable]))
        out[group] = entry
    return out
