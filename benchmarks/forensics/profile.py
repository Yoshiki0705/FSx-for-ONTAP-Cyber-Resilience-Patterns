"""Names, tags and identifiers of the third pillar (design D-2, Requirement 4.1).

The second pillar's modules carry ``p5m_``, ``Layer=recovery-objectives`` and ``p5-m<N>-<date>`` as
defaults. This module is the one place the third pillar's values live; every function here is a thin
wrapper that hands them to the shared code, so a fix in ``guards`` or ``common`` reaches both pillars.
"""

from __future__ import annotations

from collections.abc import Mapping

from benchmarks.recovery import common, guards

PREFIX = "p6f_"  # ONTAP resources (volumes, policies, accounts, audit configuration destinations)
AWS_PREFIX = "p6f-"  # AWS resources (S3 buckets cannot hold "_")
MEASUREMENTS = ("FM1", "FM2", "FM3", "FM4", "FM5", "FM6")
ROUTES = ("s3-access-point", "nfs", "cloudtrail-read", "ontap-audit-file", "rest-patch", "cli-passthrough", "ssh-cli", "fsx-api", "cloudformation")
PROJECT_TAG: dict[str, str] = {
    "Project": "fsxn-cyber-resilience-patterns",
    "Layer": "forensics",
    "Component": "phase6-measurement",
}


def measurement_id(measurement: str, yyyymmdd: str) -> str:
    """Return the per-series identifier ``p6-fm<N>-<date>`` (one per FM1 to FM6)."""
    if measurement not in MEASUREMENTS or len(yyyymmdd) != 8 or not yyyymmdd.isdigit():
        raise common.RecordError(f"bad measurement id input: {measurement!r} {yyyymmdd!r}")
    return f"p6-{measurement.lower()}-{yyyymmdd}"


def make_group(measurement: str, variant: str, *parts: str) -> str:
    """Build a comparison group ``<fm>-<variant>-<parts...>`` (``fm1-ap-probe-head-s3-access-point``)."""
    if measurement not in MEASUREMENTS:
        raise common.RecordError(f"unknown measurement: {measurement}")
    pieces = [measurement, variant, *parts]
    if not all(p and p.strip() for p in pieces):
        raise common.RecordError("empty group component")
    return "-".join(p.strip().lower().replace("_", "-").replace(" ", "-") for p in pieces)


def tags(mid: str) -> dict[str, str]:
    """The Measurement_Tag set of the third pillar."""
    return common.measurement_tags(mid, PROJECT_TAG)


def check_name_prefix(name: str) -> None:
    """Refuse an ONTAP name that does not start with ``p6f_`` (``p5m_`` names are refused too)."""
    guards.check_name_prefix(name, PREFIX)


def check_aws_name(name: str) -> None:
    """Refuse an AWS resource name that does not start with ``p6f-``."""
    guards.check_name_prefix(name, AWS_PREFIX)


def check_tags(resource_tags: Mapping[str, str], mid: str) -> None:
    """Refuse an AWS resource that lacks the third pillar's Measurement_Tag or carries another series' id."""
    guards.check_tags(resource_tags, mid, PROJECT_TAG)


def has_prefix(name: str) -> bool:
    """Whether an ONTAP resource name carries the third pillar's prefix."""
    return common.has_measurement_prefix(name, PREFIX)
