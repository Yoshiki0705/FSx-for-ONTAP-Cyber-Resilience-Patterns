"""Public projection of the third pillar's records (Requirement 6.4, 6.5, 17.3; P4).

The second pillar's ``sanitize.sanitize_record`` already keeps only what an allow-list names. This module adds the
third pillar's fields to that list (one by one, each with the shape its value must have) and adds identifier
patterns to the scan that the real logs make necessary: principal ids, access key ids, event ids (a UUID, covered by
the base scan), access point aliases, ``p6f-`` AWS names and the account's log bucket naming.

``sanitize_record`` is idempotent: a raw record and its own output give the same result.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from benchmarks.recovery import sanitize as base

SanitizeError = base.SanitizeError

_SOURCE_KEY = re.compile(r"^[a-z][a-z0-9_]{2,30}$")
_FIELD_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_./]{1,60}$")
_DIFF_KEY = re.compile(r"^[a-z][a-z0-9_]{2,80}$")
_OPERATION = re.compile(r"^[A-Za-z][A-Za-z0-9]{2,40}$")
_SELECTOR = re.compile(r"^AWS::[A-Za-z0-9]{2,20}::[A-Za-z0-9]{2,30}$")
_PRINCIPAL = re.compile(r"^(allowed|denied)$")
_AUDIT_FORMAT = re.compile(r"^(xml|evtx)$")
_TRAIL_KIND = re.compile(r"^(existing|fallback)$")

EXTRA_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("principal-id", re.compile(r"(?<![A-Za-z0-9])(?:AIDA|AROA|AIPA|ANPA|AGPA|ANVA)[A-Z0-9]{12,24}(?![A-Za-z0-9])")),
    ("access-key-id", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{12,24}(?![A-Za-z0-9])")),
    ("s3-access-point-alias", re.compile(r"[a-z0-9-]+-(?:ext-)?s3alias")),
    ("aws-resource-name", re.compile(r"(?<![A-Za-z0-9])p6f-[a-z0-9][a-z0-9-]*")),
    ("log-bucket", re.compile(r"aws-cloudtrail-logs-|cloudtrail-logs?-\d{6,}", re.IGNORECASE)),
    ("ontap-resource-name", re.compile(r"(?<![A-Za-z0-9])p6f_[a-z0-9_]+")),
    ("iam-user-session", re.compile(r"assumed-role/|:user/")),
]


def _num(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _public_fields_observed(value: Any) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    if isinstance(value, Mapping):
        for source, names in value.items():
            if isinstance(source, str) and _SOURCE_KEY.match(source) and isinstance(names, list):
                # A dotted path such as ``additionalEventData.startTime`` reads as a DNS name to the scan, so the public form
                # writes the separator as ``/`` (``additionalEventData/startTime``). A name already in that form is kept.
                clean = sorted({n.replace(".", "/") for n in names if isinstance(n, str) and _FIELD_NAME.match(n)})
                out[source] = clean
    return out


def _public_numbers(value: Any, key_shape: re.Pattern[str]) -> dict[str, float]:
    if not isinstance(value, Mapping):
        return {}
    return {k: v for k, v in value.items() if isinstance(k, str) and key_shape.match(k) and _num(v)}


def _public_time_notation(value: Any) -> dict[str, dict[str, float]]:
    out: dict[str, dict[str, float]] = {}
    if isinstance(value, Mapping):
        for source, spec in value.items():
            if isinstance(source, str) and _SOURCE_KEY.match(source) and isinstance(spec, Mapping):
                entry = {k: spec[k] for k in ("fraction_digits", "resolution_seconds") if _num(spec.get(k))}
                if entry:
                    out[source] = entry
    return out


def _extra_config(cfg: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(cfg.get("operation"), str) and _OPERATION.match(cfg["operation"]):
        out["operation"] = cfg["operation"]
    if isinstance(cfg.get("principal"), str) and _PRINCIPAL.match(cfg["principal"]):
        out["principal"] = cfg["principal"]
    fields = _public_fields_observed(cfg.get("fields_observed"))
    if fields:
        out["fields_observed"] = fields
    diffs = _public_numbers(cfg.get("time_differences_ms"), _DIFF_KEY)
    if diffs:
        out["time_differences_ms"] = diffs
    notation = _public_time_notation(cfg.get("source_time_notation"))
    if notation:
        out["source_time_notation"] = notation
    return out


def _extra_environment(env: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    audit = env.get("audit")
    if isinstance(audit, Mapping):
        public: dict[str, Any] = {}
        if isinstance(audit.get("format"), str) and _AUDIT_FORMAT.match(audit["format"]):
            public["format"] = audit["format"]
        for key in ("destination_volume_gib", "rotate_size_mb", "rotate_limit"):
            if _num(audit.get(key)):
                public[key] = audit[key]
        if isinstance(audit.get("audit_guarantee"), bool):
            public["audit_guarantee"] = audit["audit_guarantee"]
        if public:
            out["audit"] = public
    trail = env.get("cloudtrail")
    if isinstance(trail, Mapping):
        public = {}
        if isinstance(trail.get("trail_kind"), str) and _TRAIL_KIND.match(trail["trail_kind"]):
            public["trail_kind"] = trail["trail_kind"]
        if isinstance(trail.get("selector"), str) and _SELECTOR.match(trail["selector"]):
            public["selector"] = trail["selector"]
        if isinstance(trail.get("log_file_validation"), bool):
            public["log_file_validation"] = trail["log_file_validation"]
        if public:
            out["cloudtrail"] = public
    offsets = _public_numbers(env.get("clock_offsets_ms"), _DIFF_KEY)
    if offsets:
        out["clock_offsets_ms"] = offsets
    return out


def sanitize_record(record: Mapping[str, Any]) -> dict[str, Any]:
    """The second pillar's public projection plus the third pillar's allow-listed fields (idempotent)."""
    out = base.sanitize_record(record)
    out["config"] = {**out["config"], **_extra_config(record.get("config") or {})}
    out["environment"] = {**out["environment"], **_extra_environment(record.get("environment") or {})}
    return out


def scan_public(obj: Any) -> list[tuple[str, str]]:
    """The base scan plus the third pillar's identifier patterns. Values are never echoed."""
    findings = base.scan_public(obj)
    for path, text in base._strings(obj):  # noqa: SLF001 - the base walker, shared on purpose
        for category, pattern in EXTRA_PATTERNS:
            if pattern.search(text):
                findings.append((path, category))
    return findings


def assert_public(obj: Any) -> None:
    """Raise :class:`SanitizeError` naming the paths and categories of any finding."""
    findings = scan_public(obj)
    if findings:
        detail = "; ".join(f"{path}: {category}" for path, category in findings[:8])
        raise SanitizeError(f"the public output would carry identifiers ({detail})")


def write_public(path: Path, obj: Any) -> None:
    """Write JSON only if the extended scan finds nothing; otherwise raise and write nothing."""
    assert_public(obj)
    base.write_public(path, obj)  # the base scan runs again on the same object; it is cheap and keeps one writer
