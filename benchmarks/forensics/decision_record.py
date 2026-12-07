"""Decision_Record: the ``authored_by: pillar3`` side of the Recovery_Point_Record (Requirement 16; P7; design D-6, D-7).

The schema is the second pillar's. This module builds a decision record from the measurement outputs and checks it against
that schema. It does not change the schema: what the schema cannot say goes to ``schema-feedback.md`` (design, "Recovery_Point_Record
の判断の側の書き方").

The schema file is ``docs/agent/recovery-point-record.schema.json`` (the second pillar's; it reached this branch with the second
pillar's commits, and the provisional copy of the design skeleton that stood in for it is retired).

What a record does not carry, on purpose: the restore side (``restore``, ``declared_at``, ``decision_ref``), a person's name
(``decided_by_role`` is a role), and a result of the evidence manifest in ``integrity_checks`` (that check shows the copy of the
evidence did not change; it says nothing about whether the recovery point is clean, and the schema's ``clean`` would be read that way).
The manifest's root hash is cited in ``evidence_refs`` instead.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from functools import lru_cache
from pathlib import Path
from typing import Any

import jsonschema

from benchmarks.recovery.common import REPO_ROOT, canonical_json_sha256

REAL_SCHEMA = REPO_ROOT / "docs" / "agent" / "recovery-point-record.schema.json"
_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")
TIME_FIELDS = ("decision_started_at", "decided_at")
RESTORE_SIDE = ("restore", "declared_at", "decision_ref")


class DecisionRecordError(ValueError):
    """A record that does not fit the schema or the rules the schema cannot express."""


def schema_path() -> Path:
    """The second pillar's schema file."""
    return REAL_SCHEMA


@lru_cache(maxsize=2)
def _validator(path: str) -> jsonschema.Draft202012Validator:
    schema = json.loads(Path(path).read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def record_sha256(record: Mapping[str, Any]) -> str:
    """Digest of the record without ``integrity`` (the rule of the second pillar's P7): key order and spacing do not matter."""
    return canonical_json_sha256({k: v for k, v in record.items() if k != "integrity"})


def _times(record: Mapping[str, Any]) -> list[tuple[str, Any]]:
    found: list[tuple[str, Any]] = [(k, record.get(k)) for k in TIME_FIELDS if k in record]
    window = record.get("suspected_compromise_window") or {}
    found += [(f"suspected_compromise_window.{k}", window.get(k)) for k in ("start", "end") if k in window]
    for i, cand in enumerate(record.get("candidates", [])):
        found.append((f"candidates[{i}].created_at", cand.get("created_at")))
        if "lock_expiry" in cand:
            found.append((f"candidates[{i}].lock_expiry", cand["lock_expiry"]))
        found += [(f"candidates[{i}].integrity_checks[{j}].at", c.get("at")) for j, c in enumerate(cand.get("integrity_checks", []))]
    return found


def validate_record(record: Mapping[str, Any]) -> None:
    """Check the record against the schema and the rules the schema cannot express.

    Raises:
        DecisionRecordError: On a schema violation (the first, with its path), a time that is not UTC with a ``Z``, a
            ``record_sha256`` that is not the digest of the body, a restore-side field, an ``hash-manifest`` check with the
            manifest's verdict written as ``clean``, or a ``chosen`` recovery point that is not among ``candidates``.
    """
    errors = sorted(_validator(str(schema_path())).iter_errors(record), key=lambda e: list(e.absolute_path))
    if errors:
        first = errors[0]
        where = "/".join(str(p) for p in first.absolute_path) or "<root>"
        raise DecisionRecordError(f"{where}: {first.message[:200]}")
    if record["authored_by"] != "pillar3":
        raise DecisionRecordError("a decision record is authored_by pillar3")
    for name in RESTORE_SIDE:
        if name in record:
            raise DecisionRecordError(f"{name} belongs to the restore record")
    for name, value in _times(record):
        if not (isinstance(value, str) and _UTC.match(value)):
            raise DecisionRecordError(f"{name}: a time is UTC with a trailing Z")
    if record["integrity"]["record_sha256"] != record_sha256(record):
        raise DecisionRecordError("integrity.record_sha256 is not the digest of the record")
    ids = {c["recovery_point_id"] for c in record["candidates"]}
    if record["chosen"]["recovery_point_id"] not in ids:
        raise DecisionRecordError("chosen.recovery_point_id is not one of the candidates")
    for cand in record["candidates"]:
        for check in cand.get("integrity_checks", []):
            if check["type"] == "hash-manifest" and check["result"] == "clean":
                raise DecisionRecordError("the evidence manifest's match is not a verdict on the recovery point; cite it in evidence_refs")


def clock_source_text(*, reference: str, client_offset_ms: float, ontap_offset_seconds: float | None = None, ontap_uncertainty_seconds: float | None = None) -> str:
    """The ``clock_source`` string from the FM4 output (design: chrony reference and offset, ONTAP cluster-time offset)."""
    text = f"{reference}, client offset {client_offset_ms:g} ms"
    if ontap_offset_seconds is not None and ontap_uncertainty_seconds is not None:
        text += f"; ONTAP cluster time {ontap_offset_seconds:+g} s (±{ontap_uncertainty_seconds:g} s)"
    return text


def candidate(
    *,
    recovery_point_id: str,
    created_at: str,
    layer: str = "ontap-snapshot",
    location: str = "same-volume",
    locked: bool = False,
    integrity_checks: Sequence[Mapping[str, Any]] = (),
    excluded: bool = False,
    exclusion_reason: str | None = None,
    state: str | None = None,
) -> dict[str, Any]:
    """One entry of ``candidates`` (for an evidence Snapshot, ``created_at`` is the Snapshot's ``create_time``)."""
    out: dict[str, Any] = {"layer": layer, "recovery_point_id": recovery_point_id, "created_at": created_at, "location": location, "locked": locked, "excluded": excluded}
    if integrity_checks:
        out["integrity_checks"] = [dict(c) for c in integrity_checks]
    if exclusion_reason:
        out["exclusion_reason"] = exclusion_reason
    if state:
        out["state"] = state
    return out


def manifest_evidence_ref(manifest: Mapping[str, Any], ref: str) -> dict[str, str]:
    """An ``evidence_refs`` entry for an Evidence_Manifest: ``kind: other`` and the manifest's root hash as ``sha256``."""
    return {"kind": "other", "ref": ref, "sha256": manifest["root_sha256"]}


def build_decision_record(
    *,
    record_id: str,
    service: str,
    incident_ref: str,
    clock_source: str,
    decision_started_at: str,
    decided_at: str,
    decided_by_role: str,
    candidates: Sequence[Mapping[str, Any]],
    chosen: Mapping[str, Any],
    suspected_compromise_window: Mapping[str, Any] | None = None,
    evidence_refs: Sequence[Mapping[str, Any]] = (),
    preservation: Mapping[str, bool] | None = None,
    approved_by_role: Sequence[str] | None = None,
    prev_record_sha256: str | None = None,
    supersedes: str | None = None,
    storage_ref: str | None = None,
) -> dict[str, Any]:
    """Build a validated decision record with its digest. Nothing here invents a decision: the values are the caller's.

    Raises:
        DecisionRecordError: If the result does not validate.
    """
    record: dict[str, Any] = {
        "schema_version": "1",
        "record_id": record_id,
        "service": service,
        "incident_ref": incident_ref,
        "authored_by": "pillar3",
        "clock_source": clock_source,
        "decision_started_at": decision_started_at,
        "decided_at": decided_at,
        "decided_by_role": decided_by_role,
        "candidates": [dict(c) for c in candidates],
        "chosen": dict(chosen),
    }
    if suspected_compromise_window is not None:
        record["suspected_compromise_window"] = dict(suspected_compromise_window)
    if evidence_refs:
        record["evidence_refs"] = [dict(r) for r in evidence_refs]
    if preservation is not None:
        record["preservation"] = dict(preservation)
    if approved_by_role:
        record["approved_by_role"] = list(approved_by_role)
    integrity: dict[str, Any] = {"record_sha256": record_sha256(record)}
    if prev_record_sha256 is not None or supersedes is not None:
        integrity["prev_record_sha256"] = prev_record_sha256
        integrity["supersedes"] = supersedes
    if storage_ref:
        integrity["storage_ref"] = storage_ref
    record["integrity"] = integrity
    validate_record(record)
    return record
