"""Decision_Record against the second pillar's schema (Requirement 16; P7; task 2.10)."""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest

from benchmarks.forensics import decision_record as dr
from benchmarks.forensics import evidence as ev

T = "2026-11-20T02:10:40Z"


def _manifest(tmp_path: Path) -> dict:
    root = tmp_path / "clone"
    root.mkdir(exist_ok=True)
    (root / "f").write_bytes(b"x")
    return ev.build_manifest(root, clock_source="chrony test", source={"kind": "flexclone", "ref": "<volume>"})


def _record(tmp_path: Path, **over):
    manifest = _manifest(tmp_path)
    args = dict(
        record_id="rpr-20261120-example",
        service="example-service",
        incident_ref="INC-EXAMPLE-1",
        clock_source=dr.clock_source_text(reference="chrony (reference time source)", client_offset_ms=3.1, ontap_offset_seconds=-0.4, ontap_uncertainty_seconds=1.2),
        decision_started_at="2026-11-20T02:00:00Z",
        decided_at=T,
        decided_by_role="incident commander",
        candidates=[
            dr.candidate(recovery_point_id="snap-evidence-1", created_at="2026-11-20T01:50:00Z"),
            dr.candidate(recovery_point_id="snap-older", created_at="2026-11-19T23:00:00Z", excluded=True, exclusion_reason="after the first anomaly"),
        ],
        chosen={"recovery_point_id": "snap-evidence-1", "rationale_codes": ["latest-clean"], "accepted_data_loss_seconds": 1200},
        evidence_refs=[dr.manifest_evidence_ref(manifest, "evidence-manifest:<manifest>"), {"kind": "cloudtrail", "ref": "log-file-copy:<file>", "sha256": "a" * 64}],
        preservation={"flexclone_for_forensics": True, "snapshot_locked_for_investigation": False},
    )
    args.update(over)
    return dr.build_decision_record(**args)


# --- P7 ----------------------------------------------------------------------------------------------------------


def test_p7_a_built_record_validates_and_has_no_restore_side(tmp_path: Path) -> None:
    record = _record(tmp_path)
    dr.validate_record(record)
    assert record["authored_by"] == "pillar3"
    assert not {"restore", "declared_at", "decision_ref"} & set(record)
    assert record["preservation"] == {"flexclone_for_forensics": True, "snapshot_locked_for_investigation": False}
    assert record["evidence_refs"][0]["kind"] == "other" and re.fullmatch(r"[0-9a-f]{64}", record["evidence_refs"][0]["sha256"])


def test_p7_the_digest_ignores_key_order_and_changes_with_any_body_field(tmp_path: Path) -> None:
    record = _record(tmp_path)
    shuffled = {k: record[k] for k in reversed(list(record))}
    assert dr.record_sha256(shuffled) == record["integrity"]["record_sha256"]
    for path, value in (("service", "other"), ("decided_at", "2026-11-20T02:10:41Z"), ("clock_source", "x")):
        changed = copy.deepcopy(record)
        changed[path] = value
        assert dr.record_sha256(changed) != record["integrity"]["record_sha256"]
        with pytest.raises(dr.DecisionRecordError, match="record_sha256"):
            dr.validate_record(changed)


def test_p7_before_compromise_window_needs_the_window(tmp_path: Path) -> None:
    chosen = {"recovery_point_id": "snap-evidence-1", "rationale_codes": ["before-compromise-window"], "accepted_data_loss_seconds": 600}
    with pytest.raises(dr.DecisionRecordError):
        _record(tmp_path, chosen=chosen)
    ok = _record(tmp_path, chosen=chosen, suspected_compromise_window={"start": "2026-11-20T01:55:00Z", "end": "2026-11-20T02:05:00Z", "basis_tier": "hypothesis"})
    assert ok["suspected_compromise_window"]["basis_tier"] == "hypothesis"


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("restore",), {"method": "x", "target": "y", "started_at": T, "data_available_at": T, "accepted_at": T}),
        (("declared_at",), T),
        (("decision_ref",), "rpr-20261120-other"),
        (("chosen", "unexpected"), 1),
        (("candidates", 0, "unexpected"), 1),
        (("candidates", 0, "layer"), "tape"),
        (("evidence_refs", 0, "unexpected"), 1),
        (("evidence_refs", 0, "sha256"), "not-a-hash"),
        (("preservation", "evidence_manifest"), "<manifest>"),
        (("suspected_compromise_window", "unexpected"), 1),
        (("integrity", "unexpected"), 1),
        (("authored_by",), "pillar2"),
        (("record_id",), "RPR-1"),
    ],
)
def test_p7_nested_unknown_keys_and_restore_side_fields_are_refused(tmp_path: Path, path: tuple, value) -> None:
    record = _record(tmp_path, suspected_compromise_window={"start": "2026-11-20T01:55:00Z", "end": "2026-11-20T02:05:00Z", "basis_tier": "hypothesis"})
    node = record
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    with pytest.raises(dr.DecisionRecordError):
        dr.validate_record(record)


def test_the_schema_rules_that_are_not_in_the_schema(tmp_path: Path) -> None:
    for bad in (
        {"decided_at": "2026-11-20 02:10:40"},
        {"decided_at": "2026-11-20T11:10:40+09:00"},
        {"candidates": [dr.candidate(recovery_point_id="x", created_at="2026-11-20T01:50:00+00:00")], "chosen": {"recovery_point_id": "x", "rationale_codes": ["other"], "accepted_data_loss_seconds": 0}},
        {"chosen": {"recovery_point_id": "not-a-candidate", "rationale_codes": ["other"], "accepted_data_loss_seconds": 0}},
    ):
        with pytest.raises(dr.DecisionRecordError):
            _record(tmp_path, **bad)


def test_the_manifest_match_is_not_written_as_a_verdict_on_the_recovery_point(tmp_path: Path) -> None:
    check = {"type": "hash-manifest", "result": "clean", "at": T}
    with pytest.raises(dr.DecisionRecordError, match="evidence_refs"):
        _record(tmp_path, candidates=[dr.candidate(recovery_point_id="snap-evidence-1", created_at="2026-11-20T01:50:00Z", integrity_checks=[check])])
    flexclone_scan = {"type": "flexclone-scan", "result": "clean", "at": T, "ref": "svm/volume/snapshot"}
    record = _record(tmp_path, candidates=[dr.candidate(recovery_point_id="snap-evidence-1", created_at="2026-11-20T01:50:00Z", integrity_checks=[flexclone_scan])])
    assert record["candidates"][0]["integrity_checks"][0]["type"] == "flexclone-scan"


def test_a_chain_carries_prev_and_supersedes(tmp_path: Path) -> None:
    first = _record(tmp_path)
    second = _record(tmp_path, record_id="rpr-20261120-example2", prev_record_sha256=first["integrity"]["record_sha256"], supersedes=first["record_id"], storage_ref="<append-only-store>")
    assert second["integrity"]["prev_record_sha256"] == first["integrity"]["record_sha256"] and second["integrity"]["supersedes"] == first["record_id"]


def test_examples_carry_no_real_identifier_and_no_person(tmp_path: Path) -> None:
    text = json.dumps(_record(tmp_path))
    assert not re.search(r"\b\d{12}\b|arn:aws|fs-[0-9a-f]{8}|@[a-z]+\.[a-z]+", text)
    assert _record(tmp_path)["decided_by_role"] == "incident commander"


def test_clock_source_text_names_the_reference_and_both_offsets() -> None:
    text = dr.clock_source_text(reference="chrony (reference time source)", client_offset_ms=3.1, ontap_offset_seconds=-0.4, ontap_uncertainty_seconds=1.2)
    assert "chrony" in text and "3.1 ms" in text and "-0.4 s" in text and "±1.2 s" in text
    assert dr.clock_source_text(reference="r", client_offset_ms=0.0) == "r, client offset 0 ms"


# --- the schema file -----------------------------------------------------------------------------------------------------


def test_the_schema_is_the_second_pillars_file() -> None:
    assert dr.schema_path() == dr.REAL_SCHEMA and dr.REAL_SCHEMA.exists()
    assert json.loads(dr.REAL_SCHEMA.read_text(encoding="utf-8"))["title"] == "Recovery_Point_Record"
