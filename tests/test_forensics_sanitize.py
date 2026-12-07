"""Public projection and scan of the third pillar (Requirement 6.4, 6.5; P4; task 2.9)."""
from __future__ import annotations

import copy
import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from benchmarks.forensics import sanitize as fsan
from tests.forensics_helpers import fm1_record

IDENTIFIERS = {
    "arn": "arn:aws:sts::123456789012:assumed-role/p6f-ap-allowed-p6-fm1-20261120/session-1",
    "account": "123456789012",
    "principal-id": "AROAEXAMPLEEXAMPLE12",
    "access-key-id": "AKIAIOSFODNN7EXAMPLE",
    "event-id": "11111111-2222-3333-4444-5555555555ab",
    "bucket-alias": "p6f-ap1-abcdefg-ext-s3alias",
    "aws-name": "p6f-ap1",
    "ontap-name": "p6f_audit",
    "log-bucket": "aws-cloudtrail-logs-123456-abcd",
    "fs": "fs-0123456789abcdef0",
    "volume": "fsvol-0123456789abcdef0",
    "svm": "svm-0123456789abcdef0",
    "instance": "i-0123456789abcdef0",
    "ip": "10.0.1.5",
    "dns": "ec2-1-2-3-4.ap-northeast-1.compute.amazonaws.com",
    "secret-name": "fsx-ontap-fsxadmin-credentials",
}


@pytest.mark.parametrize("label", sorted(IDENTIFIERS))
def test_p4_each_identifier_class_is_found_by_the_scan(label: str) -> None:
    findings = fsan.scan_public({"note": f"value {IDENTIFIERS[label]} here"})
    assert findings, label
    with pytest.raises(fsan.SanitizeError):
        fsan.assert_public({"note": IDENTIFIERS[label]})


def test_p4_the_scan_never_echoes_the_value() -> None:
    try:
        fsan.assert_public({"note": IDENTIFIERS["access-key-id"]})
    except fsan.SanitizeError as exc:
        assert IDENTIFIERS["access-key-id"] not in str(exc)


def test_a_clean_public_record_passes_the_scan() -> None:
    public = fsan.sanitize_record(fm1_record())
    fsan.assert_public(public)
    assert public["measurement"] == "FM1" and public["config"]["route"] == "s3-access-point"


def test_the_projection_keeps_the_allowed_third_pillar_fields_and_drops_the_rest() -> None:
    raw = fm1_record()
    raw["config"]["source_time_notation"] = {"ontap_audit": {"fraction_digits": 9, "resolution_seconds": 1e-9}, "cloudtrail": {"fraction_digits": 0, "resolution_seconds": 1}}
    raw["config"]["probe_id"] = "p6f_k0007_head"
    raw["config"]["secret_note"] = "arn:aws:iam::123456789012:role/x"
    raw["environment"]["clock_offsets_ms"] = {"client_chrony": 3.1}
    raw["environment"]["audit"]["destination_path"] = "/p6f_audit"
    raw["environment"]["ontap_cluster_name"] = "fsxmaru"
    public = fsan.sanitize_record(raw)
    cfg, env = public["config"], public["environment"]
    assert cfg["operation"] == "HeadObject" and cfg["principal"] == "allowed"
    assert cfg["fields_observed"] == {"cloudtrail": ["additionalEventData/startTime", "eventName", "resources"], "ontap_audit": []}  # the dot is written as "/"
    assert cfg["time_differences_ms"] == {"cloudtrail_event_time_outside_interval": 0}
    assert cfg["source_time_notation"]["ontap_audit"]["fraction_digits"] == 9
    assert "probe_id" not in cfg and "secret_note" not in cfg
    assert env["audit"] == {"format": "xml", "destination_volume_gib": 10, "rotate_size_mb": 100, "rotate_limit": 0, "audit_guarantee": True}
    assert env["cloudtrail"] == {"trail_kind": "existing", "selector": "AWS::S3::AccessPoint", "log_file_validation": True}
    assert env["clock_offsets_ms"] == {"client_chrony": 3.1}
    assert "ontap_cluster_name" not in env
    fsan.assert_public(public)


def test_values_with_the_wrong_shape_are_dropped_not_cleaned() -> None:
    raw = fm1_record()
    raw["config"]["operation"] = "Head Object; rm -rf"
    raw["config"]["principal"] = "arn:aws:iam::123456789012:root"
    raw["config"]["fields_observed"] = {"cloudtrail": ["eventName", "arn:aws:s3:::bucket", "x y"], "BAD KEY": ["eventName"]}
    raw["environment"]["cloudtrail"]["selector"] = "my-trail-name"
    raw["environment"]["audit"]["format"] = "csv"
    public = fsan.sanitize_record(raw)
    assert "operation" not in public["config"] and "principal" not in public["config"]
    assert public["config"]["fields_observed"] == {"cloudtrail": ["eventName"]}
    assert "selector" not in public["environment"]["cloudtrail"] and "format" not in public["environment"]["audit"]
    fsan.assert_public(public)


def test_p4_the_projection_is_idempotent() -> None:
    once = fsan.sanitize_record(fm1_record())
    twice = fsan.sanitize_record(once)
    assert json.loads(json.dumps(once)) == json.loads(json.dumps(twice))


@settings(max_examples=60, deadline=None)
@given(
    junk=st.dictionaries(st.text(min_size=1, max_size=12), st.one_of(st.text(max_size=30), st.integers(), st.lists(st.text(max_size=10), max_size=3)), max_size=5),
)
def test_p4_unknown_keys_in_a_record_never_reach_the_public_form(junk) -> None:
    raw = copy.deepcopy(fm1_record())
    raw["config"].update({f"zz{k}": v for k, v in junk.items()})
    raw["environment"].update({f"zz{k}": v for k, v in junk.items()})
    public = fsan.sanitize_record(raw)
    assert not any(k.startswith("zz") for k in [*public["config"], *public["environment"]])
    assert fsan.sanitize_record(public) == public


def test_write_public_writes_nothing_when_the_extended_scan_finds_something(tmp_path) -> None:
    target = tmp_path / "out.json"
    with pytest.raises(fsan.SanitizeError):
        fsan.write_public(target, {"x": "p6f-ap1"})
    assert not target.exists()
    fsan.write_public(target, {"x": "plain"})
    assert target.exists()
