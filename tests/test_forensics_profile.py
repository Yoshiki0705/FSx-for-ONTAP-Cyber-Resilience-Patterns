"""Profile, schema extension and the shared canonical hash (Requirement 4.1, 6.1, 27.2; P3, P14; design D-6)."""
from __future__ import annotations

import copy

import pytest

from benchmarks.forensics import profile
from benchmarks.recovery import common, guards
from tests.forensics_helpers import MID, fm1_record
from tests.recovery_helpers import valid_record

# Pinned for both pillars (design D-6, task 2.1). The Japanese text and the empty list are the point:
# an implementation that escapes non-ASCII (``ensure_ascii=True``) gets the second value.
VECTOR = {"b": [], "a": "証拠保全", "c": {"z": 1, "y": None}}
VECTOR_CANONICAL = '{"a":"証拠保全","b":[],"c":{"y":null,"z":1}}'
VECTOR_SHA256 = "b8b3a8240ce7dabd85fe97bd772533410fe75edbae0ec9d45b57e27dc7cad4e4"
ESCAPED_SHA256 = "ce54e2784b5921a8676b797d1a5a72af4aa757a5b382c763a68d7a7a9fdd74aa"


def test_canonical_hash_is_pinned_and_independent_of_key_order() -> None:
    assert common.canonical_json_sha256(VECTOR) == VECTOR_SHA256
    assert common.canonical_json_sha256({"c": {"z": 1, "y": None}, "a": "証拠保全", "b": []}) == VECTOR_SHA256
    assert common.canonical_json_sha256(VECTOR) != ESCAPED_SHA256  # not the ASCII-escaped form


def test_canonical_hash_separates_empty_and_missing() -> None:
    assert common.canonical_json_sha256({"a": []}) != common.canonical_json_sha256({})


# --- profile -------------------------------------------------------------------------------------


def test_p6f_names_pass_and_p5m_names_fail_under_the_profile() -> None:
    profile.check_name_prefix("p6f_audit")
    with pytest.raises(guards.GuardError):
        profile.check_name_prefix("p5m_vol1")
    with pytest.raises(guards.GuardError):
        profile.check_name_prefix("p6f-audit")  # the hyphen form is for AWS names only
    profile.check_aws_name("p6f-bucket")
    with pytest.raises(guards.GuardError):
        profile.check_aws_name("p6f_bucket")
    assert profile.has_prefix("p6f_x") and not profile.has_prefix("p5m_x")
    assert common.has_measurement_prefix("p5m_x") and not common.has_measurement_prefix("p6f_x")  # default unchanged


def test_measurement_ids_and_groups_have_the_third_pillar_shape() -> None:
    assert profile.measurement_id("FM1", "20261120") == MID
    with pytest.raises(common.RecordError):
        profile.measurement_id("M1", "20261120")
    with pytest.raises(common.RecordError):
        profile.measurement_id("FM7", "20261120")
    assert profile.make_group("FM1", "ap-probe", "HeadObject", "s3_access_point") == "fm1-ap-probe-headobject-s3-access-point"


def test_tags_carry_the_forensics_layer_and_second_pillar_tags_are_unchanged() -> None:
    t = profile.tags(MID)
    assert t["Layer"] == "forensics" and t["Component"] == "phase6-measurement" and t["Teardown"] == "required"
    profile.check_tags(t, MID)
    with pytest.raises(guards.GuardError):
        profile.check_tags({**t, "MeasurementId": "p6-fm2-20261120"}, MID)
    assert common.measurement_tags("p5-m1-20261120")["Layer"] == "recovery-objectives"


# --- schema (P14) --------------------------------------------------------------------------------


def test_the_design_example_record_validates() -> None:
    common.validate_record(fm1_record())


def test_second_pillar_records_still_validate() -> None:
    common.validate_record(valid_record())


def test_a_passing_record_with_a_failed_check_is_refused() -> None:
    bad = fm1_record()
    bad["checks"] = [*bad["checks"], {"name": "ontap_audit_not_recorded", "ok": False}]
    with pytest.raises(common.RecordError):
        common.validate_record(bad)


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("measurement_id", "p7-fm1-20261120"),
        ("measurement_id", "p6-fm7-20261120"),
        ("run_id", "p5-fm1-20261120-x"),
        ("measurement", "FM7"),
        ("variant", "not-a-variant"),
    ],
)
def test_values_outside_the_extension_are_refused(path: str, value: str) -> None:
    bad = fm1_record(**{path: value})
    with pytest.raises(common.RecordError):
        common.validate_record(bad)


def test_unknown_route_and_group_are_refused() -> None:
    bad = fm1_record()
    bad["config"]["route"] = "carrier-pigeon"
    with pytest.raises(common.RecordError):
        common.validate_record(bad)
    bad = fm1_record()
    bad["variance"]["group"] = "x1-ap-probe"
    with pytest.raises(common.RecordError):
        common.validate_record(bad)


def test_signed_time_differences_live_in_config_not_in_timings() -> None:
    """``timings`` accepts no negative value and no key outside its patterns; a signed difference is a config value."""
    ok = fm1_record()
    ok["config"]["time_differences_ms"] = {"cloudtrail_event_time_outside_interval": -1250}
    common.validate_record(ok)
    bad = copy.deepcopy(fm1_record())
    bad["timings"]["event_minus_probe_ms"] = -1250
    with pytest.raises(common.RecordError):
        common.validate_record(bad)
    bad = copy.deepcopy(fm1_record())
    bad["timings"]["cloudtrail_delivery_seconds"] = -1.0
    with pytest.raises(common.RecordError):
        common.validate_record(bad)


# --- Measurement_Client template (task 2.1 (d)) ----------------------------------------------------


def test_the_client_template_accepts_both_pillars_identifiers_and_tags() -> None:
    import re
    from pathlib import Path

    import yaml

    from tests.test_recovery_measurement_client_template import _Loader

    path = Path(__file__).resolve().parent.parent / "templates" / "recovery-measurement-client.yaml"
    params = yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader)["Parameters"]  # noqa: S506
    pattern = re.compile(params["MeasurementId"]["AllowedPattern"])
    for good in ("p5-m4-20261120", "p6-fm1-20261120", "p6-fm6-20270101"):
        assert pattern.fullmatch(good)
    for bad in ("p5-fm1-20261120", "p6-m1-20261120", "p6-fm7-20261120", "p6-fm1-2026112", "p7-fm1-20261120"):
        assert not pattern.fullmatch(bad)
    assert "forensics" in params["LayerTag"]["AllowedValues"]
    assert "phase6-measurement" in params["ComponentTag"]["AllowedValues"]
    assert params["LayerTag"]["AllowedValues"][0] == params["LayerTag"]["Default"]  # the default stays the second pillar's
    assert profile.PROJECT_TAG["Layer"] in params["LayerTag"]["AllowedValues"]
    assert profile.PROJECT_TAG["Component"] in params["ComponentTag"]["AllowedValues"]
