"""Public-output projection and scan (Requirement 6.4, 6.5, P4)."""

from __future__ import annotations

import copy
import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from benchmarks.recovery import sanitize as s
from tests.recovery_helpers import ACCOUNT, FS_ID, UUID_A, valid_record

HOSTILE = [
    FS_ID,
    "fsvol-0123456789abcdef0",
    "svm-0123456789abcdef0",
    "vol-0123456789abcdef0",
    "i-0123456789abcdef0",
    "sg-0123456789abcdef0",
    "vpc-0123456789abcdef0",
    UUID_A,
    "management.fs-0123456789abcdef0.fsx.ap-northeast-1.amazonaws.com",
    "arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:fsx-ontap-fsxadmin-credentials-AbCdEf",
    "fsx-ontap-fsxadmin-credentials",
    "10.0.12.34",
    "198.51.100.7",
    "/" + "Users" + "/someone/work/file",
    "9" * 12,
    "https://example.test/x",
]


def raw_with(text: str) -> dict:
    rec = valid_record()
    rec["error"] = {"code": "917858", "source": "ontap", "message": f"clone busy {text}"}
    rec["caveats"] = [f"note {text}", "sample result; same configuration"]
    rec["resources"] = [{"kind": "ontap-volume", "ref": text}, {"kind": "fsx-backup", "ref": f"backup of {text}"}]
    return rec


def test_the_public_form_of_a_clean_record_has_no_findings() -> None:
    public = s.sanitize_record(valid_record())
    assert s.scan_public(public) == []
    assert public["measurement"] == "M1" and public["timings"]["s_restore_seconds"] == 31.4
    assert public["group"].startswith("m1-")


@pytest.mark.parametrize("text", HOSTILE)
def test_free_text_becomes_codes_and_symbols(text: str) -> None:
    public = s.sanitize_record(raw_with(text))
    assert s.scan_public(public) == []
    assert public["error_code"] == "917858"
    assert "message" not in json.dumps(public)
    assert {r["ref"] for r in public["resources"]} == {"<ontap-volume>", "<fsx-backup>"}
    assert "sample-result" in public["caveat_codes"] and "other" in public["caveat_codes"]


@pytest.mark.parametrize("text", HOSTILE)
def test_the_scan_detects_each_hostile_value(text: str) -> None:
    assert s.scan_public({"x": f"see {text}"}), text


def test_the_scan_does_not_echo_values() -> None:
    findings = s.scan_public({"x": FS_ID})
    assert all(FS_ID not in repr(f) for f in findings)


def test_any_twelve_digit_number_is_flagged_even_the_documentation_placeholder() -> None:
    assert s.scan_public({"v": 31.4, "n": 4}) == []
    for number in ("9" * 12, ACCOUNT):
        assert any(c == "twelve-digit-number" for _, c in s.scan_public({"x": number}))


def test_instance_types_and_versions_are_not_mistaken_for_dns_names() -> None:
    assert s.scan_public({"client_instance_type": "c7gn.large", "ontap_version": "9.18.1P6", "region": "ap-northeast-1"}) == []


def test_unknown_fields_are_dropped_not_cleaned() -> None:
    rec = valid_record()
    rec["environment"]["secret_note"] = "internal"
    rec["environment"]["data_shape"]["mount_path"] = "/mnt/p5"
    rec["config"]["plan_id"] = "0" * 64
    rec["notes"] = "x"
    public = s.sanitize_record(rec)
    flat = json.dumps(public)
    assert "secret_note" not in flat and "mount_path" not in flat and "plan_id" not in flat and "notes" not in flat
    assert "run_id" not in public and "measurement_id" not in public


def test_allowed_string_fields_must_match_their_shape() -> None:
    rec = valid_record()
    rec["environment"]["region"] = "management.fs-0123456789abcdef0.fsx.amazonaws.com"
    rec["environment"]["client_instance_type"] = "i-0123456789abcdef0"
    rec["environment"]["ontap_version"] = "see /" + "Users" + "/someone"
    rec["config"]["route"] = "10.0.0.5"
    public = s.sanitize_record(rec)
    assert s.scan_public(public) == []
    assert "region" not in public["environment"] and "route" not in public["config"]


def test_sanitize_is_idempotent_on_a_hostile_record() -> None:
    once = s.sanitize_record(raw_with(UUID_A))
    assert s.sanitize_record(once) == once


@settings(max_examples=60)
@given(st.sampled_from(HOSTILE), st.text(max_size=20), st.sampled_from(["error", "caveats", "resources", "region", "route", "ontap_version"]))
def test_p4_no_identifier_reaches_the_public_form(hostile, filler, where) -> None:
    rec = raw_with(hostile + filler)
    if where == "region":
        rec["environment"]["region"] = hostile + filler
    elif where == "route":
        rec["config"]["route"] = hostile + filler
    elif where == "ontap_version":
        rec["environment"]["ontap_version"] = hostile + filler
    public = s.sanitize_record(rec)
    assert s.scan_public(public) == []
    assert s.sanitize_record(public) == public


def test_p4_every_key_of_the_public_form_is_on_the_allow_list() -> None:
    allowed = {
        "measurement", "variant", "purpose", "result", "estimated_cost_usd", "config", "environment", "timings", "checks",
        "error_code", "error_source", "caveat_codes", "resources", "group", "excluded",
    }  # fmt: skip
    public = s.sanitize_record(raw_with(FS_ID))
    assert set(public) <= allowed


def test_write_public_refuses_and_writes_nothing(tmp_path) -> None:
    target = tmp_path / "out.json"
    with pytest.raises(s.SanitizeError):
        s.write_public(target, {"groups": {"x": {"note": FS_ID}}})
    assert not target.exists()


def test_write_public_writes_a_clean_aggregate(tmp_path) -> None:
    target = tmp_path / "out.json"
    s.write_public(target, {"groups": {"m1-x": {"n": 4, "median": 31.4}}})
    assert json.loads(target.read_text())["groups"]["m1-x"]["n"] == 4


def test_scan_looks_at_keys_too() -> None:
    assert s.scan_public({FS_ID: 1})


def test_the_input_record_is_not_modified() -> None:
    rec = raw_with(FS_ID)
    before = copy.deepcopy(rec)
    s.sanitize_record(rec)
    assert rec == before
