"""Audit-log and existing-trail readers (Requirement 7.6, 10.2, 10.6, 10.7, 11.8, 12.1, 13.11; P13)."""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from benchmarks.forensics import audit_reader as ar
from benchmarks.forensics import cloudtrail_reader as ct

FIX = Path(__file__).parent / "fixtures" / "forensics"
SOURCE = Path(ct.__file__)


# --- ONTAP XML -----------------------------------------------------------------------------------


def test_events_are_read_with_fields_time_and_digits() -> None:
    events = ar.parse_audit_xml((FIX / "ontap-audit-sample.xml").read_bytes())
    assert len(events) == 3
    put, get, other = events
    assert (put["EventID"], put["EventName"], put["Source"], put["Result"]) == ("4656", "Open Object", "HTTP", "Audit Success")
    assert put["data"]["ObjectName"] == "(p6f_ap1);/p6f_k0007_put" and put["data"]["SubjectUserName"] == "Not Present"
    assert put["time_utc"] == datetime(2026, 11, 20, 1, 2, 3, 512345, tzinfo=UTC) and put["time_digits"] == 9
    assert other["time_utc"] == datetime(2026, 9, 1, 5, 57, 51, 494787, tzinfo=UTC) and other["time_digits"] == 6
    assert [e["data"]["ObjectName"] for e in ar.select_by_path(events, "p6f_k0007")] == ["(p6f_ap1);/p6f_k0007_put", "(p6f_ap1);/p6f_k0007_get"]


def test_the_two_time_notations_and_offsets() -> None:
    assert ar.parse_ontap_time("2026-11-20T01:02:03Z") == (datetime(2026, 11, 20, 1, 2, 3, tzinfo=UTC), 0)
    assert ar.parse_ontap_time("2026-11-20T10:02:03.5+09:00")[0] == datetime(2026, 11, 20, 1, 2, 3, 500000, tzinfo=UTC)
    for bad in ("", "yesterday", "2026-11-20", "2026-13-40T00:00:00Z"):
        with pytest.raises((ar.AuditReadError, ValueError)):
            ar.parse_ontap_time(bad)


def test_p13_a_doctype_and_entities_are_refused() -> None:
    with pytest.raises(ar.AuditReadError, match="DOCTYPE|entity"):
        ar.parse_audit_xml((FIX / "ontap-audit-dtd.xml").read_bytes())


def test_p13_the_refusal_holds_for_other_encodings() -> None:
    xml = '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE e [<!ENTITY x "y">]><Events/>'.encode("utf-16")
    with pytest.raises(ar.AuditReadError):
        ar.parse_audit_xml(xml)


def test_p13_input_and_event_count_bounds() -> None:
    with pytest.raises(ar.AuditReadError, match="bound"):
        ar.parse_audit_xml(b"<Events>" + b"x" * 200 + b"</Events>", max_bytes=100)
    many = b"<Events>" + b"<Event><System><EventID>1</EventID></System></Event>" * 5 + b"</Events>"
    with pytest.raises(ar.AuditReadError, match="more than"):
        ar.parse_audit_xml(many, max_events=4)
    assert len(ar.parse_audit_xml(many, max_events=5)) == 5


@pytest.mark.parametrize("data", [b"", b"<Events><Event>", b"not xml", b"<Events></Event>"])
def test_a_malformed_log_is_an_error_never_an_empty_log(data: bytes) -> None:
    with pytest.raises(ar.AuditReadError):
        ar.parse_audit_xml(data)


def test_an_empty_but_well_formed_log_is_an_empty_list() -> None:
    assert ar.parse_audit_xml(b"<Events></Events>") == []


def test_fetch_check_requires_the_size_ontap_reports() -> None:
    assert ar.checked_fetch(lambda: b"abcd", lambda: 4) == b"abcd"
    with pytest.raises(ar.FetchMismatch, match="3 bytes"):
        ar.checked_fetch(lambda: b"abc", lambda: 4)
    with pytest.raises(ar.FetchMismatch):
        ar.checked_fetch(lambda: b"", lambda: 77)  # the 77-byte header of an empty log read as nothing


def test_new_since_is_a_multiset_difference() -> None:
    before = [{"i": 1}, {"i": 2}, {"i": 2}]
    after = [{"i": 1}, {"i": 2}, {"i": 2}, {"i": 2}, {"i": 3}]
    assert ar.new_since(before, after) == [{"i": 2}, {"i": 3}]
    assert ar.new_since(after, before) == []
    assert ar.new_since([], []) == []


# --- CloudTrail ----------------------------------------------------------------------------------


def _log_file(records: list[dict]) -> bytes:
    return ct.gzip_bytes(json.dumps({"Records": records}).encode())


def test_keys_and_prefixes() -> None:
    key = "AWSLogs/123456789012/CloudTrail/ap-northeast-1/2026/11/20/123456789012_CloudTrail_ap-northeast-1_20261120T0105Z_AbCd1234.json.gz"
    assert ct.parse_log_key(key) == ("ap-northeast-1", datetime(2026, 11, 20, 1, 5, tzinfo=UTC))
    with pytest.raises(ct.CloudTrailReadError):
        ct.parse_log_key("AWSLogs/123456789012/CloudTrail-Digest/x.json.gz")
    assert ct.day_prefix("base/", "123456789012", "ap-northeast-1", datetime(2026, 11, 20, tzinfo=UTC)) == "base/AWSLogs/123456789012/CloudTrail/ap-northeast-1/2026/11/20/"
    assert ct.day_prefix("", "123456789012", "ap-northeast-1", datetime(2026, 11, 20, tzinfo=UTC)).startswith("AWSLogs/")


class _RecordingS3:
    """A fake client that remembers every method name it was asked for."""

    def __init__(self, objects: dict[str, bytes]) -> None:
        self.objects, self.called = objects, []

    def list_objects_v2(self, **kw):
        self.called.append("list_objects_v2")
        keys = sorted(k for k in self.objects if k.startswith(kw["Prefix"]))
        start = int(kw.get("ContinuationToken", "0"))
        page = keys[start : start + 2]
        more = start + 2 < len(keys)
        out = {"Contents": [{"Key": k, "LastModified": datetime(2026, 11, 20, 1, 6, tzinfo=UTC), "Size": len(self.objects[k])} for k in page], "IsTruncated": more}
        if more:
            out["NextContinuationToken"] = str(start + 2)
        return out

    def get_object(self, **kw):
        self.called.append("get_object")
        import io

        return {"Body": io.BytesIO(self.objects[kw["Key"]])}


def test_listing_pages_and_fetching_use_only_read_calls() -> None:
    records = json.loads((FIX / "cloudtrail-sample-records.json").read_text(encoding="utf-8"))["Records"]
    objects = {f"p/{i}.json.gz": _log_file(records[i : i + 1]) for i in range(5)}
    s3 = _RecordingS3(objects)
    listed = list(ct.list_log_keys(s3, "bucket", "p/"))
    assert [item["key"] for item in listed] == sorted(objects)
    got = [r for item in listed for r in ct.fetch_records(s3, "bucket", item["key"])]
    assert len(got) == 5
    assert set(s3.called) <= ct.READ_METHODS and {"list_objects_v2", "get_object"} <= set(s3.called)


def test_the_module_names_no_write_call() -> None:
    text = SOURCE.read_text(encoding="utf-8")
    code = re.sub(r'""".*?"""', "", text, flags=re.S)  # prose may say "never deletes"; code may not call it
    for forbidden in ("put_object", "delete_object", "delete_objects", "copy_object", "upload_file", "put_bucket", "create_bucket", "put_object_lock"):
        assert forbidden not in code
    assert ct.READ_METHODS == {"list_objects_v2", "get_object", "head_object"}


def test_probe_events_are_selected_by_key_or_prefix_and_resource_type() -> None:
    records = json.loads((FIX / "cloudtrail-sample-records.json").read_text(encoding="utf-8"))["Records"]
    selected = ct.select_probe_events(records, "p6f_k")
    assert [e["eventName"] for e in selected] == ["PutObject", "HeadObject", "ListObjectsV2", "GetObject"]
    assert [e["eventName"] for e in ct.select_probe_events(records, "p6f_k", resource_type="AWS::FSx::Volume")] == ["PutObject"]
    assert ct.select_probe_events(records, "p9x_") == []


def test_fields_observed_and_the_delay() -> None:
    records = json.loads((FIX / "cloudtrail-sample-records.json").read_text(encoding="utf-8"))["Records"]
    put, head = records[0], records[1]
    assert "additionalEventData.startTime" in ct.fields_observed(put) and "resources" in ct.fields_observed(put)
    assert "additionalEventData.startTime" not in ct.fields_observed(head) and "errorCode" not in ct.fields_observed(head)
    delay = ct.delivery_delay_seconds(datetime(2026, 11, 20, 1, 5, 11, tzinfo=UTC), put)
    assert delay == 188.0
    assert ct.event_time(put) == datetime(2026, 11, 20, 1, 2, 3, tzinfo=UTC)


def test_broken_and_hostile_log_files_are_errors() -> None:
    with pytest.raises(ct.CloudTrailReadError, match="gzip"):
        ct.read_records(b"not gzip at all")
    with pytest.raises(ct.CloudTrailReadError, match="not JSON"):
        ct.read_records(ct.gzip_bytes(b"{nope"))
    with pytest.raises(ct.CloudTrailReadError, match="Records"):
        ct.read_records(ct.gzip_bytes(b"[]"))
    good = _log_file([{"eventName": "X"}])
    with pytest.raises(ct.CloudTrailReadError, match="truncated"):
        ct.read_records(good[: len(good) // 2])
    assert ct.read_records(_log_file([])) == []  # an empty file is valid and empty, not an error


def test_p13_a_gzip_that_expands_past_the_bound_is_stopped() -> None:
    bomb = ct.gzip_bytes(b"0" * (5 * 1024 * 1024))
    assert len(bomb) < 20_000  # small on the wire
    with pytest.raises(ct.CloudTrailReadError, match="expands past"):
        ct.gunzip_limited(bomb, limit=1024 * 1024)
    assert len(ct.gunzip_limited(bomb, limit=5 * 1024 * 1024)) == 5 * 1024 * 1024


def test_validate_logs_is_one_read_with_a_time_window() -> None:
    argv = ct.validate_logs_argv("arn:aws:cloudtrail:ap-northeast-1:123456789012:trail/example", datetime(2026, 11, 20, 1, 0, tzinfo=UTC), datetime(2026, 11, 20, 2, 0, tzinfo=UTC), "ap-northeast-1")
    assert argv[:3] == ["aws", "cloudtrail", "validate-logs"]
    assert argv[argv.index("--start-time") + 1] == "2026-11-20T01:00:00Z" and argv[argv.index("--end-time") + 1] == "2026-11-20T02:00:00Z"
