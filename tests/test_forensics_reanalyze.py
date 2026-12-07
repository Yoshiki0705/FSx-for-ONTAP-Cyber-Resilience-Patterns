"""Offline re-reading of the audit side: one event per operation of its own kind, exact file, time window (FM1, FM2)."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from benchmarks.forensics import reanalyze as ra

T = datetime(2026, 11, 26, 3, 56, 58, 600000, tzinfo=UTC)


def ev(name: str, offset_ms: int, **data: str) -> dict:
    return {"EventName": name, "time_utc": T + timedelta(milliseconds=offset_ms), "time": "x", "Result": data.pop("Result", "Audit Success"), "data": data}


def op(run_id: str, operation: str, key: str, ms: int) -> dict:
    t = T + timedelta(milliseconds=ms)
    return {"run_id": run_id, "operation": operation, "key": key, "sent_at": t.isoformat(), "returned_at": (t + timedelta(milliseconds=1)).isoformat()}


def test_fm2_operations_on_one_file_in_one_millisecond_take_only_their_own_kind() -> None:
    events = [ev("Create Object", 0, ObjectName="(v);/p6f_n301_a"), ev("Write Object", 0, ObjectName="(v);/p6f_n301_a"),
              ev("Rename Object", 1, OldPath="(v);/p6f_n301_a", NewPath="(v);/p6f_n301_b"), ev("Unlink Object", 2, FileName="(v);/p6f_n301_b")]
    ops = [op("c", "Create", "p6f_n301_a", 0), op("w", "Write", "p6f_n301_a", 1), op("rn", "Rename", "p6f_n301_b", 2),
           op("cm", "Chmod", "p6f_n301_b", 3), op("st", "Stat", "p6f_n301_b", 3), op("d", "Delete", "p6f_n301_b", 4)]
    rules = ra.FM2_RULES["3"]
    got = ra.assign(ops, events, lambda o, e: ra.on_file(e, o["key"]) and bool(rules[o["operation"]](e)))
    assert [e["EventName"] for e in got["c"]] == ["Create Object"] and [e["EventName"] for e in got["w"]] == ["Write Object"]
    assert [e["EventName"] for e in got["rn"]] == ["Rename Object"] and [e["EventName"] for e in got["d"]] == ["Unlink Object"]
    assert got["cm"] == [] and got["st"] == []  # the rename and unlink of the same file are not the chmod's or the stat's


def test_a_key_does_not_match_another_file_that_shares_its_prefix_and_a_list_matches_the_root() -> None:
    assert ra.on_file(ev("Read Object", 0, ObjectName="(ap);/p6f_k0001_obj"), "p6f_k0001_obj")
    assert not ra.on_file(ev("Read Object", 0, ObjectName="(ap);/p6f_k0001_obj"), "p6f_k0001_o")
    root = ev("S3A List Object", 0, ObjectName="(p6f_ap1);/")
    assert ra.fm1_accepts({"operation": "ListObjectsV2", "key": "p6f_k0001"}, root)
    assert not ra.fm1_accepts({"operation": "HeadObject", "key": "p6f_k0001_obj"}, root)


def test_fm1_head_and_refused_get_take_only_what_the_known_operations_left() -> None:
    events = [ev("Read Object", 0, ObjectName="(ap);/k_obj"), ev("Read Object", 30, ObjectName="(ap);/k_obj")]
    ops = [op("get", "GetObject", "k_obj", 0), op("range", "RangeGetObject", "k_obj", 30), op("head", "HeadObject", "k_obj", 60)]
    got = ra.assign_fm1(ops, events)
    assert len(got["get"]) == 1 and len(got["range"]) == 1 and got["head"] == []


def test_an_event_outside_the_window_is_not_the_operations() -> None:
    events = [ev("Unlink Object", 6000, FileName="(v);/x")]
    rules = ra.FM2_RULES["4.1"]
    got = ra.assign([op("d", "Delete", "x", 0)], events, lambda o, e: ra.on_file(e, o["key"]) and bool(rules[o["operation"]](e)))
    assert got["d"] == []


ROLES = {"allowed": "p6f-ap-allowed-x", "denied": "p6f-ap-denied-x"}


def ct_ev(name: str, key: str, role: str, status: str, error: str | None = None) -> dict:
    e = {"eventName": name, "eventTime": "2026-11-26T03:56:58Z", "requestParameters": {"key": key},
         "userIdentity": {"type": "AssumedRole", "arn": f"arn:aws:sts::123456789012:assumed-role/{ROLES[role]}/s"},
         "additionalEventData": {"httpStatusCode": int(status)}}  # fmt: skip
    if error:
        e["errorCode"] = error
    return e


def test_fm1_ct_gets_of_one_key_in_one_second_take_their_own_principal_and_status() -> None:
    events = [ct_ev("GetObject", "p6f_k1_obj", "denied", "403", "AccessDenied"), ct_ev("GetObject", "p6f_k1_obj", "allowed", "206"),
              ct_ev("GetObject", "p6f_k1_obj", "allowed", "200"), ct_ev("GetObject", "p6f_k1_absent", "allowed", "404", "NoSuchKey")]
    ops = [{**op("g", "GetObject", "p6f_k1_obj", 0), "principal": "allowed"}, {**op("rg", "RangeGetObject", "p6f_k1_obj", 1), "principal": "allowed"},
           {**op("dg", "DeniedGetObject", "p6f_k1_obj", 2), "principal": "denied"}, {**op("nf", "GetObject404", "p6f_k1_absent", 3), "principal": "allowed"}]
    got = ra.assign_ct(ops, events, ROLES)
    assert [e.get("errorCode") for e in got["g"]] == [None] and got["g"][0]["additionalEventData"]["httpStatusCode"] == 200
    assert got["rg"][0]["additionalEventData"]["httpStatusCode"] == 206
    assert [e.get("errorCode") for e in got["dg"]] == ["AccessDenied"] and [e.get("errorCode") for e in got["nf"]] == ["NoSuchKey"]


def test_fm1_ct_a_prefix_key_or_another_role_is_not_a_match() -> None:
    events = [ct_ev("GetObject", "p6f_k1_obj_other", "allowed", "200"), ct_ev("GetObject", "p6f_k1_obj", "denied", "200")]
    got = ra.assign_ct([{**op("g", "GetObject", "p6f_k1_obj", 0), "principal": "allowed"}], events, ROLES)
    assert got["g"] == []
    assert ra.ct_principal_of({"userIdentity": {"arn": "arn:aws:iam::123456789012:user/x"}}, ROLES) is None
