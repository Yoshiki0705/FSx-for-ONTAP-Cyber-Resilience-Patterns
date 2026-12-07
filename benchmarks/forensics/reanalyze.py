"""Offline re-reading of FM1's and FM2's ONTAP audit side from the saved audit logs (no AWS or ONTAP call).

The first runs wrote their records before three reader faults were found:

* FM1 could not read the audit files over REST during its rounds (the multipart reply), so every record says the ONTAP side is
  unknown; the final audit files were exported at the teardown and are saved next to the records.
* The parser dropped attribute values, so the UID (``<Data Name="SubjectUnix" Uid="0" .../>``) looked absent.
* The match looked at ``ObjectName`` only; a rename names the file in ``OldPath``/``NewPath`` and an unlink in ``FileName``.
* FM2 compared the subject IP with an empty address (read from the state instead of ``run.json``).

Records are never overwritten. This writes ``reanalysis/<run_id>.json`` per record (the original's SHA-256, the files read, the
method) and ``reanalysis/summary.json``. A round whose own control events are not in the saved logs stays ``unknown``.
Run: ``python -m benchmarks.forensics.reanalyze --fm fm2 --client-address <ip>``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from benchmarks.forensics import audit_reader, correlate
from benchmarks.recovery.common import parse_utc, private_dir

TOLERANCE_SECONDS = 5.0
#: ONTAP audit event names that are the record of each FM1 probe (the saved logs, ONTAP 9.19.1P4). An operation not listed here
#: (HEAD, a 404 GET, a GET refused by IAM) takes any unclaimed event of its key, so that a record that does exist is never missed.
FM1_EVENT_NAMES: dict[str, frozenset[str]] = {
    "PutObject": frozenset({"Create Object", "Write Object"}),
    "MultipartUpload": frozenset({"Create Object", "Write Object"}),
    "GetObject": frozenset({"Read Object"}),
    "RangeGetObject": frozenset({"Read Object"}),
    "ListObjectsV2": frozenset({"S3A List Object"}),
    "DeniedListObjectsV2": frozenset({"S3A List Object"}),
    "DeleteObject": frozenset({"Unlink Object"}),
}
LIST_OPS = frozenset({"ListObjectsV2", "DeniedListObjectsV2"})


def _attrs(e: dict[str, Any]) -> str:
    return str(e.get("data", {}).get("Attributes", ""))


#: ONTAP audit events that are the record of each FM2 operation, per NFS version (the saved logs). All operations of a round fall
#: in about 25 ms, so a match by file and time alone gives every operation of a file all of that file's events; each operation
#: takes only its own kind. NFSv4.1 writes no ``Read Object``: a read is an ``Open Object`` without ``Create``, attributed by order.
FM2_RULES: dict[str, dict[str, Any]] = {
    "3": {
        "Create": lambda e: e.get("EventName") == "Create Object",
        "Write": lambda e: e.get("EventName") == "Write Object",
        "Read": lambda e: e.get("EventName") == "Read Object",
        "Rename": lambda e: e.get("EventName") == "Rename Object",
        "Chmod": lambda e: e.get("EventName") == "Set Object Attributes",
        "Chown": lambda e: e.get("EventName") == "Set Object Attributes",
        "Delete": lambda e: e.get("EventName") == "Unlink Object",
        "Stat": lambda e: e.get("EventName") in {"Get Object Attributes", "Read Object Attributes"},
        "DeniedRead": lambda e: "fail" in str(e.get("Result", "")).lower(),
    },
    "4.1": {
        "Create": lambda e: e.get("EventName") == "Open Object" and "Create" in _attrs(e),
        "Write": lambda e: e.get("EventName") == "Write Object",
        "Read": lambda e: e.get("EventName") in {"Read Object"} or (e.get("EventName") == "Open Object" and "Create" not in _attrs(e) and "fail" not in str(e.get("Result", "")).lower()),
        "Rename": lambda e: e.get("EventName") == "Rename Object",
        "Chmod": lambda e: e.get("EventName") == "Set Object Attributes",
        "Chown": lambda e: e.get("EventName") == "Set Object Attributes",
        "Delete": lambda e: e.get("EventName") == "Unlink Object",
        "Stat": lambda e: e.get("EventName") in {"Get Object Attributes", "Read Object Attributes"},
        "DeniedRead": lambda e: "fail" in str(e.get("Result", "")).lower(),
    },
}


def on_file(e: dict[str, Any], key: str) -> bool:
    """The event names exactly this file (a path field ends with ``/<key>``), not another file that shares the prefix."""
    return any(str(e.get("data", {}).get(f) or "").endswith("/" + key) for f in audit_reader.PATH_FIELDS)


def assign(ops: list[dict[str, Any]], events: list[dict[str, Any]], accepts: Any) -> dict[str, list[dict[str, Any]]]:
    """Each operation, in send order, takes the nearest unclaimed event that ``accepts(op, event)`` (a multipart upload takes all)."""
    claimed: set[int] = set()
    out: dict[str, list[dict[str, Any]]] = {o["run_id"]: [] for o in ops}
    for op in sorted(ops, key=lambda o: (o.get("rank", 0), o["sent_at"])):
        sent, returned = parse_utc(op["sent_at"]), parse_utc(op["returned_at"])
        cands = sorted((d, i) for i, e in enumerate(events) if i not in claimed and accepts(op, e) for d in [near(e, sent, returned)] if d is not None)
        for _, i in (cands if op.get("take_all") else cands[:1]):
            claimed.add(i)
            out[op["run_id"]].append(events[i])
    return out
CONTROL_OPS = ("PutObject", "GetObject")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_events(files: list[Path]) -> list[dict[str, Any]]:
    """Every event of the files, once (the same event appears in a staging copy and the final export)."""
    seen: dict[tuple[Any, ...], dict[str, Any]] = {}
    for f in files:
        for e in audit_reader.parse_audit_xml(f.read_bytes()):
            key = (e.get("time"), e.get("EventID"), e.get("EventName"), e.get("Computer"), json.dumps(e.get("data", {}), sort_keys=True))
            seen.setdefault(key, e)
    return sorted(seen.values(), key=lambda e: e.get("time") or "")


def svm_of(event: dict[str, Any]) -> str:
    return str(event.get("Computer", "")).rsplit("/", 1)[-1]


def near(event: dict[str, Any], sent: datetime, returned: datetime) -> float | None:
    t = event.get("time_utc")
    if t is None:
        return None
    d = abs(correlate.distance_to_interval(t, sent, returned))
    return d if d <= TOLERANCE_SECONDS else None


def fm1_accepts(op: dict[str, Any], e: dict[str, Any]) -> bool:
    if op["operation"] in LIST_OPS:  # a list is recorded on the volume root, not on a key
        return e.get("EventName") == "S3A List Object" and str(e.get("data", {}).get("ObjectName", "")).endswith(";/")
    names = FM1_EVENT_NAMES.get(op["operation"])
    return on_file(e, op["key"]) and (names is None or e.get("EventName") in names)


def assign_fm1(ops: list[dict[str, Any]], events: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Probes with a known event name first, then the others (HEAD, 404, refused GET), which can only take what is left."""
    ranked = [{**o, "rank": 0 if o["operation"] in FM1_EVENT_NAMES else 1, "take_all": o["operation"] == "MultipartUpload"} for o in ops]
    return assign(ranked, events, fm1_accepts)


def event_summary(hits: list[dict[str, Any]], sent: datetime, returned: datetime) -> dict[str, Any]:
    t = hits[0]["time_utc"] if hits else None
    return {
        "audit_events_matched": len(hits),
        "event_names": sorted({str(e.get("EventName")) for e in hits}),
        "sources": sorted({str(e.get("Source")) for e in hits}),
        "results": sorted({str(e.get("Result")) for e in hits}),
        "uids": sorted({u for e in hits for u in [audit_reader.unix_uid(e)] if u is not None}),
        "subject_user_names": sorted({str(e["data"]["SubjectUserName"]) for e in hits if e.get("data", {}).get("SubjectUserName")}),
        "fields_observed": audit_reader.observed_fields(hits),
        "ontap_audit_time_outside_interval_ms": round(1000 * correlate.distance_to_interval(t, sent, returned), 1) if t else None,
        "ontap_audit_event_time_at": t.isoformat() if t else None,
    }


def write(out_dir: Path, rec_path: Path, rec: dict[str, Any], body: dict[str, Any], files: list[Path], method: str) -> dict[str, Any]:
    out = {
        "schema": "p6-reanalysis/1", "reanalysis_of": rec["run_id"], "original_file": rec_path.name, "original_sha256": sha256(rec_path),
        "measurement": rec["measurement"], "operation": rec["config"].get("operation"), "configuration": rec["config"].get("configuration"),
        "nfs_version": rec["config"].get("nfs_version"), "repetition": rec["config"].get("repetition"), "principal": rec["config"].get("principal"),
        "original_result": rec["result"], "original_checks": [c["name"] for c in rec["checks"]],
        "audit_files": [{"name": f.name, "sha256": sha256(f)} for f in files], "method": method, **body,
    }  # fmt: skip
    path = out_dir / f"{rec['run_id']}.json"
    if path.exists():
        raise RuntimeError(f"{path.name} exists; a re-reading is written once")
    path.write_text(json.dumps(out, indent=1, sort_keys=True, default=str) + "\n")
    return out


def fm1(base: Path) -> list[dict[str, Any]]:
    files = sorted(base.glob("audit-*.xml"))
    events = load_events(files)
    recs = [(p, json.loads(p.read_text())) for p in sorted((base / "raw").glob("*.json"))]
    recs = [(p, r) for p, r in recs if r.get("variant") == "ap-probe"]
    rounds: dict[tuple[str, str], list[tuple[Path, dict[str, Any]]]] = {}
    for p, r in recs:
        rounds.setdefault((r["config"]["configuration"], r["run_id"].rsplit("-r", 1)[-1]), []).append((p, r))
    out_dir = base / "reanalysis"
    out_dir.mkdir(exist_ok=True)
    written = []
    for (config, _tail), items in sorted(rounds.items()):
        svm = "fsxsvm03" if config == "unix" else "p6f_svm1"
        mine = [e for e in events if svm_of(e) == svm]
        ops = [{"run_id": r["run_id"], "operation": r["config"]["operation"], "key": r["config"]["probe_id"], "sent_at": r["timings"]["probe_sent_at"],
                "returned_at": r["timings"]["probe_returned_at"]} for _, r in items]  # fmt: skip
        got = assign_fm1(ops, mine)
        covered = all(got.get(o["run_id"]) for o in ops if o["operation"] in CONTROL_OPS)
        for p, r in items:
            op = next(o for o in ops if o["run_id"] == r["run_id"])
            hits = got[r["run_id"]]
            body = event_summary(hits, parse_utc(op["sent_at"]), parse_utc(op["returned_at"]))
            body["ontap_audit"] = ("recorded" if hits else "not_recorded") if covered else "unknown"
            body["log_covers_round"] = covered
            written.append(write(out_dir, p, r, body, files, "fm1: events of the configuration's SVM, matched by key path fields (or the volume root for a list), name and time (5 s), one event per probe"))
    return written


def fm2(base: Path, client_address: str) -> list[dict[str, Any]]:
    from benchmarks.forensics import fm2_file_audit  # noqa: PLC0415
    files = sorted(base.glob("audit-*.xml"))
    events = load_events(files)
    recs = [(p, json.loads(p.read_text())) for p in sorted((base / "raw").glob("*.json"))]
    recs = [(p, r) for p, r in recs if str(r.get("variant", "")).startswith("nfs-audit-")]
    out_dir = base / "reanalysis"
    out_dir.mkdir(exist_ok=True)
    by_round: dict[tuple[str, int], list[tuple[Path, dict[str, Any]]]] = {}
    for p, r in recs:
        by_round.setdefault((r["config"]["nfs_version"], r["config"]["repetition"]), []).append((p, r))
    written = []
    for _, items in sorted(by_round.items()):
        version = items[0][1]["config"]["nfs_version"]
        rules = FM2_RULES[version]
        ops = [{"run_id": r["run_id"], "operation": r["config"]["operation"], "key": r["config"]["probe_id"], "sent_at": r["timings"]["probe_sent_at"],
                "returned_at": r["timings"]["probe_returned_at"]} for _, r in items]  # fmt: skip
        got = assign(ops, events, lambda op, e: on_file(e, op["key"]) and bool(rules[op["operation"]](e)))
        covered = any(got.get(o["run_id"]) for o in ops if o["operation"] == "Create")
        for p, r in items:
            op = next(o for o in ops if o["run_id"] == r["run_id"])
            hits = got[r["run_id"]]
            body = event_summary(hits, parse_utc(op["sent_at"]), parse_utc(op["returned_at"]))
            body["ontap_audit"] = ("recorded" if hits else "not_recorded") if covered else "unknown"
            body["log_covers_round"] = covered
            body["client_address_present"] = any(fm2_file_audit.has_address(e, client_address) for e in hits) if hits else None
            if r["config"]["operation"] == "DeniedRead":
                body["failure_recorded"] = fm2_file_audit.failure_recorded(hits)
            written.append(write(out_dir, p, r, body, files, "fm2: events of the saved files on exactly this file (path fields), of this operation's kind (FM2_RULES), within 5 s, one per operation in send order; UID from SubjectUnix's Uid attribute"))
    return written


def cli_lookup(name: str, start: datetime, end: datetime) -> Any:
    import subprocess  # noqa: PLC0415
    proc = subprocess.run(["aws", "cloudtrail", "lookup-events", "--region", "ap-northeast-1", "--output", "json", "--lookup-attributes",  # noqa: S603, S607
                           f"AttributeKey=EventName,AttributeValue={name}", "--start-time", start.isoformat(), "--end-time", end.isoformat()],
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True)  # fmt: skip
    return json.loads(proc.stdout)


def jst_period(started_at: str) -> str:
    """``evening`` (JST 17-23 h) or ``morning`` (JST 6-11 h) of an FM4 step, from its UTC start; anything else is ``other``."""
    hour = (parse_utc(started_at).hour + 9) % 24
    return "evening" if 17 <= hour <= 23 else "morning" if 6 <= hour <= 11 else "other"


def fsx_tags(base: Path, fm: str, period: str = "evening") -> list[dict[str, Any]]:
    """FM3's four tag probes and FM4's twenty of one period (evening or morning): the CloudTrail events, looked up by event name and request ARN (the runs looked
    them up by resource name, which FSx's tag events do not carry). The calls' times are the saved ones (1 s resolution)."""
    from datetime import timedelta  # noqa: PLC0415

    from benchmarks.forensics import fm4_time  # noqa: PLC0415
    from benchmarks.forensics.runner import fsx_tag_events_from  # noqa: PLC0415
    state = json.loads((base / f"state-{fm}.json").read_text())
    arn = state["symbols"]["<volume-arn>"]
    if fm == "fm3":
        calls = [(parse_utc(c["sent"]), parse_utc(c["returned"]), f"tag-r{c['n']:02d}") for c in state["fsx_calls"]]
    else:
        steps = json.loads((base / "results-fm4.json").read_text())
        steps = steps if isinstance(steps, list) else steps.get("steps", [])
        tags = [r for r in steps if str(r.get("label", "")).startswith("fm4-fsx-tag-") and r.get("outcome") == "ok" and jst_period(r["started_at"]) == period]
        calls = [(parse_utc(r["started_at"]), parse_utc(r["started_at"]) + timedelta(seconds=float(r["duration_seconds"])), f"{period}-tag-{r['label'].rsplit('-', 1)[-1]}") for r in tags]
    start, end = calls[0][0] - timedelta(minutes=5), calls[-1][1] + timedelta(minutes=10)
    events = [e for e in fsx_tag_events_from(lambda n: cli_lookup(n, start, end), arn) if e.get("eventName") == "TagResource"]
    claimed: set[int] = set()
    rows, diffs = [], []
    for sent, returned, tag in calls:
        cands = sorted((abs(correlate.distance_to_interval(parse_utc(str(e["eventTime"])), sent, returned)), i) for i, e in enumerate(events) if i not in claimed)
        hit = None
        if cands and cands[0][0] <= 120:
            claimed.add(cands[0][1])
            hit = events[cands[0][1]]
        d = fm4_time.signed_difference(parse_utc(str(hit["eventTime"])), sent, returned) if hit else None
        if d is not None:
            diffs.append(d)
        rows.append({"call": tag, "sent": sent.isoformat(), "returned": returned.isoformat(), "cloudtrail_recorded": hit is not None,
                     "event_time": hit["eventTime"] if hit else None, "signed_difference_seconds": d,
                     "fields": sorted(k for k in ("userIdentity", "sourceIPAddress", "eventTime", "requestParameters", "userAgent") if hit and hit.get(k) is not None)})  # fmt: skip
    out = {"schema": "p6-reanalysis/1", "measurement": fm.upper(), "kind": "fsx-tag", "period": None if fm == "fm3" else period, "resource": "test volume (ARN in state)",
           "method": "lookup-events by EventName TagResource, filtered by eventSource fsx.amazonaws.com and requestParameters.resourceARN; nearest event within 120 s, one per call",
           "calls": rows, "n_recorded": sum(r["cloudtrail_recorded"] for r in rows), "n_calls": len(rows),
           "differences": fm4_time.stats(diffs) if diffs else None,
           "window": fm4_time.window_for(diffs, fm4_time.RESOLUTION_SECONDS["cloudtrail"], 1.0) if diffs else None,
           "caveats": ["the calls' times were saved at 1 s resolution, so each difference carries up to 1 s more error than the morning's (which keep milliseconds)",
                       "CloudTrail eventTime has 1 s resolution"]}  # fmt: skip
    out_dir = base / "reanalysis"
    out_dir.mkdir(exist_ok=True)
    path = out_dir / f"{fm}-fsx-tag{'' if fm == 'fm3' else '-' + period}.json"
    if path.exists():
        raise RuntimeError(f"{path.name} exists; a re-reading is written once")
    path.write_text(json.dumps(out, indent=1, sort_keys=True, default=str) + "\n")
    return rows


def trail_counts(records: list[dict[str, Any]], file_times: dict[int, datetime]) -> dict[str, Any]:
    """Requirement 10.2: per event name, the resource types, identity, request and additional-data fields, error codes and readOnly
    of the access-point data events; and the reference delay distribution (file-name time minus eventTime, Requirement 10.6)."""
    from benchmarks.forensics import cloudtrail_reader as ct  # noqa: PLC0415
    per: dict[str, dict[str, Counter[str]]] = {}
    delays: list[float] = []
    n = 0
    for i, e in enumerate(records):
        if "AWS::S3::AccessPoint" not in ct.resource_types(e):
            continue
        n += 1
        c = per.setdefault(str(e.get("eventName")), {k: Counter() for k in ("count", "resource_types", "identity", "request_keys", "additional_keys", "error_code", "read_only", "http_status")})
        c["count"]["n"] += 1
        c["resource_types"].update(sorted(ct.resource_types(e)))
        ui = e.get("userIdentity") or {}
        c["identity"][f"{ui.get('type')}{'+sessionContext' if ui.get('sessionContext') else ''}"] += 1
        c["request_keys"].update(sorted((e.get("requestParameters") or {}).keys()))
        ad = e.get("additionalEventData") or {}
        c["additional_keys"].update(sorted(ad.keys()))
        c["http_status"][str(ad.get("httpStatusCode") or (e.get("responseElements") or {}).get("httpStatusCode") or "-")] += 1
        c["error_code"][str(e.get("errorCode") or "-")] += 1
        c["read_only"][str(e.get("readOnly"))] += 1
        if i in file_times:
            delays.append((file_times[i] - ct.event_time(e)).total_seconds())
    from benchmarks.forensics import fm4_time  # noqa: PLC0415
    return {"access_point_events": n, "by_event_name": {k: {f: dict(v) for f, v in c.items()} for k, v in sorted(per.items()) for c in [v]},
            "file_name_time_minus_event_time_seconds": fm4_time.stats(delays) if delays else None}  # fmt: skip


def trail_day(base: Path, start: datetime, end: datetime, label: str) -> dict[str, Any]:
    """Read the existing trail's files for [start, end) (read only) and write ``reanalysis/trail-<label>.json``."""
    import subprocess  # noqa: PLC0415
    from datetime import timedelta  # noqa: PLC0415

    from benchmarks.forensics import cloudtrail_reader as ct  # noqa: PLC0415
    def cli(*argv: str) -> Any:
        proc = subprocess.run(["aws", *argv, "--region", "ap-northeast-1", "--output", "json"], stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True)  # noqa: S603, S607
        return json.loads(proc.stdout) if proc.stdout.strip() else {}
    trail = cli("cloudtrail", "describe-trails", "--trail-name-list", "data-events-s3-accesspoints-maru")["trailList"][0]
    bucket, prefix = trail["S3BucketName"], trail.get("S3KeyPrefix") or ""
    account = cli("sts", "get-caller-identity")["Account"]
    import boto3  # noqa: PLC0415
    s3 = boto3.client("s3", region_name="ap-northeast-1")
    records: list[dict[str, Any]] = []
    file_times: dict[int, datetime] = {}
    files = 0
    day = start
    while day < end:
        for item in ct.list_log_keys(s3, bucket, ct.day_prefix(prefix, account, "ap-northeast-1", day)):
            _, ftime = ct.parse_log_key(item["key"])
            if not (start <= ftime < end + timedelta(minutes=20)):
                continue
            files += 1
            for e in ct.fetch_records(s3, bucket, item["key"]):
                if start <= ct.event_time(e) < end:
                    file_times[len(records)] = ftime
                    records.append(e)
        day += timedelta(days=1)
    out = {"schema": "p6-reanalysis/1", "measurement": "FM1", "kind": "existing-trail-read", "window": [start.isoformat(), end.isoformat()],
           "region": "ap-northeast-1", "trails": 1, "log_files": files, "events_in_window": len(records), **trail_counts(records, file_times),
           "caveats": ["additionalEventData startTime and endTime are not in CloudTrail's record-contents documentation; observed only, and could disappear in a later change",
                       "the file-name time is the delivery time rounded down to the minute, so file-name time minus eventTime reads up to about 60 s small (documented)"]}  # fmt: skip
    path = base / "reanalysis" / f"trail-{label}.json"
    if path.exists():
        raise RuntimeError(f"{path.name} exists; a reading is written once")
    path.write_text(json.dumps(out, indent=1, sort_keys=True, default=str) + "\n")
    return out


#: The HTTP status that tells two GetObject calls of one key by one principal apart (both fall in the same second).
FM1_GET_STATUS = {"GetObject": "200", "RangeGetObject": "206", "GetObject404": "404"}


def role_name(arn: str) -> str:
    """``arn:aws:iam::<acct>:role/<name>`` -> ``<name>``."""
    return arn.rsplit("/", 1)[-1]


def ct_principal_of(event: dict[str, Any], roles: dict[str, str]) -> str | None:
    """``allowed`` / ``denied`` from the event's assumed-role ARN (``assumed-role/<role>/<session>``), or ``None``."""
    arn = str((event.get("userIdentity") or {}).get("arn") or "")
    parts = arn.split("/")
    name = parts[1] if len(parts) >= 3 and parts[0].endswith(":assumed-role") else ""
    return next((p for p, r in roles.items() if r == name), None)


def ct_accepts(op: dict[str, Any], e: dict[str, Any], roles: dict[str, str]) -> bool:
    """This operation's record: the event name, the exact key (the prefix for a list), the principal, and for a GetObject the status."""
    from benchmarks.forensics.fm1_s3ap import EVENT_NAMES  # noqa: PLC0415
    params = e.get("requestParameters") or {}
    key = str(params.get("key") or params.get("prefix") or "")
    if e.get("eventName") not in EVENT_NAMES[op["operation"]] or key != op["key"] or ct_principal_of(e, roles) != op["principal"]:
        return False
    want = FM1_GET_STATUS.get(op["operation"]) if op["principal"] == "allowed" else None
    return want is None or str((e.get("additionalEventData") or {}).get("httpStatusCode") or "") == want


def assign_ct(ops: list[dict[str, Any]], events: list[dict[str, Any]], roles: dict[str, str]) -> dict[str, list[dict[str, Any]]]:
    """Each operation, in send order, takes the nearest accepted event within 5 s that no other operation took (a multipart upload takes all)."""
    from benchmarks.forensics import cloudtrail_reader as ct  # noqa: PLC0415
    claimed: set[int] = set()
    out: dict[str, list[dict[str, Any]]] = {}
    for op in sorted(ops, key=lambda o: o["sent_at"]):
        sent, returned = parse_utc(op["sent_at"]), parse_utc(op["returned_at"])
        found = sorted(
            (abs(correlate.distance_to_interval(ct.event_time(e), sent, returned)), i)
            for i, e in enumerate(events)
            if i not in claimed and ct_accepts(op, e, roles)
        )
        found = [(d, i) for d, i in found if d <= TOLERANCE_SECONDS]
        take = found if op["operation"] == "MultipartUpload" else found[:1]
        claimed.update(i for _, i in take)
        out[op["run_id"]] = [events[i] for _, i in take]
    return out


def ct_event_summary(hits: list[dict[str, Any]], sent: datetime, returned: datetime) -> dict[str, Any]:
    from benchmarks.forensics import cloudtrail_reader as ct  # noqa: PLC0415
    t = ct.event_time(hits[0]) if hits else None
    ft = parse_utc(hits[0]["_file_time"]) if hits and hits[0].get("_file_time") else None
    return {
        "cloudtrail_log_file": hits[0].get("_file") if hits else None,
        "cloudtrail_logfile_available_at": ft.isoformat().replace("+00:00", "Z") if ft else None,
        "cloudtrail_delivery_seconds": round(max(0.0, (ft - t).total_seconds()), 3) if ft and t else None,
        "ct_events_matched": len(hits),
        "event_names": sorted({str(e.get("eventName")) for e in hits}),
        "error_codes": sorted({str(e.get("errorCode") or "-") for e in hits}),
        "http_status": sorted({str((e.get("additionalEventData") or {}).get("httpStatusCode") or "-") for e in hits}),
        "fields_observed": sorted({f for e in hits for f in ct.fields_observed(e) if not f.startswith("_")}),
        "cloudtrail_event_time_at": t.isoformat().replace("+00:00", "Z") if t else None,
        "cloudtrail_event_time_outside_interval_ms": round(1000 * correlate.distance_to_interval(t, sent, returned), 1) if t else None,
    }


def fm1_ct(base: Path, trail_dir: Path) -> list[dict[str, Any]]:
    """FM1's CloudTrail side again, from the existing trail's files saved for the window (read only).

    The runs matched an operation to an event by name, key prefix and time. The probes of a round fall in the same second and
    share a key, so a refused GetObject could take the allowed one's event and the other way round (the observed fields then
    showed ``errorCode`` on an allowed call). This matches by the exact key, the principal's role and, between the allowed
    GetObject calls of one key, the HTTP status; writes ``reanalysis/<run_id>.ct.json`` and ``reanalysis/ct-summary.json``.
    """
    import gzip  # noqa: PLC0415

    from benchmarks.forensics import cloudtrail_reader as ct  # noqa: PLC0415
    state = json.loads((base / "state-fm1.json").read_text())
    roles = {p: role_name(state["symbols"][f"<{p}-role-arn>"]) for p in ("allowed", "denied")}
    from datetime import UTC  # noqa: PLC0415

    files = sorted(trail_dir.glob("*.json.gz"))
    # The file's modification time is the object's LastModified (``aws s3 sync`` sets it); the runs took the delivery time from the same value.
    events = [
        {**e, "_file": f.name, "_file_time": datetime.fromtimestamp(f.stat().st_mtime, UTC).isoformat()}
        for f in files
        for e in ct.select_probe_events(ct.read_records(f.read_bytes()), "p6f_k")
    ]
    events.sort(key=lambda e: (str(e.get("eventTime")), str(e.get("eventID"))))
    out_dir = base / "reanalysis"
    saved = out_dir / "ct-probe-events.jsonl.gz"
    if not saved.exists():
        saved.write_bytes(gzip.compress("".join(json.dumps(e, sort_keys=True) + "\n" for e in events).encode()))
    recs = [(p, json.loads(p.read_text())) for p in sorted((base / "raw").glob("*.json"))]
    recs = [(p, r) for p, r in recs if r.get("variant") == "ap-probe"]
    ops = [{"run_id": r["run_id"], "operation": r["config"]["operation"], "key": r["config"]["probe_id"], "principal": r["config"]["principal"],
            "sent_at": r["timings"]["probe_sent_at"], "returned_at": r["timings"]["probe_returned_at"]} for _, r in recs]  # fmt: skip
    got = assign_ct(ops, events, roles)
    rows = []
    for p, r in recs:
        op = next(o for o in ops if o["run_id"] == r["run_id"])
        body = ct_event_summary(got[r["run_id"]], parse_utc(op["sent_at"]), parse_utc(op["returned_at"]))
        body["original_ct_fields_observed"] = (r["config"].get("fields_observed") or {}).get("cloudtrail", [])
        body["fields_changed"] = body["fields_observed"] != body["original_ct_fields_observed"]
        out = {
            "schema": "p6-reanalysis/1", "reanalysis_of": r["run_id"], "original_file": p.name, "original_sha256": sha256(p), "measurement": "FM1",
            "operation": op["operation"], "configuration": r["config"].get("configuration"), "principal": op["principal"], "original_result": r["result"],
            "trail_files": len(files), "probe_events_file": {"name": saved.name, "sha256": sha256(saved)},
            "method": "fm1-ct: events of the existing trail's files for the window with a p6f_k key; exact key (prefix for a list), event name, the role of userIdentity.arn, "
                      "and the HTTP status between the allowed GetObject calls of one key; nearest within 5 s, one per operation in send order",
            **body,
        }  # fmt: skip
        path = out_dir / f"{r['run_id']}.ct.json"
        if path.exists():
            raise RuntimeError(f"{path.name} exists; a re-reading is written once")
        path.write_text(json.dumps(out, indent=1, sort_keys=True, default=str) + "\n")
        rows.append(out)
    c: Counter[tuple[Any, ...]] = Counter()
    for row in rows:
        c[(row["configuration"], row["operation"], row["original_result"], ",".join(row["error_codes"]), ",".join(row["http_status"]), "errorCode" in row["fields_observed"], row["ct_events_matched"])] += 1
    s = {"rows": [{"configuration": k[0], "operation": k[1], "original_result": k[2], "error_codes": k[3], "http_status": k[4], "error_code_field": k[5], "ct_events_matched": k[6], "n": n}
                  for k, n in sorted(c.items(), key=str)], "fields_changed": sum(r["fields_changed"] for r in rows), "n": len(rows)}  # fmt: skip
    (out_dir / "ct-summary.json").write_text(json.dumps(s, indent=1, sort_keys=True) + "\n")
    return rows


def summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    c: Counter[tuple[Any, ...]] = Counter()
    for r in rows:
        c[(r.get("configuration") or r.get("nfs_version"), r["operation"], r["ontap_audit"], ",".join(r["event_names"]))] += 1
    return {"rows": [{"group": k[0], "operation": k[1], "ontap_audit": k[2], "event_names": k[3], "n": n} for k, n in sorted(c.items(), key=str)]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--fm", choices=["fm1", "fm2", "fm3-fsx", "fm4-fsx", "fm1-trail", "fm1-ct"], required=True)
    ap.add_argument("--period", choices=["evening", "morning"], default="evening", help="FM4's period (fm4-fsx)")
    ap.add_argument("--mid-date", default="20261122")
    ap.add_argument("--client-address", default="", help="the Measurement_Client's private address (FM2)")
    ap.add_argument("--trail-dir", type=Path, help="the trail's log files for the window, downloaded read only (fm1-ct)")
    args = ap.parse_args(argv)
    fm = args.fm.split("-")[0]
    base = private_dir() / "measurements" / "phase6" / f"p6-{fm}-{args.mid_date}"
    if args.fm == "fm1-ct":
        if not args.trail_dir:
            ap.error("fm1-ct needs --trail-dir")
        rows = fm1_ct(base, args.trail_dir)
        print(json.dumps(json.loads((base / "reanalysis" / "ct-summary.json").read_text()), indent=1))
        return 0 if rows else 1
    if args.fm == "fm1-trail":
        from datetime import UTC  # noqa: PLC0415
        for label, (a, b) in {"day-20261117": ("2026-11-17T00:00:00", "2026-11-18T00:00:00"), "window-20261125": ("2026-11-25T11:00:00", "2026-11-25T17:30:00")}.items():
            o = trail_day(base, datetime.fromisoformat(a).replace(tzinfo=UTC), datetime.fromisoformat(b).replace(tzinfo=UTC), label)
            print(label, "files", o["log_files"], "access point events", o["access_point_events"], "names", sorted(o["by_event_name"]), "delay", o["file_name_time_minus_event_time_seconds"])
        return 0
    if args.fm.endswith("-fsx"):
        rows = fsx_tags(base, fm, args.period)
        for r in rows:
            print(r["call"], r["cloudtrail_recorded"], r["event_time"], r["signed_difference_seconds"])
        return 0
    rows = fm1(base) if args.fm == "fm1" else fm2(base, args.client_address)
    s = summary(rows)
    (base / "reanalysis" / "summary.json").write_text(json.dumps(s, indent=1, sort_keys=True) + "\n")
    for row in s["rows"]:
        print(row["group"], row["operation"], row["ontap_audit"], row["event_names"] or "-", row["n"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
