"""Aggregation of the third pillar's records and the check of published numbers (Requirement 3.1, 6.2, 6.6, 6.7; P11, P12).

It reuses the second pillar's loading, grouping, statistics and annotation check, and adds the one rule that differs.

A *content* group (a test of whether something is recorded, and which fields it carries) is not a timing. It is
``verified`` only when every one of its runs is attempted, ok, backed by its control (``control: true`` and a
``control_ok`` check that is true), at least three in number, and **all of them agree** (the same set of check names
and the same observed fields). A group whose runs split is ``hypothesis`` and says so; a run whose control did not hold
never counts as ok. A timing group (a delay, a clock difference, a step's duration) uses the second pillar's rule
(``variance.evidence_tier``) with its own metrics; every other ``*_seconds`` timing goes to ``metrics``. A clock-pair run
times many operations and carries their statistics in ``variance``; a clock-offset run carries ``time_differences_ms``.
A repetition run again as ``<run_id>-a2`` replaces an earlier attempt that failed, which is counted as ``superseded`` only.

``--check`` reads only the tracked aggregates and the documents, never ``.private/``, so it runs in CI and in a worktree.
A published number is written ``31.4<!-- p6:<group>:median -->``.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from benchmarks.forensics import sanitize
from benchmarks.recovery import common, variance
from benchmarks.recovery import summarize as base

REPO_ROOT = common.REPO_ROOT
RESULTS_DIR = REPO_ROOT / "benchmarks" / "forensics" / "results"
DEFAULT_DOCS = (
    REPO_ROOT / "docs" / "ja" / "forensics-measurement-results.md",
    REPO_ROOT / "docs" / "en" / "forensics-measurement-results.md",
)
MIN_CONTENT_RUNS = 3  # Requirement 3.1: three runs, all the same, for a content claim
CONTENT_VARIANTS = frozenset(
    {
        "ap-probe", "nfs-audit-v3", "nfs-audit-v41", "mgmt-audit-change", "mgmt-audit-read", "fsx-api-change", "ems-diff",
        "login-probe", "capability-noop-patch", "capability-probe", "tamper-check", "clone-snapshot-hold",
    }
)  # fmt: skip
PRIMARY_METRICS = (
    "cloudtrail_delivery_seconds", "audit_readable_seconds", "clock_distance_seconds", "snapshot_create_seconds", "s_total_seconds",
    "s1_snapshot_seconds", "s3_clone_seconds", "s4_manifest_seconds",
)  # fmt: skip
CLOCK_PAIR_VARIANTS = frozenset({"clock-pair"})  # one run times many operations; its statistics are in ``variance`` (seconds)
TIME_DIFFERENCE_VARIANTS = frozenset({"clock-offset"})  # the differences are in ``config.time_differences_ms``
_ATTEMPT = re.compile(r"-a(?P<n>\d+)$")
_ANNOTATION = re.compile(r"(?P<number>-?\d+(?:\.\d+)?)\s*<!--\s*p6:(?P<group>[a-z0-9-]+)(?:@(?P<metric>[a-z0-9_]+))?:(?P<stat>min|median|max|n)\s*-->")


class CheckError(base.CheckError):
    """A published number that the tracked aggregate does not support."""


def _checks_ok(record: Mapping[str, Any]) -> bool:
    return bool(record.get("checks")) and all(c["ok"] for c in record["checks"])


def _control_ok(record: Mapping[str, Any]) -> bool:
    """The record's control held: ``control`` is true and a ``control_ok`` check exists and is true."""
    return record.get("control") is True and any(c["name"] == "control_ok" and c["ok"] for c in record.get("checks", []))


def counts_as_ok(record: Mapping[str, Any]) -> bool:
    """``result`` is ok, nothing excluded the run, every check is true, and (for a content variant) the control held (P11)."""
    if record["result"] != "ok" or record.get("excluded_reason") or not _checks_ok(record):
        return False
    return _control_ok(record) if record["variant"] in CONTENT_VARIANTS else True


def _outcome(record: Mapping[str, Any]) -> tuple[Any, ...]:
    """What a content run observed: its check names and the fields it saw. Two runs agree when these are equal."""
    names = tuple(sorted(c["name"] for c in record["checks"]))
    fields = json.dumps((record.get("config") or {}).get("fields_observed", {}), sort_keys=True)
    return names, fields


def content_tier(records: Sequence[Mapping[str, Any]]) -> tuple[str, str, dict[str, Any]]:
    """Decide the tier of a content group; returns ``(tier, note, detail)``.

    * no run that counts as ok: ``open``
    * ok runs fewer than three, or one run of the group did not count as ok, or the ok runs disagree: ``hypothesis``
    * every run counts as ok, at least three, all the same: ``verified``
    """
    ok = [r for r in records if counts_as_ok(r)]
    outcomes = {_outcome(r) for r in ok}
    detail: dict[str, Any] = {"n_attempted": len(records), "n_ok": len(ok), "distinct_outcomes": len(outcomes)}
    if not ok:
        return "open", "", detail
    names = sorted({c["name"] for r in ok for c in r["checks"]})
    detail["check_names"] = names
    if len(outcomes) > 1:
        return "hypothesis", f"{len(ok)} 回のうち結果が割れた（{len(outcomes)} 通り）", detail
    if len(ok) < len(records):
        return "hypothesis", f"{len(records)} 回のうち {len(ok)} 回だけが対照つきで成立した", detail
    if len(ok) < MIN_CONTENT_RUNS:
        return "hypothesis", f"n={len(ok)}（{MIN_CONTENT_RUNS} 回に満たない）", detail
    return "verified", "", detail


def _primary_metric(records: Sequence[Mapping[str, Any]]) -> str | None:
    for metric in PRIMARY_METRICS:
        if any(metric in (r.get("timings") or {}) for r in records):
            return metric
    return None


def superseded_run_ids(records: Iterable[Mapping[str, Any]]) -> set[str]:
    """Failed attempts that a later attempt of the same repetition replaced (``<run_id>-a2`` replaces ``<run_id>``).

    An earlier attempt is replaced only when it does not count as ok (for example its control did not hold) and a newer
    attempt exists; it is reported as ``superseded`` and does not enter ``n_attempted``, because the repetition was run
    again rather than given up. An earlier attempt that counts as ok is a measurement of its own and stays.
    """
    newest: dict[str, int] = {}
    parsed: list[tuple[Mapping[str, Any], str, int]] = []
    for rec in records:
        run_id = str(rec["run_id"])
        m = _ATTEMPT.search(run_id)
        base_id, n = (run_id[: m.start()], int(m["n"])) if m else (run_id, 1)
        parsed.append((rec, base_id, n))
        newest[base_id] = max(newest.get(base_id, 0), n)
    return {str(rec["run_id"]) for rec, base_id, n in parsed if n < newest[base_id] and not counts_as_ok(rec)}


def _clock_pair_entry(recs: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """A clock-pair group: each run times many operations and carries their statistics in ``variance`` (signed seconds).

    With one run the run's statistics are the group's. With more, ``min`` and ``max`` are the extremes and ``median``
    the median of the runs' medians (``median_of`` says so); ``n`` is the number of operations, ``n_ok`` of runs.
    """
    ok = [r for r in recs if counts_as_ok(r) and all(k in r["variance"] for k in ("min", "median", "max", "n"))]
    entry: dict[str, Any] = {"metric": "clock_difference_seconds", "n_attempted": len(recs), "n_ok": len(ok)}
    if ok:
        entry.update(
            {
                "n": sum(int(r["variance"]["n"]) for r in ok),
                "min": min(float(r["variance"]["min"]) for r in ok),
                "median": variance.group_stats([float(r["variance"]["median"]) for r in ok])["median"],
                "max": max(float(r["variance"]["max"]) for r in ok),
                "median_of": "operations" if len(ok) == 1 else "run medians",
            }
        )
    return entry


def _time_difference_entry(recs: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """A clock-offset group: the differences are in ``config.time_differences_ms``; each key becomes a ``<key>_ms`` metric."""
    ok = [r for r in recs if counts_as_ok(r)]
    values: dict[str, list[float]] = {}
    for rec in ok:
        for key, value in ((rec.get("config") or {}).get("time_differences_ms") or {}).items():
            if isinstance(value, (int, float)):
                values.setdefault(f"{key}_ms", []).append(float(value))
    metrics = {k: variance.group_stats(v) for k, v in sorted(values.items())}
    entry: dict[str, Any] = {"metric": None, "n_attempted": len(recs), "n_ok": len(ok), "metrics": metrics}
    return entry


REANALYSIS_CAVEAT = "the CloudTrail side was read again from the trail's saved files, matched by exact key, principal role and HTTP status (reanalysis)"
AUDIT_REANALYSIS_CAVEAT = "the ONTAP audit side was read again from the exported audit files: exact file, operation kind and time window, one event per operation (reanalysis)"
FSX_TAG_REANALYSIS_CAVEAT = "the CloudTrail side was looked up again by event name and resource ARN; the run had looked it up by resource name, which these events do not carry (reanalysis)"
LOGIN_REANALYSIS_CAVEAT = "the management audit was read again for messages whose user is the test account; the run had also counted another user's message that names it (reanalysis)"
#: Check names that an ONTAP-audit re-reading replaces (FM1 writes ``ontap_audit_*``, FM2 the shorter names).
_AUDIT_CHECKS = frozenset(
    {
        "ontap_audit_recorded", "ontap_audit_not_recorded", "audit_recorded", "audit_not_recorded", "uid_present", "uid_absent",
        "client_address_present", "client_address_absent", "failure_recorded", "failure_not_recorded",
    }
)  # fmt: skip


def _sha256(path: Path) -> str:
    import hashlib  # noqa: PLC0415

    return hashlib.sha256(path.read_bytes()).hexdigest()


def _replace_checks(rec: dict[str, Any], drop: Iterable[str], add: Iterable[str]) -> None:
    gone = set(drop)
    rec["checks"] = [c for c in rec["checks"] if c["name"] not in gone] + [{"name": n, "ok": True} for n in add]


def _audit_checks(rec: Mapping[str, Any], body: Mapping[str, Any]) -> list[str]:
    """The ONTAP-audit statements of a re-reading, in the record family's own names."""
    fm1 = any(c["name"].startswith("ontap_audit_") for c in rec["checks"]) or rec.get("variant") == "ap-probe"
    recorded = body["ontap_audit"] == "recorded"
    if fm1:
        return ["ontap_audit_recorded" if recorded else "ontap_audit_not_recorded"]
    out = ["audit_recorded" if recorded else "audit_not_recorded"]
    if recorded:
        out.append("uid_present" if body.get("uids") else "uid_absent")
        out.append("client_address_present" if body.get("client_address_present") else "client_address_absent")
    if "failure_recorded" in body:
        out.append("failure_recorded" if body["failure_recorded"] else "failure_not_recorded")
    return out


def apply_reanalysis(records: Sequence[Mapping[str, Any]], raw_dir: Path, reanalysis_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Put the re-readings of ``reanalysis/`` into the records they re-read (a copy; the raw records stay as written).

    Five kinds, each naming the records it re-read:

    * ``<run_id>.ct.json`` (FM1): ``config.fields_observed.cloudtrail``, ``config.ct_events_matched`` and the CloudTrail timings.
    * ``<run_id>.json`` with ``ontap_audit`` (FM1, FM2): the ONTAP-audit checks, ``config.fields_observed.ontap_audit`` and
      ``config.audit_events_matched``. A re-reading whose ``ontap_audit`` is ``unknown`` (the saved logs do not cover its round)
      changes nothing.
    * ``fm3-fsx-tag.json`` (FM3): ``fsx_event_recorded`` / ``fsx_event_not_recorded`` and the CloudTrail fields per call ``tag-rNN``.
    * ``fm3-login.json`` (FM3): ``login_audited`` / ``login_not_audited`` per run.
    * ``fm4-fsx-tag-<period>.json`` (FM4): the clock-pair statistics of ``fsx-tag-<period>`` (signed seconds).

    A per-record re-reading counts only if the raw file it names still has the SHA-256 it recorded; otherwise this raises. Every
    changed record gets a caveat naming the re-reading. Returns the records and ``{"files", "sha256", "records_changed"}``.
    """
    import hashlib  # noqa: PLC0415

    out = {str(r["run_id"]): json.loads(json.dumps(r)) for r in records}
    used: list[Path] = []
    changed: set[str] = set()

    def checked(body: Mapping[str, Any], path: Path) -> dict[str, Any] | None:
        run_id = str(body["reanalysis_of"])
        if run_id not in out:
            return None
        raw = raw_dir / str(body["original_file"])
        if _sha256(raw) != body["original_sha256"]:
            raise common.RecordError(f"{path.name}: {raw.name} changed after it was re-read")
        return out[run_id]

    for path in sorted(reanalysis_dir.glob("*.ct.json")):
        body = json.loads(path.read_text(encoding="utf-8"))
        rec = checked(body, path)
        if rec is None:
            continue
        cfg = rec.setdefault("config", {})
        cfg.setdefault("fields_observed", {})["cloudtrail"] = list(body["fields_observed"])
        cfg["ct_events_matched"] = body["ct_events_matched"]
        timings = rec.setdefault("timings", {})
        for key in ("cloudtrail_delivery_seconds", "cloudtrail_logfile_available_at", "cloudtrail_event_time_at"):
            if body.get(key) is not None:
                timings[key] = body[key]
        rec.setdefault("caveats", []).append(REANALYSIS_CAVEAT)
        used.append(path)
        changed.add(str(rec["run_id"]))

    for path in sorted(p for p in reanalysis_dir.glob("*.json") if not p.name.endswith(".ct.json")):
        body = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(body, dict) or "reanalysis_of" not in body or "ontap_audit" not in body:
            continue
        rec = checked(body, path)
        if rec is None or body["ontap_audit"] == "unknown":
            continue
        _replace_checks(rec, _AUDIT_CHECKS, _audit_checks(rec, body))
        cfg = rec.setdefault("config", {})
        cfg.setdefault("fields_observed", {})["ontap_audit"] = list(body.get("fields_observed") or [])
        cfg["audit_events_matched"] = body.get("audit_events_matched")
        rec.setdefault("caveats", []).append(AUDIT_REANALYSIS_CAVEAT)
        used.append(path)
        changed.add(str(rec["run_id"]))

    tag = reanalysis_dir / "fm3-fsx-tag.json"
    if tag.exists():
        body = json.loads(tag.read_text(encoding="utf-8"))
        calls = {str(c["call"]): c for c in body.get("calls", [])}
        for run_id, rec in out.items():
            if rec.get("variant") != "fsx-api-change":
                continue
            call = calls.get("tag-" + run_id.rsplit("-tag-", 1)[-1]) if "-tag-" in run_id else None  # ...-fsx-api-change-tag-r01 -> tag-r01
            if call is None:
                continue
            _replace_checks(rec, {"fsx_event_recorded", "fsx_event_not_recorded"}, ["fsx_event_recorded" if call["cloudtrail_recorded"] else "fsx_event_not_recorded"])
            rec.setdefault("config", {}).setdefault("fields_observed", {})["cloudtrail"] = list(call.get("fields") or [])
            rec.setdefault("caveats", []).append(FSX_TAG_REANALYSIS_CAVEAT)
            changed.add(run_id)
        used.append(tag)

    login = reanalysis_dir / "fm3-login.json"
    if login.exists():
        body = json.loads(login.read_text(encoding="utf-8"))
        for row in body.get("rows", []):
            rec = out.get(str(row["run_id"]))
            if rec is None:
                continue
            _replace_checks(rec, {"login_audited", "login_not_audited"}, ["login_audited" if row["login_audited"] else "login_not_audited"])
            rec.setdefault("caveats", []).append(LOGIN_REANALYSIS_CAVEAT)
            changed.add(str(row["run_id"]))
        used.append(login)

    for path in sorted(reanalysis_dir.glob("fm4-fsx-tag-*.json")):
        body = json.loads(path.read_text(encoding="utf-8"))
        diffs = body.get("differences") or {}
        targets = [r for r in out.values() if r.get("variant") == "clock-pair" and (r.get("config") or {}).get("probe_id") == f"fsx-tag-{body.get('period')}"]
        if not targets or not all(k in diffs for k in ("min", "median", "max", "n")):
            continue
        for rec in targets:
            rec["variance"] = {**rec["variance"], **{k: diffs[k] for k in ("min", "median", "max", "n")}}
            rec.setdefault("config", {})["time_differences_ms"] = {f"cloudtrail_{k}": round(1000 * float(diffs[k]), 1) for k in ("min", "median", "max")}
            rec.setdefault("caveats", []).append(FSX_TAG_REANALYSIS_CAVEAT + "; the calls' times were saved at 1 s resolution")
            changed.add(str(rec["run_id"]))
        used.append(path)

    digest = hashlib.sha256()
    for path in used:
        digest.update(path.name.encode() + b"\0" + path.read_bytes())
    meta = {"files": len(used), "sha256": digest.hexdigest(), "records_changed": len(changed)}
    return [out[str(r["run_id"])] for r in records], meta


def build_aggregate(records: Sequence[Mapping[str, Any]], source_index_sha256: str, reanalysis: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Group records and compute the public aggregate (records that were not controlled go to ``extra_points``)."""
    controlled = [r for r in records if not any(sanitize.base.caveat_code(c) == "uncontrolled-configuration" for c in r.get("caveats", []))]
    extra = [r for r in records if r not in controlled]
    replaced = superseded_run_ids(controlled)
    by_group: dict[str, list[Mapping[str, Any]]] = {}
    for rec in controlled:
        by_group.setdefault(rec["variance"]["group"], []).append(rec)
    groups: dict[str, Any] = {}
    for group, all_recs in sorted(by_group.items()):
        recs = [r for r in all_recs if str(r["run_id"]) not in replaced]
        entry: dict[str, Any] = {"measurement": recs[0]["measurement"], "variant": recs[0]["variant"]}
        usable = [r for r in recs if not r.get("excluded_reason")]
        entry["excluded"] = len(recs) - len(usable)
        entry["superseded"] = len(all_recs) - len(recs)
        if recs[0]["variant"] in CONTENT_VARIANTS:
            tier, note, detail = content_tier(usable)
            entry.update(detail)
            entry["metric"] = None
            entry["metrics"] = base.secondary_metrics([r for r in usable if counts_as_ok(r)], None)
        elif recs[0]["variant"] in CLOCK_PAIR_VARIANTS:
            entry.update(_clock_pair_entry(usable))
            tier, note = variance.evidence_tier(entry["n_ok"], True, entry["n_ok"] > 0)
        elif recs[0]["variant"] in TIME_DIFFERENCE_VARIANTS:
            entry.update(_time_difference_entry(usable))
            tier, note = variance.evidence_tier(entry["n_ok"], True, entry["n_ok"] > 0)
        else:
            metric = _primary_metric(recs)
            entry["metric"] = metric
            if metric:
                entry.update(variance.group_records(recs, metric=metric)[group])
                entry["metrics"] = base.secondary_metrics(recs, metric)
            else:
                entry.update({"n_attempted": len(recs), "n_ok": 0})
            ok = [r for r in usable if counts_as_ok(r)]
            tier, note = variance.evidence_tier(entry["n_ok"], True, bool(ok))
        entry["evidence_tier"], entry["tier_note"] = tier, note
        groups[group] = entry
    out: dict[str, Any] = {
        "schema_version": "1",
        "source_index_sha256": source_index_sha256,
        "groups": groups,
        "records": [sanitize.sanitize_record(r) for r in controlled],
        "extra_points": [sanitize.sanitize_record(r) for r in extra],
    }
    if reanalysis:
        out["reanalysis"] = dict(reanalysis)
    return out


def _load(raw_dir: Path, index: Path, reanalysis_dir: Path | None) -> dict[str, Any]:
    records: Sequence[Mapping[str, Any]] = base.load_records(raw_dir, index)
    meta = None
    if reanalysis_dir is not None:
        records, meta = apply_reanalysis(records, raw_dir, reanalysis_dir)
    return build_aggregate(records, common.index_sha256(index), meta)


def write_aggregate(path: Path, aggregate: Mapping[str, Any]) -> None:
    """Write the aggregate, or raise (and write nothing) if the extended scan finds an identifier."""
    sanitize.write_public(path, aggregate)


# --- check of published numbers (P12) --------------------------------------------------------------------------------


def check_documents(aggregate: Mapping[str, Any], docs: Iterable[Path]) -> list[str]:
    """One message per annotated number that the aggregate does not support (reads no raw record)."""
    problems: list[str] = []
    for doc in docs:
        text = doc.read_text(encoding="utf-8")
        for match in _ANNOTATION.finditer(text):
            group, stat, number, metric = match["group"], match["stat"], match["number"], match["metric"]
            line = text.count("\n", 0, match.start()) + 1
            entry = aggregate.get("groups", {}).get(group)
            if entry is not None and metric:
                entry = (entry.get("metrics") or {}).get(metric)
                if entry is None:
                    problems.append(f"{doc.name}:{line}: {group} has no metric {metric}")
                    continue
            if entry is None:
                problems.append(f"{doc.name}:{line}: group {group} is not in the aggregate")
            elif stat == "n" and "n" not in entry:
                if not base._format_matches(number, entry.get("n_ok", -1)):  # noqa: SLF001
                    problems.append(f"{doc.name}:{line}: {number} differs from the aggregate ({group} n_ok)")
            elif stat not in entry:
                problems.append(f"{doc.name}:{line}: {group} has no {stat}")
            elif not base._format_matches(number, entry[stat]):  # noqa: SLF001
                problems.append(f"{doc.name}:{line}: {number} differs from the aggregate ({group} {stat})")
    return problems


def merged_aggregate(paths: Iterable[Path]) -> dict[str, Any]:
    """Merge the groups of the tracked aggregates (a group name in two files is an error)."""
    groups: dict[str, Any] = {}
    for path in paths:
        for name, entry in json.loads(path.read_text(encoding="utf-8")).get("groups", {}).items():
            if name in groups:
                raise CheckError(f"group {name} appears in more than one aggregate")
            groups[name] = entry
    return {"groups": groups}


def run_check(aggregates: Sequence[Path] | None = None, docs: Sequence[Path] | None = None) -> list[str]:
    """``--check``: tracked aggregates against the documents. Needs no ``.private/`` and no raw record."""
    agg_paths = list(aggregates) if aggregates is not None else sorted(RESULTS_DIR.glob("phase6-*.json"))
    doc_paths = [d for d in (docs if docs is not None else DEFAULT_DOCS) if d.exists()]
    return check_documents(merged_aggregate(agg_paths), doc_paths)


def verify_source(aggregate_path: Path, raw_dir: Path, index_path: Path, reanalysis_dir: Path | None = None) -> list[str]:
    """``--verify-source``: rebuild from raw records (and the same re-readings) and compare with the tracked aggregate (the maintainer's machine)."""
    rebuilt = _load(raw_dir, index_path, reanalysis_dir)
    tracked = json.loads(aggregate_path.read_text(encoding="utf-8"))
    return [
        f"{key} differs between the raw records and {aggregate_path.name}"
        for key in ("source_index_sha256", "groups", "records", "extra_points", "reanalysis")
        if json.loads(json.dumps(rebuilt.get(key))) != tracked.get(key)
    ]


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point. ``--check`` exits 1 on a number the aggregate does not support."""
    parser = argparse.ArgumentParser(description="Aggregate forensics measurements and check published numbers.")
    parser.add_argument("--check", action="store_true", help="check documents against the tracked aggregates (reads no raw record)")
    parser.add_argument("--aggregate", type=Path, action="append")
    parser.add_argument("--docs", type=Path, nargs="*")
    parser.add_argument("--build", nargs=2, metavar=("RAW_DIR", "INDEX"))
    parser.add_argument("--out", type=Path)
    parser.add_argument("--verify-source", nargs=3, metavar=("AGGREGATE", "RAW_DIR", "INDEX"))
    parser.add_argument("--reanalysis", type=Path, help="a reanalysis/ directory whose <run_id>.ct.json re-readings replace the CloudTrail side")
    args = parser.parse_args(argv)
    try:
        if args.check:
            problems = run_check(args.aggregate, args.docs)
            for p in problems:
                print(p, file=sys.stderr)
            return 1 if problems else 0
        if args.build:
            if not args.out:
                parser.error("--build needs --out")
            raw_dir, index = Path(args.build[0]), Path(args.build[1])
            write_aggregate(args.out, _load(raw_dir, index, args.reanalysis))
            return 0
        if args.verify_source:
            problems = verify_source(Path(args.verify_source[0]), Path(args.verify_source[1]), Path(args.verify_source[2]), args.reanalysis)
            for p in problems:
                print(p, file=sys.stderr)
            return 1 if problems else 0
        parser.error("choose --check, --build or --verify-source")
    except (common.RecordError, CheckError, sanitize.SanitizeError, OSError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
