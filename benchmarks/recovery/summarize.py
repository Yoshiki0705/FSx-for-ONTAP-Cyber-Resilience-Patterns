"""Aggregation of run records and the check of published numbers (Requirement 6.1, 6.5, 6.6, 6.8, P12).

Three jobs, kept apart on purpose:

* ``--build``: read raw records (the index chain must hold), group them, decide the evidence
  tier mechanically and write the public aggregate, only if the sanitiser scan finds nothing.
* ``--check``: compare numbers in the public documents with the *tracked* aggregate. It never reads
  raw records, so it runs in CI and in a worktree where ``.private/`` does not exist.
* ``--verify-source``: on the maintainer's machine, rebuild the aggregate from the raw records and
  require it to equal the tracked one.

A published number carries an HTML comment, for example ``31.4<!-- p5:<group>:median -->``; the
check parses that pair. The stat is ``min``, ``median``, ``max`` or ``n`` of the group's primary
timing.
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from benchmarks.recovery import common, sanitize, variance

logger = logging.getLogger(__name__)

REPO_ROOT = common.REPO_ROOT
RESULTS_DIR = REPO_ROOT / "benchmarks" / "recovery" / "results"
DEFAULT_DOCS = (
    REPO_ROOT / "docs" / "ja" / "recovery-measurement-results.md",
    REPO_ROOT / "docs" / "en" / "recovery-measurement-results.md",
)
PRIMARY_METRICS = (
    "s_restore_seconds", "s_rebuild_seconds", "backup_create_seconds", "clone_create_seconds", "initialize_seconds", "update_seconds", "restore_job_seconds",
    "lag_median_seconds",
)  # fmt: skip
NEEDS_FULL_CHECK = frozenset(
    {
        "volume-snapshot-restore", "restore-file", "snapshot-dir-copy", "backup-restore", "restore-testing",
        "reattach", "reattach-and-restore", "bump-and-reattach",
    }
)  # fmt: skip
STATS = ("min", "median", "max", "n")
_ANNOTATION = re.compile(r"(?P<number>-?\d+(?:\.\d+)?)\s*<!--\s*p5:(?P<group>[a-z0-9-]+)(?:@(?P<metric>[a-z0-9_]+))?:(?P<stat>min|median|max|n)\s*-->")
_RUN = re.compile(r"-(?P<run>r[0-9])-")


#: A later measurement of the same groups under its own MeasurementId (the second cross-file-system SnapMirror run) gets a suffix,
#: so its groups never merge with, widen or narrow the first run's groups of the same name.
LATER_RUN_SUFFIX = {"p5-m5-20261129": "run2"}


def group_key(record: Mapping[str, Any]) -> str:
    """The record's group, with the run suffix of a later run of the same measurement (``P5_M1_RUN=-r2`` writes ``<mid>-r2-...``), so a second run on
    another ONTAP release is its own group and never widens or narrows the first one."""
    base = str(record["variance"]["group"])
    tail = str(record["run_id"])[len(str(record["measurement_id"])):]
    m = _RUN.match(tail)
    key = f"{base}-{m['run']}" if m else base
    later = LATER_RUN_SUFFIX.get(str(record["measurement_id"]))
    return f"{key}-{later}" if later else key


def secondary_metrics(records: Sequence[Mapping[str, Any]], primary: str | None) -> dict[str, dict[str, Any]]:
    """Statistics of every other ``*_seconds`` timing the ok records carry (update, break, resync ...), each with its own n."""
    ok = [r for r in records if r["result"] == "ok" and not r.get("excluded_reason")]
    names = sorted({k for r in ok for k, v in (r.get("timings") or {}).items() if k.endswith("_seconds") and k != primary and isinstance(v, (int, float))})
    return {k: variance.group_stats([r["timings"][k] for r in ok if isinstance((r.get("timings") or {}).get(k), (int, float))]) for k in names}


class CheckError(ValueError):
    """A published number that the tracked aggregate does not support."""


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def load_records(raw_dir: Path, index_path: Path) -> list[dict[str, Any]]:
    """Read every record after the index chain verifies (a broken chain refuses the aggregate)."""
    entries = common.verify_index_chain(index_path, raw_dir)
    records = []
    for entry in entries:
        record = json.loads((raw_dir / entry["file"]).read_text(encoding="utf-8"))
        common.validate_record(record)
        records.append(record)
    return records


def _primary_metric(records: Sequence[Mapping[str, Any]]) -> str | None:
    for metric in PRIMARY_METRICS:
        if any(metric in (r.get("timings") or {}) for r in records):
            return metric
    return None


def _has_control(record: Mapping[str, Any]) -> bool:
    if record["variant"] == "capability-probe":
        return record.get("control") is True
    return record.get("control", True) is not False


def _full_check_ok(record: Mapping[str, Any]) -> bool:
    if record["variant"] not in NEEDS_FULL_CHECK:
        return True
    return any(c["name"] == "full_sha256_manifest" and c["ok"] for c in record["checks"])


# ---------------------------------------------------------------------------
# Aggregate
# ---------------------------------------------------------------------------


def build_aggregate(records: Sequence[Mapping[str, Any]], source_index_sha256: str) -> dict[str, Any]:
    """Group records and compute the public aggregate.

    Records whose caveats say the configuration was not controlled (for example an extra backup
    restored from an existing environment, or a destination file system whose load was not controlled)
    are listed as ``extra_points`` and never enter a group, so they cannot widen or narrow a baseline.
    Their own statistics are in ``extra_groups`` (always ``hypothesis``), so a document can cite them.
    """
    controlled = [r for r in records if not any("uncontrolled-configuration" == sanitize.caveat_code(c) for c in r.get("caveats", []))]
    extra = [r for r in records if r not in controlled]
    return {
        "schema_version": "1",
        "source_index_sha256": source_index_sha256,
        "groups": _groups(controlled),
        "records": [sanitize.sanitize_record(r) for r in controlled],
        "extra_points": [sanitize.sanitize_record(r) for r in extra],
        "extra_groups": {g: {**e, "evidence_tier": "hypothesis", "tier_note": EXTRA_NOTE} for g, e in _groups(extra).items()},
    }


EXTRA_NOTE = "構成の一部を制御していない記録（caveat を参照）。基準の群とは比べない"


def _groups(records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Statistics per group (the run suffix of a later run makes its own group)."""
    by_group: dict[str, list[Mapping[str, Any]]] = {}
    for rec in records:
        key = group_key(rec)
        by_group.setdefault(key, []).append({**rec, "variance": {**rec["variance"], "group": key}} if key != rec["variance"]["group"] else rec)
    groups: dict[str, Any] = {}
    for group, recs in sorted(by_group.items()):
        metric = _primary_metric(recs)
        entry: dict[str, Any] = {"measurement": recs[0]["measurement"], "variant": recs[0]["variant"], "metric": metric}
        if metric:
            entry.update(variance.group_records(recs, metric=metric)[group])
            entry["metrics"] = secondary_metrics(recs, metric)
        else:
            entry.update({"n_attempted": len(recs), "n_ok": 0, "excluded": sum(1 for r in recs if r.get("excluded_reason"))})
        ok = [r for r in recs if r["result"] == "ok" and not r.get("excluded_reason")]
        tier, note = variance.evidence_tier(
            entry["n_ok"], bool(ok) and all(_full_check_ok(r) for r in ok), bool(ok) and all(_has_control(r) for r in ok)
        )
        entry["evidence_tier"], entry["tier_note"] = tier, note
        groups[group] = entry
    return groups


def write_aggregate(path: Path, aggregate: Mapping[str, Any]) -> None:
    """Write the aggregate, or raise (and write nothing) if the scan finds an identifier."""
    sanitize.write_public(path, aggregate)


# ---------------------------------------------------------------------------
# Check of published numbers (P12)
# ---------------------------------------------------------------------------


def _format_matches(text_number: str, value: float) -> bool:
    decimals = len(text_number.split(".", 1)[1]) if "." in text_number else 0
    return round(float(value), decimals) == float(text_number)


def check_documents(aggregate: Mapping[str, Any], docs: Iterable[Path]) -> list[str]:
    """Return one message per annotated number that the aggregate does not support."""
    problems: list[str] = []
    for doc in docs:
        text = doc.read_text(encoding="utf-8")
        for match in _ANNOTATION.finditer(text):
            group, stat, number, metric = match["group"], match["stat"], match["number"], match["metric"]
            line = text.count("\n", 0, match.start()) + 1
            entry = aggregate.get("groups", {}).get(group) or aggregate.get("extra_groups", {}).get(group)
            if entry is not None and metric:
                entry = (entry.get("metrics") or {}).get(metric)
                if entry is None:
                    problems.append(f"{doc.name}:{line}: {group} has no metric {metric}")
                    continue
            if entry is None:
                problems.append(f"{doc.name}:{line}: group {group} is not in the aggregate")
            elif stat not in entry:
                problems.append(f"{doc.name}:{line}: {group} has no {stat}")
            elif not _format_matches(number, entry[stat]):
                problems.append(f"{doc.name}:{line}: {number} differs from the aggregate ({group} {stat})")
    return problems


def merged_aggregate(paths: Iterable[Path]) -> dict[str, Any]:
    """Merge the groups of the tracked aggregates (a group name repeated across files is an error)."""
    groups: dict[str, Any] = {}
    extra: dict[str, Any] = {}
    for path in paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        for target, key in ((groups, "groups"), (extra, "extra_groups")):
            for name, entry in data.get(key, {}).items():
                if name in groups or name in extra:
                    raise CheckError(f"group {name} appears in more than one aggregate")
                target[name] = entry
    return {"groups": groups, "extra_groups": extra}


def run_check(aggregates: Sequence[Path] | None = None, docs: Sequence[Path] | None = None) -> list[str]:
    """``--check``: tracked aggregates against the documents. Reads no raw record."""
    agg_paths = list(aggregates) if aggregates is not None else sorted(RESULTS_DIR.glob("phase5-*.json"))
    doc_paths = [d for d in (docs if docs is not None else DEFAULT_DOCS) if d.exists()]
    return check_documents(merged_aggregate(agg_paths), doc_paths)


def verify_source(aggregate_path: Path, raw_dir: Path, index_path: Path) -> list[str]:
    """``--verify-source``: rebuild from raw records and compare with the tracked aggregate."""
    rebuilt = build_aggregate(load_records(raw_dir, index_path), common.index_sha256(index_path))
    tracked = json.loads(aggregate_path.read_text(encoding="utf-8"))
    problems = []
    for key in ("source_index_sha256", "groups", "records", "extra_points", "extra_groups"):
        if json.loads(json.dumps(rebuilt.get(key))) != tracked.get(key):
            problems.append(f"{key} differs between the raw records and {aggregate_path.name}")
    return problems


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def _all_raw_records() -> list[dict[str, Any]]:
    base = common.private_dir() / "measurements" / "phase5"
    records: list[dict[str, Any]] = []
    for index in sorted(base.glob("*/index.jsonl")):
        records += load_records(index.parent / "raw", index)
    return records


def _select(records: Sequence[Mapping[str, Any]], args: argparse.Namespace) -> list[Mapping[str, Any]]:
    out = []
    for rec in records:
        group = rec["variance"]["group"]
        if args.measurement and rec["measurement"] != args.measurement:
            continue
        if args.variant and rec["variant"] != args.variant:
            continue
        if args.size and f"-{args.size.lower()}-" not in group:
            continue
        if args.profile and f"-{args.profile.lower()}-" not in group:
            continue
        out.append(rec)
    return out


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point. Exit 0 on success; 1 when a check or a minimum count fails."""
    parser = argparse.ArgumentParser(description="Aggregate recovery measurements and check published numbers.")
    parser.add_argument("--check", action="store_true", help="check documents against the tracked aggregates")
    parser.add_argument("--aggregate", type=Path, action="append", help="tracked aggregate(s) for --check")
    parser.add_argument("--docs", type=Path, nargs="*", help="documents for --check")
    parser.add_argument("--build", nargs=2, metavar=("RAW_DIR", "INDEX"), help="build the public aggregate")
    parser.add_argument("--out", type=Path, help="output path for --build")
    parser.add_argument("--verify-source", nargs=3, metavar=("AGGREGATE", "RAW_DIR", "INDEX"))
    parser.add_argument("--measurement")
    parser.add_argument("--variant")
    parser.add_argument("--size", help="for example 10gib")
    parser.add_argument("--profile")
    parser.add_argument("--min-n", type=int, default=4)
    parser.add_argument("--extra", action="store_true", help="list uncontrolled extra points; they must not be in any group")
    parser.add_argument("--by-size", action="store_true")
    args = parser.parse_args(argv)

    try:
        if args.check:
            problems = run_check(args.aggregate, args.docs)
            for p in problems:
                print(p, file=sys.stderr)
            return 1 if problems else 0
        if args.build:
            raw_dir, index = Path(args.build[0]), Path(args.build[1])
            aggregate = build_aggregate(load_records(raw_dir, index), common.index_sha256(index))
            if not args.out:
                parser.error("--build needs --out")
            write_aggregate(args.out, aggregate)
            return 0
        if args.verify_source:
            problems = verify_source(Path(args.verify_source[0]), Path(args.verify_source[1]), Path(args.verify_source[2]))
            for p in problems:
                print(p, file=sys.stderr)
            return 1 if problems else 0
        records = _select(_all_raw_records(), args)
        aggregate = build_aggregate(records, "-")
        if args.extra:
            print(json.dumps({"extra_points": len(aggregate["extra_points"]), "groups": sorted(aggregate["groups"])}))
            return 0
        print(json.dumps(aggregate["groups"], indent=2, sort_keys=True))
        low = [g for g, e in aggregate["groups"].items() if e["n_ok"] < args.min_n]
        if not aggregate["groups"] or low:
            print(f"fewer than {args.min_n} usable runs: {low or 'no records'}", file=sys.stderr)
            return 1
        return 0
    except (common.RecordError, CheckError, sanitize.SanitizeError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
