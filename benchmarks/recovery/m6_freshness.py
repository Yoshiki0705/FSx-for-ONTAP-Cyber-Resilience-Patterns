"""M6 (task 10.1): freshness of the newest recovery point, per source, read-only.

Sources: FSx backups (``describe-backups``), AWS Backup recovery points over every vault (the logically air-gapped vault included),
ONTAP Snapshots (REST ``create_time``, through the direct ONTAP client), SnapMirror ``lag_time`` (ONTAP REST) and a CloudWatch metric
when one exists. Every source reports ``fetch_ok`` apart from ``freshness_s``: a failed fetch leaves ``freshness_s`` as None and is never
read as 0 or as "no recovery point". A source that was read successfully and holds no recovery point also has ``freshness_s`` None, with
``count`` 0 and ``fetch_ok`` True. This module does not detect job failures (the Observability collectors and ``aws-backup-events.yaml`` do).

Low-frequency rule: an event series with fewer than ``MIN_EVENTS_FOR_P95`` (20) events in the window gets no p95 (``p95`` is None);
``n``, ``min``, ``median`` and ``max`` are reported instead.

Usage::

    python3 -m benchmarks.recovery.m6_freshness --dry-run --file-system-id fs-...
    python3 -m benchmarks.recovery.m6_freshness --once --file-system-id fs-... [--region ap-northeast-1] [--skip-ontap]

To append M6 to the sequence, see ``build_record`` and ``run_once`` (the sequence module is not touched here).
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import re
import statistics
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

from benchmarks.recovery.common import iso_utc, make_group, parse_utc, utc_now

logger = logging.getLogger("m6")

MID_PLACEHOLDER = "p5-m6-00000000"
MIN_EVENTS_FOR_P95 = 20
FLEXCACHE_NOT_SUPPORTED = "9437613"
SOURCES = ("fsx_backup", "aws_backup", "ontap_snapshot", "snapmirror_lag", "cloudwatch_metric")
ROUTE = "cloudwatch"
VARIANT = "freshness-probe"
PROFILE = "none"


class FetchError(Exception):
    """A source could not be read (the target is absent, the call failed). Never converted to a freshness value."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class SourceResult:
    """One source. ``fetch_ok`` is the read indicator; ``freshness_s`` is the age of the newest recovery point in seconds.

    ``fetch_ok`` False forces ``freshness_s`` None (and ``count`` None). ``fetch_ok`` None means the source was not attempted.
    """

    name: str
    fetch_ok: bool | None
    freshness_s: float | None = None
    count: int | None = None
    error: str | None = None
    note: str | None = None

    def __post_init__(self) -> None:
        if self.fetch_ok is not True and (self.freshness_s is not None or self.count is not None):
            raise ValueError(f"{self.name}: freshness/count without a successful fetch")
        if self.freshness_s is not None and self.freshness_s < 0:
            raise ValueError(f"{self.name}: negative freshness")


def age_seconds(created: datetime, now: datetime) -> float:
    """Age in seconds, never negative (a clock skew of the source shows up as 0 s old, not as a negative age)."""
    return max(0.0, round((now - created).total_seconds(), 1))


def parse_iso_duration(text: str) -> float:
    """Seconds of an ONTAP ISO 8601 duration such as ``PT8H17M3S`` or ``P1DT2H``. Raises ValueError otherwise."""
    m = re.fullmatch(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?", text or "")
    if not m or not any(m.groups()):
        raise ValueError(f"not an ISO 8601 duration: {text!r}")
    d, h, mi, s = (float(x) if x else 0.0 for x in m.groups())
    return d * 86400 + h * 3600 + mi * 60 + s


# ---------------------------------------------------------------------------
# Low-frequency statistics
# ---------------------------------------------------------------------------
def summarize_events(values: Sequence[float]) -> dict[str, Any]:
    """n, min, median, max, and p95 only when there are at least ``MIN_EVENTS_FOR_P95`` events (otherwise ``p95`` is None)."""
    n = len(values)
    out: dict[str, Any] = {"n": n, "min": None, "median": None, "max": None, "p95": None}
    if n == 0:
        return out
    ordered = sorted(values)
    out.update(min=ordered[0], median=statistics.median(ordered), max=ordered[-1])
    if n >= MIN_EVENTS_FOR_P95:
        out["p95"] = ordered[max(0, math.ceil(0.95 * n) - 1)]  # nearest rank
    else:
        out["p95_note"] = f"n={n} < {MIN_EVENTS_FOR_P95}: no p95"
    return out


# ---------------------------------------------------------------------------
# Readers. Each takes the client(s) and ``now``; each returns a SourceResult and never raises.
# ---------------------------------------------------------------------------
def _failed(name: str, exc: BaseException) -> SourceResult:
    code = exc.code if isinstance(exc, FetchError) else type(exc).__name__
    resp = getattr(exc, "response", None)
    if isinstance(resp, Mapping) and not isinstance(exc, FetchError):
        code = f"{code}:{resp.get('Error', {}).get('Code', '')}"
    return SourceResult(name, False, None, None, code)


def read_fsx_backups(fsx: Any, file_system_id: str, now: datetime) -> SourceResult:
    """Newest AVAILABLE FSx backup of the file system. An empty list for an absent file system is a failed fetch, not "no backups"."""
    try:
        items: list[Mapping[str, Any]] = []
        for page in fsx.get_paginator("describe_backups").paginate(
            Filters=[{"Name": "file-system-id", "Values": [file_system_id]}]
        ):
            items += page["Backups"]
        if not items and not fsx.describe_file_systems(FileSystemIds=[file_system_id])["FileSystems"]:
            raise FetchError("FileSystemNotFound")
        avail = [b for b in items if b.get("Lifecycle") == "AVAILABLE"]
        newest = min((age_seconds(b["CreationTime"], now) for b in avail), default=None)
        return SourceResult(
            "fsx_backup", True, newest, len(avail), note=f"{len(items)} backups, {len(avail)} AVAILABLE"
        )
    except Exception as exc:  # noqa: BLE001 - every failure becomes fetch_ok=False
        return _failed("fsx_backup", exc)


def belongs_to(resource_arn: str, file_system_id: str) -> bool:
    """An FSx for ONTAP volume ARN is ``...:volume/<fs-id>/<fsvol-id>``; a file system ARN ends with ``file-system/<fs-id>``."""
    return f"/{file_system_id}/" in resource_arn or resource_arn.endswith(f"file-system/{file_system_id}")


def read_backup_recovery_points(backup: Any, now: datetime, file_system_id: str | None = None) -> SourceResult:
    """Newest recovery point over all vaults (the LAG vault is a vault in the same list), of one file system when it is named.

    A vault that cannot be read fails the whole source.
    """
    try:
        count, newest, vaults = 0, None, 0
        for page in backup.get_paginator("list_backup_vaults").paginate():
            for v in page["BackupVaultList"]:
                vaults += 1
                for rp_page in backup.get_paginator("list_recovery_points_by_backup_vault").paginate(
                    BackupVaultName=v["BackupVaultName"]
                ):
                    for rp in rp_page["RecoveryPoints"]:
                        if rp.get("Status") == "EXPIRED":
                            continue
                        if file_system_id and not belongs_to(str(rp.get("ResourceArn", "")), file_system_id):
                            continue
                        count += 1
                        age = age_seconds(rp["CreationDate"], now)
                        newest = age if newest is None else min(newest, age)
        return SourceResult("aws_backup", True, newest, count, note=f"{vaults} vaults")
    except Exception as exc:  # noqa: BLE001
        return _failed("aws_backup", exc)


def _records(client: Any, path: str, query: Mapping[str, str]) -> list[Mapping[str, Any]]:
    data = client.request("GET", path, query=dict(query))
    if not isinstance(data, Mapping) or "records" not in data:
        raise FetchError("NoRecordsKey")
    return list(data["records"])


def read_ontap_snapshots(ontap: Any, now: datetime) -> SourceResult:
    """Newest Snapshot ``create_time`` over all volumes (``GET /storage/volumes`` then ``.../snapshots``)."""
    try:
        newest, count, flexcache = None, 0, 0
        for vol in _records(ontap, "/storage/volumes", {"fields": "uuid,name", "max_records": "1000"}):
            try:
                snaps = _records(ontap, f"/storage/volumes/{vol['uuid']}/snapshots", {"fields": "create_time", "max_records": "1000"})
            except Exception as exc:  # noqa: BLE001
                # A FlexCache volume refuses the Snapshot list (400, 9437613 "Operation not supported on FlexCache Volumes", ONTAP 9.19.1P4).
                # It holds no recovery point of its own, so it is skipped and counted; any other error fails the source.
                if str(getattr(exc, "code", "")) != FLEXCACHE_NOT_SUPPORTED:
                    raise
                flexcache += 1
                continue
            for snap in snaps:
                count += 1
                age = age_seconds(parse_utc(snap["create_time"]), now)
                newest = age if newest is None else min(newest, age)
        return SourceResult("ontap_snapshot", True, newest, count, note=f"{flexcache} FlexCache volumes skipped" if flexcache else None)
    except Exception as exc:  # noqa: BLE001
        return _failed("ontap_snapshot", exc)


def read_snapmirror_lag(ontap: Any) -> SourceResult:
    """Largest ``lag_time`` over relationships that report one. ``uninitialized`` relationships report healthy and are not counted."""
    try:
        lags, skipped = [], 0
        for rel in _records(
            ontap, "/snapmirror/relationships", {"fields": "lag_time,state,healthy", "max_records": "1000"}
        ):
            if rel.get("state") == "uninitialized" or not rel.get("lag_time"):
                skipped += 1
                continue
            lags.append(parse_iso_duration(rel["lag_time"]))
        return SourceResult(
            "snapmirror_lag",
            True,
            max(lags) if lags else None,
            len(lags),
            note=f"{skipped} relationships without a lag",
        )
    except Exception as exc:  # noqa: BLE001
        return _failed("snapmirror_lag", exc)


def read_cloudwatch_metric(
    cw: Any, namespace: str, metric: str, dimensions: Sequence[Mapping[str, str]], now: datetime, window_s: int = 86400
) -> SourceResult:
    """Age of the newest datapoint of a metric, when the metric exists. A metric with no datapoints in the window is fetch_ok with freshness None."""
    try:
        from datetime import timedelta

        stats = cw.get_metric_statistics(
            Namespace=namespace,
            MetricName=metric,
            Dimensions=list(dimensions),
            StartTime=now - timedelta(seconds=window_s),
            EndTime=now,
            Period=300,
            Statistics=["Sum"],
        )
        points = stats["Datapoints"]
        newest = min((age_seconds(p["Timestamp"], now) for p in points), default=None)
        return SourceResult("cloudwatch_metric", True, newest, len(points))
    except Exception as exc:  # noqa: BLE001
        return _failed("cloudwatch_metric", exc)


def not_attempted(name: str, why: str) -> SourceResult:
    return SourceResult(name, None, note=why)


def freshness_i(results: Sequence[SourceResult]) -> float | None:
    """Freshness (i): the newest recovery point over the sources that were read. None when no source gave a value."""
    values = [r.freshness_s for r in results if r.fetch_ok and r.freshness_s is not None and r.name != "snapmirror_lag"]
    return min(values) if values else None


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------
def run_once(
    *, fsx: Any, backup: Any, file_system_id: str, ontap: Any | None = None, cw: Any | None = None, cw_metric: tuple[str, str, Sequence[Mapping[str, str]]] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:  # fmt: skip
    """Read every source once and return ``{observed_at, sources, freshness_i_s, any_fetch_failed}``."""
    now = now or utc_now()
    res = [read_fsx_backups(fsx, file_system_id, now), read_backup_recovery_points(backup, now, file_system_id)]
    res.append(
        read_ontap_snapshots(ontap, now) if ontap is not None else not_attempted("ontap_snapshot", "no ONTAP client")
    )
    res.append(read_snapmirror_lag(ontap) if ontap is not None else not_attempted("snapmirror_lag", "no ONTAP client"))
    if cw is not None and cw_metric is not None:
        res.append(read_cloudwatch_metric(cw, *cw_metric, now))
    else:
        res.append(not_attempted("cloudwatch_metric", "no metric configured"))
    return {
        "observed_at": iso_utc(now),
        "sources": {r.name: asdict(r) for r in res},
        "freshness_i_s": freshness_i(res),
        "freshness_ii": "unobtained (no Observability ledger)",
        "any_fetch_failed": any(r.fetch_ok is False for r in res),
    }


def dry_run(file_system_id: str, skip_ontap: bool) -> dict[str, Any]:
    """The plan: which calls would be made. No client is created."""
    calls = [
        f"fsx:DescribeBackups filter file-system-id={file_system_id}",
        "fsx:DescribeFileSystems (only when the backup list is empty)",
        "backup:ListBackupVaults",
        "backup:ListRecoveryPointsByBackupVault (every vault)",
    ]
    if not skip_ontap:
        calls += [
            "ONTAP GET /api/storage/volumes and .../snapshots?fields=create_time",
            "ONTAP GET /api/snapmirror/relationships?fields=lag_time,state,healthy",
        ]
    return {"dry_run": True, "writes": 0, "calls": calls}


def build_record(
    *, mid: str, run_id_suffix: str, started_at: str, ended_at: str, observation: Mapping[str, Any], env: dict[str, Any], plan_id: str | None = None,
    rep: int = 1, of: int = 1, order: int = 1,
) -> dict[str, Any]:  # fmt: skip
    """A schema-shaped M6 Run_Record. ``result`` is ``error`` when any attempted source failed to fetch (the freshness values stay in ``config``).

    Append to the sequence: call ``run_once`` with the sequence's boto3 clients and ONTAP client, pass its output here, then
    ``common.write_run_record(raw_dir, index_path, record)``.
    """
    sources = observation["sources"]
    failed = [n for n, s in sources.items() if s["fetch_ok"] is False]
    attempted = [n for n, s in sources.items() if s["fetch_ok"] is not None]
    checks = [{"name": f"fetch_ok_{n}", "ok": sources[n]["fetch_ok"] is True} for n in attempted]
    if not attempted:
        checks = [{"name": "any_source_attempted", "ok": False}]
    ok = bool(attempted) and not failed
    config: dict[str, Any] = {
        "route": ROUTE, "order": order, "cold": False, "repetition": rep, "of": of,
        "sources": {n: {k: s[k] for k in ("fetch_ok", "freshness_s", "count", "error")} for n, s in sources.items()},
        "freshness_i_s": observation["freshness_i_s"],
    }  # fmt: skip
    if plan_id:
        config["plan_id"] = plan_id
    return {
        "schema_version": "1", "measurement_id": mid, "run_id": f"{mid}-{VARIANT}-{run_id_suffix}", "measurement": "M6", "variant": VARIANT,
        "purpose": "capability-probe", "started_at": started_at, "ended_at": ended_at, "environment": env, "config": config, "timings": {},
        "result": "ok" if ok else "error",
        "error": None if ok else {"code": "fetch_failed" if failed else "no_source", "source": "aws", "message": ",".join(failed) or "no source attempted"},
        "checks": checks, "resources": [], "estimated_cost_usd": 0.0,
        "caveats": ["freshness_s is the age of the newest recovery point at observed_at; fetch_ok is the read indicator; a failed fetch has freshness_s null",
                    "freshness (ii) from the Observability ledger is not read here"],
        "variance": {"group": make_group("M6", VARIANT, "na", PROFILE, ROUTE)},
    }  # fmt: skip


def main(argv: Sequence[str] | None = None, *, session_factory: Callable[[str], Any] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--once", action="store_true")
    mode.add_argument("--dry-run", action="store_true")
    ap.add_argument("--file-system-id", required=True)
    ap.add_argument("--region", default="ap-northeast-1")
    ap.add_argument(
        "--skip-ontap",
        action="store_true",
        default=True,
        help="ONTAP is read only from a host that reaches the management endpoint; not wired here",
    )
    args = ap.parse_args(argv)
    if not re.fullmatch(r"fs-[0-9a-f]{8,17}", args.file_system_id):
        print("--file-system-id must look like fs-0123456789abcdef0", file=sys.stderr)
        return 2
    if args.dry_run:
        print(json.dumps(dry_run(args.file_system_id, args.skip_ontap), indent=1))
        return 0
    if session_factory is None:
        import boto3

        def session_factory(region: str) -> Any:
            return boto3.session.Session(region_name=region)

    sess = session_factory(args.region)
    out = run_once(fsx=sess.client("fsx"), backup=sess.client("backup"), file_system_id=args.file_system_id)
    print(json.dumps(out, indent=1))
    return 1 if out["any_fetch_failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
