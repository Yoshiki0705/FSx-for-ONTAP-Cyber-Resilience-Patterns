"""Public aggregates of the measurements written in their own record shapes: the gate (AWS Backup with a logically air-gapped vault, V8) and M2 "readable".

The gate scripts (``gate_lag_restore.py``, the gate's backup-and-copy rounds, ``gate_v8.py``) write their own record shapes
(``p5-gate-lag-restore/1``, the round files ``s<NN>-r<k>.json``, ``p5-gate-v8/1``), not the Run_Record schema, so
``summarize.py`` does not read them. This module reads them and writes ``benchmarks/recovery/results/phase5-gate-<date>.json``
with groups in the same shape as ``summarize.py`` (``n_attempted``, ``n_ok``, ``n``/``min``/``median``/``max``, ``metrics``),
so ``summarize.py --check`` checks the published numbers against it (``p5:gate-...``). No identifier goes into the output:
only sizes, durations, counts and outcome words; ``sanitize.write_public`` scans it before writing.

Groups:
* ``gate-backup-s<NN>``: AWS Backup backup job (CreationDate to CompletionDate) of an ``<NN>`` GiB volume; ``copy_job_seconds`` is the copy
  to the logically air-gapped vault.
* ``gate-lag-restore-s<NN>``: restore from the logically air-gapped vault to the verification file system (AWS Backup's job time);
  ``operator_seconds`` is the maintainer's clock. ok needs the file count and size check, and the full manifest check where it applies.
* ``gate-v8-aws-managed-key``: the copy of a backup whose file system uses the AWS managed key (content: the outcome word).
* ``gate-lag-restore-cmk-pending-deletion``: one restore while the source file system's CMK was pending deletion (content, n=1).
* ``m2-readable-<size>-<shape>`` (``--readable``, ``p5-m2-readable/1``): FSx backup restore, from the request to the first NFS read
  (``request_to_first_read_seconds``); the FSx API's CREATED as seen by a 5 s poll and its distance to the first read are secondary.

Run: ``python -m benchmarks.recovery.extra_summarize --raw <gate raw dir> --out benchmarks/recovery/results/phase5-gate-<date>.json``,
or ``--readable <M2 raw dir> --out benchmarks/recovery/results/phase5-m2-readable-<date>.json``.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from benchmarks.recovery import sanitize, variance

_ROUND = re.compile(r"^s(?P<size>\d+)-r(?P<rep>\d+)\.json$")
_LAG = re.compile(r"^lag-restore-s(?P<size>\d+)-r(?P<rep>\d+)\.json$")


def _seconds(job: Mapping[str, Any]) -> float | None:
    a, b = job.get("CreationDate"), job.get("CompletionDate")
    if not a or not b:
        return None
    return round((datetime.fromisoformat(str(b)) - datetime.fromisoformat(str(a))).total_seconds(), 1)


def _stats(values: Sequence[float]) -> dict[str, Any]:
    return variance.group_stats(list(values)) if values else {}


def _tier(n_attempted: int, n_ok: int) -> tuple[str, str]:
    if n_ok == 0:
        return "open", ""
    if n_ok < n_attempted:
        return "hypothesis", f"{n_attempted} 回のうち {n_ok} 回だけが成立した"
    return variance.evidence_tier(n_ok, True, True)


def _timing_group(rows: list[dict[str, Any]], metric: str, secondary: Sequence[str], measurement: str, variant: str, data_gib: int) -> dict[str, Any]:
    ok = [r for r in rows if r["ok"] and isinstance(r.get(metric), (int, float))]
    entry: dict[str, Any] = {"measurement": measurement, "variant": variant, "data_gib": data_gib, "metric": metric, "n_attempted": len(rows), "n_ok": len(ok)}
    entry.update(_stats([r[metric] for r in ok]))
    entry["metrics"] = {k: _stats([r[k] for r in ok if isinstance(r.get(k), (int, float))]) for k in secondary if any(isinstance(r.get(k), (int, float)) for r in ok)}
    entry["evidence_tier"], entry["tier_note"] = _tier(len(rows), len(ok))
    return entry


def backup_rows(raw: Path) -> dict[int, list[dict[str, Any]]]:
    """The gate's rounds: backup job and copy job of one ``<NN>`` GiB volume."""
    out: dict[int, list[dict[str, Any]]] = {}
    for path in sorted(raw.glob("s*-r*.json")):
        m = _ROUND.match(path.name)
        if not m:
            continue
        d = json.loads(path.read_text(encoding="utf-8"))
        b, c = (d.get("backup") or {}).get("job") or {}, (d.get("copy") or {}).get("job") or {}
        ok = b.get("State") == "COMPLETED" and c.get("State") == "COMPLETED"
        out.setdefault(int(m["size"]), []).append(
            {"ok": ok, "backup_job_seconds": _seconds(b), "copy_job_seconds": _seconds(c), "cold": bool(d.get("cold")), "write_seconds": d.get("write_seconds")}
        )
    return out


def lag_rows(raw: Path) -> dict[int, list[dict[str, Any]]]:
    """Restores from the logically air-gapped vault, with the structure check and (where it applies) the full manifest check."""
    out: dict[int, list[dict[str, Any]]] = {}
    for path in sorted(raw.glob("lag-restore-s*-r*.json")):
        m = _LAG.match(path.name)
        if not m:
            continue
        d = json.loads(path.read_text(encoding="utf-8"))
        chk = d.get("check") or {}
        structure_ok = bool((chk.get("structure") or {}).get("ok"))
        full = chk.get("full_check")
        full_ok = (not chk.get("full_check_applicable")) or bool(isinstance(full, Mapping) and full.get("ok") and full.get("mismatches") == 0 and full.get("extra") == 0)
        rest = d.get("restore") or {}
        out.setdefault(int(m["size"]), []).append(
            {"ok": d.get("result") == "ok" and structure_ok and full_ok, "job_seconds": rest.get("job_seconds"), "operator_seconds": rest.get("operator_seconds"),
             "full_check": bool(chk.get("full_check_applicable"))}  # fmt: skip
        )
    return out


def build(raw: Path) -> dict[str, Any]:
    """The aggregate: groups only (the gate records carry identifiers, so no record is copied)."""
    groups: dict[str, Any] = {}
    for size, rows in sorted(backup_rows(raw).items()):
        groups[f"gate-backup-s{size:02d}"] = _timing_group(rows, "backup_job_seconds", ("copy_job_seconds",), "gate", "backup-and-copy-to-lag-vault", size)
    for size, rows in sorted(lag_rows(raw).items()):
        entry = _timing_group(rows, "job_seconds", ("operator_seconds",), "gate", "restore-from-lag-vault", size)
        entry["n_full_check"] = sum(1 for r in rows if r["full_check"] and r["ok"])
        groups[f"gate-lag-restore-s{size:02d}"] = entry
    v8 = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(raw.glob("v8-r*.json"))]
    v8 = [d for d in v8 if str(d.get("schema", "")).startswith("p5-gate-v8/")]
    if v8:
        outcomes = sorted({str(d.get("result")) for d in v8})
        same = len(outcomes) == 1 and outcomes[0] != "error"
        groups["gate-v8-aws-managed-key"] = {
            "measurement": "gate", "variant": "copy-with-aws-managed-key", "metric": None, "n_attempted": len(v8), "n_ok": len(v8) if same else 0,
            "outcomes": outcomes, "evidence_tier": "hypothesis" if len(v8) < 3 else "verified", "tier_note": f"n={len(v8)}（3 回に満たない）" if len(v8) < 3 else "",
        }  # fmt: skip
    probe = raw / "lag-restore-cmk-probe.json"
    if probe.exists():
        d = json.loads(probe.read_text(encoding="utf-8"))
        ok = d.get("status") == "COMPLETED"
        groups["gate-lag-restore-cmk-pending-deletion"] = {
            "measurement": "gate", "variant": "restore-from-lag-vault-source-cmk-pending-deletion", "metric": "job_seconds", "n_attempted": 1, "n_ok": int(ok),
            **(_stats([float(d["job_seconds"])]) if ok and isinstance(d.get("job_seconds"), (int, float)) else {}),
            "source_key_state": str(d.get("key_state")), "recovery_point_key_type": str(d.get("recovery_point_key_type")),
            "evidence_tier": "verified" if ok else "open", "tier_note": "n=1、再現未確認" if ok else "",
        }  # fmt: skip
    return {"schema_version": "1", "source": "gate", "groups": groups}


def build_readable(raw: Path) -> dict[str, Any]:
    """M2 "readable": a restore is ok when the job ended, the quick read and the full manifest check passed (no mismatch, no extra file)."""
    by: dict[str, list[dict[str, Any]]] = {}
    for path in sorted(raw.glob("*readable*.json")):
        d = json.loads(path.read_text(encoding="utf-8"))
        if not str(d.get("schema", "")).startswith("p5-m2-readable/"):
            continue
        full = d.get("full_check") or {}
        ok = d.get("result") == "ok" and bool(full.get("ok")) and full.get("mismatches") == 0 and full.get("extra") == 0
        sec = d.get("seconds") or {}
        size, shape = f"{int(d['data_gib'])}gib", str(d.get("profile", "large-file"))
        by.setdefault(f"m2-readable-{size}-{shape}", []).append({"ok": ok, **{(k if k.endswith("_seconds") else f"{k}_seconds"): v for k, v in sec.items() if isinstance(v, (int, float))}, "data_gib": int(d["data_gib"])})
    groups = {
        g: _timing_group(rows, "request_to_first_read_seconds", ("request_to_quick_ok_seconds", "request_to_created_seen_seconds", "created_seen_to_first_read_seconds", "full_check_seconds"),
                         "M2", "readable", rows[0]["data_gib"])
        for g, rows in sorted(by.items())
    }  # fmt: skip
    return {"schema_version": "1", "source": "m2-readable", "groups": groups}


def main(argv: Sequence[str] | None = None) -> int:
    """Build the gate aggregate and write it after the identifier scan."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--raw", type=Path, help="the gate's raw directory")
    src.add_argument("--readable", type=Path, help="the M2 raw directory holding the readable records")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    try:
        sanitize.write_public(args.out, build(args.raw) if args.raw else build_readable(args.readable))
    except (OSError, ValueError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
