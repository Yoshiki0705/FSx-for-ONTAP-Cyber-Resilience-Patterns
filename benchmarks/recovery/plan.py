"""Whole-plan dry-run for the recovery measurements (task 3.2). Writes nothing to AWS or ONTAP.

Builds the operations of the measurements whose builders exist (M1, M2, M4, M5 and the teardown),
checks that every step is a real call (not an echo), that every created name carries the ``p5m_``
prefix and every AWS create carries the Measurement_Tag, and prints the plan id.
M3 and M6 have no operation builders yet (tasks 7 and 10); they are listed as not covered.

Usage:
    python3 -m benchmarks.recovery.plan [--out DIR]
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from benchmarks.recovery import guards, ops

SVM = "fsxsvm03"
MID = "p5-dryrun"
GIB = 1024**3


def build_plan() -> dict[str, list[ops.Op]]:
    """Operations per measurement, with runtime values as ``<...>`` symbols."""
    v = "<uuid-of:p5m_vol1>"
    plan: dict[str, list[ops.Op]] = {
        "M1": [
            *ops.create_volume(SVM, "p5m_vol1", 75 * GIB, "/p5m_vol1", measurement_id=MID),
            *ops.create_snapshot(v, "p5m_snap1"),
            *ops.snapshot_restore(SVM, "p5m_vol1", v, "p5m_snap1", "rest-patch"),
            *ops.snapshot_restore(SVM, "p5m_vol1", v, "p5m_snap1", "cli-passthrough"),
            *ops.flexclone_create(SVM, "p5m_clone1", "p5m_vol1", "p5m_snap1"),
            *ops.flexclone_split("<uuid-of:p5m_clone1>"),
        ],
        "M2": [
            *ops.fsx_create_volume("p5m_bkvol1", "<svm-id>", 51200, "/p5m_bkvol1", measurement_id=MID),
            *ops.fsx_create_backup("<volume-id>", MID),
        ],
        "M4": [*ops.create_volume(SVM, "p5m_rebuild1", 75 * GIB, "/p5m_rebuild1", measurement_id=MID)],
        "M5": [
            *ops.snapmirror_create(SVM, "p5m_vol1", "p5m_svm2", "p5m_dst1"),
            *ops.snapmirror_transfer("<uuid-of:p5m_rel1>"),
        ],
        "teardown": [
            *ops.ontap_delete_volume("<uuid-of:p5m_clone1>"),
            *ops.ontap_delete_volume(v),
            *ops.recovery_queue_purge(SVM, "p5m_vol1_1234"),
            *ops.fsx_delete_backup("<backup-id>"),
            *ops.fsx_delete_volume("<volume-id>"),
        ],
    }
    return plan


def main(argv: list[str] | None = None) -> int:
    """Print the plan and optionally save it; return 0 only when every step passes the checks."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    plan = build_plan()
    flat: list[dict] = []
    lines: list[str] = []
    for name, built in plan.items():
        lines.append(f"## {name}")
        for op in built:
            data = op.as_plan()
            ops.assert_real_plan([data])
            ops.check_op_is_safe(data, MID)
            flat.append(data)
            lines.append(ops.render(data))
    created = [d["body"]["name"] for d in flat if d.get("method") == "POST" and d["path"] == "/api/storage/volumes"]
    for n in created:
        guards.check_name_prefix(n)
    pid = guards.plan_id(flat)
    lines += [
        "",
        f"steps={len(flat)} plan_id={pid}",
        "not covered: M3 (AWS Backup restore test), M6 (freshness SLI) have no builders yet",
        "no AWS or ONTAP call was made",
    ]
    text = "\n".join(lines) + "\n"
    print(text, end="")
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "plan.txt").write_text(text, encoding="utf-8")
        (args.out / "plan.json").write_text(json.dumps({"plan_id": pid, "ops": flat}, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
