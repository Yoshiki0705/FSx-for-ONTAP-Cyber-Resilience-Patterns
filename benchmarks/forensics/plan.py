"""Whole-plan dry-run for the third pillar's measurements (task 3.2). Writes nothing to AWS or ONTAP.

Builds the operations of FM1 to FM5 stage by stage, checks that each is a real call (never an ``echo``), that
every ``p6f_`` object carries its prefix, that nothing irreversible or approval-needing is in it, and that the
data events a stage can make the trail record stay within 5,000. Prints each stage's plan id (the SHA-256 of the
symbolised operation list: running a plan that differs from its dry-run is refused by ``guards.PlanGate``).

Usage:
    python3 -m benchmarks.forensics.plan --dry-run --all [--out DIR]
    python3 -m benchmarks.forensics.plan --dry-run --stage fm1:prep

Without ``--dry-run`` the module refuses to run: execution lives in the per-measurement scripts and needs the
plan id of a dry-run. The request payload of the access point is written to the output directory (a file the
guards read and judge), which is the only file this module creates.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

from benchmarks.forensics import ops_forensics as fops
from benchmarks.forensics import profile
from benchmarks.recovery import guards
from benchmarks.recovery.ops import Op, render

GIB = 1024**3
SVM = fops.SVM
FM_DATE = "00000000"  # the date part of the identifier is a symbol in the dry-run; the real run uses the start date


def default_private_dir() -> Path:
    """``P5_PRIVATE_DIR`` if set, else the ``.private/`` of the main working tree (parent of the git common dir)."""
    env = os.environ.get("P5_PRIVATE_DIR")
    if env:
        return Path(env)
    common = subprocess.run(["git", "rev-parse", "--git-common-dir"], capture_output=True, text=True, check=True).stdout.strip()  # noqa: S603, S607
    return (Path(common).resolve().parent / ".private").resolve()


def _mid(fm: str) -> str:
    return profile.measurement_id(fm, FM_DATE)


def build_stages(payload_dir: Path) -> dict[str, list[Op]]:
    """Operations per stage, with runtime values as ``<...>`` symbols. ``payload_dir`` holds the access point request file."""
    ap_payload = payload_dir / "ap1-request.json"
    ap_payload.parent.mkdir(parents=True, exist_ok=True)
    ap_payload.write_text(
        json.dumps(fops.access_point_request_body("p6f-ap1", "<volume-id-of:p6f_ap1>", "p6f_apuser"), indent=1, sort_keys=True) + "\n", encoding="utf-8"
    )
    audit_vol, ap_vol, nfs_vol, data_vol, evid_vol = "p6f_audit", "p6f_ap1", "p6f_nfs1", "p6f_data1", "p6f_evidence"
    ref = lambda name: f"<uuid-of:{name}>"  # noqa: E731 - a symbol the executor binds to the created resource's UUID
    stages: dict[str, list[Op]] = {
        "fm1:prep": [
            *fops.audit_read(),
            *fops.create_volume(SVM, audit_vol, 10 * GIB, f"/{audit_vol}", measurement_id=_mid("FM1")),
            *fops.audit_create(SVM, f"/{audit_vol}"),
            *fops.audit_show_instance(SVM),
            *fops.audit_enable(SVM),
            *fops.create_volume(SVM, ap_vol, 1 * GIB, f"/{ap_vol}", measurement_id=_mid("FM1")),
            *fops.create_access_point(str(ap_payload)),
            *fops.describe_access_points(),
        ],
        "fm1:trail": [
            *fops.trail_reads("<trail-arn>", "ap-northeast-1"),
            *fops.s3_list("<log-bucket>", "<log-prefix>/", "ap-northeast-1"),
            *fops.s3_copy_down("<log-bucket>", "<log-key>", "<local-copy>", "ap-northeast-1"),
            *fops.validate_logs("<trail-arn>", "<start>", "<end>", "ap-northeast-1"),
        ],
        "fm1:teardown": [
            *fops.audit_rotate(SVM),
            *fops.audit_disable(SVM),
            *fops.audit_delete(SVM),
            *fops.delete_access_point("p6f-ap1"),
            *fops.delete_volume(ref(ap_vol)),
            *fops.delete_volume(ref(audit_vol)),
        ],
        "fm2:prep": [
            *fops.create_volume(SVM, nfs_vol, 1 * GIB, f"/{nfs_vol}", measurement_id=_mid("FM2")),
            *fops.create_export_policy(SVM, "p6f_nfs_rw", "<client-address>", read_only=False),
        ],
        "fm2:collect": [*fops.audit_rotate(SVM), *fops.audit_read()],
        "fm2:teardown": [*fops.delete_volume(ref(nfs_vol))],
        "fm3:probes": [
            *fops.audit_read(),
            *fops.create_volume(SVM, "p6f_mgmt1", 1 * GIB, "/p6f_mgmt1", measurement_id=_mid("FM3")),
            *fops.patch_volume_comment(ref("p6f_mgmt1"), "p6f fm3 comment probe"),
            *fops.create_snapshot(ref("p6f_mgmt1"), "p6f_fm3_s1"),
            *fops.fsx_tag_resource("<volume-arn>", {"p6f-probe": "1"}),
            *fops.fsx_untag_resource("<volume-arn>", ["p6f-probe"]),
            *fops.lookup_events("<volume-id>", "ap-northeast-1"),
            *fops.create_audit_account("p6f_audit_user"),
            *fops.delete_audit_account("<owner-uuid>", "p6f_audit_user"),
        ],
        "fm4:reads": [Op("ontap-rest", method="GET", path="/api/cluster", query={"fields": "name,version"})],
        "fm5:flow": [
            *fops.create_volume(SVM, data_vol, 1 * GIB, f"/{data_vol}", measurement_id=_mid("FM5")),
            *fops.create_volume(SVM, evid_vol, 1 * GIB, f"/{evid_vol}", measurement_id=_mid("FM5")),
            *fops.create_snapshot(ref(data_vol), "p6f_ev_s1"),
            *fops.create_snapshot(ref(audit_vol), "p6f_ev_audit_s1"),
            *fops.audit_rotate(SVM),
            *fops.create_export_policy(SVM, "p6f_ev_ro", "<client-address>", read_only=True),
            *fops.flexclone_create(SVM, "p6f_ev_clone1", data_vol, "p6f_ev_s1"),
            *fops.set_volume_export_policy(ref("p6f_ev_clone1"), "p6f_ev_ro"),
            *fops.audit_rotate(SVM),
            *fops.delete_volume(ref("p6f_ev_clone1")),
            *fops.delete_volume(ref(evid_vol)),
            *fops.delete_volume(ref(data_vol)),
        ],
    }
    return stages


# The stages ``build_stages`` returns, listed here so that the arguments can be checked before anything is written
# (``tests/test_forensics_dryrun.py`` asserts the two agree).
STAGE_NAMES = (
    "fm1:prep", "fm1:trail", "fm1:teardown", "fm2:prep", "fm2:collect", "fm2:teardown", "fm3:probes", "fm4:reads", "fm5:flow",
)


# Probe plans (what the Measurement_Client does) are counted, not built as Ops: they run on the client through SSM.
PROBE_PLANS: dict[str, tuple[tuple[str, ...], int]] = {
    "fm1:probes": (fops.FM1_PROBES, 4),
}


def _check_stage(name: str, ops_list: list[Op]) -> list[dict]:
    fm = name.split(":", 1)[0].upper()
    plan = [op.as_plan() for op in ops_list]
    fops.check_plan(plan, _mid(fm))
    return plan


def main(argv: list[str] | None = None, *, out_default: Callable[[], Path] = default_private_dir) -> int:
    """Print the plan of the chosen stages; return 0 only when every step passes the checks and the plan id is stable."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true", help="required: this module only plans")
    parser.add_argument("--all", action="store_true", help="every stage")
    parser.add_argument("--stage", action="append", default=[], help="a stage such as fm1:prep (repeatable)")
    parser.add_argument("--out", type=Path, default=None, help="output directory (default: <private>/measurements/phase6/dryrun)")
    args = parser.parse_args(argv)
    if not args.dry_run:
        print("refusing: this module only plans; pass --dry-run", file=sys.stderr)
        return 2
    chosen = list(STAGE_NAMES) if args.all else args.stage
    if not chosen:
        print("choose --all or --stage", file=sys.stderr)
        return 2
    unknown = [s for s in chosen if s not in STAGE_NAMES]
    if unknown:
        print(f"unknown stage(s): {unknown}", file=sys.stderr)
        return 2
    out = args.out or (out_default() / "measurements" / "phase6" / "dryrun")
    stages = build_stages(out)
    lines: list[str] = []
    ids: dict[str, str] = {}
    for name in chosen:
        plan = _check_stage(name, stages[name])
        again = _check_stage(name, build_stages(out)[name])
        pid, pid2 = guards.plan_id(plan), guards.plan_id(again)
        if pid != pid2:
            print(f"plan id of {name} differs between two builds", file=sys.stderr)
            return 1
        ids[name] = pid
        lines += [f"## {name}  plan_id={pid}", *[render(op) for op in plan], ""]
    probe_lines = []
    for name, (probes, repetitions) in PROBE_PLANS.items():
        bound = fops.check_data_event_budget(probes, repetitions)
        probe_lines.append(f"{name}: {len(probes)} probe operations x {repetitions} repetitions, at most {bound} data events (limit {fops.DATA_EVENT_LIMIT})")
    lines += ["## probes (run by the Measurement_Client; counted, not built)", *probe_lines, "", f"stages={len(chosen)} no AWS or ONTAP call was made"]
    text = "\n".join(lines) + "\n"
    print(text, end="")
    out.mkdir(parents=True, exist_ok=True)
    (out / "plan.txt").write_text(text, encoding="utf-8")
    (out / "plan.json").write_text(json.dumps({"plan_ids": ids, "probe_budgets": probe_lines}, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
