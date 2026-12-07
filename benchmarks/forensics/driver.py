"""Third-pillar driver entry point for the driver instance (direct ONTAP connection, role credentials).

The second pillar's driver instance (``templates/recovery-measurement-driver.yaml``, ``driver_ctl``,
``scripts/recovery/driver-instance.sh``) runs this module the same way it runs a second-pillar module:
``dry-run --stages``, ``inspect`` and ``run --stages --plan-id``. The ONTAP connection is the one the
second pillar uses (``P5_ONTAP_MODE=direct``: the management endpoint straight from the VPC, pinned to
the certificate fingerprint in the baseline, the password read from the one secret the role may read).
Nothing here opens a port forward.

What runs:
* ``dry-run``: the whole-plan dry-run of the executors (no AWS or ONTAP call): the operations of each stage, in order, from the same ``sequence()`` that a run
  executes; the last line is ``plan_id=<sha256 over the stage plan ids> stages=<n>``. A stage with nothing left to do (every block done) has no plan id.
* ``inspect``: read-only. Cluster identity, SVM and ``p6f_`` volume counts, the recovery queue.
* ``preflight-reads``: the ONTAP reads that task 0.5 deferred (audit configuration, NFSv4 ACL, security style, security audit, NTP, cluster date, EMS,
  SnapLock compliance clock, role config). GET only.
* ``bind``: writes ``run.json`` (start date, Measurement_Client, roles, trail and the like). Local; no AWS or ONTAP call.
* ``run --stages S --plan-id P``: executes FM1 to FM5 stages (``fm1:prep`` ... ``fm5:decision``; ``fm1`` means every stage of FM1) after the same dry-run gives P.
  A plan that differs from the dry-run is refused before anything is sent.
* ``export`` / ``teardown`` / ``verify`` ``--fm fmN``: the Export (SHA-256 of each artifact), the manifest-driven teardown and the not-found confirmation.
``inspect`` and ``preflight-reads`` wrap the ONTAP client so that any method other than GET raises before a request is built; ``run`` uses the full client, and every
operation passes ``fm_guards`` (an allow-list of ``p6f_`` writes; no irreversible verb) and the plan gate first.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from benchmarks.forensics import profile
from benchmarks.forensics import runner as runner_mod
from benchmarks.forensics.runner import NeedsHuman
from benchmarks.recovery import guards
from benchmarks.recovery import ontap as ontap_mod
from benchmarks.recovery import ops as ops_mod
from benchmarks.recovery import teardown as teardown_mod
from benchmarks.recovery.common import iso_utc, private_dir, utc_now
from benchmarks.recovery.m0_capability import Probe

logger = logging.getLogger("p6-driver")

PHASE = "phase6"
INSPECT_MID = "p6-inspect-00000000"  # state directory of the read-only commands; not a measurement series

#: (key, kind, path, query). ``rest`` paths are relative to ``/api``; ``cli`` paths are ``/api/private/cli/<path>``.
#: Field names are ``hypothesis`` until the first run answers; a refused or empty read is recorded as it is.
PREFLIGHT_READS: tuple[tuple[str, str, str, Mapping[str, str]], ...] = (
    ("audit-configuration", "rest", "/protocols/audit", {"fields": "*"}),
    ("nfs-services", "rest", "/protocols/nfs/services", {"fields": "*"}),
    (
        "volume-security-style",
        "rest",
        "/storage/volumes",
        {"fields": "name,svm.name,nas.security_style", "max_records": "500"},
    ),
    ("security-audit", "rest", "/security/audit", {"fields": "*"}),
    ("ntp-servers", "rest", "/cluster/ntp/servers", {"fields": "*"}),
    ("cluster-date", "cli", "cluster/date", {}),
    ("ems-events", "rest", "/support/ems/events", {"max_records": "5"}),
    ("snaplock-compliance-clock", "cli", "snaplock/compliance-clock", {}),
    ("login-role-config", "cli", "security/login/role/config", {}),
)


class ReadOnlyViolation(RuntimeError):
    """A write was attempted through a client that was opened for reading only."""


class ReadOnlyOntap:
    """Passes GET to the real client and refuses every other method before any request is built."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def request(
        self,
        method: str,
        path: str,
        body: Mapping[str, Any] | None = None,
        query: Mapping[str, str] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        if method.upper() != "GET":
            raise ReadOnlyViolation(f"{method} {path.split('?', 1)[0]} refused: this session is read-only")
        return self._client.request("GET", path, body, query, **kwargs)  # type: ignore[no-any-return]

    def cli(
        self, method: str, cli_path: str, body: Mapping[str, Any] | None = None, query: Mapping[str, str] | None = None
    ) -> dict[str, Any]:
        return self.request(method, f"/private/cli/{cli_path.strip('/')}", body, query)

    def __getattr__(self, name: str) -> Any:
        # Everything else (``verify_cluster``, ``calls``) is a read of the client's own state.
        if name in {"post", "patch", "delete", "put"}:
            raise ReadOnlyViolation(f"{name} refused: this session is read-only")
        return getattr(self._client, name)


class ForensicsSession(Probe):
    """The second pillar's ``Probe`` session (direct mode), with the third pillar's state directory and a read-only client."""

    MID = INSPECT_MID
    STACK = ""
    PHASE = PHASE
    BASELINE_PHASE = "phase5"

    def open_session(self) -> None:
        if not self.direct_mode():
            raise RuntimeError(
                "the third-pillar driver connects directly from the driver instance (P5_ONTAP_MODE=direct); it opens no port forward"
            )
        super().open_session()
        self.client = ReadOnlyOntap(self.client)  # type: ignore[assignment]

    def inspect(self) -> dict[str, Any]:
        """Read-only snapshot of what the third pillar needs to know before it starts."""
        svms = self.get("/svm/svms", {"fields": "name,state", "max_records": "100"}).get("records", [])
        vols = self.get(
            "/storage/volumes", {"name": f"{profile.PREFIX}*", "fields": "name,svm.name", "max_records": "100"}
        ).get("records", [])
        queue = [e for e in self.queue() if str(e["name"]).startswith(profile.PREFIX)]
        return {"svm_count": len(svms), "p6f_volumes": [v.get("name") for v in vols], "p6f_recovery_queue": queue}

    def preflight_reads(self) -> dict[str, Any]:
        """Run ``PREFLIGHT_READS`` once each. A failed read is recorded, not raised (except a failed login, which stops everything)."""
        results: dict[str, Any] = {}
        for key, kind, path, query in PREFLIGHT_READS:
            full = path if kind == "rest" else f"/private/cli/{path}"
            try:
                data = self.client.request("GET", full, None, query)  # type: ignore[union-attr]
                results[key] = {"outcome": "ok", "path": full, "data": data}
            except ontap_mod.AuthenticationStop:
                raise
            except ontap_mod.OntapError as exc:
                results[key] = {
                    "outcome": exc.kind,
                    "path": full,
                    "http_status": exc.status_code,
                    "ontap_code": exc.code,
                    "message": str(exc.message)[:300],
                }
        return {"read_at": iso_utc(utc_now()), "reads": results}


def combined_plan_id(stage_ids: Mapping[str, str]) -> str:
    """One SHA-256 over the sorted ``stage=plan_id`` lines, so that ``run --plan-id`` names the whole set of stages."""
    text = "\n".join(f"{name}={stage_ids[name]}" for name in sorted(stage_ids)) + "\n"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


FM_CLASSES = {
    "fm1": "benchmarks.forensics.fm1_s3ap:FM1", "fm2": "benchmarks.forensics.fm2_file_audit:FM2", "fm3": "benchmarks.forensics.fm3_admin_audit:FM3",
    "fm4": "benchmarks.forensics.fm4_time:FM4", "fm5": "benchmarks.forensics.fm5_preservation:FM5",
}
EXIT_REFUSED, EXIT_STOP = 2, 3
def fm_class(name: str) -> Any:
    """The executor class of ``fm1`` ... ``fm5`` (imported on use: a dry-run of one measurement does not load the others)."""
    import importlib  # noqa: PLC0415
    module, cls = FM_CLASSES[name].split(":")
    return getattr(importlib.import_module(module), cls)
def stage_names(fm: str) -> list[str]:
    return [f"{fm}:{part}" for part in fm_class(fm).STAGES]
def resolve_stages(requested: Sequence[str]) -> dict[str, list[str]]:
    """``fm -> its stage names`` for the request (``all``, ``fm2`` or ``fm2:ops``), in the order of the measurements and of the stages."""
    chosen: dict[str, list[str]] = {}
    names = list(requested) if requested and list(requested) != ["all"] else list(FM_CLASSES)
    for item in names:
        fm = item.split(":", 1)[0]
        if fm not in FM_CLASSES or (":" in item and item not in stage_names(fm)):
            raise ValueError(f"unknown stage {item!r}; the stages are {[n for f in FM_CLASSES for n in stage_names(f)]}")
        wanted = stage_names(fm) if ":" not in item else [item]
        chosen[fm] = [n for n in stage_names(fm) if n in set(chosen.get(fm, [])) | set(wanted)]
    return {fm: chosen[fm] for fm in FM_CLASSES if fm in chosen}
def build_plans(requested: Sequence[str]) -> tuple[dict[str, Any], dict[str, str], dict[str, list[str]]]:
    """Dry sequences of the requested stages: ``(instances, plan id per stage, stages per measurement)``. Nothing is sent anywhere."""
    chosen = resolve_stages(requested)
    instances, ids = {}, {}
    for fm, names in chosen.items():
        inst = fm_class(fm)(dry=True)
        inst.sequence(names)
        instances[fm] = inst
        ids.update(inst.stage_plan_ids())
    return instances, ids, chosen
def dry_run(stages: Sequence[str], out: Path) -> int:
    """Whole-plan dry-run of the executors; prints the operations, then ``plan_id=<combined> stages=<n>`` as the last line."""
    try:
        instances, ids, _ = build_plans(stages)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_REFUSED
    lines = []
    for inst in instances.values():
        for name, (a, b) in inst.stage_bounds.items():
            if b > a:
                lines += [f"## {name}  plan_id={ids[name]}", *[f"{n + 1:03d} {x['label']}: {ops_mod.render({k: v for k, v in x.items() if k != 'label'})[:300]}" for n, x in enumerate(inst.plan[a:b], start=a)], ""]
    text = "\n".join(lines)
    print(text)
    out.mkdir(parents=True, exist_ok=True)
    (out / "plan.txt").write_text(text + "\n", encoding="utf-8")
    (out / "plan.json").write_text(json.dumps({"plan_ids": ids}, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"plan_id={combined_plan_id(ids)} stages={len(ids)}")
    return 0
def run_stages(stages: Sequence[str], plan_id: str | None) -> int:
    """Execute stages. The plan is rebuilt first and must equal the dry-run's ``plan_id``; otherwise nothing is sent (exit 2)."""
    if not plan_id:
        print("run refused: --plan-id of a dry-run is required", file=sys.stderr)
        return EXIT_REFUSED
    try:
        instances, ids, chosen = build_plans(stages)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_REFUSED
    if combined_plan_id(ids) != plan_id:
        print(f"plan differs from the dry-run: {combined_plan_id(ids)} != {plan_id}; nothing was sent", file=sys.stderr)
        return EXIT_REFUSED
    for fm, inst in instances.items():
        if not any(n in ids for n in chosen[fm]):
            # every block of this measurement is done. Its last attempt may have stopped with the lock held, and prepare_run (which
            # takes an own stale lock back) is not reached here: FM4 then found FM3's lock and did not start
            if inst.release_own_stale_lock():
                logger.warning("%s: released the lock its own stopped run left; every block is done", inst.MID)
            continue
        try:
            inst.prepare_run(plan_id)
            inst.run_stages(chosen[fm], plan_id)
        except (NeedsHuman, guards.GuardError) as exc:
            print(f"stopped: {exc}", file=sys.stderr)
            return EXIT_STOP
        finally:
            inst.close_session()
            inst.release_own_lock_on_exit()
    return 0
BIND_PATTERNS = {
    "client_instance_id": r"i-[0-9a-f]{8,17}", "client_address": r"\d{1,3}(?:\.\d{1,3}){3}", "allowed_role_arn": r"arn:aws:iam::\d{12}:role/[A-Za-z0-9+=,.@_/-]+",
    "denied_role_arn": r"arn:aws:iam::\d{12}:role/[A-Za-z0-9+=,.@_/-]+", "ap_arn": r"arn:aws:s3:[a-z0-9-]+:\d{12}:accesspoint/[a-z0-9-]+",
    "trail_arn": r"arn:aws:cloudtrail:[a-z0-9-]+:\d{12}:trail/[A-Za-z0-9._-]+", "log_bucket": r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", "log_prefix": r"[A-Za-z0-9._/-]{0,100}",
    "period": r"morning|evening", "date": r"20\d{6}",
}  # fmt: skip
def bind(args: argparse.Namespace) -> int:
    """Write ``run.json``: the start date, the client and the options the executors read. Local only; each value is checked for its shape."""
    settings = runner_mod.load_settings()
    options = dict(settings.get("options", {}))
    for key, pattern in BIND_PATTERNS.items():
        value = getattr(args, key, None)
        if value is None:
            continue
        if not re.fullmatch(pattern, value):
            print(f"--{key.replace('_', '-')} {value!r} has the wrong shape", file=sys.stderr)
            return EXIT_REFUSED
        if key == "date":
            settings["date"] = value
        elif key == "client_instance_id":
            settings.setdefault("client", {})["instance_id"] = value
        else:
            options[key] = value
    if args.allow_svm_create:
        options["allow_svm_create"] = True
    if args.client_up is not None:
        settings["client_up"] = args.client_up == "yes"
    settings["options"] = options
    runner_mod.save_settings(settings)
    print(json.dumps({k: ("set" if v else "unset") for k, v in {**options, "date": settings.get("date"), "client": settings.get("client", {}).get("instance_id")}.items()}))
    return 0
def lifecycle(command: str, fm: str) -> int:
    """``export``, ``teardown`` or ``verify`` of one measurement (opens the ONTAP session; the driver instance only)."""
    inst = fm_class(fm)(dry=False)
    try:
        inst.open_session()
        if command == "export":
            print(f"exported {inst.export()}")
        elif command == "teardown":
            rep = inst.teardown_all()
            print(json.dumps({"executed": len(rep.executed), "purged": rep.purged, "remaining": [e["name"] for e in rep.remaining], "stopped": rep.stopped_reason}))
            return 0 if not rep.stopped_reason else 1
        else:
            v = teardown_mod.verify_teardown(inst.manifest, inst.backend(), now=lambda: datetime.now(UTC))
            queue = [e for e in inst.queue() if str(e["name"]).startswith(profile.PREFIX)]
            print(json.dumps({"complete": v.complete, "still_present": v.still_present, "queue_p6f": queue}))
            return 0 if v.complete and not queue else 1
    finally:
        inst.close_session()
    return 0
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["dry-run", "inspect", "preflight-reads", "run", "bind", "export", "teardown", "verify", "status"])
    parser.add_argument("--stages", default="")
    parser.add_argument("--plan-id")
    parser.add_argument("--fm", choices=sorted(FM_CLASSES), default=None)
    for key in BIND_PATTERNS:
        parser.add_argument(f"--{key.replace('_', '-')}", dest=key)
    parser.add_argument("--client-up", choices=["yes", "no"], default=None, help="bind: whether the client instance is running now (unchanged when omitted; a new run.json starts with no)")
    parser.add_argument("--allow-svm-create", action="store_true", help="bind: approve the (B) configuration's p6f_svm1 for FM1's ntfs stage")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    stages = [s for s in args.stages.split(",") if s]
    if args.command == "dry-run":
        return dry_run(stages, private_dir() / "measurements" / PHASE / "dryrun")
    if args.command == "run":
        return run_stages(stages, args.plan_id)
    if args.command == "bind":
        return bind(args)
    if args.command in {"export", "teardown", "verify"}:
        if not args.fm:
            print(f"{args.command} needs --fm fm1 .. fm5", file=sys.stderr)
            return EXIT_REFUSED
        return lifecycle(args.command, args.fm)
    if args.command == "status":
        out = {}
        for fm in FM_CLASSES:
            inst = fm_class(fm)(dry=True)
            out[fm] = {"blocks": inst.state.get("blocks", {}), "cost_usd": inst.state.get("cost_usd"), "failures": inst.state.get("failures", {}), "write_stop": inst.state.get("write_stop")}
        print(json.dumps(out, indent=1, default=str))
        return 0
    session = ForensicsSession(dry=False)
    try:
        session.open_session()
        if args.command == "inspect":
            print(json.dumps(session.inspect(), default=str))
        else:
            report = session.preflight_reads()
            path = session.base / f"preflight-reads-{report['read_at'].replace(':', '')}.json"
            path.write_text(json.dumps(report, indent=1, sort_keys=True, default=str), encoding="utf-8")
            print(json.dumps({"file": str(path), "outcomes": {k: v["outcome"] for k, v in report["reads"].items()}}))
    finally:
        session.close_session()
    return 0
if __name__ == "__main__":
    raise SystemExit(main())
