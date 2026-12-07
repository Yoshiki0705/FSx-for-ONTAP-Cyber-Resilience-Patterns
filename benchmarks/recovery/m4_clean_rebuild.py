"""M4 driver (task 8): clean rebuild of the compute and reattachment of the same volume.

Runs on the driver instance like M2 and M3 (plan gate, state and blocks, heartbeat, read retries, a write is never repeated, Teardown_Manifest)
on the M2 plumbing. What is new is the unit of work: **delete the Measurement_Client stack, create a new one from pinned inputs, mount the same
volume and read it**. The pinned inputs (task 8.1) are listed by ``--dry-run`` and written into every record's ``config``.

Variants (4 repetitions each, 10 GiB large-file; (a) is also run at 1 GiB and 50 GiB)::

    reattach               (a) same volume, nothing changed
    reattach-and-restore   (b) a Snapshot is taken first and the data changed; after the rebuild the volume is restored to the Snapshot (timed on its own)
    bump-and-reattach      (c) the one pinned package is raised to the next version; the volume is untouched; the app reports the version

``S_rebuild`` is the operator's ``create-stack`` call to the client's quick check (T5): one cross-clock interval whose parts are recorded as
single-clock intervals (stack creation, reachability, OS preparation, mount, app). Boot disk is EBS; no comparison with other data layers is made.

The driver role cannot create the stack's resources: the stack is created through a CloudFormation service role (``--cfn-role-arn`` or
``P5_M4_CFN_ROLE_ARN``, the stack output ``RebuildStackRoleArn`` of the driver stack with ``EnableRebuild=true``).

Usage (``P5_PRIVATE_DIR`` and ``P5_M4_MID`` must be set)::

    python3 -m benchmarks.recovery.m4_clean_rebuild --dry-run                  # the pinned inputs (8.1), no AWS call except the AMI parameter
    python3 -m benchmarks.recovery.m4_clean_rebuild dry-run --cfn-role-arn <arn> [--stages g10l,g1,g50]
    python3 -m benchmarks.recovery.m4_clean_rebuild run --cfn-role-arn <arn> --plan-id <sha256> [--stages ...]
    python3 -m benchmarks.recovery.m4_clean_rebuild status | inspect | export | teardown | verify
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import logging
import os
import re
import subprocess  # noqa: S404 - git, gh and aws --version with argument lists
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from benchmarks.recovery import guards, ops, teardown
from benchmarks.recovery import m0_capability as m0
from benchmarks.recovery import m1_measure as m1
from benchmarks.recovery import m2_backup_restore as m2
from benchmarks.recovery.common import (
    HEARTBEAT_SECONDS,
    TIMESTAMP_RESOLUTION_CAVEAT,
    Heartbeat,
    RecordError,
    iso_utc,
    keep_awake,
    make_group,
    parse_utc,
    read_with_backoff,
    utc_now,
)

logger = logging.getLogger("m4")
PLACEHOLDER_MID = "p5-m4-00000000"
MID = os.environ.get("P5_M4_MID", PLACEHOLDER_MID)
DATE = MID.rsplit("-", 1)[-1]
EXPORT_POLICY = "p5m_m4_policy"
REPS = 4
ROUTE = "cloudformation"
PROFILE = "large-file"
VARIANT_A, VARIANT_B, VARIANT_C = "reattach", "reattach-and-restore", "bump-and-reattach"
SERIES_GIB = {"g1": 1, "g10l": 10, "g50": 50, "g10r": 10}
# g10r: variant (b) again at 10 GiB, four repetitions on their own volume. The first run's (b) lost repetition 1 (its record failed
# validation after a resume); the maintainer asked for no repetition left out (2026-11-28), so (b) is measured once more as a whole.
VARIANTS_BY_KEY = {"g10l": (VARIANT_A, VARIANT_B, VARIANT_C), "g1": (VARIANT_A,), "g50": (VARIANT_A,), "g10r": (VARIANT_B,)}
M2_KEY = {"g10r": "g10l"}  # M2's tables (sizes, estimates, SSD plan) are keyed by its series names
STAGES_DEFAULT = ("g10l", "g1", "g50")
CLIENT_TYPE, FALLBACK_TYPE = "c7gn.large", "c6gn.large"  # the maintainer's rule (2026-11-23): when c7gn.large cannot be launched, use c6gn.large
CAPACITY_REFUSAL = re.compile(r"InsufficientInstanceCapacity|sufficient \S+ capacity", re.I)
TEMPLATE_FILE = "file://templates/recovery-measurement-client.yaml"
TEMPLATE_PATH = m0.REPO / "templates" / "recovery-measurement-client.yaml"
INPUT_DIR = Path(__file__).resolve().parent / "m4_inputs"
AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
APP_PORT = 8080
LIB_DIR = "/opt/p5m/lib"
REBUILD_HOURS = 0.45  # an allowance for one rebuild with its quiet-window wait; the client bills while it exists
RESTORE_ROUTE = "rest-patch"  # the route M1 used for the whole-volume restore on this file system
STACK_WAIT_LIMIT_SECONDS = 30 * 60
STACK_POLL_SECONDS = 5
SSM_STAMP = re.compile(r"^(PREP_START|PREP_END|MAN_START|MAN_END|MAN_SHA|MOUNT_START|MOUNT_OK|APP_START|APP_RESPONSE|APP_JSON) (.+)$", re.M)
ATTESTATION_NONE = ("no GitHub artifact attestation is attached to these inputs (the lock, the template and the app are files of this repository, not release "
                    "artifacts); the first adopter of attestations is the Observability repository (Phase 4 D-5), so this is not a gap of the first pillar")


def series(key: str) -> m1.Series:
    return m1.Series(key, vol_name(key), SERIES_GIB[key], PROFILE)


def vol_name(key: str) -> str:
    return f"p5m_m4_{key}_v1"


def stack_name(n: int) -> str:
    """``p5m-m4-<date>-c<NN>``: the pattern the driver role's stack ARN allows."""
    return f"p5m-m4-{DATE}-c{n:02d}"


def snapshot_name(i: int) -> str:
    return f"p5m_m4_r{i}"


def parse_stages(text: str) -> list[str]:
    keys = [k.strip() for k in text.split(",") if k.strip()]
    for k in keys:
        if k not in VARIANTS_BY_KEY:
            raise ValueError(f"unknown series {k!r}")
    return keys


# ---------------------------------------------------------------------------
# The pinned inputs (task 8.1)
# ---------------------------------------------------------------------------
def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_lock(text: str) -> list[dict[str, Any]]:
    """Read a lock file: every requirement must be ``name==version`` with at least one ``--hash=sha256:<64 hex>``.

    Raises:
        ValueError: A requirement without an exact version or without a hash (``pip --require-hashes`` would refuse it too).
    """
    joined = re.sub(r"\\\s*\n", " ", text)
    out: list[dict[str, Any]] = []
    for line in joined.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][A-Za-z0-9.!+_-]*)((?:\s+--hash=sha256:[0-9a-f]{64})+)", line)
        if not m:
            raise ValueError(f"not an exact, hashed requirement: {line!r}")
        out.append({"name": m.group(1).lower(), "version": m.group(2), "hashes": re.findall(r"sha256:([0-9a-f]{64})", m.group(3))})
    if not out:
        raise ValueError("the lock has no requirement")
    return out


def bump_difference(base: list[dict[str, Any]], bumped: list[dict[str, Any]]) -> dict[str, str]:
    """The one package whose version differs between the base lock and the variant (c) lock; anything else differing is an error."""
    if [p["name"] for p in base] != [p["name"] for p in bumped]:
        raise ValueError("the bumped lock must name the same packages")
    changed = [(a, b) for a, b in zip(base, bumped, strict=True) if a["version"] != b["version"] or a["hashes"] != b["hashes"]]
    if len(changed) != 1 or changed[0][0]["version"] == changed[0][1]["version"]:
        raise ValueError("variant (c) must raise exactly one package to a different version")
    a, b = changed[0]
    return {"package": a["name"], "from": a["version"], "to": b["version"]}


def template_commit() -> tuple[str, str]:
    """(git commit SHA, how it was found). The driver tarball has no ``.git``: then the code commit of ``P5_GIT_SHA`` is named as such."""
    try:  # the driver instance has neither a .git directory nor a git binary
        proc = subprocess.run(["git", "log", "-1", "--format=%H", "--", "templates/recovery-measurement-client.yaml"], stdin=subprocess.DEVNULL,  # noqa: S603, S607
                              capture_output=True, text=True, cwd=m0.REPO, check=False)
    except OSError:
        proc = None
    sha = proc.stdout.strip() if proc else ""
    if proc and proc.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", sha):
        return sha, "git log of the template file"
    env = os.environ.get("P5_M4_TEMPLATE_COMMIT") or os.environ.get("P5_GIT_SHA", "")
    if re.fullmatch(r"[0-9a-f]{40}", env):
        return env, "the code commit of the driver package (no .git on the driver)"
    return "unknown", "not available"


def attestation_status(artifact: str | None = None, repo: str | None = None) -> dict[str, Any]:
    """Run ``gh attestation verify`` when an attested artifact is named; otherwise say that none is attached and why (Requirement 14.3)."""
    if not artifact or not repo:
        return {"attestation_verified": False, "attestation_reason": ATTESTATION_NONE}
    t0 = time.monotonic()
    try:
        proc = subprocess.run(["gh", "attestation", "verify", artifact, "--repo", repo], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=False)  # noqa: S603, S607
    except (OSError, subprocess.SubprocessError) as exc:
        return {"attestation_verified": False, "attestation_reason": f"gh attestation verify could not run: {type(exc).__name__}"}
    ok = proc.returncode == 0
    return {"attestation_verified": ok, "attestation_reason": "verified" if ok else f"gh attestation verify exited {proc.returncode}: {proc.stderr.strip()[:200]}",
            "attestation_seconds": round(time.monotonic() - t0, 1)}  # fmt: skip


def rebuild_inputs(*, ami_id: str, ami_resolved_on: str, attestation: dict[str, Any] | None = None) -> dict[str, Any]:
    """The pinned inputs and their hashes, as written into every record's ``config`` (the list of 8.1)."""
    lock_text, bump_text = (INPUT_DIR / "requirements.lock").read_text(), (INPUT_DIR / "requirements.bump.lock").read_text()
    base, bumped = parse_lock(lock_text), parse_lock(bump_text)
    diff = bump_difference(base, bumped)
    tcommit, how = template_commit()
    pins = m0.REPO / "requirements.txt"
    pinned = [ln for ln in pins.read_text().splitlines() if ln.strip() and not ln.startswith("#")] if pins.exists() else []
    return {
        "ami": {"id": ami_id, "resolved_on": ami_resolved_on, "ssm_parameter": AMI_PARAMETER,
                "basis": "resolved on the measurement day from the public SSM parameter and fixed for the whole series"},
        "lock": {"file": "requirements.lock", "sha256": hashlib.sha256(lock_text.encode()).hexdigest(), "packages": [f"{p['name']}=={p['version']}" for p in base],
                 "basis": "exact version and sha256 of the wheel; pip --require-hashes --no-deps"},
        "bump_lock": {"file": "requirements.bump.lock", "sha256": hashlib.sha256(bump_text.encode()).hexdigest(), "packages": [f"{p['name']}=={p['version']}" for p in bumped],
                      "change": diff},
        "template": {"file": "templates/recovery-measurement-client.yaml", "sha256": _sha256_file(TEMPLATE_PATH) if TEMPLATE_PATH.exists() else "unavailable",
                     "git_commit": tcommit, "git_commit_source": how},
        "app": {"file": "m4_inputs/app.py", "sha256": _sha256_file(INPUT_DIR / "app.py"), "basis": "standard library only; reports the sha256 of itself and of the data manifest and the pinned package version"},
        "first_pillar_pins": {"file": "requirements.txt", "exact_pins": len(pinned) and all("==" in p for p in pinned), "entries": len(pinned), "hashes": False,
                              "basis": "the repository's requirements files pin exact versions without hashes, so a hashed lock of one package was added for M4"},
        **(attestation or attestation_status()),
    }


# ---------------------------------------------------------------------------
# Timings and records (pure)
# ---------------------------------------------------------------------------
def parse_stamps(stdout: str) -> dict[str, str]:
    """The ``NAME value`` lines the client scripts print (UTC times, a SHA-256, the app's JSON)."""
    return {m.group(1): m.group(2).strip() for m in SSM_STAMP.finditer(stdout)}


def _gap(a: str | None, b: str | None) -> float | None:
    if not a or not b:
        return None
    return round(max(0.0, (parse_utc(b) - parse_utc(a)).total_seconds()), 1)


def rebuild_timings(
    *, t_inputs: float, t_create_start: float, t_created: float, t_reachable: float, stamps: dict[str, str], quick_done: str, full_done: str | None, full_seconds: float | None,
    poll_seconds: float, volume_restore_seconds: float | None = None, call_seconds: float | None = None,
) -> dict[str, Any]:  # fmt: skip
    """Timings of one rebuild. ``s_rebuild_seconds`` runs from the ``create-stack`` call (operator clock) to the quick check (client clock);
    the parts are single-clock intervals, so they do not add up to it (the rest is the dispatch of the SSM commands and the manifest delivery)."""
    def at(t: float) -> str:
        return iso_utc(datetime.fromtimestamp(t, UTC))
    s_rebuild = max(0.0, (parse_utc(quick_done) - datetime.fromtimestamp(t_create_start, UTC)).total_seconds())
    t: dict[str, Any] = {
        "t_inputs_verified_at": at(t_inputs), "t_stack_create_start_at": at(t_create_start), "t_stack_created_at": at(t_created), "t_ssm_reachable_at": at(t_reachable),
        "t5_quick_check_done_at": quick_done, "s_rebuild_seconds": round(s_rebuild, 1), "s_rebuild_clock_pair": ["operator", "client"],
        "stack_create_seconds": round(max(0.0, t_created - t_create_start), 1), "ssm_reachable_seconds": round(max(0.0, t_reachable - t_created), 1),
        "timings_error_ms": poll_seconds * 1000.0 + 3000.0,
    }  # fmt: skip
    for key, a, b in (("os_prepare_seconds", "PREP_START", "PREP_END"), ("manifest_delivery_seconds", "MAN_START", "MAN_END"), ("mount_seconds", "MOUNT_START", "MOUNT_OK"),
                      ("app_seconds", "APP_START", "APP_RESPONSE")):
        v = _gap(stamps.get(a), stamps.get(b))
        if v is not None:
            t[key] = v
    for name in ("MOUNT_OK", "APP_RESPONSE"):
        if stamps.get(name):
            t[f"t_{name.lower()}_at"] = stamps[name].split()[0]
    q = _gap(stamps.get("APP_RESPONSE"), quick_done)
    if q is not None:
        t["quick_check_seconds"] = q
    if full_done:
        t["full_check_done_at"] = full_done
    if full_seconds is not None:
        t["full_check_seconds"] = full_seconds
    if volume_restore_seconds is not None:
        t["volume_restore_seconds"] = round(volume_restore_seconds, 1)  # its own interval (S_restore of (b)); not the primary metric of the group
    if call_seconds is not None:
        t["operator_call_seconds"] = call_seconds
    return t


def expected_package_version(variant: str, inputs: dict[str, Any]) -> str:
    """The version the app must report: the base lock's, or the bumped lock's for variant (c)."""
    pkg = (inputs["bump_lock"] if variant == VARIANT_C else inputs["lock"])["packages"][0]
    return pkg.split("==", 1)[1]


def rebuild_checks(*, variant: str, inputs: dict[str, Any], stamps: dict[str, str], manifest_sha: str, quick_ok: bool, full_ok: bool) -> list[dict[str, Any]]:
    """The checks of one rebuild. A record is ``ok`` only if every one holds (Requirement 14.5)."""
    try:
        app = json.loads(stamps.get("APP_JSON", ""))
    except ValueError:
        app = {}
    checks = [
        {"name": "manifest_delivered_sha256", "ok": stamps.get("MAN_SHA") == manifest_sha},
        {"name": "app_responded", "ok": bool(app)},
        {"name": "app_manifest_sha256", "ok": app.get("manifest_sha256") == manifest_sha},
        {"name": "app_package_version", "ok": app.get("packaging_version") == expected_package_version(variant, inputs)},
        {"name": "quick_check", "ok": quick_ok},
        {"name": "full_sha256_manifest", "ok": full_ok},
    ]
    if variant == VARIANT_B:
        checks.append({"name": "snapshot_manifest_matches", "ok": full_ok})
    return checks


def build_record(
    *, key: str, variant: str, rep: int, order: int, started_at: str, ended_at: str, timings: dict[str, Any], checks: list[dict[str, Any]], result: str, error: dict[str, str] | None,
    env: dict[str, Any], plan_id: str, caveats: list[str], stack: str, cost_usd: float, config_extra: dict[str, Any], purpose: str,
) -> dict[str, Any]:  # fmt: skip
    """A schema-shaped Run_Record of M4 (the caller writes it)."""
    gib = SERIES_GIB[key]
    return {
        "schema_version": "1", "measurement_id": MID, "run_id": f"{MID}-{variant}-{gib}gib-{PROFILE}-{key}-r{rep:02d}", "measurement": "M4", "variant": variant,
        "purpose": purpose, "started_at": started_at, "ended_at": ended_at, "environment": env,
        "config": {"size_gib": gib, "route": ROUTE, "order": order, "cold": rep == 1, "repetition": rep, "of": REPS, "plan_id": plan_id, "series": key,
                   "client_baseline_gbps": 6.25, **config_extra},  # fmt: skip
        "timings": timings, "result": result, "error": error, "checks": checks,
        "resources": [{"kind": "fsx-volume", "ref": vol_name(key)}, {"kind": "stack", "ref": stack}], "estimated_cost_usd": round(cost_usd, 4), "caveats": caveats,
        "variance": {"group": make_group("M4", variant, f"{gib}gib", PROFILE, ROUTE)},
    }


def rep_estimate_usd() -> float:
    return round(REBUILD_HOURS * m2.CLIENT_HOURLY_USD, 4)


def setup_estimate_usd(key: str) -> float:
    return m2.cycle_estimate_usd(M2_KEY.get(key, key))


def total_estimate_usd(keys: list[str] | None = None) -> float:
    keys = keys or list(STAGES_DEFAULT)
    return round(sum(setup_estimate_usd(k) + len(VARIANTS_BY_KEY[k]) * REPS * rep_estimate_usd() for k in keys), 4)


class M4(m2.M2):
    """The M4 sequence on top of the M2 plumbing."""

    MID = MID
    STACK = stack_name(1)
    EXPORT_POLICY = EXPORT_POLICY
    STATE_FILE = "state-m4.json"
    RESULTS_FILE = "results-m4.json"
    MANIFEST_FILE = "teardown-manifest-m4.jsonl"

    def __init__(self, dry: bool, keys: list[str], cfn_role_arn: str, plan_id: str | None = None) -> None:
        super().__init__(dry, [], plan_id)
        self.keys = keys or list(STAGES_DEFAULT)
        self.cfn_role_arn = cfn_role_arn
        self.current_bid = ""
        self.calls_path = self.base / "calls-m4.jsonl"
        self.dry_n: int | None = None
        self.manifests_dir = self.base / "manifests"

    # -- stack names and existence ------------------------------------------------------------------------
    def next_stack_name(self) -> str:
        """The next stack name. A dry-run counts on its own copy so that the plan shows the names the run will use."""
        if self.dry:
            self.dry_n = (self.dry_n if self.dry_n is not None else int(self.state.get("stack_n", 0))) + 1
            return stack_name(self.dry_n)
        n = int(self.state.get("stack_n", 0)) + 1
        self.state["stack_n"] = n
        self.save_state()
        return stack_name(n)

    def stack_gone(self, name: str) -> bool:
        cf = self.sess.client("cloudformation")
        try:
            st = read_with_backoff(lambda: cf.describe_stacks(StackName=name), "CloudFormation describe-stacks")["Stacks"][0]
        except Exception as exc:  # noqa: BLE001
            if "does not exist" in str(exc):
                return True
            raise
        return bool(st["StackStatus"] == "DELETE_COMPLETE")

    def find_planned(self, entry: dict[str, Any]) -> dict[str, Any] | None:
        """Resolve a ``planned`` client stack by name (other kinds go to the base class).

        A stopped attempt can leave a planned entry whose create-stack never ran or rolled back; when another entry of that name was created,
        or the stack is gone, the planned one is abandoned without binding it to a resource.
        """
        if entry["kind"] != "stack":
            return super().find_planned(entry)
        if any(e["entry_id"] != entry["entry_id"] and e["kind"] == "stack" and e["name"] == entry["name"] for e in self.manifest.created()):
            return None
        if self.stack_gone(entry["name"]):
            return None
        st = read_with_backoff(lambda: self.sess.client("cloudformation").describe_stacks(StackName=entry["name"]), "CloudFormation describe-stacks")["Stacks"][0]
        return {"uuid": st["StackId"]}

    def exists(self, entry: dict[str, Any]) -> bool:
        if entry["kind"] == "stack":
            return not self.stack_gone(entry["name"])
        return super().exists(entry)

    def wait_stack_created(self, name: str) -> tuple[float, str]:
        """Poll until CREATE_COMPLETE; returns (time of the first poll that saw it, stack id). Binds the instance and its address."""
        cf = self.sess.client("cloudformation")
        t0 = time.monotonic()
        while True:
            self.activity = f"waiting for stack {name}"
            st = read_with_backoff(lambda: cf.describe_stacks(StackName=name), "CloudFormation describe-stacks")["Stacks"][0]
            seen = time.time()
            if st["StackStatus"] == "CREATE_COMPLETE":
                outputs = {o["OutputKey"]: o["OutputValue"] for o in st.get("Outputs", [])}
                iid = outputs["InstanceId"]
                ip = read_with_backoff(lambda: self.sess.client("ec2").describe_instances(InstanceIds=[iid]), "EC2 describe-instances")["Reservations"][0]["Instances"][0]["PrivateIpAddress"]
                self.bind(m0._s("instance-id", "id"), iid)  # noqa: SLF001
                self.bind(m0._s("client-ip", "ip"), ip)  # noqa: SLF001
                self.state["client_ip"] = ip
                self.save_state()
                return seen, str(st["StackId"])
            if st["StackStatus"].endswith(("FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_IN_PROGRESS")):
                reason = self.capacity_refused(name)
                if reason and self.instance_type() == CLIENT_TYPE:
                    self.fall_back(name, reason)
                raise SystemExit(f"stack {name} ended in {st['StackStatus']}; stop and look")
            if time.monotonic() - t0 > STACK_WAIT_LIMIT_SECONDS:
                raise SystemExit(f"stack {name} still {st['StackStatus']} after {STACK_WAIT_LIMIT_SECONDS} s; stop and look")
            time.sleep(STACK_POLL_SECONDS)

    def wait_stack_deleted(self, name: str) -> None:
        t0 = time.monotonic()
        while not self.stack_gone(name):
            if time.monotonic() - t0 > STACK_WAIT_LIMIT_SECONDS:
                raise SystemExit(f"stack {name} not deleted after {STACK_WAIT_LIMIT_SECONDS} s; stop and look")
            self.activity = f"waiting for stack {name} to be deleted"
            time.sleep(STACK_POLL_SECONDS)

    # -- one client stack: create and delete (each its own step, so the plan lists both) -----------------------------
    def instance_type(self) -> str:
        return str(self.state.get("client_instance_type") or CLIENT_TYPE)

    def stack_params(self) -> list[str]:
        b = self.baseline["client_placement"]
        return [f"ParameterKey=MeasurementId,ParameterValue={MID}", f"ParameterKey=SubnetId,ParameterValue={b['recommended_subnet'].split(' ')[0]}",
                f"ParameterKey=SecurityGroupId,ParameterValue={b['recommended_security_group'].split(' ')[0]}", f"ParameterKey=AmiId,ParameterValue={self.state.get('ami', '<ami>')}",
                f"ParameterKey=InstanceType,ParameterValue={self.instance_type()}"]  # fmt: skip

    def capacity_refused(self, name: str) -> str:
        """The stack event that refused the launch for want of EC2 capacity ("" when the rollback had another cause)."""
        events = read_with_backoff(lambda: self.sess.client("cloudformation").describe_stack_events(StackName=name), "CloudFormation describe-stack-events").get("StackEvents", [])
        return next((str(e.get("ResourceStatusReason", ""))[:300] for e in events if CAPACITY_REFUSAL.search(str(e.get("ResourceStatusReason", "")))), "")

    def fall_back(self, name: str, reason: str) -> None:
        """Switch the next client to the fallback type and ask the sequence to run this step again; the repetition resumes at the client's creation."""
        self.state["client_instance_type"] = FALLBACK_TYPE
        self.state["rolled_back_stack"] = name
        self.state["retry_requested"] = f"EC2 capacity: {name} could not launch {CLIENT_TYPE}"
        if getattr(self, "current_bid", ""):
            self.state.setdefault("resume_at_create", {})[self.current_bid] = f"the create-stack of {name} rolled back on EC2 capacity ({CLIENT_TYPE}); the client is {FALLBACK_TYPE} from here on"
        self.save_state()
        raise SystemExit(f"capacity fallback: {reason}; the next client is {FALLBACK_TYPE} (the sequence runs this step again)")

    def create_client_stack(self, tag: str) -> tuple[str, float, float, str]:
        """Create the next client stack; returns (name, create-call time, CREATE_COMPLETE seen, stack id)."""
        name = self.next_stack_name()
        entry = None if self.dry else self.manifest.plan("stack", name)
        op = ops.cfn_create_stack(name, TEMPLATE_FILE, self.stack_params(), measurement_id=MID, role_arn=self.cfn_role_arn)[0]
        t_start = time.time()
        res = self.step(f"{tag}-create-stack", m0.aws_op(*op.argv[1:]), route=ROUTE)
        if self.dry:
            self.__dict__["_dry_has_client"] = True
            return name, t_start, t_start, "<stack-id>"
        if res["outcome"] != "ok":
            self.manifest.abandon(entry)
            raise SystemExit(f"create-stack {name} failed: {res}")
        t_created, stack_id = self.wait_stack_created(name)
        self.manifest.confirm(entry, uuid=stack_id, readback=lambda: {"name": name, "uuid": stack_id})
        self.state["cur_stack"] = {"name": name, "id": stack_id, "entry": entry}
        self._client_up(time.time())
        self.save_state()
        return name, t_start, t_created, stack_id

    def delete_client_stack(self, tag: str) -> None:
        """Delete the current client stack and read back that it is gone (describe-stacks: does not exist)."""
        cur = self.state.get("cur_stack")
        if not self.dry and not cur:
            raise SystemExit("no client stack is recorded in the state; stop and look")
        name = cur["name"] if (cur and not self.dry) else self.stack_label()
        if not self.dry:
            self.manifest.record_delete(cur["entry"])
        res = self.step(f"{tag}-delete-stack", ops.cfn_delete_stack(name)[0], route=ROUTE)
        if self.dry:
            self.__dict__["_dry_has_client"] = False
            return
        if res["outcome"] != "ok":
            raise SystemExit(f"delete-stack {name} failed: {res}")
        self.wait_stack_deleted(name)
        self._client_down(time.time())
        self.manifest.record_done(cur["entry"])
        self.state["cur_stack"] = None
        self.save_state()

    def base_rest(self) -> bool:  # type: ignore[override]
        """The export policy, the client packages and the client tool, for the client that exists now; returns whether the policy was made.

        Each stage's teardown deletes the export policy, and each stage has its own first client, so the flags of an earlier stage do not count:
        the install and tool flags belong to the client stack named in ``client-for``, the policy flag to a live export-policy entry of the manifest.
        A dry-run leaves the flags as it found them.
        """
        flags = self.state.setdefault("flags", {})
        stack = (self.state.get("cur_stack") or {}).get("name") or "<first-client>"
        live_policy = any(e["kind"] == "export-policy" and not e.get("done_at") and not e.get("deleted_at") for e in self.manifest.created())
        drop = ([] if flags.get("client-for") == stack else ["client-install", *[k for k in flags if k.startswith("tool-")]]) + ([] if live_policy else ["export-policy"])
        saved = {k: flags[k] for k in drop if k in flags}
        for k in drop:
            flags.pop(k, None)
        super().base_rest()
        if self.dry:
            flags.update(saved)
        else:
            flags["client-for"] = stack
            self.save_state()
        return "export-policy" in drop

    def has_client(self) -> bool:
        """Whether a client stack exists at this point of the sequence (a dry-run follows its own plan)."""
        return bool(self.__dict__["_dry_has_client"]) if self.dry and "_dry_has_client" in self.__dict__ else bool(self.state.get("cur_stack"))

    def stack_label(self) -> str:
        """Dry-run label of the stack that is current at this point of the plan."""
        return stack_name(self.dry_n or int(self.state.get("stack_n", 0)) or 1)

    # -- client scripts -------------------------------------------------------------------------------------------
    @staticmethod
    def stamp(name: str) -> str:
        return f"echo {name} $(date -u +%Y-%m-%dT%H:%M:%SZ)"

    def os_prepare_commands(self, lock_text: str, manifest_b64: str, manifest_path: str) -> list[str]:
        """Install, stage the tool, the app and the lock, install the pinned package with hashes, deliver the manifest and hash it on the client."""
        tool_b64 = base64.b64encode(m1.dataset.render_client_tool().encode()).decode()
        app_b64 = base64.b64encode((INPUT_DIR / "app.py").read_bytes()).decode()
        lock_b64 = base64.b64encode(lock_text.encode()).decode()
        return [
            self.stamp("PREP_START"),
            "dnf install -y nfs-utils python3.11 python3.11-pip >/dev/null 2>&1",
            f"echo {tool_b64} | base64 -d > {m1.TOOL}", f"mkdir -p {LIB_DIR}", f"echo {app_b64} | base64 -d > /opt/p5m/app.py",
            f"echo {lock_b64} | base64 -d > /opt/p5m/requirements.lock",
            f"{m1.PY} -m pip install --require-hashes --no-deps --target {LIB_DIR} -r /opt/p5m/requirements.lock -q",
            self.stamp("PREP_END"), self.stamp("MAN_START"),
            f"echo {manifest_b64} | base64 -d > {manifest_path}", f"echo MAN_SHA $(sha256sum {manifest_path} | cut -d' ' -f1)", self.stamp("MAN_END"),
        ]

    def mount_app_commands(self, s: m1.Series, nfs_dns: str) -> str:
        """Mount the volume, start the app, wait for its first answer (client clock), then the tool's quick check follows."""
        return "; ".join([
            self.stamp("MOUNT_START"), self.mount_cmd(s, nfs_dns), f"mountpoint -q {s.mnt} && {self.stamp('MOUNT_OK')}",
            f"systemd-run --unit p5m-app --setenv=PYTHONPATH={LIB_DIR} {m1.PY} /opt/p5m/app.py {APP_PORT} {s.manifest} >/dev/null",
            self.stamp("APP_START"),
            f"for i in $(seq 1 150); do curl -sf http://127.0.0.1:{APP_PORT}/ -o /tmp/p5m_app.json && break; sleep 0.2; done",
            self.stamp("APP_RESPONSE"), "echo APP_JSON $(cat /tmp/p5m_app.json)",
        ])  # fmt: skip

    def fetch_manifest(self, tag: str, key: str, s: m1.Series) -> dict[str, Any]:
        """Take the manifest out of the client as SSM command output, store it on the driver and return its SHA-256 (Requirement 14.13)."""
        res = self.ssm(f"{tag}-manifest-read", [f"base64 -w0 {s.manifest}"])
        if self.dry:
            return {}
        cmd_id = json.loads(res["out"])["Command"]["CommandId"]
        inv = read_with_backoff(lambda: self.aws_json(["aws", "ssm", "get-command-invocation", "--command-id", cmd_id, "--instance-id", self.swaps()[m0._s("instance-id", "id")]]), "SSM get-command-invocation")  # noqa: SLF001
        text = str(inv.get("StandardOutputContent", "")).strip()
        if len(text) >= 24000:
            raise SystemExit("the manifest output reached the 24000-character limit of SSM and may be cut; stop and look")
        raw = base64.b64decode(text)
        json.loads(raw)
        self.manifests_dir.mkdir(parents=True, exist_ok=True)
        (self.manifests_dir / f"{key}.json").write_bytes(raw)
        info = {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw), "path": str(self.manifests_dir / f"{key}.json")}
        self.state.setdefault("manifests", {})[key] = info
        self.save_state()
        return info

    def manifest_b64(self, key: str) -> str:
        """The plan holds a symbol (the manifest is made on the client during the run); the run binds it to the content it delivers."""
        symbol = f"<manifest-base64:{key}>"
        if self.dry:
            return symbol
        real = base64.b64encode((self.manifests_dir / f"{key}.json").read_bytes()).decode()
        self.bind(symbol, real)
        return real

    # -- export policy rule of the rebuilt client --------------------------------------------------------------------
    def swap_export_rule(self, tag: str) -> None:
        """Allow the new client's address in the export policy and remove the old client's rule (the address changes with every rebuild)."""
        pol = m0._s(self.EXPORT_POLICY)  # noqa: SLF001
        new_ip = m0._s("client-ip", "ip")  # noqa: SLF001
        old_ip = self.state.get("prev_client_ip")
        if not self.dry:
            self.ensure_alive()
        self.step(f"{tag}-export-rule-add", ops.export_rule_add(pol, new_ip)[0], route="rest-patch")
        idx = m0._s("old-export-rule", "index")  # noqa: SLF001
        if not self.dry and old_ip:
            rules = self.get(f"/protocols/nfs/export-policies/{self.swaps()[pol]}/rules", {"fields": "index,clients.match"}).get("records", [])
            found = [r["index"] for r in rules if any(c.get("match") == f"{old_ip}/32" for c in r.get("clients", []))]
            if len(found) != 1:
                raise SystemExit(f"expected one export rule for the old client, found {len(found)}; stop and look")
            # a rule index is a short number ("1"); bound alone it would also replace the "1" of "ap-northeast-1" in every later call,
            # so the binding is the path segment, which only the delete call carries
            self.state.setdefault("symbols", {}).pop(idx, None)
            self.bind(f"rules/{idx}", f"rules/{found[0]}")
        if self.dry or old_ip:
            self.step(f"{tag}-export-rule-delete", ops.export_rule_delete(pol, idx)[0], route="rest-patch")

    # ======================================================================================
    # The sequence
    # ======================================================================================
    def sequence(self) -> None:
        self.order = int(self.state.get("order", 0)) if not self.dry else 0
        for key in self.keys:
            m2.check_ssd_plan(M2_KEY.get(key, key), restoring=False)
            self.setup(key)
            for variant in VARIANTS_BY_KEY[key]:
                for i in range(1, REPS + 1):
                    self.rebuild(key, variant, i)
            self.retire(key)
        self.finish()

    def resume_at_create(self, bid: str) -> str:
        """The reason a maintainer wrote to resume this repetition at the new client's creation ("" when not resuming).

        Only for a repetition that stopped after the old client was handled and deleted and before the new client existed (for example an EC2
        capacity refusal): the measured window starts at the inputs check before create-stack, so nothing measured is lost or repeated.
        """
        return str((self.state.get("resume_at_create") or {}).get(bid, ""))

    def started_block_check(self, bid: str) -> None:
        if self.state.get("blocks", {}).get(bid) == "started" and not self.resume_at_create(bid):
            raise SystemExit(f"block {bid} was started and not finished; a rebuild has no mid-way resume. Read the log, `inspect` the stack and the volume, then clear the block by hand")

    def setup(self, key: str) -> None:
        """The first client (once), the volume with its dataset, and the manifest taken out as SSM output."""
        bid = f"{key}:setup"
        self.started_block_check(bid)
        if not self.block(bid):
            return
        s = series(key)
        tag = f"{key}-setup"
        self.cost_check(setup_estimate_usd(key))
        self.cost_begin()
        if not self.has_client():
            self.create_client_stack(f"{tag}-first")
            if not self.dry:
                self.state["prev_client_ip"] = self.state.get("client_ip")
                self.save_state()
        if self.base_rest() and self.flag(f"{bid}:volume"):  # the policy was made again after an earlier stage's teardown; the existing volume points to it again
            self.step(f"{tag}-volume-export-policy", ops._rest("PATCH", f"/api/storage/volumes/{m0._s(s.vol, 'ontap-uuid-of')}",  # noqa: SLF001
                                                            body={"nas": {"export_policy": {"name": self.EXPORT_POLICY}}}), route="rest-patch")
        if not self.dry:
            self.order += 1
            self.state["order"] = self.order
            self.save_state()
            guards.check_ssd_headroom(capacity_gib=self.baseline["file_system"]["ssd_capacity_gib"], used_gib=self.baseline["ssd_usage"]["storage_used_ssd_gib_approx"],
                                      recovery_queue_gib=0.0, planned_gib=s.size_mb / 1024, restore_volume_gib=0.0)  # fmt: skip
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        self.once(f"{bid}:volume", lambda: self.create_volume(tag, s))
        self.ssm(f"{tag}-mount", [self.mount_cmd(s, nfs_dns), f"mountpoint -q {s.mnt} && echo mounted"])
        gen = f"{bid}:data"
        if not self.flag(gen):
            if not self.dry:
                self.wait_quiet()
            params = {"profile": s.profile, "file_size_bytes": s.spec.file_size_bytes, "file_count": s.spec.file_count, "files_per_dir": s.spec.files_per_dir,
                      "max_mib_per_s": m1.CLIENT_IO_MIB_S}  # fmt: skip
            res = self.tool(f"{tag}-generate", "generate", f"{s.mnt}/ds", s.manifest, params, timeout_s=4 * 3600)
            if not self.dry:
                out = self.last_json(res)
                if not out.get("ok"):
                    raise SystemExit(f"dataset generation failed: {res.get('stdout')} {res.get('stderr')}")
                self.state.setdefault("datasets", {})[s.vol] = {"manifest_sha256": out["manifest_sha256"], "files": out["files"]}
            self.set_flag(gen)
        self.once(f"{bid}:manifest", lambda: self.fetch_manifest(tag, key, s))
        self.ssm(f"{tag}-sync", ["sync"])
        self.ssm(f"{tag}-umount", ["cd /", f"umount {s.mnt} && echo unmounted"])
        self.end(bid)

    def rebuild(self, key: str, variant: str, i: int) -> None:
        bid = f"{key}:{variant}:{i}"
        self.started_block_check(bid)
        if not self.block(bid):
            return
        self.current_bid = bid
        self.cost_check(rep_estimate_usd())
        self.cost_begin()
        self.record_written = False
        try:
            self._rebuild(key, variant, i)
        finally:
            if self.record_written:
                if not self.dry and self.resume_at_create(bid):
                    self.state["resume_at_create"].pop(bid, None)
                    self.save_state()
                self.end(bid)

    def _rebuild(self, key: str, variant: str, i: int) -> None:
        s = series(key)
        tag = f"{key}-{variant}-{i}"
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        inputs = self.state.get("inputs") or {}
        lock_text = (INPUT_DIR / ("requirements.bump.lock" if variant == VARIANT_C else "requirements.lock")).read_text()
        man_info = self.state.get("manifests", {}).get(key, {"sha256": "<manifest-sha256>"})
        ovol = m0._s(s.vol, "ontap-uuid-of")  # noqa: SLF001
        snap = snapshot_name(i)
        resume = self.resume_at_create(f"{key}:{variant}:{i}")
        # 1. the old client: (b) takes a Snapshot and changes the data, then every variant leaves the volume unmounted
        if variant == VARIANT_B and not resume:
            self.ssm(f"{tag}-mount-old", [self.mount_cmd(s, nfs_dns), f"mountpoint -q {s.mnt} && echo mounted"])
            if not self.dry:
                self.ensure_alive()
            self.step(f"{tag}-snapshot-create", ops.create_snapshot(ovol, snap)[0], route=RESTORE_ROUTE)
            self.tool(f"{tag}-mutate", "mutate", f"{s.mnt}/ds", "/root/man_mutated.json", {"seed": i}, extra=f"cp {s.manifest} /root/man_mutated.json")
            self.ssm(f"{tag}-sync", ["sync"])
            self.ssm(f"{tag}-umount-old", ["cd /", f"umount {s.mnt} && echo unmounted"])
        if not self.dry:
            self.order += 1
            self.state["order"] = self.order
            self.save_state()
            self.wait_quiet()
            clock = self.clocks()
        else:
            clock = {}
        started = iso_utc(utc_now())
        # 2. throw the old client away (nothing on it is kept: the manifest is on the driver)
        if not resume:
            if not self.dry:  # the run's own dry pass goes through every later repetition first; it must leave the state as it found it
                self.state["prev_client_ip"] = self.state.get("client_ip")
            self.delete_client_stack(tag)
        if resume and self.state.get("rolled_back_stack"):  # the stack the capacity refusal left in ROLLBACK_COMPLETE, removed before the new one
            gone = str(self.state["rolled_back_stack"])
            self.step(f"{tag}-delete-rolled-back-stack", ops.cfn_delete_stack(gone)[0], route=ROUTE)
            if not self.dry:
                self.wait_stack_deleted(gone)
                for e in [e for e in self.manifest.entries() if e["kind"] == "stack" and e["name"] == gone and e.get("state") == "planned"]:
                    self.manifest.abandon(e["entry_id"])
                self.state.pop("rolled_back_stack", None)
                self.save_state()
        # 3. verify the inputs, then the clock starts at create-stack
        t_inputs = time.time()
        if not self.dry:
            self.verify_inputs(inputs)
        new_stack, t_create_start, t_created, _ = self.create_client_stack(tag)
        if not self.dry:
            self.wait_client_online()
        t_reachable = time.time()
        self.swap_export_rule(tag)
        prep = self.ssm(f"{tag}-os-prepare", self.os_prepare_commands(lock_text, self.manifest_b64(key), s.manifest), timeout_s=1800)
        restore_s: float | None = None
        if variant == VARIANT_B:
            op = ops.snapshot_restore(m0.SVM, s.vol, ovol, snap, RESTORE_ROUTE)[0]
            t0 = time.monotonic()
            res = self.step(f"{tag}-snapshot-restore", op, route=RESTORE_ROUTE, guard=None if self.dry else self.guard("volume-snapshot-restore", "fsx-volume", s.vol))
            restore_s = round(time.monotonic() - t0, 1)
            if not self.dry and res["outcome"] != "ok":
                self.rebuild_error(key, variant, i, s, started, {"code": str(res.get("outcome")), "source": "ontap", "message": str(res.get("message", ""))[:300]}, clock, new_stack, inputs)
                return
        extra = self.mount_app_commands(s, nfs_dns)
        qres = self.tool(f"{tag}-quick", "quick_check", f"{s.mnt}/ds", s.manifest, extra=extra)
        full_res = self.tool(f"{tag}-full", "full_check", f"{s.mnt}/ds", s.manifest)
        self.ssm(f"{tag}-umount", ["cd /", f"umount {s.mnt} && echo unmounted"])
        if self.dry:
            return
        stamps = parse_stamps(str(prep.get("stdout", "")) + "\n" + str(qres.get("stdout", "")))
        quick, full = self.last_json(qres), self.last_json(full_res)
        error: dict[str, str] | None = None
        timings: dict[str, Any] = {}
        if quick.get("done_at") and prep.get("client_ok"):
            timings = rebuild_timings(t_inputs=t_inputs, t_create_start=t_create_start, t_created=t_created, t_reachable=t_reachable, stamps=stamps, quick_done=quick["done_at"],
                                      full_done=full.get("done_at"), full_seconds=full.get("seconds"), poll_seconds=STACK_POLL_SECONDS, volume_restore_seconds=restore_s,
                                      call_seconds=None)  # fmt: skip
        else:
            error = {"code": "no-client-times", "source": "script", "message": "the OS preparation failed or the quick-check time was not captured"}
        checks = rebuild_checks(variant=variant, inputs=inputs, stamps=stamps, manifest_sha=man_info["sha256"], quick_ok=bool(quick.get("ok")), full_ok=bool(full.get("ok")))
        self.finish_rebuild(key, variant, i, s, started, timings, checks, error, clock, new_stack, inputs, man_info, restore_s)

    def verify_inputs(self, inputs: dict[str, Any]) -> None:
        """Recompute the hashes of the inputs just before the rebuild; a difference from the pinned values stops the run (Requirement 14.2)."""
        now = rebuild_inputs(ami_id=inputs["ami"]["id"], ami_resolved_on=inputs["ami"]["resolved_on"])
        for k in ("lock", "bump_lock", "app"):
            if now[k]["sha256"] != inputs[k]["sha256"]:
                raise SystemExit(f"input {k} changed since the dry-run ({now[k]['sha256']} != {inputs[k]['sha256']}); stop and look")
        if inputs["template"]["sha256"] != "unavailable" and now["template"]["sha256"] != inputs["template"]["sha256"]:
            raise SystemExit("the client template changed since the dry-run; stop and look")

    def rebuild_error(self, key: str, variant: str, i: int, s: m1.Series, started: str, error: dict[str, str], clock: dict[str, float], stack: str, inputs: dict[str, Any]) -> None:
        self.finish_rebuild(key, variant, i, s, started, {}, [{"name": "set_up", "ok": False}], error, clock, stack, inputs, {}, None)

    def finish_rebuild(self, key: str, variant: str, i: int, s: m1.Series, started: str, timings: dict[str, Any], checks: list[dict[str, Any]], error: dict[str, str] | None,
                       clock: dict[str, float], stack: str, inputs: dict[str, Any], man_info: dict[str, Any], restore_s: float | None) -> None:  # fmt: skip
        ok = error is None and bool(checks) and all(c["ok"] for c in checks)
        ended = iso_utc(max(utc_now(), parse_utc(started) + timedelta(seconds=1)))
        env = self.env2(s, self.last_load, clock)
        attestation = {k: inputs[k] for k in ("attestation_verified", "attestation_reason") if k in inputs}
        rec = build_record(
            key=key, variant=variant, rep=i, order=self.order, started_at=started, ended_at=ended, timings=timings, checks=checks, result="ok" if ok else "error",
            error=None if ok else (error or {"code": "check-failed", "source": "script", "message": "a check did not hold"}), env=env, plan_id=self.state.get("plan_id", "0" * 64),
            caveats=["boot disk is EBS; the rebuild time is mostly the stack, the instance start and the OS preparation (see the parts), not the volume",
                     "s_rebuild_seconds runs from the operator's create-stack call to the client's quick check; the parts are single-clock intervals and do not add up to it",
                     "the same volume is reattached in every repetition of a variant; the old stack is deleted (not-found read back) before the new one is created",
                     *([f"variant (b): volume_restore_seconds is the whole-volume restore (route {RESTORE_ROUTE}) and is not part of the group's primary metric"] if variant == VARIANT_B else []),
                     *([f"resumed at the new client's creation (the old client was handled and deleted in the stopped attempt): {self.resume_at_create(f'{key}:{variant}:{i}')}"]
                       if self.resume_at_create(f"{key}:{variant}:{i}") else []),
                     *([f"the client is {self.instance_type()} (baseline 3.0 Gbps against 6.25 for {CLIENT_TYPE}), after an EC2 capacity refusal of {CLIENT_TYPE}"]
                       if self.instance_type() != CLIENT_TYPE else []),
                     *([f"variant (c): the pinned package is raised {inputs['bump_lock']['change']['from']} -> {inputs['bump_lock']['change']['to']}; the volume data is not changed"] if variant == VARIANT_C else []),
                     "no comparison with other data layers (EBS, EFS, S3) is made",
                     TIMESTAMP_RESOLUTION_CAVEAT, *self.version_caveats(env), *self.queue_note()],
            stack=stack, cost_usd=self.cost_actual(),
            config_extra={"inputs": inputs, **attestation, "manifest_sha256": man_info.get("sha256"), "stack_name": stack, "restore_route": RESTORE_ROUTE if variant == VARIANT_B else None,
                          "cache": "remount", "client_instance_type": self.instance_type()},  # fmt: skip
            purpose="baseline-variance" if (key == "g10l" and variant == VARIANT_A) else "new-condition",
        )
        self.write_and_charge(rec)
        if not ok:
            fails = self.state.setdefault("failures", {})
            group = rec["variance"]["group"]
            fails[group] = fails.get(group, 0) + 1
            self.save_state()
            if fails[group] >= 2:
                raise SystemExit(f"Error Budget: 2 failures in {group}; stopping")

    def retire(self, key: str) -> None:
        """The key's volume is done (the client has it unmounted); delete it with SkipFinalBackup=true and purge its queue entry."""
        bid = f"{key}:retire"
        if not self.block(bid):
            return
        self.once(f"{bid}:volume", lambda: self.retire_volume(f"{key}-retire", vol_name(key)))
        self.end(bid)

    def finish(self) -> None:
        """Delete the last client stack (its volume is gone). Nothing of M4 stays except the export policy, which teardown removes."""
        bid = f"final:{'+'.join(self.keys)}"  # per stage: each stage (a unit of its own in the sequence) ends by deleting its own last client
        if not self.has_client() or not self.block(bid):
            return
        self.delete_client_stack("final")
        self.end(bid)

    # -- export ---------------------------------------------------------------------------------------------------------
    def export(self) -> list[str]:
        art = {"queue": self.queue(), "volumes": self.svm_volumes(), "manifests": self.state.get("manifests", {}), "datasets": self.state.get("datasets", {}),
               "inputs": self.state.get("inputs", {}), "client": self.state.get("client", {}), "stack_n": self.state.get("stack_n")}  # fmt: skip
        path = self.base / "export-state-m4.json"
        path.write_text(json.dumps(art, indent=1, default=str))
        files = [str(path), str(self.base / self.RESULTS_FILE), str(self.calls_path), str(self.base / "index.jsonl"), *[str(p) for p in sorted(self.manifests_dir.glob("*.json"))]]
        self.manifest.record_export([f for f in files if Path(f).exists()])
        return files


def summary(records_dir: Path) -> dict[str, Any]:
    """Median, min, max and n per group of the ok records (a quick look; ``summarize`` is the official one)."""
    import statistics  # noqa: PLC0415

    groups: dict[str, list[float]] = {}
    for f in sorted(records_dir.glob(f"{MID}-*.json")):
        r = json.loads(f.read_text())
        v = r["timings"].get("s_rebuild_seconds")
        if r["result"] == "ok" and v is not None:
            groups.setdefault(r["variance"]["group"], []).append(float(v))
    return {g: {"n": len(v), "min": min(v), "median": statistics.median(v), "max": max(v)} for g, v in groups.items()}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("command", nargs="?", choices=["dry-run", "run", "inspect", "export", "teardown", "verify", "status"])
    p.add_argument("--dry-run", action="store_true", dest="inputs_only", help="print the pinned inputs (8.1) and exit")
    p.add_argument("--stages", default="")
    p.add_argument("--plan-id")
    p.add_argument("--cfn-role-arn", default=os.environ.get("P5_M4_CFN_ROLE_ARN", ""))
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    if args.inputs_only and not args.command:
        import boto3  # noqa: PLC0415

        ami = boto3.Session(region_name=m0.REGION).client("ssm").get_parameter(Name=AMI_PARAMETER)["Parameter"]["Value"]
        print(json.dumps(rebuild_inputs(ami_id=ami, ami_resolved_on=datetime.now(UTC).strftime("%Y-%m-%d"), attestation=attestation_status(os.environ.get("P5_M4_ATTEST_ARTIFACT"), os.environ.get("P5_M4_ATTEST_REPO"))), indent=1))
        return 0
    if not args.command:
        p.error("a command or --dry-run is required")
    if MID == PLACEHOLDER_MID:
        print("P5_M4_MID is not set (the form is p5-m4-<YYYYMMDD>)", file=sys.stderr)
        return 2
    if args.command in {"dry-run", "run"} and not re.fullmatch(r"arn:aws:iam::\d{12}:role/[A-Za-z0-9+=,.@_/-]+", args.cfn_role_arn):
        print("--cfn-role-arn (or P5_M4_CFN_ROLE_ARN) must be the CloudFormation service role ARN (the driver stack output RebuildStackRoleArn)", file=sys.stderr)
        return 2
    pr = M4(dry=args.command == "dry-run", keys=parse_stages(args.stages) if args.stages else [], cfn_role_arn=args.cfn_role_arn, plan_id=args.plan_id)
    try:
        if args.command == "status":
            print(json.dumps({"blocks": pr.state.get("blocks", {}), "cost_usd_m4": pr.state.get("cost_usd"), "cost_usd_all": pr.shared.spent(), "failures": pr.state.get("failures", {}),
                              "cur_stack": pr.state.get("cur_stack"), "summary": summary(pr.raw)}, indent=1, default=str))  # fmt: skip
        elif args.command == "inspect":
            pr.open_session()
            print(json.dumps({"volumes": pr.svm_volumes(), "queue": pr.queue(), "load": pr.check_load()}, default=str))
        elif args.command in {"dry-run", "run"}:
            pr.dry = True
            if not pr.state.get("ami") or args.command == "dry-run":
                pr.state["ami"] = pr.sess.client("ssm").get_parameter(Name=AMI_PARAMETER)["Parameter"]["Value"]
                pr.state["ami_resolved_on"] = datetime.now(UTC).strftime("%Y-%m-%d")
                svm = pr.sess.client("fsx").describe_storage_virtual_machines(StorageVirtualMachineIds=[pr.baseline["fsxsvm03_users"]["svm_id"]])["StorageVirtualMachines"][0]
                pr.state["nfs_dns"] = svm["Endpoints"]["Nfs"]["DNSName"]
                pr.state["git_sha"] = os.environ.get("P5_GIT_SHA") or subprocess.run(["git", "rev-parse", "HEAD"], stdin=subprocess.DEVNULL, capture_output=True, text=True, cwd=m0.REPO, check=False).stdout.strip() or "unknown"  # noqa: S603, S607
                pr.state["aws_cli"] = subprocess.run(["aws", "--version"], stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False).stdout.split()[0]  # noqa: S603, S607
                pr.state["inputs"] = rebuild_inputs(ami_id=pr.state["ami"], ami_resolved_on=pr.state["ami_resolved_on"],
                                                    attestation=attestation_status(os.environ.get("P5_M4_ATTEST_ARTIFACT"), os.environ.get("P5_M4_ATTEST_REPO")))  # fmt: skip
                pr.save_state()
            pr.sequence()
            pid = guards.plan_id(pr.plan_ops())
            text = "\n".join([f"# inputs: {json.dumps({k: v for k, v in pr.state['inputs'].items() if k in {'ami', 'lock', 'template', 'app'}}, sort_keys=True)}"]
                             + [f"{n + 1:03d} {x['label']}: {ops.render({k: v for k, v in x.items() if k != 'label'})[:300]}" for n, x in enumerate(pr.plan)])  # fmt: skip
            if args.command == "dry-run":
                (pr.base / f"dryrun-m4-{pid[:8]}.txt").write_text(text + f"\nplan_id={pid}\nsteps={len(pr.plan)}\n")
                print(text)
                print(f"plan_id={pid} steps={len(pr.plan)} expected_cost_usd={total_estimate_usd(pr.keys)}")
                return 0
            if pid != args.plan_id:
                print(f"plan differs from the dry-run: {pid} != {args.plan_id}", file=sys.stderr)
                return 2
            pr.state["plan_id"] = pid
            pr.state.pop("retry_requested", None)  # this run is the sequence's answer to it
            pr.save_state()
            pr.gate.start(pr.gate.register_dry_run(pr.plan_ops()))
            pr.dry, pr.plan = False, []
            pr.client_up = bool(pr.state.get("client_up", False))
            pr.open_session()
            pr.client.poll_interval = 2.0  # type: ignore[union-attr]
            pr.state.setdefault("queue_before", pr.queue())
            pr.state.setdefault("volumes_before", pr.svm_volumes())
            pr.save_state()
            keep_awake()
            beat = Heartbeat(HEARTBEAT_SECONDS, lambda: f"{pr.activity}; blocks started: {[b for b, v in pr.state.get('blocks', {}).items() if v == 'started']}; client_up={pr.client_up}")
            beat.start()
            try:
                pr.sequence()
            finally:
                beat.stop()
            pr.gate.finish()
            print(json.dumps(summary(pr.raw), indent=1))
        elif args.command == "export":
            pr.open_session()
            print(f"exported {pr.export()}")
        elif args.command == "teardown":
            pr.open_session()
            rep = pr.teardown_all()
            print(json.dumps({"executed": len(rep.executed), "purged": rep.purged, "remaining": [e["name"] for e in rep.remaining], "stopped": rep.stopped_reason}))
            return 0 if not rep.stopped_reason else 1
        elif args.command == "verify":
            pr.open_session()
            print(json.dumps({"planned_resolved": pr.manifest.recover_planned(pr.find_planned)}))
            v = teardown.verify_teardown(pr.manifest, pr.backend(), now=lambda: datetime.now(UTC))
            q = [e for e in pr.queue() if str(e["name"]).startswith("p5m_m4_")]
            print(json.dumps({"complete": v.complete, "still_present": v.still_present, "queue_p5m_m4": q}))
            return 0 if v.complete and not q else 1
    except RecordError as exc:
        print(f"record error: {exc}", file=sys.stderr)
        return 2
    finally:
        pr.close_session()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
