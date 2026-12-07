"""Safety guards for the recovery measurements (Requirement 5, design D-4 and D-7).

Every function here either returns quietly or raises :class:`GuardError`. Nothing in this module
reads a file that the agent itself writes: whether an item that needs approval may run is decided
by the limits and the irreversible-operation refusal below, never by a note on disk.

The irreversible-operation patterns follow the Hub's ``scripts/guard_irreversible_ops.py``
(patterns, mutating-verb rule and the three verdicts). ``tests/fixtures/recovery/
guard_selftest_cases.json`` carries that guard's self-test cases, and a test requires this module
to give the same verdict on every one. The module adds REST requests (path and body), the
CMK-creation case, and the ``privileged-delete`` spelling that Requirement 5.11 lists.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from benchmarks.recovery.common import MEASUREMENT_PREFIX, PROJECT_TAG

logger = logging.getLogger(__name__)


class GuardError(RuntimeError):
    """A refusal. The operation must not run."""


class WaitRequired(GuardError):  # noqa: N818 - a refusal that means "try again later"
    """The file system is too busy; wait and check again. Not a failure of the measurement."""


class NeedsHuman(GuardError):  # noqa: N818
    """Stop and tell the maintainer; nothing here may continue unattended."""


# ---------------------------------------------------------------------------
# Names, tags, manifest
# ---------------------------------------------------------------------------

RESTORE_TEST_PREFIX = "awsbackup_restore_test_"

DESTRUCTIVE_OPS = frozenset(
    {
        "volume-snapshot-restore", "restore-file", "volume-delete", "snapmirror-break", "snapmirror-resync",
        "snapmirror-release", "snapmirror-delete", "svm-delete", "svm-peer-delete", "cluster-peer-delete", "clone-split",
        "clone-delete", "recovery-queue-purge", "backup-delete", "volume-restore-from-backup",
        # Third pillar (forensics): an audit configuration, an access point, a bucket, a trail, a login.
        "audit-disable", "audit-delete", "s3-access-point-delete", "s3-bucket-delete", "trail-delete",
        "security-login-delete", "local-user-delete", "unix-user-delete", "cifs-server-delete", "nfs-v4-acl-restore",
    }
)  # fmt: skip

# Kinds named with the AWS-side prefix (``p6f-``, hyphen) instead of the ONTAP-side one (``p6f_``).
AWS_NAMED_KINDS = frozenset({"s3-access-point", "s3-bucket", "cloudtrail-trail"})


def aws_prefix(prefix: str) -> str:
    """The AWS-side spelling of an ONTAP prefix: S3 bucket names cannot hold ``_`` (``p6f_`` -> ``p6f-``)."""
    return prefix[:-1] + "-" if prefix.endswith("_") else prefix


@dataclass(frozen=True)
class ResourceRef:
    """A resource a destructive operation targets.

    Attributes:
        kind: Manifest kind, for example ``ontap-volume`` or ``fsx-backup``.
        name: Resource name.
        uuid: ONTAP UUID or AWS identifier; the manifest entry must carry the same value.
    """

    kind: str
    name: str
    uuid: str


def check_name_prefix(name: str, prefix: str = MEASUREMENT_PREFIX) -> None:
    """Refuse any ONTAP name that does not start with the Measurement_Prefix (P3).

    ``prefix`` selects the profile; the default is the second pillar's ``p5m_``. The third
    pillar passes ``p6f_`` (``benchmarks/forensics/profile.py``), so a ``p5m_`` name is refused
    there and the reverse.
    """
    if not name.startswith(prefix):
        raise GuardError(f"{name!r} does not start with {prefix!r}; refusing to change it")


def check_tags(tags: Mapping[str, str], measurement_id: str, project_tag: Mapping[str, str] | None = None) -> None:
    """Refuse an AWS resource that lacks the Measurement_Tag or carries another measurement's id."""
    expected = {**(PROJECT_TAG if project_tag is None else project_tag), "MeasurementId": measurement_id, "Teardown": "required"}
    for key, value in expected.items():
        if tags.get(key) != value:
            raise GuardError(f"tag {key}={tags.get(key)!r} is not the Measurement_Tag value {value!r}")


def is_restore_test_volume(name: str) -> bool:
    """Whether a volume was created by an AWS Backup restore test (read-only for this tooling)."""
    return name.startswith(RESTORE_TEST_PREFIX)


def _matching_entry(target: ResourceRef, created: Iterable[Mapping[str, Any]]) -> Mapping[str, Any]:
    for entry in created:
        if (
            entry.get("state") == "created"
            and entry.get("kind") == target.kind
            and entry.get("name") == target.name
            and entry.get("uuid") == target.uuid
        ):
            return entry
    raise GuardError(f"{target.kind} {target.name!r} ({target.uuid}) is not a created entry of the manifest")


def check_destructive(
    op: str, target: ResourceRef, created: Iterable[Mapping[str, Any]], prefix: str = MEASUREMENT_PREFIX
) -> None:
    """Allow a destructive operation only on a created manifest entry with the same UUID (D-4).

    The prefix is an additional check. A name that carries the prefix but is not in the manifest,
    or that matches a manifest name with a different UUID, is refused (P3).
    """
    if op not in DESTRUCTIVE_OPS:
        raise GuardError(f"unknown destructive operation {op!r}")
    if target.kind.startswith("ontap-") or target.kind == "snapmirror":
        check_name_prefix(target.name, prefix)
    elif target.kind in AWS_NAMED_KINDS:
        check_name_prefix(target.name, aws_prefix(prefix))
    entry = _matching_entry(target, list(created))
    if op == "recovery-queue-purge" and not entry.get("deleted_at"):
        raise GuardError(f"{target.name!r} has no recorded deletion in the manifest; the purge is refused")


def check_snapmirror_op(
    op: str, source: ResourceRef, destination: ResourceRef, created: Iterable[Mapping[str, Any]], prefix: str = MEASUREMENT_PREFIX
) -> None:
    """A SnapMirror operation needs both ends in the manifest."""
    entries = list(created)
    # The default profile keeps the three-argument call so that a test double with the old signature still fits.
    extra: tuple[str, ...] = () if prefix == MEASUREMENT_PREFIX else (prefix,)
    check_destructive(op, source, entries, *extra)
    check_destructive(op, destination, entries, *extra)


# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------


def check_identity(account_id: str, file_system: Mapping[str, str], expected: Mapping[str, str]) -> None:
    """Refuse to start unless account, region and file system match the configuration."""
    if account_id != expected["account_id"]:
        raise GuardError("the AWS account is not the Verification_FS account")
    if file_system.get("Region") != expected["region"]:
        raise GuardError("the Region is not the Verification_FS Region")
    if file_system.get("FileSystemId") != expected["file_system_id"]:
        raise GuardError("the file system is not the Verification_FS")


def check_cluster_identity(cluster: Mapping[str, Any], baseline: Mapping[str, str]) -> None:
    """Compare ``GET /api/cluster`` with the recorded baseline (name, UUID and version)."""
    version = ((cluster.get("version") or {}).get("full")) or ""
    if not cluster.get("name") or cluster.get("name") != baseline.get("name"):
        raise GuardError("the ONTAP cluster name differs from the recorded baseline")
    if not cluster.get("uuid") or cluster.get("uuid") != baseline.get("uuid"):
        raise GuardError("the ONTAP cluster UUID differs from the recorded baseline")
    if not baseline.get("version") or baseline["version"] not in version:
        raise GuardError("the ONTAP version differs from the recorded baseline")


# ---------------------------------------------------------------------------
# Capacity, load, cost
# ---------------------------------------------------------------------------

SSD_MARGIN_SHARE = 0.20  # provisional
SINGLE_DATASET_LIMIT_GIB = 50
TOTAL_DATA_LIMIT_GIB = 100
BACKGROUND_LOAD_LIMIT_PCT = 10.0  # provisional
IO_CEILING_PCT = 80.0  # provisional
PER_RUN_COST_LIMIT_USD = 10.0
TOTAL_COST_LIMIT_USD = 50.0


def check_ssd_headroom(
    *, capacity_gib: float, used_gib: float, recovery_queue_gib: float, planned_gib: float, restore_volume_gib: float
) -> None:
    """Free SSD must cover the plan, the recovery queue, the restored volume and a 20% margin."""
    free = capacity_gib - used_gib
    needed = planned_gib + recovery_queue_gib + restore_volume_gib + SSD_MARGIN_SHARE * capacity_gib
    if free < needed:
        raise GuardError(f"SSD headroom: {free:g} GiB free, {needed:g} GiB needed (plan, queue, restore, margin)")


def check_data_limits(
    *, datasets_gib: Sequence[float], recovery_queue_gib: float, snapshot_gib: float, clone_gib: float, restored_gib: float
) -> None:
    """Single dataset at most 50 GiB; everything held at once at most 100 GiB."""
    if any(d > SINGLE_DATASET_LIMIT_GIB for d in datasets_gib):
        raise GuardError(f"single dataset above {SINGLE_DATASET_LIMIT_GIB} GiB goes to the Approval_Gate")
    total = sum(datasets_gib) + recovery_queue_gib + snapshot_gib + clone_gib + restored_gib
    if total > TOTAL_DATA_LIMIT_GIB:
        raise GuardError(f"total held data {total:g} GiB is above {TOTAL_DATA_LIMIT_GIB} GiB; goes to the Approval_Gate")


def check_background_load(disk_pct: float, network_pct: float) -> None:
    """Both utilisation maxima of the last 15 minutes must be below 10%."""
    if disk_pct >= BACKGROUND_LOAD_LIMIT_PCT or network_pct >= BACKGROUND_LOAD_LIMIT_PCT:
        raise WaitRequired(f"background load {disk_pct:g}% disk, {network_pct:g}% network; wait")


BACKGROUND_WINDOW_SECONDS = 900
UTILISATION_METRICS = ("FileServerDiskThroughputUtilization", "NetworkThroughputUtilization")


def utilisation_query(file_system_id: str, start: Any, end: Any) -> list[str]:
    """Build the ``aws cloudwatch get-metric-statistics`` argument list for one utilisation metric pair.

    These two FSx metrics carry only the ``FileSystemId`` dimension (observed on a
    first-generation file system; ``FileServer`` / ``Aggregate`` do not exist), so no other
    dimension is passed. ``start`` / ``end`` are ISO-8601 strings; the caller fixes ``end`` to the
    moment right before the measurement.
    """
    return [
        "--namespace", "AWS/FSx", "--dimensions", f"Name=FileSystemId,Value={file_system_id}",
        "--start-time", str(start), "--end-time", str(end), "--period", "60", "--statistics", "Maximum",
    ]  # fmt: skip


MIN_OTHER_MINUTES = 3
def check_background_load_window(
    points: Iterable[Mapping[str, Any]], now_epoch: float, own_intervals: Iterable[tuple[float, float]] = ()
) -> dict[str, float]:
    """Judge the load of OTHER sessions in the 15 minutes immediately before a measurement.
    ``points`` are one-minute datapoints ``{"epoch": float, "disk": pct, "network": pct}`` (``epoch`` is the
    start of the minute). Points older than the window are ignored (14-day maxima were 107% / 357% on the
    verification file system). The metric has only the ``FileSystemId`` dimension, so the measurement's own
    client I/O cannot be separated by label. Method: a minute that overlaps an interval ``(start, end)``
    in which this measurement's own client was running (``own_intervals``, wall-clock epochs) is left out of
    the judgement, and the remaining minutes must still stay below 10%. Load of other sessions that falls
    only inside those minutes is therefore not seen. Fewer than ``MIN_OTHER_MINUTES`` remaining minutes is a
    refusal: no data is not "quiet". Returns the maxima judged and how many minutes were left out.
    """
    lo = now_epoch - BACKGROUND_WINDOW_SECONDS
    own = [(float(a), float(b)) for a, b in own_intervals]
    window = [p for p in points if lo <= float(p["epoch"]) <= now_epoch]
    others = [p for p in window if not any(float(p["epoch"]) < b and float(p["epoch"]) + 60 > a for a, b in own)]
    if len(others) < MIN_OTHER_MINUTES:
        raise WaitRequired(
            f"{len(others)} utilisation minutes of other sessions in the 15 minutes before the measurement "
            f"({len(window) - len(others)} left out as this client's own I/O); cannot judge background load"
        )
    disk = max(float(p["disk"]) for p in others)
    network = max(float(p["network"]) for p in others)
    check_background_load(disk, network)
    return {"disk_max": disk, "network_max": network, "minutes_judged": float(len(others)), "minutes_left_out_own_io": float(len(window) - len(others))}
def check_io_ceiling(disk_pct: float, network_pct: float) -> None:
    """Do not start a new operation while either utilisation is above 80%."""
    if disk_pct > IO_CEILING_PCT or network_pct > IO_CEILING_PCT:
        raise WaitRequired(f"utilisation {disk_pct:g}% disk, {network_pct:g}% network is above {IO_CEILING_PCT:g}%; wait")


class CostLedger:
    """Running total of estimated cost with a per-run and a cumulative ceiling (P11)."""

    def __init__(self, per_run_limit: float = PER_RUN_COST_LIMIT_USD, total_limit: float = TOTAL_COST_LIMIT_USD) -> None:
        self.per_run_limit = per_run_limit
        self.total_limit = total_limit
        self.spent = 0.0

    def reserve(self, amount_usd: float) -> None:
        """Add an estimate, or refuse before anything runs. A refusal spends nothing."""
        if amount_usd < 0:
            raise GuardError("a cost estimate cannot be negative")
        if amount_usd > self.per_run_limit:
            raise GuardError(f"per-run estimate US${amount_usd:g} is above US${self.per_run_limit:g}; confirm with the maintainer")
        if self.spent + amount_usd > self.total_limit:
            raise GuardError(
                f"cumulative estimate US${self.spent + amount_usd:g} would pass US${self.total_limit:g}; confirm with the maintainer"
            )
        self.spent += amount_usd


class SharedCostLedger:
    """Cost estimates of all measurements in one file, with a per-measurement and a cumulative ceiling (P11).

    ``check`` refuses a block that would pass a ceiling before it starts and spends nothing; ``add`` books
    what the block used. Both read the file again, so two drivers cannot both spend the last dollars.
    """

    def __init__(self, path: Any, *, per_measurement_limit: float = PER_RUN_COST_LIMIT_USD, total_limit: float = TOTAL_COST_LIMIT_USD) -> None:
        self.path = Path(path)
        self.per_measurement_limit, self.total_limit = per_measurement_limit, total_limit

    def _read(self) -> dict[str, float]:
        if not self.path.exists():
            return {}
        return {str(k): float(v) for k, v in json.loads(self.path.read_text(encoding="utf-8")).get("measurements_usd", {}).items()}

    def spent(self, measurement_id: str | None = None) -> float:
        data = self._read()
        return round(sum(data.values()) if measurement_id is None else data.get(measurement_id, 0.0), 6)

    def limit_for(self, measurement_id: str) -> float:
        """The per-measurement ceiling: the default, or a higher one the maintainer approved for that measurement (``limits_usd`` in the file,
        written by hand with the approval; never by a measurement). The cumulative ceiling is not changed by it."""
        if not self.path.exists():
            return self.per_measurement_limit
        raised = json.loads(self.path.read_text(encoding="utf-8")).get("limits_usd", {}).get(measurement_id)
        return max(self.per_measurement_limit, float(raised)) if raised is not None else self.per_measurement_limit

    def seed(self, measurement_id: str, amount_usd: float) -> None:
        """Record an earlier measurement's spend once (ignored when the file already has it)."""
        data = self._read()
        if measurement_id not in data:
            self._write({**data, measurement_id: float(amount_usd)})

    def check(self, measurement_id: str, estimate_usd: float) -> None:
        """Refuse before anything runs when ``estimate_usd`` would pass either ceiling."""
        if estimate_usd < 0:
            raise GuardError("a cost estimate cannot be negative")
        mine = self.spent(measurement_id)
        limit = self.limit_for(measurement_id)
        if mine + estimate_usd > limit:
            raise GuardError(f"{measurement_id}: US${mine + estimate_usd:.2f} would pass US${limit:g} for one measurement; confirm with the maintainer")
        if self.spent() + estimate_usd > self.total_limit:
            raise GuardError(f"cumulative US${self.spent() + estimate_usd:.2f} would pass US${self.total_limit:g}; confirm with the maintainer")

    def add(self, measurement_id: str, amount_usd: float) -> None:
        """Book what a block used (an estimate from running hours and storage, not a bill)."""
        if amount_usd < 0:
            raise GuardError("a cost estimate cannot be negative")
        data = self._read()
        data[measurement_id] = round(data.get(measurement_id, 0.0) + amount_usd, 6)
        self._write(data)

    def _write(self, data: dict[str, float]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        keep = {k: v for k, v in json.loads(self.path.read_text(encoding="utf-8")).items() if k not in {"measurements_usd", "note"}} if self.path.exists() else {}
        tmp.write_text(json.dumps({**keep, "measurements_usd": data, "note": "estimates from running hours and storage, not bills"}, indent=1, sort_keys=True), encoding="utf-8")
        tmp.replace(self.path)


# ---------------------------------------------------------------------------
# Waiting
# ---------------------------------------------------------------------------

TERMINAL_STATES = frozenset({"CREATED", "FAILED", "MISCONFIGURED", "DELETED"})
WAIT_LIMIT_SECONDS = 4 * 3600
TERMINAL_WAIT_HUMAN_SECONDS = 3600


@dataclass(frozen=True)
class WaitOutcome:
    """Result of a bounded wait."""

    state: str
    timed_out: bool


def wait_for(
    poll: Callable[[], str],
    *,
    terminal: Iterable[str],
    limit_seconds: float,
    interval: float,
    now: Callable[[], float],
    sleep: Callable[[float], None],
) -> WaitOutcome:
    """Poll until a terminal state, or give up (as ``timed_out``) after ``limit_seconds``."""
    terminal_set = set(terminal)
    start = now()
    while True:
        state = poll()
        if state in terminal_set:
            return WaitOutcome(state, False)
        if now() - start >= limit_seconds:
            return WaitOutcome(state, True)
        sleep(interval)


def wait_for_terminal_after_timeout(
    poll: Callable[[], str],
    *,
    now: Callable[[], float],
    sleep: Callable[[float], None],
    interval: float = 60.0,
    terminal: Iterable[str] = TERMINAL_STATES,
) -> str:
    """After a timeout, do not start the next measurement until the resource is in a final state.

    Raises:
        NeedsHuman: If the state is still not final after one hour.
    """
    terminal_set = set(terminal)
    start = now()
    while True:
        state = poll()
        if state in terminal_set:
            return state
        if now() - start >= TERMINAL_WAIT_HUMAN_SECONDS:
            raise NeedsHuman(f"state {state!r} did not become final within one hour; tell the maintainer")
        sleep(interval)


# ---------------------------------------------------------------------------
# Irreversible operations
# ---------------------------------------------------------------------------

IMMUTABILITY_PATTERNS: dict[str, list[str]] = {
    "FSx for ONTAP SnapLock": [r"snaplock", r"AuditLogVolume", r"PrivilegedDelete", r"privileged[-_]delete", r"SnaplockType", r"VolumeAppendModeEnabled", r"audit-logs"],
    "Snapshot locking / Tamperproof Snapshot": [
        r"snapshot[-_]locking[-_]enabled", r"snaplock[-_]expiry[-_]time", r"modify-snaplock-expiry-time",
        r"snapshot\s+policy\s+create", r"retention[-_]period\d*", r"snapmirror\s+policy\s+add-rule",
    ],
    "S3 Object Lock": [r"object-lock", r"ObjectLock(?:Configuration|Retention|LegalHold)?", r"put-object-retention", r"put-object-legal-hold"],
    "S3 Glacier Vault Lock": [r"initiate-vault-lock", r"complete-vault-lock"],
    "AWS Backup Vault Lock": [r"backup-vault-lock", r"put-backup-vault-lock-configuration", r"ChangeableForDays"],
    "EBS snapshot lock": [r"lock-snapshot", r"CoolOffPeriod"],
    "Terminal / permanently-disabled states": [r"PERMANENTLY_DISABLED", r"permanently[-_]disabled"],
    "Customer managed key creation": [r"\bkms\s+create-key\b", r"\bkms\s+create-grant\b"],
    # Third pillar (Requirement 4.4): an organization trail reaches every account of the organization.
    "CloudTrail organization trail": [r"--is-organization-trail", r"\bcreate-organization-trail\b"],
}  # fmt: skip

_MUTATING = re.compile(
    r"""(?xi)
    \baws\s+[\w-]+\s+(?:create|update|put|modify|delete|initiate|complete|lock|enable|associate|tag)-
  | -X\s*(?:POST|PATCH|PUT|DELETE)
  | --method\s*(?:POST|PATCH|PUT|DELETE)
  | \b(?:volume|vserver|snapmirror)(?:\s+[\w-]+){0,2}?\s+(?:create|modify|delete|add-rule)[\w-]*\s+-\w
    """
)

# ONTAP CLI families that did not reach ``_MUTATING`` (Requirement 4.4 (a), design D-4). A command that starts
# with one of these families and carries a changing verb is mutating. The family has to stand where a command
# starts (line start, after ``;`` ``&`` ``|`` ``(``, after ``ssh <host> '`` or ``sh -c '``), so that a commit
# message or a pull-request body that only names the command is not read as the command (the Hub guard's own
# self-test keeps that case ``allow``). ``show`` is not a changing verb.
_CLI_FAMILY = r"(?:snaplock|cluster|security|event)"
_CLI_CHANGE = r"(?:create|modify|delete|initialize|add-rule|remove|enable|disable|rotate-log|set)"
_CLI_START = r"(?:^|[;&|(]\s*|\bssh\s+\S+\s+['\"]?|\b(?:ba|z)?sh\s+-c\s+['\"])"
_MUTATING_CLI = re.compile(rf"(?im){_CLI_START}\s*{_CLI_FAMILY}(?:\s+[\w-]+){{0,3}}?\s+{_CLI_CHANGE}(?![\w-])")

# Operations that are not irreversible but change cluster-wide behaviour of a shared file system. They are
# refused in the plan and run only in a separate addendum that carries an approval record (D-18, G-5).
APPROVAL_REQUIRED_PATTERNS: dict[str, list[str]] = {
    "cluster log-forwarding": [rf"(?im){_CLI_START}\s*cluster\s+log-forwarding\s+(?:create|modify|delete)(?![\w-])"],
    "audit destinations (the REST form of log-forwarding)": [r"/api/security/audit/destinations"],
}

_ASK_PATTERNS: tuple[str, ...] = (
    r"\bfsx\b[^|;&]{0,60}\bdelete-(?:file-system|storage-virtual-machine|volume)\b|"
    r"\"?operation_?name\"?\W{0,4}Delete(?:FileSystem|StorageVirtualMachine|Volume)",
    r"\bcreate-volume\b[^|;&]{0,200}(?:--cli-input-json|file://)",
)


def _immutability_matches(command: str) -> list[str]:
    return [
        area
        for area, patterns in IMMUTABILITY_PATTERNS.items()
        if any(re.search(p, command, re.IGNORECASE) for p in patterns)
    ]


def _is_mutating(command: str) -> bool:
    return bool(_MUTATING.search(command) or _MUTATING_CLI.search(command))


def classify_command(command: str) -> str:
    """Return ``block``, ``ask`` or ``allow`` for one command (same verdicts as the Hub guard)."""
    if _immutability_matches(command) and _is_mutating(command):
        return "block"
    for pattern in _ASK_PATTERNS:
        if re.search(pattern, command, re.IGNORECASE):
            return "ask"
    return "allow"


_FILE_REF = re.compile(r"file://([^\s'\"]+)")


def expand_file_inputs(command: str) -> str:
    """Append the text of every JSON file the command passes as ``file://<path>``.

    ``classify_command`` reads a string only, so a call such as ``aws fsx create-volume
    --cli-input-json file://x.json`` was judged without the body (Requirement 4.4 (d)). Only JSON
    payloads are read (a path ending in ``.json``, or any ``file://`` that follows
    ``--cli-input-json``); a CloudFormation template behind ``--template-body file://...yaml`` is not a
    request payload. An unreadable payload is a refusal: a plan that cannot be judged does not run.

    Raises:
        GuardError: If a JSON payload cannot be read as UTF-8 text.
    """
    bodies: list[str] = []
    for match in _FILE_REF.finditer(command):
        path = match.group(1)
        before = command[: match.start()]
        if not (path.lower().endswith(".json") or before.rstrip().endswith("--cli-input-json")):
            continue
        try:
            with open(path, encoding="utf-8") as fh:
                bodies.append(fh.read())
        except (OSError, UnicodeDecodeError) as exc:
            raise GuardError(f"cannot read the request payload {path!r} ({type(exc).__name__}); refused, not skipped") from exc
    return command + ("\n" + "\n".join(bodies) if bodies else "")


def check_approval_required(command: str) -> None:
    """Raise on an operation that needs a recorded approval (``cluster log-forwarding`` and its REST form).

    A REST read (``-X GET`` or no method) of the audit destinations is not refused.
    """
    for area, patterns in APPROVAL_REQUIRED_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, command) and (area.startswith("cluster") or _MUTATING.search(command)):
                raise GuardError(f"{area}: needs the maintainer's approval record; refused in the plan")


def check_command(command: str) -> None:
    """Raise on an irreversible command or one that needs approval. ``ask`` verdicts (plain deletes) pass."""
    full = expand_file_inputs(command)
    if classify_command(full) == "block":
        areas = ", ".join(_immutability_matches(full))
        raise GuardError(f"irreversible operation refused ({areas})")
    check_approval_required(full)


def request_as_command(method: str, path: str, body: Any = None) -> str:
    """Render a REST request as the text the classifier reads (method, path, JSON body)."""
    text = f"curl -sk -X {method.upper()} https://127.0.0.1:18443{path}"
    if body:
        text += " -d '" + json.dumps(body, ensure_ascii=False) + "'"
    return text


def check_request(method: str, path: str, body: Any = None) -> None:
    """Raise on an irreversible ONTAP REST request, judged on the path and the body."""
    check_command(request_as_command(method, path, body))


_SKIP_TRUE = re.compile(r"SkipFinalBackup\W{0,4}(?:true)\b", re.IGNORECASE)
_SKIP_FALSE = re.compile(r"SkipFinalBackup\W{0,4}(?:false)\b", re.IGNORECASE)


def check_fsx_delete_volume(args: Any) -> None:
    """Refuse an FSx ``delete-volume`` that does not set ``SkipFinalBackup=true`` (Requirement 5.11).

    Args:
        args: Either the boto3-style keyword mapping or the CLI argument text/list.
    """
    ok = False
    if isinstance(args, Mapping):
        cfg = args.get("OntapConfiguration") or {}
        ok = cfg.get("SkipFinalBackup") is True
    else:
        text = " ".join(args) if isinstance(args, (list, tuple)) else str(args)
        ok = bool(_SKIP_TRUE.search(text)) and not _SKIP_FALSE.search(text)
    if not ok:
        raise GuardError("delete-volume without SkipFinalBackup=true is refused (the default is undocumented)")


# ---------------------------------------------------------------------------
# Dry-run plan identity
# ---------------------------------------------------------------------------

_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?")


def _first_difference(planned: Any, actual: Any, where: str = "") -> str:
    """Where the planned and the symbolized operation first differ, with both values cut to 160 characters (for the driver's private log)."""
    if isinstance(planned, Mapping) and isinstance(actual, Mapping):
        for k in sorted(set(planned) | set(actual), key=str):
            if planned.get(k) != actual.get(k):
                return _first_difference(planned.get(k), actual.get(k), f"{where}.{k}")
    if isinstance(planned, (list, tuple)) and isinstance(actual, (list, tuple)) and len(planned) == len(actual):
        for n, (a, b) in enumerate(zip(planned, actual, strict=True)):
            if a != b:
                return _first_difference(a, b, f"{where}[{n}]")
    if isinstance(planned, str) and isinstance(actual, str):
        n = next((i for i, (a, b) in enumerate(zip(planned, actual)) if a != b), min(len(planned), len(actual)))
        return f"{where or 'value'} at character {n}: planned {planned[max(0, n - 40):n + 120]!r}, actual {actual[max(0, n - 40):n + 120]!r}"
    return f"{where or 'value'}: planned {str(planned)[:160]!r}, actual {str(actual)[:160]!r}"


def _symbolize(value: Any, bindings: Mapping[str, str]) -> Any:
    """Replace only runtime values (bound ids, timestamps) with symbols; names and paths stay."""
    if isinstance(value, str):
        out = value
        for raw in sorted(bindings, key=len, reverse=True):
            out = re.sub(rf"(?<![0-9A-Za-z]){re.escape(raw)}(?![0-9A-Za-z])", bindings[raw], out)
        return _TIMESTAMP.sub("<now>", out)
    if isinstance(value, Mapping):
        return {k: _symbolize(v, bindings) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_symbolize(v, bindings) for v in value]
    return value


def _canonical(ops: Sequence[Mapping[str, Any]], bindings: Mapping[str, str]) -> list[Any]:
    return [_symbolize(op, bindings) for op in ops]


def plan_id(ops: Sequence[Mapping[str, Any]]) -> str:
    """SHA-256 of the symbolised operation list. Order matters."""
    blob = json.dumps(_canonical(ops, {}), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


class PlanGate:
    """Allow an execution only as the exact operation list a dry-run produced (Requirement 5.3)."""

    def __init__(self) -> None:
        self._plans: dict[str, list[Any]] = {}
        self._active: str | None = None
        self._position = 0

    def register_dry_run(self, ops: Sequence[Mapping[str, Any]]) -> str:
        """Record a dry-run's operation list and return its identifier."""
        pid = plan_id(ops)
        self._plans[pid] = _canonical(ops, {})
        return pid

    def start(self, pid: str) -> None:
        """Begin executing a registered plan."""
        if pid not in self._plans:
            raise GuardError("no dry-run with this plan id; run the dry-run first")
        self._active, self._position = pid, 0

    def authorize(self, op: Mapping[str, Any], bindings: Mapping[str, str]) -> None:
        """Check the next operation against the plan after replacing runtime values with symbols."""
        if self._active is None:
            raise GuardError("no dry-run is active; execution without a dry-run is refused")
        plan = self._plans[self._active]
        if self._position >= len(plan):
            raise GuardError("operation beyond the end of the dry-run plan")
        actual = _symbolize(op, bindings)
        if actual != plan[self._position]:
            raise GuardError(f"operation {self._position + 1} differs from the dry-run plan: {_first_difference(plan[self._position], actual)}")
        self._position += 1

    def skip(self, count: int) -> None:
        """Pass over the next ``count`` planned operations, which a failed step made unnecessary (a plan whose creation failed has no selection to delete).

        The skipped operations are never executed, so the order of the rest of the plan is unchanged. Only the next operations can be skipped.
        """
        if self._active is None:
            raise GuardError("no dry-run is active; execution without a dry-run is refused")
        if count < 0 or self._position + count > len(self._plans[self._active]):
            raise GuardError("cannot skip beyond the end of the dry-run plan")
        self._position += count
    def finish(self) -> None:
        """Fail if the run stopped before the plan did."""
        if self._active is None:
            raise GuardError("no dry-run is active")
        remaining = len(self._plans[self._active]) - self._position
        if remaining:
            raise GuardError(f"{remaining} unexecuted operation(s) of the plan remain")
        self._active = None
