"""Teardown_Manifest, Export gate, ordered teardown and the not-found confirmation (Requirement 7, P9).

Rules this module enforces:

* The manifest is an append-only JSON-lines file. A resource is written as ``planned`` (and
  fsynced) before the call that creates it, and becomes ``created`` only after a read-back shows the
  same name and identifier. A ``planned`` entry found at start-up is resolved by looking at the
  system, not by assuming.
* Nothing is torn down before an Export is recorded.
* Only manifest entries are ever deleted, in dependency order, each after
  ``guards.check_destructive``. Deleting a volume is followed by a purge of exactly one recovery
  queue entry, chosen by an exact name pattern, the SVM and the deletion time.
* A teardown is complete only after two read-only rounds, 60 seconds and then 10 minutes after
  the last delete, in which every entry is not found.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from benchmarks.recovery import guards, ops
from benchmarks.recovery.common import MEASUREMENT_PREFIX

logger = logging.getLogger(__name__)

FIRST_ROUND_GAP_SECONDS = 60
SECOND_ROUND_GAP_SECONDS = 600
DEFAULT_SKEW_SECONDS = 10
PURGE_WAIT_SECONDS = 300  # the purge job takes about 20 s; five minutes is the bound before the run stops
PURGE_POLL_SECONDS = 5

# Dependency order: relationships first, then clones, volumes, backups, peers, policies, SVMs, selections (before their plan), plans, stacks.
# The third pillar's kinds sit where their dependencies put them: an access point goes before the volume it is
# attached to, an audit configuration before its destination volume, an account and a CIFS server before the SVM that
# holds them, and the buckets, the trail and the SVM-wide setting last. The second pillar's kinds keep their order.
KIND_ORDER = (
    "s3-access-point", "ontap-vserver-audit", "ontap-sacl",
    "snapmirror", "ontap-clone", "ontap-volume", "fsx-volume", "fsx-backup", "recovery-point",
    "svm-peer", "cluster-peer", "export-policy", "ontap-security-login", "ontap-local-user", "ontap-unix-user", "cifs-server", "svm",
    "restore-testing-selection", "restore-testing-plan", "stack", "s3-bucket", "cloudtrail-trail", "nfs-v4-acl-setting",
)  # fmt: skip
VOLUME_KINDS = ("ontap-clone", "ontap-volume", "fsx-volume")
PREFIXED_KINDS = (
    "ontap-clone", "ontap-volume", "fsx-volume", "snapmirror", "svm", "svm-peer", "export-policy",
    "ontap-vserver-audit", "ontap-sacl", "ontap-security-login", "ontap-local-user", "ontap-unix-user", "cifs-server",
)  # fmt: skip
AWS_PREFIXED_KINDS = tuple(sorted(guards.AWS_NAMED_KINDS))  # named with the hyphen prefix (p6f-)
AUDIT_RETRY_PHRASE = "Final consolidation is in progress"
AUDIT_OFF_PHRASES = ("Auditing is not enabled", "Auditing is already disabled")  # ONTAP's rotate and disable refusals when it is off
AUDIT_RETRY_ATTEMPTS = 10
AUDIT_RETRY_SECONDS = 30


class ManifestError(RuntimeError):
    """The manifest cannot say what it must (bad kind, mismatching read-back, wrong measurement)."""


class ExportMissing(RuntimeError):  # noqa: N818
    """Teardown was requested before the artifacts that teardown destroys were exported."""


class PurgeAmbiguous(RuntimeError):  # noqa: N818
    """The recovery queue holds zero or several candidates; nothing is purged."""


def queue_symbol(volume_name: str) -> str:
    """Dry-run placeholder for the queue entry name ``<volume>_<digits>``; still starts with the prefix."""
    return f"{volume_name}_<queue-suffix>"


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------


class Manifest:
    """Append-only manifest of the resources one measurement created.

    Args:
        path: JSON-lines file (under ``P5_PRIVATE_DIR``).
        measurement_id: ``p5-m<N>-<date>``; a file written for another measurement is refused.
        now: Clock, returning an aware datetime (replaced in tests).
    """

    def __init__(self, path: Path, measurement_id: str, now: Callable[[], datetime] | None = None, prefix: str = MEASUREMENT_PREFIX) -> None:
        self.path = Path(path)
        self.measurement_id = measurement_id
        self.prefix = prefix  # the ONTAP-side prefix of this profile (``p5m_`` or ``p6f_``)
        self._now = now or (lambda: datetime.now(UTC))
        if self.path.exists() and self.path.stat().st_size:
            header = self._events()[0]
            if header.get("event") != "header" or header.get("measurement_id") != measurement_id:
                raise ManifestError("this manifest belongs to another measurement")
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._append({"event": "header", "measurement_id": measurement_id, "ts": self._stamp()})

    # -- low level --------------------------------------------------------------------------

    def _stamp(self) -> str:
        return self._now().isoformat()

    def _append(self, event: Mapping[str, Any]) -> None:
        with open(self.path, "ab") as fh:
            fh.write((json.dumps(event, sort_keys=True) + "\n").encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())

    def _events(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]

    # -- entries ----------------------------------------------------------------------------

    def entries(self) -> list[dict[str, Any]]:
        """Latest view of every entry, in order of first appearance."""
        merged: dict[str, dict[str, Any]] = {}
        for ev in self._events():
            if ev.get("event") == "entry":
                merged.setdefault(ev["entry_id"], {}).update({k: v for k, v in ev.items() if k != "event"})
        return list(merged.values())

    def created(self) -> list[dict[str, Any]]:
        """Entries a destructive operation may target."""
        return [e for e in self.entries() if e.get("state") == "created"]

    def live(self) -> list[dict[str, Any]]:
        """Created entries whose deletion has not started: the resources that still exist."""
        return [e for e in self.created() if not e.get("deleted_at") and not e.get("done_at")]

    def _entry(self, entry_id: str) -> dict[str, Any]:
        for e in self.entries():
            if e["entry_id"] == entry_id:
                return e
        raise ManifestError(f"no entry {entry_id}")

    def plan(self, kind: str, name: str, **extra: Any) -> str:
        """Record intent (``planned``, fsynced) before the call that creates the resource."""
        if kind in PREFIXED_KINDS and not extra.get("restore_test"):
            guards.check_name_prefix(name, self.prefix)
        elif kind in AWS_PREFIXED_KINDS:
            guards.check_name_prefix(name, guards.aws_prefix(self.prefix))
        entry_id = f"e{len(self.entries()) + 1:04d}"
        self._append(
            {"event": "entry", "entry_id": entry_id, "kind": kind, "name": name, "state": "planned", "planned_at": self._stamp(), **extra}
        )
        return entry_id

    def confirm(self, entry_id: str, *, uuid: str, readback: Callable[[], Mapping[str, Any]]) -> None:
        """Mark ``created`` only after a read-back shows the same name and identifier."""
        entry = self._entry(entry_id)
        seen = readback()
        if seen.get("name") != entry["name"] or seen.get("uuid") != uuid:
            raise ManifestError(f"read-back of {entry['name']!r} does not match; the entry stays planned")
        self._append({"event": "entry", "entry_id": entry_id, "state": "created", "uuid": uuid, "created_at": self._stamp()})

    def abandon(self, entry_id: str) -> None:
        """Mark an entry whose resource was never created."""
        self._append({"event": "entry", "entry_id": entry_id, "state": "abandoned"})

    def recover_planned(self, probe: Callable[[Mapping[str, Any]], Mapping[str, Any] | None]) -> list[tuple[str, str]]:
        """Resolve entries left ``planned``: ``probe`` returns ``{"uuid": ...}`` if the resource exists."""
        outcome: list[tuple[str, str]] = []
        for entry in [e for e in self.entries() if e.get("state") == "planned"]:
            found = probe(entry)
            if found and found.get("uuid"):
                self._append(
                    {"event": "entry", "entry_id": entry["entry_id"], "state": "created", "uuid": found["uuid"], "created_at": self._stamp()}
                )
                outcome.append((entry["entry_id"], "created"))
            else:
                self.abandon(entry["entry_id"])
                outcome.append((entry["entry_id"], "abandoned"))
        return outcome

    def mark_remaining(self, entry_id: str) -> None:
        """Mark an entry as outliving this teardown (reported, never deleted by it): the driver leaves stacks for the maintainer's terminal."""
        self._entry(entry_id)
        self._append({"event": "entry", "entry_id": entry_id, "remaining": True, "remaining_at": self._stamp()})

    def record_delete(self, entry_id: str) -> None:
        """Write the deletion intent (and its time) before the delete call is made."""
        self._append({"event": "entry", "entry_id": entry_id, "deleted_at": self._stamp()})

    def record_delete_refused(self, entry_id: str, reason: str) -> None:
        """Clear the deletion intent of a delete that ONTAP refused, so that a later teardown sends it again (the volume still exists)."""
        self._append({"event": "entry", "entry_id": entry_id, "deleted_at": None, "delete_refused_at": self._stamp(), "delete_refused": reason})
    def record_done(self, entry_id: str) -> None:
        """Record that every delete step of a non-volume entry ran without error."""
        self._append({"event": "entry", "entry_id": entry_id, "done_at": self._stamp()})

    def record_purged(self, entry_id: str, queue_name: str) -> None:
        """Record that the recovery queue entry of a deleted volume was purged."""
        self._append({"event": "entry", "entry_id": entry_id, "purged_at": self._stamp(), "purged_queue_entry": queue_name})

    # -- export, teardown, confirmation rounds ---------------------------------------------------

    def record_export(self, artifacts: Sequence[str]) -> None:
        """Record that the artifacts teardown would destroy have been exported."""
        if not artifacts:
            raise ManifestError("an Export of nothing is not an Export")
        self._append({"event": "export", "artifacts": list(artifacts), "ts": self._stamp()})

    @property
    def export_done(self) -> bool:
        """Whether an Export with at least one artifact has been recorded."""
        return any(ev.get("event") == "export" and ev.get("artifacts") for ev in self._events())

    def record_teardown_call(self) -> None:
        """Record the time of the last delete call; the confirmation gaps count from it."""
        self._append({"event": "teardown", "ts": self._stamp(), "epoch": self._now().timestamp()})

    @property
    def teardown_ts(self) -> float | None:
        """Epoch seconds of the last delete call, or ``None`` before any teardown."""
        stamps = [ev["epoch"] for ev in self._events() if ev.get("event") == "teardown"]
        return stamps[-1] if stamps else None

    def record_round(self, results: Mapping[str, bool]) -> None:
        """Record one read-only confirmation round (``entry_id`` to ``not found``)."""
        self._append({"event": "check", "ts": self._now().timestamp(), "results": dict(results)})

    def rounds(self) -> list[dict[str, Any]]:
        """All confirmation rounds, oldest first."""
        return [{"ts": ev["ts"], "results": ev["results"]} for ev in self._events() if ev.get("event") == "check"]


def create_resource(
    manifest: Manifest,
    kind: str,
    name: str,
    create: Callable[[], Mapping[str, Any]],
    *,
    readback: Callable[[], Mapping[str, Any]],
    **extra: Any,
) -> str:
    """Plan, create, confirm. If ``create`` raises, the entry stays ``planned`` for recovery."""
    entry_id = manifest.plan(kind, name, **extra)
    result = create()
    manifest.confirm(entry_id, uuid=result["uuid"], readback=readback)
    return entry_id


def adopt_restore_test_volume(manifest: Manifest, volume: Mapping[str, Any], *, validation_window_passed: bool) -> str:
    """Add an AWS Backup restore-test volume to the manifest, only when it outlived its window.

    These volumes belong to AWS Backup and are deleted by it. They are read-only for this tooling
    unless they are still there after the validation window and carry the restore-test tag.
    """
    if not guards.is_restore_test_volume(volume["name"]):
        raise guards.GuardError("not a restore-test volume")
    if "awsbackup-restore-test" not in (volume.get("tags") or {}):
        raise guards.GuardError("the awsbackup-restore-test tag is missing")
    if not validation_window_passed:
        raise guards.GuardError("the validation window has not passed; AWS Backup still owns this volume")
    entry_id = manifest.plan("fsx-volume", volume["name"], restore_test=True)
    manifest.confirm(entry_id, uuid=volume["id"], readback=lambda: {"name": volume["name"], "uuid": volume["id"]})
    return entry_id


# ---------------------------------------------------------------------------
# Queue selection
# ---------------------------------------------------------------------------


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def select_queue_entry(
    entry: Mapping[str, Any], queue: Iterable[Mapping[str, Any]], now: datetime, *, skew_seconds: float = DEFAULT_SKEW_SECONDS
) -> Mapping[str, Any]:
    """Pick the one recovery-queue entry that is this manifest volume's deletion (Requirement 7.9).

    The name must match ``^<name>_<digits>$`` exactly (a prefix match would let ``p5m_vol1`` reach
    ``p5m_vol10_3``), the vserver must be the manifest's, and the deletion must fall between the
    recorded deletion (minus clock skew) and now.

    Raises:
        GuardError: If the manifest has no recorded deletion for the entry.
        PurgeAmbiguous: On zero or several matches.
    """
    if not entry.get("deleted_at"):
        raise guards.GuardError(f"{entry['name']!r} has no recorded deletion; the purge is refused")
    pattern = re.compile(rf"^{re.escape(entry['name'])}_[0-9]+$")
    floor = _parse(entry["deleted_at"]).timestamp() - skew_seconds
    ceiling = now.timestamp() + skew_seconds
    hits = [
        q
        for q in queue
        if pattern.match(q["name"]) and q["vserver"] == entry["vserver"] and floor <= _parse(q["delete_time"]).timestamp() <= ceiling
    ]
    if len(hits) != 1:
        raise PurgeAmbiguous(f"{len(hits)} recovery queue entries match {entry['name']!r}; nothing is purged")
    return hits[0]


def verify_queue_clean(queue: Iterable[Mapping[str, Any]], names: Sequence[str] | None = None, prefix: str = MEASUREMENT_PREFIX) -> None:
    """After a purge, no entry with the Measurement_Prefix (or of the given volumes) may remain."""
    for q in queue:
        mine = q["name"].startswith(prefix) if names is None else any(re.match(rf"^{re.escape(n)}_[0-9]+$", q["name"]) for n in names)
        if mine:
            raise PurgeAmbiguous(f"recovery queue still holds {q['name']!r}")


# ---------------------------------------------------------------------------
# Plan
# ---------------------------------------------------------------------------


@dataclass
class TeardownPlan:
    """Dry-run of a teardown.

    Attributes:
        ops: Every operation in execution order (runtime values as symbols).
        bindings: Real identifier to symbol, for the plan gate.
        entries: Entries to tear down, in order.
        remaining: Entries marked as outliving the teardown (reported, never deleted).
    """

    ops: list[dict[str, Any]] = field(default_factory=list)
    bindings: dict[str, str] = field(default_factory=dict)
    entries: list[dict[str, Any]] = field(default_factory=list)
    remaining: list[dict[str, Any]] = field(default_factory=list)


def _symbol(entry: Mapping[str, Any]) -> str:
    return f"<uuid-of:{entry['name']}>"


def _find_entry(created: Sequence[Mapping[str, Any]], name: str) -> Mapping[str, Any]:
    for e in created:
        if e["name"] == name and e["kind"] in VOLUME_KINDS:
            return e
    raise guards.GuardError(f"{name!r} is not a created volume entry of the manifest")


StepBuilder = Callable[[Mapping[str, Any], str], list[tuple[str, list[ops.Op]]]]
_EXTRA_STEP_BUILDERS: dict[str, StepBuilder] = {}


def register_step_builder(kind: str, builder: StepBuilder) -> None:
    """Let another pillar add a resource kind (``benchmarks/forensics/teardown_kinds.py`` does).

    The builder receives the manifest entry and its plan symbol and returns the named destructive steps, as
    :func:`_step_ops` does. The kind must be in :data:`KIND_ORDER` so that its place in the order is decided here.

    Raises:
        ManifestError: If the kind is not ordered, or is one of the second pillar's own kinds.
    """
    if kind not in KIND_ORDER:
        raise ManifestError(f"kind {kind!r} has no place in KIND_ORDER")
    if kind in _CORE_KINDS:
        raise ManifestError(f"kind {kind!r} belongs to the second pillar and cannot be replaced")
    _EXTRA_STEP_BUILDERS[kind] = builder


_CORE_KINDS = frozenset(
    {"snapmirror", "ontap-clone", "ontap-volume", "fsx-volume", "fsx-backup", "recovery-point", "svm-peer", "cluster-peer", "export-policy", "svm", "restore-testing-selection", "restore-testing-plan", "stack"}
)


def check_volume_delete_allowed(manifest: Manifest, entry: Mapping[str, Any]) -> None:
    """Refuse to delete a volume while something that depends on it is still live (P9).

    An access point attached to the volume (``volume`` is the volume's name) and an audit configuration whose
    destination is the volume (``destination_volume``) must be finished first; deleting the volume under them
    leaves a dangling access point or an audit configuration that cannot write.

    Raises:
        GuardError: Naming the dependent entry.
    """
    if entry["kind"] not in VOLUME_KINDS:
        return
    for other in manifest.created():
        if other.get("done_at") or other["entry_id"] == entry["entry_id"]:
            continue
        if other["kind"] == "s3-access-point" and other.get("volume") == entry["name"]:
            raise guards.GuardError(f"access point {other['name']!r} is still attached to {entry['name']!r}; it is deleted first")
        if other["kind"] == "ontap-vserver-audit" and other.get("destination_volume") == entry["name"]:
            raise guards.GuardError(f"the audit configuration still writes to {entry['name']!r}; it is deleted (and gone from the show) first")


def _step_ops(entry: Mapping[str, Any]) -> list[tuple[str, list[ops.Op]]]:
    """The named destructive steps for one entry, with symbolic references."""
    ref, kind = _symbol(entry), entry["kind"]
    if kind in _EXTRA_STEP_BUILDERS:
        return _EXTRA_STEP_BUILDERS[kind](entry, ref)
    if kind == "snapmirror" and entry.get("target") == "gate":
        # cross-file-system: the destination record is on the gate cluster (uuid), the source is released on the verification file system by path
        release = ops._rest("DELETE", "/api/private/cli/snapmirror/release", query={"source-path": entry["source_path"], "destination-path": entry["destination_path"]})  # noqa: SLF001
        return [("snapmirror-delete", [ops.on_gate(ops.snapmirror_delete(ref, destination_only=True)[0])]), ("snapmirror-release", [release])]
    if kind == "snapmirror":
        return [
            ("snapmirror-delete", ops.snapmirror_delete(ref, destination_only=True)),
            ("snapmirror-release", ops.snapmirror_delete(ref, destination_only=False)),
        ]
    if kind == "ontap-clone":
        return [("clone-split", ops.flexclone_split(ref)), ("clone-delete", ops.ontap_delete_volume(ref))]
    if kind == "ontap-volume":
        return [("volume-delete", ops.ontap_delete_volume(ref))]
    if kind == "fsx-volume":
        return [("volume-delete", ops.fsx_delete_volume(ref))]
    if kind == "fsx-backup":
        return [("backup-delete", ops.fsx_delete_backup(ref))]
    if kind == "recovery-point":
        return [("backup-delete", ops.backup_delete_recovery_point(entry["vault"], ref))]  # the ARN is bound at run time (its uuid), like every other kind
    if kind == "svm-peer" and entry.get("target") == "gate":
        # one DELETE on the gate side removes the peer there; the verification file system's record is deleted next and read back
        return [("svm-peer-delete", [ops.on_gate(ops.ontap_delete_svm_peer(ref)[0])]), ("svm-peer-delete", [ops.ontap_delete_svm_peer(f"<uuid-of:{entry['name']}-src>")[0]])]
    if kind == "svm-peer":
        return [("svm-peer-delete", ops.ontap_delete_svm_peer(ref))]
    if kind == "cluster-peer":
        return [("cluster-peer-delete", ops.cluster_peer_delete(ref, target="gate")), ("cluster-peer-delete", ops.cluster_peer_delete(f"<uuid-of:{entry['name']}-src>", target=None))]
    if kind == "export-policy":
        # an export policy of the gate SVM (the cross-file-system failback chain mounts the writable destination there) is deleted on the gate cluster
        return [("", [ops.on_gate(o) if entry.get("target") == "gate" else o for o in ops.ontap_delete_export_policy(ref)])]
    if kind == "svm":
        if not entry.get("fsx_id"):
            raise ManifestError(f"SVM {entry['name']!r} has no FSx identifier; SVMs are deleted through the FSx API only")
        return [("svm-delete", ops.fsx_delete_svm(f"<fsx-id-of:{entry['name']}>"))]
    if kind == "restore-testing-selection":
        return [("", ops.backup_delete_restore_testing_selection(entry["plan"], entry["name"]))]
    if kind == "restore-testing-plan":
        return [("", ops.backup_delete_restore_testing_plan(entry["name"]))]
    if kind == "stack":
        return [("", ops.cfn_delete_stack(entry["name"]))]
    raise ManifestError(f"unknown resource kind {kind!r}")


def _ordered(entries: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    entries = list(entries)
    for e in entries:
        if e["kind"] not in KIND_ORDER:
            raise ManifestError(f"unknown resource kind {e['kind']!r}")
    index = {e["entry_id"]: i for i, e in enumerate(entries)}
    return sorted((dict(e) for e in entries), key=lambda e: (KIND_ORDER.index(e["kind"]), -index[e["entry_id"]]))


def build_teardown_plan(manifest: Manifest) -> TeardownPlan:
    """Dry-run: the ordered, real operations that would remove everything the manifest created."""
    plan = TeardownPlan()
    created = manifest.created()
    plan.remaining = [e for e in created if e.get("remaining")]
    todo = _ordered(e for e in created if not e.get("remaining"))
    for entry in todo:
        if entry["kind"] in VOLUME_KINDS and not entry.get("restore_test"):
            guards.check_name_prefix(entry["name"], manifest.prefix)
        if entry["kind"] in VOLUME_KINDS and entry.get("purged_at"):
            continue
        if entry["kind"] not in VOLUME_KINDS and entry.get("done_at"):
            continue  # an earlier teardown of this manifest finished it
        # Entries can share an identifier (the third pillar's SVM settings, UNIX user and CIFS server carry their SVM's UUID). The gate
        # maps a real value back to one symbol, so an entry whose UUID already has one plans its steps with that symbol.
        shared = plan.bindings.setdefault(entry["uuid"], _symbol(entry))
        if entry.get("src_uuid"):
            plan.bindings[entry["src_uuid"]] = f"<uuid-of:{entry['name']}-src>"
        if entry.get("fsx_id"):
            plan.bindings[entry["fsx_id"]] = f"<fsx-id-of:{entry['name']}>"
        plan.entries.append(entry)
        if not entry.get("deleted_at"):
            for _name, step in _step_ops(entry):
                plan.ops += [(o if shared == _symbol(entry) else _swap(o, {_symbol(entry): shared})).as_plan() for o in step]
        if entry["kind"] in VOLUME_KINDS:
            plan.ops += [(ops.on_gate(o) if entry.get("target") == "gate" else o).as_plan() for o in ops.recovery_queue_purge(entry["vserver"], queue_symbol(entry["name"]), manifest.prefix)]
    return plan


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------


@dataclass
class TeardownReport:
    """What a teardown run did and what it left."""

    executed: list[dict[str, Any]] = field(default_factory=list)
    purged: list[str] = field(default_factory=list)
    remaining: list[dict[str, Any]] = field(default_factory=list)
    stopped_reason: str | None = None


def _ref(entry: Mapping[str, Any]) -> guards.ResourceRef:
    return guards.ResourceRef(entry["kind"], entry["name"], entry["uuid"])


def _destructive(op_name: str, ref: guards.ResourceRef, created: Sequence[Mapping[str, Any]], prefix: str) -> None:
    """``guards.check_destructive`` with the profile prefix; the default profile keeps the three-argument call."""
    if prefix == MEASUREMENT_PREFIX:
        guards.check_destructive(op_name, ref, created)
    else:
        guards.check_destructive(op_name, ref, created, prefix)


def _check_entry_step(op_name: str, entry: Mapping[str, Any], created: Sequence[Mapping[str, Any]], prefix: str = MEASUREMENT_PREFIX) -> None:
    if not op_name:
        return
    if op_name in {"snapmirror-delete", "snapmirror-release"}:
        guards.check_snapmirror_op(
            op_name, _ref(_find_entry(created, entry["source"])), _ref(_find_entry(created, entry["destination"])), created, prefix
        )
        return
    if entry["kind"] in {"fsx-volume", "svm"} and not entry.get("restore_test"):
        guards.check_name_prefix(entry["name"], prefix)
    _destructive(op_name, _ref(entry), created, prefix)


def run_teardown(
    manifest: Manifest,
    backend: Any,
    execute: Callable[[dict[str, Any]], Any],
    *,
    now: Callable[[], datetime],
    sleep: Callable[[float], None] = time.sleep,
    skew_seconds: float = DEFAULT_SKEW_SECONDS,
    audit_export: Callable[[Mapping[str, Any]], Sequence[str]] | None = None,
) -> TeardownReport:
    """Tear down what the manifest created, in order, after the Export.

    The run is executed under a :class:`~guards.PlanGate` built from the same plan, so it can only
    do what the dry-run showed. Any failure stops the run and is reported; nothing is retried and
    nothing outside the manifest is touched.

    Args:
        manifest: The measurement's manifest.
        backend: Provides ``recovery_queue(vserver)``.
        execute: Runs one plan-form operation (``ops.execute`` wrapped with real clients).
        now: Clock.
        sleep: Waits of the recovery-queue purge and of an audit configuration's retries; the not-found
            confirmation waits live in :func:`verify_teardown`.
        skew_seconds: Allowed clock difference between the operator and ONTAP when matching the
            recovery queue.
        audit_export: Called for an audit configuration after it is disabled and rotated and before it is
            deleted; it copies the final log out and returns the artifact names. Without it an audit
            configuration is not torn down (the log it holds would be lost).

    Raises:
        ExportMissing: If no Export was recorded, or an audit configuration has nothing to export it with.
    """
    if not manifest.export_done:
        raise ExportMissing("record the Export before tearing anything down")
    plan = build_teardown_plan(manifest)
    gate = guards.PlanGate()
    gate.start(gate.register_dry_run(plan.ops))
    bindings = dict(plan.bindings)
    report = TeardownReport(remaining=list(plan.remaining))
    created = manifest.created()

    def run(op: ops.Op) -> None:
        step = op.as_plan()
        gate.authorize(step, bindings)
        execute(step)
        report.executed.append(step)

    def authorize_only(op: ops.Op) -> dict[str, Any]:
        step = op.as_plan()
        gate.authorize(step, bindings)
        return step

    try:
        for entry in plan.entries:
            if entry["kind"] == "ontap-vserver-audit":
                _run_audit(manifest, backend, entry, _real_steps(entry), authorize_only, execute, report, audit_export, sleep)
                manifest.record_done(entry["entry_id"])
                continue
            check_volume_delete_allowed(manifest, entry)
            if not entry.get("deleted_at"):
                for op_name, step_ops in _real_steps(entry):
                    _check_entry_step(op_name, entry, created, manifest.prefix)
                    deleting = op_name in {"volume-delete", "clone-delete"}
                    if deleting:
                        manifest.record_delete(entry["entry_id"])
                    for op in step_ops:
                        try:
                            run(op)
                        except Exception as exc:
                            if deleting and _delete_refused(exc):
                                manifest.record_delete_refused(entry["entry_id"], str(exc)[:200])
                            raise
                if entry["kind"] in WAIT_GONE_KINDS:
                    _wait_gone(backend, entry, sleep)
            if entry["kind"] in VOLUME_KINDS:
                fresh = next(e for e in manifest.entries() if e["entry_id"] == entry["entry_id"])
                _purge(manifest, backend, fresh, bindings, run, now, skew_seconds, report, sleep=sleep)
            else:
                manifest.record_done(entry["entry_id"])
    except Exception as exc:  # noqa: BLE001 - every failure stops the run and is reported, nothing is retried
        logger.error("teardown stopped at %s %s: %s", entry["kind"], entry["name"], exc)
        report.stopped_reason = f"{entry['kind']} {entry['name']}: {exc}"
        done = {e["entry_id"] for e in manifest.entries() if _finished(e)}
        report.remaining += [e for e in plan.entries if e["entry_id"] not in done]
    finally:
        manifest.record_teardown_call()
    return report


WAIT_GONE_KINDS = frozenset({"s3-access-point"})  # deleted asynchronously; its volume cannot be deleted while it exists
WAIT_GONE_SECONDS = 900
WAIT_GONE_POLL_SECONDS = 20


def _wait_gone(backend: Any, entry: Mapping[str, Any], sleep: Callable[[float], None]) -> None:
    """Poll ``backend.exists`` until the object is gone. The first FM1 teardown deleted an access point's volume while the access
    point was still being deleted, and ONTAP refused it ("associated with the following object store NAS buckets")."""
    for _ in range(WAIT_GONE_SECONDS // WAIT_GONE_POLL_SECONDS):
        if not backend.exists(entry):
            return
        sleep(WAIT_GONE_POLL_SECONDS)
    raise ManifestError(f"{entry['kind']} {entry['name']} still exists {WAIT_GONE_SECONDS} s after its delete")


def _delete_refused(exc: BaseException) -> bool:
    """A delete ONTAP refused (its job failed, or a 4xx): the volume is still there. A lost connection or a timeout is not this."""
    kind = getattr(exc, "kind", "")
    status = getattr(exc, "status_code", 0) or 0
    return kind == "job-failed" or (isinstance(status, int) and 400 <= status < 500 and kind not in {"auth", "connection-lost"})


def _output_says_retry(result: Any) -> bool:
    return isinstance(result, str) and AUDIT_RETRY_PHRASE in result


def _execute_with_retry(step: dict[str, Any], execute: Callable[[dict[str, Any]], Any], sleep: Callable[[float], None]) -> None:
    """Run one audit step; a "Final consolidation is in progress" failure is waited out and repeated.

    ONTAP accepts ``disable`` and ``delete`` and reports the failure only in the job (a REST 202 is not success,
    Observability 2026-10-12, 1 observation: the first ``delete`` failed and a later one passed). Any other error
    propagates at once; after ``AUDIT_RETRY_ATTEMPTS`` attempts the last one is raised.
    """
    for attempt in range(1, AUDIT_RETRY_ATTEMPTS + 1):
        try:
            result = execute(step)
        except Exception as exc:  # noqa: BLE001 - only the one message is retried, anything else is re-raised
            if AUDIT_RETRY_PHRASE not in str(exc) or attempt == AUDIT_RETRY_ATTEMPTS:
                raise
        else:
            if not _output_says_retry(result):
                return
            if attempt == AUDIT_RETRY_ATTEMPTS:
                raise ManifestError(f"the audit step still reports {AUDIT_RETRY_PHRASE!r} after {attempt} attempts")
        sleep(AUDIT_RETRY_SECONDS)


def _run_audit(
    manifest: Manifest,
    backend: Any,
    entry: Mapping[str, Any],
    steps: list[tuple[str, list[ops.Op]]],
    authorize_only: Callable[[ops.Op], dict[str, Any]],
    execute: Callable[[dict[str, Any]], Any],
    report: TeardownReport,
    audit_export: Callable[[Mapping[str, Any]], Sequence[str]] | None,
    sleep: Callable[[float], None],
) -> None:
    """Rotate, disable, Export, delete; then wait until ``vserver audit show`` no longer finds it (Requirement 7.2).

    The final rotation produces the file with the last records, so the Export has to come after it and before the
    delete. ONTAP rotates only while auditing is enabled, so the rotation comes first; a rotation or a disable refused
    because auditing is already off (a teardown that stopped after its disable) is taken as done, since the disable
    consolidated the log. The destination volume is deleted by a later entry, only after ``backend.audit_exists`` is false.
    """
    if audit_export is None:
        raise ExportMissing("an audit configuration is exported after its last rotation; no export function was given")
    (_, rotate_ops), (disable_name, disable_ops), (delete_name, delete_ops) = steps
    _check_entry_step(disable_name, entry, manifest.created(), manifest.prefix)
    for op in rotate_ops:
        step = authorize_only(op)
        try:
            execute(step)
        except Exception as exc:  # noqa: BLE001 - only the one refusal is taken as done
            if not any(phrase in str(exc) for phrase in AUDIT_OFF_PHRASES):
                raise
        report.executed.append(step)
    for op in disable_ops:
        step = authorize_only(op)
        try:
            _execute_with_retry(step, execute, sleep)
        except Exception as exc:  # noqa: BLE001 - only the one refusal is taken as done
            if not any(phrase in str(exc) for phrase in AUDIT_OFF_PHRASES):
                raise
        report.executed.append(step)
    artifacts = list(audit_export(entry))
    manifest.record_export(artifacts)  # an Export of nothing raises
    _check_entry_step(delete_name, entry, manifest.created(), manifest.prefix)
    for op in delete_ops:
        step = authorize_only(op)
        _execute_with_retry(step, execute, sleep)
        report.executed.append(step)
    for attempt in range(AUDIT_RETRY_ATTEMPTS):
        if not backend.audit_exists(entry["vserver"]):
            return
        if attempt < AUDIT_RETRY_ATTEMPTS - 1:
            sleep(AUDIT_RETRY_SECONDS)
    raise ManifestError(f"vserver audit show still finds the configuration of {entry['name']!r}; its volume is not deleted")


def _finished(entry: Mapping[str, Any]) -> bool:
    return bool(entry.get("purged_at")) if entry["kind"] in VOLUME_KINDS else bool(entry.get("done_at"))


def _real_steps(entry: Mapping[str, Any]) -> list[tuple[str, list[ops.Op]]]:
    """Steps with the real identifier in place of the symbol; the plan gate maps them back."""
    swaps = {_symbol(entry): (entry.get("arn") or entry["uuid"]) if entry["kind"] == "recovery-point" else entry["uuid"]}
    if entry.get("src_uuid"):
        swaps[f"<uuid-of:{entry['name']}-src>"] = entry["src_uuid"]
    if entry.get("fsx_id"):
        swaps[f"<fsx-id-of:{entry['name']}>"] = entry["fsx_id"]
    return [(name, [_swap(op, swaps) for op in step]) for name, step in _step_ops(entry)]


def _swap(op: ops.Op, swaps: Mapping[str, str]) -> ops.Op:
    text = json.dumps(op.as_plan())
    for symbol, real in swaps.items():
        text = text.replace(json.dumps(symbol)[1:-1], real)
    data = json.loads(text)
    return ops.Op(
        kind=data["kind"],
        method=data.get("method"),
        path=data.get("path"),
        query=data.get("query"),
        body=data.get("body"),
        argv=tuple(data["argv"]) if "argv" in data else None,
        command=data.get("command"),
        target=data.get("target"),
    )


def _purge(
    manifest: Manifest,
    backend: Any,
    entry: Mapping[str, Any],
    bindings: dict[str, str],
    run: Callable[[ops.Op], None],
    now: Callable[[], datetime],
    skew_seconds: float,
    report: TeardownReport,
    *,
    sleep: Callable[[float], None] = time.sleep,
    wait_seconds: float | None = None,
    poll_seconds: float | None = None,
) -> None:
    """Purge exactly this volume's recovery queue entry, then wait until it has left the queue.

    The purge is an ONTAP job: the call returns when the job is accepted and the entry leaves the
    queue some seconds later (about 20 s observed), so an immediate read is not the answer. The
    wait is bounded; an entry still present at the end stops the run.
    """
    wait = PURGE_WAIT_SECONDS if wait_seconds is None else wait_seconds
    poll = PURGE_POLL_SECONDS if poll_seconds is None else poll_seconds
    created = manifest.created()
    _destructive("recovery-queue-purge", _ref(entry), created, manifest.prefix)
    chosen = select_queue_entry(entry, backend.recovery_queue(entry["vserver"]), now(), skew_seconds=skew_seconds)
    bindings[chosen["name"]] = queue_symbol(entry["name"])
    (purge_op,) = ops.recovery_queue_purge(entry["vserver"], chosen["name"], manifest.prefix)
    run(ops.on_gate(purge_op) if entry.get("target") == "gate" else purge_op)
    waited = 0.0
    while True:
        queue = backend.recovery_queue(entry["vserver"])
        try:
            verify_queue_clean(queue, names=[entry["name"]])
            break
        except PurgeAmbiguous:
            if waited >= wait:
                raise
        sleep(poll)
        waited += poll
    manifest.record_purged(entry["entry_id"], chosen["name"])
    report.purged.append(chosen["name"])


# ---------------------------------------------------------------------------
# Confirmation (P9)
# ---------------------------------------------------------------------------


def is_teardown_complete(
    entries: Iterable[Mapping[str, Any]],
    rounds: Sequence[Mapping[str, Any]],
    teardown_ts: float,
    *,
    first_gap: float = FIRST_ROUND_GAP_SECONDS,
    second_gap: float = SECOND_ROUND_GAP_SECONDS,
) -> bool:
    """True only if the last two rounds, correctly spaced, found every entry not found (P9)."""
    if len(rounds) < 2:
        return False
    first, second = rounds[-2], rounds[-1]
    if first["ts"] < teardown_ts + first_gap or second["ts"] < first["ts"] + second_gap:
        return False
    wanted = [e["entry_id"] for e in entries if not e.get("remaining")]
    return all(first["results"].get(i) is True and second["results"].get(i) is True for i in wanted)


def verifiable_entries(manifest: Manifest) -> list[dict[str, Any]]:
    """Entries the not-found rounds must cover: created, and not left on purpose.

    ``abandoned`` entries never had a resource (and have no uuid to look up). A ``planned`` entry may or
    may not have a resource, so it cannot be judged: resolve it first (``Manifest.recover_planned``).
    """
    unresolved = [e["name"] for e in manifest.entries() if e.get("state") == "planned"]
    if unresolved:
        raise ManifestError(f"entries still planned (resolve them with recover_planned before verifying): {unresolved}")
    return [e for e in manifest.entries() if e.get("state") == "created" and not e.get("remaining")]


@dataclass
class Verdict:
    """Result of the confirmation rounds."""

    complete: bool
    still_present: list[str] = field(default_factory=list)


def verify_teardown(
    manifest: Manifest,
    backend: Any,
    *,
    now: Callable[[], datetime],
    sleep: Callable[[float], None] = time.sleep,
) -> Verdict:
    """Run two read-only rounds (>= 60 s after the last delete, then >= 10 min later) and judge."""
    teardown_ts = manifest.teardown_ts
    if teardown_ts is None:
        raise ManifestError("no teardown call is recorded")
    entries = verifiable_entries(manifest)
    wait = teardown_ts + FIRST_ROUND_GAP_SECONDS - now().timestamp()
    if wait > 0:
        sleep(wait)
    for round_number in (1, 2):
        manifest.record_round({e["entry_id"]: not backend.exists(e) for e in entries})
        if round_number == 1:
            sleep(SECOND_ROUND_GAP_SECONDS)
    rounds = manifest.rounds()
    last = rounds[-1]["results"]
    present = [e["name"] for e in entries if last.get(e["entry_id"]) is not True]
    return Verdict(is_teardown_complete(entries, rounds, teardown_ts), present)


@dataclass
class InventoryResult:
    """Comparison of the file system's non-measurement resources before and after."""

    ok: bool
    differences: dict[str, tuple[Any, Any]] = field(default_factory=dict)
    note: str = ""


def compare_inventory(start: Mapping[str, Any], end: Mapping[str, Any], *, purged: bool) -> InventoryResult:
    """Counts and SSD use of resources without the Measurement_Prefix must not have changed.

    Without a purge the recovery queue still holds space, so the comparison is not final.
    """
    diffs = {k: (v, end.get(k)) for k, v in start.items() if end.get(k) != v}
    if not purged:
        return InventoryResult(False, diffs, "the recovery queue was not purged; compare again after 12 hours")
    return InventoryResult(not diffs, diffs)


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    """``--verify <manifest>``: exit 0 only when the recorded rounds prove the teardown complete."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--verify", required=True, type=Path, help="path of the teardown manifest")
    parser.add_argument("--measurement-id", required=True)
    args = parser.parse_args(argv)
    if not args.verify.exists():
        print(f"manifest not found: {args.verify}", file=sys.stderr)
        return 1
    manifest = Manifest(args.verify, args.measurement_id)
    ts = manifest.teardown_ts
    if ts is None:
        print("no teardown is recorded", file=sys.stderr)
        return 1
    try:
        entries = verifiable_entries(manifest)
    except ManifestError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    complete = is_teardown_complete(entries, manifest.rounds(), ts)
    print(json.dumps({"complete": complete, "rounds": len(manifest.rounds())}))
    return 0 if complete else 1


if __name__ == "__main__":
    sys.exit(main())
