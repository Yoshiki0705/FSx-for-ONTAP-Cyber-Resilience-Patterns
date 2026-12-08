"""Quarantine Action Lambda — ONTAP REST API operations for incident response.

Called by the Step Functions quarantine workflow to contain one FSx for ONTAP volume through the
ONTAP REST API.

Supported actions:
    - restrict_export_policy: Point the volume at a deny-all NFS export policy and report the
      policy it had (quarantine). No rule of any existing policy is touched.
    - restore_export_policy: Point the volume back at the policy that restrict recorded. Refuses,
      and changes nothing, when that policy is not given or cannot be used.
    - create_forensic_snapshot: Create a uniquely named snapshot for evidence.
    - create_forensic_clone: Create a FlexClone for analysis.

Identifiers: ``volumeId`` and ``svmId`` are FSx IDs (``fsvol-...``, ``svm-...``) or ONTAP UUIDs.
The ONTAP REST API only takes UUIDs, so an FSx ID is resolved through the FSx API
(``Volume.OntapConfiguration.UUID``, ``StorageVirtualMachine.UUID``). ``volumeUuid`` and ``svmUuid``
are optional overrides for a manual invocation. Anything that is neither kind is refused before
a request is made, because the value becomes part of a REST path.

Management endpoint: the ``Endpoints.Management.DNSName`` of the volume's file system, read from
the FSx API. ``FSX_MANAGEMENT_ENDPOINT`` overrides it. The endpoint is never taken from the event:
the ``fsxadmin`` credentials are sent to it.

Environment Variables:
    FSX_SECRET_ARN: Concrete ARN of the Secrets Manager secret that holds the fsxadmin credentials.
    FSX_MANAGEMENT_ENDPOINT: Optional. Management DNS name or address of the file system; when
        empty, the endpoint is derived from the FSx API.
"""

from __future__ import annotations

import logging
import os
import re
import sys
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Add shared module path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "shared"))
sys.path.insert(0, "/opt/python")  # Lambda Layer path

#: Deny-all export policy that a quarantined volume is pointed at. One per SVM, shared by every
#: quarantined volume; it is only ever referenced by volumes, never edited.
QUARANTINE_POLICY_NAME = "fsxn-quarantine-deny-all"

_FSX_VOLUME_ID = re.compile(r"^fsvol-[0-9a-f]{17,}$")
_FSX_SVM_ID = re.compile(r"^svm-[0-9a-f]{17,}$")
_ONTAP_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_UNSAFE_NAME = re.compile(r"[\s\x00-\x1f\x7f]")

_ACTIONS_NEEDING_SVM = frozenset({"restrict_export_policy", "restore_export_policy", "create_forensic_clone"})
_ACTIONS = frozenset(
    {
        "restrict_export_policy",
        "restore_export_policy",
        "create_forensic_snapshot",
        "create_forensic_clone",
        "lock_forensic_snapshot",
    }
)
#: Upper bound of a forensic snapshot lock, in hours (one year). The template parameter has the
#: same maximum. A lock cannot be shortened or removed before it expires.
MAX_LOCK_HOURS = 8760


@dataclass(frozen=True)
class Targets:
    """What an action acts on, after the identifiers were resolved.

    Attributes:
        volume_ref: The volume identifier as received (FSx ID or UUID). Safe to log.
        svm_ref: The SVM identifier as received, or empty when the action takes none.
        volume_uuid: ONTAP volume UUID.
        svm_uuid: ONTAP SVM UUID, or empty when the action takes none.
        management_endpoint: Host the ONTAP REST API is reached at.
    """

    volume_ref: str
    svm_ref: str
    volume_uuid: str
    svm_uuid: str
    management_endpoint: str


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """Route to the requested quarantine action.

    Args:
        event: Action request from Step Functions. ``action`` and ``volumeId`` are required;
            ``svmId`` is required by every action but ``create_forensic_snapshot``;
            ``restore_export_policy`` also needs ``originalExportPolicy``.
        context: Lambda context.

    Returns:
        Action result dict. ``status`` is ``quarantined`` only when the volume now uses the
        quarantine policy; ``warning`` and ``already_quarantined`` mean this run restricted nothing.

    Raises:
        ValueError: On an unknown action, a missing or malformed input, or a state in which the
            action refuses to change access.
    """
    action = event.get("action", "")
    if not isinstance(action, str) or action not in _ACTIONS:
        raise ValueError(f"Unknown action: {str(action)[:64]!r}")

    secret_arn = _secret_arn()
    original_policy = _recorded_policy(event.get("originalExportPolicy")) if action == "restore_export_policy" else ""
    targets = _resolve_targets(event, needs_svm=action in _ACTIONS_NEEDING_SVM)
    logger.info("Quarantine action %s: volumeId=%s svmId=%s", action, targets.volume_ref, targets.svm_ref or "-")

    client = _get_client(targets.management_endpoint, secret_arn)

    if action == "restrict_export_policy":
        result = _restrict_export_policy(client, targets)
    elif action == "restore_export_policy":
        result = _restore_export_policy(client, targets, original_policy)
    elif action == "create_forensic_snapshot":
        result = _create_forensic_snapshot(client, event, targets)
    elif action == "lock_forensic_snapshot":
        result = _lock_forensic_snapshot(client, event, targets)
    else:
        result = _create_forensic_clone(client, event, targets)

    logger.info(
        "Quarantine action %s finished: status=%s volumeId=%s", action, result.get("status"), targets.volume_ref
    )
    return result


# ---------------------------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------------------------
def _restrict_export_policy(client: Any, targets: Targets) -> dict[str, Any]:
    """Point the volume at the deny-all export policy and report the policy it had.

    Only the volume changes. The policy it used, and every other policy of the SVM, keep their rules,
    so other volumes of the SVM keep their access.

    Args:
        client: ONTAP API client.
        targets: Resolved volume and SVM.

    Returns:
        ``status`` is ``quarantined`` with ``originalExportPolicy``; or ``warning`` when the volume
        has no export policy to replace; or ``already_quarantined`` when it already uses the
        quarantine policy (this run then has no original to record).

    Raises:
        ValueError: If the quarantine policy of the SVM allows access.
        RuntimeError: If the volume does not use the quarantine policy after the change.
    """
    volume = client.get_volume_export_policy(targets.volume_uuid)
    _require_same_svm(volume, targets)
    current = volume["export_policy"]
    base = {
        "volumeId": targets.volume_ref,
        "svmId": targets.svm_ref,
        "volumeUuid": targets.volume_uuid,
        "svmUuid": targets.svm_uuid,
        "quarantinePolicy": QUARANTINE_POLICY_NAME,
        "timestamp": _now_iso(),
    }

    if not current:
        logger.warning("Volume %s: export policy not found in the ONTAP response", targets.volume_ref)
        return {
            **base,
            "status": "warning",
            "message": (
                "The export policy of the volume was not found in the ONTAP response, so it may have no NFS "
                "access to restrict. Nothing was restricted by this run."
            ),
        }
    if current == QUARANTINE_POLICY_NAME:
        return {
            **base,
            "status": "already_quarantined",
            "message": (
                "The volume already uses the quarantine export policy. This run changed nothing and has no "
                "original policy to record; restore access from the execution that quarantined it."
            ),
        }

    client.ensure_deny_all_export_policy(targets.svm_uuid, QUARANTINE_POLICY_NAME)
    client.set_volume_export_policy(targets.volume_uuid, QUARANTINE_POLICY_NAME)
    after = client.get_volume_export_policy(targets.volume_uuid)["export_policy"]
    if after != QUARANTINE_POLICY_NAME:
        raise RuntimeError(
            f"The volume still uses export policy {after!r} after the change; the quarantine was not applied."
        )
    return {**base, "status": "quarantined", "originalExportPolicy": current}


def _restore_export_policy(client: Any, targets: Targets, original_policy: str) -> dict[str, Any]:
    """Point the volume back at the export policy it had before the quarantine.

    The action opens nothing it cannot account for: it moves the volume only from the quarantine
    policy, and only to the policy that was recorded, which must still exist.

    Args:
        client: ONTAP API client.
        targets: Resolved volume and SVM.
        original_policy: The ``originalExportPolicy`` that ``restrict_export_policy`` returned.

    Returns:
        ``status`` ``restored`` and the policy now in use.

    Raises:
        ValueError: If the volume uses a policy that is neither the quarantine policy nor the
            recorded one, or the recorded policy no longer exists.
        RuntimeError: If the volume does not use the recorded policy after the change.
    """
    volume = client.get_volume_export_policy(targets.volume_uuid)
    _require_same_svm(volume, targets)
    current = volume["export_policy"]
    changed = current != original_policy

    if changed:
        if current != QUARANTINE_POLICY_NAME:
            raise ValueError(
                f"The volume uses export policy {current!r}, which is neither the quarantine policy nor the "
                f"recorded original {original_policy!r}. Access was not changed."
            )
        if not client.get_export_policy(targets.svm_uuid, original_policy):
            raise ValueError(
                f"The recorded export policy {original_policy!r} no longer exists in the SVM. "
                "Access was not restored; restore it by hand."
            )
        client.set_volume_export_policy(targets.volume_uuid, original_policy)
        after = client.get_volume_export_policy(targets.volume_uuid)["export_policy"]
        if after != original_policy:
            raise RuntimeError(f"The volume uses export policy {after!r} after the change; access was not restored.")

    return {
        "status": "restored",
        "volumeId": targets.volume_ref,
        "svmId": targets.svm_ref,
        "volumeUuid": targets.volume_uuid,
        "svmUuid": targets.svm_uuid,
        "exportPolicy": original_policy,
        "changed": changed,
        "timestamp": _now_iso(),
    }


def _create_forensic_snapshot(client: Any, event: dict[str, Any], targets: Targets) -> dict[str, Any]:
    """Create a uniquely named forensic snapshot on the affected volume.

    Args:
        client: ONTAP API client.
        event: May contain ``timestamp`` (the detection time, used in the name).
        targets: Resolved volume.

    Returns:
        Snapshot creation result.
    """
    timestamp = str(event.get("timestamp") or _now_iso())
    stamp = timestamp.replace(":", "-").replace(".", "-")[:19]
    # Two events in the same second must not collide on the name.
    snapshot_name = f"forensic-{stamp}-{uuid.uuid4().hex[:8]}"

    logger.info("Creating forensic snapshot %s on volume %s", snapshot_name, targets.volume_ref)
    result = client.create_snapshot(targets.volume_uuid, snapshot_name)

    return {
        "status": "snapshot_created",
        "volumeUuid": targets.volume_uuid,
        "snapshotName": snapshot_name,
        "snapshotUuid": result.get("uuid", ""),
        "timestamp": _now_iso(),
    }


def _lock_forensic_snapshot(client: Any, event: dict[str, Any], targets: Targets) -> dict[str, Any]:
    """Give the forensic snapshot a tamperproof lock that expires after ``lockHours``.

    The lock is irreversible until it expires: the snapshot cannot be deleted, and the volume
    cannot be deleted while it holds an unexpired locked snapshot. ONTAP accepts the lock only on a
    volume with snapshot locking enabled and a compliance clock initialized; otherwise it refuses
    and this action raises, and the workflow carries on to containment.

    Args:
        client: ONTAP API client.
        event: ``snapshotName`` (the FSx snapshot name, also its ONTAP name) and ``lockHours``
            (an integer, or a string of digits, from 1 to ``MAX_LOCK_HOURS``).
        targets: Resolved volume.

    Returns:
        ``status`` ``locked`` with the expiry ONTAP reports.

    Raises:
        ValueError: If ``snapshotName`` or ``lockHours`` is missing or out of range.
    """
    from datetime import datetime, timedelta, timezone

    name = event.get("snapshotName")
    if not isinstance(name, str) or not name or _UNSAFE_NAME.search(name):
        raise ValueError("snapshotName is required to lock the forensic snapshot")
    hours = event.get("lockHours")
    # The state machine passes the template parameter as a string of digits.
    if isinstance(hours, str) and hours.isdigit():
        hours = int(hours)
    if isinstance(hours, bool) or not isinstance(hours, int) or not 1 <= hours <= MAX_LOCK_HOURS:
        raise ValueError(f"lockHours must be an integer from 1 to {MAX_LOCK_HOURS}")
    expiry = (datetime.now(timezone.utc) + timedelta(hours=hours)).replace(microsecond=0)
    expiry_iso = expiry.isoformat().replace("+00:00", "Z")

    logger.info("Locking snapshot %s on volume %s for %d hours", name, targets.volume_ref, hours)
    record = client.lock_snapshot(targets.volume_uuid, name, expiry_iso)
    return {
        "status": "locked",
        "volumeUuid": targets.volume_uuid,
        "snapshotName": name,
        "snapshotUuid": record.get("uuid", ""),
        "snaplockExpiryTime": record.get("snaplock_expiry_time", ""),
        "requestedExpiryTime": expiry_iso,
        "timestamp": _now_iso(),
    }


def _create_forensic_clone(client: Any, event: dict[str, Any], targets: Targets) -> dict[str, Any]:
    """Create a FlexClone for forensic investigation, in the SVM of the parent volume.

    Args:
        client: ONTAP API client.
        event: May contain ``snapshotName`` (the name given to the FSx snapshot, which is also its
            ONTAP snapshot name) or ``snapshotUuid`` to clone from a point in time. ``snapshotName``
            is preferred: it is known when the snapshot is requested, the ONTAP UUID is not.
        targets: Resolved volume and SVM.

    Returns:
        Clone creation result.
    """
    snapshot_name = event.get("snapshotName") or None
    snapshot_uuid = event.get("snapshotUuid") or None
    # ONTAP volume names take letters, digits and underscores. The random part keeps two
    # rejections in the same second from colliding on the name.
    clone_name = f"forensic_clone_{int(time.time())}_{uuid.uuid4().hex[:8]}"

    logger.info("Creating forensic clone %s from volume %s", clone_name, targets.volume_ref)
    result = client.create_clone(
        svm_uuid=targets.svm_uuid,
        parent_volume_uuid=targets.volume_uuid,
        clone_name=clone_name,
        snapshot_uuid=snapshot_uuid,
        snapshot_name=snapshot_name,
    )

    return {
        "status": "clone_created",
        "cloneName": clone_name,
        "cloneUuid": result.get("uuid", ""),
        "parentVolumeUuid": targets.volume_uuid,
        "svmUuid": targets.svm_uuid,
        "timestamp": _now_iso(),
    }


# ---------------------------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------------------------
def _recorded_policy(value: Any) -> str:
    """Validate the original export policy name that restore is asked to go back to.

    Args:
        value: ``originalExportPolicy`` from the event.

    Returns:
        The name.

    Raises:
        ValueError: If the name is missing, unusable as an ONTAP policy name, or the quarantine
            policy itself. Restore then refuses instead of guessing a policy to open access with.
    """
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 256
        or _UNSAFE_NAME.search(value)
        or value == QUARANTINE_POLICY_NAME
    ):
        raise ValueError(
            "originalExportPolicy must be the name of the export policy the volume had before the quarantine "
            "(1 to 256 characters, no spaces, not the quarantine policy). Access was not restored."
        )
    return value


def _identifier(event: dict[str, Any], uuid_key: str, id_key: str, fsx_pattern: re.Pattern[str], required: bool) -> str:
    """Return one volume or SVM identifier, accepting an FSx ID or an ONTAP UUID and nothing else.

    Args:
        event: The event.
        uuid_key: Key of the manual ONTAP UUID override.
        id_key: Key of the identifier the state machine sends.
        fsx_pattern: Pattern of the FSx ID of this kind.
        required: Whether an empty value is an error.

    Returns:
        The identifier, or an empty string when it is optional and absent.

    Raises:
        ValueError: If the value is missing and required, or is neither kind of identifier. The
            value is not echoed: it is unvalidated input.
    """
    value = event.get(uuid_key) or event.get(id_key) or ""
    if not value:
        if required:
            raise ValueError(f"{id_key} is required by this action.")
        return ""
    if isinstance(value, str) and (fsx_pattern.fullmatch(value) or _ONTAP_UUID.fullmatch(value)):
        return value
    raise ValueError(f"{id_key} must be an FSx ID or an ONTAP UUID.")


def _resolve_targets(event: dict[str, Any], needs_svm: bool) -> Targets:
    """Turn the identifiers of an event into ONTAP UUIDs and a management endpoint.

    Args:
        event: The event.
        needs_svm: Whether the action takes an SVM.

    Returns:
        The resolved targets.

    Raises:
        ValueError: If an identifier is malformed, an FSx object has no ONTAP UUID, a volume is not
            in the SVM it was sent with, or no management endpoint can be found.
    """
    volume_ref = _identifier(event, "volumeUuid", "volumeId", _FSX_VOLUME_ID, required=True)
    svm_ref = _identifier(event, "svmUuid", "svmId", _FSX_SVM_ID, required=needs_svm)

    fsx: Any = None
    file_system_id = ""
    volume_svm_id = ""
    volume_uuid = volume_ref
    svm_uuid = svm_ref

    if _FSX_VOLUME_ID.fullmatch(volume_ref):
        fsx = _fsx_client()
        volume = _first(fsx.describe_volumes(VolumeIds=[volume_ref]), "Volumes", volume_ref)
        ontap = volume.get("OntapConfiguration") or {}
        volume_uuid = ontap.get("UUID", "")
        if not volume_uuid:
            raise ValueError(f"FSx volume {volume_ref} has no ONTAP UUID; it is not an FSx for ONTAP volume.")
        file_system_id = volume.get("FileSystemId", "")
        volume_svm_id = ontap.get("StorageVirtualMachineId", "")

    if _FSX_SVM_ID.fullmatch(svm_ref):
        fsx = fsx or _fsx_client()
        svm = _first(
            fsx.describe_storage_virtual_machines(StorageVirtualMachineIds=[svm_ref]), "StorageVirtualMachines", svm_ref
        )
        svm_uuid = svm.get("UUID", "")
        if not svm_uuid:
            raise ValueError(f"FSx SVM {svm_ref} has no ONTAP UUID.")
        file_system_id = file_system_id or svm.get("FileSystemId", "")
        if volume_svm_id and volume_svm_id != svm_ref:
            raise ValueError(f"Volume {volume_ref} does not belong to SVM {svm_ref}.")

    endpoint = os.environ.get("FSX_MANAGEMENT_ENDPOINT", "").strip()
    if not endpoint:
        if not file_system_id:
            raise ValueError(
                "Cannot find the management endpoint: the identifiers are ONTAP UUIDs, which name no file "
                "system. Set FSX_MANAGEMENT_ENDPOINT, or send FSx IDs (fsvol-..., svm-...)."
            )
        fsx = fsx or _fsx_client()
        file_system = _first(fsx.describe_file_systems(FileSystemIds=[file_system_id]), "FileSystems", file_system_id)
        endpoints = (file_system.get("OntapConfiguration") or {}).get("Endpoints") or {}
        endpoint = (endpoints.get("Management") or {}).get("DNSName", "")
        if not endpoint:
            raise ValueError(f"File system {file_system_id} reports no management endpoint.")

    return Targets(volume_ref, svm_ref, volume_uuid, svm_uuid, endpoint)


def _require_same_svm(volume: dict[str, Any], targets: Targets) -> None:
    """Refuse when ONTAP says the volume is in another SVM than the one the event named."""
    reported = volume.get("svm_uuid", "")
    if reported and targets.svm_uuid and reported != targets.svm_uuid:
        raise ValueError(f"ONTAP reports volume {targets.volume_ref} in SVM {reported}, not in {targets.svm_uuid}.")


def _first(response: dict[str, Any], key: str, identifier: str) -> dict[str, Any]:
    """Return the one object an FSx describe call was asked for."""
    items = response.get(key) or []
    if not items:
        raise ValueError(f"The FSx API returned no {key} entry for {identifier}.")
    return items[0]


# ---------------------------------------------------------------------------------------------
# AWS and ONTAP access
# ---------------------------------------------------------------------------------------------
def _secret_arn() -> str:
    """Return the concrete ARN of the fsxadmin secret from the environment."""
    secret_arn = os.environ.get("FSX_SECRET_ARN", "")
    if not secret_arn:
        raise ValueError("FSX_SECRET_ARN environment variable not set.")
    if "*" in secret_arn:
        raise ValueError("FSX_SECRET_ARN must be a concrete secret ARN, not an IAM resource pattern.")
    return secret_arn


def _fsx_client() -> Any:
    """Create the FSx API client, failing within a minute when the API cannot be reached.

    The function runs in a VPC; without a route to the FSx API (a NAT gateway or an interface VPC
    endpoint) the default timeouts would use up the whole invocation before the error is shown.
    """
    import boto3
    from botocore.config import Config

    return boto3.client("fsx", config=Config(connect_timeout=5, read_timeout=15, retries={"max_attempts": 2}))


def _get_client(management_endpoint: str, secret_arn: str) -> Any:
    """Create the ONTAP client for the file system's management endpoint."""
    from ontap_client import OntapClient

    return OntapClient(management_endpoint=management_endpoint, secret_arn=secret_arn)


def _now_iso() -> str:
    """Return current UTC time in ISO format."""
    return datetime.now(timezone.utc).isoformat()
