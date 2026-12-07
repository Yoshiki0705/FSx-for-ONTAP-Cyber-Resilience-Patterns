"""Operation builders, the real-call check and the executor (Requirement 5.3, 8.6; 待機列 #6).

A measurement first builds its operations as data (:class:`Op`), prints them as the dry-run, and
registers their symbolised list with :class:`~benchmarks.recovery.guards.PlanGate`. Only then does
:func:`execute` run them. Because the dry-run is the same data the executor runs, a dry-run that
shows ``echo`` where an API call belongs cannot pass: :func:`assert_real_plan` requires every
operation to be an ONTAP REST path under ``/api/``, an ``aws`` call to a known service, or a
known ONTAP CLI verb.

ONTAP REST shapes follow NetApp's REST reference; the restore forms are documented, and whether
``fsxadmin`` may use each one is decided by the capability probe (task 4.2), not here.
"""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import urlencode

from benchmarks.recovery import guards
from benchmarks.recovery.common import MEASUREMENT_PREFIX, measurement_tags, tags_cli_shorthand

ROUTES_RESTORE = ("rest-patch", "cli-passthrough", "ssh-cli")
AWS_SERVICES = frozenset(
    {
        "fsx", "backup", "cloudformation", "ec2", "ssm", "cloudwatch", "sts", "secretsmanager", "configservice", "pricing", "events",
        # Third pillar: reading the existing trail, the log bucket and the roles of the access-point test.
        "cloudtrail", "s3", "s3api", "logs", "iam",
    }
)  # fmt: skip
# ``security``, ``event`` and ``cluster`` are for reads (``... show``) and the audit-account steps of the third pillar. The
# guards refuse their irreversible and approval-needing forms before this list is consulted (Requirement 4.4).
ONTAP_CLI_VERBS = ("volume", "snapmirror", "vserver", "security", "event", "cluster")
HTTP_METHODS = frozenset({"GET", "POST", "PATCH", "PUT", "DELETE"})
_AWS_CREATE_NEEDS_TAGS = {("fsx", "create-volume"), ("fsx", "create-backup"), ("fsx", "create-volume-from-backup"), ("fsx", "create-storage-virtual-machine")}


_AWS_BACKUP_CREATE_NEEDS_TAGS = {("backup", "start-backup-job"): "--recovery-point-tags", ("backup", "create-restore-testing-plan"): "--tags"}


class StubOperation(ValueError):
    """A plan step that only describes an action. It would pass a naive dry-run and do nothing."""


@dataclass(frozen=True)
class Op:
    """One operation: an ONTAP REST call, an ``aws`` call or an ONTAP CLI line over SSH.

    Attributes:
        kind: ``ontap-rest``, ``aws-cli`` or ``ssh-cli``.
        method: HTTP method (REST only).
        path: ``/api/...`` path (REST only); runtime values appear as symbols such as
            ``<uuid-of:p5m_vol1>``.
        query: Query parameters (REST only).
        body: JSON body (REST only).
        argv: Full argument vector, starting with ``aws`` (AWS only).
        command: ONTAP CLI line (SSH only).
    """

    kind: str
    method: str | None = None
    path: str | None = None
    query: Mapping[str, str] | None = None
    body: Mapping[str, Any] | None = None
    argv: tuple[str, ...] | None = None
    command: str | None = None
    target: str | None = None  # None: the verification file system; ``gate``: the second file system of a cross-file-system measurement

    def as_plan(self) -> dict[str, Any]:
        """The data form that is rendered, hashed and executed."""
        out: dict[str, Any] = {"kind": self.kind}
        if self.method is not None:
            out["method"] = self.method
        if self.path is not None:
            out["path"] = self.path
        if self.query:
            out["query"] = dict(self.query)
        if self.body is not None:
            out["body"] = json.loads(json.dumps(self.body))
        if self.argv is not None:
            out["argv"] = list(self.argv)
        if self.command is not None:
            out["command"] = self.command
        if self.target is not None:
            out["target"] = self.target
        return out


def _rest(method: str, path: str, *, query: Mapping[str, str] | None = None, body: Mapping[str, Any] | None = None) -> Op:
    return Op("ontap-rest", method=method, path=path, query=query, body=body)


def _aws(*argv: str) -> Op:
    return Op("aws-cli", argv=("aws", *argv))


def _tag_items(measurement_id: str) -> list[str]:
    return tags_cli_shorthand(measurement_tags(measurement_id)).split(" ")


# ---------------------------------------------------------------------------
# ONTAP builders
# ---------------------------------------------------------------------------


def create_volume(
    svm: str, name: str, size_bytes: int, junction_path: str, *, measurement_id: str, aggregate: str = "aggr1"
) -> list[Op]:
    """Create a Test_Volume: Snapshot policy ``none``, autosize off, tiering ``none`` (Requirement 5.15).

    The aggregate name ``aggr1`` is an assumption to confirm in the capability probe.
    """
    guards.check_name_prefix(name)
    body = {
        "name": name,
        "svm": {"name": svm},
        "size": size_bytes,
        "aggregates": [{"name": aggregate}],
        "nas": {"path": junction_path},
        "snapshot_policy": {"name": "none"},
        "autosize": {"mode": "off"},
        "tiering": {"policy": "none"},
        "comment": f"p5m MeasurementId={measurement_id} Teardown=required",
    }
    return [_rest("POST", "/api/storage/volumes", body=body)]


def create_snapshot(volume_ref: str, name: str) -> list[Op]:
    """Create a Snapshot on a volume (``volume_ref`` is the UUID or its dry-run symbol)."""
    guards.check_name_prefix(name)
    return [_rest("POST", f"/api/storage/volumes/{volume_ref}/snapshots", body={"name": name})]


def snapshot_restore(svm: str, volume_name: str, volume_ref: str, snapshot: str, route: str) -> list[Op]:
    """Restore a whole volume to a Snapshot by one of the three routes of Requirement 8.6."""
    guards.check_name_prefix(volume_name)
    if route == "rest-patch":
        return [_rest("PATCH", f"/api/storage/volumes/{volume_ref}", query={"restore_to.snapshot.name": snapshot})]
    if route == "cli-passthrough":
        return [_rest("POST", "/api/private/cli/volume/snapshot/restore", body={"vserver": svm, "volume": volume_name, "snapshot": snapshot})]
    if route == "ssh-cli":
        line = f"volume snapshot restore -vserver {shlex.quote(svm)} -volume {shlex.quote(volume_name)} -snapshot {shlex.quote(snapshot)}"
        return [Op("ssh-cli", command=line)]
    raise ValueError(f"unknown restore route {route!r}")


def restore_file(svm: str, volume_name: str, volume_ref: str, snapshot: str, path: str, restore_path: str, route: str) -> list[Op]:
    """Restore one file from a Snapshot (same volume only; a directory is refused by ONTAP)."""
    guards.check_name_prefix(volume_name)
    if route == "rest-patch":
        query = {"restore_to.snapshot.name": snapshot, "restore_to.path": path, "restore_to.restore_path": restore_path}
        return [_rest("PATCH", f"/api/storage/volumes/{volume_ref}", query=query)]
    if route == "cli-passthrough":
        body = {"vserver": svm, "volume": volume_name, "snapshot": snapshot, "path": path, "restore-path": restore_path}
        return [_rest("POST", "/api/private/cli/volume/snapshot/restore-file", body=body)]
    raise ValueError(f"unknown restore-file route {route!r}")


def flexclone_create(svm: str, clone_name: str, parent_name: str, parent_snapshot: str) -> list[Op]:
    """Create a FlexClone. ``clone.is_flexclone: true`` is required: without it ONTAP makes a plain volume."""
    guards.check_name_prefix(clone_name)
    guards.check_name_prefix(parent_name)
    body = {
        "name": clone_name,
        "svm": {"name": svm},
        "clone": {
            "is_flexclone": True,
            "parent_volume": {"name": parent_name},
            "parent_snapshot": {"name": parent_snapshot},
        },
        "nas": {"path": f"/{clone_name}"},
    }
    return [_rest("POST", "/api/storage/volumes", body=body)]


def flexclone_split(clone_ref: str) -> list[Op]:
    """Start splitting a FlexClone from its parent (before the clone or the parent is deleted)."""
    return [_rest("PATCH", f"/api/storage/volumes/{clone_ref}", body={"clone": {"split_initiated": True}})]


def snapmirror_create(src_svm: str, src_vol: str, dst_svm: str, dst_vol: str, policy: str = "MirrorAllSnapshots", schedule: str | None = None) -> list[Op]:
    """Create a volume SnapMirror relationship between two Test_Volumes (``schedule`` names an ONTAP cron schedule such as ``5min``)."""
    guards.check_name_prefix(src_vol)
    guards.check_name_prefix(dst_vol)
    body = {
        "source": {"path": f"{src_svm}:{src_vol}"},
        "destination": {"path": f"{dst_svm}:{dst_vol}"},
        "policy": {"name": policy},
    }
    if schedule:
        body["transfer_schedule"] = {"name": schedule}
    return [_rest("POST", "/api/snapmirror/relationships", body=body)]


def snapmirror_transfer(relationship_ref: str) -> list[Op]:
    """Start a transfer (the initial one, or an update) on a relationship."""
    return [_rest("POST", f"/api/snapmirror/relationships/{relationship_ref}/transfers", body={})]


def snapmirror_break(relationship_ref: str) -> list[Op]:
    """Break a relationship so the destination becomes writable."""
    return [_rest("PATCH", f"/api/snapmirror/relationships/{relationship_ref}", body={"state": "broken_off"})]


def snapmirror_resync(relationship_ref: str) -> list[Op]:
    """Resynchronise a broken relationship."""
    return [_rest("PATCH", f"/api/snapmirror/relationships/{relationship_ref}", body={"state": "snapmirrored"})]


def snapmirror_delete(relationship_ref: str, *, destination_only: bool) -> list[Op]:
    """Delete a relationship from the destination side, or release it from the source side."""
    flag = {"destination_only": "true"} if destination_only else {"source_only": "true"}
    return [_rest("DELETE", f"/api/snapmirror/relationships/{relationship_ref}", query=flag)]


def recovery_queue_purge(svm: str, queue_entry_name: str, prefix: str = MEASUREMENT_PREFIX) -> list[Op]:
    """Purge one entry of the volume recovery queue (``<name>_<digits>``), never the whole queue (``prefix`` selects the profile)."""
    guards.check_name_prefix(queue_entry_name, prefix)
    return [_rest("POST", "/api/private/cli/volume/recovery-queue/purge", body={"vserver": svm, "volume": queue_entry_name})]


def ontap_delete_volume(volume_ref: str) -> list[Op]:
    """Delete a volume over REST (the deleted volume then sits in the recovery queue)."""
    return [_rest("DELETE", f"/api/storage/volumes/{volume_ref}")]


# ---------------------------------------------------------------------------
# AWS builders
# ---------------------------------------------------------------------------


def fsx_create_volume(
    name: str, svm_id: str, size_megabytes: int, junction_path: str, *, measurement_id: str, storage_efficiency: bool = False
) -> list[Op]:
    """Create a volume through the FSx API with ``CopyTagsToBackups`` and the Measurement_Tag."""
    cfg = (
        f"JunctionPath={junction_path},SizeInMegabytes={size_megabytes},StorageEfficiencyEnabled={str(storage_efficiency).lower()},"
        f"StorageVirtualMachineId={svm_id},CopyTagsToBackups=true"
    )
    return [_aws("fsx", "create-volume", "--volume-type", "ONTAP", "--name", name, "--ontap-configuration", cfg, "--tags", *_tag_items(measurement_id))]


def fsx_create_backup(volume_id: str, measurement_id: str) -> list[Op]:
    """Create a user-initiated backup carrying the Measurement_Tag."""
    return [_aws("fsx", "create-backup", "--volume-id", volume_id, "--tags", *_tag_items(measurement_id))]


def fsx_create_volume_from_backup(
    backup_id: str, name: str, svm_id: str, size_megabytes: int, junction_path: str, *, measurement_id: str, storage_efficiency: bool = False
) -> list[Op]:
    """Restore a backup into a new volume. Size, efficiency, junction path and SVM are spelled out (Requirement 12.11):
    the size default is 1 TiB even for a 1 GiB source (Hub ``backup-copies-across-regions-and-accounts``)."""
    cfg = (
        f"JunctionPath={junction_path},SizeInMegabytes={size_megabytes},StorageEfficiencyEnabled={str(storage_efficiency).lower()},"
        f"StorageVirtualMachineId={svm_id},CopyTagsToBackups=true"
    )
    return [_aws("fsx", "create-volume-from-backup", "--backup-id", backup_id, "--name", name, "--ontap-configuration", cfg, "--tags", *_tag_items(measurement_id))]


def ec2_stop_instance(instance_id: str) -> list[Op]:
    """Stop the Measurement_Client (its EBS volume and private address stay; compute is not billed while it is stopped)."""
    return [_aws("ec2", "stop-instances", "--instance-ids", instance_id)]


def ec2_start_instance(instance_id: str) -> list[Op]:
    """Start the stopped Measurement_Client."""
    return [_aws("ec2", "start-instances", "--instance-ids", instance_id)]


def fsx_delete_volume(volume_id: str) -> list[Op]:
    """Delete a volume through the FSx API with ``SkipFinalBackup=true`` spelled out (D-16)."""
    return [_aws("fsx", "delete-volume", "--volume-id", volume_id, "--ontap-configuration", "SkipFinalBackup=true")]


def fsx_delete_backup(backup_id: str) -> list[Op]:
    """Delete a user-initiated backup."""
    return [_aws("fsx", "delete-backup", "--backup-id", backup_id)]


def fsx_delete_svm(svm_id: str) -> list[Op]:
    """Delete an SVM through the FSx API (ONTAP REST refuses it for ``fsxadmin``)."""
    return [_aws("fsx", "delete-storage-virtual-machine", "--storage-virtual-machine-id", svm_id)]


def ontap_delete_svm_peer(peer_ref: str) -> list[Op]:
    """Delete an SVM peer relationship (do this on both sides and wait for zero records)."""
    return [_rest("DELETE", f"/api/svm/peers/{peer_ref}")]


def ontap_delete_export_policy(policy_ref: str) -> list[Op]:
    """Delete an export policy that this measurement added to the Measurement_SVM."""
    return [_rest("DELETE", f"/api/protocols/nfs/export-policies/{policy_ref}")]


def backup_delete_recovery_point(vault_name: str, recovery_point_arn: str) -> list[Op]:
    """Delete an AWS Backup recovery point (it stays listed as EXPIRED for a few minutes)."""
    return [_aws("backup", "delete-recovery-point", "--backup-vault-name", vault_name, "--recovery-point-arn", recovery_point_arn)]


def backup_delete_restore_testing_plan(plan_name: str) -> list[Op]:
    """Delete a restore testing plan (its schedule would otherwise keep restoring)."""
    return [_aws("backup", "delete-restore-testing-plan", "--restore-testing-plan-name", plan_name)]


RESTORE_TESTING_PLAN_PREFIX = "p5m3_"  # plan names the driver role may touch (the IAM resource pattern is ``restore-testing-plan:p5m3_*``)
_PLAN_NAME = re.compile(r"p5m3_[A-Za-z0-9_]{1,44}")
_SELECTION_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_]{0,48}[A-Za-z0-9]")
_ROLE_ARN = re.compile(r"arn:aws:iam::\d{12}:role/[A-Za-z0-9+=,.@_/-]+")
_FSX_VOLUME_ARN = re.compile(r"arn:aws:fsx:[a-z0-9-]+:\d{12}:volume/fs-[0-9a-f]{17}/fsvol-[0-9a-f]{17}")
_SVM_ID = re.compile(r"svm-[0-9a-f]{17}")
_VAULT_ARN = re.compile(r"arn:aws:backup:[a-z0-9-]+:\d{12}:backup-vault:[A-Za-z0-9_-]{1,50}")


def _tag_map_json(measurement_id: str) -> str:
    """The Measurement_Tag as the JSON map an AWS Backup ``--tags`` or ``--recovery-point-tags`` takes (sorted, so the plan is stable)."""
    return json.dumps(measurement_tags(measurement_id), sort_keys=True, separators=(",", ":"))


def backup_start_backup_job(volume_arn: str, vault_name: str, role_arn: str, *, measurement_id: str) -> list[Op]:
    """Back one FSx for ONTAP volume up through AWS Backup (a recovery point in ``vault_name``), tagged with the Measurement_Tag."""
    if not _FSX_VOLUME_ARN.fullmatch(volume_arn) and not volume_arn.startswith("<"):
        raise ValueError(f"not an FSx volume ARN: {volume_arn!r}")
    if not _ROLE_ARN.fullmatch(role_arn) and not role_arn.startswith("<"):
        raise ValueError(f"not an IAM role ARN: {role_arn!r}")
    return [_aws("backup", "start-backup-job", "--backup-vault-name", vault_name, "--resource-arn", volume_arn, "--iam-role-arn", role_arn,
                 "--recovery-point-tags", _tag_map_json(measurement_id))]  # fmt: skip


def backup_create_restore_testing_plan(plan_name: str, schedule_expression: str, vault_arn: str, *, start_window_hours: int, selection_window_days: int, measurement_id: str) -> list[Op]:
    """Create a restore testing plan: the latest snapshot recovery point of one named vault, one schedule, the Measurement_Tag on the plan.
    The start window is 1 to 168 hours and the selection window 1 to 365 days (AWS Backup API reference).
    """
    if not _PLAN_NAME.fullmatch(plan_name):
        raise ValueError(f"plan name must match {_PLAN_NAME.pattern!r} (alphanumerics and underscores, at most 50): {plan_name!r}")
    if not _VAULT_ARN.fullmatch(vault_arn):
        raise ValueError(f"the vault must be named by ARN, not by wildcard: {vault_arn!r}")
    if not 1 <= start_window_hours <= 168 or not 1 <= selection_window_days <= 365:
        raise ValueError("start window is 1-168 hours, selection window 1-365 days")
    body = {"RestoreTestingPlanName": plan_name, "ScheduleExpression": schedule_expression, "StartWindowHours": start_window_hours,
            "RecoveryPointSelection": {"Algorithm": "LATEST_WITHIN_WINDOW", "IncludeVaults": [vault_arn], "RecoveryPointTypes": ["SNAPSHOT"],
                                       "SelectionWindowDays": selection_window_days}}  # fmt: skip
    return [_aws("backup", "create-restore-testing-plan", "--restore-testing-plan", json.dumps(body, sort_keys=True, separators=(",", ":")), "--tags", _tag_map_json(measurement_id))]


def backup_create_restore_testing_selection(plan_name: str, selection_name: str, role_arn: str, protected_resource_arns: list[str], svm_id: str, *, validation_window_hours: int) -> list[Op]:
    """Assign explicit protected-resource ARNs (never a wildcard or a tag condition) to a plan and override the restore target SVM.
    ``storageVirtualMachineId`` is the one FSx for ONTAP key that AWS Backup cannot infer and that a restore needs. It is a sub-field of
    ``ontapConfiguration``; StartRestoreJob takes such a sub-field group as a JSON string inside the metadata map (the AWS Backup
    guide shows ``WindowsConfiguration="{...}"`` that way), so the override is built the same way. The form for ONTAP is not shown in
    the guide (hypothesis): if AWS rejects it, the run stops and the form is read again (Requirement 13.10).
    """
    if not _PLAN_NAME.fullmatch(plan_name) or not _SELECTION_NAME.fullmatch(selection_name):
        raise ValueError("plan or selection name is not an allowed name")
    if not _ROLE_ARN.fullmatch(role_arn) and not role_arn.startswith("<"):
        raise ValueError(f"not an IAM role ARN: {role_arn!r}")
    if not protected_resource_arns or any("*" in a or not (_FSX_VOLUME_ARN.fullmatch(a) or a.startswith("<")) for a in protected_resource_arns):
        raise ValueError("protected resources must be explicit FSx volume ARNs")
    if not _SVM_ID.fullmatch(svm_id) and not svm_id.startswith("<"):
        raise ValueError(f"not an SVM id: {svm_id!r}")
    if not 0 <= validation_window_hours <= 168:
        raise ValueError("validation window is 0-168 hours")
    body = {"RestoreTestingSelectionName": selection_name, "ProtectedResourceType": "FSx", "IamRoleArn": role_arn,
            "ProtectedResourceArns": list(protected_resource_arns), "RestoreMetadataOverrides": {"ontapConfiguration": json.dumps({"storageVirtualMachineId": svm_id}, sort_keys=True, separators=(",", ":"))},
            "ValidationWindowHours": validation_window_hours}  # fmt: skip
    return [_aws("backup", "create-restore-testing-selection", "--restore-testing-plan-name", plan_name, "--restore-testing-selection", json.dumps(body, sort_keys=True, separators=(",", ":")))]


def backup_delete_restore_testing_selection(plan_name: str, selection_name: str) -> list[Op]:
    """Delete a selection (every selection goes before its plan)."""
    return [_aws("backup", "delete-restore-testing-selection", "--restore-testing-plan-name", plan_name, "--restore-testing-selection-name", selection_name)]


_STACK_NAME = re.compile(r"p5m-m4-[0-9]{8}-c[0-9]{2}")
_CFN_ROLE_ARN = re.compile(r"arn:aws:iam::\d{12}:role/[A-Za-z0-9+=,.@_/-]+")
def cfn_create_stack(stack_name: str, template_file: str, parameters: list[str], *, measurement_id: str, role_arn: str) -> list[Op]:
    """Create one Measurement_Client stack of M4 through the CloudFormation service role (the driver role cannot create the stack's resources itself).
    The name is ``p5m-m4-<date>-c<NN>`` (the pattern the driver role's stack ARN allows); the stack carries the Measurement_Tag.
    """
    if not _STACK_NAME.fullmatch(stack_name):
        raise ValueError(f"stack name must match {_STACK_NAME.pattern!r}: {stack_name!r}")
    if not _CFN_ROLE_ARN.fullmatch(role_arn) and not role_arn.startswith("<"):
        raise ValueError(f"not an IAM role ARN: {role_arn!r}")
    if not parameters or any(not p.startswith("ParameterKey=") for p in parameters):
        raise ValueError("parameters must be ParameterKey=...,ParameterValue=... items")
    return [_aws("cloudformation", "create-stack", "--stack-name", stack_name, "--template-body", template_file, "--parameters", *parameters,
                 "--capabilities", "CAPABILITY_NAMED_IAM", "--role-arn", role_arn, "--tags", *_tag_items(measurement_id))]  # fmt: skip
def export_rule_add(policy_ref: str, client_ip: str) -> list[Op]:
    """Allow one more client (``<ip>/32``) in an export policy this measurement created (the rebuilt client has a new address)."""
    body = {"clients": [{"match": f"{client_ip}/32"}], "protocols": ["nfs"], "ro_rule": ["any"], "rw_rule": ["any"], "superuser": ["any"]}
    return [_rest("POST", f"/api/protocols/nfs/export-policies/{policy_ref}/rules", body=body)]
def export_rule_delete(policy_ref: str, index: str) -> list[Op]:
    """Remove the rule of the client that no longer exists."""
    return [_rest("DELETE", f"/api/protocols/nfs/export-policies/{policy_ref}/rules/{index}")]
def delete_snapshot(volume_ref: str, snapshot_ref: str) -> list[Op]:
    """Delete one Snapshot of a Test_Volume by its UUID (or its dry-run symbol)."""
    return [_rest("DELETE", f"/api/storage/volumes/{volume_ref}/snapshots/{snapshot_ref}")]
def snapmirror_quiesce(relationship_ref: str) -> list[Op]:
    """Pause a relationship (a break needs the transfers to be quiet)."""
    return [_rest("PATCH", f"/api/snapmirror/relationships/{relationship_ref}", body={"state": "paused"})]
def svm_peer_create(svm: str, peer_svm: str) -> list[Op]:
    """Peer two SVMs of the same cluster for SnapMirror (``applications`` includes ``snapmirror``; the peer is local, so no cluster is named)."""
    guards.check_name_prefix(peer_svm)
    return [_rest("POST", "/api/svm/peers", body={"svm": {"name": svm}, "peer": {"svm": {"name": peer_svm}}, "applications": ["snapmirror"]})]
def fsx_create_svm(file_system_id: str, name: str, *, measurement_id: str) -> list[Op]:
    """Create the second SVM through the FSx API (the SVM count goes from 5 to 6, the limit for 128 MBps), tagged with the Measurement_Tag."""
    guards.check_name_prefix(name)
    if not re.fullmatch(r"fs-[0-9a-f]{17}", file_system_id) and not file_system_id.startswith("<"):
        raise ValueError(f"not a file system id: {file_system_id!r}")
    return [_aws("fsx", "create-storage-virtual-machine", "--file-system-id", file_system_id, "--name", name, "--tags", *_tag_items(measurement_id))]
def fsx_create_dp_volume(name: str, svm_id: str, size_megabytes: int, *, measurement_id: str) -> list[Op]:
    """Create the destination (type DP) of a SnapMirror relationship through the FSx API, so that it carries the Measurement_Tag.
    A DP volume made over ONTAP REST shows up in the FSx API only after about 30 minutes and cannot be tagged then (fsxn-lakehouse-integrations SM-VAL-009).
    """
    guards.check_name_prefix(name)
    # FSx refuses JunctionPath, StorageEfficiency, SnapshotPolicy and SecurityStyle for a DP volume (BadRequest, seen on the first M5X run)
    cfg = f"SizeInMegabytes={size_megabytes},StorageVirtualMachineId={svm_id},OntapVolumeType=DP,CopyTagsToBackups=true"
    return [_aws("fsx", "create-volume", "--volume-type", "ONTAP", "--name", name, "--ontap-configuration", cfg, "--tags", *_tag_items(measurement_id))]
def on_gate(op: Op) -> Op:
    """The same operation, sent to the gate file system's cluster."""
    return replace(op, target="gate")


CLUSTER_PEER_PASSPHRASE = "<secret:cluster-peer-passphrase>"  # replaced at run time from memory only; never written to a state file


def cluster_peer_create(remote_ips: list[str], *, target: str | None) -> list[Op]:
    """Create a cluster peer (REST ``POST /api/cluster/peers``) with the passphrase symbol; run it on both clusters.
    Whether ``fsxadmin`` may do this is documented for the ONTAP CLI by AWS and by a REST run of another repository; this client has not run it yet."""
    if not remote_ips or any(not re.fullmatch(r"[0-9]{1,3}(\.[0-9]{1,3}){3}", ip) for ip in remote_ips):
        raise ValueError(f"not intercluster addresses: {remote_ips!r}")
    body = {"remote": {"ip_addresses": list(remote_ips)}, "authentication": {"passphrase": CLUSTER_PEER_PASSPHRASE}, "encryption": {"proposed": "tls_psk"}}
    return [replace(_rest("POST", "/api/cluster/peers", body=body), target=target)]


def cluster_peer_delete(peer_ref: str, *, target: str | None) -> list[Op]:
    """Delete one side of a cluster peer (each cluster holds its own record)."""
    return [replace(_rest("DELETE", f"/api/cluster/peers/{peer_ref}"), target=target)]


def svm_peer_create_remote(svm: str, peer_svm: str, peer_cluster: str, *, target: str | None) -> list[Op]:
    """Ask a peer between an SVM here and an SVM of the peer cluster (``applications`` snapmirror); the other side accepts it."""
    guards.check_name_prefix(svm if svm.startswith("p5m_") else peer_svm)
    body = {"svm": {"name": svm}, "peer": {"cluster": {"name": peer_cluster}, "svm": {"name": peer_svm}}, "applications": ["snapmirror"]}
    return [replace(_rest("POST", "/api/svm/peers", body=body), target=target)]


def svm_peer_accept(peer_ref: str, *, target: str | None) -> list[Op]:
    """Accept an SVM peer request on the cluster that received it."""
    return [replace(_rest("PATCH", f"/api/svm/peers/{peer_ref}", body={"state": "peered"}), target=target)]


def cfn_delete_stack(stack_name: str) -> list[Op]:
    """Delete a CloudFormation stack created for the measurement."""
    return [_aws("cloudformation", "delete-stack", "--stack-name", stack_name)]


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def _full_path(op: Mapping[str, Any]) -> str:
    query = op.get("query")
    return op["path"] + (f"?{urlencode(query, safe=',.:_')}" if query else "")


def assert_real_plan(plan: list[Mapping[str, Any]]) -> None:
    """Fail on an empty plan and on any step that only describes an action.

    Raises:
        StubOperation: For a missing or unknown ``kind``, an ``echo``, a REST path outside
            ``/api/``, an HTTP verb that does not exist, an ``aws`` call to an unknown service,
            or an ONTAP CLI line that does not start with a known verb.
    """
    if not plan:
        raise StubOperation("the plan has no operations")
    for number, op in enumerate(plan, start=1):
        kind = op.get("kind")
        if kind == "ontap-rest":
            path = op.get("path")
            if op.get("method") not in HTTP_METHODS or not isinstance(path, str) or not re.fullmatch(r"/api/[A-Za-z][^\s]*", path):
                raise StubOperation(f"step {number}: not a REST call under /api/")
        elif kind == "aws-cli":
            argv = op.get("argv")
            if (
                not isinstance(argv, list)
                or len(argv) < 3
                or argv[0] != "aws"
                or argv[1] not in AWS_SERVICES
                or "-" not in argv[2]
            ):
                raise StubOperation(f"step {number}: not an aws service call")
        elif kind == "ssh-cli":
            command = op.get("command")
            if not isinstance(command, str) or command.split(" ", 1)[0] not in ONTAP_CLI_VERBS or " -" not in command:
                raise StubOperation(f"step {number}: not an ONTAP CLI command")
        else:
            raise StubOperation(f"step {number}: operation kind {kind!r} does nothing")


def check_op_is_safe(op: Mapping[str, Any], measurement_id: str | None = None) -> None:
    """Refuse irreversible operations, an unsafe delete, and (when given an id) untagged AWS creates."""
    kind = op.get("kind")
    if kind == "ontap-rest":
        guards.check_request(op["method"], _full_path(op), op.get("body"))
    elif kind == "aws-cli":
        argv = list(op["argv"])
        guards.check_command(shlex.join(argv))
        if argv[1:3] == ["fsx", "delete-volume"]:
            guards.check_fsx_delete_volume(argv)
        if measurement_id and tuple(argv[1:3]) in _AWS_CREATE_NEEDS_TAGS:
            text = " ".join(argv)
            for key, value in measurement_tags(measurement_id).items():
                if f"Key={key},Value={value}" not in text:
                    raise guards.GuardError(f"{argv[1]} {argv[2]} lacks the Measurement_Tag {key}")
            if argv[2] == "create-volume" and "CopyTagsToBackups=true" not in text:
                raise guards.GuardError("create-volume lacks CopyTagsToBackups=true")
        if measurement_id and tuple(argv[1:3]) in _AWS_BACKUP_CREATE_NEEDS_TAGS:
            flag = _AWS_BACKUP_CREATE_NEEDS_TAGS[tuple(argv[1:3])]
            if flag not in argv or json.loads(argv[argv.index(flag) + 1]) != measurement_tags(measurement_id):
                raise guards.GuardError(f"{argv[1]} {argv[2]} lacks the Measurement_Tag in {flag}")
    elif kind == "ssh-cli":
        guards.check_command(op["command"])


def render(op: Mapping[str, Any]) -> str:
    """One line a person can read in the dry-run output."""
    if op["kind"] == "ontap-rest":
        line = f"{op['method']} {_full_path(op)}"
        return line + (f" {json.dumps(op['body'], ensure_ascii=False)}" if op.get("body") else "")
    if op["kind"] == "aws-cli":
        return shlex.join(op["argv"])
    if op["kind"] == "ssh-cli":
        return f"ssh: {op['command']}"
    return json.dumps(op)


def execute(
    op: Mapping[str, Any],
    *,
    aws_runner: Callable[[list[str]], str],
    ontap: Any,
    ssh_runner: Callable[[str], str] | None = None,
    ontap_gate: Any = None,
) -> Any:
    """Run one operation after the safety checks. The caller authorises it with a PlanGate first.
    An operation with ``target == "gate"`` goes to ``ontap_gate`` and is refused when there is none (never to the other cluster)."""
    assert_real_plan([op])
    check_op_is_safe(op)
    if op["kind"] == "ontap-rest":
        if op.get("target") == "gate":
            if ontap_gate is None:
                raise RuntimeError("the operation targets the gate file system but no client for it was given")
            ontap = ontap_gate
        elif op.get("target") is not None:
            raise RuntimeError(f"unknown target {op.get('target')!r}")
        if ontap is None:
            raise RuntimeError("no ONTAP client was given")
        path = op["path"].removeprefix("/api")
        if path == "/private/cli/volume/recovery-queue/purge":
            # The purge job record can be gone before the first poll; the caller confirms through the queue.
            return ontap.request(op["method"], path, op.get("body"), op.get("query"), job_gone_ok=True)
        return ontap.request(op["method"], path, op.get("body"), op.get("query"))
    if op["kind"] == "aws-cli":
        return aws_runner(list(op["argv"]))
    if ssh_runner is None:
        raise RuntimeError("no SSH runner was given")
    return ssh_runner(op["command"])
