"""Operation builders of the third pillar (Requirement 4.3, 4.7, 5.3, 10.1; P3, P10; design D-2, D-3, D-17).

The builders return :class:`benchmarks.recovery.ops.Op` lists, so a dry-run and the executor are one piece of
data (待機列 #6): an operation is a real ONTAP REST path under ``/api/``, an ``aws`` call to a known service, or
an ONTAP CLI line that starts with a known verb, and ``ops.assert_real_plan`` refuses anything else.

Evidence tiers of what is built here: the ONTAP CLI lines of ``vserver audit`` follow the reference read on
2026-11-19 (``documented``). The other ONTAP CLI lines (the NTFS security descriptor and SACL steps) and the REST
bodies are written from the NetApp reference and have not run on this file system: ``hypothesis`` until the first
real run in FM1 (待機列 #6: a script that only reached review is not evidence that it works).

Nothing here runs a command. Names are checked against the ``p6f_`` profile (``p5m_`` names are refused), AWS
names against ``p6f-``.
"""

from __future__ import annotations

import json
import shlex
from collections.abc import Mapping, Sequence
from typing import Any

from benchmarks.forensics import profile
from benchmarks.recovery import guards
from benchmarks.recovery.ops import Op

SVM = "fsxsvm03"
DATA_EVENT_LIMIT = 5000  # Requirement 5.3: data events one test may make the trail record
AUDIT_FORMAT = "xml"
AUDIT_ROTATE_SIZE = "100MB"
AUDIT_ROTATE_LIMIT = 0  # keep every file: rotation must not delete what is being preserved (D-17, X17)


def _rest(method: str, path: str, *, query: Mapping[str, str] | None = None, body: Mapping[str, Any] | None = None) -> Op:
    return Op("ontap-rest", method=method, path=path, query=query, body=body)


def _aws(*argv: str) -> Op:
    return Op("aws-cli", argv=("aws", *argv))


# ---------------------------------------------------------------------------
# Data-event budget (P10)
# ---------------------------------------------------------------------------

# Upper bound of the CloudTrail data events one probe operation can cause. A multipart upload is a
# CreateMultipartUpload, three UploadPart and a CompleteMultipartUpload; the other operations are one event each.
PROBE_EVENTS: dict[str, int] = {
    "PutObject": 1, "MultipartUpload": 5, "GetObject": 1, "RangeGetObject": 1, "HeadObject": 1, "ListObjectsV2": 1,
    "DeleteObject": 1, "GetObject404": 1, "DeniedListObjectsV2": 1, "DeniedGetObject": 1,
}  # fmt: skip

# One FM1 plan (Requirement 10.1): the allowed role does everything, the denied role lists and reads once,
# and the objects the plan created are deleted at its end (DeleteObject for the 4 KiB object and the multipart object).
FM1_PROBES: tuple[str, ...] = (
    "PutObject", "MultipartUpload", "GetObject", "RangeGetObject", "HeadObject", "ListObjectsV2", "GetObject404",
    "DeniedListObjectsV2", "DeniedGetObject", "DeleteObject", "DeleteObject",
)  # fmt: skip


def data_event_upper_bound(probes: Sequence[str], repetitions: int = 1, *, extra_per_repetition: int = 0) -> int:
    """Upper bound of the data events a plan makes the trail record: ``repetitions * (sum of probe events + extra)``.

    Raises:
        GuardError: On an unknown probe name or a non-positive repetition count (a plan whose events cannot be
            counted does not run).
    """
    if repetitions < 1:
        raise guards.GuardError("a plan has at least one repetition")
    unknown = [p for p in probes if p not in PROBE_EVENTS]
    if unknown:
        raise guards.GuardError(f"unknown probe operation(s) {sorted(set(unknown))}: their data events cannot be counted")
    return repetitions * (sum(PROBE_EVENTS[p] for p in probes) + extra_per_repetition)


def check_data_event_budget(probes: Sequence[str], repetitions: int = 1, *, limit: int = DATA_EVENT_LIMIT, extra_per_repetition: int = 0) -> int:
    """Refuse a plan whose data events could pass ``limit`` (5,000 by default). Returns the computed bound."""
    bound = data_event_upper_bound(probes, repetitions, extra_per_repetition=extra_per_repetition)
    if bound > limit:
        raise guards.GuardError(f"the plan can record {bound} data events, above the {limit} limit; it is refused")
    return bound


# ---------------------------------------------------------------------------
# ONTAP: volumes, export policy, snapshot, clone
# ---------------------------------------------------------------------------


def create_volume(svm: str, name: str, size_bytes: int, junction_path: str, *, measurement_id: str, security_style: str = "unix", aggregate: str = "aggr1") -> list[Op]:
    """Create a ``p6f_`` volume: Snapshot policy ``none``, autosize off, tiering ``none`` (as the second pillar does).

    ``security_style`` is ``unix`` or ``ntfs``. The aggregate name is an assumption confirmed on the first real run.
    """
    profile.check_name_prefix(name)
    if security_style not in ("unix", "ntfs"):
        raise ValueError(f"unknown security style {security_style!r}")
    body = {
        "name": name,
        "svm": {"name": svm},
        "size": size_bytes,
        "aggregates": [{"name": aggregate}],
        "nas": {"path": junction_path, "security_style": security_style},
        "snapshot_policy": {"name": "none"},
        "autosize": {"mode": "off"},
        "tiering": {"policy": "none"},
        "comment": f"p6f MeasurementId={measurement_id} Teardown=required",
    }
    return [_rest("POST", "/api/storage/volumes", body=body)]


def create_export_policy(svm: str, name: str, client_match: str, *, read_only: bool = True) -> list[Op]:
    """Create an export policy with one rule for ``client_match`` (the Measurement_Client's address, a symbol in the plan)."""
    profile.check_name_prefix(name)
    rule = {
        "clients": [{"match": client_match}],
        "protocols": ["nfs"],
        "ro_rule": ["sys"],
        "rw_rule": ["never" if read_only else "sys"],
        # The client's root stays root (``sys``): the client tool chowns, setuids and sets NFSv4 ACEs as root, and FM5 copies audit files
        # over the read-only rule. With ``none`` root became the anonymous user and every ACE failed (first FM1 run). The rule matches the
        # one Measurement_Client only, and a read-only rule still refuses every write (``rw_rule`` ``never``).
        "superuser": ["sys"],
    }
    return [_rest("POST", "/api/protocols/nfs/export-policies", body={"name": name, "svm": {"name": svm}, "rules": [rule]})]


def export_rule_superuser_sys(policy_ref: str, index: int = 1) -> list[Op]:
    """Set ``superuser`` to ``sys`` on rule ``index`` of a ``p6f_`` read-write export policy made before the rule changed (``policy_ref`` its id or symbol)."""
    return [_rest("PATCH", f"/api/protocols/nfs/export-policies/{policy_ref}/rules/{index}", body={"superuser": ["sys"]})]


AP_UNIX_USER = "p6f_apuser"
AP_UNIX_UID = 61001
AP_UNIX_GID = 65534  # ``pcuser``, a group every SVM has


def create_unix_user(svm: str, name: str = AP_UNIX_USER, uid: int = AP_UNIX_UID, gid: int = AP_UNIX_GID) -> list[Op]:
    """The SVM-local UNIX user a UNIX-identity access point names (approval 0.1 (e)); non-root."""
    profile.check_name_prefix(name)
    if uid == 0:
        raise ValueError("the access point user is not root")
    return [_rest("POST", "/api/name-services/unix-users", body={"svm": {"name": svm}, "name": name, "id": uid, "primary_gid": gid})]


def create_snapshot(volume_ref: str, name: str) -> list[Op]:
    """An unlocked Snapshot (``snaplock_expiry_time`` is never set; Requirement 13.1, 13.8)."""
    profile.check_name_prefix(name)
    return [_rest("POST", f"/api/storage/volumes/{volume_ref}/snapshots", body={"name": name})]


def flexclone_create(svm: str, clone_name: str, parent_name: str, parent_snapshot: str) -> list[Op]:
    """FlexClone from an evidence Snapshot (``clone.is_flexclone: true``; without it ONTAP makes a plain volume).

    No export policy in the create body: ONTAP 9.19.1P4 refused it ("Specifying a value for nas.export_policy.name is not valid for a volume
    FlexClone creation", 2026-11-29). Set the policy with :func:`set_volume_export_policy` right after the clone is read back."""
    profile.check_name_prefix(clone_name)
    profile.check_name_prefix(parent_name)
    body: dict[str, Any] = {
        "name": clone_name,
        "svm": {"name": svm},
        "clone": {"is_flexclone": True, "parent_volume": {"name": parent_name}, "parent_snapshot": {"name": parent_snapshot}},
        "nas": {"path": f"/{clone_name}"},
    }
    return [_rest("POST", "/api/storage/volumes", body=body)]


def delete_snapshot(volume_ref: str, snapshot_ref: str) -> list[Op]:
    """Delete one Snapshot (used to check that a clone parent cannot be deleted; Requirement 13.6)."""
    return [_rest("DELETE", f"/api/storage/volumes/{volume_ref}/snapshots/{snapshot_ref}")]


def delete_volume(volume_ref: str) -> list[Op]:
    """Delete a volume over REST (it then sits in the recovery queue until purged)."""
    return [_rest("DELETE", f"/api/storage/volumes/{volume_ref}")]


def patch_volume_comment(volume_ref: str, comment: str) -> list[Op]:
    """The harmless change of FM3: a volume comment (``GET`` afterwards shows it)."""
    return [_rest("PATCH", f"/api/storage/volumes/{volume_ref}", body={"comment": comment})]


# ---------------------------------------------------------------------------
# ONTAP: audit configuration (vserver audit, documented 2026-11-19), SACL (hypothesis)
# ---------------------------------------------------------------------------


def audit_read(svm_ref: str | None = None) -> list[Op]:
    """Read the audit configuration of one SVM (or all of them): the check before anything is added (X1)."""
    path = "/api/protocols/audit" + (f"/{svm_ref}" if svm_ref else "")
    return [_rest("GET", path, query={"fields": "*"})]


def _cli(*parts: str) -> Op:
    return Op("ssh-cli", command=" ".join(parts))


def audit_create(svm: str, destination: str, *, rotate_size: str = AUDIT_ROTATE_SIZE) -> list[Op]:
    """``vserver audit create`` with XML format, size rotation and every file kept. ``-audit-guarantee`` is not touched (D-17)."""
    profile.check_name_prefix(destination.lstrip("/"))  # the destination is a ``p6f_`` volume's junction path
    return [
        _cli(
            "vserver audit create -vserver", shlex.quote(svm), "-destination", shlex.quote(destination), "-format", AUDIT_FORMAT,
            "-events file-ops", "-rotate-size", rotate_size, "-rotate-limit", str(AUDIT_ROTATE_LIMIT),
        )
    ]


def audit_enable(svm: str) -> list[Op]:
    """Turn the audit configuration on."""
    return [_cli("vserver audit enable -vserver", shlex.quote(svm))]


def audit_disable(svm: str) -> list[Op]:
    """Turn it off. The job can fail with "Final consolidation is in progress"; the caller retries (Requirement 7.2)."""
    return [_cli("vserver audit disable -vserver", shlex.quote(svm))]


def audit_delete(svm: str) -> list[Op]:
    """Delete the configuration (after ``disable``, a rotation and the Export)."""
    return [_cli("vserver audit delete -vserver", shlex.quote(svm))]


def audit_rotate(svm: str) -> list[Op]:
    """Rotate the log so that the staged records are in a file the destination volume holds (X3)."""
    return [_cli("vserver audit rotate-log -vserver", shlex.quote(svm))]


def audit_show_instance(svm: str) -> list[Op]:
    """Read the whole configuration, ``-audit-guarantee`` included, at the start and the end of a measurement (D-17)."""
    return [_cli("vserver audit show -vserver", shlex.quote(svm), "-instance")]


def sacl_apply(svm: str, security_descriptor: str, policy: str, path: str, *, account: str = "Everyone") -> list[Op]:
    """Audit entries for success of everything, on one ``p6f_`` path, through the NTFS security descriptor route.

    ``hypothesis``: the command family is the ONTAP file-directory security set; the exact option spelling is
    confirmed on the first real run. The SACL is applied to ``p6f_`` volumes only (Requirement 4.2).
    """
    profile.check_name_prefix(security_descriptor)
    profile.check_name_prefix(policy)
    profile.check_name_prefix(path.lstrip("/"))
    s = shlex.quote(svm)
    return [
        _cli("vserver security file-directory ntfs create -vserver", s, "-ntfs-sd", security_descriptor),
        _cli(
            "vserver security file-directory ntfs sacl add -vserver", s, "-ntfs-sd", security_descriptor, "-access-type success",
            "-account", shlex.quote(account), "-rights full-control -apply-to this-folder,sub-folders,files",
        ),
        _cli("vserver security file-directory policy create -vserver", s, "-policy-name", policy),
        _cli("vserver security file-directory policy task add -vserver", s, "-policy-name", policy, "-path", shlex.quote(path), "-ntfs-sd", security_descriptor, "-ntfs-mode propagate"),
        _cli("vserver security file-directory apply -vserver", s, "-policy-name", policy),
    ]


def nfs4_audit_ace_command(path: str) -> list[str]:
    """The client-side command that puts an NFSv4 audit entry on a path (Observability, 2026-10-12: ``U:fdSF:EVERYONE@:rwaDdxtT``).

    Run on the Measurement_Client over SSM against a ``p6f_`` mount; it is not an ONTAP operation. Needs NFSv4 ACLs
    enabled on the SVM (an approved SVM-wide change, task 0.1 (c)).
    """
    return ["nfs4_setfacl", "-a", "U:fdSF:EVERYONE@:rwaDdxtT", path]
def nfs4_audit_ace_check(path: str) -> str:
    """A client command that fails (under ``set -e``) unless the audit entry is on ``path``."""
    return f"nfs4_getfacl {path} | grep -q '^U:[a-zA-Z]*S[a-zA-Z]*:EVERYONE@:'"


def set_volume_export_policy(volume_ref: str, policy: str) -> list[Op]:
    """Point a ``p6f_`` volume at a ``p6f_`` export policy (the client may then mount it)."""
    profile.check_name_prefix(policy)
    return [_rest("PATCH", f"/api/storage/volumes/{volume_ref}", body={"nas": {"export_policy": {"name": policy}}})]
NFS_ACL_FEATURES = {"4.0": "v40_features", "4.1": "v41_features"}
def nfs_acl_setting(svm_ref: str, enabled: bool, version: str = "4.0") -> list[Op]:
    """Turn the SVM's NFSv4 ACL support on (approval 0.1 (c)) or put it back; ``svm_ref`` is the SVM's UUID or its symbol.
    NFSv4.0 and NFSv4.1 have separate switches; the mounts here are 4.1, and with the 4.0 switch alone ``nfs4_setfacl`` said
    "Operation to request attribute not supported" (first FM1 run)."""
    return [_rest("PATCH", f"/api/protocols/nfs/services/{svm_ref}", body={"protocol": {NFS_ACL_FEATURES[version]: {"acl_enabled": enabled}}})]
def nfs_acl_read(svm: str) -> list[Op]:
    """The NFSv4 ACL setting before it is changed (its value is what the teardown puts back)."""
    return [_rest("GET", "/api/protocols/nfs/services", query={"svm.name": svm, "fields": "svm.uuid,protocol.v40_features.acl_enabled"})]
def create_svm(name: str, file_system_id: str, measurement_id: str) -> list[Op]:
    """The workgroup SVM of the FM1 (B) configuration (approval 0.1 (b)); NTFS root volume, tagged for the teardown."""
    if name != "p6f_svm1":
        raise guards.GuardError("the SVM the third pillar adds is p6f_svm1")
    tags = [f"Key={k},Value={v}" for k, v in profile.tags(measurement_id).items()]
    return [_aws("fsx", "create-storage-virtual-machine", "--file-system-id", file_system_id, "--name", name, "--root-volume-security-style", "NTFS", "--tags", *tags)]
def cifs_workgroup_server(svm: str, netbios: str, workgroup: str) -> list[Op]:
    """A CIFS server in workgroup mode (no domain controller is needed)."""
    return [_rest("POST", "/api/protocols/cifs/services", body={"svm": {"name": svm}, "name": netbios, "workgroup": workgroup})]
def windows_access_point_body(name: str, volume_id: str, windows_user: str) -> dict[str, Any]:
    """The request of a WINDOWS-identity access point for a workgroup SVM (``hypothesis`` until it runs)."""
    profile.check_aws_name(name)
    profile.check_name_prefix(windows_user)
    return {"Name": name, "Type": "ONTAP", "OntapConfiguration": {"VolumeId": volume_id, "FileSystemIdentity": {"Type": "WINDOWS", "WindowsUser": {"Name": windows_user}}}}
def create_local_user(svm: str, name: str, password_secret: str) -> list[Op]:
    """A CIFS local user (the access point's identity); its password is a symbol in the plan."""
    profile.check_name_prefix(name)
    return [_rest("POST", "/api/protocols/cifs/local-users", body={"svm": {"name": svm}, "name": name, "password": secret_symbol(password_secret)})]
def security_audit_read() -> list[Op]:
    """Management audit settings (read)."""
    return [_rest("GET", "/api/security/audit", query={"fields": "*"})]
def security_audit_patch(values: Mapping[str, Any]) -> list[Op]:
    """The one approved ``PATCH /api/security/audit`` with the current values (2026-11-20 approval; Requirement 8.4)."""
    return [_rest("PATCH", "/api/security/audit", body=dict(values))]
def audit_messages_read(since: str, max_records: int = 5000) -> list[Op]:
    """Management audit log records from ``since`` (ISO UTC) on, unsorted: ``order_by=timestamp desc`` sorts the whole log on
    ONTAP and timed out on the verification file system (FM3, first run)."""
    return [_rest("GET", "/api/security/audit/messages", query={"timestamp": ">=" + since, "max_records": str(max_records)})]
def ems_read(max_records: int = 200) -> list[Op]:
    """EMS events (read)."""
    return [_rest("GET", "/api/support/ems/events", query={"max_records": str(max_records), "order_by": "time desc"})]
# ---------------------------------------------------------------------------
# ONTAP: management accounts (FM3)
# ---------------------------------------------------------------------------

AUDIT_USER_ROLE = "fsxadmin-readonly"  # confirmed against the capability list in task 4.1 before use


def secret_symbol(name: str) -> str:
    """The placeholder a password takes in a plan; the executor swaps it for the secret's value, the plan never holds it."""
    return f"<secret:{name}>"


def create_audit_account(name: str, *, role: str = AUDIT_USER_ROLE, password_secret: str | None = None) -> list[Op]:
    """Create the test management account (REST). The password is a symbol in the plan (``secret_symbol``)."""
    profile.check_name_prefix(name)
    body = {
        "name": name,
        "applications": [{"application": "http", "authentication_methods": ["password"]}],
        "role": {"name": role},
        "password": secret_symbol(password_secret or name),
    }
    return [_rest("POST", "/api/security/accounts", body=body)]


def delete_audit_account(owner_ref: str, name: str) -> list[Op]:
    """Delete the test account (``owner_ref`` is the SVM or cluster UUID the account lives under)."""
    profile.check_name_prefix(name)
    return [_rest("DELETE", f"/api/security/accounts/{owner_ref}/{name}")]


def resolve_secret_symbols(value: Any, secrets: Mapping[str, str]) -> Any:
    """Replace ``<secret:NAME>`` in a plan-form value with the secret just before it is sent. Never logged, never planned."""
    if isinstance(value, str):
        out = value
        for name, secret in secrets.items():
            out = out.replace(secret_symbol(name), secret)
        return out
    if isinstance(value, Mapping):
        return {k: resolve_secret_symbols(v, secrets) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [resolve_secret_symbols(v, secrets) for v in value]
    return value


# ---------------------------------------------------------------------------
# FSx for ONTAP S3 Access Points (AWS API)
# ---------------------------------------------------------------------------


def access_point_request_body(name: str, volume_id: str, unix_user: str) -> dict[str, Any]:
    """The JSON body of ``create-and-attach-s3-access-point`` for a UNIX-identity access point (``hypothesis`` until it runs)."""
    profile.check_aws_name(name)
    profile.check_name_prefix(unix_user)
    return {
        "Name": name,
        "Type": "ONTAP",
        "OntapConfiguration": {"VolumeId": volume_id, "FileSystemIdentity": {"Type": "UNIX", "UnixUser": {"Name": unix_user}}},
    }


def create_access_point(payload_path: str) -> list[Op]:
    """Create and attach an access point from a JSON file (``--cli-input-json``: positional arguments fail, Hub pitfall).

    The guards read the file at plan time and judge its body (Requirement 4.4 (d)), so the file must exist and be
    readable when the plan is built.
    """
    return [_aws("fsx", "create-and-attach-s3-access-point", "--cli-input-json", f"file://{payload_path}")]


def delete_access_point(name: str) -> list[Op]:
    """Detach and delete the access point, before the volume it is attached to is deleted (Requirement 7.3)."""
    profile.check_aws_name(name)
    return [_aws("fsx", "detach-and-delete-s3-access-point", "--name", name)]


def describe_access_points() -> list[Op]:
    """Read the access point attachments (the not-found confirmation of a teardown)."""
    return [_aws("fsx", "describe-s3-access-point-attachments")]


def fsx_tag_resource(resource_arn: str, tags: Mapping[str, str]) -> list[Op]:
    """Tag a ``p6f_`` volume (FM3 control-plane probe)."""
    return [_aws("fsx", "tag-resource", "--resource-arn", resource_arn, "--tags", *[f"Key={k},Value={v}" for k, v in tags.items()])]


def fsx_untag_resource(resource_arn: str, keys: Sequence[str]) -> list[Op]:
    """Remove tags from a ``p6f_`` volume."""
    return [_aws("fsx", "untag-resource", "--resource-arn", resource_arn, "--tag-keys", *keys)]


# ---------------------------------------------------------------------------
# AWS reads: the existing trail and its log bucket
# ---------------------------------------------------------------------------


def trail_reads(trail_arn: str, region: str) -> list[Op]:
    """The reads taken before and after a measurement: the trail's event selectors and status (X4)."""
    common = ["--region", region]
    return [
        _aws("cloudtrail", "get-event-selectors", "--trail-name", trail_arn, *common),
        _aws("cloudtrail", "get-trail-status", "--name", trail_arn, *common),
    ]


def s3_list(bucket: str, prefix: str, region: str) -> list[Op]:
    """List a log bucket's prefix (read)."""
    return [_aws("s3api", "list-objects-v2", "--bucket", bucket, "--prefix", prefix, "--region", region)]


def s3_copy_down(bucket: str, key: str, local_path: str, region: str) -> list[Op]:
    """Download one log object to a local file with ``s3api get-object`` (a read; the bucket is never written)."""
    if not local_path or local_path.startswith("s3://"):
        raise guards.GuardError("the destination of a log copy must be a local path")
    return [_aws("s3api", "get-object", "--bucket", bucket, "--key", key, "--region", region, local_path)]


def lookup_events(resource_name: str, region: str) -> list[Op]:
    """``lookup-events`` by resource name (read; the service allows two calls a second)."""
    return [_aws("cloudtrail", "lookup-events", "--lookup-attributes", f"AttributeKey=ResourceName,AttributeValue={resource_name}", "--region", region)]


def validate_logs(trail_arn: str, start: str, end: str, region: str) -> list[Op]:
    """``validate-logs`` over a window (read; run after the digest files arrive, Requirement 10.7)."""
    return [_aws("cloudtrail", "validate-logs", "--trail-arn", trail_arn, "--start-time", start, "--end-time", end, "--region", region)]


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def check_plan(plan: Sequence[Mapping[str, Any]], measurement_id: str) -> None:
    """Refuse a plan in which any step is irreversible, needs approval, or names a resource outside the profile.

    ``ops.assert_real_plan`` is the caller's; this adds the third pillar's checks: every ``p6f_`` object created by REST
    carries the prefix, and an AWS call that names a resource carries ``p6f-``.
    """
    from benchmarks.recovery import ops as base

    base.assert_real_plan(list(plan))
    for op in plan:
        base.check_op_is_safe(op, None)
        if op["kind"] == "ontap-rest" and op["method"] == "POST" and op["path"] == "/api/storage/volumes":
            profile.check_name_prefix(op["body"]["name"])
        if op["kind"] == "ontap-rest" and op["method"] == "POST" and op["path"] == "/api/protocols/nfs/export-policies":
            profile.check_name_prefix(op["body"]["name"])
        if op["kind"] == "aws-cli" and op["argv"][2] in ("detach-and-delete-s3-access-point",):
            profile.check_aws_name(op["argv"][op["argv"].index("--name") + 1])
    if not measurement_id.startswith("p6-fm"):
        raise guards.GuardError("a plan of the third pillar carries a p6-fm<N>-<date> measurement id")


def dump(plan: Sequence[Op]) -> str:
    """Stable text of a plan for the dry-run record."""
    return json.dumps([op.as_plan() for op in plan], ensure_ascii=False, sort_keys=True, indent=1)
