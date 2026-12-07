"""Resource kinds the third pillar adds to the shared teardown (Requirement 7.1 to 7.3, 7.7; P9; task 2.8).

Importing this module registers the step builders with ``benchmarks.recovery.teardown``. The kinds, and what an
entry carries (everything else is the shared manifest's: ``name``, ``uuid``, ``state``):

* ``s3-access-point``: ``name`` (``p6f-...``), ``volume`` (the volume it is attached to). Deleted before that volume.
* ``ontap-vserver-audit``: ``name`` is the destination volume's name (``p6f_audit``), ``uuid`` the SVM's UUID,
  ``vserver``, ``destination_volume``. Rotated, disabled, exported, deleted (the shared ``run_teardown`` runs this
  sequence itself because the Export sits between the rotation and the delete).
* ``ontap-sacl``: ``name`` is the volume the entries sit on. Nothing to delete: the audit entries live on that volume's files and go
  with it, so the kind exists to be listed and confirmed, and its ``done`` follows the volume.
* ``ontap-security-login`` and ``ontap-local-user``: ``name`` (``p6f_...``), ``uuid`` the owner's (SVM or cluster) UUID.
* ``ontap-unix-user``: ``name`` (``p6f_...``), ``uuid`` the SVM's UUID. The access point's UNIX identity.
* ``cifs-server``: ``name`` (``p6f_...``), ``uuid`` the SVM's UUID. ``svm`` (the shared kind, which is this
  spec's ``fsx-svm`` for ``p6f_svm1``) is removed through the FSx API after it.
* ``s3-bucket``: ``name`` (``p6f-...``), ``delete_payload`` (a JSON file listing the objects to delete, written by the caller).
* ``cloudtrail-trail``: ``name`` (``p6f-...``). Only if the fallback trail was created (decision D-3).
* ``nfs-v4-acl-setting``: ``name`` (``nfsv4-acl@<svm>``), ``uuid`` the SVM's UUID, ``previous_acl_enabled``. Put back to
  what it was before the measurement. ``version`` is ``4.0`` (absent in entries made before 4.1 was added) or ``4.1``; each has its own switch.

The ONTAP REST shapes for the last four are ``hypothesis`` until they run (待機列 #6).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from benchmarks.forensics import ops_forensics as fops
from benchmarks.recovery import teardown
from benchmarks.recovery.ops import Op


def _aws(*argv: str) -> Op:
    return Op("aws-cli", argv=("aws", *argv))


def _rest(method: str, path: str, body: Mapping[str, Any] | None = None) -> Op:
    return Op("ontap-rest", method=method, path=path, body=body)


def _access_point(entry: Mapping[str, Any], ref: str) -> list[tuple[str, list[Op]]]:  # noqa: ARG001
    return [("s3-access-point-delete", fops.delete_access_point(entry["name"]))]


def _audit(entry: Mapping[str, Any], ref: str) -> list[tuple[str, list[Op]]]:  # noqa: ARG001
    svm = entry["vserver"]
    # rotate while auditing is still enabled: ONTAP refuses a rotation after the disable ("Auditing is not enabled", first FM1 teardown)
    return [("", fops.audit_rotate(svm)), ("audit-disable", fops.audit_disable(svm)), ("audit-delete", fops.audit_delete(svm))]


def _sacl(entry: Mapping[str, Any], ref: str) -> list[tuple[str, list[Op]]]:  # noqa: ARG001
    return []


def _login(entry: Mapping[str, Any], ref: str) -> list[tuple[str, list[Op]]]:
    return [("security-login-delete", [_rest("DELETE", f"/api/security/accounts/{ref}/{entry['name']}")])]


def _local_user(entry: Mapping[str, Any], ref: str) -> list[tuple[str, list[Op]]]:
    return [("local-user-delete", [_rest("DELETE", f"/api/protocols/cifs/local-users/{ref}/{entry['sid']}")])]


def _unix_user(entry: Mapping[str, Any], ref: str) -> list[tuple[str, list[Op]]]:
    return [("unix-user-delete", [_rest("DELETE", f"/api/name-services/unix-users/{ref}/{entry['name']}")])]
def _cifs(entry: Mapping[str, Any], ref: str) -> list[tuple[str, list[Op]]]:  # noqa: ARG001
    return [("cifs-server-delete", [_rest("DELETE", f"/api/protocols/cifs/services/{ref}")])]


def _bucket(entry: Mapping[str, Any], ref: str) -> list[tuple[str, list[Op]]]:  # noqa: ARG001
    name = entry["name"]
    return [
        ("", [_aws("s3api", "delete-objects", "--bucket", name, "--delete", f"file://{entry['delete_payload']}")]),
        ("s3-bucket-delete", [_aws("s3api", "delete-bucket", "--bucket", name)]),
    ]


def _trail(entry: Mapping[str, Any], ref: str) -> list[tuple[str, list[Op]]]:  # noqa: ARG001
    name = entry["name"]
    return [("", [_aws("cloudtrail", "stop-logging", "--name", name)]), ("trail-delete", [_aws("cloudtrail", "delete-trail", "--name", name)])]


def _nfs_v4_acl(entry: Mapping[str, Any], ref: str) -> list[tuple[str, list[Op]]]:
    enabled = bool(entry.get("previous_acl_enabled", False))
    body = {"protocol": {fops.NFS_ACL_FEATURES[str(entry.get("version", "4.0"))]: {"acl_enabled": enabled}}}
    return [("nfs-v4-acl-restore", [_rest("PATCH", f"/api/protocols/nfs/services/{ref}", body)])]


for _kind, _builder in {
    "s3-access-point": _access_point,
    "ontap-vserver-audit": _audit,
    "ontap-sacl": _sacl,
    "ontap-security-login": _login,
    "ontap-local-user": _local_user,
    "ontap-unix-user": _unix_user,
    "cifs-server": _cifs,
    "s3-bucket": _bucket,
    "cloudtrail-trail": _trail,
    "nfs-v4-acl-setting": _nfs_v4_acl,
}.items():
    teardown.register_step_builder(_kind, _builder)
