"""Target and verb guards of the third pillar's executors (design D-4; Requirement 4.1 to 4.4, 12.4; P3).
The shared guards (``benchmarks.recovery.guards``) refuse irreversible operations and name prefixes. This module is the
third pillar's allow-list on top of them: an executor may send **only** the writes listed here, **only** at a ``p6f_`` /
``p6f-`` target, and nothing that locks or cannot be undone. A write that is not on the list is refused, not passed.
Two layers read the same plan-form operation (``Op.as_plan()``):
* the symbolic form (a dry-run): every name in the operation is checked, a runtime value is a symbol such as
  ``<uuid-of:p6f_audit>`` whose *name* is checked;
* the real form (a run): a UUID or an ARN must belong to a ``created`` Teardown_Manifest entry. A value the manifest does
  not know is refused even if it looks like a measurement object.
Reads are not restricted (GET, ``describe-``, ``get-``, ``list-``, ``lookup-``, ``validate-logs``, an ONTAP CLI ``show``), because
the load gate, the baseline and the existing trail are read.
"""
from __future__ import annotations

import json
import re
import shlex
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from benchmarks.forensics import profile
from benchmarks.recovery import guards

#: SVMs the third pillar may touch. ``fsxsvm03`` is the Measurement_SVM of the second pillar; ``p6f_svm1`` is the third pillar's own.
ALLOWED_SVMS = frozenset({"fsxsvm03", "p6f_svm1"})
OWN_SVM = "p6f_svm1"
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
SYMBOL = re.compile(r"^<(?P<kind>[a-z-]+):(?P<name>[^<>]+)>$")
READ_AWS_VERBS = ("describe-", "get-", "list-", "lookup-", "validate-logs", "head-")
#: Verbs that are never sent by an executor, whatever the target. They are on top of ``guards.IMMUTABILITY_PATTERNS`` and are
#: matched on writes, because a read may legitimately print them (``snaplock compliance-clock show``).
IRREVERSIBLE_EXTRA = (
    r"snaplock", r"snapshot[-_ ]locking", r"compliance[-_ ]clock\s+initialize", r"\bvolume\s+snapshot\s+(?:restore|modify-snaplock)",
    r"\bsnapmirror\b", r"\bsecurity\s+login\s+(?:lock|unlock)", r"--force\b", r"-force\b", r"\bfile-system\b.{0,40}\bdelete\b",
    r"delete-file-system", r"delete-backup", r"\bkms\b", r"put-bucket-policy", r"put-bucket-versioning", r"put-object-acl",
)  # fmt: skip
class FmGuardError(guards.GuardError):
    """An executor operation outside the third pillar's allow-list."""
def _is_read(op: Mapping[str, Any]) -> bool:
    kind = op["kind"]
    if kind == "ontap-rest":
        return str(op["method"]).upper() == "GET"
    if kind == "aws-cli":
        argv = list(op["argv"])
        return len(argv) > 2 and argv[2].startswith(READ_AWS_VERBS)
    if kind == "ssh-cli":
        words, _ = _cli_words(str(op["command"]))
        return bool(words) and words[-1] == "show"
    return False
def is_read(op: Mapping[str, Any]) -> bool:
    """True for an operation that only reads (the executor may repeat it after a transient error)."""
    return _is_read(op)
def _text(op: Mapping[str, Any]) -> str:
    kind = op["kind"]
    if kind == "ontap-rest":
        return f"{op['method']} {op['path']} {json.dumps(op.get('body') or {}, sort_keys=True)}"
    if kind == "aws-cli":
        return shlex.join(op["argv"])
    return str(op.get("command", ""))
def _name_ok(name: str, prefix: str = profile.PREFIX) -> None:
    if not str(name).startswith(prefix):
        raise FmGuardError(f"{name!r} is not a {prefix} object; the third pillar writes only its own objects")
def _ref_ok(ref: str, created_uuids: Iterable[str], *, dry: bool) -> None:
    """A path segment that names an object: an identifier of the manifest (a UUID, or an export policy's numeric id), or a symbol whose name is ``p6f_``."""
    if ref in set(created_uuids):
        return
    m = SYMBOL.match(ref)
    if m:
        name = m.group("name")
        if m.group("kind") in {"uuid-of", "volume-id-of", "svm-uuid-of"}:
            _name_ok(name, profile.PREFIX if m.group("kind") == "uuid-of" else ("" if name in ALLOWED_SVMS else profile.PREFIX))
        return
    if UUID.match(ref):
        raise FmGuardError(f"{ref} is not the identifier of an object this measurement created")
    raise FmGuardError(f"{ref!r} is neither a bound symbol nor an identifier of the manifest")
_VOLUME = re.compile(r"^/api/storage/volumes/(?P<ref>[^/]+)(?:/(?P<rest>.*))?$")
def _check_teardown_rest(method: str, path: str, body: Mapping[str, Any], created_uuids: Sequence[str]) -> bool:
    """The deletes of a teardown: only objects of the manifest, and the recovery-queue purge of a ``p6f_`` volume."""
    if method == "POST" and path == "/api/private/cli/volume/recovery-queue/purge":
        _name_ok(body.get("volume", ""))
        if body.get("vserver") not in ALLOWED_SVMS:
            raise FmGuardError("the purge names fsxsvm03 or p6f_svm1")
        return True
    m = re.fullmatch(r"/api/protocols/nfs/export-policies/(?P<ref>[^/]+)", path)
    if method == "DELETE" and m:
        _ref_ok(m.group("ref"), created_uuids, dry=False)
        return True
    m = re.fullmatch(r"/api/protocols/cifs/local-users/(?P<svm>[^/]+)/(?P<sid>[^/]+)", path)
    if method == "DELETE" and m:  # a local user is named by its SVM (an identifier of the manifest) and its SID
        _ref_ok(m.group("svm"), created_uuids, dry=False)
        if not re.fullmatch(r"S-1-5-21(-\d+){3,4}", m.group("sid")):
            raise FmGuardError(f"{m.group('sid')!r} is not a local user's SID")
        return True
    m = re.fullmatch(r"/api/name-services/unix-users/[^/]+/(?P<name>[^/]+)", path)
    if method == "DELETE" and m:
        _name_ok(m.group("name"))
        return True
    return False
def _check_rest_write(
    op: Mapping[str, Any], created_uuids: Sequence[str], dry: bool, audit_patch: Mapping[str, Any] | None, teardown: bool = False
) -> None:
    method, path, body = str(op["method"]).upper(), str(op["path"]), op.get("body") or {}
    if teardown and _check_teardown_rest(method, path, body, created_uuids):
        return
    if path == "/api/storage/volumes" and method == "POST":
        _name_ok(body.get("name", ""))
        if body.get("svm", {}).get("name") not in ALLOWED_SVMS:
            raise FmGuardError("a volume is created in fsxsvm03 or p6f_svm1 only")
        if (body.get("nas") or {}).get("security_style") == "mixed":
            raise FmGuardError("security style mixed is not used")
        clone = body.get("clone")
        if clone:
            _name_ok(clone.get("parent_volume", {}).get("name", ""))
        return
    m = _VOLUME.match(path)
    if m:
        _ref_ok(m.group("ref"), created_uuids, dry=dry)
        rest = m.group("rest") or ""
        if method == "PATCH" and not rest:
            allowed = {"comment", "nas"}
            if not set(body) <= allowed or ("nas" in body and set(body["nas"]) - {"export_policy"}):
                raise FmGuardError("a volume PATCH changes the comment or the export policy only")
            return
        if method == "DELETE" and not rest:
            return
        sm = re.fullmatch(r"snapshots(?:/(?P<snap>[^/]+))?", rest)
        if sm:
            if method == "POST":
                _name_ok(body.get("name", ""))
                if any(k in body for k in ("snaplock_expiry_time", "expiry_time", "snaplock")):
                    raise FmGuardError("a Snapshot is created without a lock or an expiry")
                return
            if method == "DELETE" and sm.group("snap"):
                snap = sm.group("snap")
                if UUID.match(snap):  # the REST path takes the UUID: only one the runner read from a p6f_ Snapshot of a created volume
                    if snap not in set(created_uuids):
                        raise FmGuardError(f"{snap} is not the UUID of a p6f_ Snapshot this measurement resolved")
                elif not SYMBOL.match(snap):
                    _name_ok(snap)
                return
        raise FmGuardError(f"{method} {path} is not an operation of the third pillar")
    if path == "/api/protocols/nfs/export-policies" and method == "POST":
        _name_ok(body.get("name", ""))
        if body.get("svm", {}).get("name") not in ALLOWED_SVMS:
            raise FmGuardError("an export policy is created in fsxsvm03 or p6f_svm1 only")
        return
    if re.fullmatch(r"/api/protocols/nfs/services/[^/]+", path) and method == "PATCH":
        features = set(body.get("protocol") or {}) if set(body) == {"protocol"} else set()
        if len(features) != 1 or not features <= {"v40_features", "v41_features"} or set(body["protocol"][next(iter(features))]) != {"acl_enabled"}:
            raise FmGuardError("the NFS service is changed for the NFSv4 ACL setting only")
        return
    m = re.fullmatch(r"/api/protocols/nfs/export-policies/(?P<ref>[^/]+)/rules/\d+", path)
    if m and method == "PATCH":
        _ref_ok(m.group("ref"), created_uuids, dry=dry)
        if dict(body) != {"superuser": ["sys"]}:
            raise FmGuardError("an export rule is changed for superuser sys only")
        return
    if path == "/api/name-services/unix-users" and method == "POST":
        _name_ok(body.get("name", ""))
        if body.get("svm", {}).get("name") not in ALLOWED_SVMS or int(body.get("id", 0)) == 0:
            raise FmGuardError("a UNIX user is created in fsxsvm03 or p6f_svm1, never with UID 0")
        return
    if path == "/api/protocols/cifs/local-users" and method == "POST":
        _name_ok(body.get("name", ""))
        if body.get("svm", {}).get("name") != OWN_SVM:
            raise FmGuardError("a CIFS local user is created in p6f_svm1 only")
        return
    if path == "/api/security/accounts" and method == "POST":
        _name_ok(body.get("name", ""))
        return
    if re.fullmatch(r"/api/security/accounts/[^/]+/[^/]+", path) and method == "DELETE":
        _name_ok(path.rsplit("/", 1)[1])
        return
    if path == "/api/protocols/cifs/services" and method == "POST":
        if body.get("svm", {}).get("name") != OWN_SVM:
            raise FmGuardError("a CIFS server is created in p6f_svm1 only")
        return
    if re.fullmatch(r"/api/protocols/cifs/services/[^/]+", path) and method == "DELETE":
        return
    if path == "/api/security/audit" and method == "PATCH":
        if audit_patch is None:
            raise FmGuardError("PATCH /api/security/audit is not approved in this run")
        if audit_patch.get("done"):
            raise FmGuardError("PATCH /api/security/audit is approved once; it has been sent (O-9)")
        if dict(body) != dict(audit_patch.get("current", {})) or not body:
            raise FmGuardError("PATCH /api/security/audit is approved with the current values only")
        return
    if path.startswith("/api/private/cli/") and method in {"POST", "PATCH", "DELETE"}:
        raise FmGuardError("an ONTAP CLI passthrough write is built from an ssh-cli operation, not sent as a raw path")
    raise FmGuardError(f"{method} {path} is not on the third pillar's list of writes")
_CLI_WRITES: dict[str, set[str]] = {
    "vserver audit": {"create", "enable", "disable", "delete", "rotate-log"},
    "vserver security file-directory": {"ntfs create", "ntfs sacl add", "policy create", "policy task add", "apply"},
}
def _cli_words(command: str) -> tuple[list[str], dict[str, str]]:
    tokens = shlex.split(command)
    words: list[str] = []
    i = 0
    while i < len(tokens) and not tokens[i].startswith("-"):
        words.append(tokens[i])
        i += 1
    opts: dict[str, str] = {}
    while i < len(tokens):
        key = tokens[i].lstrip("-")
        if i + 1 < len(tokens) and not tokens[i + 1].startswith("-"):
            opts[key] = tokens[i + 1]
            i += 2
        else:
            opts[key] = ""
            i += 1
    return words, opts
def _check_cli_write(op: Mapping[str, Any]) -> None:
    words, opts = _cli_words(str(op["command"]))
    head = " ".join(words)
    for family, verbs in _CLI_WRITES.items():
        if head.startswith(family) and head[len(family) :].strip() in verbs:
            break
    else:
        raise FmGuardError(f"the ONTAP command {head!r} is not on the third pillar's list of writes")
    if opts.get("vserver") not in ALLOWED_SVMS:
        raise FmGuardError("an ONTAP command targets fsxsvm03 or p6f_svm1 only")
    if head.startswith("vserver audit"):
        if "destination" in opts:
            _name_ok(opts["destination"].lstrip("/"))
        if opts.get("format", "xml") not in {"xml"}:
            raise FmGuardError("the audit format is xml")
        if "rotate-limit" in opts and opts["rotate-limit"] != "0":
            raise FmGuardError("-rotate-limit is 0: rotation must not delete a file that is being preserved (D-17)")
        if "audit-guarantee" in opts:
            raise FmGuardError("-audit-guarantee is read, never changed (D-17)")
        return
    # file-directory: the NTFS security descriptor, policy and path are p6f_ objects, and only in p6f_svm1.
    if opts["vserver"] != OWN_SVM:
        raise FmGuardError("a security descriptor is written in p6f_svm1 only (NTFS volumes)")
    for key in ("ntfs-sd", "policy-name"):
        if key in opts:
            _name_ok(opts[key])
    if "path" in opts:
        _name_ok(opts["path"].lstrip("/"))
def _arn_volume_id(arn: str) -> str:
    return arn.rsplit("/", 1)[-1]
def _check_aws_write(op: Mapping[str, Any], created_uuids: Sequence[str], client_ids: Sequence[str], dry: bool, teardown: bool = False) -> None:
    argv = list(op["argv"])
    service, verb = argv[1], argv[2]
    def opt(name: str) -> str | None:
        return argv[argv.index(name) + 1] if name in argv and argv.index(name) + 1 < len(argv) else None
    if (service, verb) == ("fsx", "create-and-attach-s3-access-point"):
        payload = opt("--cli-input-json") or ""
        if not payload.startswith("file://"):
            raise FmGuardError("the access point is created from a request file (--cli-input-json file://...)")
        body = json.loads(guards.expand_file_inputs(" ".join(argv)).split("\n", 1)[1]) if "\n" in guards.expand_file_inputs(" ".join(argv)) else {}
        _name_ok(body.get("Name", ""), profile.AWS_PREFIX)
        volume_id = (body.get("OntapConfiguration") or {}).get("VolumeId", "")
        if SYMBOL.match(volume_id):
            _name_ok(SYMBOL.match(volume_id).group("name"))  # type: ignore[union-attr]
        elif volume_id not in set(created_uuids):
            raise FmGuardError("an access point is attached to a volume this measurement created")
        return
    if teardown and (service, verb) in {("fsx", "delete-storage-virtual-machine"), ("fsx", "delete-volume")}:
        target = opt("--storage-virtual-machine-id") or opt("--volume-id") or ""
        sym = SYMBOL.match(target)
        if sym:
            _name_ok(sym.group("name"))  # the symbol of a manifest entry; the real identifier is checked when it is bound
        elif target not in set(created_uuids):
            raise FmGuardError("a teardown deletes an object of the manifest only")
        return
    if (service, verb) == ("fsx", "detach-and-delete-s3-access-point"):
        _name_ok(opt("--name") or "", profile.AWS_PREFIX)
        return
    if (service, verb) in {("fsx", "tag-resource"), ("fsx", "untag-resource")}:
        arn = opt("--resource-arn") or ""
        m = SYMBOL.match(arn)
        if arn == "<volume-arn>" and dry:
            return  # the symbol the executor binds to the ARN of a ``p6f_`` volume it looked up by name
        if m:
            _name_ok(m.group("name") if m.group("kind") != "arn-of" else m.group("name"))
        elif _arn_volume_id(arn) not in set(created_uuids):
            raise FmGuardError("tag-resource and untag-resource are for a volume this measurement created")
        return
    if (service, verb) == ("fsx", "create-storage-virtual-machine"):
        if opt("--name") != OWN_SVM:
            raise FmGuardError("the SVM the third pillar adds is p6f_svm1")
        text = " ".join(argv)
        if "Key=Project" not in text or "Key=MeasurementId" not in text:
            raise FmGuardError("create-storage-virtual-machine carries the Measurement_Tag")
        return
    if (service, verb) == ("ssm", "send-command"):
        ids = argv[argv.index("--instance-ids") + 1 : argv.index("--instance-ids") + 2] if "--instance-ids" in argv else []
        if not ids or any(i not in set(client_ids) and not SYMBOL.match(i) for i in ids):
            raise FmGuardError("a command is sent to the Measurement_Client only")
        if ids and SYMBOL.match(ids[0]) and ids[0] != "<id:instance-id>":
            raise FmGuardError("a command is sent to the Measurement_Client only")
        return
    if (service, verb) in {("ec2", "start-instances"), ("ec2", "stop-instances")}:
        ids = argv[argv.index("--instance-ids") + 1 :][:1] if "--instance-ids" in argv else []
        if not ids or (ids[0] != "<id:instance-id>" and ids[0] not in set(client_ids)):
            raise FmGuardError("only the Measurement_Client is started or stopped")
        return
    raise FmGuardError(f"aws {service} {verb} is not on the third pillar's list of writes")
def check_op(
    op: Mapping[str, Any],
    *,
    created_uuids: Sequence[str] = (),
    client_ids: Sequence[str] = (),
    dry: bool = False,
    audit_patch: Mapping[str, Any] | None = None,
    teardown: bool = False,
) -> None:
    """Refuse an executor operation outside the allow-list; a read passes (except a read that names a lock verb is not a read).
    Args:
        op: ``Op.as_plan()`` form (symbolic in a dry-run, with real identifiers in a run).
        created_uuids: Identifiers of the ``created`` Teardown_Manifest entries (volumes, SVM, access points).
        client_ids: The Measurement_Client's instance id.
        teardown: The teardown's own steps (deletes of manifest objects, the purge) are allowed in addition.
        audit_patch: ``{"current": <values read just before>, "done": bool}`` when the one approved
            ``PATCH /api/security/audit`` is allowed in this run, else ``None``.
    Raises:
        FmGuardError: On a write that is off the list, at a non-``p6f_`` target, or that names an irreversible verb.
        GuardError: From the shared guards (immutability, approval-needed operations).
    """
    text = _text(op)
    if _is_read(op):
        guards.check_command(text) if op["kind"] != "ontap-rest" else guards.check_request(op["method"], op["path"], op.get("body"))
        return
    for pattern in IRREVERSIBLE_EXTRA:
        if re.search(pattern, text, re.IGNORECASE):
            raise FmGuardError(f"irreversible or out-of-scope verb refused: {pattern}")
    guards.check_command(guards.expand_file_inputs(text) if op["kind"] == "aws-cli" else text)
    if op["kind"] == "ontap-rest":
        _check_rest_write(op, created_uuids, dry, audit_patch, teardown)
    elif op["kind"] == "ssh-cli":
        _check_cli_write(op)
    elif op["kind"] == "aws-cli":
        _check_aws_write(op, created_uuids, client_ids, dry, teardown)
    else:
        raise FmGuardError(f"operation kind {op['kind']!r} is not executed")
