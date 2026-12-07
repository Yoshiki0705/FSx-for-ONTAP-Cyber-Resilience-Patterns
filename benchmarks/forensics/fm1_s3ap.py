"""FM1: what leaves a trace when data is read or written through an FSx for ONTAP S3 Access Point (tasks 5.1 to 5.6).
Per probe operation and per source (CloudTrail data events of the **existing** trail, read only; the ONTAP audit log of the SVM) the
measurement records whether the operation was recorded, which fields the record carries, and how long CloudTrail took to deliver it.
Two configurations of the ONTAP side, as the round-1 review required (Requirement 10.9): (A) a UNIX-style volume with an NFSv4 audit
ACE on ``fsxsvm03`` (approval 0.1 (a), (c)); (B) an NTFS-style volume with a SACL and a WINDOWS-identity access point in the workgroup SVM
``p6f_svm1`` (approval 0.1 (b), stage ``ntfs``). A UNIX volume with a SACL, or with no audit entry at all, is never measured: it records
nothing and breaks the data path (Hub, ``access-point-authorization-layers``).
Stages: ``prep`` (A), ``probes`` (A: four rounds of the 11 probe operations), ``ntfs`` (B: preparation and four rounds), ``validate``
(``cloudtrail validate-logs`` at least one hour after the last round). The trail is never changed. If the trail does not record the
probe, the fallback trail (D-3) is a separate approval and is not created here.
Tiers: the SACL command spelling, the audit-file read, the access point request and the CloudTrail field presence are ``hypothesis`` until
the first run answers them; a content claim is ``verified`` only with a control and three or more identical rounds (``summarize``).
"""
from __future__ import annotations

import json
import logging
import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from benchmarks.forensics import audit_reader, cloudtrail_reader, correlate, profile
from benchmarks.forensics import ops_forensics as fops
from benchmarks.forensics.runner import GIB_BYTES, ROUND_ALLOWANCE_USD, FmRun, NeedsHuman, WriteStop, estimate_usd
from benchmarks.recovery import m0_capability as m0
from benchmarks.recovery.common import iso_utc, parse_utc, utc_now

logger = logging.getLogger("fm1")
ROUNDS = 4
TRAIL_REGION = "ap-northeast-1"
TRAIL_POLL_SECONDS = 30
TRAIL_WAIT_SECONDS = 30 * 60
MATCH_TOLERANCE_SECONDS = 5.0
VALIDATE_AFTER_SECONDS = 3600
#: Probe operation -> the CloudTrail event names that count as its record. ``hypothesis`` for the List operations (data events of
#: the access point resource may or may not carry them; the first run answers).
EVENT_NAMES: dict[str, frozenset[str]] = {
    "PutObject": frozenset({"PutObject"}),
    "MultipartUpload": frozenset({"CreateMultipartUpload", "UploadPart", "CompleteMultipartUpload"}),
    "GetObject": frozenset({"GetObject"}),
    "RangeGetObject": frozenset({"GetObject"}),
    "HeadObject": frozenset({"HeadObject"}),
    "ListObjectsV2": frozenset({"ListObjectsV2", "ListObjects"}),
    "GetObject404": frozenset({"GetObject"}),
    "DeniedListObjectsV2": frozenset({"ListObjectsV2", "ListObjects"}),
    "DeniedGetObject": frozenset({"GetObject"}),
    "DeleteObject": frozenset({"DeleteObject"}),
}
CONTROL_OPS = ("PutObject", "GetObject")  # a round counts only if these two succeeded and were recorded
@dataclass(frozen=True)
class Config:
    """One ONTAP-side configuration of FM1."""
    key: str  # ``unix`` or ``ntfs``
    svm: str
    audit_volume: str
    data_volume: str
    ap_name: str
    identity: str
    export_policy: str
CONFIG_A = Config("unix", fops.SVM, "p6f_audit", "p6f_ap1", "p6f-ap1", "UNIX", "p6f_fm1_rw")
CONFIG_B = Config("ntfs", "p6f_svm1", "p6f_audit_b", "p6f_ap_ntfs", "p6f-ap-ntfs", "WINDOWS", "p6f_fm1_b_rw")
# ---------------------------------------------------------------------------
# Matching (pure)
# ---------------------------------------------------------------------------
SLUGS = {"PutObject": "put", "MultipartUpload": "multipart", "GetObject": "get", "RangeGetObject": "range-get", "HeadObject": "head", "ListObjectsV2": "list",
         "GetObject404": "get-404", "DeniedListObjectsV2": "denied-list", "DeniedGetObject": "denied-get", "DeleteObject": "delete"}  # fmt: skip
def slug(op: str) -> str:
    """``HeadObject`` -> ``head``; the name inside a run id and a comparison group."""
    return SLUGS[op]
def _dt(text: str) -> datetime:
    return parse_utc(text)
def match_cloudtrail(op: dict[str, Any], events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Events of the trail that are this operation's record: right event name, this key (or prefix), near the call's interval.
    The probes of one round share a key prefix, and a ``GetObject`` and a range ``GetObject`` of one key look alike, so the match is by
    name, key and time together. The tolerance is wider than the 1 s resolution of ``eventTime`` on purpose.
    """
    names, sent, returned = EVENT_NAMES[op["op"]], _dt(op["sent_at"]), _dt(op["returned_at"])
    out = []
    for e in events:
        params = e.get("requestParameters") or {}
        key = params.get("key") or params.get("prefix") or ""
        if e.get("eventName") not in names or not str(key).startswith(op["key"]) or (op["op"].endswith("ListObjectsV2") and key != op["key"]):
            continue
        if abs(correlate.distance_to_interval(cloudtrail_reader.event_time(e), sent, returned)) <= MATCH_TOLERANCE_SECONDS:
            out.append(e)
    return out
def match_round(ops_out: list[dict[str, Any]], events: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Give each probe operation of a round the trail events that are its record, each event to one operation only.
    A ``GetObject`` and a range ``GetObject`` of one key look the same and fall in the same second, so a match by name, key and time alone would give both
    operations the same event. Operations are taken in the order they were sent; each takes the nearest event nobody has taken (a multipart upload takes all of
    its events). Two events in one second that cannot be told apart are therefore attributed by order; that is a limit of the 1 s ``eventTime``.
    """
    claimed: set[int] = set()
    out: dict[str, list[dict[str, Any]]] = {}
    for op in sorted(ops_out, key=lambda o: o["sent_at"]):
        sent, returned = _dt(op["sent_at"]), _dt(op["returned_at"])
        found = []
        for i, e in enumerate(events):
            params = e.get("requestParameters") or {}
            key = str(params.get("key") or params.get("prefix") or "")
            if i in claimed or e.get("eventName") not in EVENT_NAMES[op["op"]] or not key.startswith(op["key"]) or (op["op"].endswith("ListObjectsV2") and key != op["key"]):
                continue
            distance = abs(correlate.distance_to_interval(cloudtrail_reader.event_time(e), sent, returned))
            if distance <= MATCH_TOLERANCE_SECONDS:
                found.append((distance, i))
        found.sort()
        take = found if op["op"] == "MultipartUpload" else found[:1]
        claimed.update(i for _, i in take)
        out[_id(op)] = [events[i] for _, i in take]
    return out
def match_audit(op: dict[str, Any], audit_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """ONTAP audit events whose ``ObjectName`` carries this operation's key and whose time is near the call's interval."""
    sent, returned = _dt(op["sent_at"]), _dt(op["returned_at"])
    out = []
    for e in audit_reader.select_by_path(audit_events, op["key"]):
        t = e.get("time_utc")
        if t is not None and abs(correlate.distance_to_interval(t, sent, returned)) <= MATCH_TOLERANCE_SECONDS:
            out.append(e)
    return out
def control_held(ops_out: list[dict[str, Any]], ct_events: dict[str, list[dict[str, Any]]]) -> bool:
    """The control (PutObject and GetObject by the allowed role): both succeeded and the trail recorded both."""
    by = {o["op"]: o for o in ops_out if o["op"] in CONTROL_OPS}
    return all(name in by and by[name]["error_code"] is None and bool(ct_events.get(_id(by[name]))) for name in CONTROL_OPS)
def _id(op: dict[str, Any]) -> str:
    return f"{op['op']}|{op['key']}|{op['sent_at']}"
def observations(op: dict[str, Any], ct: list[dict[str, Any]], audit: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """The check list of one probe: statements that hold for what was observed (the names are the outcome, ``summarize`` compares them)."""
    checks = [{"name": "cloudtrail_recorded" if ct else "cloudtrail_not_recorded", "ok": True}]
    if audit is not None:
        checks.append({"name": "ontap_audit_recorded" if audit else "ontap_audit_not_recorded", "ok": True})
    checks.append({"name": "call_succeeded" if op["error_code"] is None else "call_refused", "ok": True})
    return checks
def delivery_seconds(file_time: datetime, event: dict[str, Any]) -> float:
    return round(max(0.0, cloudtrail_reader.delivery_delay_seconds(file_time, event)), 3)
# ---------------------------------------------------------------------------
# The measurement
# ---------------------------------------------------------------------------
class FM1(FmRun):
    FM = "FM1"
    CLIENT_HOURS_FACTOR = 1.0
    STAGES = {"prep": "stage_prep", "probes": "stage_probes", "ntfs": "stage_ntfs", "validate": "stage_validate"}
    CLIENT_STAGES = frozenset({"prep", "probes", "ntfs"})
    # -- helpers -----------------------------------------------------------------------------------------------------------------
    def write_ap_payload(self, cfg: Config) -> Path:
        """The access point request file the guards read and judge. In a run it carries the FSx volume id; in a dry-run the symbol."""
        path = self.base / f"{cfg.ap_name}-request.json"
        volume_id = f"<volume-id-of:{cfg.data_volume}>" if self.dry else self.fsx_volume_id(cfg.data_volume)
        body = fops.access_point_request_body(cfg.ap_name, volume_id, "p6f_apuser") if cfg.identity == "UNIX" else fops.windows_access_point_body(cfg.ap_name, volume_id, "p6f_apuser")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(body, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        return path
    def fsx_volume_id(self, name: str) -> str:
        vid = str(self.fsx_volume(name)["VolumeId"])
        self.allow_fsx_volume(name, vid)
        return vid
    def audit_present(self, out: Any, svm: str) -> bool:
        return any((r.get("svm") or {}).get("name") == svm for r in (out or {}).get("records", []))
    def wait_access_point(self, name: str) -> dict[str, Any]:
        """Wait for ``AVAILABLE`` (limit one hour) and return the attachment; ``hypothesis``: the time is not yet measured here."""
        deadline = time.monotonic() + 3600
        while time.monotonic() < deadline:
            found = self.aws_json(["aws", "fsx", "describe-s3-access-point-attachments"]).get("S3AccessPointAttachments", [])
            mine = [a for a in found if a.get("Name") == name]
            if mine and mine[0].get("Lifecycle") == "AVAILABLE":
                return dict(mine[0])
            if mine and mine[0].get("Lifecycle") in {"FAILED", "MISCONFIGURED"}:
                raise RuntimeError(f"access point {name} is {mine[0]['Lifecycle']}: {mine[0].get('LifecycleTransitionReason')}")
            time.sleep(20)
        raise RuntimeError(f"access point {name} did not become AVAILABLE within an hour")
    def audit_block(self, cfg: Config) -> None:
        """The audit configuration of the SVM: create (XML, size rotation, every file kept), read it back, enable (D-17)."""
        if self.held("ontap-vserver-audit", cfg.audit_volume):  # made and enabled by a stopped attempt of this measurement
            return
        entry = None
        if not self.dry:
            entry = self.manifest.plan("ontap-vserver-audit", cfg.audit_volume, vserver=cfg.svm, destination_volume=cfg.audit_volume)
        self.step(f"audit-create-{cfg.key}", fops.audit_create(cfg.svm, f"/{cfg.audit_volume}")[0], route="ssh-cli")
        shown = self.step(f"audit-show-{cfg.key}", fops.audit_show_instance(cfg.svm)[0], route="ssh-cli")
        if not self.dry:
            self.state.setdefault("audit_instance", {})[cfg.key] = str(shown.get("out"))[:2000]
            svm_uuid = self.get("/svm/svms", {"name": cfg.svm, "fields": "uuid"})["records"][0]["uuid"]
            self.manifest.confirm(entry, uuid=str(svm_uuid), readback=lambda: {"name": cfg.audit_volume, "uuid": str(svm_uuid)})
            self.save_state()
        self.step(f"audit-enable-{cfg.key}", fops.audit_enable(cfg.svm)[0], route="ssh-cli")
    def access_point_block(self, cfg: Config) -> None:
        if self.held("s3-access-point", cfg.ap_name):  # attached by a stopped attempt of this measurement
            return
        payload = self.write_ap_payload(cfg)
        entry = None if self.dry else self.manifest.plan("s3-access-point", cfg.ap_name, volume=cfg.data_volume)
        self.step(f"create-access-point-{cfg.key}", fops.create_access_point(str(payload))[0], route="fsx-api")
        if not self.dry:
            att = self.wait_access_point(cfg.ap_name)
            arn = str((att.get("S3AccessPoint") or {}).get("ResourceARN") or att.get("Name"))
            self.manifest.confirm(entry, uuid=arn, readback=lambda: {"name": cfg.ap_name, "uuid": arn})
            self.state.setdefault("access_points", {})[cfg.key] = {"arn": arn, "alias": (att.get("S3AccessPoint") or {}).get("Alias")}
            self.save_state()
        self.step(f"describe-access-points-{cfg.key}", fops.describe_access_points()[0], route="fsx-api")
    # -- stages ------------------------------------------------------------------------------------------------------------------
    def stage_prep(self) -> None:
        """(A) audit configuration, NFSv4 ACL, the UNIX volume with its audit ACE, the UNIX-identity access point."""
        cfg = CONFIG_A
        bid = "fm1:prep"
        if not self.block(bid):
            return
        self.cost_check(estimate_usd(self.FM))
        self.bind_options()
        read = self.step("read-audit-config", fops.audit_read()[0])
        if not self.dry and self.audit_present(self.read_json(read), cfg.svm) and not self.held("ontap-vserver-audit", cfg.audit_volume):
            raise NeedsHuman(f"an audit configuration already exists on {cfg.svm}; it is not changed (approval 0.1 (a)); tell the maintainer")
        self.make_volume(cfg.audit_volume, cfg.svm, 10 * GIB_BYTES)
        self.audit_block(cfg)
        self.make_volume(cfg.data_volume, cfg.svm, GIB_BYTES)
        client = self.need_option("client_address")
        self.create_entry("export-policy", cfg.export_policy, "create-export-policy", fops.create_export_policy(cfg.svm, cfg.export_policy, client, read_only=False)[0],
                          self.policy_lookup(cfg.export_policy, cfg.svm), symbol=m0._s(cfg.export_policy), vserver=cfg.svm)  # noqa: SLF001
        # a policy made before its rule kept root as root says ``none``; the PATCH is the same value for one made after
        self.step("export-rule-superuser", fops.export_rule_superuser_sys(m0._s(cfg.export_policy))[0], route="rest-patch")  # noqa: SLF001
        self.step("attach-export-policy", fops.set_volume_export_policy(m0._s(cfg.data_volume), cfg.export_policy)[0], route="rest-patch")  # noqa: SLF001
        self.nfs_acl_block(cfg)
        self.create_entry("ontap-unix-user", fops.AP_UNIX_USER, "create-ap-unix-user", fops.create_unix_user(cfg.svm)[0], self.unix_user_lookup(fops.AP_UNIX_USER, cfg.svm))
        self.install_client_tool("fm1")
        self.ace_block(cfg)
        self.access_point_block(cfg)
        self.end(bid)
    def ace_block(self, cfg: Config) -> None:
        """The NFSv4 audit ACE on the UNIX volume (configuration A): written from the client, over an NFSv4.1 mount, then unmounted."""
        mnt = "/mnt/p6f/ap1"
        dns = self.nfs_dns(cfg.svm)
        # the volume root goes to the access point's UNIX user, so the allowed role's PutObject is not refused by the mode bits
        cmds = [f"mkdir -p {mnt}", f"mountpoint -q {mnt} || mount -t nfs -o nfsvers=4.1 {dns}:/{cfg.data_volume} {mnt}",
                f"chown {fops.AP_UNIX_UID}:{fops.AP_UNIX_GID} {mnt}",
                "command -v nfs4_setfacl >/dev/null || dnf install -y nfs4-acl-tools >/dev/null 2>&1", " ".join(fops.nfs4_audit_ace_command(mnt)),
                f"nfs4_getfacl {mnt}", fops.nfs4_audit_ace_check(mnt), f"umount {mnt}"]  # fmt: skip
        self.ssm("fm1-ace", cmds)
    def nfs_acl_block(self, cfg: Config) -> None:
        """Enable NFSv4.0 and NFSv4.1 ACLs on the SVM (approval 0.1 (c)); the teardown puts each back."""
        self.nfs_acls(cfg.svm)
    def unix_user_lookup(self, name: str, svm: str) -> Any:
        def look() -> tuple[str, dict[str, Any]]:
            rec = self.get("/name-services/unix-users", {"name": name, "svm.name": svm, "fields": "svm.uuid,name,id"})["records"][0]
            return str(rec["svm"]["uuid"]), {"name": rec["name"], "uuid": rec["svm"]["uuid"]}
        return look
    def local_user_block(self, svm: str, name: str) -> None:
        """The CIFS local user a WINDOWS-identity access point names (approval 0.1 (e)). Its password exists in memory only."""
        if self.held("ontap-local-user", name):
            return
        if not self.dry:
            self.__dict__.setdefault("_secrets", {})[fops.secret_symbol(name)] = secrets.token_urlsafe(18).replace("-", "x").replace("_", "y") + "Qz7!"
        entry = None if self.dry else self.manifest.plan("ontap-local-user", name)
        self.step("create-ap-local-user", fops.create_local_user(svm, name, name)[0], route="rest-patch")
        if not self.dry:
            self.__dict__.setdefault("_secrets", {}).pop(fops.secret_symbol(name), None)
            rec = [r for r in self.get("/protocols/cifs/local-users", {"svm.name": svm, "fields": "svm.uuid,name,sid"})["records"] if str(r["name"]).split("\\")[-1] == name][0]
            svm_uuid = str(rec["svm"]["uuid"])
            self.manifest.confirm(entry, uuid=svm_uuid, readback=lambda: {"name": name, "uuid": svm_uuid})
            self.manifest._append({"event": "entry", "entry_id": entry, "sid": str(rec["sid"])})  # noqa: SLF001 - the teardown deletes a local user by its SID
    def stage_probes(self) -> None:
        """(A) four rounds. The trail's configuration is read before the first and after the last (X4)."""
        self.rounds(CONFIG_A)
    def stage_ntfs(self) -> None:
        """(B) the workgroup SVM, CIFS server, NTFS volume with a SACL, WINDOWS access point, then four rounds (approval 0.1 (b))."""
        cfg = CONFIG_B
        bid = "fm1:ntfs-prep"
        if self.block(bid):
            if not self.dry and not self.option("allow_svm_create"):
                raise NeedsHuman("the (B) configuration adds SVM p6f_svm1: it runs outside the second pillar's M5 period and with --allow-svm-create only")
            self.bind_options()
            self.cost_check(estimate_usd(self.FM))
            self.make_svm()
            self.cifs_block(cfg.svm)
            self.local_user_block(cfg.svm, "p6f_apuser")
            self.make_volume(cfg.audit_volume, cfg.svm, 10 * GIB_BYTES, security_style="ntfs")
            self.audit_block(cfg)
            self.make_volume(cfg.data_volume, cfg.svm, GIB_BYTES, security_style="ntfs")
            self.sacl_block(cfg)
            self.access_point_block(cfg)
            self.end(bid)
        self.rounds(cfg)
    def cifs_block(self, svm: str) -> None:
        """The workgroup CIFS server of p6f_svm1, in the manifest. A stopped attempt before this entry existed made the server, so the
        create is sent as the dry-run lists it and ONTAP's "already exists" refusal is taken as the server being there (read back below)."""
        if self.held("cifs-server", "p6f_cifs1"):
            return
        entry = None if self.dry else self.manifest.plan("cifs-server", "p6f_cifs1", vserver=svm)
        res = self.step("cifs-server", fops.cifs_workgroup_server(svm, "P6FSVM1", "P6FWG")[0], route="rest-patch", expect_refusal=True)
        if self.dry:
            return
        recs = self.get("/protocols/cifs/services", {"svm.name": svm, "fields": "svm.uuid,name"}).get("records", [])
        if not recs:  # the refusal is judged by the read-back, not its wording ("Only one CIFS server is supported per SVM" was seen)
            raise WriteStop(f"write 'cifs-server' failed ({res['outcome']}): {str(res.get('message', ''))[:200]}; it is not repeated")
        rec = recs[0]
        svm_uuid = str(rec["svm"]["uuid"])
        self.manifest.confirm(entry, uuid=svm_uuid, readback=lambda: {"name": "p6f_cifs1", "uuid": svm_uuid})
    def make_svm(self) -> None:
        if self.held("svm", "p6f_svm1"):  # created by a stopped attempt; the FSx id is in the manifest for the teardown
            return
        op = fops.create_svm("p6f_svm1", self.fs_id, self.MID)[0]
        entry = None if self.dry else self.manifest.plan("svm", "p6f_svm1")
        self.step("create-svm", op, route="fsx-api")
        if not self.dry:
            svm_id = self.wait_svm("p6f_svm1")
            self.manifest.confirm(entry, uuid=svm_id, readback=lambda: {"name": "p6f_svm1", "uuid": svm_id})
            self.manifest._append({"event": "entry", "entry_id": entry, "fsx_id": svm_id})  # noqa: SLF001 - the teardown deletes an SVM through the FSx API by this id
    def wait_svm(self, name: str) -> str:
        deadline = time.monotonic() + 3600
        fsx = self.sess.client("fsx")
        while time.monotonic() < deadline:
            svms = fsx.describe_storage_virtual_machines(Filters=[{"Name": "file-system-id", "Values": [self.fs_id]}])["StorageVirtualMachines"]
            mine = [s for s in svms if s["Name"] == name]
            if mine and mine[0]["Lifecycle"] == "CREATED":
                return str(mine[0]["StorageVirtualMachineId"])
            if mine and mine[0]["Lifecycle"] in {"FAILED", "MISCONFIGURED"}:
                raise RuntimeError(f"SVM {name} is {mine[0]['Lifecycle']}")
            time.sleep(30)
        raise RuntimeError(f"SVM {name} did not become CREATED within an hour")
    def sacl_block(self, cfg: Config) -> None:
        """The SACL on the NTFS volume (``hypothesis``: the command spelling has not run on this file system)."""
        entry = None if self.dry else self.manifest.plan("ontap-sacl", cfg.data_volume, vserver=cfg.svm)
        for n, op in enumerate(fops.sacl_apply(cfg.svm, "p6f_sd1", "p6f_policy1", f"/{cfg.data_volume}")):
            # the security descriptor and the policy: a stopped attempt may have made them; a refusal is judged by reading back (outside the plan)
            readback = {0: ("/private/cli/vserver/security/file-directory/ntfs", {"vserver": cfg.svm, "ntfs_sd": "p6f_sd1", "fields": "ntfs_sd"}),
                        1: ("/private/cli/vserver/security/file-directory/ntfs/sacl", {"vserver": cfg.svm, "ntfs_sd": "p6f_sd1", "fields": "account"}),
                        2: ("/private/cli/vserver/security/file-directory/policy", {"vserver": cfg.svm, "policy_name": "p6f_policy1", "fields": "policy_name"})}.get(n)  # fmt: skip
            if readback:
                res = self.step(f"sacl-{n + 1}", op, route="ssh-cli", expect_refusal=True)
                if not self.dry and res["outcome"] != "ok" and not self.get(*readback).get("records"):
                    raise WriteStop(f"write 'sacl-{n + 1}' failed ({res['outcome']}): {str(res.get('message', ''))[:200]}; it is not repeated")
                continue
            self.step(f"sacl-{n + 1}", op, route="ssh-cli")
        if not self.dry:
            self.manifest.confirm(entry, uuid=self.volume_uuid(cfg.data_volume), readback=lambda: {"name": cfg.data_volume, "uuid": self.volume_uuid(cfg.data_volume)})
    # -- rounds ------------------------------------------------------------------------------------------------------------------
    def rounds(self, cfg: Config) -> None:
        for n in range(1, ROUNDS + 1):
            self.round(cfg, n)
    def round(self, cfg: Config, n: int) -> None:
        bid = f"fm1:{cfg.key}:round:{n}"
        if not self.block(bid):
            return
        self.state.setdefault("round_attempt", {}).pop(f"{cfg.key}-r{n:02d}", None)
        self.cost_check(ROUND_ALLOWANCE_USD)
        self.bind_options()
        if n == 1:
            self.trail_state("before")
        self.install_client_tool("fm1")
        load = self.quiet()
        offset = self.client_clock_ms(f"fm1-{cfg.key}-{n}")
        started = utc_now()
        prefix = f"p6f_k{(0 if cfg.key == 'unix' else 5000) + n:04d}"
        params = {"region": TRAIL_REGION, "ap_arn": self.need_option("ap_arn") if cfg.key == "unix" else self.own_ap_arn(cfg),
                  "allowed_role_arn": self.need_option("allowed_role_arn"), "denied_role_arn": self.need_option("denied_role_arn"), "prefix": prefix}  # fmt: skip
        _, out = self.client_action(f"fm1-{cfg.key}-r{n}-probes", "s3-probes", params)
        self.step(f"fm1-{cfg.key}-r{n}-rotate", fops.audit_rotate(cfg.svm)[0], route="ssh-cli")
        if n == ROUNDS:
            self.trail_state("after")
        if self.dry:
            return
        self.rotate_marks(started)
        rotated_at = utc_now()
        probe_ops = out["ops"]
        ct, file_times = self.collect_trail(prefix, started, expected=len(probe_ops))
        audit = self.collect_audit(cfg, f"{cfg.key}-r{n}")
        ct_by_op = match_round(probe_ops, ct)
        control = control_held(probe_ops, ct_by_op)
        pct = self.audit_usage_ok(cfg.audit_volume)
        env = self.environment(load, {"client_chrony": offset or 0.0}, audit={"format": "xml", "destination_volume_gib": 10, "rotate_size_mb": 100, "rotate_limit": 0,
                                                                         "audit_guarantee": "audit_guarantee" in str(self.state.get("audit_instance", {}).get(cfg.key, "")).lower()},
                               cloudtrail={"trail_kind": "existing", "selector": "AWS::S3::AccessPoint", "log_file_validation": True})  # fmt: skip
        seen: dict[str, int] = {}
        for o in probe_ops:
            ct_ev, au_ev = ct_by_op[_id(o)], (match_audit(o, audit) if audit is not None else None)
            self.write_probe_record(cfg, n, o, ct_ev, au_ev, control, started, rotated_at, file_times, env, pct, seen, offset)
        self.end(bid)
    def attempt_suffix(self, cfg: Config, n: int) -> str:
        """``""`` for the first attempt of a round, ``-a2`` and up when a stopped attempt already wrote records for it. Records are never
        overwritten, and the stopped attempt's records stay as what happened (the first NTFS round 1 was refused by the roles' IAM scope)."""
        key = f"{cfg.key}-r{n:02d}"
        done = self.state.setdefault("round_attempt", {})
        if key not in done:
            k = 1
            while any(self.raw.glob(f"{self.MID}-ap-probe-*-{key}{'' if k == 1 else f'-a{k}'}.json")):
                k += 1
            done[key] = k
        return "" if done[key] == 1 else f"-a{done[key]}"
    def own_ap_arn(self, cfg: Config) -> str:
        """The ARN of an access point this measurement attached, as the symbol ``<ap-arn-KEY>`` (bound to the real ARN in a run) so that
        the dry-run plan and the run send the same probe parameters (the first NTFS round stopped on the plan gate)."""
        symbol = f"<ap-arn-{cfg.key}>"
        if self.dry:
            return symbol
        arn = str(self.state.get("access_points", {}).get(cfg.key, {}).get("arn") or "")
        if not arn.startswith("arn:"):
            raise NeedsHuman(f"the {cfg.key} access point has no ARN in the state; its prep block did not finish")
        self.bind(symbol, arn)
        return arn
    def write_probe_record(self, cfg: Config, n: int, o: dict[str, Any], ct: list[dict[str, Any]], au: list[dict[str, Any]] | None, control: bool, started: datetime,
                           rotated_at: datetime, file_times: dict[str, datetime], env: dict[str, Any], pct: float, seen: dict[str, int], offset: float | None) -> None:  # fmt: skip
        name = slug(o["op"])
        seen[name] = seen.get(name, 0) + 1
        tail = f"ap-probe-{name}{'' if seen[name] == 1 else f'-{seen[name]}'}-{cfg.key}-r{n:02d}{self.attempt_suffix(cfg, n)}"
        sent, returned = _dt(o["sent_at"]), _dt(o["returned_at"])
        timings: dict[str, Any] = {"probe_sent_at": o["sent_at"], "probe_returned_at": o["returned_at"], "timings_error_ms": 1000.0 + abs(offset or 0.0)}
        diffs: dict[str, float] = {}
        if ct:
            e = ct[0]
            et = cloudtrail_reader.event_time(e)
            timings["cloudtrail_event_time_at"] = iso_utc(et)
            diffs["cloudtrail_event_time_outside_interval_ms"] = round(1000 * correlate.distance_to_interval(et, sent, returned), 1)
            ft = file_times.get(e.get("_file", ""))
            if ft is not None:
                timings["cloudtrail_logfile_available_at"] = iso_utc(ft)
                timings["cloudtrail_delivery_seconds"] = delivery_seconds(ft, e)
        digits = 0
        if au:
            timings["ontap_audit_event_time_at"] = iso_utc(au[0]["time_utc"])
            digits = int(au[0].get("time_digits", 0))
            diffs["ontap_audit_time_outside_interval_ms"] = round(1000 * correlate.distance_to_interval(au[0]["time_utc"], sent, returned), 1)
        config = {"operation": o["op"], "principal": "denied" if o["op"].startswith("Denied") else "allowed", "probe_id": o["key"], "repetition": n, "of": ROUNDS,
                  "configuration": cfg.key, "audit_destination_used_pct": pct, "ct_events_matched": len(ct), "audit_events_matched": None if au is None else len(au),
                  "fields_observed": {"cloudtrail": sorted({f for e in ct for f in cloudtrail_reader.fields_observed(e)}), "ontap_audit": audit_reader.observed_fields(au or [])},
                  "time_differences_ms": diffs, "source_time_notation": {"cloudtrail": {"resolution_seconds": 1}, "ontap_audit": {"fraction_digits": digits}}}  # fmt: skip
        checks = [{"name": "control_ok", "ok": control}, *observations(o, ct, au)]
        caveats = ["CloudTrail events are those of the existing trail (read only); the trail's selectors are read before the first and after the last round"]
        if au is None:
            caveats.append("the ONTAP audit file could not be read in this round; ontap_audit_* is unknown, not 'not recorded' (the REST file read is a hypothesis)")
        self.record(variant="ap-probe", run_id_tail=tail, started=started, route="s3-access-point", config=config, timings=timings, checks=checks,
                    group=profile.make_group("FM1", "ap-probe", name, cfg.key, "s3-access-point"), env=env, control=control,
                    error=None if control else {"code": "control-failed", "source": "script", "message": "the PutObject/GetObject control was not recorded in the trail"},
                    caveats=caveats, resources=[{"kind": "ontap-volume", "ref": cfg.data_volume}, {"kind": "s3-access-point", "ref": cfg.ap_name}])  # fmt: skip
    # -- reading the sources ------------------------------------------------------------------------------------------------------
    def trail_state(self, when: str) -> None:
        """``get-event-selectors`` and ``get-trail-status`` of the existing trail, before and after (a change is X4)."""
        arn = self.need_option("trail_arn")
        got = {}
        for i, op in enumerate(fops.trail_reads(arn, TRAIL_REGION)):
            got[op.argv[2]] = self.read_json(self.step(f"trail-{when}-{i}", op, route="cloudtrail-read"))
        sel = json.dumps(got.get("get-event-selectors", {}), sort_keys=True)
        self.state.setdefault("trail", {})[when] = {"selectors": sel, "logging": (got.get("get-trail-status") or {}).get("IsLogging")}
        before = self.state["trail"].get("before")
        if when == "after" and before and before["selectors"] != sel:
            self.state["trail"]["changed"] = True
        self.save_state()
    def collect_trail(self, prefix: str, since: datetime, expected: int) -> tuple[list[dict[str, Any]], dict[str, datetime]]:
        """Poll the trail's log bucket every 30 s, up to 30 minutes, until every probe operation has a matching event (read only)."""
        s3, bucket, base = self.sess.client("s3"), self.need_option("log_bucket"), self.need_option("log_prefix")
        account = self.state.setdefault("account_id", self.sess.client("sts").get_caller_identity()["Account"])
        events: list[dict[str, Any]] = []
        file_times: dict[str, datetime] = {}
        seen: set[str] = set()
        deadline = time.monotonic() + TRAIL_WAIT_SECONDS
        self.activity = f"waiting for CloudTrail files for {prefix} (limit {TRAIL_WAIT_SECONDS} s)"
        while True:
            for day in {since, utc_now()}:
                for item in cloudtrail_reader.list_log_keys(s3, bucket, cloudtrail_reader.day_prefix(base, account, TRAIL_REGION, day)):
                    if item["key"] in seen or item["last_modified"] < since - timedelta(minutes=2):
                        continue
                    seen.add(item["key"])
                    for e in cloudtrail_reader.select_probe_events(cloudtrail_reader.fetch_records(s3, bucket, item["key"]), prefix):
                        events.append({**e, "_file": item["key"]})
                        file_times[item["key"]] = item["last_modified"]
            if len(events) >= expected or time.monotonic() > deadline:
                return events, file_times
            time.sleep(TRAIL_POLL_SECONDS)
    def collect_audit(self, cfg: Config, tag: str) -> list[dict[str, Any]] | None:
        return self.audit_events(cfg.audit_volume, tag)
    # -- validate-logs -------------------------------------------------------------------------------------------------------------
    def stage_validate(self) -> None:
        """``cloudtrail validate-logs`` over the measurement window, at least an hour after the last round; a result taken earlier is not 'no tampering'."""
        bid = "fm1:validate"
        if not self.block(bid):
            return
        self.bind_options()
        if not self.dry:
            last = self.state.get("last_round_at")
            if not last:
                raise NeedsHuman("validate-logs needs the time of the last round, and no round is recorded")
            left = VALIDATE_AFTER_SECONDS - (utc_now() - parse_utc(last)).total_seconds()
            if left > 0:  # the digest files arrive late; wait out the hour here instead of stopping, so an unattended sequence goes on
                self.activity = f"waiting {left:.0f} s for the CloudTrail digest files before validate-logs"
                logger.info(self.activity)
                time.sleep(left)
            self.bind("<start>", self.state["first_round_at"])
            self.bind("<end>", iso_utc(utc_now()))
        res = self.step("validate-logs", fops.validate_logs(self.need_option("trail_arn"), "<start>", "<end>", TRAIL_REGION)[0], route="cloudtrail-read", expect_refusal=True)
        if not self.dry:
            text = str(res.get("out") or res.get("message") or "")
            counts = {k: int(m.group(1)) for k, m in ((k, re.search(rf"(\d+)\s+(?:digest files? )?{pat}", text, re.I)) for k, pat in (("valid", "valid"), ("invalid", "invalid"), ("missing", "(?:not found|missing)"))) if m}
            self.state["validate_logs"] = {"outcome": res["outcome"], "counts": counts, "text": text[:800]}
            self.save_state()
        self.end(bid)
    def rotate_marks(self, started: datetime) -> None:
        self.state.setdefault("first_round_at", iso_utc(started))
        self.state["last_round_at"] = iso_utc(utc_now())
        self.save_state()
