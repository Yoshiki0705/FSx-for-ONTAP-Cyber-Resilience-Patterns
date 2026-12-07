"""FM2: file access audit over NFS (NFSv3 and NFSv4.1; SMB is cited from the Hub's measurement, not measured here) (tasks 6.1 to 6.5).
One unique file name per operation (create, write, read, rename, chmod, chown, stat, delete, and a read by a UID without permission), then
``rotate-log`` and the audit files are read: what the ONTAP audit recorded, whether the record carries a UID and the client's address,
how long after the rotation the file is readable, and what the staging looked like before the rotation. Each protocol version runs four
times. NFS auditing needs NFSv4 ACLs on the SVM (approval 0.1 (c)); without them the measurement is not made and the result stays a quotation.
The audit configuration of ``fsxsvm03`` is the one FM1 made if it is still there; otherwise this measurement makes its own.
Tiers: which data names carry the UID and the address is ``hypothesis`` until the first run lists the names; the REST file read of the audit
files is the same hypothesis as in FM1.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime
from typing import Any

from benchmarks.forensics import audit_reader, correlate, profile
from benchmarks.forensics import ops_forensics as fops
from benchmarks.forensics.fm1_s3ap import MATCH_TOLERANCE_SECONDS
from benchmarks.forensics.runner import GIB_BYTES, ROUND_ALLOWANCE_USD, FmRun, NeedsHuman, estimate_usd
from benchmarks.recovery import m0_capability as m0
from benchmarks.recovery.common import iso_utc, parse_utc, utc_now

logger = logging.getLogger("fm2")
ROUNDS = 4
SVM = fops.SVM
AUDIT_VOLUME, DATA_VOLUME, POLICY = "p6f_audit", "p6f_nfs1", "p6f_nfs_rw"
READABLE_POLL_SECONDS = 5
READABLE_LIMIT_SECONDS = 300
VERSIONS = {"v3": "3", "v41": "4.1"}
EXPECTED_FAIL = {"denied-read"}
def has_uid(event: dict[str, Any]) -> bool:
    """The subject's UNIX UID: the ``Uid`` attribute of ``SubjectUnix`` (the first run's logs; the element's text is empty)."""
    return audit_reader.unix_uid(event) is not None
def has_address(event: dict[str, Any], client_address: str) -> bool:
    return any(client_address and client_address in str(v) for v in (event.get("data") or {}).values())
def match(op: dict[str, Any], events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Audit events whose object name carries this operation's file name and whose time is near the call's interval."""
    sent, returned = parse_utc(op["sent_at"]), parse_utc(op["returned_at"])
    return [e for e in audit_reader.select_by_path(events, op["key"])
            if e.get("time_utc") is not None and abs(correlate.distance_to_interval(e["time_utc"], sent, returned)) <= MATCH_TOLERANCE_SECONDS]  # fmt: skip
def failure_recorded(events: list[dict[str, Any]]) -> bool:
    """A refused access appears as an event whose ``Result`` says failure (``hypothesis``: the word the log uses is read from the first run)."""
    return any(("fail" in str(e.get("Result", "")).lower() or "failure" in str(e.get("Keywords", "")).lower()) for e in events)
class FM2(FmRun):
    FM = "FM2"
    STAGES = {"prep": "stage_prep", "ops": "stage_ops"}
    CLIENT_STAGES = frozenset({"prep", "ops"})
    def stage_prep(self) -> None:
        self.nfs_prep("fm2:prep", DATA_VOLUME, POLICY)
    def nfs_prep(self, bid: str, data_volume: str, policy: str, *, allow_reuse: bool = True, size_bytes: int = GIB_BYTES) -> None:
        """The NFS audit set-up (also used by FM4): the audit configuration (FM1's if it is still there), a ``p6f_`` volume, its export policy and the NFSv4 audit ACE."""
        if not self.block(bid):
            return
        self.cost_check(estimate_usd(self.FM))
        self.bind_options()
        read = self.step("read-audit-config", fops.audit_read()[0])
        existing = [r for r in self.read_json(read).get("records", []) if (r.get("svm") or {}).get("name") == SVM] if not self.dry else []
        if existing and not allow_reuse:
            raise NeedsHuman(f"an audit configuration already exists on {SVM} (FM1 or FM2 left it): this measurement makes its own; tear that one down first (one per SVM)")
        if existing and ((existing[0].get("log") or {}).get("path") or "") != f"/{AUDIT_VOLUME}":
            raise NeedsHuman(f"an audit configuration that is not FM1's already exists on {SVM}; it is not changed (approval 0.1 (a))")
        reuse = bool(existing)
        self.state["audit_reused"] = reuse
        if not reuse:
            self.make_volume(AUDIT_VOLUME, SVM, 10 * GIB_BYTES)
            entry = None if self.dry else self.manifest.plan("ontap-vserver-audit", AUDIT_VOLUME, vserver=SVM, destination_volume=AUDIT_VOLUME)
            self.step("audit-create", fops.audit_create(SVM, f"/{AUDIT_VOLUME}")[0], route="ssh-cli")
            shown = self.step("audit-show", fops.audit_show_instance(SVM)[0], route="ssh-cli")
            if not self.dry:
                self.state["audit_instance"] = str(shown.get("out"))[:2000]
                svm_uuid = str(self.get("/svm/svms", {"name": SVM, "fields": "uuid"})["records"][0]["uuid"])
                self.manifest.confirm(entry, uuid=svm_uuid, readback=lambda: {"name": AUDIT_VOLUME, "uuid": svm_uuid})
            self.step("audit-enable", fops.audit_enable(SVM)[0], route="ssh-cli")
        self.make_volume(data_volume, SVM, size_bytes)
        client = self.need_option("client_address")
        self.create_entry("export-policy", policy, "create-export-policy", fops.create_export_policy(SVM, policy, client, read_only=False)[0], self.policy_lookup(policy), symbol=m0._s(policy), vserver=SVM)  # noqa: SLF001
        self.step("attach-export-policy", fops.set_volume_export_policy(m0._s(data_volume), policy)[0], route="rest-patch")  # noqa: SLF001
        self.install_client_tool(self.FM.lower())
        dns = self.nfs_dns(SVM)
        mnt = f"/mnt/p6f/{data_volume}"
        self.nfs_acls(SVM)  # the FM1 teardown has put the switches back by now
        self.ssm(f"{self.FM.lower()}-ace", [f"mkdir -p {mnt}", f"mountpoint -q {mnt} || mount -t nfs -o nfsvers=4.1 {dns}:/{data_volume} {mnt}",
                             "command -v nfs4_setfacl >/dev/null || dnf install -y nfs4-acl-tools >/dev/null 2>&1", " ".join(fops.nfs4_audit_ace_command(mnt)), f"nfs4_getfacl {mnt}",
                             fops.nfs4_audit_ace_check(mnt), f"umount {mnt}"])  # fmt: skip
        self.end(bid)
    def stage_ops(self) -> None:
        for version in VERSIONS:
            for n in range(1, ROUNDS + 1):
                self.round(version, n)
    def round(self, version: str, n: int) -> None:
        bid = f"fm2:{version}:round:{n}"
        if not self.block(bid):
            return
        self.cost_check(ROUND_ALLOWANCE_USD)
        self.bind_options()
        load = self.quiet()
        offset = self.client_clock_ms(f"fm2-{version}-{n}")
        started = utc_now()
        mnt = f"/mnt/p6f/{DATA_VOLUME}"
        dns = self.nfs_dns(SVM)
        self.ssm(f"fm2-{version}-{n}-mount", [f"mkdir -p {mnt}", f"mountpoint -q {mnt} && umount {mnt}; mount -t nfs -o nfsvers={VERSIONS[version]} {dns}:/{DATA_VOLUME} {mnt}"])
        prefix = f"p6f_n{'3' if version == 'v3' else '4'}{n:02d}"
        _, out = self.client_action(f"fm2-{version}-{n}-ops", "nfs-ops", {"mount": mnt, "prefix": prefix, "uid": 1000, "gid": 1000, "denied_uid": 65534})
        before = None if self.dry else self.audit_events(AUDIT_VOLUME, f"{version}-r{n}-staging")
        self.step(f"fm2-{version}-{n}-rotate", fops.audit_rotate(SVM)[0], route="ssh-cli")
        self.ssm(f"fm2-{version}-{n}-umount", [f"umount {mnt}"])
        if self.dry:
            return
        rotated = utc_now()
        events, readable_s = self.wait_readable(f"{version}-r{n}", len(before or []))
        control = bool(events) and any(e for o in out["ops"] if o["op"] == "create" for e in match(o, events))
        env = self.environment(load, {"client_chrony": offset or 0.0}, audit={"format": "xml", "destination_volume_gib": 10, "rotate_size_mb": 100, "rotate_limit": 0, "audit_guarantee": "audit_guarantee" in str(self.state.get("audit_instance", "")).lower()})  # fmt: skip
        address = self.need_option("client_address")  # run.json's option; the state has none, and an empty address matched nothing
        pct = self.audit_usage_ok(AUDIT_VOLUME)
        seen: dict[str, int] = {}
        for o in out["ops"]:
            self.write_op_record(version, n, o, events, control, started, rotated, readable_s, env, address, pct, seen, offset, before)
        self.end(bid)
    def wait_readable(self, tag: str, before_count: int) -> tuple[list[dict[str, Any]] | None, float | None]:
        """Seconds from the rotation until a new audit file is readable (limit 5 minutes), and the events then."""
        t0 = time.monotonic()
        while time.monotonic() - t0 < READABLE_LIMIT_SECONDS:
            events = self.audit_events(AUDIT_VOLUME, tag)
            if events is not None and len(events) > before_count:
                return events, round(time.monotonic() - t0, 2)
            time.sleep(READABLE_POLL_SECONDS)
        return self.audit_events(AUDIT_VOLUME, f"{tag}-late"), None
    def write_op_record(self, version: str, n: int, o: dict[str, Any], events: list[dict[str, Any]] | None, control: bool, started: datetime, rotated: datetime,
                        readable_s: float | None, env: dict[str, Any], address: str, pct: float, seen: dict[str, int], offset: float | None, before: list[dict[str, Any]] | None) -> None:  # fmt: skip
        name = o["op"]
        seen[name] = seen.get(name, 0) + 1
        hits = [] if events is None else match(o, events)
        checks: list[dict[str, Any]] = [{"name": "control_ok", "ok": control}]
        if events is not None:
            checks.append({"name": "audit_recorded" if hits else "audit_not_recorded", "ok": True})
            if hits:
                checks.append({"name": "uid_present" if any(has_uid(e) for e in hits) else "uid_absent", "ok": True})
                checks.append({"name": "client_address_present" if any(has_address(e, address) for e in hits) else "client_address_absent", "ok": True})
            if name == "denied-read":
                checks.append({"name": "failure_recorded" if failure_recorded(hits) else "failure_not_recorded", "ok": True})
        sent, returned = parse_utc(o["sent_at"]), parse_utc(o["returned_at"])
        timings: dict[str, Any] = {"probe_sent_at": o["sent_at"], "probe_returned_at": o["returned_at"], "timings_error_ms": 1000.0 + abs(offset or 0.0)}
        diffs: dict[str, float] = {}
        digits = 0
        if hits:
            t = hits[0]["time_utc"]
            timings["ontap_audit_event_time_at"] = iso_utc(t)
            digits = int(hits[0].get("time_digits", 0))
            diffs["ontap_audit_time_outside_interval_ms"] = round(1000 * correlate.distance_to_interval(t, sent, returned), 1)
        if readable_s is not None:
            timings["audit_readable_seconds"] = readable_s
        config = {"operation": "".join(p.capitalize() for p in name.split("-")), "principal": "allowed", "probe_id": o["key"], "repetition": n, "of": ROUNDS, "nfs_version": VERSIONS[version],
                  "audit_events_matched": None if events is None else len(hits), "events_before_rotation": None if before is None else len(before), "audit_destination_used_pct": pct,
                  "fields_observed": {"ontap_audit": audit_reader.observed_fields(hits)}, "time_differences_ms": diffs,
                  "source_time_notation": {"ontap_audit": {"fraction_digits": digits}}}  # fmt: skip
        caveats = ["NFS auditing needs NFSv4 ACLs on the SVM (approval 0.1 (c)); the volume carries the NFSv4 audit ACE",
                   "the data names that carry the UID and the address are read from this log; 'uid_present' is hypothesis until the names are listed"]
        if events is None:
            caveats.append("the audit file could not be read in this round; the audit result is unknown, not 'not recorded'")
        self.record(variant=f"nfs-audit-{version}", run_id_tail=f"nfs-audit-{version}-{name}{'' if seen[name] == 1 else f'-{seen[name]}'}-r{n:02d}", started=started, route="nfs", config=config,
                    timings=timings, checks=checks, group=profile.make_group("FM2", f"nfs-audit-{version}", name, "nfs"), env=env, control=control,
                    error=None if control else {"code": "control-failed", "source": "script", "message": "the create operation was not recorded by the audit"},
                    caveats=caveats, resources=[{"kind": "ontap-volume", "ref": DATA_VOLUME}])  # fmt: skip
