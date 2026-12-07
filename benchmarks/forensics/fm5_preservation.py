"""FM5: evidence preservation end to end, and the hand-over to the Decision_Record (tasks 9.1 to 9.6).
Each pass, at 1 GiB and at 10 GiB of synthetic data (the second pillar's ``dataset.py``), four times each, in the order that takes volatile evidence first
(Requirement 13.1): (S1) an unlocked Snapshot of the data volume and of the audit destination volume, (S2) ``rotate-log`` and a copy of the closed audit
file, (S3) a FlexClone of the evidence Snapshot with a read-only export policy, (S4) the SHA-256 Evidence_Manifest of the clone, (S5) copy of the manifest,
the ``sha256sum`` text and the audit files to ``p6f_evidence`` with an Integrity_Log, (S6) verification of the clone against the manifest and of the log's chain,
(S7) a Snapshot that is the parent of the clone is deleted (expected: refused; control: a Snapshot without a clone is deleted), (S8) the last ``rotate-log``.
Nothing is locked: SnapLock and Snapshot locking are refused by the guards (Requirement 13.8). The clones stay until the teardown (parents are deleted after them).
Stages: ``prep``, ``flow`` (S1 to S8, per size and repetition), ``tamper`` (changes to a copy and to the log; the unchanged copy is the control), ``decision``
(a Decision_Record example from this measurement's output and FM4's window, validated against the second pillar's schema; ``basis_tier`` is required).
Tiers: every time and size here is one file system, one client and the 64 MiB/s ceiling; the REST and CLI shapes are ``hypothesis`` until the first run.
"""
from __future__ import annotations

import base64
import json
import logging
import time
from datetime import datetime, timedelta
from typing import Any

from benchmarks.forensics import decision_record, evidence, profile
from benchmarks.forensics import ops_forensics as fops
from benchmarks.forensics.fm2_file_audit import AUDIT_VOLUME, FM2, SVM
from benchmarks.forensics.runner import FmRun, NeedsHuman, estimate_usd
from benchmarks.recovery import dataset
from benchmarks.recovery import m0_capability as m0
from benchmarks.recovery import m1_measure as m1
from benchmarks.recovery.common import iso_utc, parse_utc, private_dir, utc_now

logger = logging.getLogger("fm5")
REPS = 4
SIZES = {"1": 1, "10": 10}  # label -> GiB
BIG = {"100": 100}  # residual P3-G-08 (approved 2026-11-28): one size above the 100 GiB limit of Requirement 5, to check the extrapolation of Requirement 15.6
BIG_REPS = 2
EVIDENCE_VOLUME, RW_POLICY, RO_POLICY = "p6f_evidence", "p6f_ev_rw", "p6f_ev_ro"
PIN_TAG = "p6f-integrity-last"
PIN_LOOKUP_SECONDS = 15 * 60
ACTOR, ROLE = "p6f-investigator", "investigator"
def data_volume(label: str) -> str:
    return f"p6f_ev{label}"
def series(label: str) -> m1.Series:
    return m1.Series(f"e{label}", data_volume(label), {**SIZES, **BIG}[label], "large-file")
def reps(label: str) -> int:
    return BIG_REPS if label in BIG else REPS
def mnt(volume: str) -> str:
    return f"/mnt/p6f/{volume}"
def snap_names(label: str, n: int, attempt: int = 1) -> dict[str, str]:
    """The flow's object names; an attempt after a stopped one gets ``_a<k>`` so it never asks for a name the stopped attempt holds."""
    sfx = "" if attempt <= 1 else f"_a{attempt}"
    return {k: v + sfx for k, v in _snap_names(label, n).items()}
def log_name(label: str, n: int, attempt: int = 1) -> str:
    return f"integrity-{label}-{n}" + ("" if attempt <= 1 else f"_a{attempt}") + ".log"
def _snap_names(label: str, n: int) -> dict[str, str]:
    return {"data": f"p6f_ev_s{label}_{n}", "audit": f"p6f_ev_a{label}_{n}", "ctl": f"p6f_ev_k{label}_{n}", "clone": f"p6f_ev_c{label}_{n}"}
def log_entries(text: str) -> list[dict[str, Any]]:
    return [json.loads(line) for line in text.splitlines() if line.strip().startswith("{")]
def tamper_log_checks(entries: list[dict[str, Any]]) -> dict[str, bool]:
    """Changes to the Integrity_Log and whether verification notices them (Requirement 13.5). The unchanged log is the control."""
    pinned = entries[-1]["entry_sha256"]
    out = {"control_unchanged_ok": evidence.verify_log(entries, expected_last_sha256=pinned).ok}
    rewritten = [dict(e) for e in entries]
    rewritten[0] = {**rewritten[0], "target": "p6f-other"}
    out["log_rewrite_detected"] = not evidence.verify_log(rewritten).ok
    out["log_line_removed_detected"] = not evidence.verify_log(entries[:1] + entries[2:]).ok
    out["log_last_line_removed_detected_without_pin"] = not evidence.verify_log(entries[:-1]).ok
    out["log_last_line_removed_detected_with_pin"] = not evidence.verify_log(entries[:-1], expected_last_sha256=pinned).ok
    return out
def window_basis(windows: dict[str, Any] | None) -> tuple[float, str]:
    """``(seconds, basis_tier)`` of the suspected-compromise window's uncertainty from FM4: ``verified`` only for a measured pair with n >= 20."""
    pair = (windows or {}).get("pairs", {}).get("cloudtrail_vs_ontap_audit_s3_access_point")
    if pair and pair.get("enough_observations"):
        return float(pair["window_seconds"]), "hypothesis"  # a window from one environment is never upgraded past hypothesis here
    return 2.0, "hypothesis"
def example_decision(manifest_sha: str, snapshot_created_at: str, windows: dict[str, Any] | None, audit_sha: str) -> dict[str, Any]:
    """A Decision_Record built from this measurement's output. The service, the incident and the people are synthetic."""
    created = parse_utc(snapshot_created_at)
    seconds, tier = window_basis(windows)
    start, end = created - timedelta(minutes=30) - timedelta(seconds=seconds), created - timedelta(minutes=5) + timedelta(seconds=seconds)
    return decision_record.build_decision_record(
        record_id=f"rpr-{created:%Y%m%d}-example-fm5", service="example-service", incident_ref="INC-EXAMPLE-1",
        clock_source=decision_record.clock_source_text(reference="chrony (reference time source)", client_offset_ms=0.0),
        decision_started_at=iso_utc(created + timedelta(minutes=10)), decided_at=iso_utc(created + timedelta(minutes=25)), decided_by_role="incident commander",
        candidates=[decision_record.candidate(recovery_point_id="snap-evidence", created_at=iso_utc(created))],
        chosen={"recovery_point_id": "snap-evidence", "rationale_codes": ["latest-clean"], "accepted_data_loss_seconds": 1800},
        suspected_compromise_window={"start": iso_utc(start), "end": iso_utc(end), "basis_tier": tier},
        evidence_refs=[{"kind": "other", "ref": "evidence-manifest:<manifest>", "sha256": manifest_sha}, {"kind": "ontap-audit-log", "ref": "audit-log-copy:<file>", "sha256": audit_sha}],
        preservation={"flexclone_for_forensics": True, "snapshot_locked_for_investigation": False},
    )  # fmt: skip
class FM5(FmRun):
    FM = "FM5"
    STAGES = {"prep": "stage_prep", "flow": "stage_flow", "big": "stage_big", "tamper": "stage_tamper", "pin": "stage_pin", "decision": "stage_decision"}
    CLIENT_STAGES = frozenset({"prep", "flow", "big", "tamper", "pin"})
    def rt(self, symbol: str, value: str) -> str:
        """A value only known at run time, as a symbol in the plan and bound to the value in a run (so the plan and the run name the same operation)."""
        if not self.dry:
            self.bind(symbol, value)
        return symbol
    # -- preparation ----------------------------------------------------------------------------------------------------------------
    def stage_prep(self) -> None:
        FM2.nfs_prep(self, "fm5:prep-audit", data_volume("1"), RW_POLICY, allow_reuse=False, size_bytes=series("1").size_mb * 1024**2)  # type: ignore[arg-type]
        bid = "fm5:prep"
        if not self.block(bid):
            return
        self.cost_check(estimate_usd(self.FM))
        client = self.need_option("client_address")
        self.make_volume(EVIDENCE_VOLUME, SVM, 4 * 1024**3)
        self.create_entry("export-policy", RO_POLICY, "create-ro-policy", fops.create_export_policy(SVM, RO_POLICY, client, read_only=True)[0], self.policy_lookup(RO_POLICY), symbol=m0._s(RO_POLICY), vserver=SVM)  # noqa: SLF001
        self.step("attach-evidence-policy", fops.set_volume_export_policy(m0._s(EVIDENCE_VOLUME), RW_POLICY)[0], route="rest-patch")  # noqa: SLF001
        self.make_volume(data_volume("10"), SVM, series("10").size_mb * 1024**2)
        self.step("attach-audit-ro-policy", fops.set_volume_export_policy(m0._s(AUDIT_VOLUME), RO_POLICY)[0], route="rest-patch")  # noqa: SLF001
        self.step("attach-ev10-policy", fops.set_volume_export_policy(m0._s(data_volume("10")), RW_POLICY)[0], route="rest-patch")  # noqa: SLF001
        dns = self.nfs_dns(SVM)
        ev10 = mnt(data_volume("10"))
        self.nfs_acls(SVM)  # the earlier teardowns have put the switches back by now
        self.ssm("fm5-ev10-ace", [f"mkdir -p {ev10}", f"mountpoint -q {ev10} || mount -t nfs -o nfsvers=4.1 {dns}:/{data_volume('10')} {ev10}",
                                  "command -v nfs4_setfacl >/dev/null || dnf install -y nfs4-acl-tools >/dev/null 2>&1", " ".join(fops.nfs4_audit_ace_command(ev10)),
                                  fops.nfs4_audit_ace_check(ev10), f"umount {ev10}"])  # fmt: skip
        self.stage_dataset_tool()
        for label in SIZES:
            s = series(label)
            self.once(f"fm5:data:{label}", lambda s=s: self.generate(s, dns))
        self.ssm("fm5-evidence-mount", [f"mkdir -p {mnt(EVIDENCE_VOLUME)}", f"mountpoint -q {mnt(EVIDENCE_VOLUME)} || mount -t nfs -o nfsvers=4.1 {dns}:/{EVIDENCE_VOLUME} {mnt(EVIDENCE_VOLUME)}", f"umount {mnt(EVIDENCE_VOLUME)}"])
        self.end(bid)
    def stage_dataset_tool(self) -> None:
        source = dataset.render_client_tool()
        import hashlib  # noqa: PLC0415
        digest = hashlib.sha256(source.encode()).hexdigest()[:12]
        if self.flag(f"dataset-tool-{digest}"):
            return
        blob = base64.b64encode(source.encode()).decode()
        self.install_client_tool("fm5")
        self.ssm("fm5-dataset-tool", [f"echo {blob} | base64 -d > {m1.TOOL}", f"{m1.PY} -c \"import ast; ast.parse(open('{m1.TOOL}').read()); print('tool ok')\""])
        self.set_flag(f"dataset-tool-{digest}")
    def generate(self, s: m1.Series, dns: str) -> None:
        """Mount the volume, write the synthetic data at no more than half the throughput capacity, sync, unmount."""
        root = mnt(s.vol)
        self.ssm(f"fm5-{s.key}-mount", [f"mkdir -p {root}", f"mountpoint -q {root} || mount -t nfs -o nfsvers=4.1 {dns}:/{s.vol} {root}"])
        if not self.dry:
            self.wait_quiet()
        params = {"profile": s.profile, "file_size_bytes": s.spec.file_size_bytes, "file_count": s.spec.file_count, "files_per_dir": s.spec.files_per_dir, "max_mib_per_s": m1.CLIENT_IO_MIB_S}
        res = self.tool(f"fm5-{s.key}-generate", "generate", f"{root}/ds", f"/root/man_{s.vol}.json", params, timeout_s=4 * 3600)
        if not self.dry and not self.last_json(res).get("ok"):
            raise NeedsHuman(f"dataset generation failed: {str(res.get('stdout'))[-300:]} {str(res.get('stderr'))[-300:]}")
        self.ssm(f"fm5-{s.key}-sync", ["sync", f"umount {root}"])
    # -- 100 GiB (P3-G-08) --------------------------------------------------------------------------------------------------------------
    def stage_big(self) -> None:
        """The data volume of 100 GiB with its audit ACE and its data, then the same flow (S1 to S8) twice. Uses the prep's evidence volume and policies."""
        dns = self.nfs_dns(SVM)
        for label in BIG:
            s = series(label)
            bid = f"fm5:prep-big:{label}"
            if self.block(bid):
                self.cost_check(1.0)
                self.make_volume(s.vol, SVM, s.size_mb * 1024**2)
                self.step(f"attach-ev{label}-policy", fops.set_volume_export_policy(m0._s(s.vol), RW_POLICY)[0], route="rest-patch")  # noqa: SLF001
                root = mnt(s.vol)
                self.ssm(f"fm5-ev{label}-ace", [f"mkdir -p {root}", f"mountpoint -q {root} || mount -t nfs -o nfsvers=4.1 {dns}:/{s.vol} {root}",
                                                " ".join(fops.nfs4_audit_ace_command(root)), fops.nfs4_audit_ace_check(root), f"umount {root}"])  # fmt: skip
                self.once(f"fm5:data:{label}", lambda s=s: self.generate(s, dns))
                self.end(bid)
            for n in range(1, BIG_REPS + 1):
                self.flow(label, n)

    # -- the flow ---------------------------------------------------------------------------------------------------------------------
    def stage_flow(self) -> None:
        for label in SIZES:
            for n in range(1, REPS + 1):
                self.flow(label, n)
    def snap_ref(self, volume: str, snapshot: str) -> str:
        """The plan symbol of a Snapshot's UUID, bound in a run from a read of the volume's Snapshots by name."""
        sym = f"<snap-uuid-of:{snapshot}>"
        if not self.dry:
            recs = self.get(f"/storage/volumes/{self.volume_uuid(volume)}/snapshots", {"name": snapshot, "fields": "uuid"})["records"]
            if len(recs) != 1:
                raise NeedsHuman(f"expected one Snapshot {snapshot} on {volume}, found {len(recs)}")
            if not snapshot.startswith(profile.PREFIX) or not any(e["name"] == volume and not e.get("done_at") for e in self.manifest.created()):
                raise NeedsHuman(f"{volume}/{snapshot} is not a p6f_ Snapshot of a volume this measurement created")
            ids = self.state.setdefault("p6f_snapshot_uuids", [])  # the guard lets a DELETE name only these UUIDs
            if str(recs[0]["uuid"]) not in ids:
                ids.append(str(recs[0]["uuid"]))
                self.save_state()
            self.bind(sym, str(recs[0]["uuid"]))
        return sym
    def timed(self, key: str, seconds: dict[str, float], t0: float) -> None:
        seconds[key] = round(time.monotonic() - t0, 3)
    def attempt_of(self, bid: str) -> int:
        """The attempt a flow block runs (or ran) as: the stored number, plus one when the block was started and not finished.
        The dry passes and the run read the same state at the start, so they name the same objects."""
        stored = int(self.state.get("flow_attempts", {}).get(bid, 1))
        return stored + (1 if self.state.get("blocks", {}).get(bid) == "started" else 0)
    def flow(self, label: str, n: int) -> None:
        bid = f"fm5:flow:{label}:{n}"
        attempt = self.attempt_of(bid)
        if not self.block(bid):
            return
        if not self.dry:
            self.state.setdefault("flow_attempts", {})[bid] = attempt
            self.save_state()
        self.cost_check(1.0 if label in BIG else 0.2 if label == "10" else 0.1)
        self.bind_options()
        s, nm = series(label), snap_names(label, n, attempt)
        vol_data, vol_audit = m0._s(s.vol), m0._s(AUDIT_VOLUME)  # noqa: SLF001
        dns, seconds = self.nfs_dns(SVM), {}
        load = self.quiet()
        started = utc_now()
        t_all = time.monotonic()
        offset = self.client_clock_ms(f"fm5-{label}-{n}")
        clock = {} if self.dry else self.clocks()
        # S1: Snapshots first, the volatile evidence before anything else
        t0 = time.monotonic()
        self.step(f"fm5-{label}-{n}-snap-data", fops.create_snapshot(vol_data, nm["data"])[0], route="rest-patch")
        self.step(f"fm5-{label}-{n}-snap-audit", fops.create_snapshot(vol_audit, nm["audit"])[0], route="rest-patch")
        self.timed("s1_snapshot_seconds", seconds, t0)
        created = {} if self.dry else {k: self.snapshot_time(self.volume_uuid(v), nm[k]) for k, v in (("data", s.vol), ("audit", AUDIT_VOLUME))}
        # S2: the rotation closes the audit file that holds the Snapshot's moment; copy it
        t0 = time.monotonic()
        self.step(f"fm5-{label}-{n}-rotate-1", fops.audit_rotate(SVM)[0], route="ssh-cli")
        if not self.dry:
            self.audit_files_or_none(AUDIT_VOLUME, f"fm5-{label}-{n}")  # a copy for the artifacts when the REST read works; the client's copy below is the evidence
        self.timed("s2_rotate_seconds", seconds, t0)
        # S3: the clone. Its manifest kind is ``ontap-volume``, not ``ontap-clone``: the shared teardown splits an ``ontap-clone`` before deleting it (a full copy of
        # the data), and an evidence clone is deleted as it is. It is created after its parent, so the teardown deletes it first.
        t0 = time.monotonic()
        self.create_entry("ontap-volume", nm["clone"], f"fm5-{label}-{n}-clone", fops.flexclone_create(SVM, nm["clone"], s.vol, nm["data"])[0],
                          self.volume_lookup(nm["clone"], SVM), symbol=m0._s(nm["clone"]), vserver=SVM, clone_of=s.vol)  # noqa: SLF001
        # the read-only policy is set in its own call (the create refuses it); until then the clone carries its parent's policy, and nothing mounts it
        self.step(f"fm5-{label}-{n}-clone-ro", fops.set_volume_export_policy(m0._s(nm["clone"]), RO_POLICY)[0], route="rest-patch")  # noqa: SLF001
        croot, eroot = mnt(nm["clone"]), mnt(EVIDENCE_VOLUME)
        self.ssm(f"fm5-{label}-{n}-mount", [f"mkdir -p {croot} {eroot}", f"mountpoint -q {croot} || mount -t nfs -o nfsvers=4.1,ro {dns}:/{nm['clone']} {croot}",
                                             f"mountpoint -q {eroot} || mount -t nfs -o nfsvers=4.1 {dns}:/{EVIDENCE_VOLUME} {eroot}"])  # fmt: skip
        self.timed("s3_clone_seconds", seconds, t0)
        # S4: the manifest
        out_dir = f"{eroot}/{nm['clone']}"
        # the offset is read at run time: a symbol in the plan, bound to the text in the run (the plan said 0 ms and the run -20.412 ms on 2026-11-30)
        clock_text = self.rt(f"<fm5-clock-{label}-{n}>", decision_record.clock_source_text(reference="chrony (reference time source)", client_offset_ms=offset or 0.0))
        self.ssm(f"fm5-{label}-{n}-evdir", [f"mkdir -p {out_dir}"])
        _, hashed = self.client_action(f"fm5-{label}-{n}-hash", "hash-tree", {"root": croot, "manifest_out": f"{out_dir}/manifest.json", "clock_source": clock_text,
                                                                         "source": {"kind": "flexclone", "ref": f"<{nm['clone']}>", "parent_snapshot": f"<{nm['data']}>"}}, timeout_s=3 * 3600)  # fmt: skip
        man_sha = self.rt(f"<fm5-man-{label}-{n}>", hashed.get("manifest_sha256", "0" * 64))
        seconds["s4_manifest_seconds"] = float(hashed.get("hash_seconds", 0.0)) if not self.dry else 0.0
        # S5: the copies and the Integrity_Log
        t0 = time.monotonic()
        log = f"{eroot}/{log_name(label, n, attempt)}"
        for action, target in (("create", f"manifest:{nm['clone']}"), ("copy", f"audit-files:{nm['audit']}"), ("verify", f"clone:{nm['clone']}")):
            self.client_action(f"fm5-{label}-{n}-log-{action}", "log-op", {"log": log, "actor_ref": ACTOR, "role": ROLE, "action": action, "target": target, "target_sha256": man_sha})
        aroot = mnt(AUDIT_VOLUME)
        copied = self.ssm(f"fm5-{label}-{n}-copy-audit", [f"mkdir -p {aroot} {out_dir}/audit", f"mountpoint -q {aroot} || mount -t nfs -o nfsvers=4.1,ro {dns}:/{AUDIT_VOLUME} {aroot}",
                                                          f"cp -a {aroot}/. {out_dir}/audit/", f"umount {aroot}", f"find {out_dir}/audit -type f | wc -l",
                                                          f"cd {out_dir}/audit && find . -type f -exec sha256sum {{}} + | sort -k2 | sha256sum"])  # fmt: skip
        self.timed("s5_copy_seconds", seconds, t0)
        # S6: verification
        t0 = time.monotonic()
        _, verified = self.client_action(f"fm5-{label}-{n}-verify", "verify-tree", {"root": croot, "manifest": f"{out_dir}/manifest.json"}, timeout_s=3 * 3600)
        log_res = self.ssm(f"fm5-{label}-{n}-readlog", [f"cat {log}"])
        self.timed("s6_verify_seconds", seconds, t0)
        # S7: the Snapshot that is the clone's parent cannot be deleted; a Snapshot without a clone can (the control)
        self.step(f"fm5-{label}-{n}-snap-ctl", fops.create_snapshot(vol_data, nm["ctl"])[0], route="rest-patch")
        # the REST path takes the Snapshot's UUID (a name there is a 404, which would read as a refusal)
        ctl_del = self.step(f"fm5-{label}-{n}-del-ctl", fops.delete_snapshot(vol_data, self.snap_ref(s.vol, nm["ctl"]))[0], route="rest-patch", expect_refusal=True)
        parent_del = self.step(f"fm5-{label}-{n}-del-parent", fops.delete_snapshot(vol_data, self.snap_ref(s.vol, nm["data"]))[0], route="rest-patch", expect_refusal=True)
        # S8: the last rotation
        self.step(f"fm5-{label}-{n}-rotate-2", fops.audit_rotate(SVM)[0], route="ssh-cli")
        self.ssm(f"fm5-{label}-{n}-umount", [f"umount {croot}", f"umount {eroot}"])
        if self.dry:
            return
        seconds["s_total_seconds"] = round(time.monotonic() - t_all, 3)
        lines = str(copied.get("stdout", "")).split()
        audit_count = int(lines[0]) if lines and lines[0].isdigit() else 0
        audit_sha = lines[1] if len(lines) > 1 else ""
        entries = log_entries(str(log_res.get("stdout", "")))
        log_ok = bool(entries) and evidence.verify_log(entries).ok
        checks = [{"name": "control_ok", "ok": ctl_del["outcome"] == "ok"},
                  {"name": "manifest_matches_clone", "ok": bool(verified.get("verified"))},
                  {"name": "integrity_log_valid", "ok": log_ok},
                  {"name": "audit_files_copied", "ok": audit_count > 0},
                  {"name": "parent_snapshot_delete_refused", "ok": parent_del["outcome"] not in {"ok", "not-found"} and parent_del.get("http_status") != 404}]  # fmt: skip
        env = self.environment(load, {"client_chrony": offset or 0.0, **{k: v for k, v in clock.items() if isinstance(v, (int, float))}}, audit={"format": "xml", "destination_volume_gib": 10, "rotate_size_mb": 100, "rotate_limit": 0, "audit_guarantee": True})
        env["data_shape"] = {"profile": "large-file", "file_size_mib": s.spec.file_size_bytes / (1024 * 1024), "file_count": s.spec.file_count, "incompressible": True}
        timings = {**seconds, "timings_error_ms": self.error_ms(clock), "evidence_snapshot_created_at": created["data"]}
        config = {"operation": "EvidenceFlow", "principal": "allowed", "probe_id": nm["clone"], "repetition": n, "of": reps(label), "size_gib": series(label).gib, "data_profile": "large-file",
                  "manifest_files": hashed.get("files"), "manifest_bytes": hashed.get("bytes"), "parent_delete_outcome": parent_del["outcome"], "parent_delete_ontap_code": parent_del.get("ontap_code"),
                  "audit_snapshot_created_at": created["audit"]}  # fmt: skip
        self.state.setdefault("flows", {})[f"{label}-{n}"] = {"root_sha256": hashed.get("root_sha256"), "manifest_sha256": hashed.get("manifest_sha256"), "snapshot_created_at": created["data"],
                                                               "audit_sha256": audit_sha, "clone": nm["clone"], "last_entry_sha256": entries[-1]["entry_sha256"] if entries else None}  # fmt: skip
        self.save_state()
        ok = all(c["ok"] for c in checks)
        self.record(variant="evidence-flow", run_id_tail=f"evidence-flow-{label}gib-r{n:02d}", started=started, route="rest-patch", config=config, timings=timings, checks=checks,
                    group=profile.make_group("FM5", "evidence-flow", f"{label}gib", "large-file"), env=env, control=checks[0]["ok"],
                    error=None if ok else {"code": "check-failed", "source": "script", "message": ", ".join(c["name"] for c in checks if not c["ok"])},
                    caveats=["one file system, one client; reads and writes of the client are held to half of the throughput capacity", "no Snapshot lock and no SnapLock copy: refused by the guards"],
                    resources=[{"kind": "ontap-volume", "ref": s.vol}, {"kind": "ontap-clone", "ref": nm["clone"]}], cost_usd=1.0 if label in BIG else 0.2 if label == "10" else 0.1)  # fmt: skip
        self.end(bid)
    def snapshot_time(self, volume_uuid: str, name: str) -> str:
        rec = self.get(f"/storage/volumes/{volume_uuid}/snapshots", {"name": name, "fields": "create_time"})["records"][0]
        return iso_utc(parse_utc(str(rec["create_time"]).replace("+00:00", "Z")))
    # -- tamper ------------------------------------------------------------------------------------------------------------------------
    def stage_tamper(self) -> None:
        bid = "fm5:tamper"
        if not self.block(bid):
            return
        self.install_client_tool("fm5-tamper")  # a resumed stage runs the client tool of this code (a no-op when the digest is already installed)
        self.cost_check(0.05)
        started = utc_now()
        label, n = "1", 1
        clone = snap_names(label, n, self.attempt_of(f"fm5:flow:{label}:{n}"))["clone"]
        dns = self.nfs_dns(SVM)
        croot, eroot = mnt(clone), mnt(EVIDENCE_VOLUME)
        self.ssm("fm5-tamper-mount", [f"mkdir -p {croot} {eroot}", f"mountpoint -q {croot} || mount -t nfs -o nfsvers=4.1,ro {dns}:/{clone} {croot}", f"mountpoint -q {eroot} || mount -t nfs -o nfsvers=4.1 {dns}:/{EVIDENCE_VOLUME} {eroot}"])
        _, tampered = self.client_action("fm5-tamper-files", "tamper", {"root": croot, "scratch": "/var/tmp/p6f/tamper", "files": 5})
        log_res = self.ssm("fm5-tamper-readlog", [f"cat {eroot}/{log_name(label, n, self.attempt_of(f'fm5:flow:{label}:{n}'))}"])
        self.ssm("fm5-tamper-umount", [f"umount {croot}", f"umount {eroot}"])
        if self.dry:
            return
        log_checks = tamper_log_checks(log_entries(str(log_res.get("stdout", ""))))
        file_checks = {k: bool(v) for k, v in tampered.items() if k != "ok"}
        control = bool(file_checks.pop("control_unchanged_ok", False)) and bool(log_checks.pop("control_unchanged_ok", False))
        results = {**file_checks, **log_checks}
        checks = [{"name": "control_ok", "ok": control}] + [{"name": (k if v else k.replace("_detected", "_not_detected")), "ok": True} for k, v in sorted(results.items())]
        self.record(variant="tamper-check", run_id_tail="tamper-check-r01", started=started, route="nfs",
                    config={"operation": "TamperCheck", "principal": "allowed", "probe_id": clone, "repetition": 1, "of": 1}, timings={}, checks=checks,
                    group=profile.make_group("FM5", "tamper-check", "evidence", "nfs"), env=self.environment(self.last_load, {}), control=control,
                    error=None if control else {"code": "control-failed", "source": "script", "message": "the unchanged copy or log did not verify"},
                    caveats=["the changes are made to a scratch copy of five files and to the in-memory log, never to the clone or the evidence volume",
                             "pinning the log's last digest in a volume tag and finding it in CloudTrail (Requirement 13.12) is the integrity-pin record"])  # fmt: skip
        self.write_hold_record(started)
        self.end(bid)
    # -- pin the log's last digest outside the storage (Requirement 13.12) ------------------------------------------------------------
    def stage_pin(self) -> None:
        """Write the Integrity_Log's last digest into a tag of the evidence volume (an FSx API call, so CloudTrail records it outside the
        storage) and find that value in CloudTrail. ``validate-logs`` over the event runs at least an hour later from the maintainer's
        terminal (the driver role cannot read the trail bucket's location)."""
        bid = "fm5:pin"
        if not self.block(bid):
            return
        self.install_client_tool("fm5-pin")  # a resumed stage runs the client tool of this code (a no-op when the digest is already installed)
        self.cost_check(0.02)
        label, n = "1", 1
        eroot = mnt(EVIDENCE_VOLUME)
        dns = self.nfs_dns(SVM)
        log_res = self.ssm("fm5-pin-readlog", [f"mkdir -p {eroot}", f"mountpoint -q {eroot} || mount -t nfs -o nfsvers=4.1,ro {dns}:/{EVIDENCE_VOLUME} {eroot}",
                                               f"cat {eroot}/{log_name(label, n, self.attempt_of(f'fm5:flow:{label}:{n}'))}", f"umount {eroot}"])  # fmt: skip
        last = "0" * 64
        if not self.dry:
            entries = log_entries(str(log_res.get("stdout", "")))
            if not entries:
                raise NeedsHuman("the Integrity_Log of the first flow is empty or unreadable; nothing to pin")
            last = str(entries[-1]["entry_sha256"])
            vol = self.fsx_volume(EVIDENCE_VOLUME)  # also tags the ONTAP-made volume with the Measurement_Tag the IAM condition needs
            self.bind("<volume-arn>", vol["ResourceARN"])
            self.allow_fsx_volume(EVIDENCE_VOLUME, vol["VolumeId"])
        value = self.rt("<fm5-pin-sha>", last)
        sent = utc_now()
        res = self.step("fm5-pin-tag", fops.fsx_tag_resource("<volume-arn>", {PIN_TAG: value})[0], route="fsx-api")
        returned = utc_now()
        if self.dry:
            self.end(bid)
            return
        arn = self.swaps()["<volume-arn>"]
        found, waited = None, 0.0
        t0 = time.monotonic()
        while time.monotonic() - t0 < PIN_LOOKUP_SECONDS:
            for e in self.fsx_tag_events(arn, sent - timedelta(seconds=5), returned + timedelta(seconds=5)):
                # FSx TagResource events carry only resourceARN in requestParameters (no tag keys or values; seen 2026-11-30): match the call by
                # event name, ARN and the call's interval, and record separately whether the value itself is in the event
                if e.get("eventName") == "TagResource" and str((e.get("requestParameters") or {}).get("resourceARN")) == arn:
                    found = e
            if found:
                break
            time.sleep(30)
        waited = round(time.monotonic() - t0, 1)
        control = res.get("outcome") == "ok"
        self.state["pin"] = {"value_sha256": last, "sent": iso_utc(sent), "returned": iso_utc(returned), "event_time": found.get("eventTime") if found else None}
        self.save_state()
        timings: dict[str, Any] = {"probe_sent_at": iso_utc(sent), "probe_returned_at": iso_utc(returned), "timings_error_ms": 1000.0, "cloudtrail_lookup_seconds": waited}
        if found:
            timings["cloudtrail_event_time_at"] = iso_utc(parse_utc(str(found["eventTime"])))
        self.record(variant="integrity-pin", run_id_tail="integrity-pin-r01", started=sent, route="fsx-api",
                    config={"operation": "TagResource", "principal": "allowed", "probe_id": PIN_TAG, "repetition": 1, "of": 1,
                            "value_in_cloudtrail_event": bool(found and last in json.dumps(found.get("requestParameters") or {})),
                            "fields_observed": {"cloudtrail": sorted(k for k in ("userIdentity", "sourceIPAddress", "eventTime", "requestParameters") if found and found.get(k) is not None)}},
                    timings=timings, checks=[{"name": "control_ok", "ok": control}, {"name": "pin_recorded_in_cloudtrail" if found else "pin_not_recorded_in_cloudtrail", "ok": True}],
                    group=profile.make_group("FM5", "integrity-pin", "tag", "fsx-api"), env=self.environment(self.last_load, {}), control=control,
                    error=None if control else {"code": "control-failed", "source": "aws", "message": "the tag call failed"},
                    caveats=["the tag holds the SHA-256 of the Integrity_Log's last entry; CloudTrail keeps the call outside the storage, and validate-logs over it is run separately",
                             "lookup-events by event name and request ARN (FSx tag events carry no resource name)"],
                    resources=[{"kind": "ontap-volume", "ref": EVIDENCE_VOLUME}])  # fmt: skip
        self.end(bid)
    def write_hold_record(self, started: datetime) -> None:
        """The clone-snapshot-hold observation of every flow, from the recorded outcomes (a control is the Snapshot without a clone that could be deleted)."""
        flows = self.state.get("flows", {})
        results = [f for f in flows.values()]
        missing = [r for r in self.results if "del-parent" in str(r.get("label")) and (r.get("outcome") == "not-found" or r.get("http_status") == 404)]
        refused = [r for r in self.results if "del-parent" in str(r.get("label")) and r.get("outcome") != "ok" and r not in missing]
        allowed = [r for r in self.results if "del-parent" in str(r.get("label")) and r.get("outcome") == "ok"]
        ctl = [r for r in self.results if "del-ctl" in str(r.get("label"))]
        control = bool(ctl) and all(r.get("outcome") == "ok" for r in ctl) and not missing  # a 404 means the call named no Snapshot: nothing was measured
        name = "parent_snapshot_delete_refused" if refused and not allowed else ("parent_snapshot_delete_allowed" if allowed and not refused else "parent_snapshot_delete_mixed")
        codes = sorted({str(r.get("ontap_code")) for r in refused})
        self.record(variant="clone-snapshot-hold", run_id_tail="clone-snapshot-hold-r01", started=started, route="rest-patch",
                    config={"operation": "SnapshotDelete", "principal": "allowed", "probe_id": "parent-snapshot", "repetition": 1, "of": max(1, len(results)), "ontap_codes": codes},
                    timings={}, checks=[{"name": "control_ok", "ok": control}, {"name": name, "ok": True}], group=profile.make_group("FM5", "clone-snapshot-hold", "parent", "rest"),
                    env=self.environment(self.last_load, {}), control=control, error=None if control else {"code": "control-failed", "source": "ontap", "message": "the Snapshot without a clone could not be deleted"},
                    caveats=[f"{len(refused)} refusals and {len(allowed)} deletions of the parent Snapshot across the flows; the ONTAP error codes are in ontap_codes"])  # fmt: skip
    # -- decision record ---------------------------------------------------------------------------------------------------------------
    def stage_decision(self) -> None:
        bid = "fm5:decision"
        if not self.block(bid):
            return
        if not self.dry:
            flows = self.state.get("flows", {})
            if not flows:
                raise NeedsHuman("no flow output yet: the decision record is made from the flows")
            last = flows[sorted(flows)[-1]]
            windows = next((json.loads(p.read_text()) for p in sorted((private_dir() / "measurements" / "phase6").glob("p6-fm4-*/windows.json"))), None)
            record = example_decision(last["root_sha256"], last["snapshot_created_at"], windows, last["audit_sha256"])
            decision_record.validate_record(record)
            bad = {**record, "suspected_compromise_window": {k: v for k, v in record["suspected_compromise_window"].items() if k != "basis_tier"}}
            try:
                decision_record.validate_record(bad)
                rejected = False
            except decision_record.DecisionRecordError:
                rejected = True
            out = self.base / "decision-record-example.json"
            out.write_text(json.dumps(record, indent=1, sort_keys=True, ensure_ascii=False))
            self.artifacts.append(str(out))
            self.state["decision_record"] = {"sha256": record["integrity"]["record_sha256"], "missing_basis_tier_rejected": rejected}
            self.save_state()
            if not rejected:
                raise NeedsHuman("a window without basis_tier passed validation: the schema in use is not the second pillar's")
        self.end(bid)
