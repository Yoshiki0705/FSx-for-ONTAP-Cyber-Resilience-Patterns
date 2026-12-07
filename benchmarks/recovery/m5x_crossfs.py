"""M5X driver: SnapMirror between two file systems of one Region (the verification file system as source, the gate file system as destination).

It runs after M5 and its teardown, with its own MeasurementId (``P5_M5X_MID``, the form ``p5-m5-<YYYYMMDD>`` with a date other than M5's), its own client stack
and its own state file. It reuses M5's plumbing (plan gate, state and blocks, heartbeat, read retries, a write is never repeated, Teardown_Manifest) and adds a
third arm to the alternating measurement::

    A  same-svm    source -> DP volume in the same SVM                      (as M5)
    B  two-svm     source -> DP volume in p5m_svm2 (SVM peer)               (as M5)
    C  cross-fs    source -> DP volume in p5m_gate_svm of the gate file system (cluster peer + SVM peer)

in the order A, B, C, A, B, C ... four times each, per size (1 and 10 GiB): initialise, write 100 MiB on the source, update. M5's failback chain at 1 GiB stays with B.
``lags`` keeps M5's same-SVM relationship and one cross-file-system relationship (5-minute schedule, one known write of 100 MiB every 5 minutes on their
common source) for the same 24 hours and samples ``lag_time`` of both every minute. With M5X, the sequence runs no separate M5: A, B (with M5's failback chain)
and the same-SVM lag are all inside M5X. The cross-file-system break, destination write and resync (the failback chain) are not part of this module:
the approval item measures the RPO (lag) between two file systems, and M5's failback chain at 1 GiB stays with B.

Stages (``--stages``, default ``base,source,svm,peer,abc,lags,peer-retire,svm-retire,final``): ``stack`` (as M5), ``base``, ``source``, ``svm``, then ``peer``
(cluster peer on both clusters, SVM peer, accepted on the source side), ``abc``, ``lags``, ``peer-retire`` (the SVM peer, then the cluster peer, both records of each), ``svm-retire``, ``final``.

The intercluster endpoints of an FSx for ONTAP file system exist from creation (``inter_1``, ``inter_2``; AWS documents them as provisioned with the file system and
shows them in ``FileSystemEndpoints.Intercluster``); this driver creates no LIF and reads the addresses from the FSx API. The passphrase of the cluster peer is generated in
memory, never written to the state file, the plan or a log; a ``peer`` block that was started and not finished is not resumed (the passphrase is gone).

Environment: ``P5_M5X_MID``, ``P5_PRIVATE_DIR``, ``P5_GATE_FS_ID``, ``P5_GATE_SECRET_ARN`` (the gate file system's fsxadmin secret, checked against its FileSystemId tag),
``P5_GATE_FINGERPRINT`` (SHA-256 of the gate management certificate, read beforehand).
"""
from __future__ import annotations

import json
import logging
import os
import re
import secrets
import sys
import time
from typing import Any

from benchmarks.recovery import ops, teardown
from benchmarks.recovery import m0_capability as m0
from benchmarks.recovery import m5_snapmirror as m5
from benchmarks.recovery import ontap as ontap_mod
from benchmarks.recovery.common import read_with_backoff

logger = logging.getLogger("m5x")
PLACEHOLDER_MID = "p5-m5-00000000"
MID = os.environ.get("P5_M5X_MID", PLACEHOLDER_MID)
DATE = MID.rsplit("-", 1)[-1]
STACK = f"p5m-m5-{DATE}-client"
GATE_SVM = "p5m_gate_svm"
GATE_FS_ID = os.environ.get("P5_GATE_FS_ID", "")
GATE_SECRET_ARN = os.environ.get("P5_GATE_SECRET_ARN", "")
GATE_FINGERPRINT = os.environ.get("P5_GATE_FINGERPRINT", "")
XPEER_SVM = "p5m_xpeer_svm"  # manifest names of the cross-file-system peers
XPEER_CLUSTER = "p5m_xpeer_cluster"
ARMS = ("same-svm", "two-svm", "cross-fs")  # A, B, C
STAGES_ALL = ("stack", "base", "source", "svm", "peer", "gate-nas", "abc", "big", "lags", "peer-retire", "force", "svm-retire", "lag", "final")
BIG_GIB = 100  # residual P2-M5-13: the initialisation at 100 GiB (approval (e): above 100 GiB without an SSD expansion)
BIG_ARMS = ("same-svm", "cross-fs")  # the baseline and the condition the gate (a) estimate assumed (an initial 100 GiB to another file system)
STAGES_DEFAULT = ("base", "source", "svm", "peer", "abc", "lags", "peer-retire", "svm-retire", "final")
GATE_POLICY = "p5m_m5x_gate_policy"  # the gate SVM's export policy: the cross-file-system failback chain mounts the writable destination through it
XLAG_DST = "p5m_m5x_clag"  # starts with p5m_m5x_c, so its transfers go to the gate cluster
PEER_WAIT_SECONDS = 300
PASSPHRASE_BYTES = 8  # 16 hex characters: alphanumeric only (a shell expansion of other characters was seen in another repository)


def xdst_name(gib: int, rep: int) -> str:
    return f"p5m_m5x_c{gib:02d}_r{rep}"


def arm_order(reps: int = m5.REPS) -> list[tuple[int, str]]:
    """A, B, C, A, B, C ...: the three arms alternate in time."""
    return [(rep, arm) for rep in range(1, reps + 1) for arm in ARMS]


def parse_stages(text: str) -> list[str]:
    stages = [x.strip() for x in text.split(",") if x.strip()]
    for x in stages:
        if x not in STAGES_ALL:
            raise ValueError(f"unknown stage {x!r}")
    return stages


def new_passphrase() -> str:
    return secrets.token_hex(PASSPHRASE_BYTES)


class M5X(m5.M5):
    """M5 plus the gate file system."""
    ORDER_OF_ARMS = "A,B,C"

    MID = MID
    STACK = STACK
    STATE_FILE = "state-m5x.json"
    RESULTS_FILE = "results-m5x.json"
    MANIFEST_FILE = "teardown-manifest-m5x.jsonl"
    CFN_ROLE_ARN = os.environ.get("P5_M5X_CFN_ROLE_ARN", "")

    def __init__(self, dry: bool, stages: list[str], plan_id: str | None = None) -> None:
        super().__init__(dry, stages or list(STAGES_DEFAULT), plan_id)
        self.calls_path = self.base / "calls-m5x.jsonl"
        self.gate_client: ontap_mod.RecoveryOntapClient | None = None
        self._passphrase: str | None = None

    # -- the passphrase lives in memory only ---------------------------------------------------------------------------------
    def swaps(self) -> dict[str, str]:
        out = dict(super().swaps())
        if self._passphrase:
            out[ops.CLUSTER_PEER_PASSPHRASE] = self._passphrase
        return out

    # -- the gate file system ---------------------------------------------------------------------------------------------------
    def describe_fs(self, fs_id: str) -> dict[str, Any]:
        return dict(read_with_backoff(lambda: self.fsx().describe_file_systems(FileSystemIds=[fs_id]), "FSx describe-file-systems")["FileSystems"][0])

    def intercluster_ips(self, fs_id: str) -> list[str]:
        return sorted(self.describe_fs(fs_id)["OntapConfiguration"]["Endpoints"]["Intercluster"]["IpAddresses"])

    @property
    def gate_svm_id(self) -> str:
        sid = self.state.get("gate_svm_id")
        if sid:
            return str(sid)
        svms = read_with_backoff(lambda: self.fsx().describe_storage_virtual_machines(Filters=[{"Name": "file-system-id", "Values": [GATE_FS_ID]}]),
                                 "FSx describe-storage-virtual-machines")["StorageVirtualMachines"]  # fmt: skip
        hit = [v for v in svms if v["Name"] == GATE_SVM and v["Lifecycle"] != "DELETED"]
        if len(hit) != 1:
            raise SystemExit(f"expected one SVM {GATE_SVM} on {GATE_FS_ID}, found {len(hit)}; stop and look")
        self.state["gate_svm_id"] = hit[0]["StorageVirtualMachineId"]
        self.save_state()
        return str(self.state["gate_svm_id"])

    def open_session(self) -> None:
        super().open_session()
        if not (GATE_FS_ID and GATE_SECRET_ARN.startswith("arn:") and re.fullmatch(r"[0-9a-fA-F]{64}", GATE_FINGERPRINT)):
            raise SystemExit("P5_GATE_FS_ID, P5_GATE_SECRET_ARN and P5_GATE_FINGERPRINT (64 hex) are required")
        if not self.direct_mode():
            raise SystemExit("M5X runs on the driver instance (P5_ONTAP_MODE=direct); it has no port-forward route to the gate file system")
        sm = self.sess.client("secretsmanager")
        described = sm.describe_secret(SecretId=GATE_SECRET_ARN)
        ontap_mod.select_secret([described], GATE_FS_ID)  # the secret must carry this file system's id; a name is never trusted
        password = json.loads(sm.get_secret_value(SecretId=GATE_SECRET_ARN)["SecretString"])["password"]
        gate_mgmt = self.describe_fs(GATE_FS_ID)["OntapConfiguration"]["Endpoints"]["Management"]["DNSName"]
        self.gate_client = ontap_mod.RecoveryOntapClient(
            management_endpoint=gate_mgmt, secret_arn="unused", credentials={"username": "fsxadmin", "password": password},  # noqa: S106
            http=ontap_mod.build_direct_pool(gate_mgmt, GATE_FINGERPRINT), job_timeout_seconds=self.JOB_TIMEOUT_SECONDS,
            reconnect=lambda: ontap_mod.build_direct_pool(gate_mgmt, GATE_FINGERPRINT),
        )  # fmt: skip
        del password
        name = self.gate_get("/cluster", {"fields": "name,uuid"})
        known = self.state.setdefault("gate_cluster", {"name": name["name"], "uuid": name["uuid"]})
        if known != {"name": name["name"], "uuid": name["uuid"]}:
            raise SystemExit("the gate cluster is not the one recorded in the state file; stop and look")
        self.save_state()

    def gate_get(self, path: str, query: dict[str, str] | None = None) -> dict[str, Any]:
        assert self.gate_client is not None  # noqa: S101
        return self.gate_client.request("GET", path, None, query)  # a read; the client reconnects and repeats it

    def queue(self, getter: Any = None) -> list[dict[str, Any]]:
        """The recovery queues of both clusters (an entry carries its vserver, so a gate volume is matched in the gate SVM only)."""
        if getter is not None or self.gate_client is None:
            return super().queue(getter)
        return super().queue() + super().queue(self.gate_get)

    def place(self, op: ops.Op, vserver: str) -> ops.Op:
        return ops.on_gate(op) if vserver == GATE_SVM else op

    # -- existence -------------------------------------------------------------------------------------------------------------------
    def exists(self, entry: dict[str, Any]) -> bool:
        kind, gate = entry["kind"], entry.get("target") == "gate"
        if kind == "cluster-peer":
            return bool(self.gate_get("/cluster/peers", {"uuid": entry["uuid"], "fields": "uuid"}).get("records")) or bool(self.get("/cluster/peers", {"uuid": entry["src_uuid"], "fields": "uuid"}).get("records"))
        if kind == "svm-peer" and gate:
            return bool(self.gate_get("/svm/peers", {"uuid": entry["uuid"], "fields": "uuid"}).get("records")) or bool(self.get("/svm/peers", {"uuid": entry["src_uuid"], "fields": "uuid"}).get("records"))
        if kind == "snapmirror" and gate:
            return bool(self.gate_get("/snapmirror/relationships", {"uuid": entry["uuid"], "fields": "uuid"}).get("records"))
        return super().exists(entry)

    def find_planned(self, entry: dict[str, Any]) -> dict[str, Any] | None:
        """A planned gate volume is looked up on the gate file system (the base class reads the verification file system only)."""
        if entry["kind"] == "fsx-volume" and entry.get("target") == "gate":
            if any(e["entry_id"] != entry["entry_id"] and e["kind"] == "fsx-volume" and e["name"] == entry["name"] for e in self.manifest.created()):
                return None
            vols = self.sess.client("fsx").describe_volumes(Filters=[{"Name": "file-system-id", "Values": [GATE_FS_ID]}])["Volumes"]
            hits = [v for v in vols if v.get("Name") == entry["name"] and v.get("Lifecycle") != "DELETED"]
            return {"uuid": hits[0]["VolumeId"]} if hits else None
        return super().find_planned(entry)

    def relationship(self, uuid: str) -> dict[str, Any]:
        gate = any(e.get("target") == "gate" and e["kind"] == "snapmirror" and e.get("uuid") == uuid for e in self.manifest.created())
        return dict((self.gate_get if gate else self.get)(f"/snapmirror/relationships/{uuid}", {"fields": "state,healthy,lag_time,transfer.state,transfer.end_time"}))

    # -- the peers --------------------------------------------------------------------------------------------------------------------
    def wait_peer_state(self, getter: Any, path: str, query: dict[str, str], want: str, what: str) -> dict[str, Any]:
        for _ in range(PEER_WAIT_SECONDS // 5):
            recs = getter(path, query).get("records", [])
            if len(recs) == 1 and (recs[0].get("status", {}).get("state") or recs[0].get("state")) == want:
                return dict(recs[0])
            time.sleep(5)
        raise SystemExit(f"{what} did not reach {want} in {PEER_WAIT_SECONDS} s; stop and look")

    def svm_peer_record(self, getter: Any, svm: str, peer_svm: str) -> dict[str, Any]:
        for _ in range(PEER_WAIT_SECONDS // 5):
            recs = getter("/svm/peers", {"svm.name": svm, "peer.svm.name": peer_svm, "fields": "uuid,state"}).get("records", [])
            if len(recs) == 1:
                return dict(recs[0])
            time.sleep(5)
        raise SystemExit(f"no SVM peer record {svm} -> {peer_svm}; stop and look")

    def peer(self) -> None:
        """Cluster peer on both clusters (gate first, then the verification file system, same passphrase), then the SVM peer and its acceptance."""
        bid = "peer"
        if self.state.get("blocks", {}).get(bid) == "started":
            raise SystemExit("block peer was started and not finished; its passphrase is gone. Read the cluster peers and SVM peers of both clusters, remove what is left, clear the block by hand")
        if not self.block(bid):
            return
        src_ips, gate_ips = self.intercluster_ips(self.fs_id), self.intercluster_ips(GATE_FS_ID)
        src_name = self.baseline["ontap"]["cluster_name"]
        self._passphrase = new_passphrase()
        if not self.dry:
            self.ensure_alive()
            if self.gate_get("/cluster/peers", {"fields": "name"}).get("records"):
                raise SystemExit("the gate cluster already has a cluster peer; stop and look")
            if self.get("/cluster/peers", {"name": self.state["gate_cluster"]["name"], "fields": "name"}).get("records"):
                raise SystemExit("the verification file system already has a cluster peer to the gate cluster; stop and look")
        centry = None if self.dry else self.manifest.plan("cluster-peer", XPEER_CLUSTER, target="gate")
        self.step("gate-cluster-peer-create", ops.cluster_peer_create(src_ips, target="gate")[0], route="rest-post")
        self.step("source-cluster-peer-create", ops.cluster_peer_create(gate_ips, target=None)[0], route="rest-post")
        if not self.dry:
            # each side names its peer after the other cluster; the verification file system has peers of its own (other file systems and
            # clusters), so both waits read only the record of the other cluster of this measurement
            gate_name = self.state["gate_cluster"]["name"]
            g = self.wait_peer_state(self.gate_get, "/cluster/peers", {"name": src_name, "fields": "uuid,name,status.state"}, "available", "the cluster peer (gate side)")
            s = self.wait_peer_state(self.get, "/cluster/peers", {"name": gate_name, "fields": "uuid,name,status.state"}, "available", "the cluster peer (source side)")
            self.manifest.confirm(centry, uuid=g["uuid"], readback=lambda: {"name": XPEER_CLUSTER, "uuid": g["uuid"]})
            self.manifest._append({"event": "entry", "entry_id": centry, "src_uuid": s["uuid"]})  # noqa: SLF001
            self.state["cluster_peer"] = {"gate_uuid": g["uuid"], "src_uuid": s["uuid"]}
            self.save_state()
        self._passphrase = None
        sentry = None if self.dry else self.manifest.plan("svm-peer", XPEER_SVM, vserver=GATE_SVM, target="gate")
        self.step("gate-svm-peer-create", ops.svm_peer_create_remote(GATE_SVM, m0.SVM, src_name, target="gate")[0], route="rest-post")
        g2: dict[str, Any] = {}
        if not self.dry:
            g2 = self.svm_peer_record(self.gate_get, GATE_SVM, m0.SVM)
            s2 = self.svm_peer_record(self.get, m0.SVM, GATE_SVM)
            self.bind(f"<uuid-of:{XPEER_SVM}-src>", s2["uuid"])
        self.step("source-svm-peer-accept", ops.svm_peer_accept(f"<uuid-of:{XPEER_SVM}-src>", target=None)[0], route="rest-patch")
        if not self.dry:
            self.wait_peer_state(self.gate_get, "/svm/peers", {"svm.name": GATE_SVM, "peer.svm.name": m0.SVM, "fields": "uuid,state"}, "peered", "the SVM peer (gate side)")
            self.wait_peer_state(self.get, "/svm/peers", {"svm.name": m0.SVM, "peer.svm.name": GATE_SVM, "fields": "uuid,state"}, "peered", "the SVM peer (source side)")
            self.manifest.confirm(sentry, uuid=g2["uuid"], readback=lambda: {"name": XPEER_SVM, "uuid": g2["uuid"]})
            self.manifest._append({"event": "entry", "entry_id": sentry, "src_uuid": s2["uuid"]})  # noqa: SLF001
        self.end(bid)

    def peer_retire(self) -> None:
        """The SVM peer (both records), then the cluster peer (both records): the Teardown_Manifest's own steps, in the manifest's order."""
        bid = "peer-retire"
        if not self.block(bid):
            return
        self.gate_nas_retire()
        if self.dry:
            for label, op in (("svm-peer-delete-gate", ops.on_gate(ops.ontap_delete_svm_peer("<uuid-of:p5m_xpeer_svm>")[0])),
                              ("svm-peer-delete-source", ops.ontap_delete_svm_peer("<uuid-of:p5m_xpeer_svm-src>")[0]),
                              ("cluster-peer-delete-gate", ops.cluster_peer_delete("<uuid-of:p5m_xpeer_cluster>", target="gate")[0]),
                              ("cluster-peer-delete-source", ops.cluster_peer_delete("<uuid-of:p5m_xpeer_cluster-src>", target=None)[0])):
                self.step(label, op, route="rest-delete")
            self.end(bid)
            return
        for kind in ("svm-peer", "cluster-peer"):
            entry = next((e for e in self.manifest.created() if e["kind"] == kind and e.get("target") == "gate" and not e.get("done_at")), None)
            if entry is None:
                continue
            self.manifest.record_delete(entry["entry_id"])
            sides = [{entry["uuid"]: f"<uuid-of:{entry['name']}>"}, {entry.get("src_uuid", ""): f"<uuid-of:{entry['name']}-src>"}]  # gate, then source
            for n, (op_name, step_ops) in enumerate(teardown._real_steps(entry)):  # noqa: SLF001
                for op in step_ops:
                    res = self.step(f"{kind}-delete-{n + 1}", op, route="rest-delete", guard=self.guard(op_name, kind, entry["name"]), bindings=sides[n])
                    if res["outcome"] not in {"ok", "not-found"}:
                        raise SystemExit(f"{kind} delete {n + 1} failed: {res}")
            for _ in range(60):
                if not self.exists(entry):
                    break
                time.sleep(5)
            else:
                raise SystemExit(f"{kind} {entry['name']} is still listed after the delete; stop and look")
            self.manifest.record_done(entry["entry_id"])
        self.end(bid)

    # -- the gate SVM's NAS side (the cross-file-system failback chain) ------------------------------------------------------------------
    def chain_nas(self, dst_svm: str) -> tuple[str, str]:
        if dst_svm == GATE_SVM:
            name = f"<gate-svm-id>.{GATE_FS_ID}.fsx.{m0.REGION}.amazonaws.com"  # one text in plan and run; <gate-svm-id> is bound when the gate DP volume is made
            if not self.dry:
                real, sid = self.state.get("gate_nfs_dns"), self.swaps().get("<gate-svm-id>")
                if real and sid and real != name.replace("<gate-svm-id>", sid):
                    raise SystemExit(f"the gate SVM's NFS DNS name {real!r} is not of the form <svm-id>.<fs-id>.fsx.<region>.amazonaws.com; stop and look")
            return name, GATE_POLICY
        return super().chain_nas(dst_svm)

    def gate_nas(self) -> None:
        """An export policy in the gate SVM for the client, and the gate SVM's NFS name, so the chain can write to the broken-off destination there."""
        bid = "gate-nas"
        if not self.block(bid):
            return
        if not self.dry:
            svm = read_with_backoff(lambda: self.fsx().describe_storage_virtual_machines(StorageVirtualMachineIds=[self.gate_svm_id]),
                                    "FSx describe-storage-virtual-machines")["StorageVirtualMachines"][0]  # fmt: skip
            self.state["gate_nfs_dns"] = svm["Endpoints"]["Nfs"]["DNSName"]
            self.save_state()
        entry = None if self.dry else self.manifest.plan("export-policy", GATE_POLICY, vserver=GATE_SVM, target="gate")
        body = {"name": GATE_POLICY, "svm": {"name": GATE_SVM},
                "rules": [{"clients": [{"match": f"{m0._s('client-ip', 'ip')}/32"}], "protocols": ["nfs"], "ro_rule": ["any"], "rw_rule": ["any"], "superuser": ["any"]}]}  # noqa: SLF001
        res = self.step("gate-export-policy-create", ops.on_gate(ops._rest("POST", "/api/protocols/nfs/export-policies", body=body)), route=m5.ROUTE)  # noqa: SLF001
        if not self.dry:
            if res["outcome"] != "ok":
                self.manifest.abandon(entry)
                raise SystemExit(f"export policy {GATE_POLICY} on the gate SVM failed: {res}")
            rec = self.gate_get("/protocols/nfs/export-policies", {"name": GATE_POLICY, "svm.name": GATE_SVM, "fields": "id,name"})["records"]
            self.manifest.confirm(entry, uuid=str(rec[0]["id"]), readback=lambda: {"name": rec[0]["name"], "uuid": str(rec[0]["id"])})
            self.bind(f"<uuid-of:{GATE_POLICY}>", str(rec[0]["id"]))
        self.end(bid)

    def gate_nas_retire(self) -> None:
        """The gate export policy, before the peers go (no volume of the gate SVM uses it by then)."""
        entry = None if self.dry else next((e for e in self.manifest.created() if e["kind"] == "export-policy" and e["name"] == GATE_POLICY and not e.get("done_at")), None)
        if not self.dry and entry is None:
            return
        if entry is not None:
            self.manifest.record_delete(entry["entry_id"])
        res = self.step("gate-export-policy-delete", ops.on_gate(ops.ontap_delete_export_policy(f"<uuid-of:{GATE_POLICY}>")[0]), route="rest-delete",
                        bindings=None if entry is None else {entry["uuid"]: f"<uuid-of:{GATE_POLICY}>"})  # fmt: skip
        if entry is not None:
            if res["outcome"] not in {"ok", "not-found"}:
                raise SystemExit(f"export policy {GATE_POLICY} delete failed: {res}")
            if self.gate_get("/protocols/nfs/export-policies", {"name": GATE_POLICY, "svm.name": GATE_SVM, "fields": "id"}).get("records"):
                raise SystemExit(f"{GATE_POLICY} is still listed after the delete; stop and look")
            self.manifest.record_done(entry["entry_id"])

    # -- the C arm ----------------------------------------------------------------------------------------------------------------------
    def create_dp_gate(self, tag: str, name: str, size_mb: int) -> float | None:
        entry = None if self.dry else self.manifest.plan("fsx-volume", name, vserver=GATE_SVM, target="gate")
        if not self.dry:  # the plan names the symbol; the run binds it, so the gate maps the real id back (an unbound real id refused the first C pair)
            self.bind("<gate-svm-id>", self.gate_svm_id)
        op = ops.fsx_create_dp_volume(name, "<gate-svm-id>", size_mb, measurement_id=MID)[0]
        t0 = time.monotonic()
        res = self.step(f"{tag}-create-dp-volume", m0.aws_op(*op.argv[1:]), route="fsx-api")
        if self.dry:
            return None
        if res["outcome"] != "ok":
            self.manifest.abandon(entry)
            raise SystemExit(f"create-volume (DP) {name} on the gate file system failed: {res}")
        vol = self.wait_volume(json.loads(res["out"])["Volume"]["VolumeId"])
        self.adopt_volume(entry, name, vol)
        return round(time.monotonic() - t0, 1)

    def create_relationship_x(self, tag: str, src: str, dst: str, schedule: str | None = None) -> float:
        name = m5.rel_name(dst)
        entry = None if self.dry else self.manifest.plan("snapmirror", name, vserver=GATE_SVM, source=src, destination=dst, target="gate",
                                                         source_path=f"{m0.SVM}:{src}", destination_path=f"{GATE_SVM}:{dst}")  # fmt: skip
        if not self.dry:
            self.guard_snapmirror("snapmirror-resync", src, dst)()
        t0 = time.monotonic()
        res = self.step(f"{tag}-snapmirror-create", ops.on_gate(ops.snapmirror_create(m0.SVM, src, GATE_SVM, dst, m5.POLICY, schedule)[0]), route=m5.ROUTE)
        took = round(time.monotonic() - t0, 1)
        if self.dry:
            return took
        if res["outcome"] != "ok":
            self.manifest.abandon(entry)
            raise SystemExit(f"snapmirror create {m0.SVM}:{src} -> {GATE_SVM}:{dst} failed: {res}")
        rec = self.gate_get("/snapmirror/relationships", {"destination.path": f"{GATE_SVM}:{dst}", "fields": "uuid,state"})["records"]
        if len(rec) != 1:
            self.manifest.abandon(entry)
            raise SystemExit(f"expected one relationship to {GATE_SVM}:{dst}, found {len(rec)}; stop and look")
        self.manifest.confirm(entry, uuid=rec[0]["uuid"], readback=lambda: {"name": name, "uuid": rec[0]["uuid"]})
        self.bind(self.rel_symbol(dst), rec[0]["uuid"])
        return took

    def transfer(self, tag: str, dst: str, label: str) -> tuple[float | None, str | None]:
        if not dst.startswith("p5m_m5x_c"):
            return super().transfer(tag, dst, label)
        rel = self.rel_symbol(dst)
        t0 = time.time()
        res = self.step(f"{tag}-{label}", ops.on_gate(ops.snapmirror_transfer(rel)[0]), route=m5.ROUTE)
        if self.dry:
            return None, None
        if res["outcome"] != "ok":
            return None, f"{label}-{res['outcome']}"
        seen, _, err = self.wait_transfer(self.swaps()[rel], t0)
        return (None if err else round(seen - t0, 1)), err

    def delete_relationship_x(self, tag: str, src: str, dst: str) -> None:
        rel = self.rel_symbol(dst)
        entry = None
        if not self.dry:
            entry = next(e for e in self.manifest.created() if e["kind"] == "snapmirror" and e["name"] == m5.rel_name(dst))
            self.manifest.record_delete(entry["entry_id"])
        self.step(f"{tag}-snapmirror-delete-destination", ops.on_gate(ops.snapmirror_delete(rel, destination_only=True)[0]), route=m5.ROUTE,
                  guard=None if self.dry else self.guard_snapmirror("snapmirror-delete", src, dst))  # fmt: skip
        release = ops._rest("DELETE", "/api/private/cli/snapmirror/release", query={"source-path": f"{m0.SVM}:{src}", "destination-path": f"{GATE_SVM}:{dst}"})  # noqa: SLF001
        self.step(f"{tag}-snapmirror-release-source", release, route="cli-passthrough", guard=None if self.dry else self.guard_snapmirror("snapmirror-release", src, dst))
        if not self.dry:
            if self.gate_get("/snapmirror/relationships", {"destination.path": f"{GATE_SVM}:{dst}", "fields": "uuid"}).get("records"):
                raise SystemExit(f"the relationship to {GATE_SVM}:{dst} is still listed after the delete; stop and look")
            self.manifest.record_done(entry["entry_id"])

    def pair(self, arm: str, gib: int, rep: int) -> None:
        if arm != "cross-fs":
            return super().pair(arm, gib, rep)
        s = m5.series(gib)
        dst = xdst_name(gib, rep)
        tag = f"{arm}-s{gib:02d}-r{rep}"
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        timings: dict[str, Any] = {}
        error: dict[str, str] | None = None
        started = m5.iso_utc(m5.utc_now())
        clock: dict[str, float] = {}
        if not self.dry:
            self.order += 1
            self.state["order"] = self.order
            self.save_state()
            self.last_load = self.wait_quiet()
            clock = self.clocks()
        dp = self.create_dp_gate(tag, dst, s.size_mb)
        if dp is not None:
            timings["dp_create_seconds"] = dp
        timings["create_relationship_seconds"] = self.create_relationship_x(tag, s.vol, dst)
        init, err = self.transfer(tag, dst, "initialize")
        if init is not None:
            timings["initialize_seconds"] = init
        error = self.step_error(error, err, "initialize")
        checks = [{"name": "initialized", "ok": init is not None}]
        if error is None:
            self.write_change(tag, s, rep, nfs_dns)
            upd, err = self.transfer(tag, dst, "update")
            if upd is not None:
                timings["update_seconds"] = upd
            error = self.step_error(error, err, "update")
            checks.append({"name": "updated", "ok": upd is not None})
        if m5.chain_applies(arm, gib) and error is None:
            chain_ok, chain_timings, err = self.failback_chain(tag, s, dst, rep, nfs_dns, GATE_SVM)
            timings.update(chain_timings)
            error = self.step_error(error, err, "failback")
            checks.append({"name": "failback_completed", "ok": bool(chain_ok)})
        if not self.dry and error is None:
            rec = self.relationship(self.swaps()[self.rel_symbol(dst)])
            checks.append({"name": "relationship_snapmirrored_and_healthy", "ok": rec.get("state") == "snapmirrored" and rec.get("healthy") is True})
        self.delete_relationship_x(tag, s.vol, dst)
        self.retire_in(tag, dst, GATE_SVM)
        if not self.dry:
            self.finish_pair(arm, gib, rep, started, timings, checks, error, clock, dst, GATE_SVM)
        return None

    def big(self) -> None:
        """A 100 GiB source, then its initialisation and one 100 MiB update to the same SVM and to the gate file system, alternating, four times each (no chain)."""
        bid = "big"
        if not self.block(bid):
            return
        s = m5.series(BIG_GIB)
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        self.cost_check(m5.ab_estimate_usd() * len(BIG_ARMS) * m5.REPS)
        self.cost_begin()
        self.ensure_client(True, bid)
        if not self.dry:
            m5.guards.check_ssd_headroom(capacity_gib=self.baseline["file_system"]["ssd_capacity_gib"], used_gib=self.ssd_used_gib(), recovery_queue_gib=0.0,
                                         planned_gib=2 * s.size_mb / 1024, restore_volume_gib=0.0)  # fmt: skip
        self.once(f"{bid}:volume", lambda: self.create_volume("s100-source", s))
        self.ssm("s100-source-mount", [self.mount_cmd(s, nfs_dns), f"mountpoint -q {s.mnt} && echo mounted"])
        gen = f"{bid}:data"
        if not self.flag(gen):
            if not self.dry:
                self.wait_quiet()
            params = {"profile": s.profile, "file_size_bytes": s.spec.file_size_bytes, "file_count": s.spec.file_count, "files_per_dir": s.spec.files_per_dir,
                      "max_mib_per_s": m5.m1.CLIENT_IO_MIB_S}  # fmt: skip
            res = self.tool("s100-source-generate", "generate", f"{s.mnt}/ds", s.manifest, params, timeout_s=4 * 3600)
            if not self.dry:
                out = self.last_json(res)
                if not out.get("ok"):
                    raise SystemExit(f"dataset generation failed: {res.get('stdout')} {res.get('stderr')}")
                self.state.setdefault("datasets", {})[s.vol] = {"manifest_sha256": out["manifest_sha256"], "files": out["files"]}
            self.set_flag(gen)
        self.ssm("s100-source-sync", ["sync"])
        for rep in range(1, m5.REPS + 1):
            for arm in BIG_ARMS:
                pid = f"{bid}:{rep}:{arm}"
                if self.state.get("blocks", {}).get(pid) == "started":
                    raise SystemExit(f"block {pid} was started and not finished; a pair has no mid-way resume. Look at the Manifest and the relationships, then clear the block by hand")
                if self.block(pid):
                    self.pair(arm, BIG_GIB, rep)
                    self.end(pid)
        self.ssm("s100-final-umount", ["cd /", f"umount {s.mnt} && echo unmounted"])
        self.once(f"{bid}:retire", lambda: self.retire_in("s100-final", s.vol, m5.m0.SVM))
        self.end(bid)

    def ssd_used_gib(self) -> float:
        """SSD in use now (the FSx API's StorageUsed is not reported for ONTAP; ONTAP's aggregate space is the source)."""
        try:
            aggs = self.get("/storage/aggregates", {"fields": "space.block_storage.used"}).get("records", [])
            return round(sum(a["space"]["block_storage"]["used"] for a in aggs) / 1024**3, 1)
        except Exception as exc:  # noqa: BLE001 - fall back to the baseline's figure (the check stays on, with an older number)
            logger.warning("aggregate space read failed (%s); using the baseline's SSD figure", type(exc).__name__)
            return float(self.baseline["ssd_usage"]["storage_used_ssd_gib_approx"])

    def lags(self) -> None:
        """The two 24-hour lags in one window: M5's same-SVM relationship and the cross-file-system relationship, from the same source volume under one write load.

        One window instead of two keeps the gate file system's hours inside the approval estimate; both relationships see the same load, so their
        distributions are compared under one condition (the extra SVM ``p5m_svm2`` and the peers exist during the window, which M5 alone did not have).
        """
        bid = "lags"
        if not self.block(bid):
            return
        self.cost_check(m5.lag_estimate_usd())
        self.cost_begin()
        self.ensure_client(True, "lags")
        s = m5.series(m5.CHAIN_GIB)
        nfs_dns = self.state.get("nfs_dns", "<nfs-dns>")
        tag = "lags"
        if not self.dry:
            self.last_load = self.wait_quiet()
        self.once(f"{bid}:dp-same", lambda: self.create_dp(tag, m5.LAG_DST, m0.SVM, s.size_mb))
        self.once(f"{bid}:dp-cross", lambda: self.create_dp_gate(tag, XLAG_DST, s.size_mb))
        self.once(f"{bid}:rel-same", lambda: self.create_relationship(tag, m0.SVM, s.vol, m0.SVM, m5.LAG_DST, schedule=m5.SCHEDULE))
        self.once(f"{bid}:rel-cross", lambda: self.create_relationship_x(tag, s.vol, XLAG_DST, schedule=m5.SCHEDULE))
        self.once(f"{bid}:init-same", lambda: self.transfer(tag, m5.LAG_DST, "initialize"))
        self.once(f"{bid}:init-cross", lambda: self.transfer(tag, XLAG_DST, "initialize"))
        self.once(f"{bid}:metrics", self.list_metrics_block)
        self.once(f"{bid}:load", lambda: self.start_load(s, nfs_dns))
        self.once(f"{bid}:sample", lambda: self.sample_lags([m5.LAG_DST, XLAG_DST]))
        both = "the same-SVM and the cross-file-system relationships were sampled in the same 24 hours under the same load (one window)"
        self.once(f"{bid}:record-same", lambda: self.write_lag_record(s, m5.LAG_DST, scope=f"same-SVM relationship, no SVM peer; {both}"))
        self.once(f"{bid}:record-cross", lambda: self.write_lag_record(
            s, XLAG_DST, variant="lag-24h-cross-fs", dst_svm=GATE_SVM,
            scope=f"two file systems of one Region (cluster peer and SVM peer); lag_time read on the destination (gate) cluster; {both}"))
        self.ssm(f"{tag}-stop-load", [f"systemctl stop {m5.LOAD_UNIT} || true"])
        self.once(f"{bid}:delete-same", lambda: self.delete_relationship(tag, m0.SVM, s.vol, m0.SVM, m5.LAG_DST))
        self.once(f"{bid}:delete-cross", lambda: self.delete_relationship_x(tag, s.vol, XLAG_DST))
        self.once(f"{bid}:retire-same", lambda: self.retire_in(tag, m5.LAG_DST, m0.SVM))
        self.once(f"{bid}:retire-cross", lambda: self.retire_in(tag, XLAG_DST, GATE_SVM))
        self.end(bid)

    def pair_order(self) -> list[tuple[int, str]]:
        """The A, B, C order, with a pair that was started and not finished (a stop mid-chain cannot be resumed; its objects stay in the Manifest
        for the teardown) left out and run again as an extra repetition under new names (rep 5, 6 ...). Read from the state, so the dry pass and
        the run list the same pairs."""
        blocks = self.state.get("blocks", {})
        order = arm_order()
        lost = [(r, a) for r, a in order if blocks.get(f"ab:{r}:{a}") == "started"]
        return [x for x in order if x not in lost] + [(m5.REPS + i + 1, a) for i, (_, a) in enumerate(lost)]

    def sequence(self) -> None:
        self.order = int(self.state.get("order", 0)) if not self.dry else 0
        saved = self.stages
        self.stages = [x for x in saved if x in {"stack", "base", "source", "svm"}]
        super().sequence()
        self.stages = saved
        if "peer" in saved:
            self.peer()
        if "gate-nas" in saved:
            self.gate_nas()
        if "abc" in saved:
            for rep, arm in self.pair_order():
                self.ab(rep, arm)
        if "big" in saved:
            self.big()
        if "lags" in saved:
            self.lags()
        if "peer-retire" in saved:
            self.peer_retire()
        self.stages = [x for x in saved if x in {"force", "svm-retire", "lag", "final"}]
        super().sequence()
        self.stages = saved


def main(argv: list[str] | None = None) -> int:
    """Same command line as M5 (``dry-run``, ``run``, ``status``, ``inspect``, ``export``, ``teardown``, ``verify``) with this module's class, stages and arm order."""
    m5.M5 = M5X  # type: ignore[misc,assignment]
    m5.MID, m5.DATE, m5.STACK = MID, DATE, STACK
    m5.parse_stages = parse_stages  # type: ignore[assignment]
    m5.arm_order = arm_order  # type: ignore[assignment]
    return m5.main(argv)


if __name__ == "__main__":
    sys.exit(main())
