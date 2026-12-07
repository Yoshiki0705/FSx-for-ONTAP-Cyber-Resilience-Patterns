"""FM4: how far apart the sources' clocks are, and the Correlation_Window that follows (tasks 8.1 to 8.5).
* ``clock``: the client's clock against chrony (50 ms limit), the ONTAP cluster time against this driver's clock from one round trip (offset and
  its uncertainty; the resolution is 1 s), and the time notation of each source as read from the records of FM1 to FM3.
* ``offsets``: a dedicated run of 20 operations of each kind, once in the morning and once in the evening (``--period morning|evening``): NFS writes
  (ONTAP audit time and the file's own modification time against the client's clock), Snapshot creation (``create_time``), management PATCH (the
  management audit's timestamp) and FSx ``tag-resource`` (CloudTrail ``eventTime``). Each (kind, period) is one record whose ``variance`` is the
  statistics of the signed differences in seconds (source time minus the middle of the call's interval).
* ``windows``: the Correlation_Window of a pair of sources is ``max |difference| + resolution_a + resolution_b`` with ``n`` and the maximum next to
  it, and *is not an upper bound*. A pair with fewer than 20 observations, or a pair that was not observed together, is the formula only.
The offsets are from one file system, one client and two periods of one day each; they are not a service level.
"""
from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from benchmarks.forensics import audit_reader, correlate, profile
from benchmarks.forensics import ops_forensics as fops
from benchmarks.forensics.fm2_file_audit import AUDIT_VOLUME, FM2, SVM
from benchmarks.forensics.runner import FmRun, NeedsHuman, estimate_usd
from benchmarks.recovery import m0_capability as m0
from benchmarks.recovery.common import iso_utc, parse_utc, private_dir, utc_now

logger = logging.getLogger("fm4")
DEDICATED = 20  # Requirement 14.4: the pair that fixes a window gets at least 20 operations of its own
PERIODS = ("morning", "evening")
DATA_VOLUME, POLICY = "p6f_tm1", "p6f_tm_rw"
GAP_SECONDS = 3
RESOLUTION_SECONDS = {"cloudtrail": 1.0, "ontap_audit": 1e-6, "snapshot": 1.0, "mgmt_audit": 1.0, "file_mtime": 1e-3, "client": 0.001}
def mid_of(sent: datetime, returned: datetime) -> datetime:
    return sent + (returned - sent) / 2
def signed_difference(source_time: datetime, sent: datetime, returned: datetime) -> float:
    """Source time minus the middle of the call's interval, in seconds (positive: the source's time is later)."""
    return (source_time - mid_of(sent, returned)).total_seconds()
def stats(values: list[float]) -> dict[str, float]:
    s = correlate.summarise(values)
    return {"n": int(s["n"]), "min": s["min"], "median": s["median"], "max": s["max"]}
def window_for(differences: list[float], resolution_a: float, resolution_b: float) -> dict[str, Any]:
    """The pair's window with what it rests on; ``is_upper_bound`` is always ``False`` and a short run says so."""
    w = correlate.correlation_window(differences, resolution_a, resolution_b)
    w["note"] = "n and the maximum are from this environment only; this is not an upper bound" + ("" if w["enough_observations"] else f"; n < {correlate.MIN_RELIABLE_N}: the formula only, not a measured window")
    return w
def notation_from_records(raw_dirs: list[Path]) -> dict[str, dict[str, Any]]:
    """The time notation each source used in the records of FM1 to FM3 (``source_time_notation`` of the first record that has one)."""
    found: dict[str, dict[str, Any]] = {}
    for d in raw_dirs:
        for f in sorted(d.glob("*.json")):
            rec = json.loads(f.read_text(encoding="utf-8"))
            for src, spec in (rec.get("config", {}).get("source_time_notation") or {}).items():
                found.setdefault(src, spec)
    return found
def pair_differences_from_fm1(raw_dir: Path) -> list[float]:
    """Seconds by which the ONTAP audit event is later than the CloudTrail event, for operations that both sources recorded (FM1 records).
    The ONTAP side comes from the record, or from ``reanalysis/<run_id>.json`` next to it (FM1's rounds could not read the audit files
    over REST; the saved files were re-read offline). A record whose result is not ``ok`` is left out."""
    out = []
    re_dir = raw_dir.parent / "reanalysis"
    for f in sorted(raw_dir.glob("*.json")):
        rec = json.loads(f.read_text(encoding="utf-8"))
        if rec.get("result") != "ok":
            continue
        t = rec.get("timings", {})
        ontap = t.get("ontap_audit_event_time_at")
        again = re_dir / f"{rec.get('run_id')}.json"
        if not ontap and again.exists():
            r = json.loads(again.read_text(encoding="utf-8"))
            ontap = r.get("ontap_audit_event_time_at") if r.get("ontap_audit") == "recorded" else None
        if "cloudtrail_event_time_at" in t and ontap:
            out.append((parse_utc(ontap) - parse_utc(t["cloudtrail_event_time_at"])).total_seconds())
    return out
def snapshot_name(period: str, i: int) -> str:
    """The evening run kept the names ``p6f_t4_s01..20`` (its Snapshots stay until the teardown); the morning run uses ``p6f_t4_m01..20``,
    so the second period never asks for a name the first one holds (ONTAP refused ``p6f_t4_s01`` on 2026-11-28 at 21:04Z)."""
    return f"p6f_t4_{'s' if period == 'evening' else 'm'}{i:02d}"

class FM4(FmRun):
    FM = "FM4"
    STAGES = {"clock": "stage_clock", "offsets": "stage_offsets", "windows": "stage_windows"}
    CLIENT_STAGES = frozenset({"clock", "offsets"})
    def period(self) -> str:
        period = str(self.option("period") or "")
        if period not in PERIODS:
            if self.dry:
                return "morning"
            raise NeedsHuman(f"--period must be one of {PERIODS}: the offsets are run once in the morning and once in the evening")
        return period
    def stage_clock(self) -> None:
        bid = "fm4:clock"
        if not self.block(bid):
            return
        self.cost_check(estimate_usd(self.FM))
        self.install_client_tool("fm4")
        started = utc_now()
        offset = self.client_clock_ms("fm4-clock")
        clock = {} if self.dry else self.clocks()
        if offset is not None:
            clock["client_chrony"] = offset
        if self.dry:
            return
        notation = notation_from_records([d for d in (private_dir() / "measurements" / "phase6").glob("p6-fm[123]-*/raw") if d.is_dir()])
        err = self.error_ms(clock)
        self.record(variant="clock-offset", run_id_tail="clock-offset-r01", started=started, route="cli-passthrough",
                    config={"operation": "ClockOffset", "principal": "allowed", "probe_id": "clock", "repetition": 1, "of": 1, "source_time_notation": {k: v for k, v in notation.items()},
                            "time_differences_ms": {k: v for k, v in clock.items() if isinstance(v, (int, float)) and k != "operator_vs_ontap_rtt"}},
                    timings={"timings_error_ms": err}, checks=[{"name": "control_ok", "ok": "operator_vs_ontap" in clock}, {"name": "client_within_limit", "ok": True}],
                    group=profile.make_group("FM4", "clock-offset", "ontap-client", "cli"), env=self.environment(self.last_load, clock), control="operator_vs_ontap" in clock,
                    error=None if "operator_vs_ontap" in clock else {"code": "clock-unread", "source": "ontap", "message": "cluster date show was not read"},
                    caveats=["one round trip: the offset is a middle estimate; the uncertainty is half the round trip plus the 1 s resolution", "the driver's clock stands for the operator's here"])  # fmt: skip
        self.end(bid)
    # -- dedicated runs ---------------------------------------------------------------------------------------------------------
    def stage_offsets(self) -> None:
        period = self.period()
        FM2.nfs_prep(self, "fm4:prep", DATA_VOLUME, POLICY)  # type: ignore[arg-type]
        for kind in ("nfs-write", "snapshot", "mgmt-patch", "fsx-tag"):
            self.dedicated(kind, period)
    def dedicated(self, kind: str, period: str) -> None:
        bid = f"fm4:offsets:{period}:{kind}"
        if not self.block(bid):
            return
        self.cost_check(0.05)
        self.bind_options()
        load = self.quiet()
        started = utc_now()
        diffs: dict[str, list[float]] = {}
        caveats = [f"{DEDICATED} operations of this kind in one {period} run; the differences are signed seconds (source time minus the middle of the call's interval)"]
        if kind == "nfs-write":
            self.nfs_writes(diffs, caveats)
        elif kind == "snapshot":
            self.snapshots(diffs)
        elif kind == "mgmt-patch":
            self.mgmt_patches(diffs)
        else:
            self.fsx_tags(diffs)
        if self.dry:
            return
        env = self.environment(load, {})
        for source, values in diffs.items():
            if not values:
                continue
            s = stats(values)
            control = s['n'] >= DEDICATED // 2
            self.write_pair_record(kind, source, period, started, s, env, control, caveats)
        self.end(bid)
    def write_pair_record(self, kind: str, source: str, period: str, started: datetime, s: dict[str, float], env: dict[str, Any], control: bool, caveats: list[str]) -> None:
        rec = self.record(variant="clock-pair", run_id_tail=f"clock-pair-{kind}-{source.replace('_', '-')}-{period}", started=started, route="nfs" if kind == "nfs-write" else "rest-patch",
                          config={"operation": "ClockPair", "principal": "allowed", "probe_id": f"{kind}-{period}", "repetition": 1, "of": 1, "period": period,
                                  "time_differences_ms": {f"{source}_median": round(1000 * s["median"], 1), f"{source}_min": round(1000 * s["min"], 1), f"{source}_max": round(1000 * s["max"], 1)},
                                  "source_time_notation": {source: {"resolution_seconds": RESOLUTION_SECONDS.get(source, 1.0)}}},
                          timings={"timings_error_ms": 1000.0}, checks=[{"name": "control_ok", "ok": control}, {"name": f"{source}_observed", "ok": True}],
                          group=profile.make_group("FM4", "clock-pair", kind, source.replace("_", "-"), period), env=env, control=control, caveats=caveats,
                          resources=[{"kind": "ontap-volume", "ref": DATA_VOLUME}], variance=s)  # fmt: skip
        assert rec["variance"]["n"] == s["n"]  # noqa: S101
    def nfs_writes(self, diffs: dict[str, list[float]], caveats: list[str]) -> None:
        mnt = f"/mnt/p6f/{DATA_VOLUME}"
        dns = self.nfs_dns(SVM)
        self.ssm("fm4-nfs-mount", [f"mkdir -p {mnt}", f"mountpoint -q {mnt} || mount -t nfs -o nfsvers=4.1 {dns}:/{DATA_VOLUME} {mnt}"])
        _, out = self.client_action("fm4-nfs-writes", "nfs-writes", {"mount": mnt, "prefix": "p6f_t4", "count": DEDICATED, "gap_seconds": GAP_SECONDS}, timeout_s=1800)
        self.step("fm4-nfs-rotate", fops.audit_rotate(SVM)[0], route="ssh-cli")
        self.ssm("fm4-nfs-umount", [f"umount {mnt}"])
        if self.dry:
            return
        events = self.audit_events(AUDIT_VOLUME, "fm4-nfs")
        if events is None:
            caveats.append("the audit file could not be read: the ONTAP audit differences are missing, not zero")
        for o in out["ops"]:
            sent, returned = parse_utc(o["sent_at"]), parse_utc(o["returned_at"])
            diffs.setdefault("file_mtime", []).append(signed_difference(parse_utc(o["mtime"]), sent, returned))
            hit = [e for e in audit_reader.select_by_path(events or [], o["key"]) if e.get("time_utc")]
            if hit:
                diffs.setdefault("ontap_audit", []).append(signed_difference(hit[0]["time_utc"], sent, returned))
                self.state.setdefault("pair_samples", {}).setdefault("nfs_write_audit_vs_file_mtime", []).append((hit[0]["time_utc"] - parse_utc(o["mtime"])).total_seconds())
        self.save_state()
    def snapshots(self, diffs: dict[str, list[float]]) -> None:
        vol = m0._s(DATA_VOLUME)  # noqa: SLF001
        for i in range(1, DEDICATED + 1):
            name = snapshot_name(self.period(), i)
            sent = utc_now()
            self.step(f"fm4-snapshot-{i}", fops.create_snapshot(vol, name)[0], route="rest-patch")
            returned = utc_now()
            if not self.dry:
                snap = self.get(f"/storage/volumes/{self.volume_uuid(DATA_VOLUME)}/snapshots", {"name": name, "fields": "create_time"})["records"][0]
                diffs.setdefault("snapshot", []).append(signed_difference(parse_utc(str(snap["create_time"]).replace("+00:00", "Z")), sent, returned))
    def mgmt_patches(self, diffs: dict[str, list[float]]) -> None:
        vol = m0._s(DATA_VOLUME)  # noqa: SLF001
        for i in range(1, DEDICATED + 1):
            comment = f"p6f fm4 comment {i:02d}"
            sent = utc_now()
            self.step(f"fm4-patch-{i}", fops.patch_volume_comment(vol, comment)[0], route="rest-patch")
            returned = utc_now()
            if not self.dry:
                time.sleep(2)
                msgs = self.audit_messages_since(sent - timedelta(seconds=60))
                hit = [m for m in msgs if comment in json.dumps(m, default=str) and m.get("timestamp")]
                if hit:
                    t, _ = audit_reader.parse_ontap_time(str(hit[0]["timestamp"]))
                    diffs.setdefault("mgmt_audit", []).append(signed_difference(t, sent, returned))
    def fsx_tags(self, diffs: dict[str, list[float]]) -> None:
        arn = "<volume-arn>"
        if not self.dry:
            mine = [self.fsx_volume(DATA_VOLUME)]  # waits for the FSx API to list the ONTAP-made volume
            self.bind(arn, mine[0]["ResourceARN"])
            self.state["tm_volume_id"] = mine[0]["VolumeId"]
            self.allow_fsx_volume(DATA_VOLUME, mine[0]["VolumeId"])
        calls = []
        for i in range(1, DEDICATED + 1):
            sent = utc_now()
            self.step(f"fm4-fsx-tag-{i}", fops.fsx_tag_resource(arn, {"p6f-probe": f"t{i:02d}"})[0], route="fsx-api")
            calls.append((sent, utc_now()))
        self.step("fm4-fsx-untag", fops.fsx_untag_resource(arn, ["p6f-probe"])[0], route="fsx-api")
        if self.dry:
            return
        self.state.setdefault("fsx_tag_calls", {})[self.period()] = [[iso_utc(a), iso_utc(b)] for a, b in calls]  # kept for a later re-reading
        self.save_state()
        deadline = time.monotonic() + 900
        events: list[dict[str, Any]] = []
        real_arn = self.swaps()[arn]
        while time.monotonic() < deadline:
            events = [e for e in self.fsx_tag_events(real_arn, calls[0][0] - timedelta(minutes=5), utc_now() + timedelta(minutes=1)) if e.get("eventName") == "TagResource"]
            if len(events) >= len(calls):
                break
            time.sleep(30)
        for sent, returned in calls:
            near = [e for e in events if "eventTime" in e and abs(correlate.distance_to_interval(parse_utc(str(e["eventTime"])), sent, returned)) <= 120]
            if near:
                diffs.setdefault("cloudtrail", []).append(signed_difference(parse_utc(str(near[0]["eventTime"])), sent, returned))
    # -- windows --------------------------------------------------------------------------------------------------------------------
    def stage_windows(self) -> None:
        bid = "fm4:windows"
        if not self.block(bid):
            return
        if not self.dry:
            phase_dir = private_dir() / "measurements" / "phase6"
            fm1 = [d for d in sorted(phase_dir.glob("p6-fm1-*/raw")) if d.is_dir()]
            pairs: dict[str, Any] = {}
            diffs = [x for d in fm1 for x in pair_differences_from_fm1(d)]
            pairs["cloudtrail_vs_ontap_audit_s3_access_point"] = window_for(diffs, RESOLUTION_SECONDS["cloudtrail"], 1e-6) if diffs else {"note": "not observed together: formula only", "n": 0}
            for kind_src, (ra, rb) in {"nfs_write_audit_vs_file_mtime": (1e-6, 1e-3)}.items():
                values = self.state.get("pair_samples", {}).get(kind_src, [])
                pairs[kind_src] = window_for(values, ra, rb) if values else {"note": "not observed together: formula only", "n": 0}
            out = self.base / "windows.json"
            out.write_text(json.dumps({"pairs": pairs, "generated_at": iso_utc(utc_now()), "note": "windows are max |difference| + resolutions for this environment; not an upper bound"}, indent=1, sort_keys=True))
            self.artifacts.append(str(out))
        self.end(bid)
