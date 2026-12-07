"""FM3: what the management plane records (tasks 4.1, 4.2, 7.1 to 7.4).
* ``capability``: the reads of Requirement 8.2, one each, with the status and the ONTAP error code (the control is ``GET /api/cluster``), and **exactly
  one** ``PATCH /api/security/audit`` with the values that were just read (the maintainer approved it on 2026-11-20): the record says whether ONTAP
  accepted or refused it, and whether the settings are the same afterwards. It is never repeated (O-9); a refusal is a result.
* ``probes``: four rounds of a change (volume comment, Snapshot) and a read (REST GET, CLI ``show``) on ``p6f_mgmt1``; before and after each, the new records of
  ``/api/security/audit/messages`` and of EMS are taken, and the new records that carry the operation's unique value are its record. A change is the control of a read.
* ``fsxapi``: ``tag-resource`` and ``untag-resource`` on the volume and what ``cloudtrail lookup-events`` shows for it, against the ONTAP REST change that
  should not appear there (two management planes, two sources).
* ``login``: the test account ``p6f_audit_user`` with four good logins and at most three failed ones (``fsxadmin`` is never used for a failure, and the lock
  threshold is read first); then the account is deleted.
* ``ems``: EMS destinations and a page of events, read only; no destination is created (D-18).
Tiers: every ONTAP REST shape here (the messages path, the field names, the lock threshold field) is ``hypothesis`` until the first run.
"""
from __future__ import annotations

import json
import logging
import secrets
import time
from datetime import datetime, timedelta
from typing import Any

from benchmarks.forensics import audit_reader, correlate, profile
from benchmarks.forensics import ops_forensics as fops
from benchmarks.forensics.runner import (
    AUDIT_PATCH_PLACEHOLDER,
    GIB_BYTES,
    ROUND_ALLOWANCE_USD,
    FmRun,
    NeedsHuman,
    estimate_usd,
)
from benchmarks.recovery import m0_capability as m0
from benchmarks.recovery import ontap as ontap_mod
from benchmarks.recovery import ops
from benchmarks.recovery.common import iso_utc, parse_utc, utc_now

logger = logging.getLogger("fm3")
ROUNDS = 4
SVM = fops.SVM
VOLUME = "p6f_mgmt1"
ACCOUNT = "p6f_audit_user"
LOOKUP_POLL_SECONDS = 30
LOOKUP_LIMIT_SECONDS = 15 * 60
SETTLE_SECONDS = 20
GOOD_LOGINS, MAX_FAILED = 4, 3
#: The reads of Requirement 8.2, one each: (label, path, query). ``GET /api/cluster`` is the control.
CAPABILITY_READS: tuple[tuple[str, str, dict[str, str]], ...] = (
    ("control-cluster", "/api/cluster", {"fields": "name"}),
    ("security-audit", "/api/security/audit", {"fields": "*"}),
    ("audit-messages", "/api/security/audit/messages", {"max_records": "5"}),
    ("ems-events", "/api/support/ems/events", {"max_records": "5"}),
    ("ems-destinations", "/api/support/ems/destinations", {"fields": "*"}),
    ("audit-destinations", "/api/security/audit/destinations", {"fields": "*"}),
)
def records_with(token: str, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The new records that carry ``token`` (a unique comment, a Snapshot name, a volume name)."""
    return [r for r in records if token in json.dumps(r, sort_keys=True, default=str)]
def login_records(account: str, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The audit messages of a login by ``account``: messages whose ``user`` is the account. A message of another user that only names it
    (fsxadmin's POST that created it) is not its login; the first runs counted that one as the first good login's record."""
    return [r for r in records if r.get("user") == account]


def same_settings(before: dict[str, Any], after: dict[str, Any]) -> bool:
    keys = {k for k in {*before, *after} if not k.startswith("_")}
    return all(before.get(k) == after.get(k) for k in keys)
def settings_of(out: dict[str, Any]) -> dict[str, Any]:
    """The values ``GET /api/security/audit`` returned, without links."""
    return {k: v for k, v in (out or {}).items() if not k.startswith("_")}
WINDOW_LEAD_SECONDS = 60  # the audit window of one probe starts this long before it (ONTAP's clock and ours differ by well under this)


def make_password() -> str:
    """A random password that meets ONTAP's complexity rule: letters and digits of both cases are always present (FM1's CIFS
    user, made from ``token_urlsafe`` alone, was refused with "does not meet the password complexity requirements")."""
    return secrets.token_urlsafe(18).replace("-", "x").replace("_", "y") + "Qz7"


class FM3(FmRun):
    FM = "FM3"
    STAGES = {"capability": "stage_capability", "probes": "stage_probes", "fsxapi": "stage_fsxapi", "login": "stage_login", "ems": "stage_ems"}
    CLIENT_STAGES = frozenset()
    # -- capability, the no-op PATCH ------------------------------------------------------------------------------------------------
    def stage_capability(self) -> None:
        bid = "fm3:capability"
        if not self.block(bid):
            return
        self.cost_check(estimate_usd(self.FM))
        started = utc_now()
        results: dict[str, dict[str, Any]] = {}
        for label, path, query in CAPABILITY_READS:
            results[label] = self.step(f"capability-{label}", ops.Op("ontap-rest", method="GET", path=path, query=query), route="rest-patch")
        before = self.step("audit-before", fops.security_audit_read()[0], route="rest-patch")
        # ``sent`` is saved *before* the PATCH goes out: a run that died between the PATCH and its record must not send it again (O-9). Dry-run and run read the
        # same flag, so the plan of a restart does not list the PATCH either.
        already_sent = bool(self.state.get("audit_patch", {}).get("sent"))
        if not self.dry and not already_sent:
            self.state["audit_patch"] = {"current": settings_of(self.read_json(before)), "done": False, "sent": True}
            self.save_state()
        patch = None
        if not already_sent:
            patch = self.step("audit-noop-patch", fops.security_audit_patch(AUDIT_PATCH_PLACEHOLDER)[0], route="rest-patch", expect_refusal=True,
                              send_body=None if self.dry else self.state["audit_patch"]["current"])  # fmt: skip
        after = self.step("audit-after", fops.security_audit_read()[0], route="rest-patch")
        if not self.dry:
            self.state["audit_patch"]["done"] = True  # never again, accepted, refused or unanswered
            self.save_state()
            self.write_capability_records(started, results, patch, settings_of(self.read_json(before)), settings_of(self.read_json(after)))
        self.end(bid)
    def write_capability_records(self, started: datetime, results: dict[str, dict[str, Any]], patch: dict[str, Any] | None, before: dict[str, Any], after: dict[str, Any]) -> None:
        env = self.environment(self.last_load, {})
        control = results["control-cluster"]["outcome"] == "ok"
        for label, res in results.items():
            ok = res["outcome"] == "ok"
            checks = [{"name": "control_ok", "ok": control}, {"name": "read_accepted" if ok else "read_refused", "ok": True}]
            config = {"operation": "Get", "principal": "allowed", "probe_id": label, "repetition": 1, "of": 1}
            self.record(variant="capability-probe", run_id_tail=f"capability-probe-{label}-r01", started=started, route="rest-patch", config=config, timings={}, checks=checks,
                        group=profile.make_group("FM3", "capability-probe", label, "rest-patch"), env=env, control=control, purpose="capability-probe",
                        caveats=[f"outcome={res['outcome']}", f"http_status={res.get('http_status')}", f"ontap_code={res.get('ontap_code')}", "n=1; fsxadmin"], result="ok")
        patch_name = "patch_result_unknown" if patch is None else ("patch_accepted" if patch["outcome"] == "ok" else "patch_refused")
        patch = patch or {"outcome": "sent in an earlier run that did not finish; its answer was not recorded"}
        names = [{"name": "control_ok", "ok": control}, {"name": patch_name, "ok": True},
                 {"name": "settings_unchanged" if same_settings(before, after) else "settings_changed", "ok": True}]  # fmt: skip
        self.record(variant="capability-noop-patch", run_id_tail="capability-noop-patch-r01", started=started, route="rest-patch",
                    config={"operation": "Patch", "principal": "allowed", "probe_id": "security-audit", "repetition": 1, "of": 1}, timings={}, checks=names,
                    group=profile.make_group("FM3", "capability-noop-patch", "security-audit", "rest-patch"), env=env, control=control, purpose="capability-probe",
                    caveats=[f"outcome={patch['outcome']}", f"http_status={patch.get('http_status')}", f"ontap_code={patch.get('ontap_code')}", "one write with the values just read (approved 2026-11-20); not repeated (O-9)"], result="ok")
    # -- changes and reads on p6f_mgmt1 ---------------------------------------------------------------------------------------------
    def stage_probes(self) -> None:
        bid = "fm3:probes-prep"
        if self.block(bid):
            self.cost_check(estimate_usd(self.FM))
            self.make_volume(VOLUME, SVM, GIB_BYTES)
            self.end(bid)
        for n in range(1, ROUNDS + 1):
            self.probe_round(n)
    def mgmt_snapshot(self, since: datetime) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """``(audit messages from since on, EMS events)`` as they are now (reads). The before and after reads of one probe pass the
        same ``since``, so the multiset difference holds the probe's own new records."""
        msgs = self.audit_messages_since(since)
        ems = self.get("/support/ems/events", {"max_records": "500", "order_by": "time desc"}).get("records", [])
        return msgs, ems
    def probe_round(self, n: int) -> None:
        bid = f"fm3:probes:round:{n}"
        if not self.block(bid):
            return
        self.cost_check(ROUND_ALLOWANCE_USD)
        load = self.quiet()
        started = utc_now()
        vol = m0._s(VOLUME)  # noqa: SLF001
        comment, snap = f"p6f fm3 comment r{n}", f"p6f_fm3_s{n}"
        plan = (
            ("change", "Patch", comment, fops.patch_volume_comment(vol, comment)[0]),
            ("change", "Snapshot", snap, fops.create_snapshot(vol, snap)[0]),
            ("read", "Get", VOLUME, ops.Op("ontap-rest", method="GET", path=f"/api/storage/volumes/{vol}", query={"fields": "name,comment"})),
            ("read", "CliShow", VOLUME, ops.Op("ssh-cli", command=f"volume show -vserver {SVM} -volume {VOLUME}")),
        )  # fmt: skip
        observed: list[dict[str, Any]] = []
        ems_all: list[dict[str, Any]] = []
        for kind, name, token, op in plan:
            window = utc_now() - timedelta(seconds=WINDOW_LEAD_SECONDS)
            b_msgs, b_ems = ([], []) if self.dry else self.mgmt_snapshot(window)
            sent = utc_now()
            self.step(f"fm3-r{n}-{name.lower()}", op, route="rest-patch" if op.kind == "ontap-rest" else "cli-passthrough")
            returned = utc_now()
            if self.dry:
                continue
            time.sleep(SETTLE_SECONDS)
            a_msgs, a_ems = self.mgmt_snapshot(window)
            new_msgs, new_ems = audit_reader.new_since(b_msgs, a_msgs), audit_reader.new_since(b_ems, a_ems)
            observed.append({"kind": kind, "name": name, "token": token, "sent": sent, "returned": returned, "hits": records_with(token, new_msgs), "n_new_messages": len(new_msgs)})
            ems_all += new_ems
        if self.dry:
            return
        env = self.environment(load, {})
        control = all(bool(o["hits"]) for o in observed if o["kind"] == "change")  # a change is the control of a read
        for o in observed:
            hits = o["hits"]
            variant = "mgmt-audit-change" if o["kind"] == "change" else "mgmt-audit-read"
            checks = [{"name": "control_ok", "ok": control}, {"name": "mgmt_audit_recorded" if hits else "mgmt_audit_not_recorded", "ok": True}]
            timings: dict[str, Any] = {"probe_sent_at": iso_utc(o["sent"]), "probe_returned_at": iso_utc(o["returned"]), "timings_error_ms": 1000.0}
            diffs: dict[str, float] = {}
            if hits and hits[0].get("timestamp"):
                try:
                    t, _ = audit_reader.parse_ontap_time(str(hits[0]["timestamp"]))
                    timings["mgmt_audit_time_at"] = iso_utc(t)
                    diffs["mgmt_audit_time_outside_interval_ms"] = round(1000 * correlate.distance_to_interval(t, o["sent"], o["returned"]), 1)
                except audit_reader.AuditReadError:
                    pass
            config = {"operation": o["name"], "principal": "allowed", "probe_id": o["token"][:40], "repetition": n, "of": ROUNDS, "audit_messages_new": o["n_new_messages"],
                      "fields_observed": {"mgmt_audit": sorted({k for h in hits for k in h})}, "time_differences_ms": diffs}  # fmt: skip
            self.record(variant=variant, run_id_tail=f"{variant}-{o['name'].lower()}-r{n:02d}", started=started, route="rest-patch" if o["name"] != "CliShow" else "cli-passthrough",
                        config=config, timings=timings, checks=checks, group=profile.make_group("FM3", variant, o["name"], "rest"), env=env, control=control,
                        error=None if control else {"code": "control-failed", "source": "script", "message": "a change was not found in the management audit"},
                        caveats=["the record is the new messages that carry the operation's unique value; shapes of /api/security/audit/messages are hypothesis"], resources=[{"kind": "ontap-volume", "ref": VOLUME}])
        names = sorted({str(e.get("name") or e.get("message", {}).get("name") or "?") for e in ems_all})
        self.record(variant="ems-diff", run_id_tail=f"ems-diff-r{n:02d}", started=started, route="rest-patch",
                    config={"operation": "EmsDiff", "principal": "allowed", "probe_id": f"p6f_fm3_r{n}", "repetition": n, "of": ROUNDS, "ems_event_names": names}, timings={}, env=env,
                    checks=[{"name": "control_ok", "ok": control}, {"name": "ems_event_appeared" if ems_all else "ems_no_new_event", "ok": True}],
                    group=profile.make_group("FM3", "ems-diff", "round", "rest"), control=control, caveats=["EMS events that appeared during the round's four operations"])
        self.end(bid)
    # -- the FSx management plane -----------------------------------------------------------------------------------------------------
    def stage_fsxapi(self) -> None:
        bid = "fm3:fsxapi"
        if not self.block(bid):
            return
        self.cost_check(ROUND_ALLOWANCE_USD * ROUNDS)
        if not self.dry:
            self.state["fsx_calls"] = []  # a restarted block calls all rounds again; a stopped attempt's calls are not records
        arn = "<volume-arn>"
        if not self.dry:
            mine = [self.fsx_volume(VOLUME)]  # waits for the FSx API to list the ONTAP-made volume; NeedsHuman when it never does
            self.bind("<volume-arn>", mine[0]["ResourceARN"])
            self.state["volume_id"] = mine[0]["VolumeId"]
            self.allow_fsx_volume(VOLUME, mine[0]["VolumeId"])
        for n in range(1, ROUNDS + 1):
            sent = utc_now()
            self.step(f"fm3-fsx-tag-{n}", fops.fsx_tag_resource(arn, {"p6f-probe": str(n)})[0], route="fsx-api")
            self.step(f"fm3-fsx-untag-{n}", fops.fsx_untag_resource(arn, ["p6f-probe"])[0], route="fsx-api")
            if not self.dry:
                self.state.setdefault("fsx_calls", []).append({"n": n, "sent": iso_utc(sent), "returned": iso_utc(utc_now())})
                self.save_state()
        if not self.dry:
            self.write_fsx_records()
        self.end(bid)
    def lookup_events(self) -> list[dict[str, Any]]:
        """The tag and untag events of the test volume (management events; by event name and ARN), polled every 30 s up to 15 minutes
        until there are 8 (4 tag, 4 untag)."""
        calls = self.state["fsx_calls"]
        start = parse_utc(calls[0]["sent"]) - timedelta(minutes=5)
        arn = self.swaps()["<volume-arn>"]
        deadline = time.monotonic() + LOOKUP_LIMIT_SECONDS
        while True:
            events = self.fsx_tag_events(arn, start, utc_now() + timedelta(minutes=1))
            if len(events) >= 2 * ROUNDS or time.monotonic() > deadline:
                return events
            time.sleep(LOOKUP_POLL_SECONDS)
    def write_fsx_records(self) -> None:
        events = self.lookup_events()
        env = self.environment(self.last_load, {})
        for call in self.state["fsx_calls"]:
            sent, returned = parse_utc(call["sent"]), parse_utc(call["returned"])
            near = [e for e in events if e.get("eventName") in {"TagResource", "UntagResource"} and "eventTime" in e
                    and abs(correlate.distance_to_interval(parse_utc(str(e["eventTime"])), sent, returned)) <= 120]  # fmt: skip
            timings: dict[str, Any] = {"probe_sent_at": call["sent"], "probe_returned_at": call["returned"], "timings_error_ms": 1000.0}
            if near:
                timings["cloudtrail_event_time_at"] = iso_utc(parse_utc(str(near[0]["eventTime"])))
            checks = [{"name": "control_ok", "ok": True}, {"name": "fsx_event_recorded" if near else "fsx_event_not_recorded", "ok": True}]
            fields = sorted({k for e in near for k in ("userIdentity", "sourceIPAddress", "eventTime", "requestParameters") if e.get(k) is not None})
            self.record(variant="fsx-api-change", run_id_tail=f"fsx-api-change-tag-r{call['n']:02d}", started=sent, route="fsx-api",
                        config={"operation": "TagResource", "principal": "allowed", "probe_id": f"p6f-probe-{call['n']}", "repetition": call["n"], "of": ROUNDS, "fields_observed": {"cloudtrail": fields}},
                        timings=timings, checks=checks, group=profile.make_group("FM3", "fsx-api-change", "tag", "fsx-api"), env=env, control=True,
                        caveats=["lookup-events (management events, 90 days) and the existing trail's management-event files are the sources; the ONTAP REST change of the probes stage is not an FSx API call"],
                        resources=[{"kind": "ontap-volume", "ref": VOLUME}])  # fmt: skip
    # -- login probe ----------------------------------------------------------------------------------------------------------------
    def login_client(self, password: str) -> ontap_mod.RecoveryOntapClient:
        return ontap_mod.RecoveryOntapClient(management_endpoint=self.mgmt, secret_arn="unused", credentials={"username": ACCOUNT, "password": password},
                                             http=ontap_mod.build_direct_pool(self.mgmt, self._fingerprint()), job_timeout_seconds=60)  # fmt: skip
    def login_tail(self) -> str:
        """``""`` for the first login measurement, ``-a<k>`` for a later one: records are never overwritten, and the first run's records stay
        (it read no lock threshold and made no failed login)."""
        k = int(self.state.get("login_attempt", 1))
        return "" if k == 1 else f"-a{k}"
    def stage_login(self) -> None:
        bid = "fm3:login"
        if not self.block(bid):
            return
        if not self.dry and any(self.raw.glob(f"{self.MID}-login-probe-*{self.login_tail()}.json")):
            self.state["login_attempt"] = int(self.state.get("login_attempt", 1)) + 1
            self.save_state()
        self.cost_check(ROUND_ALLOWANCE_USD * 2)
        password = make_password()
        if not self.dry:
            self.__dict__.setdefault("_secrets", {})[fops.secret_symbol(ACCOUNT)] = password
        # the threshold fields are named: without -fields the show returned only vserver and role, and no failed login was made (first run)
        role_read = self.step("login-role-config", ops.Op("ssh-cli", command=f"security login role config show -role {fops.AUDIT_USER_ROLE} -fields max-failed-login-attempts,lockout-duration"), route="cli-passthrough")
        threshold = self.lock_threshold(role_read)
        owner = "<owner-uuid>"
        entry = None if self.dry else self.manifest.plan("ontap-security-login", ACCOUNT)
        self.step("create-audit-user", fops.create_audit_account(ACCOUNT)[0], route="rest-patch")
        if not self.dry:
            # the owner of a cluster-scope account is the admin SVM, not the cluster: DELETE with the cluster UUID said "entry doesn't exist"
            owner_uuid = str(self.get("/security/accounts", {"name": ACCOUNT, "fields": "owner.uuid"})["records"][0]["owner"]["uuid"])
            self.bind(owner, owner_uuid)
            self.manifest.confirm(entry, uuid=owner_uuid, readback=lambda: {"name": ACCOUNT, "uuid": owner_uuid})
            self.login_rounds(password, threshold)
        self.step("delete-audit-user", fops.delete_audit_account(owner, ACCOUNT)[0], route="rest-patch")
        if not self.dry:
            self.__dict__.setdefault("_secrets", {}).pop(fops.secret_symbol(ACCOUNT), None)
            self.manifest.record_delete(entry)  # deleted here, so the teardown does not send the delete again
            self.manifest.record_done(entry)
        self.end(bid)
    def lock_threshold(self, res: dict[str, Any]) -> int | None:
        """Failed logins before lock, from the role config (``hypothesis`` for the field name); ``None`` means no failed login is made."""
        if self.dry or res["outcome"] != "ok":
            return None
        text = str(res.get("out") or "")
        for rec in (self.read_json(res).get("records") or []):
            value = rec.get("max_failed_login_attempts") or rec.get("max-failed-login-attempts")
            if isinstance(value, int) and value > 0:
                return value
        return int(text.split("max-failed-login-attempts")[1].split()[0].strip(":")) if "max-failed-login-attempts" in text else None
    def login_rounds(self, password: str, threshold: int | None) -> None:
        env = self.environment(self.last_load, {})
        attempts = [("good", password)] * GOOD_LOGINS
        failed = min(MAX_FAILED, (threshold - 2) if threshold else 0)
        attempts += [("bad", password + "x")] * max(0, failed)
        for i, (kind, pw) in enumerate(attempts, start=1):
            window = utc_now() - timedelta(seconds=WINDOW_LEAD_SECONDS)
            b_msgs, b_ems = self.mgmt_snapshot(window)
            sent = utc_now()
            code = None
            try:
                self.login_client(pw).request("GET", "/cluster", None, {"fields": "name"})
            except ontap_mod.AuthenticationStop as exc:
                code = f"auth-{getattr(exc, 'status_code', 401)}"
            except ontap_mod.OntapError as exc:
                code = str(exc.code or exc.kind)
            returned = utc_now()
            time.sleep(SETTLE_SECONDS)
            a_msgs, a_ems = self.mgmt_snapshot(window)
            hits = login_records(ACCOUNT, audit_reader.new_since(b_msgs, a_msgs))
            ems = audit_reader.new_since(b_ems, a_ems)
            outcome_ok = (code is None) == (kind == "good")
            checks = [{"name": "control_ok", "ok": outcome_ok}, {"name": "login_audited" if hits else "login_not_audited", "ok": True}, {"name": "ems_event_appeared" if ems else "ems_no_new_event", "ok": True}]
            self.record(variant="login-probe", run_id_tail=f"login-probe-{kind}-r{i:02d}{self.login_tail()}", started=sent, route="rest-patch",
                        config={"operation": "Login", "principal": "allowed", "probe_id": f"{ACCOUNT}-{kind}", "repetition": i, "of": len(attempts), "auth_result": code or "ok", "lock_threshold": threshold},
                        timings={"probe_sent_at": iso_utc(sent), "probe_returned_at": iso_utc(returned), "timings_error_ms": 1000.0}, checks=checks,
                        group=profile.make_group("FM3", "login-probe", kind, "rest"), env=env, control=outcome_ok,
                        error=None if outcome_ok else {"code": "control-failed", "source": "ontap", "message": f"a {kind} login ended with {code or 'ok'}"},
                        caveats=["a failed login uses the test account only (never fsxadmin); at most 3, and fewer than the lock threshold"])  # fmt: skip
    # -- EMS read ------------------------------------------------------------------------------------------------------------------
    def stage_ems(self) -> None:
        bid = "fm3:ems"
        if not self.block(bid):
            return
        if not self.dry:
            dest = self.get("/support/ems/destinations", {"fields": "*"})
            events = self.get("/support/ems/events", {"max_records": "100", "order_by": "time desc"})
            path = self.base / "ems-read.json"
            path.write_text(json.dumps({"destinations": dest, "events": events}, indent=1, default=str, sort_keys=True))
            self.artifacts.append(str(path))
        self.end(bid)
