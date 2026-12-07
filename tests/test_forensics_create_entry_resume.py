"""A block resumed after a stop does not send the creating call of an object the manifest already holds (the first FM1 run)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from benchmarks.forensics import ops_forensics as fops_mod
from benchmarks.forensics import runner as runner_mod


class _Manifest:
    def __init__(self, created: list[dict[str, Any]]) -> None:
        self._c = created
        self.planned: list[str] = []

    def created(self) -> list[dict[str, Any]]:
        return self._c

    def plan(self, kind: str, name: str, **extra: Any) -> str:
        self.planned.append(name)
        return "e9"


def _runner(dry: bool, created: list[dict[str, Any]]) -> Any:
    r = object.__new__(runner_mod.FmRun)
    r.dry, r.manifest, r.state = dry, _Manifest(created), {"symbols": {}}
    r.sent = []
    r.step = lambda label, op, **k: r.sent.append(label) or {"outcome": "ok"}
    r.bind = lambda sym, val: r.state["symbols"].__setitem__(sym, val)
    return r


def test_an_object_the_manifest_holds_is_not_created_again_in_the_plan_or_the_run() -> None:
    held = [{"entry_id": "e1", "kind": "ontap-volume", "name": "p6f_audit", "uuid": "u-1", "state": "created"}]
    for dry in (True, False):
        r = _runner(dry, held)
        assert r.create_entry("ontap-volume", "p6f_audit", "create-p6f_audit", None, lambda: ("x", {}), symbol="<uuid-of:p6f_audit>") == "e1"
        assert r.sent == [] and r.manifest.planned == []
    assert r.state["symbols"] == {"<uuid-of:p6f_audit>": "u-1"}


def test_a_deleted_object_is_created_again() -> None:
    gone = [{"entry_id": "e1", "kind": "ontap-volume", "name": "p6f_audit", "uuid": "u-1", "state": "created", "done_at": "t"}]
    r = _runner(True, gone)
    r.create_entry("ontap-volume", "p6f_audit", "create-p6f_audit", None, lambda: ("x", {}))
    assert r.sent == ["create-p6f_audit"]


def test_the_fsx_record_of_an_ontap_made_volume_is_awaited(monkeypatch: Any) -> None:
    calls = {"n": 0}

    class _Pager:
        def paginate(self, **k: Any) -> list[dict[str, Any]]:
            calls["n"] += 1
            return [{"Volumes": [{"Name": "p6f_ap1", "VolumeId": "fsvol-0123456789abcdef0"}] if calls["n"] >= 3 else []}]

    class _Fsx:
        def get_paginator(self, name: str) -> _Pager:
            return _Pager()

    class _Sess:
        def client(self, name: str) -> _Fsx:
            return _Fsx()
    x = object.__new__(runner_mod.FmRun)
    x.fs_id, x.sess, x.dry = "fs-0123456789abcdef0", _Sess(), True
    monkeypatch.setattr(runner_mod.time, "sleep", lambda s: None)
    assert x.fsx_volume("p6f_ap1")["VolumeId"] == "fsvol-0123456789abcdef0" and calls["n"] == 3
    calls["n"] = -100
    import pytest  # noqa: PLC0415
    with pytest.raises(runner_mod.NeedsHuman):
        x.fsx_volume("p6f_ap1", wait_seconds=0)


def test_a_resumed_fm1_keeps_its_own_audit_acl_setting_and_access_point() -> None:
    from benchmarks.forensics import fm1_s3ap  # noqa: PLC0415
    held = [{"entry_id": "e2", "kind": "ontap-vserver-audit", "name": "p6f_audit", "uuid": "s", "state": "created"},
            {"entry_id": "e3", "kind": "nfs-v4-acl-setting", "name": "nfsv4-acl@fsxsvm03", "uuid": "s", "state": "created", "previous_acl_enabled": False},
            {"entry_id": "e3b", "kind": "nfs-v4-acl-setting", "name": "nfsv41-acl@fsxsvm03", "uuid": "s", "state": "created", "previous_acl_enabled": False, "version": "4.1"},
            {"entry_id": "e4", "kind": "s3-access-point", "name": "p6f-ap1", "uuid": "arn", "state": "created"}]
    for dry in (True, False):
        x = object.__new__(fm1_s3ap.FM1)
        x.dry, x.manifest, x.state = dry, _Manifest(held), {}
        sent: list[str] = []
        x.step = lambda label, op, **k: sent.append(label) or {"outcome": "ok"}  # type: ignore[method-assign]
        x.get = lambda *a, **k: (_ for _ in ()).throw(AssertionError("no read of the previous value"))  # type: ignore[method-assign]
        x.audit_block(fm1_s3ap.CONFIG_A)
        x.nfs_acl_block(fm1_s3ap.CONFIG_A)
        x.access_point_block(fm1_s3ap.CONFIG_A)
        assert sent == [] and x.manifest.planned == []


def test_an_ontap_made_p6f_volume_gets_the_measurement_tag_and_others_are_left_alone(monkeypatch: Any) -> None:
    tagged: list[str] = []
    slept: list[float] = []
    monkeypatch.setattr(runner_mod.time, "sleep", slept.append)

    class _Fsx:
        def tag_resource(self, ResourceARN: str, Tags: list[dict[str, str]]) -> None:  # noqa: N803
            assert {"Key": "MeasurementId", "Value": "p6-fm1-20261122"} in Tags
            tagged.append(ResourceARN)
    x = object.__new__(runner_mod.FmRun)
    x.dry, x.MID = False, "p6-fm1-20261122"
    x.tag_if_untagged(_Fsx(), {"Name": "p6f_ap1", "ResourceARN": "arn:v1", "Tags": []})
    x.tag_if_untagged(_Fsx(), {"Name": "p6f_ap1", "ResourceARN": "arn:v2", "Tags": [{"Key": "MeasurementId", "Value": "p6-fm1-20261122"}]})
    x.tag_if_untagged(_Fsx(), {"Name": "marutest_s3ap01", "ResourceARN": "arn:v3"})
    assert tagged == ["arn:v1"] and slept == [runner_mod.TAG_SETTLE_SECONDS]  # only the one tag write waits for IAM to see it


def test_a_client_command_list_starts_with_set_e_and_a_failed_command_stops_the_run() -> None:
    x = object.__new__(runner_mod.FmRun)
    x.dry = True
    x.ensure_client = lambda *a, **k: None  # type: ignore[method-assign]
    sent: list[Any] = []
    x.step = lambda label, op, **k: sent.append(op) or {"outcome": "ok"}  # type: ignore[method-assign]
    x.ssm("fm1-ace", ["nfs4_setfacl -a x /mnt/p6f/ap1", "umount /mnt/p6f/ap1"])
    argv = list(sent[0].argv)
    params = json.loads(argv[argv.index("--parameters") + 1])
    assert params["commands"][0] == "set -e" and params["commands"][-1] == "umount /mnt/p6f/ap1"


def test_a_resumed_fm2_or_fm5_enables_the_acl_switches_it_needs_once() -> None:
    from benchmarks.forensics import fm1_s3ap  # noqa: PLC0415
    x = object.__new__(fm1_s3ap.FM1)
    x.dry, x.manifest, x.state = True, _Manifest([]), {}
    sent: list[str] = []
    x.step = lambda label, op, **k: sent.append(f"{label} {json.dumps(op.as_plan()['body'], sort_keys=True)}") or {"outcome": "ok"}  # type: ignore[method-assign]
    x.nfs_acls("fsxsvm03")
    assert sent == ['nfs-acl-enable {"protocol": {"v40_features": {"acl_enabled": true}}}', 'nfs-acl-enable-41 {"protocol": {"v41_features": {"acl_enabled": true}}}']


def test_an_empty_log_prefix_is_a_bound_value_and_other_empty_options_are_not() -> None:
    import pytest  # noqa: PLC0415
    x = object.__new__(runner_mod.FmRun)
    x.dry, x.settings, x.state, x.options = False, {"options": {"log_prefix": "", "log_bucket": ""}}, {}, {}
    assert x.need_option("log_prefix") == ""
    with pytest.raises(runner_mod.NeedsHuman):
        x.need_option("log_bucket")
    x.settings = {"options": {}}
    with pytest.raises(runner_mod.NeedsHuman):
        x.need_option("log_prefix")


def test_an_audit_file_over_1_mib_is_read_in_chunks_with_its_name_encoded() -> None:
    got: list[tuple[str, dict[str, str]]] = []
    data = bytes(range(256)) * 5000  # 1,280,000 bytes

    class _C:
        def read_bytes(self, path: str, query: dict[str, str]) -> bytes:
            got.append((path, query))
            off, n = int(query["byte_offset"]), int(query["length"])
            return data[off:off + n]
    x = object.__new__(runner_mod.FmRun)
    x.client = _C()
    assert x.read_file_bytes("u", "audit_fsxsvm03_last.xml", len(data)) == data
    assert [q["byte_offset"] for _, q in got] == ["0", "1048576"] and got[1][1]["length"] == str(len(data) - 1048576)
    x.read_file_bytes("u", "dir/a b.xml", 3)
    assert got[-1][0] == "/storage/volumes/u/files/dir%2Fa%20b.xml"



def test_the_local_user_password_is_swapped_in_and_never_saved() -> None:
    from benchmarks.forensics import fm1_s3ap  # noqa: PLC0415
    from benchmarks.recovery import teardown as td  # noqa: PLC0415
    x = object.__new__(fm1_s3ap.FM1)
    x.state = {"symbols": {"<svm-uuid-of:p6f_svm1>": "u"}}
    x.__dict__["_secrets"] = {"<secret:p6f_apuser>": "Real-Pw-123!"}
    op = fops_mod.create_local_user("p6f_svm1", "p6f_apuser", "p6f_apuser")[0]
    real = td._swap(op, x.swaps()).as_plan()  # noqa: SLF001
    assert real["body"]["password"] == "Real-Pw-123!"
    assert x.bindings()["Real-Pw-123!"] == "<secret:p6f_apuser>" and "Real-Pw-123!" not in json.dumps(x.state)



def test_a_resumed_ntfs_prep_keeps_its_svm_and_adopts_the_cifs_server_it_made() -> None:
    from benchmarks.forensics import fm1_s3ap  # noqa: PLC0415
    held = [{"entry_id": "e12", "kind": "svm", "name": "p6f_svm1", "uuid": "svm-0123456789abcdef0", "state": "created"}]
    x = object.__new__(fm1_s3ap.FM1)
    x.dry, x.manifest, x.state = True, _Manifest(held), {}
    sent: list[str] = []
    x.step = lambda label, op, **k: sent.append(label) or {"outcome": "ok"}  # type: ignore[method-assign]
    x.make_svm()
    x.cifs_block("p6f_svm1")
    assert sent == ["cifs-server"]  # the dry-run lists the create; the SVM is not created again
    x.dry, sent[:] = False, []
    confirmed: list[str] = []
    x.manifest.plan = lambda kind, name, **k: "e14"  # type: ignore[attr-defined]
    x.manifest.confirm = lambda e, uuid, readback: confirmed.append(f"{e} {uuid} {readback()['name']}")  # type: ignore[attr-defined]
    x.step = lambda label, op, **k: sent.append(label) or {"outcome": "job-failed", "message": "Only one CIFS server is supported per SVM."}  # type: ignore[method-assign]
    x.get = lambda path, q=None: {"records": [{"svm": {"uuid": "u1"}, "name": "P6FSVM1"}]}  # type: ignore[method-assign]
    x.cifs_block("p6f_svm1")
    assert sent == ["cifs-server"] and confirmed == ["e14 u1 p6f_cifs1"]
    x.step = lambda label, op, **k: {"outcome": "validation", "message": "invalid NetBIOS name"}  # type: ignore[method-assign]
    x.get = lambda path, q=None: {"records": []}  # type: ignore[method-assign]
    import pytest  # noqa: PLC0415
    with pytest.raises(fm1_s3ap.WriteStop):
        x.cifs_block("p6f_svm1")



def test_the_ntfs_access_point_arn_is_a_bound_symbol() -> None:
    from benchmarks.forensics import fm1_s3ap  # noqa: PLC0415
    x = object.__new__(fm1_s3ap.FM1)
    x.dry, x.state = True, {}
    assert x.own_ap_arn(fm1_s3ap.CONFIG_B) == "<ap-arn-ntfs>"
    x.dry = False
    x.state = {"access_points": {"ntfs": {"arn": "arn:aws:s3:ap-northeast-1:123456789012:accesspoint/p6f-ap-ntfs"}}}
    x.save_state = lambda: None  # type: ignore[method-assign]
    assert x.own_ap_arn(fm1_s3ap.CONFIG_B).endswith("p6f-ap-ntfs") and x.bindings()["arn:aws:s3:ap-northeast-1:123456789012:accesspoint/p6f-ap-ntfs"] == "<ap-arn-ntfs>"



def test_a_rerun_round_writes_its_records_under_a_new_attempt_name(tmp_path: Any) -> None:
    from benchmarks.forensics import fm1_s3ap  # noqa: PLC0415
    x = object.__new__(fm1_s3ap.FM1)
    x.MID, x.raw, x.state = "p6-fm1-20261122", tmp_path, {}
    assert x.attempt_suffix(fm1_s3ap.CONFIG_B, 1) == ""
    (tmp_path / "p6-fm1-20261122-ap-probe-put-ntfs-r01.json").write_text("{}")
    x.state = {}
    assert x.attempt_suffix(fm1_s3ap.CONFIG_B, 1) == "-a2"
    assert x.attempt_suffix(fm1_s3ap.CONFIG_B, 2) == "" and x.attempt_suffix(fm1_s3ap.CONFIG_A, 1) == ""
    (tmp_path / "p6-fm1-20261122-ap-probe-put-ntfs-r01-a2.json").write_text("{}")
    x.state = {}
    assert x.attempt_suffix(fm1_s3ap.CONFIG_B, 1) == "-a3"



def test_existence_checks_skip_an_svm_that_the_teardown_deleted() -> None:
    from benchmarks.forensics import fm1_s3ap  # noqa: PLC0415
    x = object.__new__(fm1_s3ap.FM1)
    asked: list[dict[str, str]] = []

    def get(path: str, q: dict[str, str] | None = None) -> dict[str, Any]:
        if path == "/svm/svms":
            return {"records": [{"name": "fsxsvm03"}, {"name": "fsxsvm01"}]}
        assert (q or {}).get("svm.name") != "p6f_svm1", "a deleted SVM was queried"
        asked.append(q or {})
        return {"records": []}
    x.get = get  # type: ignore[method-assign]
    x.queue = lambda: []  # type: ignore[method-assign]
    assert x.svm_names() == ["fsxsvm03"]
    assert x.exists({"kind": "ontap-volume", "name": "p6f_audit_b"}) is False
    assert x.exists({"kind": "cifs-server", "name": "p6f_cifs1", "vserver": "p6f_svm1"}) is False
    assert x.exists({"kind": "ontap-vserver-audit", "name": "p6f_audit_b", "vserver": "p6f_svm1"}) is False
    assert [q["svm.name"] for q in asked] == ["fsxsvm03"]



def test_a_deleted_svm_is_not_found_rather_than_an_error() -> None:
    from benchmarks.forensics import fm1_s3ap  # noqa: PLC0415

    class NotFound(Exception):
        pass

    class _Fsx:
        class exceptions:  # noqa: N801
            StorageVirtualMachineNotFound = NotFound

        def describe_storage_virtual_machines(self, **k: Any) -> dict[str, Any]:
            raise NotFound("Storage virtual machine 'svm-0123456789abcdef0' does not exist.")

    class _Sess:
        def client(self, name: str) -> _Fsx:
            return _Fsx()
    x = object.__new__(fm1_s3ap.FM1)
    x.sess = _Sess()
    assert x.exists({"kind": "svm", "name": "p6f_svm1", "uuid": "svm-0123456789abcdef0"}) is False



def test_the_fm3_test_password_has_upper_lower_and_digit_and_no_leading_dash() -> None:
    import re  # noqa: PLC0415

    from benchmarks.forensics import fm3_admin_audit  # noqa: PLC0415
    for _ in range(200):
        pw = fm3_admin_audit.make_password()
        assert len(pw) >= 12 and re.search("[A-Z]", pw) and re.search("[a-z]", pw) and re.search("[0-9]", pw) and not pw.startswith("-")



def test_audit_messages_are_read_by_time_window_unsorted_and_a_full_window_stops() -> None:
    from datetime import UTC, datetime  # noqa: PLC0415

    import pytest  # noqa: PLC0415
    x = object.__new__(runner_mod.FmRun)
    asked: list[dict[str, str]] = []
    n = {"records": 3}
    x.get = lambda path, q=None: asked.append(dict(q or {})) or {"records": [{"index": i} for i in range(n["records"])]}  # type: ignore[method-assign]
    assert len(x.audit_messages_since(datetime(2026, 11, 26, 5, 15, 0, tzinfo=UTC))) == 3
    assert asked[0] == {"timestamp": ">=2026-11-26T05:15:00Z", "max_records": "5000"} and "order_by" not in asked[0]
    n["records"] = runner_mod.AUDIT_MESSAGES_CAP
    with pytest.raises(runner_mod.NeedsHuman):
        x.audit_messages_since(datetime(2026, 11, 26, 5, 15, 0, tzinfo=UTC))


def test_no_forensics_code_sorts_the_management_audit_log() -> None:
    import re  # noqa: PLC0415
    from pathlib import Path  # noqa: PLC0415
    root = Path(runner_mod.__file__).parent
    hits = [f"{f.name}:{i}" for f in root.glob("*.py") for i, line in enumerate(f.read_text().splitlines(), 1)
            if re.search(r"order_by.{0,4}timestamp", line) and "``" not in line]
    assert hits == []



def test_the_fm3_account_owner_is_read_from_the_account_not_the_cluster() -> None:
    from pathlib import Path  # noqa: PLC0415

    from benchmarks.forensics import fm3_admin_audit  # noqa: PLC0415
    text = Path(fm3_admin_audit.__file__).read_text()
    assert '"/security/accounts", {"name": ACCOUNT, "fields": "owner.uuid"}' in text
    assert 'self.get("/cluster", {"fields": "uuid"}).get("uuid"' not in text


def test_an_own_stale_lock_is_released_and_another_measurements_lock_is_kept(tmp_path: Any) -> None:
    import json as _json  # noqa: PLC0415
    import socket  # noqa: PLC0415

    from benchmarks.recovery.ledger import SessionLock  # noqa: PLC0415
    lock_path = tmp_path / "session.lock"
    x = object.__new__(runner_mod.FmRun)
    x.MID, x.lock = "p6-fm3-20261122", SessionLock(lock_path)
    dead_pid = 2 ** 22 + 12345  # beyond the default pid range: no such process
    lock_path.write_text(_json.dumps({"measurement_id": "p6-fm3-20261122", "host": socket.gethostname(), "pid": dead_pid}))
    assert x.release_own_stale_lock() is True and x.lock.holder() is None
    lock_path.write_text(_json.dumps({"measurement_id": "p6-fm4-20261122", "host": socket.gethostname(), "pid": dead_pid}))
    assert x.release_own_stale_lock() is False and x.lock.holder()["measurement_id"] == "p6-fm4-20261122"


def test_a_stopped_run_releases_its_own_lock_and_leaves_anyone_elses(tmp_path: Any, monkeypatch: Any) -> None:
    import json as _json  # noqa: PLC0415
    import os  # noqa: PLC0415
    import socket  # noqa: PLC0415

    from benchmarks.forensics import driver  # noqa: PLC0415
    from benchmarks.recovery.ledger import SessionLock  # noqa: PLC0415
    lock_path = tmp_path / "session.lock"

    class Inst:
        MID = "p6-fm5-20261122"
        lock = SessionLock(lock_path)
        release_own_lock_on_exit = runner_mod.FmRun.release_own_lock_on_exit

        def prepare_run(self, plan_id: str) -> None:
            self.lock.acquire(self.MID)

        def run_stages(self, stages: Any, plan_id: str) -> None:
            raise runner_mod.NeedsHuman("an audit configuration already exists on fsxsvm03")

        def close_session(self) -> None:
            pass
    monkeypatch.setattr(driver, "build_plans", lambda stages: ({"fm5": Inst()}, {"fm5:prep": "x"}, {"fm5": ["fm5:prep"]}))
    monkeypatch.setattr(driver, "combined_plan_id", lambda ids: "p")
    assert driver.run_stages(["fm5"], "p") == driver.EXIT_STOP
    assert SessionLock(lock_path).holder() is None  # the next step can start
    lock_path.write_text(_json.dumps({"measurement_id": "p6-fm5-20261122", "host": socket.gethostname(), "pid": os.getpid() + 1}))
    Inst().release_own_lock_on_exit()
    assert SessionLock(lock_path).holder()["pid"] == os.getpid() + 1  # another process's lock is not this process's to release


def test_fsx_tag_events_are_found_by_event_name_and_the_request_arn() -> None:
    import json as _json  # noqa: PLC0415
    arn = "arn:aws:fsx:ap-northeast-1:123456789012:volume/fs-0123456789abcdef0/fsvol-0123456789abcdef0"
    other = arn[:-1] + "1"
    def ev(name: str, a: str, t: str, src: str = "fsx.amazonaws.com") -> dict[str, Any]:
        return {"EventName": name, "Resources": [], "CloudTrailEvent": _json.dumps({"eventName": name, "eventSource": src, "eventTime": t, "requestParameters": {"resourceARN": a}})}
    pages = {"TagResource": {"Events": [ev("TagResource", arn, "2026-11-26T08:30:29Z"), ev("TagResource", other, "2026-11-26T08:30:30Z"), ev("TagResource", arn, "2026-11-26T08:30:28Z", "ec2.amazonaws.com")]},
             "UntagResource": {"Events": [ev("UntagResource", arn, "2026-11-26T08:30:40Z")]}}
    got = runner_mod.fsx_tag_events_from(lambda name: pages[name], arn)
    assert [(e["eventName"], e["eventTime"]) for e in got] == [("TagResource", "2026-11-26T08:30:29Z"), ("UntagResource", "2026-11-26T08:30:40Z")]


def test_a_repeated_fm3_login_measurement_writes_new_names_and_reads_the_threshold_fields(tmp_path: Any) -> None:
    from benchmarks.forensics import cli_rest  # noqa: PLC0415
    from benchmarks.forensics import fm3_admin_audit as fm3  # noqa: PLC0415
    x = object.__new__(fm3.FM3)
    x.state = {}
    assert x.login_tail() == ""
    x.state = {"login_attempt": 2}
    assert x.login_tail() == "-a2"
    src = Path(fm3.__file__).read_text()
    cmd = next(line for line in src.splitlines() if "security login role config show" in line)
    assert "-fields max-failed-login-attempts,lockout-duration" in cmd
    _, _, _, query = cli_rest.to_rest("security login role config show -role fsxadmin-readonly -fields max-failed-login-attempts,lockout-duration")
    assert query == {"role": "fsxadmin-readonly", "fields": "max-failed-login-attempts,lockout-duration"}
    res = {"outcome": "ok", "out": {"records": [{"role": "fsxadmin-readonly", "max_failed_login_attempts": 5, "lockout_duration": 0}]}}
    x.dry = False
    x.read_json = lambda r: r["out"]  # type: ignore[method-assign]
    assert x.lock_threshold(res) == 5
