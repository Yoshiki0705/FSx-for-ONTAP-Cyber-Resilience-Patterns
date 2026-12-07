"""M1 driver pieces that run without AWS: stage parsing, record shape, timings, block resume and the quiet-window wait (task 5)."""
from __future__ import annotations

import json

import pytest

from benchmarks.recovery import common, guards
from benchmarks.recovery import m1_measure as m1
from benchmarks.recovery.common import validate_record
from tests.recovery_helpers import valid_record


def test_stages_are_parsed_and_unknown_ones_refused() -> None:
    assert m1.parse_stages("g1:restore, alt10:clone") == [("g1", "restore"), ("alt10", "clone")]
    for bad in ("g2:restore", "g1:delete", "g1"):
        with pytest.raises(ValueError):
            m1.parse_stages(bad)


def _record(op: str, **over):
    s = m1.SERIES["g1"]
    kw = dict(
        series=s, op=op, rep=2, order=5, of=4, route="rest-patch", started_at="2026-11-20T01:00:00Z", ended_at="2026-11-20T01:05:00Z",
        timings={"s_restore_seconds": 4.0, "ontap_job_seconds": 2.0, "timings_error_ms": 2500.0, "s_restore_clock_pair": ["ontap", "client"]},
        checks=[{"name": "quick_check", "ok": True}, {"name": "full_sha256_manifest", "ok": True}], result="ok", error=None,
        env=valid_record()["environment"], plan_id="a" * 64, caveats=["x"], purpose="baseline-variance", resources=[{"kind": "ontap-volume", "ref": "p5m_m1_g1"}],
    )  # fmt: skip
    kw.update(over)
    return m1.build_record(**kw)


@pytest.mark.parametrize("op", ["restore", "restore-file", "snapdir-copy"])
def test_a_restore_family_record_is_schema_valid(op: str) -> None:
    validate_record(_record(op))


def test_a_clone_record_is_schema_valid_and_grouped_by_size_and_profile() -> None:
    rec = _record("clone", timings={"clone_create_seconds": 6.0, "clone_create_clock_pair": ["ontap", "client"], "timings_error_ms": 2500.0})
    validate_record(rec)
    assert rec["variance"]["group"] == "m1-flexclone-create-1gib-large-file-rest-patch"
    assert rec["config"]["cold"] is False and rec["config"]["repetition"] == 2


def test_the_summarize_selectors_find_the_group() -> None:
    group = _record("restore")["variance"]["group"]
    assert "-1gib-" in group and "-large-file-" in group


def test_an_ok_record_without_the_full_check_is_refused_by_the_schema() -> None:
    with pytest.raises(common.RecordError):
        validate_record(_record("restore", checks=[{"name": "quick_check", "ok": True}]))


def test_restore_timings_use_the_job_times_and_the_client_t5() -> None:
    call = {"job_start_time": "2026-11-20T10:00:10+09:00", "job_end_time": "2026-11-20T10:00:12+09:00", "duration_seconds": 2.6}
    quick = {"ok": True, "done_at": "2026-11-20T01:00:15Z"}
    full = {"ok": True, "done_at": "2026-11-20T01:00:40Z", "seconds": 25.0}
    t, err = m1.M1._restore_timings(call, quick, full, "")  # noqa: SLF001
    assert err is None
    assert t["ontap_job_seconds"] == 2.0 and t["s_restore_seconds"] == 5.0 and t["operator_call_seconds"] == 2.6
    assert t["t_ontap_job_start_at"] == "2026-11-20T01:00:10Z"


def test_a_missing_job_time_is_an_error_not_a_zero() -> None:
    t, err = m1.M1._restore_timings({"duration_seconds": 1.0}, {"done_at": "2026-11-20T01:00:15Z"}, {}, "")  # noqa: SLF001
    assert err and err["code"] == "no-job-times" and "s_restore_seconds" not in t


def test_the_error_bound_is_wide_when_the_ontap_clock_was_not_read() -> None:
    assert m1.M1.error_ms({}) == 5000.0
    assert m1.M1.error_ms({"operator_vs_ontap": 10.0, "operator_vs_ontap_rtt": 100.0, "operator_vs_ntp": -20.0}) == 2000.0 + 50.0 + 20.0


class Stub(m1.M1):
    """M1 without AWS: only the state handling is real."""

    def __init__(self, tmp_path, dry: bool) -> None:  # noqa: D107 - test double
        self.dry = dry
        self.state: dict = {}
        self.state_path = tmp_path / "s.json"
        self.last_ssm_end = 0.0

    def save_state(self) -> None:
        self.state_path.write_text(json.dumps(self.state))


def test_a_finished_block_is_left_out_of_the_plan_and_the_run(tmp_path) -> None:
    pr = Stub(tmp_path, dry=False)
    assert pr.block("g1:restore:1") is True
    assert pr.state["blocks"]["g1:restore:1"] == "started"
    pr.end("g1:restore:1")
    assert pr.block("g1:restore:1") is False
    dry = Stub(tmp_path, dry=True)
    dry.state = json.loads(pr.state_path.read_text())
    assert dry.block("g1:restore:1") is False and dry.block("g1:restore:2") is True
    assert "g1:restore:2" not in dry.state["blocks"], "a dry-run writes nothing"


def test_a_started_but_unfinished_block_runs_again(tmp_path) -> None:
    pr = Stub(tmp_path, dry=False)
    pr.block("g1:prep")
    again = Stub(tmp_path, dry=False)
    again.state = json.loads(pr.state_path.read_text())
    assert again.block("g1:prep") is True


def test_wait_quiet_returns_when_the_window_is_quiet_and_keeps_waiting_otherwise(tmp_path, monkeypatch) -> None:
    pr = Stub(tmp_path, dry=False)
    answers = [guards.WaitRequired("busy"), guards.WaitRequired("busy"), {"disk_max": 2.0, "network_max": 1.0}]
    sleeps: list[float] = []

    def check_load():
        a = answers.pop(0)
        if isinstance(a, Exception):
            raise a
        return a

    pr.check_load = check_load  # type: ignore[method-assign]
    monkeypatch.setattr(m1.time, "sleep", sleeps.append)
    load = pr.wait_quiet()
    assert load["disk_max"] == 2.0 and sleeps == [60, 60]


def test_wait_quiet_gives_up_after_the_limit(tmp_path, monkeypatch) -> None:
    pr = Stub(tmp_path, dry=False)

    def busy():
        raise guards.WaitRequired("busy")

    pr.check_load = busy  # type: ignore[method-assign]
    ticks = iter([0.0, 1.0, 1.0, m1.QUIET_WAIT_LIMIT_SECONDS + 5])
    monkeypatch.setattr(m1.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(m1.time, "sleep", lambda s: None)
    with pytest.raises(guards.WaitRequired):
        pr.wait_quiet()


def test_the_series_sizes_leave_room_for_the_rewrite_and_the_snapshot() -> None:
    for s in m1.SERIES.values():
        assert s.size_mb >= s.gib * 1024 * 1.5
    assert m1.SERIES["g10s"].spec.file_count == 81920 and m1.SERIES["g50"].gib == 50


# --- findings of the first 1 GiB run: the mutation failed silently and the gate looked at unpublished metrics ----------
def test_a_failed_or_undetected_mutation_is_an_error_before_any_restore() -> None:
    ok = {"ok": True, "overwritten": 1, "deleted": 0}
    detected = {"ok": False, "mismatches": 1}
    assert m1.mutation_error({}, detected) is not None, "the mutate command printed nothing (it failed)"
    assert m1.mutation_error({"ok": False}, detected) is not None
    assert m1.mutation_error(ok, {"ok": True, "mismatches": 0}) is not None, "the check did not see the change, so the restore would prove nothing"
    assert m1.mutation_error(ok, {}) is not None
    assert m1.mutation_error(ok, detected) is None


def test_the_quiet_gate_waits_for_the_metrics_of_the_last_client_command_to_be_published(tmp_path, monkeypatch) -> None:
    pr = Stub(tmp_path, dry=False)
    now = [1000.0]
    pr.last_ssm_end = 990.0  # a client command ended 10 s ago
    seen: list[str] = []

    def check_load():
        seen.append("checked")
        return {"disk_max": 1.0, "network_max": 1.0}

    def sleep(seconds: float) -> None:
        seen.append(f"sleep {seconds:g}")
        now[0] += seconds

    pr.check_load = check_load  # type: ignore[method-assign]
    monkeypatch.setattr(m1.time, "sleep", sleep)
    monkeypatch.setattr(m1.time, "time", lambda: now[0])
    pr.wait_quiet()
    assert seen == ["sleep 170", "checked"], "it waits out the CloudWatch publication delay (180 s) before the first look"


def test_a_dry_run_lists_a_block_once_even_when_several_stages_ask_for_it(tmp_path) -> None:
    """The real run marks the prep block done after the first stage; the dry-run has to plan it once too, or the plans differ."""
    dry = Stub(tmp_path, dry=True)
    assert dry.block("g1:prep") is True
    assert dry.block("g1:prep") is False, "the second stage must not list the prep steps again"
    assert "g1:prep" not in dry.state.get("blocks", {}), "a dry-run still writes nothing"
def test_every_aws_client_and_cli_call_carries_timeouts() -> None:
    from benchmarks.recovery import m0_capability as m0
    sess = m0._TimeoutSession(region_name="ap-northeast-1", aws_access_key_id="testing", aws_secret_access_key="testing")  # noqa: S106
    for service, attempts in (("fsx", 1), ("cloudformation", 1), ("ssm", 1), ("cloudwatch", 3)):
        cfg = sess.client(service).meta.config
        assert (cfg.connect_timeout, cfg.read_timeout) == (m0.AWS_CONNECT_TIMEOUT, m0.AWS_READ_TIMEOUT)
        assert cfg.retries["total_max_attempts"] == attempts, service
    assert m0._with_cli_timeouts(["aws", "fsx", "describe-volumes"])[:5] == ["aws", "--cli-connect-timeout", "10", "--cli-read-timeout", "120"]
    assert m0._with_cli_timeouts(["sntp", "x"]) == ["sntp", "x"]


# --- finding of the 10 GiB run: the Mac idle-slept for 4 h 47 min and the driver said nothing ------------------------------
def test_keep_awake_holds_off_idle_sleep_for_the_driver_process(monkeypatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(common.sys, "platform", "darwin")
    monkeypatch.setattr(common.subprocess, "Popen", lambda argv, **kw: calls.append(list(argv)) or object())
    assert common.keep_awake(4242) is not None
    assert calls == [["caffeinate", "-i", "-w", "4242"]], "-i also holds off idle sleep on battery; -w ends it with the driver"
    monkeypatch.setattr(common.sys, "platform", "linux")
    assert common.keep_awake(4242) is None


def test_the_heartbeat_logs_what_the_driver_is_doing_at_every_interval(caplog) -> None:
    import time as _t

    with caplog.at_level("INFO"):
        hb = common.Heartbeat(0.02, lambda: "waiting for ssm command abc")
        hb.start()
        _t.sleep(0.2)
        hb.stop()
    lines = [r.getMessage() for r in caplog.records if "heartbeat" in r.getMessage()]
    assert len(lines) >= 3 and all("waiting for ssm command abc" in x for x in lines)
    assert common.HEARTBEAT_SECONDS <= 300


def test_the_quiet_wait_keeps_logging_while_the_reason_does_not_change(tmp_path, monkeypatch, caplog) -> None:
    pr = Stub(tmp_path, dry=False)
    n = [0]
    def check_load():
        n[0] += 1
        if n[0] > 12:
            return {"disk_max": 1.0, "network_max": 1.0}
        raise guards.WaitRequired("busy")
    clock = [0.0]
    pr.check_load = check_load  # type: ignore[method-assign]
    monkeypatch.setattr(m1.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    monkeypatch.setattr(m1.time, "monotonic", lambda: clock[0])
    with caplog.at_level("INFO"):
        pr.wait_quiet()
    waits = [r.getMessage() for r in caplog.records if "waiting for a quiet window" in r.getMessage()]
    assert len(waits) >= 3, "12 minutes of the same reason must give a line at least every 5 minutes"
# --- finding of the 10 GiB run (2026-11-19 10:30 JST): a network drop made a CloudWatch read raise and ended the run -------
def _conn_error():
    from botocore.exceptions import EndpointConnectionError

    return EndpointConnectionError(endpoint_url="https://monitoring.ap-northeast-1.amazonaws.com/")


def test_transient_connection_errors_are_told_apart_from_other_errors() -> None:
    from botocore.exceptions import ClientError, ConnectTimeoutError, ReadTimeoutError

    assert common.is_transient_connection_error(_conn_error())
    assert common.is_transient_connection_error(ConnectTimeoutError(endpoint_url="u"))
    assert common.is_transient_connection_error(ReadTimeoutError(endpoint_url="u"))
    assert common.is_transient_connection_error(ConnectionResetError("reset by peer"))
    assert common.is_transient_connection_error(RuntimeError("aws call failed rc=255: Could not connect to the endpoint URL: x"))
    assert not common.is_transient_connection_error(ClientError({"Error": {"Code": "AccessDenied"}}, "GetMetricStatistics"))
    assert not common.is_transient_connection_error(RuntimeError("aws call failed rc=254: ExpiredToken"))


def test_a_read_that_loses_the_network_is_retried_after_a_backoff_and_then_succeeds() -> None:
    calls, sleeps = [], []

    def read():
        calls.append(1)
        if len(calls) < 3:
            raise _conn_error()
        return "ok"

    assert common.read_with_backoff(read, "cloudwatch", sleep=sleeps.append) == "ok"
    assert sleeps == [30, 30]


def test_a_read_that_stays_unreachable_raises_after_the_cumulative_limit() -> None:
    sleeps: list[float] = []

    def read():
        raise _conn_error()

    with pytest.raises(type(_conn_error())):
        common.read_with_backoff(read, "cloudwatch", sleep=sleeps.append)
    assert sum(sleeps) == common.TRANSIENT_LIMIT_SECONDS == 900


def test_a_non_transient_read_error_is_not_retried() -> None:
    sleeps: list[float] = []

    def read():
        raise RuntimeError("aws call failed rc=254: ExpiredToken")

    with pytest.raises(RuntimeError):
        common.read_with_backoff(read, "ssm", sleep=sleeps.append)
    assert sleeps == []


def test_the_background_load_gate_waits_through_a_network_drop(tmp_path, monkeypatch) -> None:
    from datetime import UTC, datetime

    from benchmarks.recovery import m0_capability as m0

    pr = Stub(tmp_path, dry=False)
    pr.fs_id, pr.own_io = "fs-0123456789abcdef0", []
    attempts: list[int] = []

    class CW:
        def get_metric_statistics(self, **kw):
            attempts.append(1)
            if len(attempts) <= 2:
                raise _conn_error()
            now = datetime.now(UTC).timestamp()
            return {"Datapoints": [{"Timestamp": datetime.fromtimestamp(now - 60 * i, UTC), "Maximum": 0.5} for i in range(2, 16)]}

    class Sess:
        def client(self, name):
            return CW()

    pr.sess = Sess()
    sleeps: list[float] = []
    monkeypatch.setattr(m0.time, "sleep", sleeps.append)
    load = pr.check_load()
    assert load["disk_max"] <= 0.5 and sleeps == [30, 30]


def test_the_ssm_poll_backs_off_on_a_dropped_connection_without_using_up_its_poll_budget() -> None:
    from benchmarks.recovery import m0_capability as m0

    src = m0.Probe.ssm.__code__.co_names
    assert "read_with_backoff" in src


# --- resume after the process died between the set-up (mutate, pre-check, umount) and the restore -------------------------
class _Stop(Exception):
    pass


class ResumeStub(Stub):
    def __init__(self, tmp_path, dry: bool) -> None:  # noqa: D107 - test double
        super().__init__(tmp_path, dry)
        self.calls: list[str] = []
        self.results: list[dict] = []

    def tool(self, label, *a, **kw):  # type: ignore[override]
        self.calls.append(label)
        return {"stdout": '{"ok": true}' if "mutate" in label else '{"ok": false, "mismatches": 4}'}

    def ssm(self, label, *a, **kw):  # type: ignore[override]
        self.calls.append(label)
        return {}

    def wait_quiet(self):  # type: ignore[override]
        raise _Stop

    def _timed_restore_call(self, *a, **kw):  # type: ignore[override]
        raise _Stop


_SETUP = [
    {"label": "g10s-restore-4-mutate", "ssm_status": "Success", "stdout": '{"action": "mutate", "ok": true, "overwritten": 8, "deleted": 8}\n'},
    {"label": "g10s-restore-4-pre-check", "ssm_status": "Failed", "stdout": '{"action": "quick_check", "ok": false, "mismatches": 16, "extra": 0}\n'},
    {"label": "g10s-restore-4-umount", "ssm_status": "Success", "stdout": "unmounted\n"},
]


def test_a_restore_without_a_resume_mark_runs_the_set_up_steps(tmp_path) -> None:
    pr = ResumeStub(tmp_path, dry=False)
    with pytest.raises(_Stop):
        pr.rep_restore(m1.SERIES["g10s"], 4)
    assert pr.calls == ["g10s-restore-4-mutate", "g10s-restore-4-pre-check", "g10s-restore-4-umount"]


def test_a_resumed_restore_reads_the_recorded_set_up_and_does_not_mutate_again(tmp_path) -> None:
    for dry in (False, True):
        pr = ResumeStub(tmp_path, dry=dry)
        pr.state["resume_setup"] = "g10s-restore-4"
        pr.results = list(_SETUP)
        with pytest.raises(_Stop):
            pr.rep_restore(m1.SERIES["g10s"], 4)
        assert pr.calls == [], "the volume is already mutated and unmounted; mutate would fail on the files it deleted"


def test_a_resume_mark_without_the_recorded_set_up_is_refused(tmp_path) -> None:
    pr = ResumeStub(tmp_path, dry=False)
    pr.state["resume_setup"] = "g10s-restore-4"
    pr.results = _SETUP[:2]
    with pytest.raises(RuntimeError, match="umount"):
        pr.rep_restore(m1.SERIES["g10s"], 4)


def test_a_resume_mark_for_another_repetition_is_ignored(tmp_path) -> None:
    pr = ResumeStub(tmp_path, dry=False)
    pr.state["resume_setup"] = "g10s-restore-3"
    with pytest.raises(_Stop):
        pr.rep_restore(m1.SERIES["g10s"], 4)
    assert len(pr.calls) == 3


def test_a_failed_set_up_is_recorded_as_an_error_repetition(tmp_path) -> None:
    pr = ResumeStub(tmp_path, dry=False)
    finished: list[tuple] = []
    pr._finish = lambda *a, **kw: finished.append(a)  # type: ignore[method-assign]
    pr.fail_rep(m1.SERIES["g10s"], "restore", 4, {"code": "x", "source": "script", "message": "m"})
    assert finished and finished[0][2] == 4
# --- a record that fails validation after the ONTAP side effects ----------------------------------------------------------
class FinishStub(Stub):
    def __init__(self, tmp_path, dry: bool) -> None:  # noqa: D107 - test double
        super().__init__(tmp_path, dry)
        self.raw = tmp_path / "raw"
        self.base = tmp_path
        self.record_written = False
        self.order = 3
        self.reps = 4
        self.last_load = {}
        self.ledger = guards.CostLedger()
        self.manifest = None
    def error_ms(self, clock):  # type: ignore[override]
        return 2000.0
    def queue_note(self):  # type: ignore[override]
        return []
    def version_caveats(self, env):  # type: ignore[override]
        return []

    def _env(self, *a, **kw):  # type: ignore[override]
        return valid_record()["environment"]
    def save_state(self) -> None:  # type: ignore[override]
        pass
def test_a_record_that_fails_validation_becomes_an_error_record_and_the_run_goes_on(tmp_path) -> None:
    pr = FinishStub(tmp_path, dry=False)
    pr.state["plan_id"] = "a" * 64
    started = common.iso_utc(common.utc_now())  # the run ends within the same second
    # 5 s of operator call inside a 1 s elapsed: not a resolution effect, a genuinely impossible interval
    pr._finish(m1.SERIES["g10s"], "clone", 1, "rest-patch", started, {"operator_call_seconds": 5.0}, [{"name": "quick_check", "ok": True}], None, {}, [])  # noqa: SLF001
    files = sorted((tmp_path / "raw").glob("*.json"))
    assert len(files) == 1
    rec = json.loads(files[0].read_text())
    assert rec["result"] == "error" and rec["error"]["code"] == "record-invalid"
    assert "operator_call_seconds" not in rec["timings"]
    assert any("operator_call_seconds" in c for c in rec["caveats"])
    assert pr.state["failures"] == {rec["variance"]["group"]: 1}
    assert pr.record_written
def test_a_sub_second_interval_in_a_one_second_record_is_valid_and_carries_the_tolerance(tmp_path) -> None:
    pr = FinishStub(tmp_path, dry=False)
    pr.state["plan_id"] = "a" * 64
    pr._finish(m1.SERIES["g10s"], "clone", 1, "rest-patch", common.iso_utc(common.utc_now()), {"operator_call_seconds": 1.307}, [{"name": "quick_check", "ok": True}, {"name": "full_sha256_manifest", "ok": True}, {"name": "listed_as_flexclone", "ok": True}], None, {}, [])  # noqa: SLF001
    rec = json.loads(next((tmp_path / "raw").glob("*.json")).read_text())
    assert rec["timings"]["operator_call_seconds"] == 1.307
    assert common.TIMESTAMP_RESOLUTION_CAVEAT in rec["caveats"]
def test_every_child_process_gets_no_inherited_stdin() -> None:
    import inspect

    from benchmarks.recovery import m0_capability as m0
    from benchmarks.recovery import ontap
    for fn in (m0.Probe.aws_json, m0.Probe.aws_runner):
        assert "stdin=subprocess.DEVNULL" in inspect.getsource(fn)
    assert "stdin=subprocess.DEVNULL" in inspect.getsource(ontap.PortForward.__init__)
    assert "stdin=subprocess.DEVNULL" in inspect.getsource(m0._Group.__init__)  # noqa: SLF001
# --- a clone name used twice in the Manifest -------------------------------------------------------------------------------
class _FinishManifest:
    def __init__(self, entries) -> None:  # noqa: D107 - test double
        self._e, self.deleted = entries, []
    def live(self):  # noqa: D102
        return [e for e in self._e if e.get("state") == "created" and not e.get("deleted_at") and e["entry_id"] not in self.deleted]
    def record_delete(self, entry_id):  # noqa: D102
        self.deleted.append(entry_id)
def test_clone_finish_removes_a_clone_whose_name_was_used_and_deleted_before(tmp_path) -> None:
    pr = Stub(tmp_path, dry=False)
    pr.reps = 2
    pr.manifest = _FinishManifest([
        {"entry_id": "e1", "name": "p5m_m1_g10s_c1", "state": "created", "deleted_at": "t"},
        {"entry_id": "e2", "name": "p5m_m1_g10s_c1", "state": "created"},
        {"entry_id": "e3", "name": "p5m_m1_g10s_c2", "state": "created", "deleted_at": "t"},
    ])
    steps = []
    pr.ensure_alive = lambda: None  # type: ignore[method-assign]
    pr.guard = lambda *a, **kw: None  # type: ignore[method-assign]
    pr.swaps = lambda: {"x": "uuid"}  # type: ignore[method-assign]
    pr.wait_split = lambda *a, **kw: None  # type: ignore[method-assign]
    pr.end = lambda bid: None  # type: ignore[method-assign]
    pr.step = lambda label, *a, **kw: steps.append(label)  # type: ignore[method-assign]
    pr.swaps = lambda: __import__("collections").defaultdict(lambda: "uuid")  # type: ignore[method-assign]
    pr.clone_finish(m1.SERIES["g10s"])
    assert steps == ["p5m_m1_g10s_c1-split", "p5m_m1_g10s_c1-delete"]
    assert pr.manifest.deleted == ["e2"]


# --- the ONTAP version is read live for each record (an NDU can change it mid-run) ----------------------------------------
class _VersionClient:
    def __init__(self, full: str | Exception) -> None:  # noqa: D107 - test double
        self.full, self.calls = full, []

    def request(self, method, path, query=None, **kw):  # noqa: D102
        self.calls.append((method, path, query))
        if isinstance(self.full, Exception):
            raise self.full
        return {"version": {"full": self.full}}


def _version_stub(tmp_path, live):
    pr = Stub(tmp_path, dry=False)
    pr.baseline = {
        "ontap": {"version": "NetApp Release 9.18.1P6"},
        "file_system": {"generation": 1, "deployment_type": "SINGLE_AZ_1", "throughput_capacity_mbps": 128, "ssd_capacity_gib": 1024},
        "ssd_usage": {"storage_used_ssd_gib_approx": 54.3},
    }
    pr.client = _VersionClient(live)
    pr.ensure_alive = lambda: None  # type: ignore[method-assign]
    return pr


def test_the_record_carries_the_live_ontap_version_not_the_baseline(tmp_path) -> None:
    pr = _version_stub(tmp_path, "NetApp Release 9.19.1P4: Sat Oct 24 10:13:48 UTC 2026")
    env = pr._env(m1.SERIES["g1"], {}, {})  # noqa: SLF001
    assert env["ontap_version"] == "NetApp Release 9.19.1P4"
    assert ("GET", "/cluster", {"fields": "version"}) in pr.client.calls
    assert any("differs from the environment baseline" in c for c in pr.version_caveats(env))


def test_an_unreadable_version_is_recorded_as_unknown_not_as_the_baseline(tmp_path) -> None:
    pr = _version_stub(tmp_path, OSError("connection reset"))
    env = pr._env(m1.SERIES["g1"], {}, {})  # noqa: SLF001
    assert env["ontap_version"] == "unknown"
    assert any("not read" in c for c in pr.version_caveats(env))


def test_a_matching_live_version_adds_no_caveat(tmp_path) -> None:
    pr = _version_stub(tmp_path, "NetApp Release 9.18.1P6: Mon Sep 1 00:00:00 UTC 2026")
    env = pr._env(m1.SERIES["g1"], {}, {})  # noqa: SLF001
    assert env["ontap_version"] == "NetApp Release 9.18.1P6"
    assert pr.version_caveats(env) == []


def test_a_throttled_read_is_waited_out_not_judged() -> None:
    from botocore.exceptions import ClientError

    throttle = ClientError({"Error": {"Code": "ThrottlingException", "Message": "Rate Limit exceeded"}}, "DescribeBackups")
    assert common.is_transient_connection_error(throttle)
    calls: list[int] = []

    def flaky() -> str:
        calls.append(1)
        if len(calls) < 3:
            raise throttle
        return "ok"

    slept: list[float] = []
    assert common.read_with_backoff(flaky, "FSx describe-backups", sleep=slept.append) == "ok"
    assert len(slept) == 2


def test_the_second_10_gib_groups_and_a_later_run_have_their_own_names() -> None:
    import json as _json  # noqa: PLC0415
    import os as _os  # noqa: PLC0415
    import subprocess  # noqa: PLC0415
    import sys as _sys  # noqa: PLC0415
    code = ("import json; from benchmarks.recovery import m1_measure as m; "
            "print(json.dumps([m.SERIES['g10l2'].vol, m.SERIES['g10s2'].profile, m.M1.STATE_FILE, m.M1.MANIFEST_FILE]))")
    def names(run: str | None) -> list:
        env = {k: v for k, v in _os.environ.items() if k != "P5_M1_RUN"} | ({"P5_M1_RUN": run} if run else {})
        return _json.loads(subprocess.run([_sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True).stdout)
    assert names(None) == ["p5m_m1_g10l2", "small-file", "state-m1.json", "teardown-manifest-m1.jsonl"]
    assert names("-r2")[2:] == ["state-m1-r2.json", "teardown-manifest-m1-r2.jsonl"]


def test_a_later_m1_run_has_its_own_client_stack_and_a_stack_only_stage() -> None:
    import os  # noqa: E401, PLC0415
    import subprocess
    import sys
    code = "from benchmarks.recovery import m1_measure as m; print(m.STACK, m.M1.STACK, m.parse_stages('stack'), m.M1.STATE_FILE)"
    out = subprocess.run([sys.executable, "-c", code], env={**os.environ, "P5_M1_RUN": "-r2"}, capture_output=True, text=True, check=True).stdout
    assert "p5m-m1-20261118-r2-client p5m-m1-20261118-r2-client [('stack', '')] state-m1-r2.json" in out


def test_a_later_m1_run_writes_records_under_its_own_names() -> None:
    import os  # noqa: E401, PLC0415
    import subprocess
    import sys
    code = ("from benchmarks.recovery import m1_measure as m;"
            "r=m.build_record if hasattr(m,'build_record') else None;"
            "import inspect;src=inspect.getsource(m);print('{MID}{RUN}-' in src, m.RUN)")
    out = subprocess.run([sys.executable, "-c", code], env={**os.environ, "P5_M1_RUN": "-r2"}, capture_output=True, text=True, check=True).stdout.split()
    assert out == ["True", "-r2"]
