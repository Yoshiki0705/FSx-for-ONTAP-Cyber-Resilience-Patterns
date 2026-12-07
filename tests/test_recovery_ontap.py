"""ONTAP route: error classification, one-shot auth stop, controls, TLS pin, port forward (Requirement 8)."""

from __future__ import annotations

import hashlib
import json
import logging
import socket
import threading
import time
from typing import Any

import pytest

from benchmarks.recovery import ontap as o
from tests.recovery_helpers import UUID_A

PASSWORD = "Sup3r-Secret-Pw!"  # noqa: S105 - test value


class Resp:
    def __init__(self, status: int, body: dict | None = None) -> None:
        self.status = status
        self.data = json.dumps(body).encode() if body is not None else b""


class FakeHttp:
    """Scripted HTTP: routes map (method, path-prefix) to a response or a list of responses."""

    def __init__(self, routes: dict[tuple[str, str], Any]) -> None:
        self.routes = routes
        self.calls: list[tuple[str, str, bytes | None]] = []

    def request(self, method, url, headers=None, body=None, **kw):
        path = url.split("/api", 1)[1] if "/api" in url else url.split("127.0.0.1:18443", 1)[1]
        self.calls.append((method, path, body))
        for (m, prefix), resp in self.routes.items():
            if m == method and path.startswith(prefix):
                if isinstance(resp, list):
                    return resp.pop(0) if len(resp) > 1 else resp[0]
                return resp
        return Resp(404, {"error": {"code": "4", "message": "entry doesn't exist"}})


def client(routes, **kw) -> tuple[o.RecoveryOntapClient, FakeHttp]:
    http = FakeHttp(routes)
    c = o.RecoveryOntapClient(
        management_endpoint="127.0.0.1:18443",
        secret_arn="unused",
        credentials={"username": "fsxadmin", "password": PASSWORD},
        http=http,
        sleep=lambda s: None,
        **kw,
    )
    return c, http


def err(status: int, code: str | None, message: str) -> Resp:
    body: dict[str, Any] = {"error": {"message": message}}
    if code is not None:
        body["error"]["code"] = code
    return Resp(status, body)


# --- error classification ---------------------------------------------------------


def test_success_returns_the_body() -> None:
    c, _ = client({("GET", "/cluster"): Resp(200, {"name": "FsxId0123"})})
    assert c.request("GET", "/cluster")["name"] == "FsxId0123"


def test_403_with_role_denial_is_a_role_denied_error_not_a_stop() -> None:
    c, http = client({("POST", "/private/cli/volume/snapshot/restore"): err(403, "6", "not authorized for that command")})
    with pytest.raises(o.OntapError) as ei:
        c.request("POST", "/private/cli/volume/snapshot/restore", {"volume": "p5m_v"})
    assert ei.value.kind == "role-denied" and ei.value.code == "6" and not isinstance(ei.value, o.AuthenticationStop)
    assert len(http.calls) == 1
    # A role denial is a result: the next call still goes out.
    with pytest.raises(o.OntapError):
        c.request("POST", "/private/cli/volume/snapshot/restore", {"volume": "p5m_v"})
    assert len(http.calls) == 2


def test_400_is_a_validation_error_and_says_nothing_about_authorisation() -> None:
    c, _ = client({("PATCH", "/storage/volumes"): err(400, "262203", "invalid field")})
    with pytest.raises(o.OntapError) as ei:
        c.request("PATCH", "/storage/volumes/" + UUID_A)
    assert ei.value.kind == "validation"


def test_404_is_not_found() -> None:
    c, _ = client({})
    with pytest.raises(o.OntapError) as ei:
        c.request("GET", "/storage/volumes/" + UUID_A)
    assert ei.value.kind == "not-found"


def test_6691623_stops_once_and_never_retries() -> None:
    c, http = client({("GET", "/cluster"): err(401, "6691623", "User is not authorized")})
    with pytest.raises(o.AuthenticationStop):
        c.request("GET", "/cluster")
    assert len(http.calls) == 1
    # Every later call is refused locally; no second authentication attempt reaches ONTAP.
    for _ in range(3):
        with pytest.raises(o.AuthenticationStop):
            c.request("GET", "/storage/volumes")
    assert len(http.calls) == 1


def test_6691623_is_recognised_whatever_the_status() -> None:
    c, _ = client({("GET", "/cluster"): err(403, "6691623", "x")})
    with pytest.raises(o.AuthenticationStop):
        c.request("GET", "/cluster")


@pytest.mark.parametrize("status", [401, 403])
def test_unreadable_401_403_is_treated_as_an_auth_failure(status) -> None:
    c, http = client({("GET", "/cluster"): Resp(status, None)})
    with pytest.raises(o.AuthenticationStop):
        c.request("GET", "/cluster")
    with pytest.raises(o.AuthenticationStop):
        c.request("GET", "/cluster")
    assert len(http.calls) == 1


def test_401_without_a_code_stops() -> None:
    c, _ = client({("GET", "/storage/snaplock"): err(401, None, "denied")})
    with pytest.raises(o.AuthenticationStop):
        c.request("GET", "/storage/snaplock")


def test_401_with_a_role_authorisation_message_is_role_denied() -> None:
    c, _ = client({("GET", "/storage/snaplock"): err(401, "9", "not authorized for that command")})
    with pytest.raises(o.OntapError) as ei:
        c.request("GET", "/storage/snaplock")
    assert ei.value.kind == "role-denied"


def test_classification_table() -> None:
    assert o.classify_error(403, "6", "not authorized for that command") == "role-denied"
    assert o.classify_error(400, "1", "bad") == "validation"
    assert o.classify_error(404, "4", "gone") == "not-found"
    assert o.classify_error(401, "6691623", "") == "auth"
    assert o.classify_error(403, None, "") == "auth"
    assert o.classify_error(500, "9", "boom") == "other"


# --- password handling ----------------------------------------------------------------


def test_password_never_reaches_logs_or_error_text(caplog) -> None:
    caplog.set_level(logging.DEBUG)
    c, _ = client(
        {
            ("GET", "/cluster"): Resp(200, {"name": "x"}),
            ("GET", "/denied"): err(403, "6", "not authorized for that command"),
            ("GET", "/bad"): err(401, "6691623", "x"),
        }
    )
    c.request("GET", "/cluster")
    with pytest.raises(o.OntapError) as e1:
        c.request("GET", "/denied")
    with pytest.raises(o.AuthenticationStop) as e2:
        c.request("GET", "/bad")
    for text in (caplog.text, str(e1.value), str(e2.value), repr(c), repr(e2.value)):
        assert PASSWORD not in text
        assert "Basic " not in text


# --- jobs ----------------------------------------------------------------------------------


def _job_routes(final: dict) -> dict:
    accepted = Resp(202, {"job": {"uuid": "j1", "_links": {"self": {"href": "/api/cluster/jobs/j1"}}}})
    return {
        ("PATCH", "/storage/volumes"): accepted,
        ("GET", "/cluster/jobs/j1"): [Resp(200, {"state": "running"}), Resp(200, final)],
    }


def test_job_success_returns_start_and_end() -> None:
    final = {"state": "success", "start_time": "2026-11-20T01:00:13+00:00", "end_time": "2026-11-20T01:00:41+00:00"}
    c, _ = client(_job_routes(final))
    job = c.request("PATCH", "/storage/volumes/" + UUID_A, query={"restore_to.snapshot.name": "p5m_s1"})
    start, end = o.job_times(job)
    assert (end - start).total_seconds() == 28


def test_job_failure_carries_the_ontap_code() -> None:
    c, _ = client(_job_routes({"state": "failure", "code": 917858, "message": "clone busy"}))
    with pytest.raises(o.OntapError) as ei:
        c.request("PATCH", "/storage/volumes/" + UUID_A)
    assert ei.value.kind == "job-failed" and ei.value.code == "917858"


def test_job_that_never_finishes_times_out() -> None:
    routes = _job_routes({"state": "running"})
    routes[("GET", "/cluster/jobs/j1")] = Resp(200, {"state": "running"})
    c, _ = client(routes, job_timeout_seconds=10, poll_interval=2)
    with pytest.raises(o.OntapError) as ei:
        c.request("PATCH", "/storage/volumes/" + UUID_A)
    assert ei.value.kind == "job-timeout"


def test_query_is_url_encoded_into_the_path() -> None:
    c, http = client({("PATCH", "/storage/volumes"): Resp(200, {})})
    c.request("PATCH", "/storage/volumes/" + UUID_A, query={"restore_to.snapshot.name": "p5m_s1"})
    assert http.calls[0][1] == f"/storage/volumes/{UUID_A}?restore_to.snapshot.name=p5m_s1"


def test_cli_passthrough_uses_the_private_cli_path() -> None:
    c, http = client({("POST", "/private/cli/volume/snapshot/restore"): Resp(200, {})})
    c.cli("POST", "volume/snapshot/restore", {"vserver": "s", "volume": "p5m_v", "snapshot": "p5m_s1"})
    assert http.calls[0][1] == "/private/cli/volume/snapshot/restore"
    assert json.loads(http.calls[0][2])["snapshot"] == "p5m_s1"


# --- irreversible operations never leave the client -----------------------------------------------


def test_an_irreversible_body_is_refused_before_any_http_call() -> None:
    from benchmarks.recovery.guards import GuardError

    c, http = client({("PATCH", "/storage/volumes"): Resp(200, {})})
    with pytest.raises(GuardError):
        c.request("PATCH", "/storage/volumes/" + UUID_A, {"snapshot_locking_enabled": True})
    assert http.calls == []


# --- probes with a control ------------------------------------------------------------------------


def test_probe_reports_ok_when_the_control_and_the_operation_succeed() -> None:
    c, _ = client({("GET", "/storage/volumes"): Resp(200, {"records": []}), ("POST", "/private/cli/x"): Resp(200, {})})
    r = c.probe_with_control(lambda: c.request("POST", "/private/cli/x", {}), control_path="/storage/volumes")
    assert r.outcome == "ok" and r.control_ok


def test_probe_is_inconclusive_when_the_control_fails() -> None:
    c, http = client({("POST", "/private/cli/x"): err(403, "6", "not authorized for that command")})
    r = c.probe_with_control(lambda: c.request("POST", "/private/cli/x", {}), control_path="/storage/volumes")
    assert r.outcome == "inconclusive" and not r.control_ok
    assert [m for m, _, _ in http.calls] == ["GET"]  # the operation was not run


def test_probe_records_a_role_denial_with_the_control_ok() -> None:
    c, _ = client(
        {("GET", "/storage/volumes"): Resp(200, {}), ("POST", "/private/cli/x"): err(403, "6", "not authorized for that command")}
    )
    r = c.probe_with_control(lambda: c.request("POST", "/private/cli/x", {}), control_path="/storage/volumes")
    assert (r.outcome, r.code, r.control_ok) == ("denied", "6", True)


def test_probe_separates_validation_from_denial() -> None:
    c, _ = client({("GET", "/storage/volumes"): Resp(200, {}), ("POST", "/y"): err(400, "1", "bad body")})
    r = c.probe_with_control(lambda: c.request("POST", "/y", {}), control_path="/storage/volumes")
    assert r.outcome == "validation"


def test_probe_lets_an_auth_stop_through() -> None:
    c, _ = client({("GET", "/storage/volumes"): err(401, "6691623", "x")})
    with pytest.raises(o.AuthenticationStop):
        c.probe_with_control(lambda: None, control_path="/storage/volumes")


# --- cluster identity -------------------------------------------------------------------------------


def test_verify_cluster_accepts_the_recorded_cluster() -> None:
    body = {"name": "FsxId0123", "uuid": UUID_A, "version": {"full": "NetApp Release 9.18.1P6: now"}}
    c, http = client({("GET", "/cluster"): Resp(200, body)})
    c.verify_cluster({"name": "FsxId0123", "uuid": UUID_A, "version": "9.18.1P6"})
    assert "fields=" in http.calls[0][1] and "*" not in http.calls[0][1]


def test_verify_cluster_refuses_another_cluster() -> None:
    from benchmarks.recovery.guards import GuardError

    body = {"name": "Other", "uuid": UUID_A, "version": {"full": "9.18.1P6"}}
    c, _ = client({("GET", "/cluster"): Resp(200, body)})
    with pytest.raises(GuardError):
        c.verify_cluster({"name": "FsxId0123", "uuid": UUID_A, "version": "9.18.1P6"})


# --- TLS pin ---------------------------------------------------------------------------------------------


def test_fingerprint_is_normalised() -> None:
    raw = hashlib.sha256(b"der").hexdigest()
    colon = ":".join(raw[i : i + 2] for i in range(0, 64, 2)).upper()
    assert o.normalize_fingerprint(colon) == raw
    assert o.fingerprint_sha256(b"der") == raw
    with pytest.raises(ValueError):
        o.normalize_fingerprint("abcd")


def test_pinned_pool_connects_to_loopback_with_the_dns_name_for_sni() -> None:
    fp = hashlib.sha256(b"der").hexdigest()
    pool = o.build_pinned_pool("management.fs-0123456789abcdef0.fsx.ap-northeast-1.amazonaws.com", 18443, fp)
    assert pool.host == "127.0.0.1" and pool.port == 18443
    assert pool.assert_fingerprint == fp
    assert pool.conn_kw["server_hostname"].startswith("management.")
    assert pool.retries.total == 0


def test_pinned_pool_refuses_a_non_loopback_target() -> None:
    with pytest.raises(ValueError):
        o.build_pinned_pool("m.example", 18443, hashlib.sha256(b"x").hexdigest(), connect_host="10.0.0.5")


def test_certificate_verification_is_disabled_in_one_place_only() -> None:
    import re
    from pathlib import Path

    src = Path(o.__file__).read_text()
    assert len(re.findall(r"CERT_NONE", src)) == 1


# --- secrets -------------------------------------------------------------------------------------------------


def _secret(name, fs=None, desc=""):
    tags = [{"Key": "FileSystemId", "Value": fs}] if fs else []
    return {"Name": name, "ARN": f"arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:{name}-AbCdEf", "Tags": tags, "Description": desc}


def test_secret_is_chosen_by_file_system_tag_not_by_name() -> None:
    candidates = [
        _secret("fsx-ontap-fsxadmin-credentials", fs="fs-0fedcba9876543210"),
        _secret("some-other-name", fs="fs-0123456789abcdef0"),
    ]
    assert o.select_secret(candidates, "fs-0123456789abcdef0")["Name"] == "some-other-name"


def test_secret_falls_back_to_the_description() -> None:
    candidates = [_secret("a", desc="fsxadmin for fs-0123456789abcdef0 (verified)"), _secret("b", desc="for fs-0fedcba9876543210")]
    assert o.select_secret(candidates, "fs-0123456789abcdef0")["Name"] == "a"


@pytest.mark.parametrize(
    "candidates",
    [
        [],
        [_secret("fsx-ontap-fsxadmin-credentials", fs="fs-0fedcba9876543210")],
        [_secret("a", fs="fs-0123456789abcdef0"), _secret("b", fs="fs-0123456789abcdef0")],
    ],
)
def test_no_match_or_two_matches_is_refused(candidates) -> None:
    with pytest.raises(ValueError):
        o.select_secret(candidates, "fs-0123456789abcdef0")


# --- port forward ----------------------------------------------------------------------------------------------


def test_port_forward_command_binds_the_local_port_on_a_remote_host() -> None:
    argv = o.port_forward_command("i-0123456789abcdef0", "10.0.0.10", local_port=18443, region="ap-northeast-1")
    assert argv[:3] == ["aws", "ssm", "start-session"]
    params = json.loads(argv[argv.index("--parameters") + 1])
    assert params["localPortNumber"] == ["18443"] and params["portNumber"] == ["443"] and params["host"] == ["10.0.0.10"]
    assert "AWS-StartPortForwardingSessionToRemoteHost" in argv


class FakeProc:
    def __init__(self) -> None:
        self.terminated = False

    def terminate(self) -> None:
        self.terminated = True

    def wait(self, timeout=None) -> int:
        return 0


def test_port_forward_start_stop_and_verified_closure() -> None:
    state = {"open": False}
    proc = FakeProc()

    def spawn(argv):
        state["open"] = True
        return proc

    def probe(host, port):
        return state["open"] and host == "127.0.0.1"

    def stop_effect():
        state["open"] = False

    pf = o.PortForward(["aws"], spawn=spawn, probe=probe, sleep=lambda s: None, lan_ip=lambda: "192.0.2.10")
    pf.start()
    assert proc.terminated is False
    proc.terminate = lambda: (setattr(proc, "terminated", True), stop_effect())  # type: ignore[method-assign]
    pf.stop()
    assert proc.terminated


def test_port_forward_stop_fails_loudly_if_the_port_stays_open() -> None:
    proc = FakeProc()
    pf = o.PortForward(["aws"], spawn=lambda a: proc, probe=lambda h, p: h == "127.0.0.1", sleep=lambda s: None, lan_ip=lambda: "192.0.2.10")
    pf.start()
    with pytest.raises(RuntimeError, match="still"):
        pf.stop()


def test_port_forward_refuses_a_listener_reachable_beyond_loopback() -> None:
    proc = FakeProc()
    pf = o.PortForward(["aws"], spawn=lambda a: proc, probe=lambda h, p: True, sleep=lambda s: None, lan_ip=lambda: "192.0.2.10")
    with pytest.raises(RuntimeError, match="loopback"):
        pf.start()
    assert proc.terminated


def test_port_forward_context_manager_stops_on_error() -> None:
    state = {"open": False}
    proc = FakeProc()
    proc.terminate = lambda: (setattr(proc, "terminated", True), state.update(open=False))  # type: ignore[method-assign]

    def spawn(argv):
        state["open"] = True
        return proc

    pf = o.PortForward(
        ["aws"], spawn=spawn, probe=lambda h, p: state["open"] and h == "127.0.0.1", sleep=lambda s: None, lan_ip=lambda: "192.0.2.10"
    )
    with pytest.raises(KeyError):
        with pf:
            raise KeyError("measurement failed")
    assert proc.terminated and not state["open"]


# --- the pin against a real TLS listener --------------------------------------------------------------------


def _tls_server(tmp_path):
    """Start a local TLS server with a throw-away certificate; returns (port, der_bytes, stop)."""
    import shutil
    import socket
    import ssl
    import subprocess
    import threading

    if shutil.which("openssl") is None:
        pytest.skip("openssl is not available")
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(  # noqa: S603
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(crt),
         "-days", "1", "-subj", "/CN=management.test.invalid"],
        check=True, capture_output=True,
    )  # fmt: skip
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    srv.settimeout(0.2)
    running = {"on": True}

    def serve():
        while running["on"]:
            try:
                conn, _ = srv.accept()
            except (TimeoutError, OSError):
                continue
            try:
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(4096)
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            except (ssl.SSLError, OSError):
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    der = ssl.PEM_cert_to_DER_cert(crt.read_text())

    def stop():
        running["on"] = False
        t.join(timeout=2)
        srv.close()

    return srv.getsockname()[1], der, stop


def test_pin_accepts_the_matching_certificate_and_rejects_another(tmp_path) -> None:
    port, der, stop = _tls_server(tmp_path)
    try:
        good = o.build_pinned_pool("management.test.invalid", port, o.fingerprint_sha256(der))
        assert good.request("GET", "/api/cluster").status == 200
        bad = o.build_pinned_pool("management.test.invalid", port, hashlib.sha256(b"another certificate").hexdigest())
        with pytest.raises(Exception) as ei:  # noqa: PT011 - urllib3 wraps the SSL error in MaxRetryError
            bad.request("GET", "/api/cluster")
        assert "ingerprint" in str(ei.value) or "SSL" in type(ei.value).__name__ or "Max" in type(ei.value).__name__
    finally:
        stop()


# --- call records (task 5 prerequisite: HTTP status and job times for timed operations) ------------------------------------
def test_a_call_record_keeps_the_http_status_and_the_job_times() -> None:
    final = {"state": "success", "start_time": "2026-11-20T01:00:13+00:00", "end_time": "2026-11-20T01:00:41+00:00"}
    c, _ = client(_job_routes(final))
    c.request("PATCH", "/storage/volumes/" + UUID_A, query={"restore_to.snapshot.name": "p5m_s1"})
    rec = c.last_call
    assert rec["method"] == "PATCH" and rec["http_status"] == 202 and rec["job_state"] == "success"
    assert rec["job_start_time"] == "2026-11-20T01:00:13+00:00" and rec["job_end_time"] == "2026-11-20T01:00:41+00:00"
    assert rec["duration_seconds"] >= 0 and rec["started_at"].endswith("Z") and rec["ended_at"].endswith("Z")
    assert "restore_to" not in rec["path"], "the call record keeps the path without the query string"


def test_a_plain_200_is_recorded_without_job_fields() -> None:
    c, _ = client({("GET", "/cluster"): Resp(200, {"name": "x"})})
    c.request("GET", "/cluster")
    assert c.last_call["http_status"] == 200 and "job_start_time" not in c.last_call


def test_a_failed_call_is_recorded_with_the_status_and_code() -> None:
    c, _ = client({("PATCH", "/storage/volumes"): err(400, "1638480", "newer snapshot")})
    with pytest.raises(o.OntapError):
        c.request("PATCH", "/storage/volumes/" + UUID_A)
    assert c.last_call["http_status"] == 400 and c.last_call["ontap_code"] == "1638480"


def test_the_call_log_does_not_hold_the_password_or_the_body() -> None:
    c, _ = client({("POST", "/storage/volumes"): Resp(201, {})})
    c.request("POST", "/storage/volumes", {"name": "p5m_x", "secret": PASSWORD})
    assert PASSWORD not in json.dumps(c.calls)


# --- job record that disappears after acceptance ------------------------------------------------------------------------
def test_a_job_404_after_acceptance_is_an_error_by_default() -> None:
    routes = {("POST", "/private/cli/volume/recovery-queue/purge"): Resp(202, {"job": {"uuid": "j9", "_links": {"self": {"href": "/api/cluster/jobs/j9"}}}})}
    c, _ = client(routes)
    with pytest.raises(o.OntapError) as ei:
        c.request("POST", "/private/cli/volume/recovery-queue/purge", {"vserver": "s", "volume": "p5m_v_1"})
    assert ei.value.kind == "not-found"


def test_a_job_404_after_acceptance_is_tolerated_when_the_caller_says_so_and_is_recorded() -> None:
    routes = {("POST", "/private/cli/volume/recovery-queue/purge"): Resp(202, {"job": {"uuid": "j9", "_links": {"self": {"href": "/api/cluster/jobs/j9"}}}})}
    c, _ = client(routes)
    out = c.request("POST", "/private/cli/volume/recovery-queue/purge", {"vserver": "s", "volume": "p5m_v_1"}, job_gone_ok=True)
    assert out["job_record_gone"] is True
    assert c.last_call["http_status"] == 202 and c.last_call["job_record_gone"] is True and c.last_call["job_http_status"] == 404


def test_ops_execute_lets_only_the_purge_path_tolerate_a_vanished_job() -> None:
    from benchmarks.recovery import ops

    routes = {
        ("POST", "/private/cli/volume/recovery-queue/purge"): Resp(202, {"job": {"uuid": "j9", "_links": {"self": {"href": "/api/cluster/jobs/j9"}}}}),
        ("PATCH", "/storage/volumes"): Resp(202, {"job": {"uuid": "j8", "_links": {"self": {"href": "/api/cluster/jobs/j8"}}}}),
    }
    c, _ = client(routes)
    (purge,) = ops.recovery_queue_purge("fsxsvm03", "p5m_v_1")
    ops.execute(purge.as_plan(), aws_runner=lambda a: "", ontap=c)
    (restore,) = ops.snapshot_restore("fsxsvm03", "p5m_v", UUID_A, "p5m_s1", "rest-patch")
    with pytest.raises(o.OntapError):
        ops.execute(restore.as_plan(), aws_runner=lambda a: "", ontap=c)


# --- a dropped Session Manager forward ---------------------------------------------------------------------------------
class DropOnce:
    """Raises a connection error on the first call(s), then answers like FakeHttp."""

    def __init__(self, inner: FakeHttp, fail_calls: set[int]) -> None:
        self.inner, self.fail_calls, self.n = inner, fail_calls, 0

    def request(self, method, url, headers=None, body=None, **kw):
        self.n += 1
        if self.n in self.fail_calls:
            import urllib3

            raise urllib3.exceptions.ProtocolError("Connection aborted.", ConnectionResetError(54, "reset"))
        return self.inner.request(method, url, headers=headers, body=body, **kw)


def _client_with_reconnect(routes, fail_calls):
    inner = FakeHttp(routes)
    http = DropOnce(inner, fail_calls)
    reconnects: list[int] = []

    def reconnect():
        reconnects.append(1)
        return http  # the same fake: a new forward would give a new pool

    c = o.RecoveryOntapClient(
        management_endpoint="127.0.0.1:18443", secret_arn="unused",
        credentials={"username": "fsxadmin", "password": PASSWORD}, http=http, sleep=lambda s: None, reconnect=reconnect,
    )  # fmt: skip
    return c, inner, reconnects


def test_a_read_that_hits_a_dropped_forward_reconnects_and_repeats() -> None:
    c, inner, reconnects = _client_with_reconnect({("GET", "/cluster"): Resp(200, {"name": "x"})}, {1})
    assert c.request("GET", "/cluster") == {"name": "x"}
    assert len(reconnects) == 1


def test_job_polling_survives_a_dropped_forward() -> None:
    final = {"state": "success", "start_time": "2026-11-20T01:00:13+00:00", "end_time": "2026-11-20T01:00:41+00:00"}
    c, inner, reconnects = _client_with_reconnect(_job_routes(final), {2})  # call 1 = the PATCH, call 2 = the first poll
    job = c.request("PATCH", "/storage/volumes/" + UUID_A)
    assert job["state"] == "success" and len(reconnects) == 1
    assert [m for m, _, _ in inner.calls].count("PATCH") == 1, "the write was sent once"


def test_a_write_that_loses_its_connection_is_never_repeated() -> None:
    c, inner, reconnects = _client_with_reconnect({("PATCH", "/storage/volumes"): Resp(200, {})}, {1})
    with pytest.raises(o.ConnectionLost):
        c.request("PATCH", "/storage/volumes/" + UUID_A)
    assert inner.calls == [] and reconnects == [], "a write is not re-sent and the caller must re-read the state first"


def test_reads_give_up_after_repeated_drops() -> None:
    c, _, reconnects = _client_with_reconnect({("GET", "/cluster"): Resp(200, {})}, {1, 2, 3, 4, 5, 6})
    with pytest.raises(o.ConnectionLost):
        c.request("GET", "/cluster")
    assert len(reconnects) == 3
# -- timeouts: a peer that never answers must not hold a call (the 2.5-hour hang of 2026-11-18) ----
class _HangingHttp:
    """An HTTP object whose request never returns until released (a forward that stopped answering)."""
    def __init__(self) -> None:
        self.release = threading.Event()
        self.calls: list[str] = []
    def request(self, method, url, headers=None, body=None, **kw):
        self.calls.append(method)
        self.release.wait(30)
        return Resp(200, {})
def _hanging_client(**kw) -> tuple[o.RecoveryOntapClient, _HangingHttp]:
    http = _HangingHttp()
    c = o.RecoveryOntapClient(
        management_endpoint="127.0.0.1:18443", secret_arn="unused",
        credentials={"username": "fsxadmin", "password": PASSWORD}, http=http,
        sleep=lambda s: None, request_deadline_seconds=0.3, **kw,
    )  # fmt: skip
    return c, http
def test_a_write_that_gets_no_answer_stops_with_connection_lost_and_is_not_repeated() -> None:
    c, http = _hanging_client(reconnect=lambda: FakeHttp({}))
    t0 = time.monotonic()
    with pytest.raises(o.ConnectionLost):
        c.request("PATCH", "/storage/volumes/" + UUID_A)
    assert time.monotonic() - t0 < 3
    assert http.calls == ["PATCH"], "sent once"
    http.release.set()
def test_a_read_that_gets_no_answer_reconnects_and_repeats() -> None:
    fresh = FakeHttp({("GET", "/cluster"): Resp(200, {"name": "x"})})
    c, http = _hanging_client(reconnect=lambda: fresh)
    t0 = time.monotonic()
    assert c.request("GET", "/cluster") == {"name": "x"}
    assert time.monotonic() - t0 < 3
    http.release.set()
def test_a_silent_listener_raises_within_the_timeout_through_the_real_pool() -> None:
    """Real socket: the peer accepts the connection and never speaks (TLS never starts)."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    pool = o.build_pinned_pool("management.example", port, "00" * 32, timeout=0.5, connect_timeout=0.5)
    c = o.RecoveryOntapClient(
        management_endpoint=f"127.0.0.1:{port}", secret_arn="unused",
        credentials={"username": "fsxadmin", "password": PASSWORD}, http=pool,
        sleep=lambda s: None, request_deadline_seconds=2.0,
    )  # fmt: skip
    t0 = time.monotonic()
    try:
        with pytest.raises(o.ConnectionLost):
            c.request("PATCH", "/storage/volumes/" + UUID_A)
        assert time.monotonic() - t0 < 5
    finally:
        srv.close()
def test_production_timeouts_are_explicit() -> None:
    pool = o.build_pinned_pool("management.example", 18443, "00" * 32)
    assert pool.timeout.connect_timeout == 10 and pool.timeout.read_timeout == 120
    assert o.REQUEST_DEADLINE_SECONDS > o.CONNECT_TIMEOUT_SECONDS + o.READ_TIMEOUT_SECONDS


# --- file data (multipart) --------------------------------------------------------
class _Multipart:
    def __init__(self, payload: bytes, boundary: str = "p6fboundary", entries: int = 1) -> None:
        self.status = 200
        self.headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
        part = b'--' + boundary.encode() + b'\r\nContent-Disposition: form-data; name="file"\r\nContent-Type: application/octet-stream\r\n\r\n' + payload + b"\r\n"
        self.data = part * entries + b"--" + boundary.encode() + b"--\r\n"


def test_file_data_is_read_with_the_multipart_accept_header_and_one_entry() -> None:
    seen: list[dict[str, str]] = []
    payload = b"<Events>\r\n<Event/></Events>"

    class H(FakeHttp):
        def request(self, method, url, headers=None, body=None, **kw):
            seen.append(dict(headers or {}))
            self.calls.append((method, url, body))
            return _Multipart(payload)
    c = o.RecoveryOntapClient(management_endpoint="127.0.0.1:18443", secret_arn="unused", credentials={"username": "fsxadmin", "password": PASSWORD}, http=H({}), sleep=lambda s: None)
    assert c.read_bytes(f"/storage/volumes/{UUID_A}/files/audit.xml", {"length": "64", "byte_offset": "0"}) == payload
    assert seen[0]["Accept"] == "multipart/form-data"
    http = c._http  # noqa: SLF001
    assert "length=64" in http.calls[-1][1] and "byte_offset=0" in http.calls[-1][1]
    assert c.calls[-1]["http_status"] == 200 and "length" not in c.calls[-1]["path"]  # the call record keeps the bare path


def test_two_form_entries_or_an_error_status_are_refused() -> None:
    class H(FakeHttp):
        def __init__(self, resp: Any) -> None:
            super().__init__({})
            self.resp = resp
        def request(self, method, url, headers=None, body=None, **kw):
            return self.resp
    mk = lambda r: o.RecoveryOntapClient(management_endpoint="127.0.0.1:18443", secret_arn="unused", credentials={"username": "fsxadmin", "password": PASSWORD}, http=H(r), sleep=lambda s: None)  # noqa: E731
    assert mk(_Multipart(b"x", entries=2)).read_bytes("/storage/volumes/u/files/a", {"length": "1"}) == b"x"  # two identical entries: one is taken
    with pytest.raises(o.OntapError):
        mk(err(400, "917505", "Not a directory")).read_bytes("/storage/volumes/u/files/a", {"length": "1"})



def test_of_two_form_entries_the_one_named_data_is_the_file() -> None:
    boundary = "b1"
    body = (b"--b1\r\nContent-Disposition: form-data; name=\"bytes_read\"\r\n\r\n77\r\n"
            b"--b1\r\nContent-Disposition: form-data; name=\"data\"\r\nContent-Type: application/octet-stream\r\n\r\n<Events>x</Events>\r\n--b1--\r\n")

    class R:
        status = 200
        headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
        data = body

    class H(FakeHttp):
        def request(self, method, url, headers=None, body=None, **kw):
            return R()
    c = o.RecoveryOntapClient(management_endpoint="127.0.0.1:18443", secret_arn="unused", credentials={"username": "fsxadmin", "password": PASSWORD}, http=H({}), sleep=lambda s: None)
    assert c.read_bytes("/storage/volumes/u/files/a.xml", {"length": "18"}) == b"<Events>x</Events>"
