"""ONTAP route for the measurements (Requirement 8, design "fsxadmin の権限と ONTAP の経路").

Built on ``solutions.shared.ontap_client.OntapClient`` (REST calls, auth headers, base URL). What
this module adds is what the measurements need and the shared client does not do:

* the ONTAP error code is kept, and a failed login (code 6691623) stops everything after one
  attempt, with no retry and no further request;
* 401/403 are told apart: a role denial is a result, an unreadable one is an auth failure;
* a probe runs a control first and refuses to call the result a permission answer without it;
* the TLS connection goes to ``127.0.0.1`` through the port forward and is pinned to the
  certificate fingerprint recorded in the environment baseline;
* irreversible requests are refused before any HTTP call.

The ARP methods of ``OntapClient`` are not used (Requirement 8.10).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import socket
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode

import urllib3

from benchmarks.recovery import guards
from solutions.shared.ontap_client import OntapApiError, OntapClient

logger = logging.getLogger(__name__)
_CONNECTION_ERRORS = (urllib3.exceptions.HTTPError, ConnectionError, OSError)
# A socket timeout is per receive call, so a peer that never answers (a dropped Session Manager
# forward) or that trickles bytes can still hold one call for hours. Every call therefore also gets
# a wall-clock deadline (``RecoveryOntapClient.request_deadline_seconds``). Job polling is bounded
# separately by ``job_timeout_seconds``.
CONNECT_TIMEOUT_SECONDS = 10.0
READ_TIMEOUT_SECONDS = 120.0
REQUEST_DEADLINE_SECONDS = CONNECT_TIMEOUT_SECONDS + READ_TIMEOUT_SECONDS + 10.0


def _utc_text() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")



AUTH_FAILURE_CODE = "6691623"
ROLE_DENIED_CODE = "6"
LOOPBACK = "127.0.0.1"


@dataclass
class OntapError(OntapApiError):
    """An ONTAP failure that keeps the error code and a coarse kind.

    Attributes:
        code: ONTAP error code as text, when the body carried one.
        kind: ``role-denied``, ``auth``, ``validation``, ``not-found``, ``job-failed``,
            ``job-timeout`` or ``other``.
    """

    code: str | None = None
    kind: str = "other"


@dataclass
class ConnectionLost(OntapError):  # noqa: N818 - named for what happened
    """The connection dropped (for example the Session Manager forward). A write is never repeated.

    The caller re-reads the state to learn whether the write was applied, then decides.
    """


@dataclass
class AuthenticationStop(OntapError):  # noqa: N818 - named for what the caller must do
    """The login failed (or looked like it did). The run must stop; nothing is retried."""


def classify_error(status: int, code: str | None, message: str) -> str:
    """Classify an ONTAP error response (Requirement 5.12, 8.3).

    A role denial is a result for that operation. A failed login, or a 401/403 whose body does
    not say it is a role denial, is an authentication failure and stops the run.
    """
    if code == AUTH_FAILURE_CODE:
        return "auth"
    if status in (401, 403):
        if code == ROLE_DENIED_CODE or "not authorized for that command" in message.lower():
            return "role-denied"
        return "auth"
    if status == 400:
        return "validation"
    if status == 404:
        return "not-found"
    return "other"


def job_times(job: Mapping[str, Any]) -> tuple[datetime, datetime]:
    """Start and end of an ONTAP job, from the job record's own clock."""
    return datetime.fromisoformat(job["start_time"]), datetime.fromisoformat(job["end_time"])


@dataclass(frozen=True)
class ProbeResult:
    """Outcome of one capability probe, with the control that backs it."""

    outcome: str  # ok | denied | validation | not-found | error | inconclusive
    control_ok: bool
    status: int | None = None
    code: str | None = None


def _file_data_part(parts: list[Any], status: int, target: str) -> bytes:
    """The file bytes of a multipart file read. The first FM1 teardown got two form entries for one read, so the entry is chosen by
    name (``data``), then by having a file name, then by size; the caller compares the byte count with the size ONTAP lists."""
    if not parts:
        raise OntapError(status, "file data arrived without a form entry", target, None, "unexpected")
    def name(part: Any) -> str:
        return str(part.get_param("name", header="content-disposition") or "")
    chosen = [p for p in parts if name(p) == "data"] or [p for p in parts if p.get_filename()] or sorted(parts, key=lambda p: len(p.get_payload(decode=True) or b""))[-1:]
    if len(chosen) != 1:
        described = ", ".join(f"{name(p) or '?'}:{len(p.get_payload(decode=True) or b'')}" for p in parts)
        raise OntapError(status, f"file data arrived as {len(parts)} form entries ({described}); none is the data", target, None, "unexpected")
    return bytes(chosen[0].get_payload(decode=True) or b"")


@dataclass
class RecoveryOntapClient(OntapClient):
    """``OntapClient`` for the measurements: pinned, error-code aware and one-shot on auth failure.

    Attributes:
        credentials: ``{"username", "password"}``; read from the secret chosen by file system.
        http: A ``request(method, url, headers=..., body=...)`` object. The pinned pool in
            production, a fake in tests.
        sleep: Sleep function (replaced in tests).
        poll_interval: Seconds between job polls.
        job_timeout_seconds: Give up polling a job after this many seconds.
        request_deadline_seconds: Wall-clock limit for one HTTP call. A call that has not returned
            by then counts as a lost connection: a write stops with ``ConnectionLost`` and is never
            repeated, a read reconnects as for any other drop.
    """

    credentials: dict[str, str] | None = field(default=None, repr=False)
    http: Any = field(default=None, repr=False)
    sleep: Callable[[float], None] = field(default=time.sleep, repr=False)
    poll_interval: float = 2.0
    job_timeout_seconds: float = 900.0
    request_deadline_seconds: float = REQUEST_DEADLINE_SECONDS
    reconnect: Callable[[], Any] | None = field(default=None, repr=False)
    max_reconnects: int = 3
    calls: list[dict[str, Any]] = field(default_factory=list, repr=False)
    _stopped: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        """Take credentials and the HTTP object from the caller; never touch Secrets Manager here."""
        if self.credentials is None or self.http is None:
            raise ValueError("credentials and http are required (select the secret with select_secret first)")
        self._credentials = dict(self.credentials)
        self._http = self.http

    # -- requests -----------------------------------------------------------------------

    @property
    def last_call(self) -> dict[str, Any]:
        """Record of the latest call: HTTP status, ONTAP job times and the local start and end.

        The record holds the path without the query string and never the body or the credentials.
        """
        return self.calls[-1]

    def request(
        self,
        method: str,
        path: str,
        body: Mapping[str, Any] | None = None,
        query: Mapping[str, str] | None = None,
        *,
        job_gone_ok: bool = False,
    ) -> dict[str, Any]:
        """Send one REST request. ``path`` is relative to ``/api``.

        ``job_gone_ok`` accepts a 404 on the job record after the request was accepted (202). It is
        for the recovery-queue purge, whose job record can be gone before the first poll; the caller
        must then confirm the effect by reading the state.
        """
        if query:
            path = f"{path}?{urlencode(query, safe=',.:_')}"
        return self._request(method, path, dict(body) if body is not None else None, job_gone_ok=job_gone_ok)

    def cli(self, method: str, cli_path: str, body: Mapping[str, Any] | None = None, query: Mapping[str, str] | None = None) -> dict[str, Any]:
        """CLI passthrough: ``/api/private/cli/<cli_path>``."""
        return self.request(method, f"/private/cli/{cli_path.strip('/')}", body, query)

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None, *, job_gone_ok: bool = False) -> dict[str, Any]:
        if self._stopped:
            raise AuthenticationStop(401, "an earlier request failed authentication; nothing is retried", path, None, "auth")
        guards.check_request(method, f"/api{path}", body)
        encoded = json.dumps(body).encode() if body is not None else None
        bare = path.split("?", 1)[0]
        logger.info("ONTAP API %s %s", method, bare)
        record: dict[str, Any] = {"method": method, "path": bare, "started_at": _utc_text(), "_t0": time.monotonic()}
        self.calls.append(record)
        try:
            status, data = self._send_resilient(method, f"{self._base_url}{path}", encoded)
            record["http_status"] = status
            if status >= 400:
                self._raise(status, data, path)
            if status == 202:
                return self._poll_job(data, job_gone_ok=job_gone_ok)
            return data
        except OntapError as exc:
            record.setdefault("http_status", exc.status_code)
            if exc.code is not None:
                record["ontap_code"] = exc.code
            record["error_kind"] = exc.kind
            raise
        finally:
            record["ended_at"] = _utc_text()
            record["duration_seconds"] = round(time.monotonic() - record.pop("_t0"), 3)

    def _send_resilient(self, method: str, url: str, encoded: bytes | None) -> tuple[int, dict[str, Any]]:
        """Send; reads are repeated on a new connection after a drop, writes never are."""
        drops = 0
        target = url.split("?", 1)[0]
        while True:
            try:
                return self._send(method, url, encoded)
            except _CONNECTION_ERRORS as exc:
                if method != "GET":
                    raise ConnectionLost(0, f"connection lost during {method}; the write may or may not have been applied", target, None, "connection-lost") from exc
                drops += 1
                if self.reconnect is None or drops > self.max_reconnects:
                    raise ConnectionLost(0, "connection lost and could not be re-established", target, None, "connection-lost") from exc
                logger.warning("connection dropped on a read; reconnecting (%d/%d)", drops, self.max_reconnects)
                new_http = self.reconnect()
                if new_http is not None:
                    self._http = new_http

    def _send(self, method: str, url: str, encoded: bytes | None) -> tuple[int, dict[str, Any]]:
        resp = self._call_with_deadline(method, url, encoded)
        try:
            data = json.loads(resp.data.decode()) if resp.data else {}
        except ValueError:
            data = {}
        return resp.status, data if isinstance(data, dict) else {}

    def read_bytes(self, path: str, query: Mapping[str, str]) -> bytes:
        """``GET`` that returns file data: ONTAP sends a file's bytes only with ``Accept: multipart/form-data`` (and ``length``, at most
        1 MB per read; ONTAP REST reference, "Manage files and directories"). The single form entry's payload is returned.
        A read through the JSON path gets HTTP 400 "Not a directory" (first FM1 run)."""
        import email.parser  # noqa: PLC0415
        import email.policy  # noqa: PLC0415
        if self._stopped:
            raise AuthenticationStop(401, "an earlier request failed authentication; nothing is retried", path, None, "auth")
        full = f"{path}?{urlencode(query, safe=',.:_')}"
        guards.check_request("GET", f"/api{full}", None)
        bare = path.split("?", 1)[0]
        logger.info("ONTAP API GET %s (file data)", bare)
        record: dict[str, Any] = {"method": "GET", "path": bare, "started_at": _utc_text(), "_t0": time.monotonic()}
        self.calls.append(record)
        try:
            resp = self._call_with_deadline("GET", f"{self._base_url}{full}", None, accept="multipart/form-data")
            record["http_status"] = resp.status
            if resp.status >= 400:
                try:
                    data = json.loads(resp.data.decode()) if resp.data else {}
                except ValueError:
                    data = {}
                self._raise(resp.status, data if isinstance(data, dict) else {}, full)
            ctype = (resp.headers or {}).get("Content-Type", "")
            msg = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(f"Content-Type: {ctype}\r\n\r\n".encode() + resp.data)
            parts = [part for part in msg.iter_parts()] if msg.is_multipart() else []
            return _file_data_part(parts, resp.status, full)
        except OntapError as exc:
            record.setdefault("http_status", exc.status_code)
            record["error_kind"] = exc.kind
            raise
        finally:
            record["ended_at"] = _utc_text()
            record["duration_seconds"] = round(time.monotonic() - record.pop("_t0"), 3)
    def _call_with_deadline(self, method: str, url: str, encoded: bytes | None, *, accept: str | None = None) -> Any:
        """Run one HTTP call in a worker thread and give up after ``request_deadline_seconds``.

        The abandoned thread cannot be killed; it ends when its socket does. The caller drops the
        pool (reads reconnect to a new one, writes stop), so nothing reads its result.
        """
        box: dict[str, Any] = {}
        http, headers = self._http, self._auth_headers
        if accept:
            headers = {**headers, "Accept": accept}

        def work() -> None:
            try:
                box["resp"] = http.request(method, url, headers=headers, body=encoded)
            except BaseException as exc:  # noqa: BLE001 - handed to the caller unchanged
                box["exc"] = exc

        worker = threading.Thread(target=work, name="ontap-call", daemon=True)
        worker.start()
        worker.join(self.request_deadline_seconds)
        if worker.is_alive():
            raise TimeoutError(f"no answer to {method} within {self.request_deadline_seconds:g} s")
        if "exc" in box:
            raise box["exc"]
        return box["resp"]

    def _raise(self, status: int, data: Mapping[str, Any], target: str) -> None:
        error = data.get("error") or {}
        code = str(error["code"]) if error.get("code") is not None else None
        message = str(error.get("message") or f"HTTP {status}")
        kind = classify_error(status, code, message)
        if kind == "auth":
            self._stopped = True
            raise AuthenticationStop(status, message, target, code, "auth")
        raise OntapError(status, message, target, code, kind)

    def _poll_job(self, response: Any, poll_interval: int = 2, *, job_gone_ok: bool = False) -> dict[str, Any]:  # noqa: ARG002
        """Poll the job in a 202 body to a final state; returns the job record."""
        data = response if isinstance(response, dict) else {}
        href = (((data.get("job") or {}).get("_links") or {}).get("self") or {}).get("href", "")
        if not href:
            return data
        record = self.calls[-1]
        record["job_uuid"] = (data.get("job") or {}).get("uuid")
        waited = 0.0
        while waited <= self.job_timeout_seconds:
            status, job = self._send_resilient("GET", f"https://{self.management_endpoint}{href}", None)
            if status == 404 and job_gone_ok:
                record.update(job_http_status=404, job_record_gone=True)
                return {**data, "job_record_gone": True}
            if status >= 400:
                record["job_http_status"] = status
                self._raise(status, job, href)
            state = job.get("state")
            if state in ("success", "failure"):
                record.update(job_http_status=status, job_state=state)
                for key in ("start_time", "end_time"):
                    if job.get(key):
                        record[f"job_{key}"] = job[key]
            if state == "success":
                return job
            if state == "failure":
                code = str(job["code"]) if job.get("code") is not None else None
                raise OntapError(500, str(job.get("message", "job failed")), href, code, "job-failed")
            self.sleep(self.poll_interval)
            waited += self.poll_interval
        raise OntapError(408, "job polling timed out", href, None, "job-timeout")

    # -- measurement helpers ----------------------------------------------------------------

    def verify_cluster(self, baseline: Mapping[str, str]) -> None:
        """First call of a session: compare the cluster with ``environment-baseline.json``."""
        cluster = self.request("GET", "/cluster", query={"fields": "name,uuid,version"})
        guards.check_cluster_identity(cluster, baseline)

    def probe_with_control(self, operation: Callable[[], Any], *, control_path: str) -> ProbeResult:
        """Run ``operation`` only after a control GET succeeded in the same session (Requirement 8.2).

        A control that fails (wrong path, failed login) makes the result ``inconclusive``; the
        operation is not run and nothing is said about permission.
        """
        try:
            self.request("GET", control_path)
        except AuthenticationStop:
            raise
        except OntapError as exc:
            return ProbeResult("inconclusive", False, exc.status_code, exc.code)
        try:
            operation()
        except AuthenticationStop:
            raise
        except OntapError as exc:
            outcome = {"role-denied": "denied", "validation": "validation", "not-found": "not-found"}.get(exc.kind, "error")
            return ProbeResult(outcome, True, exc.status_code, exc.code)
        return ProbeResult("ok", True)


# ---------------------------------------------------------------------------
# TLS pin and connection
# ---------------------------------------------------------------------------


def fingerprint_sha256(der: bytes) -> str:
    """Lowercase hex SHA-256 of a DER certificate."""
    return hashlib.sha256(der).hexdigest()


def normalize_fingerprint(text: str) -> str:
    """Accept ``AB:CD:...`` or plain hex; return lowercase 64-digit hex."""
    cleaned = text.replace(":", "").strip().lower()
    if len(cleaned) != 64 or any(c not in "0123456789abcdef" for c in cleaned):
        raise ValueError("a SHA-256 fingerprint is 64 hex digits")
    return cleaned


def _fingerprint_pool(
    host: str, port: int, fingerprint: str, *, server_hostname: str | None, timeout: float, connect_timeout: float
) -> urllib3.HTTPSConnectionPool:
    """Pool whose only trust is a certificate fingerprint (the one place chain verification is turned off)."""
    return urllib3.HTTPSConnectionPool(
        host=host,
        port=port,
        server_hostname=server_hostname,
        assert_fingerprint=normalize_fingerprint(fingerprint),
        assert_hostname=False,
        cert_reqs="CERT_NONE",
        retries=urllib3.Retry(0),
        timeout=urllib3.Timeout(connect=connect_timeout, read=timeout),
    )
def build_pinned_pool(
    server_hostname: str,
    local_port: int,
    fingerprint: str,
    *,
    connect_host: str = LOOPBACK,
    timeout: float = READ_TIMEOUT_SECONDS,
    connect_timeout: float = CONNECT_TIMEOUT_SECONDS,
) -> urllib3.HTTPSConnectionPool:
    """Connection pool to the port forward, pinned to a certificate fingerprint.

    The management DNS name goes in ``server_hostname`` (SNI); the socket goes to loopback only.
    The pin replaces chain verification, because the management certificate is not necessarily
    signed by a store the client trusts (O-18). This is the only place that turns chain
    verification off.

    Raises:
        ValueError: If ``connect_host`` is not loopback or the fingerprint is malformed.
    """
    if connect_host != LOOPBACK:
        raise ValueError("the pinned pool connects to 127.0.0.1 only")
    return _fingerprint_pool(connect_host, local_port, fingerprint, server_hostname=server_hostname, timeout=timeout, connect_timeout=connect_timeout)


def build_direct_pool(
    management_dns: str,
    fingerprint: str,
    *,
    timeout: float = READ_TIMEOUT_SECONDS,
    connect_timeout: float = CONNECT_TIMEOUT_SECONDS,
) -> urllib3.HTTPSConnectionPool:
    """Connection pool straight to the management endpoint (driver inside the VPC), pinned to a fingerprint.
    No port forward is involved: the socket goes to the management DNS name on 443. The pin
    replaces chain verification for the same reason as in ``build_pinned_pool`` (O-18).
    Raises:
        ValueError: If the name is not a ``management.fs-...`` FSx DNS name or the fingerprint is malformed.
    """
    if not management_dns.startswith("management.fs-") or ".fsx." not in management_dns or "/" in management_dns:
        raise ValueError("direct mode connects to an FSx management DNS name only")
    return _fingerprint_pool(management_dns, 443, fingerprint, server_hostname=None, timeout=timeout, connect_timeout=connect_timeout)
# ---------------------------------------------------------------------------
# Credentials: choose the secret by file system, never by name
# ---------------------------------------------------------------------------


def select_secret(secrets: list[Mapping[str, Any]], file_system_id: str) -> Mapping[str, Any]:
    """Choose the one secret that belongs to ``file_system_id`` (tag first, then description).

    Every file system has an administrator called ``fsxadmin``, so the name says nothing about
    which file system a secret opens. A wrong pick fails as a login failure, and repeating it
    can lock the account.

    Raises:
        ValueError: If no secret, or more than one, matches.
    """
    tagged = [
        s
        for s in secrets
        if any(t.get("Key") == "FileSystemId" and t.get("Value") == file_system_id for t in s.get("Tags", []))
    ]
    matches = tagged or [s for s in secrets if file_system_id in (s.get("Description") or "")]
    if len(matches) != 1:
        raise ValueError(f"{len(matches)} secrets match the file system (exactly one is required)")
    return matches[0]


# ---------------------------------------------------------------------------
# Port forward
# ---------------------------------------------------------------------------


def port_forward_command(
    bastion_instance_id: str, remote_host: str, *, remote_port: int = 443, local_port: int = 18443, region: str | None = None
) -> list[str]:
    """Build the ``aws ssm start-session`` command for a port forward to the management endpoint."""
    params = {"host": [remote_host], "portNumber": [str(remote_port)], "localPortNumber": [str(local_port)]}
    argv = [
        "aws", "ssm", "start-session", "--target", bastion_instance_id,
        "--document-name", "AWS-StartPortForwardingSessionToRemoteHost",
        "--parameters", json.dumps(params),
    ]  # fmt: skip
    if region:
        argv += ["--region", region]
    return argv


def _tcp_probe(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except OSError:
        return False


def _default_lan_ip() -> str | None:
    try:
        ip = socket.gethostbyname(socket.gethostname())
    except OSError:
        return None
    return None if ip.startswith("127.") else ip


class PortForward:
    """A Session Manager port forward that must listen on loopback only and must be closed again.

    The session plug-in binds loopback by default; ``start`` checks that rather than assuming it,
    and ``stop`` checks that the port no longer answers (Requirement 8.9).
    """

    def __init__(
        self,
        argv: list[str],
        *,
        port: int = 18443,
        spawn: Callable[[list[str]], Any] | None = None,
        probe: Callable[[str, int], bool] = _tcp_probe,
        sleep: Callable[[float], None] = time.sleep,
        lan_ip: Callable[[], str | None] = _default_lan_ip,
        wait_seconds: int = 30,
        stop_wait_seconds: int = 30,
        kill_after_seconds: int = 10,
    ) -> None:
        self.argv, self.port = argv, port
        self._stop_wait, self._kill_after = stop_wait_seconds, kill_after_seconds
        self._spawn = spawn or (lambda a: subprocess.Popen(a, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))  # noqa: S603
        self._probe, self._sleep, self._lan_ip, self._wait = probe, sleep, lan_ip, wait_seconds
        self._proc: Any = None

    def start(self) -> None:
        """Open the forward and check that it answers on loopback and nowhere else."""
        self._proc = self._spawn(self.argv)
        for _ in range(self._wait):
            if self._probe(LOOPBACK, self.port):
                break
            self._sleep(1)
        else:
            self._proc.terminate()
            raise RuntimeError("the port forward did not open on 127.0.0.1")
        lan = self._lan_ip()
        if lan and self._probe(lan, self.port):
            self._proc.terminate()
            raise RuntimeError("the port forward is reachable beyond loopback")

    def stop(self) -> None:
        """Close the forward and prove it: the port must stop answering.

        The listener can outlive the signal by several seconds (the session plug-in is a child of the
        leader). So the stop polls for up to ``stop_wait_seconds``; after ``kill_after_seconds`` it
        escalates to ``kill()`` when the process has one. It returns as soon as the port is closed and
        raises only when the port still answers after the whole bound (observed twice as "still open
        after stop" while the listener closed a moment later).
        """
        if self._proc is None:
            return
        self._proc.terminate()
        try:
            self._proc.wait(timeout=10)
        except Exception:  # noqa: BLE001 - any failure to wait is followed by the real check below
            logger.warning("port forward process did not exit cleanly")
        killed = False
        for waited in range(max(1, self._stop_wait)):
            if not self._probe(LOOPBACK, self.port):
                self._proc = None
                return
            if not killed and waited >= self._kill_after and hasattr(self._proc, "kill"):
                logger.warning("port forward still open after %d s; killing it", waited)
                with contextlib.suppress(Exception):
                    self._proc.kill()
                killed = True
            self._sleep(1)
        if not self._probe(LOOPBACK, self.port):
            self._proc = None
            return
        raise RuntimeError("the port forward is still open after stop")

    def __enter__(self) -> PortForward:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()
