"""The port-forward group stop must not raise when the group cannot be signalled."""
from __future__ import annotations

import signal
from unittest import mock

from benchmarks.recovery import m0_capability as m


def test_permission_error_on_killpg_falls_back_to_the_leader() -> None:
    proc = mock.Mock()
    proc.pid = 4242
    g = m._Group.__new__(m._Group)
    g.p = proc
    with mock.patch.object(m.os, "killpg", side_effect=PermissionError(1, "Operation not permitted")) as kp:
        g.terminate()
    kp.assert_called_once_with(4242, signal.SIGTERM)
    proc.terminate.assert_called_once_with()


def test_missing_group_is_already_stopped() -> None:
    proc = mock.Mock()
    proc.pid = 4243
    g = m._Group.__new__(m._Group)
    g.p = proc
    with mock.patch.object(m.os, "killpg", side_effect=ProcessLookupError()):
        g.terminate()
    proc.terminate.assert_not_called()


# -- PortForward.stop waits for the listener to close (seen twice: "still open after stop") ----------
import pytest  # noqa: E402

from benchmarks.recovery import ontap as ontap_mod  # noqa: E402


class _FakeProc:
    def __init__(self) -> None:
        self.killed = False
        self.terminated = False

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:
        self.killed = True

    def wait(self, timeout: float | None = None) -> int:
        return 0


def _forward(proc: _FakeProc, open_while) -> ontap_mod.PortForward:
    clock = {"probes": 0}

    def probe(host: str, port: int) -> bool:
        clock["probes"] += 1
        return open_while(clock["probes"], proc)

    fwd = ontap_mod.PortForward(["x"], spawn=lambda a: proc, probe=probe, sleep=lambda s: None, lan_ip=lambda: None)
    fwd._proc = proc  # noqa: SLF001 - started state without the start-up probes
    return fwd


def test_stop_waits_for_a_listener_that_closes_late() -> None:
    proc = _FakeProc()
    fwd = _forward(proc, lambda n, p: n < 9)  # open for 8 probes, the old limit was 5
    fwd.stop()
    assert fwd._proc is None  # noqa: SLF001
    assert not proc.killed


def test_stop_kills_the_leader_when_the_listener_stays() -> None:
    proc = _FakeProc()
    fwd = _forward(proc, lambda n, p: not p.killed)
    fwd.stop()
    assert proc.killed
    assert fwd._proc is None  # noqa: SLF001


def test_stop_raises_only_when_the_port_is_open_after_the_whole_bound() -> None:
    proc = _FakeProc()
    fwd = _forward(proc, lambda n, p: True)
    with pytest.raises(RuntimeError, match="still open"):
        fwd.stop()
    assert proc.killed


def test_stop_does_not_raise_when_the_last_check_shows_closed() -> None:
    proc = _FakeProc()
    bound = 30
    fwd = _forward(proc, lambda n, p: n <= bound)  # closed exactly at the check after the loop
    fwd.stop()
    assert fwd._proc is None  # noqa: SLF001


def test_close_session_logs_a_listener_that_stays_instead_of_raising() -> None:
    from benchmarks.recovery import m0_capability as m

    probe = m.Probe.__new__(m.Probe)
    probe.fwd = mock.Mock()
    probe.fwd.stop.side_effect = RuntimeError("the port forward is still open after stop")
    probe.close_session()
    assert probe.fwd is None
