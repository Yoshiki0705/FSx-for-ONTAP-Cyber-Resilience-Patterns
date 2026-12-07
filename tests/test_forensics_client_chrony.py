"""The client's chrony action waits for a slewing clock instead of stopping the measurement at the first reading."""
from __future__ import annotations

from typing import Any

from benchmarks.forensics import client_probe as cp


def _fake(readings: list[str]) -> Any:
    it = iter(readings)
    class R:
        def __init__(self) -> None:
            self.stdout = f"System time     : {next(it)} seconds slow of NTP time"
    return lambda *a, **k: R()
def test_a_slewing_clock_is_read_again_until_it_is_within_the_limit(monkeypatch: Any) -> None:
    monkeypatch.setattr(cp.subprocess, "run", _fake(["0.054000", "0.051000", "0.012000"]))
    monkeypatch.setattr(cp.time, "sleep", lambda s: None)
    out = cp.chrony({})
    assert out["ok"] and out["offset_ms"] == -12.0 and out["readings"] == 3 and out["first_offset_ms"] == -54.0
def test_the_last_reading_is_returned_when_the_wait_ends(monkeypatch: Any) -> None:
    monkeypatch.setattr(cp.subprocess, "run", _fake(["0.080000", "0.070000"]))
    monkeypatch.setattr(cp.time, "sleep", lambda s: None)
    out = cp.chrony({"wait_seconds": 0})
    assert out["offset_ms"] == -80.0 and out["readings"] == 1
