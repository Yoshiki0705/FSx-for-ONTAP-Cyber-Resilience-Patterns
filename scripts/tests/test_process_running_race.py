"""``HandoffSandbox.process_running`` when a process exits during the ``/proc`` read.

A process that exits between the ``os.kill`` check and the read of ``/proc/<pid>/stat`` can raise
``ProcessLookupError`` as well as ``FileNotFoundError``. Both mean the process is gone.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import HandoffSandbox


@pytest.mark.parametrize("error", [FileNotFoundError, ProcessLookupError])
def test_process_that_exits_during_the_stat_read_is_not_running(
    monkeypatch: pytest.MonkeyPatch, error: type[OSError]
) -> None:
    monkeypatch.setattr("conftest.os.kill", lambda pid, sig: None)
    real_exists = Path.exists
    monkeypatch.setattr(Path, "exists", lambda self: True if str(self) == "/proc/self/stat" else real_exists(self))

    def gone(self: Path, *args: object, **kwargs: object) -> str:
        raise error

    monkeypatch.setattr(Path, "read_text", gone)
    assert HandoffSandbox.process_running(999999) is False
