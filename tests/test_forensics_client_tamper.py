"""The client's tamper action on real files: every change is detected, the unchanged copy verifies, and the scratch copy is removed."""
from __future__ import annotations

from pathlib import Path

import pytest

from benchmarks.forensics import client_probe as cp
from benchmarks.forensics import evidence


def test_tamper_detects_each_change_without_reading_whole_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src, scratch = tmp_path / "clone", tmp_path / "scratch" / "tamper"
    (src / "d00000").mkdir(parents=True)
    for i in range(3):
        (src / "d00000" / f"f{i:07d}.bin").write_bytes(bytes(range(256)) * 64)
    monkeypatch.setattr(cp, "ALLOWED_ROOTS", (str(tmp_path),))
    monkeypatch.setattr(cp, "_evidence", lambda: evidence)
    real_read = Path.read_bytes
    def no_whole_read(self: Path) -> bytes:
        if self.parent == scratch:
            raise AssertionError("the tamper action read a whole scratch file")
        return real_read(self)
    monkeypatch.setattr(Path, "read_bytes", no_whole_read)
    out = cp.tamper({"root": str(src), "scratch": str(scratch), "files": 5})
    assert out == {"ok": True, "control_unchanged_ok": True, "flip_one_byte_detected": True, "delete_detected": True, "add_detected": True}
    assert not scratch.exists()


def test_fm5_puts_the_tamper_scratch_on_disk_not_in_the_ram_tmp() -> None:
    from benchmarks.forensics import fm5_preservation as fm5  # noqa: PLC0415
    assert "/var/tmp/p6f" in cp.ALLOWED_ROOTS and '"scratch": "/var/tmp/p6f/tamper"' in Path(fm5.__file__).read_text()
