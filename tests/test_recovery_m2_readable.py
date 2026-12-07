"""M2 12.3 again: the client's probe output and the time arithmetic."""
from __future__ import annotations

from benchmarks.recovery import m2_readable as r


def test_the_probe_lines_and_the_full_check_are_read() -> None:
    out = "\n".join([
        "MOUNTED 2026-11-29T05:00:10.123456789Z",
        "FIRST_READ 2026-11-29T05:00:11.000000001Z",
        "QUICK_OK 2026-11-29T05:00:12.5Z",
        "FULL_START 2026-11-29T05:00:12.6Z",
        '{"action": "full_check", "ok": true, "mismatches": 0}',
        "FULL_END 2026-11-29T05:00:30Z",
    ])
    p = r.parse_probe(out)
    assert p["mounted"].startswith("2026-11-29T05:00:10") and p["full_check"]["ok"] is True
    assert r.seconds("2026-11-29T05:00:00Z", p["first_read"]) == 11.0
    assert r.seconds("2026-11-29T05:00:00.5+00:00", "2026-11-29T05:00:01.75Z") == 1.25
    assert r.seconds(None, "2026-11-29T05:00:01Z") is None


def test_the_client_loop_mounts_read_only_and_reads_the_gate_dataset_path() -> None:
    cmd = r.client_probe_commands("svm.example", "p5m_m2r_r1", 60)[0]
    assert "nfsvers=4.1,ro" in cmd and "/mnt/p5m_m2r_r1/ds/d00000/f0000000.bin" in cmd and "full_check" in cmd and "quick_check" in cmd
    # the full check reads after an unmount, a page-cache drop and a new mount (residual P2-M2-06)
    assert cmd.index("quick_check") < cmd.index("drop_caches") < cmd.index("FULL_START") and cmd.count("mount -t nfs") == 2
