"""Restore from the gate's logically air-gapped vault: request shape, point order, expiry margin, checks (P2-A-06)."""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from benchmarks.recovery import gate_lag_restore as g

SRC = {"Name": "p5m_gate_s120", "OntapConfiguration": json.dumps({"JunctionPath": "/p5m_gate_s120", "SizeInMegabytes": 409600, "StorageEfficiencyEnabled": False,
                                                                   "StorageVirtualMachineId": "svm-0aaaaaaaaaaaaaaa1", "TieringPolicy": {"Name": "SNAPSHOT_ONLY"}})}


def test_the_metadata_names_a_p5m_volume_in_the_verification_svm_with_the_source_size() -> None:
    md = g.restore_metadata("s120", 2, "svm-0bbbbbbbbbbbbbbb2", SRC)
    cfg = json.loads(md["OntapConfiguration"])
    assert md["Name"] == "p5m_lag_s120_r2" and cfg["JunctionPath"] == "/p5m_lag_s120_r2"
    assert cfg["StorageVirtualMachineId"] == "svm-0bbbbbbbbbbbbbbb2" and cfg["SizeInMegabytes"] == 409600 and cfg["TieringPolicy"] == {"Name": "SNAPSHOT_ONLY"}
    assert set(md) == {"Name", "OntapConfiguration"}  # FileSystemId of the deleted gate file system is not sent
    with pytest.raises(ValueError):
        g.restore_metadata("s120", 2, "fs-0123456789abcdef0", SRC)
    with pytest.raises(ValueError):
        g.volume_name("s200", 1)


def test_rounds_are_numbered_by_creation_and_points_come_in_expiry_order() -> None:
    t = datetime(2026, 11, 21, 18, 0, tzinfo=UTC)
    pts = [{"group": "s10", "arn": "a", "created": (t + timedelta(hours=5)).isoformat(), "delete_at": (t + timedelta(days=7, hours=5)).isoformat()},
           {"group": "s01", "arn": "b", "created": t.isoformat(), "delete_at": (t + timedelta(days=7)).isoformat()},
           {"group": "s10", "arn": "c", "created": (t + timedelta(hours=1)).isoformat(), "delete_at": (t + timedelta(days=7, hours=1)).isoformat()}]
    out = g.order_points(pts)
    assert [p["key"] for p in out] == ["s01-r1", "s10-r1", "s10-r2"] and out[1]["arn"] == "c"


def test_a_point_too_close_to_its_expiry_is_refused() -> None:
    now = datetime(2026, 11, 28, 16, 0, tzinfo=UTC)
    near = {"key": "s01-r1", "delete_at": (now + timedelta(minutes=40)).isoformat()}
    with pytest.raises(g.Refused):
        g.check_margin(near, now, g.estimate_seconds("s01"))
    g.check_margin({"key": "s01-r1", "delete_at": (now + timedelta(hours=3)).isoformat()}, now, g.estimate_seconds("s01"))


def test_the_structure_check_counts_1_gib_files() -> None:
    gib = 1024**3
    assert g.structure_ok(f"{gib} d00000/f0000000.bin\n", "s01")["ok"]
    assert not g.structure_ok(f"{gib} d00000/f0000000.bin\n{gib - 1} d00000/f0000001.bin\n", "s10")["ok"]
    assert not g.structure_ok("", "s01")["ok"]


def test_job_seconds_uses_aws_times() -> None:
    assert g.job_seconds({"CreationDate": "2026-11-28T08:00:00+00:00", "CompletionDate": "2026-11-28T08:22:42.5+00:00"}) == 1362.5
    assert g.job_seconds({"CreationDate": "2026-11-28T08:00:00+00:00"}) is None


def _probe_point() -> dict:
    return {"key": "s120-r4", "group": "s120", "round": 4, "arn": "arn:aws:fsx:ap-northeast-1:123456789012:backup/backup-0123456789abcdef0",
            "source_metadata": {"OntapConfiguration": json.dumps({"SizeInMegabytes": 409600})}}


def test_the_cmk_probe_refuses_unless_the_key_is_pending_deletion(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(g, "base_dir", lambda: tmp_path)
    (tmp_path / "raw").mkdir()
    calls: list[list[str]] = []
    monkeypatch.setattr(g, "aws", lambda argv, check=True: calls.append(argv) or {"KeyMetadata": {"KeyState": "Enabled"}})
    with pytest.raises(g.Refused):
        g.cmk_probe(_probe_point(), "key-1")
    assert not any(a[:2] == ["backup", "start-restore-job"] for a in calls)


def test_the_cmk_probe_restores_under_its_own_name_and_records_a_refused_start(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(g, "base_dir", lambda: tmp_path)
    (tmp_path / "raw").mkdir()
    monkeypatch.setattr(g, "svm_info", lambda: ("svm-0123456789abcdef0", "dns"))
    monkeypatch.setattr(g, "role_arn", lambda: "arn:aws:iam::123456789012:role/r")
    seen: dict = {}

    def fake(argv, check=True):
        if argv[:2] == ["kms", "describe-key"]:
            return {"KeyMetadata": {"KeyState": "PendingDeletion", "DeletionDate": "2026-12-05"}}
        if argv[:2] == ["backup", "describe-recovery-point"]:
            return {"EncryptionKeyArn": "k", "EncryptionKeyType": "AWS_OWNED_KMS_KEY"}
        if argv[:2] == ["backup", "start-restore-job"]:
            seen["md"] = json.loads(argv[argv.index("--metadata") + 1])
            raise RuntimeError("aws backup start-restore-job rc=254: KMS key pending deletion")
        raise AssertionError(argv)

    monkeypatch.setattr(g, "aws", fake)
    assert g.cmk_probe(_probe_point(), "key-1") == 0
    assert seen["md"]["Name"] == g.PROBE_VOLUME and json.loads(seen["md"]["OntapConfiguration"])["JunctionPath"] == f"/{g.PROBE_VOLUME}"
    rec = json.loads((tmp_path / "raw" / "lag-restore-cmk-probe.json").read_text())
    assert "pending deletion" in rec["start_refused"] and rec["recovery_point_key_type"] == "AWS_OWNED_KMS_KEY"


def test_purge_queue_reads_the_scripts_last_json_line(tmp_path) -> None:
    script = tmp_path / "purge.sh"
    script.write_text('#!/bin/sh\necho noise\necho \'{"purged": "\'"$1"\'_1376", "after": 0}\'\n')
    script.chmod(0o755)
    out = g.purge_queue(str(script), "p5m_lag_s120_r4")
    assert out == {"rc": 0, "purged": "p5m_lag_s120_r4_1376", "after": 0}
