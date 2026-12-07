"""M6 freshness (task 10.1): fetch_ok is separate from the value, the schema, the dry run, the low-frequency rule."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from benchmarks.recovery import m6_freshness as m6
from benchmarks.recovery.common import validate_record
from tests.recovery_helpers import FS_ID, valid_record

NOW = datetime(2026, 11, 21, 12, 0, 0, tzinfo=UTC)


class Pager:
    def __init__(self, pages: list[dict[str, Any]] | Exception) -> None:
        self.pages = pages

    def paginate(self, **_: Any) -> list[dict[str, Any]]:
        if isinstance(self.pages, Exception):
            raise self.pages
        return self.pages


class FakeFsx:
    def __init__(self, backups: list[dict[str, Any]], fs_exists: bool = True, error: Exception | None = None) -> None:
        self.backups, self.fs_exists, self.error = backups, fs_exists, error

    def get_paginator(self, _name: str) -> Pager:
        return Pager(self.error or [{"Backups": self.backups}])

    def describe_file_systems(self, FileSystemIds: list[str]) -> dict[str, Any]:  # noqa: N803
        return {"FileSystems": [{"FileSystemId": FileSystemIds[0]}] if self.fs_exists else []}


class FakeBackup:
    def __init__(
        self, vaults: dict[str, list[dict[str, Any]]], error: Exception | None = None, bad_vault: str | None = None
    ) -> None:
        self.vaults, self.error, self.bad_vault = vaults, error, bad_vault

    def get_paginator(self, name: str) -> Any:
        if self.error:
            return Pager(self.error)
        if name == "list_backup_vaults":
            return Pager([{"BackupVaultList": [{"BackupVaultName": v} for v in self.vaults]}])

        class P:
            def paginate(s, BackupVaultName: str) -> list[dict[str, Any]]:  # noqa: N803, N805
                if BackupVaultName == self.bad_vault:
                    raise RuntimeError("AccessDenied")
                return [{"RecoveryPoints": self.vaults[BackupVaultName]}]

        return P()


class FakeOntap:
    def __init__(self, tables: dict[str, Any]) -> None:
        self.tables = tables

    def request(self, method: str, path: str, body: Any = None, query: Any = None) -> Any:  # noqa: ARG002
        v = self.tables[path]
        if isinstance(v, Exception):
            raise v
        return v


def bk(minutes_ago: int, status: str = "AVAILABLE") -> dict[str, Any]:
    return {"CreationTime": NOW - timedelta(minutes=minutes_ago), "Lifecycle": status}


def rp(minutes_ago: int, fs: str | None = None) -> dict[str, Any]:
    return {"CreationDate": NOW - timedelta(minutes=minutes_ago), "Status": "COMPLETED",
            "ResourceArn": f"arn:aws:fsx:ap-northeast-1:123456789012:volume/{fs or FS_ID}/fsvol-0123456789abcdef0"}


def test_recovery_points_of_another_file_system_are_not_counted() -> None:
    b = FakeBackup({"std": [rp(10, "fs-0fedcba9876543210")], "lag": [rp(40)]})
    r = m6.read_backup_recovery_points(b, NOW, FS_ID)
    assert (r.fetch_ok, r.freshness_s, r.count) == (True, 2400, 1)
    assert m6.read_backup_recovery_points(b, NOW).count == 2


# -- fetch_ok is separate from the value ------------------------------------------------------------------------------
def test_failed_fetch_keeps_freshness_none_fsx() -> None:
    r = m6.read_fsx_backups(FakeFsx([], error=RuntimeError("boom")), FS_ID, NOW)
    assert r.fetch_ok is False and r.freshness_s is None and r.count is None


def test_nonexistent_target_is_a_failed_fetch_not_empty() -> None:
    r = m6.read_fsx_backups(FakeFsx([], fs_exists=False), FS_ID, NOW)
    assert (r.fetch_ok, r.freshness_s, r.error) == (False, None, "FileSystemNotFound")


def test_empty_but_existing_is_fetch_ok_with_no_value() -> None:
    r = m6.read_fsx_backups(FakeFsx([]), FS_ID, NOW)
    assert (r.fetch_ok, r.freshness_s, r.count) == (True, None, 0)


def test_unreadable_vault_fails_the_whole_source() -> None:
    b = FakeBackup({"a": [rp(5)], "lag": [rp(1)]}, bad_vault="lag")
    r = m6.read_backup_recovery_points(b, NOW)
    assert r.fetch_ok is False and r.freshness_s is None


def test_source_result_rejects_value_without_fetch() -> None:
    with pytest.raises(ValueError):
        m6.SourceResult("x", False, 0.0)
    with pytest.raises(ValueError):
        m6.SourceResult("x", None, 5.0)


@given(st.sampled_from(m6.SOURCES), st.text(min_size=1, max_size=20))
def test_property_failed_fetch_never_has_a_value(name: str, code: str) -> None:
    r = m6.SourceResult(name, False, error=code)
    assert r.freshness_s is None and r.count is None
    with pytest.raises(ValueError):
        m6.SourceResult(name, False, 0.0, error=code)


def test_run_once_failure_changes_only_the_indicator() -> None:
    good = m6.run_once(fsx=FakeFsx([bk(10)]), backup=FakeBackup({"v": [rp(30)]}), file_system_id=FS_ID, now=NOW)
    bad = m6.run_once(
        fsx=FakeFsx([], fs_exists=False), backup=FakeBackup({"v": [rp(30)]}), file_system_id=FS_ID, now=NOW
    )
    assert good["sources"]["fsx_backup"]["freshness_s"] == 600 and good["freshness_i_s"] == 600
    assert bad["sources"]["fsx_backup"]["fetch_ok"] is False and bad["sources"]["fsx_backup"]["freshness_s"] is None
    assert (
        bad["freshness_i_s"] == 1800 and bad["any_fetch_failed"] is True
    )  # the other source still answers; nothing becomes 0
    none = m6.run_once(
        fsx=FakeFsx([], fs_exists=False), backup=FakeBackup({}, error=RuntimeError("x")), file_system_id=FS_ID, now=NOW
    )
    assert none["freshness_i_s"] is None


# -- sources ----------------------------------------------------------------------------------------------------------
def test_backup_points_over_all_vaults_including_lag_and_skip_expired() -> None:
    b = FakeBackup({"default": [rp(120)], "lag": [rp(45), {"CreationDate": NOW, "Status": "EXPIRED"}]})
    r = m6.read_backup_recovery_points(b, NOW)
    assert (r.fetch_ok, r.freshness_s, r.count) == (True, 2700, 2)


def test_ontap_snapshots_and_snapmirror() -> None:
    t = {
        "/storage/volumes": {"records": [{"uuid": "u1"}, {"uuid": "u2"}]},
        "/storage/volumes/u1/snapshots": {"records": [{"create_time": "2026-11-21T11:00:00Z"}]},
        "/storage/volumes/u2/snapshots": {"records": [{"create_time": "2026-11-21T11:50:00Z"}]},
        "/snapmirror/relationships": {
            "records": [
                {"lag_time": "PT8H17M3S", "state": "snapmirrored"},
                {"lag_time": "PT1S", "state": "uninitialized"},
                {"state": "snapmirrored"},
            ]
        },
    }
    o = FakeOntap(t)
    assert m6.read_ontap_snapshots(o, NOW).freshness_s == 600
    s = m6.read_snapmirror_lag(o)
    assert (s.fetch_ok, s.freshness_s, s.count) == (True, 29823, 1)


class CodedError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def test_a_flexcache_volume_is_skipped_and_any_other_volume_error_fails_the_source() -> None:
    t = {
        "/storage/volumes": {"records": [{"uuid": "u1"}, {"uuid": "fc"}]},
        "/storage/volumes/u1/snapshots": {"records": [{"create_time": "2026-11-21T11:50:00Z"}]},
        "/storage/volumes/fc/snapshots": CodedError(m6.FLEXCACHE_NOT_SUPPORTED),
    }
    r = m6.read_ontap_snapshots(FakeOntap(t), NOW)
    assert (r.fetch_ok, r.freshness_s, r.count, r.note) == (True, 600, 1, "1 FlexCache volumes skipped")
    t["/storage/volumes/fc/snapshots"] = CodedError("262179")
    assert m6.read_ontap_snapshots(FakeOntap(t), NOW).fetch_ok is False


def test_ontap_failure_is_a_failed_fetch() -> None:
    o = FakeOntap({"/storage/volumes": RuntimeError("down"), "/snapmirror/relationships": {"unexpected": 1}})
    assert m6.read_ontap_snapshots(o, NOW).fetch_ok is False
    s = m6.read_snapmirror_lag(o)
    assert s.fetch_ok is False and s.freshness_s is None


def test_cloudwatch_metric() -> None:
    class CW:
        def get_metric_statistics(self, **_: Any) -> dict[str, Any]:
            return {
                "Datapoints": [{"Timestamp": NOW - timedelta(minutes=10)}, {"Timestamp": NOW - timedelta(minutes=70)}]
            }

    r = m6.read_cloudwatch_metric(CW(), "AWS/Backup", "NumberOfBackupJobsCompleted", [], NOW)
    assert (r.fetch_ok, r.freshness_s, r.count) == (True, 600, 2)


@pytest.mark.parametrize("text,secs", [("PT8H17M3S", 29823), ("P1DT2H", 93600), ("PT0S", 0), ("PT1.5S", 1.5)])
def test_iso_duration(text: str, secs: float) -> None:
    assert m6.parse_iso_duration(text) == secs


@pytest.mark.parametrize("text", ["", "P", "8H", "PT"])
def test_iso_duration_rejects(text: str) -> None:
    with pytest.raises(ValueError):
        m6.parse_iso_duration(text)


# -- low-frequency rule -----------------------------------------------------------------------------------------------
def test_no_p95_below_20_events() -> None:
    s = m6.summarize_events(list(range(19)))
    assert s["p95"] is None and s["n"] == 19 and s["max"] == 18 and "no p95" in s["p95_note"]
    assert m6.summarize_events([])["median"] is None


def test_p95_from_20_events() -> None:
    s = m6.summarize_events(list(range(1, 21)))
    assert s["n"] == 20 and s["p95"] == 19


@given(st.lists(st.floats(0, 1e6, allow_nan=False), max_size=60))
def test_property_p95_only_with_enough_events(values: list[float]) -> None:
    s = m6.summarize_events(values)
    assert (s["p95"] is not None) == (len(values) >= m6.MIN_EVENTS_FOR_P95)


# -- record and CLI ---------------------------------------------------------------------------------------------------
def _record(obs: dict[str, Any]) -> dict[str, Any]:
    env = valid_record()["environment"]
    return m6.build_record(
        mid="p5-m6-20261121",
        run_id_suffix="r01",
        started_at="2026-11-21T12:00:00Z",
        ended_at="2026-11-21T12:00:05Z",
        observation=obs,
        env=env,
    )


def test_record_conforms_to_schema_ok_and_error() -> None:
    ok = m6.run_once(fsx=FakeFsx([bk(10)]), backup=FakeBackup({"v": [rp(30)]}), file_system_id=FS_ID, now=NOW)
    r = _record(ok)
    validate_record(r)
    assert r["result"] == "ok" and r["measurement"] == "M6" and r["config"]["route"] == "cloudwatch"
    bad = m6.run_once(
        fsx=FakeFsx([], fs_exists=False), backup=FakeBackup({"v": [rp(30)]}), file_system_id=FS_ID, now=NOW
    )
    r2 = _record(bad)
    validate_record(r2)
    assert r2["result"] == "error" and r2["error"]["code"] == "fetch_failed"
    assert r2["config"]["sources"]["fsx_backup"]["freshness_s"] is None


def test_dry_run_makes_no_client(capsys: pytest.CaptureFixture[str]) -> None:
    def boom(_: str) -> Any:
        raise AssertionError("no client in a dry run")

    assert m6.main(["--dry-run", "--file-system-id", FS_ID], session_factory=boom) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["dry_run"] is True and out["writes"] == 0


def test_cli_rejects_bad_file_system_id() -> None:
    assert m6.main(["--once", "--file-system-id", "nope"]) == 2


def test_cli_once_exit_code_follows_fetch(capsys: pytest.CaptureFixture[str]) -> None:
    class Sess:
        def client(self, name: str) -> Any:
            return FakeFsx([], fs_exists=False) if name == "fsx" else FakeBackup({})

    assert m6.main(["--once", "--file-system-id", FS_ID], session_factory=lambda _r: Sess()) == 1
    assert json.loads(capsys.readouterr().out)["sources"]["fsx_backup"]["freshness_s"] is None
