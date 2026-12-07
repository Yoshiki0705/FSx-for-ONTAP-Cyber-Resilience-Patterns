"""Shared cost ledger and session lock (Requirement 3.2, 5.1, 27.3; P8)."""
from __future__ import annotations

import json
import multiprocessing as mp
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from benchmarks.recovery import guards
from benchmarks.recovery.ledger import LedgerError, LockHeld, SessionLock, SharedCostLedger, seed_if_missing


def _ledger(tmp_path: Path, **kw: float) -> SharedCostLedger:
    return SharedCostLedger(tmp_path / "measurements" / "cost-ledger.jsonl", **kw)


def test_reservation_appends_a_row_and_the_total_is_read_back(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    ledger.reserve(0.7, "p6-fm1-20261120", "client 4h")
    ledger.reserve(1.1, "p6-fm5-20261120", "client 6h")
    rows = [json.loads(line) for line in ledger.path.read_text(encoding="utf-8").splitlines()]
    assert [r["measurement_id"] for r in rows] == ["p6-fm1-20261120", "p6-fm5-20261120"]
    assert rows[0]["formula"] == "client 4h" and rows[0]["recorded_at"].endswith("Z")
    assert _ledger(tmp_path).spent == pytest.approx(1.8)  # a new instance (a later session) starts from the file


@given(amounts=st.lists(st.floats(min_value=0, max_value=12, allow_nan=False), min_size=1, max_size=15))
@settings(suppress_health_check=[HealthCheck.function_scoped_fixture], deadline=None, max_examples=60)
def test_p8_total_never_decreases_and_never_passes_the_ceiling(tmp_path_factory: pytest.TempPathFactory, amounts: list[float]) -> None:
    ledger = SharedCostLedger(tmp_path_factory.mktemp("p8") / "cost-ledger.jsonl")
    previous = 0.0
    for i, amount in enumerate(amounts):
        before = ledger.path.read_bytes() if ledger.path.exists() else b""
        try:
            ledger.reserve(amount, f"p6-fm1-{i:08d}")
        except guards.GuardError:
            assert (ledger.path.read_bytes() if ledger.path.exists() else b"") == before  # a refusal writes nothing
        total = ledger.total()
        assert total >= previous
        assert total <= guards.TOTAL_COST_LIMIT_USD + 1e-9
        previous = total


def test_a_refusal_before_anything_runs_names_the_ceiling(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    with pytest.raises(guards.GuardError, match="per-run"):
        ledger.reserve(10.5, "p6-fm5-20261120")
    for i in range(5):
        ledger.reserve(10.0, f"p6-fm1-{i:08d}")
    with pytest.raises(guards.GuardError, match="cumulative"):
        ledger.reserve(0.01, "p6-fm2-20261120")
    assert ledger.total() == pytest.approx(50.0)


def test_negative_and_ownerless_reservations_are_refused(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    with pytest.raises(guards.GuardError):
        ledger.reserve(-1.0, "p6-fm1-20261120")
    with pytest.raises(guards.GuardError):
        ledger.reserve(1.0, "")
    assert not ledger.path.exists()


def test_a_broken_line_is_an_error_not_a_skipped_row(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    ledger.reserve(1.0, "p6-fm1-20261120")
    with open(ledger.path, "ab") as fh:
        fh.write(b'{"measurement_id": "x", "estimated_usd": \n')
    with pytest.raises(LedgerError):
        SharedCostLedger(ledger.path)
    ledger.path.write_text('{"measurement_id": "x", "estimated_usd": -3}\n', encoding="utf-8")
    with pytest.raises(LedgerError):
        SharedCostLedger(ledger.path)


def _writer(path: str, tag: str, count: int) -> None:
    ledger = SharedCostLedger(Path(path), per_run_limit=1.0, total_limit=10_000.0)
    for i in range(count):
        ledger.reserve(0.5, f"{tag}-{i:05d}", "x" * 200)


def test_p8_two_processes_appending_at_once_keep_every_row_whole(tmp_path: Path) -> None:
    path = tmp_path / "measurements" / "cost-ledger.jsonl"
    ctx = mp.get_context("spawn")
    procs = [ctx.Process(target=_writer, args=(str(path), tag, 60)) for tag in ("p6-fm1-20261120", "p5-m1-20261118")]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=120)
        assert p.exitcode == 0
    lines = path.read_bytes().splitlines()
    assert len(lines) == 120
    rows = [json.loads(line) for line in lines]  # every line parses
    assert len({r["measurement_id"] for r in rows}) == 120  # none lost, none repeated
    assert SharedCostLedger(path).total() == pytest.approx(60.0)


def test_seed_writes_once_and_never_overwrites(tmp_path: Path) -> None:
    path = tmp_path / "measurements" / "cost-ledger.jsonl"
    rows = [{"measurement_id": "p5-estimate", "estimated_usd": 24.6, "formula": "upper estimate"}]
    assert seed_if_missing(path, rows) is True
    assert seed_if_missing(path, [{"measurement_id": "other", "estimated_usd": 1.0}]) is False
    assert SharedCostLedger(path).total() == pytest.approx(24.6)


# --- session lock ----------------------------------------------------------------------------------


def test_the_lock_is_exclusive_and_names_its_holder(tmp_path: Path) -> None:
    lock = SessionLock(tmp_path / "measurements" / "session.lock")
    lock.acquire("p6-fm1-20261120")
    with pytest.raises(LockHeld, match="p6-fm1-20261120"):
        SessionLock(lock.path).acquire("p5-m1-20261118")
    assert lock.holder()["measurement_id"] == "p6-fm1-20261120"
    assert lock.holder_process_alive() is True


def test_release_only_by_the_holder_and_a_stale_lock_is_not_taken_over(tmp_path: Path) -> None:
    lock = SessionLock(tmp_path / "session.lock")
    lock.acquire("p6-fm1-20261120")
    with pytest.raises(LockHeld):
        lock.release("p5-m1-20261118")
    assert lock.path.exists()
    # The holder died: the file stays, and a new measurement still does not start.
    data = json.loads(lock.path.read_text(encoding="utf-8"))
    data["pid"] = 2**22 + 12345
    lock.path.write_text(json.dumps(data), encoding="utf-8")
    assert lock.holder_process_alive() is False
    with pytest.raises(LockHeld):
        SessionLock(lock.path).acquire("p6-fm2-20261120")
    lock.release("p6-fm1-20261120")
    assert not lock.path.exists()
    SessionLock(lock.path).acquire("p6-fm2-20261120")


def test_an_unreadable_lock_file_still_blocks(tmp_path: Path) -> None:
    path = tmp_path / "session.lock"
    path.write_bytes(b"\xff\xfe not json")
    with pytest.raises(LockHeld):
        SessionLock(path).acquire("p6-fm1-20261120")
    assert SessionLock(path).holder_process_alive() is None
