"""Tests for ``supply_chain.bypass_check`` (task 19.12 (2)): the gh output is replaced by a fake runner."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from supply_chain import bypass_check as bc

REPO = "example-owner/example-repo"
NOW = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
APP = {"actor_type": "Integration", "actor_id": 1000001, "bypass_mode": "always"}


def _entry(status: str) -> bc.AllowEntry:
    return bc.AllowEntry(REPO, "app-only-update", "Integration", 1000001, "always", status)


def _runner(table: dict[str, tuple[int, str, str]]):
    def run(args: Sequence[str]) -> tuple[int, str, str]:
        return table.get(args[0], (1, "", "unexpected path " + args[0]))

    return run


def _one_ruleset(
    actors: object, name: str = "app-only-update", enforcement: object = "active"
) -> dict[str, tuple[int, str, str]]:
    detail: dict[str, object] = {"id": 7, "name": name, "bypass_actors": actors}
    if enforcement is not None:
        detail["enforcement"] = enforcement
    return {
        f"repos/{REPO}/rulesets": (0, json.dumps([{"id": 7, "name": name}]), ""),
        f"repos/{REPO}/rulesets/7": (0, json.dumps(detail), ""),
    }


def test_empty_bypass_is_healthy() -> None:
    result = bc.check_repository(REPO, [], _runner(_one_ruleset([])))
    assert result["state"] == bc.HEALTHY


def test_bypass_outside_allowlist_fails() -> None:
    result = bc.check_repository(REPO, [], _runner(_one_ruleset([APP])))
    assert result["state"] == bc.FAILED
    assert result["findings"][0]["actor_id"] == 1000001  # type: ignore[index]


def test_same_actor_with_other_mode_fails() -> None:
    other = {**APP, "bypass_mode": "pull_request"}
    result = bc.check_repository(REPO, [_entry("accepted")], _runner(_one_ruleset([other])))
    assert result["state"] == bc.FAILED


def test_accepted_exception_is_healthy() -> None:
    result = bc.check_repository(REPO, [_entry("accepted")], _runner(_one_ruleset([APP])))
    assert result["state"] == bc.HEALTHY


def test_pending_exception_is_reported_and_does_not_fail() -> None:
    report = bc.run_check([REPO], [_entry("pending")], _runner(_one_ruleset([APP])), NOW)
    assert report["healthy"] is True
    assert report["state"] == "pending"
    assert report["pending_count"] == 1
    assert report["repositories"][0]["state"] == bc.PENDING  # type: ignore[index]


def test_403_is_error_and_not_healthy() -> None:
    table = {f"repos/{REPO}/rulesets": (1, "", "gh: Resource not accessible (HTTP 403)")}
    report = bc.run_check([REPO], [], _runner(table), NOW)
    assert report["repositories"][0]["state"] == bc.ERROR  # type: ignore[index]
    assert report["healthy"] is False
    assert report["counts"]["error"] == 1  # type: ignore[index]


def test_unreadable_bypass_actors_is_error_not_empty() -> None:
    result = bc.check_repository(REPO, [], _runner(_one_ruleset(None)))
    assert result["state"] == bc.ERROR


def test_no_rulesets_is_not_applicable() -> None:
    report = bc.run_check([REPO], [], _runner({f"repos/{REPO}/rulesets": (0, "[]", "")}), NOW)
    assert report["repositories"][0]["state"] == bc.NOT_APPLICABLE  # type: ignore[index]
    assert report["healthy"] is True
    assert report["state"] == "ok"


def test_report_dates() -> None:
    report = bc.run_check([], [], _runner({}), NOW)
    assert report["checked_at"] == "2026-12-21T12:00:00Z"
    assert report["next_check_due"] == "2027-01-22T12:00:00Z"


def test_runner_only_receives_get_paths() -> None:
    seen: list[Sequence[str]] = []

    def run(args: Sequence[str]) -> tuple[int, str, str]:
        seen.append(args)
        return _runner(_one_ruleset([]))(args)

    bc.check_repository(REPO, [], run)
    assert all(len(a) == 1 and not a[0].startswith("-") for a in seen)


def test_allowlist_rejects_bad_status() -> None:
    bad = {"entries": [{**_entry_dict(), "status": "maybe"}]}
    try:
        bc.parse_allowlist(json.dumps(bad))
    except bc.AllowlistError:
        return
    raise AssertionError("bad status accepted")


def _entry_dict() -> dict[str, object]:
    return {
        "repository": REPO,
        "ruleset_name": "x",
        "actor_type": "User",
        "actor_id": 1,
        "bypass_mode": "always",
        "status": "accepted",
    }


def test_main_reads_policy_targets_and_exits_nonzero_on_finding(tmp_path: Path) -> None:
    allow = tmp_path / "allow.json"
    allow.write_text(json.dumps({"entries": []}))
    report = tmp_path / "report.json"

    def run(args: Sequence[str]) -> tuple[int, str, str]:
        if args[0].endswith("/rulesets"):
            return 0, json.dumps([{"id": 1}]), ""
        return 0, json.dumps({"name": "r", "bypass_actors": [APP], "enforcement": "active"}), ""

    code = bc.main(["--allowlist", str(allow), "--report-file", str(report)], now=NOW, runner=run)
    data = json.loads(report.read_text())
    assert code == 1
    assert data["healthy"] is False
    assert len(data["repositories"]) >= 1


def test_example_allowlist_parses() -> None:
    root = Path(__file__).resolve().parent.parent
    entries = bc.parse_allowlist((root / "docs/agent/ruleset-bypass-allowlist.example.json").read_text())
    assert {e.status for e in entries} == {"pending", "accepted"}


def test_disabled_ruleset_with_empty_bypass_actors_fails() -> None:
    result = bc.check_repository(REPO, [], _runner(_one_ruleset([], enforcement="disabled")))
    assert result["state"] == bc.FAILED
    assert result["findings"] == []
    assert result["enforcement_findings"] == [{"ruleset_name": "app-only-update", "enforcement": "disabled"}]


def test_monthly_report_counts_ruleset_that_is_not_active() -> None:
    report = bc.run_check([REPO], [], _runner(_one_ruleset([], enforcement="evaluate")), NOW)
    assert report["healthy"] is False
    assert report["state"] == "failed"
    assert report["enforcement_not_active_count"] == 1
    assert set(report["counts"]) == {"healthy", "pending", "not_applicable", "failed", "error"}  # type: ignore[arg-type]


def test_monthly_missing_or_unknown_enforcement_is_error() -> None:
    assert bc.check_repository(REPO, [], _runner(_one_ruleset([], enforcement=None)))["state"] == bc.ERROR
    assert bc.check_repository(REPO, [], _runner(_one_ruleset([], enforcement="paused")))["state"] == bc.ERROR
