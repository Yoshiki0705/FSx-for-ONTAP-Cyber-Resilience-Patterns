"""Consistency of the launchd plist templates under ``scripts/launchd/``."""
from __future__ import annotations

import plistlib
import re
from pathlib import Path

import pytest

LAUNCHD = Path(__file__).resolve().parents[1] / "scripts" / "launchd"
PLISTS = sorted(LAUNCHD.glob("*.plist"))
BYPASS_PLISTS = [p for p in PLISTS if p.name.startswith("local.supply-chain-bypass-")]
WRAPPER = LAUNCHD / "bypass-monthly.sh"


def _load(path: Path) -> dict[str, object]:
    return plistlib.loads(path.read_bytes())


def _wrapper_modes() -> set[str]:
    """Modes named in the usage line of the wrapper, e.g. ``[monthly | overdue | ...]``."""
    match = re.search(r"^# Usage: \S+ \[([^\]]+)\]", WRAPPER.read_text(encoding="utf-8"), re.MULTILINE)
    assert match, "usage line not found in bypass-monthly.sh"
    return {mode.strip() for mode in match.group(1).split("|")}


def test_templates_are_found() -> None:
    assert LAUNCHD / "local.supply-chain-bypass-enforcement-overdue.plist" in PLISTS
    assert LAUNCHD / "local.worktree-audit-weekly.plist" in PLISTS


@pytest.mark.parametrize("path", PLISTS, ids=lambda p: p.name)
def test_template_is_readable_by_a_strict_xml_parser_after_home_substitution(path: Path) -> None:
    """plutil accepts ``--`` inside an XML comment; plistlib (expat) does not."""
    text = path.read_text(encoding="utf-8").replace("__HOME__", "/home-placeholder")
    assert isinstance(plistlib.loads(text.encode("utf-8")), dict)


@pytest.mark.parametrize("path", PLISTS, ids=lambda p: p.name)
def test_label_matches_file_name_and_no_personal_path(path: Path) -> None:
    assert _load(path)["Label"] == path.stem
    text = path.read_text(encoding="utf-8")
    assert "/Users/" not in text and "/home/" not in text
    assert "RunAtLoad" not in text


@pytest.mark.parametrize("path", BYPASS_PLISTS, ids=lambda p: p.name)
def test_wrapper_argument_is_a_known_mode(path: Path) -> None:
    args = _load(path)["ProgramArguments"]
    assert isinstance(args, list)
    assert args[1] == "__HOME__/.local/share/supply-chain-watchdog/bin/bypass-monthly.sh"
    assert len(args) <= 3
    mode = args[2] if len(args) == 3 else "monthly"
    assert mode in _wrapper_modes()
    assert path.stem == "local.supply-chain-bypass-" + mode


def test_every_wrapper_mode_has_a_template() -> None:
    labels = {_load(p)["Label"] for p in BYPASS_PLISTS}
    for mode in _wrapper_modes():
        assert f"local.supply-chain-bypass-{mode}" in labels


def test_start_times_do_not_overlap() -> None:
    seen: dict[tuple[object, ...], str] = {}
    for path in PLISTS:
        schedule = _load(path)["StartCalendarInterval"]
        assert isinstance(schedule, dict)
        key = (schedule.get("Weekday"), schedule.get("Day"), schedule["Hour"], schedule["Minute"])
        assert key not in seen, f"{path.name} and {seen[key]} start at the same time"
        seen[key] = path.name


def test_enforcement_overdue_runs_after_the_daily_enforcement_check() -> None:
    def start(name: str) -> tuple[int, int]:
        schedule = _load(LAUNCHD / f"local.supply-chain-bypass-{name}.plist")["StartCalendarInterval"]
        assert isinstance(schedule, dict)
        assert "Day" not in schedule and "Weekday" not in schedule  # daily
        return schedule["Hour"], schedule["Minute"]

    assert start("enforcement-overdue") > start("enforcement")
