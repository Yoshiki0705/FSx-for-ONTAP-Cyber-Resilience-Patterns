"""Monthly check that repository rulesets carry no unexpected ``bypass_actors`` (task 19.12 (2), Requirement 11.36).

For every Target_Repository in the Policy_File, the check lists the rulesets and reads each one
(``gh api repos/<r>/rulesets`` then ``gh api repos/<r>/rulesets/<id>``). The list response is not
relied on for ``bypass_actors``; the per-ID response is. Only GET requests are made.

Each ruleset's ``bypass_actors`` is compared with an allowlist of expected exceptions. An entry is the
tuple (repository, ruleset name, actor_type, actor_id, bypass_mode) and has a status:

* ``accepted``: the exception is decided; it is not reported as a finding.
* ``pending``: the exception is not decided yet. It does not fail the check and is not hidden: the
  report counts it and lists it under ``pending``.

The one exception that Requirement 11.36 allows is the Aggregator's GitHub App on the ruleset that
guards only the ``update`` of the Hub's ``supply-chain-runs`` branch. Record it as an ``accepted``
entry (repository, ruleset name, ``Integration``, the App's ID, ``always``). This module compares
only those five fields. It does not read the ruleset's ref scope or rules, and it does not read the
separate ruleset that forbids deletion and force pushes. Requirement 11.36 (a), (b) and (d) are
therefore read by the maintainer from the ruleset GET until a check is added.
Any bypass actor that matches no entry fails the check. A repository without rulesets is reported as
``not_applicable``. A repository that cannot be read (403, network, an unexpected response) is
``error`` and fails the check; it is never read as healthy.

The allowlist holds actor IDs, so the real one is kept outside the repository (``--allowlist``). The
repository carries only an example with placeholder IDs.

Exit code: 0 when ``healthy`` (no ``failed`` and no ``error``; ``pending`` still exits 0), 1 otherwise.

``--overdue-check <report>`` reads a saved report only (no GitHub call) and exits 1 when the monthly
check is late or its last result was bad; see ``report_problems``.
"""

from __future__ import annotations

import argparse
import json
import logging
import shutil
import subprocess  # noqa: S404  # nosec B404 - fixed ``gh api`` GET calls, no shell
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from supply_chain import policy as policy_module
from supply_chain import watchdog_cli

LOGGER = logging.getLogger("supply_chain.bypass_check")

NEXT_CHECK_DAYS = 32  # a monthly check plus slack
MAX_REPORT_AGE_DAYS = 40  # second guard: a report older than this is late even if next_check_due is wrong
ALLOWED_STATUSES = ("accepted", "pending")

# Per-repository result states.
HEALTHY = "healthy"
PENDING = "pending"
NOT_APPLICABLE = "not_applicable"
FAILED = "failed"
ERROR = "error"

Runner = Callable[[Sequence[str]], tuple[int, str, str]]


class AllowlistError(Exception):
    """The allowlist file is unreadable or malformed."""


@dataclass(frozen=True)
class AllowEntry:
    """One expected bypass exception."""

    repository: str
    ruleset_name: str
    actor_type: str
    actor_id: int
    bypass_mode: str
    status: str

    def matches(self, repository: str, ruleset_name: str, actor: dict[str, object]) -> bool:
        """Returns True if ``actor`` of ``ruleset_name`` in ``repository`` is this exception."""
        return (
            self.repository == repository
            and self.ruleset_name == ruleset_name
            and self.actor_type == actor.get("actor_type")
            and self.actor_id == actor.get("actor_id")
            and self.bypass_mode == actor.get("bypass_mode")
        )


def parse_allowlist(text: str) -> list[AllowEntry]:
    """Parses the allowlist JSON.

    Args:
        text: File content: ``{"entries": [{repository, ruleset_name, actor_type, actor_id,
            bypass_mode, status}, ...]}``.

    Returns:
        The entries.

    Raises:
        AllowlistError: On invalid JSON, a missing field, a wrong type or an unknown status.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AllowlistError(f"allowlist is not JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        raise AllowlistError("allowlist must be an object with an 'entries' array")
    entries: list[AllowEntry] = []
    for index, raw in enumerate(data["entries"]):
        if not isinstance(raw, dict):
            raise AllowlistError(f"entries[{index}] is not an object")
        try:
            repository, name = raw["repository"], raw["ruleset_name"]
            actor_type, actor_id = raw["actor_type"], raw["actor_id"]
            mode, status = raw["bypass_mode"], raw["status"]
        except KeyError as exc:
            raise AllowlistError(f"entries[{index}] lacks {exc.args[0]}") from exc
        if not all(isinstance(v, str) for v in (repository, name, actor_type, mode, status)):
            raise AllowlistError(f"entries[{index}]: text fields must be strings")
        if not isinstance(actor_id, int) or isinstance(actor_id, bool):
            raise AllowlistError(f"entries[{index}]: actor_id must be an integer")
        if status not in ALLOWED_STATUSES:
            raise AllowlistError(f"entries[{index}]: status must be one of {ALLOWED_STATUSES}")
        entries.append(AllowEntry(repository, name, actor_type, actor_id, mode, status))
    return entries


def gh_runner(args: Sequence[str]) -> tuple[int, str, str]:
    """Runs ``gh api <path>`` (a GET) and returns (exit code, stdout, stderr)."""
    gh = shutil.which("gh")
    if gh is None:
        return 127, "", "gh not found"
    try:
        done = subprocess.run(  # noqa: S603  # nosec B603 - fixed arguments, no shell
            [gh, "api", *args], capture_output=True, text=True, check=False, timeout=60
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, "", str(exc)
    return done.returncode, done.stdout, done.stderr


def _get_json(runner: Runner, path: str) -> object:
    """GETs ``path``. Raises ``ValueError`` with a short reason if the call or the JSON fails."""
    code, out, err = runner([path])
    if code != 0:
        reason = (err.strip().splitlines() or ["no message"])[0]
        raise ValueError(f"gh api {path} exited {code}: {reason}")
    try:
        return json.loads(out)
    except json.JSONDecodeError as exc:
        raise ValueError(f"gh api {path}: response is not JSON") from exc


def check_repository(repository: str, allowlist: Sequence[AllowEntry], runner: Runner) -> dict[str, object]:
    """Checks the rulesets of one repository.

    Args:
        repository: ``owner/name``.
        allowlist: Expected exceptions.
        runner: Executes ``gh api`` with the given arguments.

    Returns:
        ``{"repository", "state", "rulesets": [...], "findings": [...], "pending": [...]}``;
        ``reason`` is set for ``error``.
    """
    result: dict[str, object] = {"repository": repository, "rulesets": [], "findings": [], "pending": []}
    findings: list[dict[str, object]] = result["findings"]  # type: ignore[assignment]
    pending: list[dict[str, object]] = result["pending"]  # type: ignore[assignment]
    rulesets_seen: list[dict[str, object]] = result["rulesets"]  # type: ignore[assignment]
    try:
        listing = _get_json(runner, f"repos/{repository}/rulesets")
        if not isinstance(listing, list):
            raise ValueError("ruleset list is not an array")
        if not listing:
            result["state"] = NOT_APPLICABLE
            return result
        for item in listing:
            if not isinstance(item, dict) or not isinstance(item.get("id"), int):
                raise ValueError("ruleset list item has no integer id")
            detail = _get_json(runner, f"repos/{repository}/rulesets/{item['id']}")
            if not isinstance(detail, dict) or not isinstance(detail.get("name"), str):
                raise ValueError(f"ruleset {item['id']} has no name")
            actors = detail.get("bypass_actors")
            if not isinstance(actors, list):
                # Absent or null: the caller may lack the permission to see it. Not read as empty.
                raise ValueError(f"ruleset {item['id']}: bypass_actors is not readable")
            rulesets_seen.append({"name": detail["name"], "bypass_actor_count": len(actors)})
            for actor in actors:
                if not isinstance(actor, dict):
                    raise ValueError(f"ruleset {item['id']}: a bypass actor is not an object")
                described = {
                    "ruleset_name": detail["name"],
                    "actor_type": actor.get("actor_type"),
                    "actor_id": actor.get("actor_id"),
                    "bypass_mode": actor.get("bypass_mode"),
                }
                match = next((e for e in allowlist if e.matches(repository, detail["name"], actor)), None)
                if match is None:
                    findings.append(described)
                elif match.status == "pending":
                    pending.append(described)
    except ValueError as exc:
        result["state"] = ERROR
        result["reason"] = str(exc)
        return result
    result["state"] = FAILED if findings else (PENDING if pending else HEALTHY)
    return result




def _stamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_stamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def report_problems(report: object, now: datetime) -> list[str]:
    """Lists why a saved monthly report needs attention (empty list: nothing to report).

    A report is a problem when it is not a JSON object, ``next_check_due`` or ``checked_at`` is
    missing or not a UTC ``...Z`` time, ``now`` is after ``next_check_due`` (equal is on time),
    ``now`` is more than ``MAX_REPORT_AGE_DAYS`` after ``checked_at`` (checked even when
    ``next_check_due`` is broken; a ``checked_at`` in the future is not flagged, so clock skew does
    not raise an alarm), ``state`` is ``failed`` or ``error``, or ``healthy`` is not ``True``.

    Args:
        report: The parsed JSON of ``bypass-report.json``.
        now: Current time, timezone-aware.

    Returns:
        Human-readable reasons.

    Raises:
        ValueError: If ``now`` is not timezone-aware.
    """
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    if not isinstance(report, dict):
        return ["report is not a JSON object"]
    problems: list[str] = []
    due = _parse_stamp(report.get("next_check_due"))
    checked = _parse_stamp(report.get("checked_at"))
    if due is None:
        problems.append("next_check_due is missing or not a UTC time")
    elif now > due:
        problems.append("next_check_due has passed")
    if checked is None:
        problems.append("checked_at is missing or not a UTC time")
    elif now - checked > timedelta(days=MAX_REPORT_AGE_DAYS):
        problems.append(f"checked_at is older than {MAX_REPORT_AGE_DAYS} days")
    if report.get("state") in ("failed", "error"):
        problems.append(f"the last check state is {report.get('state')}")
    if report.get("healthy") is not True:
        problems.append("the last check is not healthy")
    return problems


def overdue_check(path: Path, now: datetime) -> int:
    """Exit code of ``--overdue-check``: 0 when the report is on time and healthy, 1 otherwise."""
    try:
        report: object = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        LOGGER.error("no usable monthly bypass report at %s: %s", path, exc)
        return 1
    except ValueError as exc:  # JSONDecodeError and UnicodeDecodeError
        LOGGER.error("monthly bypass report is not readable at %s: %s", path, exc)
        return 1
    problems = report_problems(report, now)
    for problem in problems:
        LOGGER.error("monthly bypass check: %s (%s)", problem, path)
    if problems:
        return 1
    LOGGER.info("the monthly bypass check is on time and healthy")
    return 0


def run_check(
    repositories: Sequence[str], allowlist: Sequence[AllowEntry], runner: Runner, clock: datetime
) -> dict[str, object]:
    """Checks every repository and builds the report.

    Args:
        repositories: ``owner/name`` list, read from the Policy_File by the caller.
        allowlist: Expected exceptions.
        runner: Executes ``gh api``.
        clock: The time of this run.

    Returns:
        The report: ``checked_at``, ``next_check_due``, ``healthy``, ``state`` (``ok``, ``pending``
        or ``failed``), ``counts``, ``pending_count`` and ``repositories``.
    """
    results = [check_repository(r, allowlist, runner) for r in repositories]
    counts = {s: sum(1 for r in results if r["state"] == s) for s in (HEALTHY, PENDING, NOT_APPLICABLE, FAILED, ERROR)}
    healthy = counts[FAILED] == 0 and counts[ERROR] == 0
    return {
        "checked_at": _stamp(clock),
        "next_check_due": _stamp(clock + timedelta(days=NEXT_CHECK_DAYS)),
        "healthy": healthy,
        "state": "failed" if not healthy else ("pending" if counts[PENDING] else "ok"),
        "counts": counts,
        "pending_count": sum(len(r["pending"]) for r in results),  # type: ignore[arg-type]
        "repositories": results,
    }


def _write_report(path: Path | None, report: dict[str, object]) -> None:
    if path is not None:
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def main(argv: Sequence[str] | None = None, now: datetime | None = None, runner: Runner = gh_runner) -> int:
    """Runs the monthly check.

    Args:
        argv: Command line arguments.
        now: Clock override for tests.
        runner: ``gh api`` executor; tests pass a fake.

    Returns:
        0 when healthy (pending exceptions included), 1 on a finding, an ``error`` or an unreadable input.
    """
    parser = argparse.ArgumentParser(prog="bypass_check")
    parser.add_argument("--policy-file", type=Path, help="Policy_File; target_repositories is read from it.")
    parser.add_argument("--allowlist", type=Path, help="Expected bypass exceptions (JSON). Required for a check.")
    parser.add_argument("--report-file", type=Path, help="Write the JSON report here.")
    parser.add_argument(
        "--overdue-check", type=Path, metavar="REPORT", help="Read a saved report only; exit 1 if late or bad."
    )
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    clock = now or datetime.now(UTC)
    if args.overdue_check is not None:
        return overdue_check(args.overdue_check, clock)
    if args.allowlist is None:
        parser.error("--allowlist is required unless --overdue-check is given")
    try:
        policy = policy_module.parse_policy(
            watchdog_cli.resolve_policy_file(args.policy_file).read_text(encoding="utf-8")
        )
        allowlist = parse_allowlist(args.allowlist.read_text(encoding="utf-8"))
    except (OSError, policy_module.PolicyError, AllowlistError) as exc:
        LOGGER.error("input could not be used: %s", exc)
        _write_report(
            args.report_file,
            {
                "checked_at": _stamp(clock),
                "next_check_due": _stamp(clock + timedelta(days=NEXT_CHECK_DAYS)),
                "healthy": False,
                "state": "error",
                "input_error": str(exc),
            },
        )
        return 1
    repositories = [f"{r.owner}/{r.name}" for r in policy.target_repositories]
    report = run_check(repositories, allowlist, runner, clock)
    _write_report(args.report_file, report)
    for item in report["repositories"]:  # type: ignore[attr-defined]
        LOGGER.info("%s: %s %s", item["repository"], item["state"], item.get("reason", ""))
    LOGGER.info("state=%s counts=%s pending_count=%s", report["state"], report["counts"], report["pending_count"])
    return 0 if report["healthy"] else 1


if __name__ == "__main__":
    sys.exit(main())
