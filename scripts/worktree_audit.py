#!/usr/bin/env python3
"""Audit the git worktrees and primary clones under one projects directory, and prune what is safe.

Worktrees are created by several paths (the Handoff_Harness, Kiro sessions, hand-made ``git worktree add``),
and only the first has a ``cleanup`` command. Without one place that looks at all of them, merged branches
pile up, and the primary clones fall behind ``origin/main``. This tool is that place.

    python3 scripts/worktree_audit.py                  # report only (the default; changes nothing)
    python3 scripts/worktree_audit.py --prune          # remove the REMOVE worktrees and their branches
    python3 scripts/worktree_audit.py --sync           # fast-forward clean primary clones that sit on main
    python3 scripts/worktree_audit.py --root ~/Projects --recent-hours 12

A linked worktree is classified in this order; the first matching row wins.

| Class   | Condition                                                                              |
|---------|----------------------------------------------------------------------------------------|
| STANDING| Below ``.handoff-runner/``: the harness runner tree, detached at origin/main. Never   |
|         | removed, although it always looks merged                                              |
| DIRTY   | ``git status --porcelain`` lists a change, staged or untracked. Never removed          |
| RECENT  | The directory changed less than ``--recent-hours`` ago (another session may use it)    |
| REMOVE  | Its HEAD is contained in ``origin/main``, or the PR of its branch is merged with the   |
|         | same head SHA as the local HEAD (a squash merge leaves the branch "unmerged" to git)   |
| OPEN    | The PR of its branch is open                                                           |
| KEEP    | Anything else: commits that no merged PR carries, or no PR at all                      |

Removal never uses ``--force``. Read-only directories (copies of a ledger, for example) are made writable
first, because git cannot delete what is inside a directory it cannot write to. The branch is deleted with
``git update-ref -d refs/heads/<name> <sha>``, which git refuses when the branch moved since the audit;
``branch -d`` compares with the local ``main`` and ``branch -D`` compares with nothing.

Directories below the worktree parents that git does not know are reported as ORPHAN and never removed:
what is inside is for a person to read.

Exit status: 0 on success, 1 when ``--prune`` or ``--sync`` failed on at least one item, 2 on bad usage.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field

#: Directories, directly below the root, whose children are worktrees created by tools.
WORKTREE_PARENTS = (".kiro-worktrees", ".handoff-worktrees", ".handoff-runner")

#: Directories, directly below the root, whose worktrees are tools' standing trees and never removed.
#: ``~/.kiro/scripts/handoff`` keeps a detached worktree of origin/main there and runs the harness from
#: it, so it always looks "contained in origin/main"; removing it breaks the weekly report, whose
#: script path is inside it.
STANDING_PARENTS = (".handoff-runner",)

PrLookup = Callable[[str, str], "str | None"]


@dataclass
class Worktree:
    """One linked worktree and what was found out about it."""

    primary: str
    path: str
    branch: str
    head: str
    cls: str = "KEEP"
    reason: str = ""
    age_hours: float = 0.0


@dataclass
class Primary:
    """One primary clone."""

    path: str
    branch: str
    dirty: int
    behind: int
    ahead: int
    action: str = ""


@dataclass
class Report:
    """The result of one audit."""

    worktrees: list[Worktree] = field(default_factory=list)
    primaries: list[Primary] = field(default_factory=list)
    orphans: list[str] = field(default_factory=list)


def git(path: str, *args: str, check: bool = False) -> subprocess.CompletedProcess[str]:
    """Run git in ``path`` and return the completed process; the output is text."""
    return subprocess.run(["git", "-C", path, *args], capture_output=True, text=True, check=check, timeout=120)


def gh_merged_head(primary: str, branch: str) -> str | None:
    """The head SHA of the merged PR of ``branch``, or ``None`` when there is none or ``gh`` is unusable."""
    try:
        done = subprocess.run(
            ["gh", "pr", "list", "--head", branch, "--state", "all", "--json", "state,headRefOid"],
            cwd=primary,
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode != 0:
        return None
    try:
        rows = json.loads(done.stdout or "[]")
    except json.JSONDecodeError:
        return None
    for row in rows:
        if row.get("state") == "MERGED":
            return str(row.get("headRefOid"))
    for row in rows:
        if row.get("state") == "OPEN":
            return "OPEN"
    return None


def primaries_under(root: str) -> list[str]:
    """The directories directly below ``root`` that hold a ``.git`` directory (a primary clone)."""
    found = []
    for name in sorted(os.listdir(root)):
        candidate = os.path.join(root, name)
        if os.path.isdir(os.path.join(candidate, ".git")):
            found.append(candidate)
    return found


def linked_worktrees(primary: str) -> list[tuple[str, str, str]]:
    """``(path, branch, head)`` of every worktree of ``primary`` other than the primary itself."""
    done = git(primary, "worktree", "list", "--porcelain")
    rows: list[tuple[str, str, str]] = []
    current: dict[str, str] = {}
    for line in [*done.stdout.splitlines(), ""]:
        if not line:
            if current.get("worktree") and os.path.realpath(current["worktree"]) != os.path.realpath(primary):
                branch = current.get("branch", "").removeprefix("refs/heads/")
                rows.append((current["worktree"], branch, current.get("HEAD", "")))
            current = {}
            continue
        key, _, value = line.partition(" ")
        current[key] = value
    return rows


def is_standing(path: str) -> bool:
    """Whether a worktree lies below one of :data:`STANDING_PARENTS` of its projects directory."""
    parts = os.path.realpath(path).split(os.sep)
    return any(parent in parts for parent in STANDING_PARENTS)


def classify(wt: Worktree, recent_hours: float, merged_head: PrLookup) -> None:
    """Fill ``cls`` and ``reason`` of one worktree."""
    if is_standing(wt.path):
        wt.cls, wt.reason = "STANDING", "a tool's standing tree (never removed)"
        return
    if not os.path.isdir(wt.path):
        wt.cls, wt.reason = "KEEP", "registered but the directory is missing (run git worktree prune)"
        return
    dirty = git(wt.path, "status", "--porcelain").stdout.splitlines()
    if dirty:
        wt.cls, wt.reason = "DIRTY", f"{len(dirty)} uncommitted change(s)"
        return
    wt.age_hours = (time.time() - os.stat(wt.path).st_mtime) / 3600
    if wt.age_hours < recent_hours:
        wt.cls, wt.reason = "RECENT", f"changed {wt.age_hours:.1f} h ago"
        return
    if git(wt.path, "merge-base", "--is-ancestor", wt.head, "origin/main").returncode == 0:
        wt.cls, wt.reason = "REMOVE", "HEAD is contained in origin/main"
        return
    if wt.branch:
        found = merged_head(wt.primary, wt.branch)
        if found == "OPEN":
            wt.cls, wt.reason = "OPEN", "its PR is open"
            return
        if found is not None and found == wt.head:
            wt.cls, wt.reason = "REMOVE", "its PR is merged with the same head SHA"
            return
        if found is not None:
            wt.cls, wt.reason = "KEEP", "its PR is merged but the local HEAD differs from the PR head"
            return
    wt.cls, wt.reason = "KEEP", "commits not in origin/main and no merged PR"


def orphans_under(root: str, known: set[str]) -> list[str]:
    """Directories below the worktree parents that are not a registered worktree."""
    found = []
    for parent in WORKTREE_PARENTS:
        base = os.path.join(root, parent)
        if not os.path.isdir(base):
            continue
        for name in sorted(os.listdir(base)):
            path = os.path.join(base, name)
            if (
                os.path.isdir(path)
                and os.listdir(path)
                and os.path.realpath(path) not in known
                and not _holds_registered(path, known)
            ):
                found.append(path)
        # a tool may also leave a bare file there
        for name in sorted(os.listdir(base)):
            path = os.path.join(base, name)
            if os.path.isfile(path):
                found.append(path)
    return found


def _holds_registered(path: str, known: set[str]) -> bool:
    """Whether a directory is a per-repo folder whose children are registered worktrees."""
    prefix = os.path.realpath(path) + os.sep
    return any(item.startswith(prefix) for item in known)


def audit(root: str, recent_hours: float, merged_head: PrLookup = gh_merged_head, fetch: bool = True) -> Report:
    """Look at every primary clone and linked worktree below ``root``. Changes nothing but remote-tracking refs."""
    report = Report()
    known: set[str] = set()
    seen_common: set[str] = set()
    for primary in primaries_under(root):
        common = os.path.realpath(os.path.join(primary, git(primary, "rev-parse", "--git-common-dir").stdout.strip()))
        if common in seen_common:
            continue
        seen_common.add(common)
        if fetch:
            git(primary, "fetch", "-q", "origin")
        known.add(os.path.realpath(primary))
        counts = git(primary, "rev-list", "--left-right", "--count", "origin/main...HEAD").stdout.split()
        behind, ahead = (int(counts[0]), int(counts[1])) if len(counts) == 2 else (0, 0)
        report.primaries.append(
            Primary(
                path=primary,
                branch=git(primary, "branch", "--show-current").stdout.strip(),
                dirty=len(git(primary, "status", "--porcelain").stdout.splitlines()),
                behind=behind,
                ahead=ahead,
            )
        )
        for path, branch, head in linked_worktrees(primary):
            known.add(os.path.realpath(path))
            wt = Worktree(primary=primary, path=path, branch=branch, head=head)
            classify(wt, recent_hours, merged_head)
            report.worktrees.append(wt)
    report.orphans = orphans_under(root, known)
    return report


def make_writable(path: str) -> None:
    """Add owner write and search permission to every directory below ``path``, so git can delete inside it."""
    for dirpath, dirnames, _files in os.walk(path):
        for name in [".", *dirnames]:
            target = os.path.join(dirpath, name)
            if not os.path.islink(target):
                os.chmod(target, stat.S_IMODE(os.lstat(target).st_mode) | 0o700)


def prune(wt: Worktree) -> str | None:
    """Remove one REMOVE worktree and its branch. Returns an error text, or ``None`` on success."""
    if wt.cls != "REMOVE":
        return f"refusing: class is {wt.cls}"
    # Re-read right before acting: the audit may be minutes old.
    if git(wt.path, "status", "--porcelain").stdout.strip():
        return "refusing: the worktree became dirty"
    if git(wt.path, "rev-parse", "HEAD").stdout.strip() != wt.head:
        return "refusing: HEAD moved since the audit"
    make_writable(wt.path)
    done = git(wt.primary, "worktree", "remove", wt.path)
    if done.returncode != 0:
        # git unregisters the worktree before it fails on a leftover directory; finish the job if so
        if os.path.isdir(wt.path) and wt.path not in git(wt.primary, "worktree", "list", "--porcelain").stdout:
            shutil.rmtree(wt.path, ignore_errors=False)
        else:
            return done.stderr.strip()[:200]
    if wt.branch:
        deleted = git(wt.primary, "update-ref", "-d", f"refs/heads/{wt.branch}", wt.head)
        if deleted.returncode != 0:
            return f"worktree removed, branch kept: {deleted.stderr.strip()[:120]}"
    return None


def sync(primary: Primary) -> str | None:
    """Fast-forward one primary clone. Returns the reason it was skipped or failed, or ``None`` when updated."""
    if primary.branch != "main":
        return "not on main"
    if primary.dirty:
        return "has uncommitted changes"
    if primary.ahead:
        return "has commits that origin/main lacks"
    if primary.behind == 0:
        return "already up to date"
    done = git(primary.path, "merge", "--ff-only", "-q", "origin/main")
    return None if done.returncode == 0 else done.stderr.strip()[:200]


def render(report: Report, root: str) -> str:
    """The report as text."""
    home = os.path.expanduser("~")

    def short(path: str) -> str:
        return path.replace(home, "~", 1) if path.startswith(home) else path

    lines = [f"worktree audit of {short(root)}", ""]
    counts: dict[str, int] = {}
    for wt in report.worktrees:
        counts[wt.cls] = counts.get(wt.cls, 0) + 1
    lines.append("linked worktrees: " + (", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "none"))
    for wt in sorted(report.worktrees, key=lambda w: (w.cls, w.path)):
        lines.append(f"  {wt.cls:<7} {short(wt.path)}  [{wt.branch or 'detached'}]  {wt.reason}")
    lines.append("")
    lines.append("primary clones:")
    for p in report.primaries:
        flag = "BEHIND" if p.behind else "ok"
        lines.append(
            f"  {flag:<6} {short(p.path)}  branch={p.branch or 'detached'} behind={p.behind} ahead={p.ahead} dirty={p.dirty}"
            + (f"  -> {p.action}" if p.action else "")
        )
    if report.orphans:
        lines.append("")
        lines.append("not registered with git (read the contents, then remove by hand):")
        lines.extend(f"  ORPHAN  {short(o)}" for o in report.orphans)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Command line entry."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", default=os.path.expanduser("~/Projects"))
    parser.add_argument("--recent-hours", type=float, default=12.0)
    parser.add_argument("--prune", action="store_true", help="remove REMOVE worktrees and their branches")
    parser.add_argument("--sync", action="store_true", help="fast-forward clean primary clones on main")
    parser.add_argument("--no-fetch", action="store_true", help="skip git fetch (offline)")
    args = parser.parse_args(argv)
    root = os.path.realpath(args.root)
    if not os.path.isdir(root):
        print(f"worktree_audit: {root} is not a directory", file=sys.stderr)
        return 2
    report = audit(root, args.recent_hours, fetch=not args.no_fetch)
    failed = 0
    if args.prune:
        for wt in report.worktrees:
            if wt.cls == "REMOVE":
                error = prune(wt)
                wt.reason = "removed" if error is None else f"FAILED: {error}"
                failed += error is not None
    if args.sync:
        for p in report.primaries:
            result = sync(p)
            p.action = "fast-forwarded" if result is None else result
            failed += result is not None and result not in {
                "not on main",
                "has uncommitted changes",
                "has commits that origin/main lacks",
                "already up to date",
            }
    print(render(report, root))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
