"""Tests of scripts/worktree_audit.py against real temporary git repositories (no mocks of git)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import worktree_audit as wa  # noqa: E402


def run(cwd: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(cwd), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.strip()


def commit(repo: Path, name: str) -> str:
    (repo / name).write_text(name)
    run(repo, "add", name)
    run(repo, "commit", "-q", "-m", name)
    return run(repo, "rev-parse", "HEAD")


@pytest.fixture
def world(tmp_path: Path):
    """root/ with a bare origin and one primary clone named ``proj`` on main."""
    root = tmp_path / "root"
    root.mkdir()
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
    primary = root / "proj"
    subprocess.run(["git", "clone", "-q", str(origin), str(primary)], check=True, capture_output=True)
    run(primary, "checkout", "-q", "-b", "main")
    commit(primary, "base")
    run(primary, "push", "-q", "origin", "main")
    return root, primary, origin


def add_wt(primary: Path, root: Path, name: str, branch: str) -> Path:
    path = root / ".kiro-worktrees" / name
    path.parent.mkdir(exist_ok=True)
    run(primary, "worktree", "add", "-q", "-b", branch, str(path), "origin/main")
    return path


def old(path: Path) -> None:
    os.utime(path, (1, 1))


def no_pr(_primary: str, _branch: str) -> str | None:
    return None


def classes(report: wa.Report) -> dict[str, str]:
    return {Path(w.path).name: w.cls for w in report.worktrees}


def test_branch_contained_in_main_is_removable_and_unmerged_commit_is_kept(world):
    root, primary, _ = world
    merged = add_wt(primary, root, "merged", "docs/merged")
    unmerged = add_wt(primary, root, "unmerged", "docs/unmerged")
    commit(unmerged, "work")
    old(merged)
    old(unmerged)
    got = classes(wa.audit(str(root), 12, no_pr))
    assert got == {"merged": "REMOVE", "unmerged": "KEEP"}


def test_squash_merged_branch_needs_the_same_head_sha(world):
    root, primary, _ = world
    same = add_wt(primary, root, "same", "docs/same")
    moved = add_wt(primary, root, "moved", "docs/moved")
    head_same = commit(same, "a")
    commit(moved, "b")
    old(same)
    old(moved)

    def lookup(_p: str, branch: str) -> str | None:
        return head_same if branch == "docs/same" else "0" * 40

    got = classes(wa.audit(str(root), 12, lookup))
    assert got["same"] == "REMOVE"
    assert got["moved"] == "KEEP", "a commit added after the PR head must not be deleted"


def test_open_pr_dirty_and_recent_are_never_removed(world):
    root, primary, _ = world
    opened = add_wt(primary, root, "opened", "docs/opened")
    commit(opened, "x")
    dirty = add_wt(primary, root, "dirty", "docs/dirty")
    (dirty / "scratch").write_text("u")
    recent = add_wt(primary, root, "recent", "docs/recent")
    for p in (opened, dirty):
        old(p)
    got = classes(wa.audit(str(root), 12, lambda _p, b: "OPEN" if b == "docs/opened" else None))
    assert got == {"opened": "OPEN", "dirty": "DIRTY", "recent": "RECENT"}
    assert recent.exists()


def test_prune_removes_worktree_branch_and_read_only_copy(world):
    root, primary, _ = world
    wt = add_wt(primary, root, "ro", "handoff/ro")
    private = wt / ".private" / "ledger"
    private.mkdir(parents=True)
    (private / "f.json").write_text("{}")
    os.chmod(private / "f.json", 0o444)
    os.chmod(private, 0o555)
    os.chmod(wt / ".private", 0o555)
    old(wt)
    report = wa.audit(str(root), 12, no_pr)
    target = report.worktrees[0]
    assert target.cls == "DIRTY" or target.cls == "REMOVE"
    if target.cls == "DIRTY":
        # .private is untracked here; mark it ignored the way the repositories do
        (primary / ".git" / "info" / "exclude").write_text(".private/\n")
        report = wa.audit(str(root), 12, no_pr)
        target = report.worktrees[0]
    assert target.cls == "REMOVE"
    assert wa.prune(target) is None
    assert not wt.exists()
    assert run(primary, "branch", "--list", "handoff/ro") == ""


def test_prune_refuses_when_head_moved_after_the_audit(world):
    root, primary, _ = world
    wt = add_wt(primary, root, "late", "docs/late")
    old(wt)
    target = wa.audit(str(root), 12, no_pr).worktrees[0]
    commit(wt, "late-commit")
    assert wa.prune(target) is not None
    assert wt.exists()


def test_sync_fast_forwards_only_clean_main(world, tmp_path):
    root, primary, origin = world
    other = tmp_path / "other"
    subprocess.run(["git", "clone", "-q", str(origin), str(other)], check=True, capture_output=True)
    commit(other, "upstream")
    run(other, "push", "-q", "origin", "main")
    report = wa.audit(str(root), 12, no_pr)
    p = report.primaries[0]
    assert p.behind == 1
    assert wa.sync(p) is None
    assert run(primary, "rev-list", "--count", "HEAD") == "2"
    (primary / "dirty.txt").write_text("x")
    p.dirty = 1
    assert wa.sync(p) == "has uncommitted changes"


def test_runner_tree_is_standing_and_survives_prune(world):
    # The handoff launcher keeps a detached worktree of origin/main below .handoff-runner/. It
    # always looks merged, and an earlier version removed it, which broke the weekly report.
    root, primary, _ = world
    runner = root / ".handoff-runner" / "cyber"
    runner.parent.mkdir()
    run(primary, "worktree", "add", "-q", "--detach", str(runner), "origin/main")
    old(runner)
    report = wa.audit(str(root), 12, no_pr)
    (target,) = report.worktrees
    assert target.cls == "STANDING"
    assert wa.prune(target) is not None
    assert wa.main(["--root", str(root), "--prune", "--no-fetch"]) == 0
    assert runner.exists()


def test_unregistered_directory_is_reported_as_orphan_not_removed(world):
    root, _primary, _ = world
    stray = root / ".handoff-worktrees" / "selftest" / "t0"
    stray.mkdir(parents=True)
    (stray / "file").write_text("x")
    report = wa.audit(str(root), 12, no_pr)
    assert any(o.endswith("selftest") for o in report.orphans)
    assert stray.exists()


def test_report_mode_changes_nothing(world, capsys):
    root, primary, _ = world
    wt = add_wt(primary, root, "keepme", "docs/keepme")
    old(wt)
    assert wa.main(["--root", str(root)]) == 0
    assert wt.exists()
    assert "REMOVE" in capsys.readouterr().out
