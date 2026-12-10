"""Tests for the Japanese heading gate (scripts/check_ja_headings.py, issue #40)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_ja_headings.py"
sys.path.insert(0, str(SCRIPT.parent))

import check_ja_headings  # noqa: E402


@pytest.mark.parametrize(
    "heading",
    [
        "自分の環境で確かめる",
        "なぜこの区分が必要か",
        "記録されない読み取りがあります / Some reads are not recorded",
        "決定木 1: どのデータを触らせるか",
        "削除してください",
    ],
)
def test_sentence_headings_fail(heading: str) -> None:
    assert check_ja_headings.heading_violation(heading)


@pytest.mark.parametrize(
    "heading",
    [
        "自環境での確認手順",
        "この区分が必要な理由",
        "3. フォルダをたどる",
        "Step 2 ボリュームを作る",
        "Option B: 新規 VPC を作る",
        "プロンプト A: 仕様から実装する",
        "層の選び方の流れ",
        "English only heading",
    ],
)
def test_noun_and_step_headings_pass(heading: str) -> None:
    assert not check_ja_headings.heading_violation(heading)


def test_fenced_code_and_h1_are_not_read(tmp_path: Path) -> None:
    md = tmp_path / "a.md"
    md.write_text("# 見出し 1 は対象外にする\n```bash\n## コードの中を見ない\n```\n")
    assert check_ja_headings.scan([tmp_path]) == []


def test_articles_are_skipped(tmp_path: Path) -> None:
    article = tmp_path / "articles" / "a.md"
    article.parent.mkdir()
    article.write_text("## 自分の環境で確かめる\n")
    assert check_ja_headings.scan([tmp_path]) == []


def test_the_selftest_passes_and_the_repository_is_clean() -> None:
    assert subprocess.run([sys.executable, str(SCRIPT), "--selftest"], cwd=ROOT).returncode == 0  # noqa: S603
    assert subprocess.run([sys.executable, str(SCRIPT), "docs", "README.md"], cwd=ROOT).returncode == 0  # noqa: S603


def test_make_and_ci_run_the_gate() -> None:
    makefile = (ROOT / "Makefile").read_text()
    phony = next(line for line in makefile.splitlines() if line.startswith(".PHONY:"))
    assert "check-ja-headings" in phony.split()
    test_line = next(line for line in makefile.splitlines() if line.startswith("test:"))
    assert "check-ja-headings" in test_line.split()
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert "scripts/check_ja_headings.py --selftest" in ci
    assert "scripts/check_ja_headings.py docs README.md" in ci
