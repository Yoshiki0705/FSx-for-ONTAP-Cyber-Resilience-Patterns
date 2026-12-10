#!/usr/bin/env python3
"""Fail when a Japanese section heading ends in a verb or a question (issue #40).

The repository writes Japanese section headings (``##`` and deeper) as noun phrases
(体言止め). A heading that ends in a sentence form (終止形, です/ます, a question) puts a
sentence where the reader expects a label. This gate finds such headings in Markdown files.

What is checked:
    * Lines that start with 2 to 6 ``#`` outside fenced code blocks. H1 is not checked.
    * Only the Japanese part: for a bilingual heading ``日本語 / English`` the text before
      `` / ``. A heading without kana is skipped (English only).
    * A heading fails when it ends with ます, ません, です, でした, ください, か, or a kana
      that ends a plain verb form (う く ぐ す ず つ ぬ ふ ぶ む る れ), and does not end
      with a known noun (NOUN_ENDINGS).

What is skipped on purpose:
    * Headings that start with a step label (``1.``, ``Step 1``, ``段階 1``, ``Option A:``,
      ``Prompt A:``, ``プロンプト A:``): these name an operation the reader performs.
    * ``docs/articles/``: first-person articles keep the author's wording.

Usage:
    check_ja_headings.py [ROOT ...]   # default: docs README.md
    check_ja_headings.py --selftest
"""

from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

VERB_ENDING = re.compile(r"(ます|ません|です|でした|ください|か|[うくぐすずつぬふぶむるれ])$")
#: Nouns that happen to end in one of the kana above. Add to this list rather than
#: weakening VERB_ENDING when a real noun is flagged.
NOUN_ENDINGS = re.compile(r"(問い|項目|手順|範囲|一覧|理由|条件|場合|点|扱い|こと|もの|形|型|流れ)$")
KANA = re.compile(r"[\u3040-\u30ff]")
FENCE = re.compile(r"^\s*(```|~~~)")
HEADING = re.compile(r"^(#{2,6})\s+(.*?)\s*#*\s*$")
STEP_LABEL = re.compile(r"^(\d+[.)]|(Step|段階)\s*\d+|(Option|Prompt|プロンプト)\s*[0-9A-Z]+\s*[:：])")
EXCLUDED_PARTS = ("articles",)


def japanese_part(text: str) -> str:
    """Return the Japanese half of a bilingual heading, or the whole text."""
    return text.split(" / ")[0].strip()


def heading_violation(text: str) -> bool:
    """Say whether a heading's Japanese part ends in a verb or question form."""
    ja = japanese_part(text)
    if not KANA.search(ja) or STEP_LABEL.match(ja):
        return False
    return bool(VERB_ENDING.search(ja)) and not NOUN_ENDINGS.search(ja)


def scan_file(md: Path) -> list[str]:
    """Return ``path:line: heading`` for each violating heading of one file."""
    found: list[str] = []
    in_fence = False
    for number, line in enumerate(md.read_text(encoding="utf-8").splitlines(), 1):
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        match = HEADING.match(line)
        if match and heading_violation(match.group(2)):
            found.append(f"{md}:{number}: {line.strip()}")
    return found


def scan(roots: list[Path]) -> list[str]:
    """Scan Markdown files under the given roots, skipping first-person articles."""
    findings: list[str] = []
    for root in roots:
        files = [root] if root.is_file() else sorted(root.rglob("*.md"))
        for md in files:
            if any(part in EXCLUDED_PARTS for part in md.parts):
                continue
            findings.extend(scan_file(md))
    return findings


def selftest() -> int:
    """Check that the gate fails on bad headings and passes good ones."""
    bad = [
        "## 自分の環境で確かめる",
        "### なぜこの区分が必要か",
        "## 記録されない読み取りがあります / Some reads are not recorded",
        "## 決定木 1: どのデータを触らせるか",
    ]
    good = [
        "## 自環境での確認手順",
        "## この区分が必要な理由",
        "## 3. フォルダをたどる",
        "### Option A: 既存 VPC を使う",
        "## 層の選び方の流れ",
        "## English only heading",
        "# 見出し 1 は対象外にする",
    ]
    with tempfile.TemporaryDirectory() as tmp:
        sample = Path(tmp) / "sample.md"
        sample.write_text("\n".join(["```bash", "## これはコードの中なので見ない", "```", *bad, *good]) + "\n")
        findings = scan([Path(tmp)])
    flagged = [f.split(": ", 1)[1] for f in findings]
    if flagged != bad:
        print(f"selftest FAILED: flagged {flagged}, expected {bad}", file=sys.stderr)
        return 1
    print(f"selftest OK: {len(bad)} bad headings flagged, {len(good)} good headings and a fenced line passed")
    return 0


def main(argv: list[str]) -> int:
    """Run the gate or its selftest."""
    if argv[:1] == ["--selftest"]:
        return selftest()
    roots = [Path(a) for a in argv] or [Path("docs"), Path("README.md")]
    findings = scan(roots)
    for finding in findings:
        print(finding)
    if findings:
        print(
            f"FAIL: {len(findings)} Japanese heading(s) end in a verb or question form; use a noun phrase",
            file=sys.stderr,
        )
        return 1
    print("Japanese headings OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
