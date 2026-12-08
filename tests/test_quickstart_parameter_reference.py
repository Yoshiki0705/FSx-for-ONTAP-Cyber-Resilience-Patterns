"""The parameter reference in docs/quickstart-deployment.md matches the templates.

Each ``### <name>.yaml`` heading in the quickstart opens a table with one row per
parameter. The table must list exactly the parameters the template declares, once each,
and its default column must equal the template's ``Default`` (``—`` where there is none).
Nothing is listed here: the sections are found in the document and the parameters are
read from the templates.
"""

from __future__ import annotations

import re

import pytest

from tests.cfn_helpers import ROOT, template_parameters

QUICKSTART = ROOT / "docs" / "quickstart-deployment.md"
_HEADING = re.compile(r"^### ([\w-]+\.yaml)\s*$")
_NAME = re.compile(r"^`([A-Za-z0-9]+)`$")


def reference_tables(text: str) -> dict[str, list[list[str]]]:
    """Map each ``### x.yaml`` heading to the data rows of the table under it."""
    tables: dict[str, list[list[str]]] = {}
    lines = text.splitlines()
    for start, line in enumerate(lines):
        match = _HEADING.match(line)
        if not match:
            continue
        rows: list[list[str]] = []
        for follower in lines[start + 1 :]:
            if follower.startswith("#"):
                break
            if follower.startswith("|"):
                cells = [c.strip() for c in follower.strip().strip("|").split("|")]
                if not set("".join(cells)) <= set("-: "):  # skip the |---|---| separator
                    rows.append(cells)
        tables[match.group(1)] = rows[1:]  # drop the header row
    return tables


def documented_default(cell: str) -> str | None:
    """The default a cell states: ``—`` means none, ```''``` means the empty string."""
    if cell in ("", "—", "-"):
        return None
    match = re.match(r"^`([^`]*)`", cell)
    value = match.group(1) if match else cell
    return "" if value == "''" else value


def template_default(spec: dict) -> str | None:
    if "Default" not in spec:
        return None
    value = spec["Default"]
    return str(value).lower() if isinstance(value, bool) else str(value)


TABLES = reference_tables(QUICKSTART.read_text())


def test_the_quickstart_has_reference_tables() -> None:
    assert TABLES, "no `### <name>.yaml` heading found in docs/quickstart-deployment.md"


@pytest.mark.parametrize("name", sorted(TABLES))
def test_the_table_lists_exactly_the_template_parameters(name: str) -> None:
    template = ROOT / "templates" / name
    assert template.exists(), f"{name} is documented but templates/{name} does not exist"
    declared = set(template_parameters(template))
    listed = [m.group(1) for row in TABLES[name] if (m := _NAME.match(row[0]))]
    assert len(listed) == len(TABLES[name]), f"{name}: a row does not start with one backticked parameter name"
    assert len(listed) == len(set(listed)), f"{name}: a parameter is listed twice"
    assert sorted(declared - set(listed)) == [], f"{name}: parameters missing from the reference"
    assert sorted(set(listed) - declared) == [], f"{name}: the reference lists parameters the template does not declare"


@pytest.mark.parametrize("name", sorted(TABLES))
def test_the_default_column_matches_the_template(name: str) -> None:
    declared = template_parameters(ROOT / "templates" / name)
    wrong = {}
    for row in TABLES[name]:
        match = _NAME.match(row[0])
        if match and match.group(1) in declared:
            expected = template_default(declared[match.group(1)])
            if documented_default(row[1]) != expected:
                wrong[match.group(1)] = (row[1], expected)
    assert wrong == {}, f"{name}: documented default differs from the template (documented, template): {wrong}"


def test_the_parser_reads_a_table_with_a_default_column() -> None:
    """The parser is not vacuous: a row, a missing default and an empty default are told apart."""
    text = "### x.yaml\n\n| パラメーター | 既定値 | 説明 |\n|---|---|---|\n| `A` | — | a |\n| `B` | `''` | b |\n| `C` | `3` | c |\n"
    rows = reference_tables(text)["x.yaml"]
    assert [documented_default(r[1]) for r in rows] == [None, "", "3"]
