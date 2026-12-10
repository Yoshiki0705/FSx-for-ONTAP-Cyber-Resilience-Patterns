"""Tests for how an ARP volume state is classified.

ARP has seven states, and the failure this pins is silent rather than loud. Code that
tests membership of the two states meaning "protected" and treats everything else as
unprotected does not raise: it reports a protected volume as unprotected, or hides a
paused one among ordinary failures. Nothing in a test suite notices unless a test supplies
the value, which is why the values are enumerated here rather than sampled.

The seven come from the parameter enumeration in `security anti-ransomware volume show`.
The prose immediately below that enumeration lists six and drops `paused`; reading only
the prose is how a value reaches production matching nothing.
"""

from __future__ import annotations

import pytest
from ontap_client import classify_arp_state


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        ("enabled", "protecting"),
        ("dry_run", "protecting"),
        ("disabled", "not_protecting"),
        ("paused", "not_protecting"),
        ("dry_run_paused", "not_protecting"),
        ("enable_paused", "not_protecting"),
        ("disable_in_progress", "transitional"),
    ],
)
def test_every_documented_state_is_classified(state: str, expected: str) -> None:
    """All seven, including the one the reference's prose omits."""
    assert classify_arp_state(state) == expected


@pytest.mark.parametrize(
    "state",
    ["disable-in-progress", "DISABLE-IN-PROGRESS", " Disable_In_Progress "],
)
def test_the_cli_spelling_classifies_the_same_as_the_rest_spelling(state: str) -> None:
    """REST returns underscores, the CLI prints hyphens, and both reach this code."""
    assert classify_arp_state(state) == "transitional"


@pytest.mark.parametrize("state", ["", None, "something_ontap_added_later", 42])
def test_an_unrecognised_state_is_unknown_rather_than_unprotected(state: object) -> None:
    """A value this code has not seen must not inherit an answer from a default branch.

    Reporting it as unprotected is the silent failure; reporting it as unknown makes the
    caller decide.
    """
    assert classify_arp_state(state) == "unknown"
