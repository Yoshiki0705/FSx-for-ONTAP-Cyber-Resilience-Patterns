"""Tests for scripts/pqc_watch.py.

The watcher exists so that a change in what AWS, NetApp, NIST or the IETF say about post-quantum
cryptography reaches the document without a person reading every page. A watcher that reports
nothing looks the same as one that works, so most tests here feed it a changed page and assert
that the change is reported, and feed it an unchanged page and assert that nothing is.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

# Load the script by path and do not register it in sys.modules. Hypothesis (6.170) collects
# literal constants from every local, non-test module in sys.modules and uses them to bias
# generation, even with derandomize=True. Registering this module shifted the fixed sequences of
# two supply-chain coverage tests (test_supply_chain_planner, test_supply_chain_prop_16) until they
# no longer reached a case. Putting scripts/ on sys.path is avoided for the same reason.
_SPEC = importlib.util.spec_from_file_location(
    "pqc_watch", Path(__file__).resolve().parent.parent / "scripts" / "pqc_watch.py"
)
assert _SPEC is not None and _SPEC.loader is not None
pw = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(pw)

WATCHLIST_PATH = pw.DEFAULT_WATCHLIST
OBSERVATIONS_PATH = pw.DEFAULT_OBSERVATIONS


def page_source(**overrides: Any) -> dict[str, Any]:
    """Return a minimal valid page source."""
    source: dict[str, Any] = {
        "id": "demo",
        "title": "Demo page",
        "kind": "page",
        "url": "https://example.com/demo",
        "patterns": {"pqc": "(?i)(post-?quantum|ML-KEM)"},
        "affects": "a row",
    }
    source.update(overrides)
    return source


def watchlist_with(*sources: dict[str, Any]) -> dict[str, Any]:
    """Wrap sources in a watchlist."""
    return {"sources": list(sources), "tls_endpoints": {"default_region": "ap-northeast-1", "hosts": []}}


# ---------------------------------------------------------------------------------------
# The committed files
# ---------------------------------------------------------------------------------------
def test_the_committed_watchlist_is_valid() -> None:
    assert pw.validate_watchlist(pw.load_json(WATCHLIST_PATH)) == []


def test_every_watched_source_has_an_accepted_observation() -> None:
    """Adding a source without running `accept` would report it as new every week."""
    watchlist = pw.load_json(WATCHLIST_PATH)
    accepted = set(pw.load_json(OBSERVATIONS_PATH)["sources"])
    missing = [s["id"] for s in watchlist["sources"] if not s.get("optional") and s["id"] not in accepted]
    assert missing == []


def test_the_baseline_names_no_source_that_was_removed_from_the_watchlist() -> None:
    watchlist_ids = {s["id"] for s in pw.load_json(WATCHLIST_PATH)["sources"]}
    stale = set(pw.load_json(OBSERVATIONS_PATH)["sources"]) - watchlist_ids
    assert stale == set()


def test_the_document_the_watchlist_points_at_exists() -> None:
    document = pw.load_json(WATCHLIST_PATH)["document"]
    assert (pw.ROOT / document).is_file()


# ---------------------------------------------------------------------------------------
# validate_watchlist
# ---------------------------------------------------------------------------------------
def test_a_bad_regular_expression_is_rejected() -> None:
    bad = page_source(patterns={"broken": "(unclosed"})
    assert any("not a valid regular expression" in p for p in pw.validate_watchlist(watchlist_with(bad)))


def test_a_duplicate_id_is_rejected() -> None:
    problems = pw.validate_watchlist(watchlist_with(page_source(), page_source()))
    assert any("duplicate id" in p for p in problems)


def test_an_http_url_is_rejected() -> None:
    problems = pw.validate_watchlist(watchlist_with(page_source(url="http://example.com/")))
    assert any("https" in p for p in problems)


def test_a_page_without_patterns_is_rejected() -> None:
    problems = pw.validate_watchlist(watchlist_with(page_source(patterns={})))
    assert any("at least one pattern" in p for p in problems)


def test_a_tls_host_without_a_region_placeholder_is_rejected() -> None:
    watchlist = watchlist_with(page_source())
    watchlist["tls_endpoints"]["hosts"] = ["kms.amazonaws.com"]
    assert any("{region}" in p for p in pw.validate_watchlist(watchlist))


# ---------------------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------------------
def test_html_is_reduced_to_text_without_scripts() -> None:
    body = "<html><script>var x='ML-KEM'</script><p>Post&#45;quantum &amp; hybrid</p></html>"
    assert pw.to_text(body) == "Post-quantum & hybrid"


def test_extract_page_counts_matches_and_keeps_context() -> None:
    text = "Intro. The service supports ML-KEM key exchange today. Later, ML-KEM again."
    found = pw.extract_page(text, {"pqc": "ML-KEM"}, context=10)["pqc"]
    assert found["count"] == 2
    assert any("supports ML-KEM key" in s for s in found["snippets"])


def test_extract_page_with_zero_context_returns_only_the_match() -> None:
    found = pw.extract_page("a post-quantum b", {"pqc": "post-quantum"}, context=0)["pqc"]
    assert found["snippets"] == ["post-quantum"]


def test_extract_feed_keeps_only_matching_items() -> None:
    feed = (
        "<rss><channel>"
        "<item><title>Service X adds hybrid post-quantum TLS</title><pubDate>Mon, 01 Jan 2027</pubDate></item>"
        "<item><title>Service Y adds a region</title><pubDate>Tue, 02 Jan 2027</pubDate></item>"
        "</channel></rss>"
    )
    found = pw.extract_feed(feed, "(?i)post-quantum", None)
    assert found["items"] == ["Service X adds hybrid post-quantum TLS (Mon, 01 Jan 2027)"]


# ---------------------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------------------
def observation(text: str) -> dict[str, Any]:
    return pw.observe(page_source(), f"<p>{text}</p>")


def test_an_unchanged_page_reports_nothing() -> None:
    assert pw.diff_observation(observation("ML-KEM is supported."), observation("ML-KEM is supported.")) == []


def test_new_post_quantum_wording_is_reported() -> None:
    old = observation("Nothing about the topic here.")
    new = observation("Now it offers ML-KEM key exchange.")
    report = pw.diff_observation(old, new)
    assert any("new text" in line and "ML-KEM" in line for line in report)


def test_removed_wording_is_reported() -> None:
    old = observation("It offers ML-KEM key exchange.")
    new = observation("Nothing about the topic here.")
    assert any("text gone" in line for line in pw.diff_observation(old, new))


def test_a_source_without_a_baseline_is_reported_as_not_accepted() -> None:
    assert pw.diff_observation(None, observation("ML-KEM"))[0].startswith("not accepted yet")


def test_a_feed_item_that_scrolls_out_of_the_window_is_not_a_change() -> None:
    old = {"items": ["A (x)", "B (y)"]}
    new = {"items": ["B (y)"]}
    assert pw.diff_observation(old, new) == []


def test_a_new_feed_item_is_a_change() -> None:
    assert pw.diff_observation({"items": ["A (x)"]}, {"items": ["A (x)", "C (z)"]}) == ["new item: C (z)"]


# ---------------------------------------------------------------------------------------
# The report and its exit code, with fetch replaced
# ---------------------------------------------------------------------------------------
@pytest.fixture
def pages(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    served: dict[str, str] = {}

    def fake_fetch(url: str) -> str:
        if url not in served:
            raise pw.FetchError(f"{url}: HTTP Error 403")
        return served[url]

    monkeypatch.setattr(pw, "fetch", fake_fetch)
    return served


def run_check(watchlist: dict[str, Any], baseline: dict[str, Any]) -> tuple[str, int]:
    observed, errors = pw.collect(watchlist)
    return pw.build_report(watchlist, baseline, observed, errors, {})


def test_a_changed_page_exits_with_one_and_names_the_page(pages: dict[str, str]) -> None:
    watchlist = watchlist_with(page_source())
    pages["https://example.com/demo"] = "<p>Plain.</p>"
    baseline = {"sources": {"demo": pw.observe(watchlist["sources"][0], pages["https://example.com/demo"])}}
    pages["https://example.com/demo"] = "<p>Plain. Now with ML-KEM.</p>"
    report, code = run_check(watchlist, baseline)
    assert code == pw.EXIT_CHANGED
    assert "Demo page" in report and "ML-KEM" in report


def test_an_unchanged_page_exits_with_zero(pages: dict[str, str]) -> None:
    watchlist = watchlist_with(page_source())
    pages["https://example.com/demo"] = "<p>ML-KEM.</p>"
    baseline = {"sources": {"demo": pw.observe(watchlist["sources"][0], pages["https://example.com/demo"])}}
    report, code = run_check(watchlist, baseline)
    assert code == pw.EXIT_CLEAN
    assert "No change" in report


def test_an_unreadable_required_source_exits_with_two(pages: dict[str, str]) -> None:
    report, code = run_check(watchlist_with(page_source()), {"sources": {}})
    assert code == pw.EXIT_FETCH_ERROR
    assert "could not be read" in report


def test_an_unreadable_optional_source_does_not_fail_the_run(pages: dict[str, str]) -> None:
    _, code = run_check(watchlist_with(page_source(optional=True)), {"sources": {}})
    assert code == pw.EXIT_CLEAN


def test_a_change_is_not_hidden_by_an_unreadable_source(pages: dict[str, str]) -> None:
    changed = page_source(id="changed", url="https://example.com/changed")
    broken = page_source(id="broken", url="https://example.com/broken")
    pages["https://example.com/changed"] = "<p>ML-KEM</p>"
    baseline = {"sources": {"changed": pw.observe(changed, "<p>nothing</p>")}}
    _, code = run_check(watchlist_with(changed, broken), baseline)
    assert code == pw.EXIT_CHANGED


def test_accept_writes_the_baseline_that_check_then_accepts(pages: dict[str, str], tmp_path: Path) -> None:
    watchlist_file = tmp_path / "watchlist.json"
    observations_file = tmp_path / "observations.json"
    watchlist_file.write_text(json.dumps(watchlist_with(page_source())), encoding="utf-8")
    pages["https://example.com/demo"] = "<p>ML-KEM</p>"
    base = ["--watchlist", str(watchlist_file), "--observations", str(observations_file)]
    assert pw.main([*base, "accept"]) == pw.EXIT_CLEAN
    assert pw.main([*base, "check"]) == pw.EXIT_CLEAN
    pages["https://example.com/demo"] = "<p>ML-KEM and ML-DSA</p>"
    assert pw.main([*base, "check"]) == pw.EXIT_CHANGED


# ---------------------------------------------------------------------------------------
# TLS probe
# ---------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("CONNECTION ESTABLISHED\nNegotiated TLS1.3 group: X25519MLKEM768\nDONE", "hybrid"),
        ("CONNECTION ESTABLISHED\nNegotiated TLS1.3 group: X25519\nDONE", "classical"),
        ("CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nDONE", "classical"),
        ("error:0A000410:SSL routines:ssl3_read_bytes:tls alert handshake failure", "failed"),
        ("", "failed"),
    ],
)
def test_s_client_output_is_classified(output: str, expected: str) -> None:
    assert pw.parse_s_client(output) == expected


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("OpenSSL 4.1.0 23 Oct 2026 (Library: OpenSSL 4.1.0 23 Oct 2026)", True),
        ("OpenSSL 3.5.0 8 Apr 2025", True),
        ("OpenSSL 3.4.1 11 Feb 2025", False),
        ("OpenSSL 3.0.13 30 Jan 2024", False),
        ("LibreSSL 3.3.6", False),
        ("", False),
    ],
)
def test_the_openssl_version_gate(version: str, expected: bool) -> None:
    assert pw.openssl_supports_hybrid(version) is expected


def test_a_probe_result_that_moved_is_reported() -> None:
    old = {"results": {"kms.example": "hybrid"}}
    new = {"results": {"kms.example": "classical-only"}}
    assert pw.compare_probe(old, new) == ["kms.example: hybrid -> classical-only"]


def test_an_unchanged_probe_result_reports_nothing() -> None:
    state = {"results": {"kms.example": "hybrid"}}
    assert pw.compare_probe(copy.deepcopy(state), state) == []


def test_the_probe_is_skipped_when_openssl_is_too_old(monkeypatch: pytest.MonkeyPatch) -> None:
    class Completed:
        stdout = b"OpenSSL 3.0.13 30 Jan 2024"
        stderr = b""

    monkeypatch.setattr(pw.subprocess, "run", lambda *a, **k: Completed())
    watchlist = watchlist_with(page_source())
    watchlist["tls_endpoints"]["hosts"] = ["kms.{region}.amazonaws.com"]
    assert pw.probe_hosts(watchlist, "ap-northeast-1") == {}


# ---------------------------------------------------------------------------------------
# File sources (PDFs compared by hash)
# ---------------------------------------------------------------------------------------
def test_a_reissued_file_is_reported_and_an_identical_one_is_not() -> None:
    source = {"id": "pdf", "title": "A PDF", "kind": "file", "url": "https://example.com/a.pdf", "affects": "x"}
    assert pw.validate_watchlist(watchlist_with(source)) == []
    first = pw.observe(source, b"%PDF-1.6 one")
    assert pw.diff_observation(first, pw.observe(source, b"%PDF-1.6 one")) == []
    assert "file content changed" in pw.diff_observation(first, pw.observe(source, b"%PDF-1.6 two"))[0]
