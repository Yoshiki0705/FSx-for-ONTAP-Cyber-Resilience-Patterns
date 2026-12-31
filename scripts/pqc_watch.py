#!/usr/bin/env python3
"""Watch the sources that decide the post-quantum cryptography (PQC) position of FSx for ONTAP.

``docs/data-protection/post-quantum-cryptography.md`` states, per communication path, what is
documented and what was measured. That position changes when AWS, NetApp, NIST or the IETF
publish something, so this script re-reads the pages listed in ``docs/agent/pqc-watchlist.json``,
pulls out only the sentences that match each source's patterns, and compares them with the
last accepted state in ``docs/agent/pqc-observations.json``.

Subcommands:

``check``     Fetch every source, print a Markdown report of what changed, exit 1 on a change
              and 2 when only fetch errors occurred. ``--probe`` adds the TLS group probe.
``accept``    Fetch every source and write the result as the new baseline. Run it only after a
              person (or an agent) has read the changed pages and updated the document.
``probe``     Offer only the hybrid group X25519MLKEM768 to the AWS endpoints in the watchlist
              and report whether each one accepts it. Needs OpenSSL 3.5 or later.
``validate``  Offline check of the watchlist file (used by the tests and ``make``).

The script reads public pages with a plain GET. It sends no credentials and writes only the
observations file and an optional report file.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import logging
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import date
from pathlib import Path
from typing import Any

LOGGER = logging.getLogger("pqc_watch")

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_WATCHLIST = ROOT / "docs" / "agent" / "pqc-watchlist.json"
DEFAULT_OBSERVATIONS = ROOT / "docs" / "agent" / "pqc-observations.json"
USER_AGENT = "Mozilla/5.0 (compatible; pqc-watch; +https://github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns)"
FETCH_TIMEOUT_SECONDS = 30
MAX_SNIPPETS_PER_PATTERN = 40
MAX_SNIPPET_CHARS = 240
HYBRID_GROUP = "X25519MLKEM768"
CLASSICAL_GROUP = "X25519"
VALID_KINDS = {"page", "feed", "file"}

EXIT_CLEAN = 0
EXIT_CHANGED = 1
EXIT_FETCH_ERROR = 2


class FetchError(RuntimeError):
    """Raised when a source cannot be read."""


# ---------------------------------------------------------------------------------------
# Watchlist
# ---------------------------------------------------------------------------------------
def load_json(path: Path) -> dict[str, Any]:
    """Read a JSON object from ``path``."""
    with path.open(encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{path}: top level must be an object")
    return data


def validate_watchlist(watchlist: dict[str, Any]) -> list[str]:
    """Return a list of problems in the watchlist. An empty list means it is usable."""
    problems: list[str] = []
    sources = watchlist.get("sources")
    if not isinstance(sources, list) or not sources:
        return ["sources must be a non-empty list"]
    seen: set[str] = set()
    for index, source in enumerate(sources):
        label = f"sources[{index}]"
        if not isinstance(source, dict):
            problems.append(f"{label}: must be an object")
            continue
        source_id = source.get("id")
        if not isinstance(source_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", source_id):
            problems.append(f"{label}: id must be kebab-case text")
            continue
        label = source_id
        if source_id in seen:
            problems.append(f"{label}: duplicate id")
        seen.add(source_id)
        url = source.get("url")
        if not isinstance(url, str) or not url.startswith("https://"):
            problems.append(f"{label}: url must start with https://")
        kind = source.get("kind")
        if kind not in VALID_KINDS:
            problems.append(f"{label}: kind must be one of {sorted(VALID_KINDS)}")
        if not source.get("title") or not source.get("affects"):
            problems.append(f"{label}: title and affects are required")
        regexes: dict[str, str] = {}
        if kind == "page":
            patterns = source.get("patterns")
            if not isinstance(patterns, dict) or not patterns:
                problems.append(f"{label}: a page needs at least one pattern")
            else:
                regexes = {f"patterns.{k}": v for k, v in patterns.items()}
        elif kind == "file":
            pass
        elif kind == "feed":
            regexes = {"feed_filter": source.get("feed_filter", "")}
            if source.get("also_filter"):
                regexes["also_filter"] = source["also_filter"]
        for name, expression in regexes.items():
            try:
                re.compile(expression)
            except (re.error, TypeError) as error:
                problems.append(f"{label}: {name} is not a valid regular expression ({error})")
            else:
                if not expression:
                    problems.append(f"{label}: {name} is empty")
    endpoints = watchlist.get("tls_endpoints", {})
    for host in endpoints.get("hosts", []):
        if "{region}" not in host:
            problems.append(f"tls_endpoints: {host} does not contain {{region}}")
    return problems


# ---------------------------------------------------------------------------------------
# Fetching and extraction
# ---------------------------------------------------------------------------------------
def fetch_bytes(url: str) -> bytes:
    """GET ``url`` and return the raw body."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT_SECONDS) as response:  # noqa: S310
            return bytes(response.read())
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise FetchError(f"{url}: {error}") from error


def fetch(url: str) -> str:
    """GET ``url`` and return the body as text."""
    return fetch_bytes(url).decode("utf-8", "replace")


def to_text(body: str) -> str:
    """Strip scripts, styles and tags, decode entities and collapse whitespace."""
    body = re.sub(r"(?s)<(script|style)\b.*?</\1>", " ", body)
    body = re.sub(r"<[^>]+>", " ", body)
    return re.sub(r"\s+", " ", html.unescape(body)).strip()


def snippet_around(text: str, match: re.Match[str], context: int) -> str:
    """Return the match with ``context`` characters on each side, whitespace collapsed."""
    if context <= 0:
        found = match.group(0)
    else:
        found = text[max(0, match.start() - context): match.end() + context]
    found = re.sub(r"\s+", " ", found).strip()
    return found[:MAX_SNIPPET_CHARS]


def extract_page(text: str, patterns: dict[str, str], context: int) -> dict[str, Any]:
    """Return, for each pattern, the number of matches and the distinct surrounding snippets."""
    result: dict[str, Any] = {}
    for name, expression in patterns.items():
        compiled = re.compile(expression)
        snippets: list[str] = []
        count = 0
        for match in compiled.finditer(text):
            count += 1
            snippet = snippet_around(text, match, context)
            if snippet and snippet not in snippets:
                snippets.append(snippet)
        result[name] = {"count": count, "snippets": sorted(snippets)[:MAX_SNIPPETS_PER_PATTERN]}
    return result


def extract_feed(body: str, feed_filter: str, also_filter: str | None) -> dict[str, Any]:
    """Return the feed items whose title matches the filter (and, if given, the second one)."""
    first = re.compile(feed_filter)
    second = re.compile(also_filter) if also_filter else None
    items: list[str] = []
    for raw in re.findall(r"(?s)<item>(.*?)</item>", body):
        title_match = re.search(r"<title>(.*?)</title>", raw, re.S)
        if not title_match:
            continue
        title = html.unescape(re.sub(r"<!\[CDATA\[|\]\]>", "", title_match.group(1))).strip()
        description = re.search(r"<description>(.*?)</description>", raw, re.S)
        haystack = title + " " + (html.unescape(description.group(1)) if description else "")
        if not first.search(haystack):
            continue
        if second is not None and not second.search(haystack):
            continue
        published = re.search(r"<pubDate>(.*?)</pubDate>", raw, re.S)
        stamp = published.group(1).strip() if published else ""
        items.append(f"{title} ({stamp})")
    return {"items": sorted(set(items))}


def observe(source: dict[str, Any], body: str | bytes) -> dict[str, Any]:
    """Reduce a fetched body to the observation stored for ``source``."""
    if source["kind"] == "file":
        raw = body.encode("latin-1", "replace") if isinstance(body, str) else body
        return {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}
    if source["kind"] == "feed":
        return extract_feed(body, source["feed_filter"], source.get("also_filter"))
    text = to_text(body)
    return {"patterns": extract_page(text, source["patterns"], int(source.get("context", 80)))}


# ---------------------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------------------
def diff_observation(old: dict[str, Any] | None, new: dict[str, Any]) -> list[str]:
    """List the differences between two observations of one source, as report lines."""
    if old is None:
        return ["not accepted yet: no baseline for this source"]
    lines: list[str] = []
    if "sha256" in new:
        if old.get("sha256") == new["sha256"]:
            return []
        return [f"file content changed (size {old.get('size')} -> {new['size']} bytes); read it again"]
    if "items" in new:
        before, after = set(old.get("items", [])), set(new["items"])
        # An item that scrolled out of the feed window is not a change, so only additions count.
        return [f"new item: {item}" for item in sorted(after - before)]
    for name, current in new.get("patterns", {}).items():
        previous = old.get("patterns", {}).get(name, {"count": 0, "snippets": []})
        added = sorted(set(current["snippets"]) - set(previous["snippets"]))
        removed = sorted(set(previous["snippets"]) - set(current["snippets"]))
        if current["count"] != previous["count"] and not (added or removed):
            lines.append(f"{name}: match count {previous['count']} -> {current['count']}")
        lines += [f"{name}: new text: {text}" for text in added]
        lines += [f"{name}: text gone: {text}" for text in removed]
    return lines


def compare_probe(old: dict[str, Any] | None, new: dict[str, Any]) -> list[str]:
    """List the differences between two TLS probe results."""
    if not new:
        return []
    if old is None:
        return ["tls_probe: not accepted yet: no baseline"]
    lines: list[str] = []
    previous = old.get("results", {})
    for host, status in sorted(new.get("results", {}).items()):
        if previous.get(host) != status:
            lines.append(f"{host}: {previous.get(host, 'not probed')} -> {status}")
    return lines


# ---------------------------------------------------------------------------------------
# TLS probe
# ---------------------------------------------------------------------------------------
def openssl_binary() -> str:
    """Return the OpenSSL binary to use. ``PQC_OPENSSL`` overrides the one on PATH."""
    return os.environ.get("PQC_OPENSSL", "openssl")


def openssl_supports_hybrid(version_output: str) -> bool:
    """Return True for OpenSSL 3.5 or later, the first line that ships ML-KEM groups."""
    match = re.match(r"OpenSSL (\d+)\.(\d+)", version_output.strip())
    if not match:
        return False  # LibreSSL and others do not offer the group
    return (int(match.group(1)), int(match.group(2))) >= (3, 5)


def parse_s_client(output: str) -> str:
    """Classify the output of ``openssl s_client -brief``.

    Returns ``hybrid`` when a ML-KEM group was negotiated, ``classical`` when the connection
    was established without one, and ``failed`` otherwise.
    """
    match = re.search(r"Negotiated TLS1\.3 group: (\S+)", output)
    if match:
        return "hybrid" if "MLKEM" in match.group(1) else "classical"
    if "CONNECTION ESTABLISHED" in output:
        return "classical"
    return "failed"


def s_client(binary: str, host: str, group: str, timeout: int = 20) -> str:
    """Run one TLS 1.3 handshake that offers only ``group`` and classify the result."""
    command = [
        binary, "s_client", "-brief", "-connect", f"{host}:443",
        "-servername", host, "-tls1_3", "-groups", group,
    ]
    try:
        completed = subprocess.run(  # noqa: S603
            command, input=b"", capture_output=True, timeout=timeout, check=False
        )
    except (subprocess.TimeoutExpired, OSError):
        return "failed"
    return parse_s_client(completed.stdout.decode("utf-8", "replace") + completed.stderr.decode("utf-8", "replace"))


def probe_hosts(watchlist: dict[str, Any], region: str) -> dict[str, Any]:
    """Probe every endpoint. Each host gets a classical control so a network fault shows as such."""
    binary = openssl_binary()
    try:
        version = subprocess.run(  # noqa: S603
            [binary, "version"], capture_output=True, timeout=10, check=False
        ).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired):
        version = ""
    if not openssl_supports_hybrid(version):
        LOGGER.warning("TLS probe skipped: %r is not OpenSSL 3.5 or later (set PQC_OPENSSL)", version.strip())
        return {}
    results: dict[str, str] = {}
    for template in watchlist.get("tls_endpoints", {}).get("hosts", []):
        host = template.format(region=region)
        hybrid = s_client(binary, host, HYBRID_GROUP)
        if hybrid == "hybrid":
            results[host] = "hybrid"
            continue
        control = s_client(binary, host, CLASSICAL_GROUP)
        results[host] = "classical-only" if control != "failed" else "unreachable"
    return {"region": region, "client": version.strip(), "results": results}


# ---------------------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------------------
def collect(watchlist: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    """Fetch every source. Return (observations by id, error text by id)."""
    observed: dict[str, Any] = {}
    errors: dict[str, str] = {}
    for source in watchlist["sources"]:
        try:
            body: str | bytes = fetch_bytes(source["url"]) if source["kind"] == "file" else fetch(source["url"])
            observed[source["id"]] = observe(source, body)
        except FetchError as error:
            errors[source["id"]] = str(error)
            LOGGER.warning("fetch failed: %s", error)
    return observed, errors


def build_report(
    watchlist: dict[str, Any],
    baseline: dict[str, Any],
    observed: dict[str, Any],
    errors: dict[str, str],
    probe: dict[str, Any],
) -> tuple[str, int]:
    """Return the Markdown report and the exit code."""
    by_id = {source["id"]: source for source in watchlist["sources"]}
    sections: list[str] = []
    for source_id, current in observed.items():
        lines = diff_observation(baseline.get("sources", {}).get(source_id), current)
        if lines:
            source = by_id[source_id]
            body = "\n".join(f"  - {line}" for line in lines)
            sections.append(
                f"- **{source['title']}** ({source['url']})\n  Touches: {source['affects']}\n{body}"
            )
    probe_lines = compare_probe(baseline.get("tls_probe"), probe)
    if probe_lines:
        sections.append("- **TLS group probe**\n" + "\n".join(f"  - {line}" for line in probe_lines))
    error_lines = [
        f"- {by_id[i]['title']}: {message}{' (optional source)' if by_id[i].get('optional') else ''}"
        for i, message in errors.items()
    ]
    hard_errors = [i for i in errors if not by_id[i].get("optional")]
    parts = [f"# PQC watch report ({date.today().isoformat()})", ""]
    if sections:
        parts += ["## Changes since the last accepted state", "", *sections, ""]
    if error_lines:
        parts += ["## Sources that could not be read", "", *error_lines, ""]
    if not sections and not error_lines:
        parts.append("No change since the last accepted state.")
    if sections:
        parts += [
            "## Next step",
            "",
            "Read each changed page in full, update `docs/data-protection/post-quantum-cryptography.md`"
            " (JA and EN together), then run `python3 scripts/pqc_watch.py accept`.",
        ]
    code = EXIT_CHANGED if sections else (EXIT_FETCH_ERROR if hard_errors else EXIT_CLEAN)
    return "\n".join(parts) + "\n", code


def command_check(args: argparse.Namespace) -> int:
    """Implement ``check``."""
    watchlist = load_json(args.watchlist)
    baseline = load_json(args.observations) if args.observations.exists() else {}
    observed, errors = collect(watchlist)
    probe = probe_hosts(watchlist, args.region or watchlist["tls_endpoints"]["default_region"]) if args.probe else {}
    report, code = build_report(watchlist, baseline, observed, errors, probe)
    sys.stdout.write(report)
    if args.report:
        args.report.write_text(report, encoding="utf-8")
    return code


def command_accept(args: argparse.Namespace) -> int:
    """Implement ``accept``: write the current observations as the baseline."""
    watchlist = load_json(args.watchlist)
    baseline = load_json(args.observations) if args.observations.exists() else {}
    observed, errors = collect(watchlist)
    sources = dict(baseline.get("sources", {}))
    only = set(args.only or [])
    for source_id, observation in observed.items():
        if not only or source_id in only:
            sources[source_id] = observation
    result: dict[str, Any] = {
        "schema_version": 1,
        "recorded": date.today().isoformat(),
        "note": "Written by `python3 scripts/pqc_watch.py accept`. Do not edit by hand.",
        "sources": dict(sorted(sources.items())),
    }
    if args.probe:
        result["tls_probe"] = probe_hosts(watchlist, args.region or watchlist["tls_endpoints"]["default_region"])
    elif "tls_probe" in baseline:
        result["tls_probe"] = baseline["tls_probe"]
    args.observations.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for source_id, message in errors.items():
        LOGGER.warning("kept the old observation of %s: %s", source_id, message)
    LOGGER.info("wrote %s (%d sources)", args.observations, len(sources))
    by_id = {source["id"]: source for source in watchlist["sources"]}
    hard = [i for i in errors if not by_id[i].get("optional")]
    return EXIT_FETCH_ERROR if hard else EXIT_CLEAN


def command_probe(args: argparse.Namespace) -> int:
    """Implement ``probe``."""
    watchlist = load_json(args.watchlist)
    result = probe_hosts(watchlist, args.region or watchlist["tls_endpoints"]["default_region"])
    if not result:
        return EXIT_FETCH_ERROR
    sys.stdout.write(f"client: {result['client']}  region: {result['region']}\n")
    for host, status in result["results"].items():
        sys.stdout.write(f"{status:15s} {host}\n")
    return EXIT_CLEAN


def command_validate(args: argparse.Namespace) -> int:
    """Implement ``validate``."""
    problems = validate_watchlist(load_json(args.watchlist))
    for problem in problems:
        sys.stderr.write(f"watchlist: {problem}\n")
    return EXIT_CHANGED if problems else EXIT_CLEAN


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--watchlist", type=Path, default=DEFAULT_WATCHLIST)
    parser.add_argument("--observations", type=Path, default=DEFAULT_OBSERVATIONS)
    parser.add_argument("--region", help="Region for the TLS probe (default: the watchlist's default_region)")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="compare the sources with the accepted state")
    check.add_argument("--probe", action="store_true", help="also run the TLS group probe")
    check.add_argument("--report", type=Path, help="also write the report to this file")
    check.set_defaults(handler=command_check)
    accept = sub.add_parser("accept", help="record the current state as the baseline")
    accept.add_argument("--probe", action="store_true", help="also record the TLS group probe")
    accept.add_argument("--only", action="append", help="accept only this source id (repeatable)")
    accept.set_defaults(handler=command_accept)
    sub.add_parser("probe", help="run the TLS group probe").set_defaults(handler=command_probe)
    sub.add_parser("validate", help="validate the watchlist offline").set_defaults(handler=command_validate)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    args = build_parser().parse_args(argv)
    return int(args.handler(args))


if __name__ == "__main__":
    sys.exit(main())
