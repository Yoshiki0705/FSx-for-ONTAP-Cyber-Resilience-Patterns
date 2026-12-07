"""Run_Record validation, naming, tags and the append-only index (Requirement 6, design D-8, D-14).

The schema in ``schemas/run-record.schema.json`` is the source of truth for the record shape.
This module adds the checks a JSON Schema cannot express (the time-segment sums of P8, the
``P5_PRIVATE_DIR`` rule) and the helpers every measurement script shares.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import subprocess  # noqa: S404 - caffeinate with an argument list
import sys
import threading
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any, TypeVar

import jsonschema

logger = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "run-record.schema.json"

MEASUREMENT_PREFIX = "p5m_"
MEASUREMENTS = ("M1", "M2", "M3", "M4", "M5", "M6")
ROUTES = ("rest-patch", "cli-passthrough", "ssh-cli", "fsx-api", "aws-backup", "cloudformation", "cloudwatch")
PROJECT_TAG = {
    "Project": "fsxn-cyber-resilience-patterns",
    "Layer": "recovery-objectives",
    "Component": "phase5-measurement",
}


HEARTBEAT_SECONDS = 300.0
TRANSIENT_BACKOFF_SECONDS = 30
TRANSIENT_LIMIT_SECONDS = 900  # cumulative time a read waits for the network before the error is raised
_T = TypeVar("_T")
_TRANSIENT_TEXT = ("could not connect to the endpoint", "connect timeout", "read timeout", "connection reset", "connection was closed", "connection aborted")


_THROTTLE_CODES = ("ThrottlingException", "Throttling", "RequestLimitExceeded", "TooManyRequestsException")


def is_transient_connection_error(exc: BaseException) -> bool:
    """True for a lost or unreachable connection (the read cannot be judged yet); false for any answer the service gave."""
    from botocore.exceptions import ConnectionError as BotoConnectionError  # noqa: A004, PLC0415 - botocore is only needed here
    from botocore.exceptions import ReadTimeoutError  # noqa: PLC0415

    if isinstance(exc, (BotoConnectionError, ReadTimeoutError, ConnectionError, TimeoutError)):
        return True
    # Rate limiting is an answer about the request rate, not about the resource: a read hit by it cannot be judged yet
    # (a DescribeBackups throttle once ended a 50-entry verify after its first round).
    code = getattr(exc, "response", {}).get("Error", {}).get("Code") if hasattr(exc, "response") else None
    if code in _THROTTLE_CODES:
        return True
    return isinstance(exc, RuntimeError) and any(t in str(exc).lower() for t in _TRANSIENT_TEXT)


def read_with_backoff(call: Callable[[], _T], what: str, *, sleep: Callable[[float], None] | None = None) -> _T:
    """Run a read-only call; on a transient connection error log, wait 30 s and try again, up to 15 minutes in total.

    Never use this for a write: a write that lost its connection is not repeated (the caller stops).
    """
    waited = 0
    while True:
        try:
            return call()
        except Exception as exc:
            if not is_transient_connection_error(exc) or waited >= TRANSIENT_LIMIT_SECONDS:
                raise
            logger.warning("%s: cannot judge yet (%s: %s); waiting %d s (%d of %d s used)", what, type(exc).__name__, str(exc)[:120], TRANSIENT_BACKOFF_SECONDS, waited, TRANSIENT_LIMIT_SECONDS)
            (sleep or time.sleep)(TRANSIENT_BACKOFF_SECONDS)
            waited += TRANSIENT_BACKOFF_SECONDS


def keep_awake(pid: int | None = None) -> subprocess.Popen[bytes] | None:
    """Hold off idle sleep while this process runs (macOS ``caffeinate -i -w <pid>``; ``-i`` also works on battery).

    A 10 GiB run once froze for 4 h 47 min because the laptop idle-slept on battery with nothing logged.
    """
    if sys.platform != "darwin":
        return None
    try:
        return subprocess.Popen(["caffeinate", "-i", "-w", str(pid or os.getpid())], stdin=subprocess.DEVNULL)  # noqa: S603, S607
    except OSError:
        logger.warning("caffeinate could not be started; the machine may idle-sleep")
        return None


class Heartbeat:
    """A log line every ``interval`` seconds saying what the driver is waiting for, so silence means a stopped process."""

    def __init__(self, interval: float, describe: Callable[[], str]) -> None:
        self.interval, self.describe = interval, describe
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="heartbeat", daemon=True)

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            logger.info("heartbeat: %s", self.describe())

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()


class RecordError(ValueError):
    """A record, name or path that the measurement rules refuse."""


class ChainError(RecordError):
    """``index.jsonl`` no longer matches the files it describes."""


# ---------------------------------------------------------------------------
# Time
# ---------------------------------------------------------------------------


def utc_now() -> datetime:
    """Return the current time as an aware UTC datetime."""
    return datetime.now(UTC)


def iso_utc(moment: datetime) -> str:
    """Format a datetime as ``YYYY-MM-DDTHH:MM:SSZ`` in UTC."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(text: str) -> datetime:
    """Parse the UTC form written by :func:`iso_utc` (fractional seconds allowed)."""
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def build_timings(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Drop intervals that were not measured so that no key carries a placeholder (P8)."""
    return {key: value for key, value in raw.items() if value is not None}


# ---------------------------------------------------------------------------
# Names and tags
# ---------------------------------------------------------------------------


def make_group(measurement: str, variant: str, size: str, profile: str, route: str) -> str:
    """Build the comparison group ``<measurement>-<variant>-<size>-<profile>-<route>``."""
    if measurement not in MEASUREMENTS:
        raise RecordError(f"unknown measurement: {measurement}")
    if route not in ROUTES:
        raise RecordError(f"unknown route: {route}")
    parts = [measurement, variant, size, profile, route]
    group = "-".join(p.strip().lower().replace("_", "-").replace(" ", "-") for p in parts)
    if not all(parts):
        raise RecordError("empty group component")
    return group


def measurement_id(measurement: str, yyyymmdd: str) -> str:
    """Return the per-series identifier ``p5-m<N>-<date>``."""
    if measurement not in MEASUREMENTS or len(yyyymmdd) != 8 or not yyyymmdd.isdigit():
        raise RecordError(f"bad measurement id input: {measurement!r} {yyyymmdd!r}")
    return f"p5-{measurement.lower()}-{yyyymmdd}"


def measurement_tags(mid: str, project_tag: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return the Measurement_Tag set for AWS resources (``project_tag`` selects the profile)."""
    return {**(PROJECT_TAG if project_tag is None else project_tag), "MeasurementId": mid, "Teardown": "required"}


def tags_cli_shorthand(tags: Mapping[str, str]) -> str:
    """Render tags for ``aws ... --tags`` (shorthand, one ``Key=..,Value=..`` per tag)."""
    return " ".join(f"Key={k},Value={v}" for k, v in tags.items())


def has_measurement_prefix(name: str, prefix: str = MEASUREMENT_PREFIX) -> bool:
    """Whether an ONTAP resource name starts with the Measurement_Prefix (``prefix`` selects the profile)."""
    return name.startswith(prefix)


# ---------------------------------------------------------------------------
# Private directory
# ---------------------------------------------------------------------------


def private_dir(environ: Mapping[str, str] | None = None) -> Path:
    """Return ``P5_PRIVATE_DIR``, refusing values that a worktree removal would delete.

    Raises:
        RecordError: When the variable is unset, relative, or points into this checkout or
            into a ``.kiro-worktrees`` directory.
    """
    env = os.environ if environ is None else environ
    value = env.get("P5_PRIVATE_DIR", "")
    if not value:
        raise RecordError("P5_PRIVATE_DIR is not set (use the absolute .private/ path of the main working tree)")
    path = Path(value)
    if not path.is_absolute():
        raise RecordError("P5_PRIVATE_DIR must be an absolute path")
    resolved = path.resolve()
    inside_checkout = resolved == REPO_ROOT or REPO_ROOT in resolved.parents
    if inside_checkout or ".kiro-worktrees" in resolved.parts:
        raise RecordError("P5_PRIVATE_DIR points into a worktree; a worktree removal would delete the records")
    return path


# ---------------------------------------------------------------------------
# Schema validation
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _validator() -> jsonschema.Draft202012Validator:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def validate_record(record: Mapping[str, Any]) -> None:
    """Validate a Run_Record against the schema and the checks the schema cannot express.

    Raises:
        RecordError: On any violation. The message names the first failing path.
    """
    errors = sorted(_validator().iter_errors(record), key=lambda e: list(e.absolute_path))
    if errors:
        first = errors[0]
        where = "/".join(str(p) for p in first.absolute_path) or "<root>"
        raise RecordError(f"{where}: {first.message[:200]}")
    _check_timing_sums(record)


# ``started_at`` and ``ended_at`` are whole-second UTC timestamps, while an interval such as
# ``operator_call_seconds`` comes from a monotonic sub-second clock. The elapsed time computed from the two
# timestamps can therefore be up to 1 s shorter than the true elapsed time, and an interval measured with the
# finer clock may exceed it by less than that. The P8 check allows this resolution; the records carry the same
# tolerance in their caveats (``TIMESTAMP_RESOLUTION_CAVEAT``).
TIMESTAMP_RESOLUTION_SECONDS = 1.0
TIMESTAMP_RESOLUTION_CAVEAT = "started_at and ended_at have 1 s resolution; the interval checks (P8) allow a 1 s tolerance"
def _check_timing_sums(record: Mapping[str, Any]) -> None:
    """P8: no interval and no sum of RTO segments (``s_*_seconds``) exceeds the elapsed time.

    The elapsed time comes from whole-second timestamps, so both checks allow ``TIMESTAMP_RESOLUTION_SECONDS``
    on top of ``timings_error_ms``.
    """
    elapsed = (parse_utc(record["ended_at"]) - parse_utc(record["started_at"])).total_seconds()
    if elapsed < 0:
        raise RecordError("ended_at is before started_at")
    slack = float(record["timings"].get("timings_error_ms", 0)) / 1000.0 + TIMESTAMP_RESOLUTION_SECONDS
    segments = 0.0
    for key, value in record["timings"].items():
        if not key.endswith("_seconds"):
            continue
        if value > elapsed + slack:
            raise RecordError(f"timings/{key}: {value}s exceeds the run's elapsed {elapsed}s")
        if key.startswith("s_"):
            segments += value
    if segments > elapsed + slack:
        raise RecordError(f"timings: segments sum to {segments}s, more than the elapsed {elapsed}s")


# ---------------------------------------------------------------------------
# Writing records and the chained index
# ---------------------------------------------------------------------------


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_sha256(obj: Any) -> str:
    """SHA-256 of the canonical JSON form of ``obj`` (design D-6, shared by both pillars).

    The canonical form is ``json.dumps(obj, sort_keys=True, separators=(",", ":"),
    ensure_ascii=False)`` encoded as UTF-8. Key order and white space never change the digest;
    a Japanese string is hashed as UTF-8 and not as ``\\uXXXX`` escapes. The test vector in
    ``tests/test_forensics_profile.py`` pins the value for both pillars.
    """
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return _sha256_bytes(blob.encode("utf-8"))


def write_run_record(raw_dir: Path, index_path: Path, record: Mapping[str, Any]) -> Path:
    """Validate and write one record, then append its entry to ``index.jsonl``.

    Each entry holds the file name, the file SHA-256 and the SHA-256 of the previous entry's
    line. The chain finds missing and substituted records; it does not authenticate who wrote
    them.

    Raises:
        RecordError: If the record is invalid or the file already exists.
    """
    validate_record(record)
    raw_dir.mkdir(parents=True, exist_ok=True)
    target = raw_dir / f"{record['run_id']}.json"
    if target.exists():
        raise RecordError(f"{target.name} exists; records are never overwritten")
    body = (json.dumps(record, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    with open(target, "xb") as fh:
        fh.write(body)
        fh.flush()
        os.fsync(fh.fileno())
    prev_line = _last_line(index_path)
    entry = {
        "file": target.name,
        "sha256": _sha256_bytes(body),
        "prev_entry_sha256": _sha256_bytes(prev_line) if prev_line is not None else None,
    }
    index_path.parent.mkdir(parents=True, exist_ok=True)
    with open(index_path, "ab") as fh:
        fh.write((json.dumps(entry, sort_keys=True) + "\n").encode("utf-8"))
        fh.flush()
        os.fsync(fh.fileno())
    return target


def _last_line(index_path: Path) -> bytes | None:
    if not index_path.exists():
        return None
    lines = index_path.read_bytes().splitlines()
    return lines[-1] if lines else None


def verify_index_chain(index_path: Path, raw_dir: Path) -> list[dict[str, Any]]:
    """Check the chain and every file digest.

    Returns:
        The index entries in order.

    Raises:
        ChainError: On a missing, reordered, removed or substituted entry or file.
    """
    if not index_path.exists():
        raise ChainError("index.jsonl is missing")
    entries: list[dict[str, Any]] = []
    prev: bytes | None = None
    for number, line in enumerate(index_path.read_bytes().splitlines(), start=1):
        entry = json.loads(line)
        expected = _sha256_bytes(prev) if prev is not None else None
        if entry.get("prev_entry_sha256") != expected:
            raise ChainError(f"entry {number}: chain is broken (an entry was removed or reordered)")
        path = raw_dir / entry["file"]
        if not path.exists():
            raise ChainError(f"entry {number}: {entry['file']} is missing")
        if _sha256_bytes(path.read_bytes()) != entry["sha256"]:
            raise ChainError(f"entry {number}: {entry['file']} no longer matches its recorded digest")
        entries.append(entry)
        prev = line
    return entries


def index_sha256(index_path: Path) -> str:
    """SHA-256 of ``index.jsonl``; the public aggregate cites it as ``source_index_sha256``."""
    return _sha256_bytes(index_path.read_bytes())


# ---------------------------------------------------------------------------
# Tool versions
# ---------------------------------------------------------------------------


def _run(argv: list[str]) -> str:
    return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False, timeout=20).stdout  # noqa: S603


def tool_versions(runner: Callable[[list[str]], str] | None = None) -> dict[str, str]:
    """Collect the script git SHA, AWS CLI version and boto3 version (read-only commands)."""
    run = runner or _run
    try:
        import boto3

        boto = boto3.__version__
    except ImportError:  # pragma: no cover - boto3 is a runtime dependency
        boto = "unavailable"
    return {
        "script_git_sha": os.environ.get("P5_GIT_SHA") or run(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"]).strip() or "unknown",
        "aws_cli_version": run(["aws", "--version"]).strip().split(" ")[0] or "unknown",
        "boto3_version": boto,
    }


def baseline_value(*keys: str, environ: Mapping[str, str] | None = None) -> str:
    """A value of ``environment-baseline.json`` under ``$P5_PRIVATE_DIR`` (``file_system.id``, ...). Resource identifiers live in the
    private baseline, never in the public code."""
    node: Any = json.loads((private_dir(environ) / "measurements" / "phase5" / "environment-baseline.json").read_text(encoding="utf-8"))
    for key in keys:
        node = node[int(key)] if isinstance(node, list) else node[key]
    return str(node)
