"""Evidence_Manifest and Integrity_Log (design D-6, Requirement 13.3 to 13.5, 13.11; P1, P2, P13).

Both objects get their digest from one rule, ``common.canonical_json_sha256`` (the rule of the second
pillar's ``record_sha256``), so a Decision_Record can cite a manifest's ``root_sha256`` unchanged.

What the digests do and do not show: they show that the recorded content is internally consistent. They do
not show who wrote it, and a chain does not detect that the last line was removed, or that the last line was
rewritten together with its own hash. ``verify_log`` therefore takes an optional ``expected_last_sha256``
that a caller keeps somewhere the log writer cannot reach (for example in a tag of the file system, task
FM5 S6b).

Names inside the preserved tree are chosen by whoever wrote them, so nothing here trusts them (Requirement
13.11): the tree is read with ``lstat`` on byte paths, symbolic links are recorded and never followed, a file
is opened with ``O_NOFOLLOW`` and checked to be a regular file after the open, a FIFO or device is not opened,
and a name that is not UTF-8 is carried as base64 instead of being guessed.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import stat
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:
    from benchmarks.recovery.common import canonical_json_sha256, iso_utc
except ImportError:  # the Measurement_Client holds this file alone (``client_probe.py``); the same two rules, stdlib only
    def canonical_json_sha256(obj: Any) -> str:  # type: ignore[misc]
        """Same rule as ``benchmarks.recovery.common.canonical_json_sha256`` (a test pins the two against each other)."""
        return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    def iso_utc(moment: datetime) -> str:  # type: ignore[misc]
        return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

logger = logging.getLogger(__name__)

SCHEMA_VERSION = "1"
CHUNK = 1024 * 1024
KINDS = ("file", "symlink", "other")


class EvidenceError(ValueError):
    """An input that cannot be preserved or verified as given."""


# ---------------------------------------------------------------------------
# Names
# ---------------------------------------------------------------------------


def _path_fields(rel: bytes) -> dict[str, str]:
    """``path`` for a UTF-8 name, ``path_b64`` (and no ``path``) for anything else."""
    try:
        return {"path": rel.decode("utf-8")}
    except UnicodeDecodeError:
        return {"path_b64": base64.b64encode(rel).decode("ascii")}


def entry_path_bytes(entry: Mapping[str, Any]) -> bytes:
    """The name of a manifest entry as bytes (the identity used for sorting and comparison)."""
    if "path_b64" in entry:
        return base64.b64decode(entry["path_b64"], validate=True)
    return str(entry["path"]).encode("utf-8")


def display_name(name: bytes | str) -> str:
    """A name that is safe to print or put in Markdown and CSV: controls and invalid bytes become visible escapes."""
    raw = name if isinstance(name, bytes) else name.encode("utf-8", "surrogateescape")
    text = raw.decode("utf-8", "backslashreplace")
    return "".join(f"\\x{ord(c):02x}" if (ord(c) < 0x20 or ord(c) == 0x7F or 0x80 <= ord(c) < 0xA0) else c for c in text)


# ---------------------------------------------------------------------------
# Tree walk
# ---------------------------------------------------------------------------


def _sha256_of_regular_file(path: bytes) -> tuple[str, int] | None:
    """Hash a regular file without following a link; ``None`` if it is not (or no longer) a regular file."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        digest, size = hashlib.sha256(), 0
        while chunk := os.read(fd, CHUNK):
            digest.update(chunk)
            size += len(chunk)
        return digest.hexdigest(), size
    finally:
        os.close(fd)


def scan_tree(root: str | os.PathLike[str] | bytes) -> list[dict[str, Any]]:
    """List every entry under ``root`` (not following links), sorted by the bytes of the relative path.

    Entry fields: ``path`` or ``path_b64``, ``kind`` (``file``, ``symlink``, ``other``), ``size`` and
    ``sha256``. For a symbolic link ``size`` and ``sha256`` describe the link target string and
    ``link_target`` (or ``link_target_b64``) carries it. For ``other`` (FIFO, socket, device) nothing is
    opened: ``size`` is 0 and ``sha256`` is ``null``. Directories are not entries (their names are in the
    paths of their members).

    Raises:
        EvidenceError: If ``root`` is a symbolic link or not a directory.
    """
    root_b = os.fsencode(root)
    st = os.lstat(root_b)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise EvidenceError("the root of a preserved tree must be a real directory, not a link")
    found: list[tuple[bytes, dict[str, Any]]] = []
    stack: list[bytes] = [b""]
    while stack:
        rel_dir = stack.pop()
        here = os.path.join(root_b, rel_dir) if rel_dir else root_b
        with os.scandir(here) as it:
            names = sorted(e.name for e in it)
        for name in names:
            rel = rel_dir + b"/" + name if rel_dir else name
            full = os.path.join(root_b, rel)
            mode = os.lstat(full).st_mode
            if stat.S_ISDIR(mode):
                stack.append(rel)
                continue
            entry: dict[str, Any] = _path_fields(rel)
            if stat.S_ISLNK(mode):
                target = os.readlink(full)
                try:
                    target.decode("utf-8")
                    entry["link_target"] = target.decode("utf-8")
                except UnicodeDecodeError:
                    entry["link_target_b64"] = base64.b64encode(target).decode("ascii")
                entry.update(kind="symlink", size=len(target), sha256=hashlib.sha256(target).hexdigest())
            elif stat.S_ISREG(mode):
                hashed = _sha256_of_regular_file(full)
                if hashed is None:  # replaced between lstat and open: record what it is now, do not guess
                    entry.update(kind="other", size=0, sha256=None)
                else:
                    entry.update(kind="file", sha256=hashed[0], size=hashed[1])
            else:
                entry.update(kind="other", size=0, sha256=None)
            found.append((rel, entry))
    found.sort(key=lambda pair: pair[0])
    return [e for _, e in found]


# ---------------------------------------------------------------------------
# Evidence_Manifest
# ---------------------------------------------------------------------------


def _sorted_files(files: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return sorted(files, key=entry_path_bytes)


def compute_root_sha256(manifest: Mapping[str, Any]) -> str:
    """Digest of the manifest without ``root_sha256``, with ``files`` in the order of their path bytes.

    The order of ``files`` and of keys in the stored JSON does not change the result (P1).
    """
    body = {k: v for k, v in manifest.items() if k != "root_sha256"}
    body["files"] = _sorted_files(manifest["files"])
    return canonical_json_sha256(body)


def build_manifest(
    root: str | os.PathLike[str] | bytes,
    *,
    clock_source: str,
    source: Mapping[str, Any],
    created_at: datetime | None = None,
) -> dict[str, Any]:
    """Create an Evidence_Manifest for a tree (typically the mounted, read-only FlexClone).

    Args:
        root: The directory to list.
        clock_source: How the clock that stamped ``created_at`` was checked (for example ``chrony ..., offset_ms=3.1``).
        source: What the tree is (kind, symbolic reference, parent Snapshot); no real identifiers.
        created_at: Creation time (UTC); now when omitted.
    """
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "created_at": iso_utc(created_at or datetime.now(UTC)),
        "clock_source": clock_source,
        "source": dict(source),
        "files": scan_tree(root),
    }
    manifest["root_sha256"] = compute_root_sha256(manifest)
    return manifest


@dataclass
class VerifyResult:
    """Outcome of comparing a manifest with a tree.

    Attributes:
        ok: ``True`` only if the root digest matches the manifest content and the tree matches the manifest exactly.
        root_ok: ``root_sha256`` equals the digest recomputed from the manifest's own content.
        modified: Names (display form) whose bytes, size, kind or link target differ.
        missing: Names in the manifest that the tree no longer has.
        extra: Names in the tree that the manifest does not list.
    """

    ok: bool
    root_ok: bool
    modified: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    extra: list[str] = field(default_factory=list)


def verify_manifest(manifest: Mapping[str, Any], root: str | os.PathLike[str] | bytes) -> VerifyResult:
    """Recompute the tree and the root digest and compare both with the manifest (P1)."""
    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise EvidenceError("unknown manifest schema_version")
    root_ok = manifest.get("root_sha256") == compute_root_sha256(manifest)
    recorded = {entry_path_bytes(e): e for e in manifest["files"]}
    actual = {entry_path_bytes(e): e for e in scan_tree(root)}
    modified = [display_name(n) for n in sorted(recorded.keys() & actual.keys()) if recorded[n] != actual[n]]
    missing = [display_name(n) for n in sorted(recorded.keys() - actual.keys())]
    extra = [display_name(n) for n in sorted(actual.keys() - recorded.keys())]
    return VerifyResult(root_ok and not (modified or missing or extra), root_ok, modified, missing, extra)


# ---------------------------------------------------------------------------
# sha256sum-compatible text
# ---------------------------------------------------------------------------


def _escape_gnu(name: bytes) -> tuple[bytes, bool]:
    """GNU coreutils escaping: a backslash, a newline and a carriage return are escaped and the line starts with ``\\``."""
    escaped = name.replace(b"\\", b"\\\\").replace(b"\n", b"\\n").replace(b"\r", b"\\r")
    return escaped, escaped != name


def render_sha256sum(manifest: Mapping[str, Any]) -> bytes:
    """Text that ``sha256sum -c`` (GNU coreutils) verifies from the tree's directory.

    Only regular files are listed (a link or a FIFO has no file content to check). A name with ``\\`` or a
    line break is escaped and its line starts with ``\\``. Bytes are written as they are, so a name that is
    not UTF-8 stays checkable. A name that starts with ``-`` is written as ``./-name`` so that no tool can
    read it as an option.
    """
    out = bytearray()
    for entry in _sorted_files(manifest["files"]):
        if entry["kind"] != "file":
            continue
        name = entry_path_bytes(entry)
        if name.startswith(b"-"):
            name = b"./" + name
        escaped, flagged = _escape_gnu(name)
        out += (b"\\" if flagged else b"") + entry["sha256"].encode("ascii") + b"  " + escaped + b"\n"
    return bytes(out)


_GNU_LINE = re.compile(rb"^(\\?)([0-9a-f]{64})  (.*)$", re.S)


def parse_sha256sum(text: bytes) -> list[tuple[str, bytes]]:
    """Reference reader for the format above (what GNU ``sha256sum -c`` does): ``(sha256, name bytes)`` pairs.

    The reader exists for the tests: the ``sha256sum`` on this Mac (Darwin 1.0) does not understand the
    escape and still exits 0 on a line it cannot read, so its exit code proves nothing for such names.
    """
    pairs: list[tuple[str, bytes]] = []
    for line in text.split(b"\n"):
        if not line:
            continue
        m = _GNU_LINE.match(line)
        if not m:
            raise EvidenceError("improperly formatted line")
        name = m.group(3)
        if m.group(1):
            name = re.sub(rb"\\(.)", lambda mm: {b"n": b"\n", b"r": b"\r", b"\\": b"\\"}.get(mm.group(1), mm.group(0)), name)
        pairs.append((m.group(2).decode("ascii"), name))
    return pairs


# ---------------------------------------------------------------------------
# Integrity_Log
# ---------------------------------------------------------------------------

LOG_FIELDS = ("seq", "at", "actor_ref", "role", "action", "target", "target_sha256", "prev_sha256", "entry_sha256")
ACTIONS = ("create", "copy", "verify", "access")


def entry_digest(entry: Mapping[str, Any]) -> str:
    """Digest of a log line without ``entry_sha256``."""
    return canonical_json_sha256({k: v for k, v in entry.items() if k != "entry_sha256"})


def _timestamp_ms(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def _read_lines(path: Path) -> list[bytes]:
    return path.read_bytes().splitlines() if path.exists() else []


def append_entry(
    path: Path,
    *,
    actor_ref: str,
    role: str,
    action: str,
    target: str,
    target_sha256: str,
    at: datetime | None = None,
) -> dict[str, Any]:
    """Append one operation to the log (one JSON object per line, fsynced) and return it.

    ``actor_ref`` is an identifier the service owner's identity system resolves (a role session name or an
    employee identifier), never a person's name written by hand; the public examples show ``<actor>``.

    Raises:
        EvidenceError: On an empty ``actor_ref``, ``role`` or ``target``, an unknown ``action``, or a
            ``target_sha256`` that is not 64 hex digits.
    """
    if not (actor_ref and role and target):
        raise EvidenceError("actor_ref, role and target are required")
    if action not in ACTIONS:
        raise EvidenceError(f"unknown action {action!r}")
    if not re.fullmatch(r"[0-9a-f]{64}", target_sha256):
        raise EvidenceError("target_sha256 must be 64 lowercase hex digits")
    lines = _read_lines(path)
    prev = json.loads(lines[-1]) if lines else None
    entry: dict[str, Any] = {
        "seq": (prev["seq"] + 1) if prev else 1,
        "at": _timestamp_ms(at or datetime.now(UTC)),
        "actor_ref": actor_ref,
        "role": role,
        "action": action,
        "target": target,
        "target_sha256": target_sha256,
        "prev_sha256": prev["entry_sha256"] if prev else None,
    }
    entry["entry_sha256"] = entry_digest(entry)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    return entry


@dataclass
class LogVerdict:
    """Result of :func:`verify_log`: ``ok`` and, when not, the 1-based line and the reason."""

    ok: bool
    line: int | None = None
    reason: str = ""


def verify_log(entries: Sequence[Mapping[str, Any]] | Path, *, expected_last_sha256: str | None = None) -> LogVerdict:
    """Check the chain: sequence numbers, each line's own digest, each ``prev_sha256`` (P2).

    The first line has ``prev_sha256`` ``null`` and ``seq`` 1. A rewritten, removed, inserted or reordered
    line breaks one of the three. Removing the last line, or rewriting it with a recomputed digest, is not
    visible from the chain; pass ``expected_last_sha256`` (kept outside the log's reach) to catch both.
    """
    if isinstance(entries, Path):
        try:
            entries = [json.loads(line) for line in _read_lines(entries)]
        except ValueError:
            return LogVerdict(False, None, "a line is not valid JSON")
    prev_hash: str | None = None
    for number, entry in enumerate(entries, start=1):
        if set(entry) != set(LOG_FIELDS):
            return LogVerdict(False, number, "fields differ from the log format")
        if entry["seq"] != number:
            return LogVerdict(False, number, "sequence number is not the line number (a line was removed, inserted or moved)")
        if entry["prev_sha256"] != prev_hash:
            return LogVerdict(False, number, "prev_sha256 does not match the previous line")
        if entry["entry_sha256"] != entry_digest(entry):
            return LogVerdict(False, number, "entry_sha256 does not match the line content")
        prev_hash = entry["entry_sha256"]
    if expected_last_sha256 is not None and prev_hash != expected_last_sha256:
        return LogVerdict(False, len(entries), "the last line is not the pinned one (the log was cut or rewritten at its end)")
    return LogVerdict(True)
