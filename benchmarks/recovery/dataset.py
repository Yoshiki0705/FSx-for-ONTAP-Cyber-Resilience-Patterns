"""Test datasets, manifests and the two integrity checks (design "共通のデータセットと確認", D-13).

This file is standard library only and imports no sibling module on purpose:
:func:`render_client_script` ships it to the Measurement_Client as one self-contained script
(through SSM Run Command, with no credentials in it). Anything that reads ONTAP or AWS belongs in
another module.

Two checks, two meanings (D-13). The quick check compares every file's size and the SHA-256 of its
first and last 4 MiB; the time it passes is T5. It does not see damage in the middle of a large
file. The full check compares the SHA-256 of every file; the time it passes is
``full_check_done_at``, and a run is ``ok`` only after that one passes.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import sys  # noqa: F401 - used by the rendered client script
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MIB = 1024 * 1024
GIB = 1024 * MIB
EDGE_BYTES = 4 * MIB
CHUNK = MIB
CLIENT_ACTIONS = ("build_manifest", "quick_check", "full_check", "generate", "mutate", "extract_one")


@dataclass(frozen=True)
class DatasetSpec:
    """Shape of a dataset.

    Attributes:
        profile: ``large-file`` or ``small-file``.
        file_size_bytes: Size of every file.
        file_count: Number of files.
        files_per_dir: Files per directory (the small-file profile uses 1,000).
    """

    profile: str
    file_size_bytes: int = GIB
    file_count: int = 1
    files_per_dir: int = 1000

    @property
    def total_gib(self) -> float:
        """Total size in GiB."""
        return self.file_size_bytes * self.file_count / GIB


def large_file_spec(gib: int) -> DatasetSpec:
    """``gib`` files of 1 GiB each."""
    return DatasetSpec("large-file", GIB, gib, 1000)


def small_file_spec(gib: int) -> DatasetSpec:
    """128 KiB files, 8,192 per GiB, 1,000 per directory (10 GiB is 81,920 files)."""
    return DatasetSpec("small-file", 128 * 1024, gib * 8192, 1000)


def io_limit_mib_s(throughput_capacity_mbps: float) -> float:
    """Client read/write ceiling: 50% of the file system's throughput capacity (provisional)."""
    return throughput_capacity_mbps * 0.5


def pv_limit_arg(throughput_capacity_mbps: float) -> str:
    """The ``pv -L`` argument for that ceiling, for example ``64m``."""
    return f"{int(io_limit_mib_s(throughput_capacity_mbps))}m"


def _now_utc() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Generation
# ---------------------------------------------------------------------------


def generate(
    root: Path,
    spec: DatasetSpec,
    *,
    rng: random.Random | None = None,
    max_mib_per_s: float | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Write incompressible files under ``root``, optionally throttled to ``max_mib_per_s``."""
    import os

    started = time.monotonic()
    slept = 0.0
    written = 0
    root.mkdir(parents=True, exist_ok=True)
    for index in range(spec.file_count):
        directory = root / f"d{index // spec.files_per_dir:05d}"
        directory.mkdir(exist_ok=True)
        remaining = spec.file_size_bytes
        with open(directory / f"f{index:07d}.bin", "wb") as fh:
            while remaining:
                size = min(CHUNK, remaining)
                fh.write(rng.randbytes(size) if rng is not None else os.urandom(size))
                remaining -= size
                written += size
                if max_mib_per_s:
                    due = written / (max_mib_per_s * MIB) - (time.monotonic() - started) - slept
                    if due > 0:
                        sleep(due)
                        slept += due


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------


def _head_tail_digest(path: Path, size: int) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        h.update(fh.read(EDGE_BYTES))
        fh.seek(max(0, size - EDGE_BYTES))
        h.update(fh.read(EDGE_BYTES))
    return h.hexdigest()


def _full_digest(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while block := fh.read(CHUNK):
            h.update(block)
    return h.hexdigest()


def _walk(root: Path) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def build_manifest(root: Path) -> dict[str, Any]:
    """Size, full SHA-256 and head/tail SHA-256 of every file under ``root``."""
    files = []
    for rel in _walk(root):
        path = root / rel
        size = path.stat().st_size
        files.append(
            {"path": rel, "size": size, "sha256": _full_digest(path), "head_tail_sha256": _head_tail_digest(path, size)}
        )
    return {"schema": 1, "files": files}


def manifest_sha256(manifest: dict[str, Any]) -> str:
    """Canonical digest of a manifest; independent of file order and whitespace."""
    files = sorted(manifest["files"], key=lambda f: f["path"])
    blob = json.dumps({"schema": manifest.get("schema", 1), "files": files}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def assert_manifest_matches(manifest: dict[str, Any], expected_sha256: str) -> None:
    """Check a manifest that was copied to another host against the digest recorded at creation."""
    if manifest_sha256(manifest) != expected_sha256:
        raise ValueError("the manifest on this host does not match the digest recorded at creation")


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


@dataclass
class CheckResult:
    """Outcome of a check.

    Attributes:
        action: ``quick_check`` or ``full_check``.
        ok: True only when nothing is missing, changed or extra.
        mismatches: Paths that are missing or differ.
        extra: Paths on disk that the manifest does not list.
        done_at: UTC time the check finished (T5 for the quick check).
        seconds: Duration of the check.
    """

    action: str
    ok: bool
    mismatches: list[str] = field(default_factory=list)
    extra: list[str] = field(default_factory=list)
    done_at: str = ""
    seconds: float = 0.0


def _check(action: str, root: Path, manifest: dict[str, Any]) -> CheckResult:
    started = time.monotonic()
    wanted = {f["path"]: f for f in manifest["files"]}
    mismatches: list[str] = []
    for rel, entry in wanted.items():
        path = root / rel
        if not path.is_file() or path.stat().st_size != entry["size"]:
            mismatches.append(rel)
        elif action == "quick_check" and _head_tail_digest(path, entry["size"]) != entry["head_tail_sha256"]:
            mismatches.append(rel)
        elif action == "full_check" and _full_digest(path) != entry["sha256"]:
            mismatches.append(rel)
    extra = [rel for rel in _walk(root) if rel not in wanted]
    return CheckResult(action, not mismatches and not extra, mismatches, extra, _now_utc(), time.monotonic() - started)


def quick_check(root: Path, manifest: dict[str, Any]) -> CheckResult:
    """Sizes plus head/tail digests. Its completion time is T5."""
    return _check("quick_check", root, manifest)


def full_check(root: Path, manifest: dict[str, Any]) -> CheckResult:
    """Every file's SHA-256. Its completion time is ``full_check_done_at``."""
    return _check("full_check", root, manifest)


def mutate(root: Path, manifest: dict[str, Any], *, fraction: float = 0.1, rng: random.Random) -> dict[str, list[str]]:
    """M1 step 3: overwrite ``fraction`` of the files and delete another ``fraction``."""
    paths = [f["path"] for f in manifest["files"]]
    k = max(1, round(len(paths) * fraction))
    chosen = rng.sample(paths, min(len(paths), 2 * k))
    overwritten, deleted = chosen[:k], chosen[k:]
    for rel in overwritten:
        path = root / rel
        size = path.stat().st_size
        with open(path, "wb") as fh:  # in chunks: one randbytes() call of 1 GiB overflows
            remaining = size
            while remaining:
                n = min(CHUNK, remaining)
                fh.write(rng.randbytes(n))
                remaining -= n
    for rel in deleted:
        (root / rel).unlink()
    return {"overwritten": overwritten, "deleted": deleted}


# ---------------------------------------------------------------------------
# Client side
# ---------------------------------------------------------------------------


def _client_main(action: str, root: str, manifest_path: str, params: dict[str, Any] | None = None) -> int:
    params = params or {}
    root_path = Path(root)
    if action == "generate":
        spec = DatasetSpec(
            params["profile"], int(params["file_size_bytes"]), int(params["file_count"]), int(params.get("files_per_dir", 1000))
        )
        generate(root_path, spec, max_mib_per_s=params.get("max_mib_per_s"))
        action = "build_manifest"
    if action == "build_manifest":
        started = time.monotonic()
        manifest = build_manifest(root_path)
        Path(manifest_path).write_text(json.dumps(manifest))
        print(json.dumps({"action": action, "ok": True, "files": len(manifest["files"]), "manifest_sha256": manifest_sha256(manifest),
                          "done_at": _now_utc(), "seconds": round(time.monotonic() - started, 3)}))  # fmt: skip
        return 0
    if action == "extract_one":
        manifest = json.loads(Path(manifest_path).read_text())
        one = [f for f in manifest["files"] if f["path"] == params["path"]]
        if len(one) != 1:
            print(json.dumps({"action": action, "ok": False, "found": len(one)}))
            return 1
        Path(params["out"]).write_text(json.dumps({**manifest, "files": one}))
        print(json.dumps({"action": action, "ok": True, "sha256": one[0]["sha256"]}))
        return 0
    manifest = json.loads(Path(manifest_path).read_text())
    if action == "mutate":
        changed = mutate(root_path, manifest, rng=random.Random(int(params.get("seed", 0))))
        os.sync()
        print(json.dumps({"action": action, "ok": True, "overwritten": len(changed["overwritten"]), "deleted": len(changed["deleted"]), "done_at": _now_utc()}))
        return 0
    result = quick_check(root_path, manifest) if action == "quick_check" else full_check(root_path, manifest)
    print(
        json.dumps(
            {
                "action": action,
                "ok": result.ok,
                "mismatches": len(result.mismatches),
                "extra": len(result.extra),
                "done_at": result.done_at,
                "seconds": round(result.seconds, 3),
            }
        )
    )
    return 0 if result.ok else 1
def render_client_tool() -> str:
    """The same source as a stand-alone tool: ``python3.11 tool.py <action> <root> <manifest> [json-params]``.

    It is copied to the client once (through SSM Run Command, with no credentials in it) and then
    called with short commands, so the dry-run plan does not repeat the source at every step.
    """
    source = Path(__file__).read_text(encoding="utf-8")
    return (
        f"{source}\nif __name__ == '__main__':\n"
        "    sys.exit(_client_main(sys.argv[1], sys.argv[2], sys.argv[3], json.loads(sys.argv[4]) if len(sys.argv) > 4 else None))\n"
    )
def render_client_script(action: str, *, root: str, manifest_path: str) -> str:
    """Return a self-contained Python program for SSM Run Command (no credentials, no imports of this repo).

    Arguments are embedded with ``repr`` so a hostile path stays a string literal.
    """
    if action not in CLIENT_ACTIONS:
        raise ValueError(f"unknown client action {action!r}")
    source = Path(__file__).read_text(encoding="utf-8")
    return f"{source}\nsys.exit(_client_main({action!r}, {root!r}, {manifest_path!r}))\n"
