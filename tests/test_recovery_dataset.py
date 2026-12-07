"""Dataset generation, manifests and checks (Requirement 5.16, 6.7, 11.3, 11.4, 14.13; design D-13)."""

from __future__ import annotations

import ast
import json
import random
import subprocess
import sys
from pathlib import Path

import pytest

from benchmarks.recovery import dataset as d

MIB = 1024 * 1024


def _gen(tmp_path: Path, profile="large-file", seed=1, **kw) -> tuple[Path, dict]:
    root = tmp_path / "vol"
    spec = d.DatasetSpec(profile=profile, **kw)
    d.generate(root, spec, rng=random.Random(seed), sleep=lambda s: None)
    return root, d.build_manifest(root)


SMALL = {"file_size_bytes": 64 * 1024, "file_count": 12, "files_per_dir": 5}
LARGE = {"file_size_bytes": 9 * MIB, "file_count": 3, "files_per_dir": 100}


def test_specs_match_the_design() -> None:
    big = d.large_file_spec(10)
    assert (big.file_size_bytes, big.file_count) == (1024 * MIB, 10)
    small = d.small_file_spec(10)
    assert small.file_size_bytes == 128 * 1024
    assert small.file_count == 81920 and small.files_per_dir == 1000
    assert d.large_file_spec(50).total_gib == 50


def test_generate_makes_incompressible_files_in_directories(tmp_path) -> None:
    root, manifest = _gen(tmp_path, "small-file", **SMALL)
    assert len(manifest["files"]) == 12
    assert len({Path(f["path"]).parent for f in manifest["files"]}) == 3  # 5 + 5 + 2
    sample = (root / manifest["files"][0]["path"]).read_bytes()
    import zlib

    assert len(zlib.compress(sample)) > 0.95 * len(sample)


def test_generation_is_throttled_to_the_requested_rate(tmp_path) -> None:
    slept: list[float] = []
    root = tmp_path / "vol"
    spec = d.DatasetSpec(profile="large-file", **LARGE)
    d.generate(root, spec, rng=random.Random(1), max_mib_per_s=9.0, sleep=slept.append)
    assert sum(slept) >= 27 / 9.0 - 0.5  # 27 MiB at 9 MiB/s


def test_io_limit_is_half_of_the_throughput_capacity() -> None:
    assert d.io_limit_mib_s(128) == 64
    assert d.pv_limit_arg(128) == "64m"


def test_manifest_hash_is_canonical(tmp_path) -> None:
    _, m1 = _gen(tmp_path / "a", **LARGE)
    _, m2 = _gen(tmp_path / "b", **LARGE)
    assert d.manifest_sha256(m1) == d.manifest_sha256(m2)
    m2["files"].reverse()
    assert d.manifest_sha256(m1) == d.manifest_sha256(m2)


def test_quick_and_full_checks_pass_on_untouched_data(tmp_path) -> None:
    root, manifest = _gen(tmp_path, **LARGE)
    assert d.quick_check(root, manifest).ok
    assert d.full_check(root, manifest).ok


def test_both_checks_catch_a_missing_file(tmp_path) -> None:
    root, manifest = _gen(tmp_path, "small-file", **SMALL)
    (root / manifest["files"][0]["path"]).unlink()
    assert not d.quick_check(root, manifest).ok
    assert not d.full_check(root, manifest).ok


def test_both_checks_catch_a_resized_file(tmp_path) -> None:
    root, manifest = _gen(tmp_path, **LARGE)
    p = root / manifest["files"][1]["path"]
    p.write_bytes(p.read_bytes()[:-5])
    assert not d.quick_check(root, manifest).ok


def test_quick_check_misses_a_middle_corruption_but_the_full_check_does_not(tmp_path) -> None:
    root, manifest = _gen(tmp_path, **LARGE)  # 9 MiB files: head 4 MiB, middle 1 MiB, tail 4 MiB
    p = root / manifest["files"][0]["path"]
    data = bytearray(p.read_bytes())
    data[4 * MIB + 10] ^= 0xFF
    p.write_bytes(bytes(data))
    assert d.quick_check(root, manifest).ok  # the documented gap of the quick check (D-13)
    result = d.full_check(root, manifest)
    assert not result.ok and manifest["files"][0]["path"] in result.mismatches


def test_quick_check_catches_head_and_tail_corruption(tmp_path) -> None:
    root, manifest = _gen(tmp_path, **LARGE)
    for idx, pos in ((0, 3), (1, -3)):
        p = root / manifest["files"][idx]["path"]
        data = bytearray(p.read_bytes())
        data[pos] ^= 0x01
        p.write_bytes(bytes(data))
    result = d.quick_check(root, manifest)
    assert not result.ok and len(result.mismatches) == 2


def test_extra_files_are_reported(tmp_path) -> None:
    root, manifest = _gen(tmp_path, "small-file", **SMALL)
    (root / "stray.bin").write_bytes(b"x")
    r = d.full_check(root, manifest)
    assert not r.ok and "stray.bin" in r.extra


def test_mutation_then_check_detects_the_change(tmp_path) -> None:
    root, manifest = _gen(tmp_path, "small-file", seed=2, **SMALL)
    assert d.full_check(root, manifest).ok
    changed = d.mutate(root, manifest, fraction=0.25, rng=random.Random(5))
    assert changed["overwritten"] and changed["deleted"]
    assert not d.full_check(root, manifest).ok


def test_restoring_the_snapshot_state_makes_the_check_pass_again(tmp_path) -> None:
    root, manifest = _gen(tmp_path, "small-file", **SMALL)
    import shutil

    snap = tmp_path / "snap"
    shutil.copytree(root, snap)
    d.mutate(root, manifest, fraction=0.25, rng=random.Random(5))
    assert not d.full_check(root, manifest).ok
    shutil.rmtree(root)
    shutil.copytree(snap, root)
    assert d.full_check(root, manifest).ok


def test_check_result_has_completion_time(tmp_path) -> None:
    root, manifest = _gen(tmp_path, **LARGE)
    r = d.quick_check(root, manifest)
    assert r.done_at.endswith("Z") and r.seconds >= 0


# --- the client-side script ------------------------------------------------------------------------------


def test_client_script_is_self_contained_python(tmp_path) -> None:
    script = d.render_client_script("full_check", root="/mnt/p5m", manifest_path="/var/lib/p5/manifest.json")
    ast.parse(script)
    forbidden = ("password", "secret", "fsxadmin", "Authorization")
    assert not any(w.lower() in script.lower() for w in forbidden)
    # No sibling imports: the script is shipped to the client as one file.
    tree = ast.parse(script)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert node.module in {"__future__", "collections.abc", "dataclasses", "datetime", "pathlib", "typing"}


def test_client_script_runs_and_reports_json(tmp_path) -> None:
    root, manifest = _gen(tmp_path, "small-file", **SMALL)
    mpath = tmp_path / "manifest.json"
    mpath.write_text(json.dumps(manifest))
    script = d.render_client_script("quick_check", root=str(root), manifest_path=str(mpath))
    out = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True).stdout  # noqa: S603
    report = json.loads(out.strip().splitlines()[-1])
    assert report["ok"] is True and report["action"] == "quick_check"


def test_client_script_reports_mismatch_with_nonzero_status(tmp_path) -> None:
    root, manifest = _gen(tmp_path, "small-file", **SMALL)
    mpath = tmp_path / "manifest.json"
    mpath.write_text(json.dumps(manifest))
    (root / manifest["files"][0]["path"]).unlink()
    script = d.render_client_script("full_check", root=str(root), manifest_path=str(mpath))
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False)  # noqa: S603
    assert proc.returncode == 1
    assert json.loads(proc.stdout.strip().splitlines()[-1])["ok"] is False


def test_client_script_manifest_build_action(tmp_path) -> None:
    root, manifest = _gen(tmp_path, "small-file", **SMALL)
    out = tmp_path / "m.json"
    script = d.render_client_script("build_manifest", root=str(root), manifest_path=str(out))
    subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True)  # noqa: S603
    assert d.manifest_sha256(json.loads(out.read_text())) == d.manifest_sha256(manifest)


def test_client_script_rejects_unknown_actions() -> None:
    with pytest.raises(ValueError):
        d.render_client_script("rm_rf", root="/x", manifest_path="/y")


def test_client_script_quotes_hostile_paths() -> None:
    script = d.render_client_script("quick_check", root="/mnt/x'; import os; os.system('id') #", manifest_path="/m.json")
    tree = ast.parse(script)
    assert not any(isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "system" for n in ast.walk(tree))


def test_manifest_transfer_check() -> None:
    manifest = {"files": [{"path": "a", "size": 1, "sha256": "0" * 64, "head_tail_sha256": "1" * 64}]}
    digest = d.manifest_sha256(manifest)
    d.assert_manifest_matches(manifest, digest)
    with pytest.raises(ValueError):
        d.assert_manifest_matches(manifest, "f" * 64)


# --- the client tool (task 5): generate, mutate and extract_one run from one copied file ------------------------------
def _tool(tmp_path, *args):
    path = tmp_path / "p5m_client.py"
    path.write_text(d.render_client_tool())
    proc = subprocess.run([sys.executable, str(path), *args], capture_output=True, text=True, check=False)  # noqa: S603
    return proc.returncode, json.loads(proc.stdout.strip().splitlines()[-1])


def test_client_tool_generates_a_dataset_and_its_manifest(tmp_path) -> None:
    params = json.dumps({"profile": "small-file", "file_size_bytes": 2048, "file_count": 12, "files_per_dir": 5})
    rc, out = _tool(tmp_path, "generate", str(tmp_path / "ds"), str(tmp_path / "m.json"), params)
    assert rc == 0 and out["files"] == 12 and out["ok"] is True
    rc, chk = _tool(tmp_path, "full_check", str(tmp_path / "ds"), str(tmp_path / "m.json"))
    assert rc == 0 and chk["ok"] is True


def test_client_tool_mutate_changes_the_dataset_so_that_the_check_fails(tmp_path) -> None:
    params = json.dumps({"profile": "small-file", "file_size_bytes": 2048, "file_count": 20, "files_per_dir": 10})
    _tool(tmp_path, "generate", str(tmp_path / "ds"), str(tmp_path / "m.json"), params)
    rc, out = _tool(tmp_path, "mutate", str(tmp_path / "ds"), str(tmp_path / "m.json"), json.dumps({"seed": 3}))
    assert rc == 0 and out["overwritten"] == 2 and out["deleted"] == 2
    rc, chk = _tool(tmp_path, "full_check", str(tmp_path / "ds"), str(tmp_path / "m.json"))
    assert rc == 1 and chk["ok"] is False and chk["mismatches"] == 4


def test_client_tool_extracts_a_one_file_manifest(tmp_path) -> None:
    params = json.dumps({"profile": "small-file", "file_size_bytes": 2048, "file_count": 6, "files_per_dir": 3})
    _tool(tmp_path, "generate", str(tmp_path / "ds"), str(tmp_path / "m.json"), params)
    manifest = json.loads((tmp_path / "m.json").read_text())
    first = manifest["files"][0]["path"]
    rc, out = _tool(tmp_path, "extract_one", str(tmp_path / "ds"), str(tmp_path / "m.json"), json.dumps({"path": first, "out": str(tmp_path / "one.json")}))
    assert rc == 0 and out["sha256"] == manifest["files"][0]["sha256"]
    assert [f["path"] for f in json.loads((tmp_path / "one.json").read_text())["files"]] == [first]


def test_mutate_overwrites_a_file_larger_than_one_random_call_can_return(tmp_path) -> None:
    # random.Random.randbytes(1 GiB) overflowed on the client (OverflowError); a stand-in limits one call to 4 MiB
    class Limited(random.Random):
        def randbytes(self, n: int) -> bytes:
            if n > 4 * 1024 * 1024:
                raise OverflowError("Python int too large to convert to C int")
            return super().randbytes(n)

    root = tmp_path / "ds"
    spec = d.DatasetSpec("large-file", 10 * 1024 * 1024, 1, 1000)
    d.generate(root, spec, rng=random.Random(1))
    manifest = d.build_manifest(root)
    changed = d.mutate(root, manifest, rng=Limited(2))
    assert len(changed["overwritten"]) == 1
    assert not d.full_check(root, manifest).ok, "the file really changed"
    assert (root / manifest["files"][0]["path"]).stat().st_size == 10 * 1024 * 1024
