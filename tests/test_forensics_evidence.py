"""Evidence_Manifest and Integrity_Log (Requirement 13.3 to 13.5, 13.11; P1, P2, P13)."""
from __future__ import annotations

import copy
import json
import os
import random
import re
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from benchmarks.forensics import evidence as ev

SETTINGS = settings(suppress_health_check=[HealthCheck.function_scoped_fixture], deadline=None, max_examples=40)
NAMES = st.text(alphabet=st.characters(whitelist_categories=("Ll", "Nd"), max_codepoint=0x7F), min_size=1, max_size=8)
TREES = st.dictionaries(NAMES, st.binary(max_size=64), min_size=1, max_size=6)


def _make(root: Path, files: dict[str, bytes]) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (root / name).write_bytes(data)


def _manifest(root: Path) -> dict:
    return ev.build_manifest(root, clock_source="chrony test, offset_ms=0.0", source={"kind": "flexclone", "ref": "<volume>"}, created_at=datetime(2026, 11, 20, 2, 10, 11, tzinfo=UTC))


# --- P1 ------------------------------------------------------------------------------------------


@given(files=TREES, data=st.data())
@SETTINGS
def test_p1_any_one_byte_change_deletion_or_addition_fails_and_an_unchanged_tree_passes(tmp_path_factory, files, data) -> None:
    root = tmp_path_factory.mktemp("p1") / "tree"
    _make(root, files)
    manifest = _manifest(root)
    assert ev.verify_manifest(manifest, root).ok  # the control: the same tree verifies

    victim = data.draw(st.sampled_from(sorted(files)))
    original = (root / victim).read_bytes()
    if original:
        pos = data.draw(st.integers(0, len(original) - 1))
        mutated = bytearray(original)
        mutated[pos] ^= 0x01
        (root / victim).write_bytes(bytes(mutated))
    else:
        (root / victim).write_bytes(b"x")
    changed = ev.verify_manifest(manifest, root)
    assert not changed.ok and changed.modified == [victim]
    (root / victim).write_bytes(original)
    assert ev.verify_manifest(manifest, root).ok

    (root / victim).unlink()
    gone = ev.verify_manifest(manifest, root)
    assert not gone.ok and gone.missing == [victim]
    (root / victim).write_bytes(original)

    (root / "added_file").write_bytes(b"")
    more = ev.verify_manifest(manifest, root)
    assert not more.ok and more.extra == ["added_file"]


@given(files=TREES, seed=st.integers(0, 10_000))
@SETTINGS
def test_p1_root_digest_ignores_file_order_and_key_order(tmp_path_factory, files, seed) -> None:
    root = tmp_path_factory.mktemp("p1b") / "tree"
    _make(root, files)
    manifest = _manifest(root)
    shuffled = copy.deepcopy(manifest)
    random.Random(seed).shuffle(shuffled["files"])
    shuffled = {k: shuffled[k] for k in reversed(list(shuffled))}
    shuffled["files"] = [{k: e[k] for k in reversed(list(e))} for e in shuffled["files"]]
    assert ev.compute_root_sha256(shuffled) == manifest["root_sha256"]
    assert ev.verify_manifest(shuffled, root).ok


def test_the_manifest_itself_cannot_be_edited_without_notice(tmp_path: Path) -> None:
    root = tmp_path / "tree"
    _make(root, {"a": b"1", "b": b"2"})
    manifest = _manifest(root)
    forged = copy.deepcopy(manifest)
    forged["files"][0]["sha256"] = "0" * 64
    verdict = ev.verify_manifest(forged, root)
    assert not verdict.ok and not verdict.root_ok
    reroot = copy.deepcopy(forged)
    reroot["root_sha256"] = ev.compute_root_sha256(reroot)
    assert not ev.verify_manifest(reroot, root).ok  # a recomputed root still disagrees with the tree


def test_the_manifest_has_the_documented_fields(tmp_path: Path) -> None:
    root = tmp_path / "tree"
    _make(root, {"f": b"abc"})
    manifest = _manifest(root)
    assert set(manifest) == {"schema_version", "created_at", "clock_source", "source", "files", "root_sha256"}
    assert manifest["created_at"] == "2026-11-20T02:10:11Z"
    assert manifest["files"] == [{"path": "f", "kind": "file", "size": 3, "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}]


# --- P2 ------------------------------------------------------------------------------------------


def _log(tmp_path: Path, count: int = 6) -> tuple[Path, list[dict]]:
    path = tmp_path / "integrity.jsonl"
    start = datetime(2026, 11, 20, 2, 10, 40, 120000, tzinfo=UTC)
    entries = [
        ev.append_entry(path, actor_ref="<actor>", role="investigator", action=ev.ACTIONS[i % 4], target="<manifest>", target_sha256=f"{i:064x}", at=start + timedelta(seconds=i))
        for i in range(count)
    ]
    return path, entries


def test_the_log_chains_from_null_and_verifies(tmp_path: Path) -> None:
    path, entries = _log(tmp_path)
    assert entries[0]["prev_sha256"] is None and entries[0]["seq"] == 1
    assert all(entries[i]["prev_sha256"] == entries[i - 1]["entry_sha256"] for i in range(1, len(entries)))
    assert entries[0]["at"] == "2026-11-20T02:10:40.120Z"
    assert ev.verify_log(path).ok


@given(count=st.integers(3, 8), victim_offset=st.integers(0, 6), how=st.sampled_from(["rewrite", "delete", "swap", "insert-copy"]))
@SETTINGS
def test_p2_changing_a_non_final_line_breaks_the_chain(tmp_path_factory, count, victim_offset, how) -> None:
    path, entries = _log(tmp_path_factory.mktemp("p2"), count)
    victim = victim_offset % (count - 1)  # a line before the last one
    lines = [dict(e) for e in entries]
    if how == "rewrite":
        lines[victim]["actor_ref"] = "<someone-else>"
    elif how == "delete":
        del lines[victim]
    elif how == "swap":
        lines[victim], lines[victim + 1] = lines[victim + 1], lines[victim]
    else:
        lines.insert(victim + 1, dict(lines[victim]))
    assert not ev.verify_log(lines).ok
    # A rewrite that also recomputes that line's own digest is still caught by the next line's prev_sha256.
    if how == "rewrite":
        lines[victim]["entry_sha256"] = ev.entry_digest(lines[victim])
        assert not ev.verify_log(lines).ok
    assert ev.verify_log(path).ok  # the untouched log still verifies (control)


def test_removing_or_rewriting_the_last_line_needs_the_pinned_digest(tmp_path: Path) -> None:
    path, entries = _log(tmp_path)
    pinned = entries[-1]["entry_sha256"]
    assert ev.verify_log(path, expected_last_sha256=pinned).ok
    cut = entries[:-1]
    assert ev.verify_log(cut).ok  # the chain alone cannot see a cut at the end (documented limit)
    assert not ev.verify_log(cut, expected_last_sha256=pinned).ok
    forged = [*entries[:-1], {**entries[-1], "role": "x"}]
    forged[-1]["entry_sha256"] = ev.entry_digest(forged[-1])
    assert ev.verify_log(forged).ok
    assert not ev.verify_log(forged, expected_last_sha256=pinned).ok


def test_the_log_refuses_malformed_appends(tmp_path: Path) -> None:
    path = tmp_path / "log.jsonl"
    good = {"actor_ref": "<actor>", "role": "investigator", "action": "verify", "target": "<manifest>", "target_sha256": "a" * 64}
    for override in ({"actor_ref": ""}, {"role": ""}, {"action": "delete"}, {"target_sha256": "xyz"}, {"target_sha256": "A" * 64}):
        with pytest.raises(ev.EvidenceError):
            ev.append_entry(path, **{**good, **override})
    assert not path.exists()


# --- P13: adversarial names and file types ------------------------------------------------------


def _adversarial(root: Path, outside: Path) -> dict[str, bytes]:
    """Build the trees of Requirement 13.11 and return ``{name: content}`` of the regular files."""
    root.mkdir(parents=True)
    outside.mkdir(parents=True)
    (outside / "secret.txt").write_bytes(b"outside the mount")
    regular = {
        "line\nbreak": b"newline in the name",
        "-rf": b"starts with a dash",
        "back\\slash": b"backslash",
        "carriage\rreturn": b"cr",
        "zero": b"",
        "plain": b"plain",
    }
    for name, data in regular.items():
        (root / name).write_bytes(data)
    try:  # APFS refuses a name that is not valid UTF-8 (EILSEQ); Linux file systems, where NFS exports live, accept it
        with open(os.path.join(os.fsencode(root), b"bad\xff\xfename"), "wb") as fh:
            fh.write(b"not utf-8")
    except OSError:
        pass
    (root / "sparse").write_bytes(b"")
    with open(root / "sparse", "r+b") as fh:
        fh.truncate(8 * 1024 * 1024)  # 8 MiB hole
    os.symlink(outside / "secret.txt", root / "link-to-outside")
    os.symlink(outside, root / "dirlink-to-outside")
    os.symlink("plain", root / "relative-link")
    os.mkfifo(root / "fifo")
    os.link(root / "plain", root / "hardlink-of-plain")
    (root / "sub").mkdir()
    (root / "sub" / "inner").write_bytes(b"inner")
    return regular


def test_p13_the_tree_is_listed_without_following_links_or_opening_fifos(tmp_path: Path) -> None:
    root, outside = tmp_path / "tree", tmp_path / "outside"
    regular = _adversarial(root, outside)
    manifest = _manifest(root)  # must finish: a FIFO that was opened for reading would block here
    by_path = {ev.entry_path_bytes(e): e for e in manifest["files"]}
    assert by_path[b"link-to-outside"]["kind"] == "symlink"
    assert by_path[b"link-to-outside"]["link_target"] == str(outside / "secret.txt")
    assert by_path[b"dirlink-to-outside"]["kind"] == "symlink"
    assert not any(p.startswith(b"dirlink-to-outside/") for p in by_path)  # the linked directory was not entered
    assert by_path[b"relative-link"]["kind"] == "symlink"
    assert by_path[b"fifo"] == {"path": "fifo", "kind": "other", "size": 0, "sha256": None}
    assert by_path[b"sub/inner"]["kind"] == "file"
    assert by_path[b"hardlink-of-plain"]["sha256"] == by_path[b"plain"]["sha256"]
    assert by_path[b"zero"]["size"] == 0 and by_path[b"zero"]["sha256"] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert by_path[b"sparse"]["size"] == 8 * 1024 * 1024
    bad = by_path.get(b"bad\xff\xfename")
    if bad is not None:  # only where the local file system can hold such a name
        assert "path" not in bad and bad["path_b64"]  # carried as base64, not guessed
        assert ev.entry_path_bytes(bad) == b"bad\xff\xfename"
    assert ev.verify_manifest(manifest, root).ok
    for name in regular:
        assert os.fsencode(name) in by_path


def test_p13_a_root_that_is_a_link_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    os.symlink(real, tmp_path / "root-link")
    with pytest.raises(ev.EvidenceError):
        ev.scan_tree(tmp_path / "root-link")


def test_p13_retargeting_a_link_or_swapping_a_file_for_a_link_fails_verification(tmp_path: Path) -> None:
    root, outside = tmp_path / "tree", tmp_path / "outside"
    _adversarial(root, outside)
    manifest = _manifest(root)
    (root / "relative-link").unlink()
    os.symlink("zero", root / "relative-link")
    assert ev.verify_manifest(manifest, root).modified == ["relative-link"]
    (root / "relative-link").unlink()
    os.symlink("plain", root / "relative-link")
    (root / "plain").unlink()
    os.symlink(outside / "secret.txt", root / "plain")
    verdict = ev.verify_manifest(manifest, root)
    assert not verdict.ok and "plain" in verdict.modified


def test_p13_sha256sum_text_is_checkable_by_the_gnu_rules_and_by_the_local_tool(tmp_path: Path) -> None:
    root, outside = tmp_path / "tree", tmp_path / "outside"
    _adversarial(root, outside)
    manifest = _manifest(root)
    text = ev.render_sha256sum(manifest)
    # (1) The GNU rules, applied by the reference reader: every listed regular file hashes to its recorded digest.
    pairs = ev.parse_sha256sum(text)
    assert len(pairs) == sum(1 for e in manifest["files"] if e["kind"] == "file")
    import hashlib

    for digest, name in pairs:
        target = os.path.join(os.fsencode(root), name.removeprefix(b"./") if name.startswith(b"./-") else name)
        assert hashlib.sha256(Path(os.fsdecode(target)).read_bytes()).hexdigest() == digest
    assert any(b"\\" in line[:1] for line in text.split(b"\n") if line)  # at least one escaped line exists
    assert b"./-rf" in text  # a name that starts with a dash is written so that no tool reads it as an option
    # (2) The local tool on the lines it can read. This Mac's sha256sum (Darwin 1.0) does not understand the escape
    #     and exits 0 on a line it cannot read, so the count of OK lines is what is asserted, never the exit code.
    plain_lines = b"".join(line + b"\n" for line in text.split(b"\n") if line and not line.startswith(b"\\") and b"\xff" not in line)
    check = tmp_path / "plain.sums"
    check.write_bytes(plain_lines)
    run = subprocess.run(["sha256sum", "-c", str(check)], cwd=root, capture_output=True, text=True, check=False)  # noqa: S603, S607
    ok_lines = [line for line in run.stdout.splitlines() if line.endswith(": OK")]
    assert len(ok_lines) == len(plain_lines.splitlines()) >= 4
    assert "FAILED" not in run.stdout


def test_the_escape_round_trip_for_awkward_names() -> None:
    manifest = {
        "files": [
            {"path": "a\\b", "kind": "file", "size": 1, "sha256": "a" * 64},
            {"path": "c\nd", "kind": "file", "size": 1, "sha256": "b" * 64},
            {"path": "e\rf", "kind": "file", "size": 1, "sha256": "c" * 64},
            {"path": "\\n literal", "kind": "file", "size": 1, "sha256": "d" * 64},
        ]
    }
    text = ev.render_sha256sum(manifest)
    assert sorted(ev.parse_sha256sum(text), key=lambda p: p[1]) == sorted(
        [("a" * 64, b"a\\b"), ("b" * 64, b"c\nd"), ("c" * 64, b"e\rf"), ("d" * 64, b"\\n literal")], key=lambda p: p[1]
    )
    assert all(line.startswith(b"\\") for line in text.splitlines())


def test_display_names_carry_no_control_characters() -> None:
    shown = ev.display_name(b"a\nb\x1b[31m\xffc\x7f")
    assert "\n" not in shown and "\x1b" not in shown and "\x7f" not in shown
    assert re.search(r"\\x0a", shown) and re.search(r"\\x1b", shown)
    assert ev.display_name("plain-name") == "plain-name"


def test_hostile_json_in_the_log_is_data_not_structure(tmp_path: Path) -> None:
    path = tmp_path / "log.jsonl"
    nasty = '<actor>"}\n{"seq": 99'
    ev.append_entry(path, actor_ref=nasty, role="investigator", action="access", target="<manifest>", target_sha256="e" * 64)
    ev.append_entry(path, actor_ref="<actor>", role="investigator", action="verify", target="<manifest>", target_sha256="e" * 64)
    assert len(path.read_bytes().splitlines()) == 2  # the line break in the value was escaped by JSON
    assert ev.verify_log(path).ok
    assert json.loads(path.read_bytes().splitlines()[0])["actor_ref"] == nasty


def test_a_name_that_is_not_utf8_is_carried_as_base64_and_sorts_by_bytes() -> None:
    """Independent of the local file system (APFS cannot create such a file): the field rule itself."""
    fields = ev._path_fields(b"bad\xff\xfename")  # noqa: SLF001 - the rule under test
    assert list(fields) == ["path_b64"]
    assert ev.entry_path_bytes(fields) == b"bad\xff\xfename"
    manifest = {"files": [fields | {"kind": "file", "size": 1, "sha256": "f" * 64}, {"path": "a", "kind": "file", "size": 1, "sha256": "e" * 64}]}
    names = [ev.entry_path_bytes(e) for e in ev._sorted_files(manifest["files"])]  # noqa: SLF001
    assert names == [b"a", b"bad\xff\xfename"]
    text = ev.render_sha256sum(manifest)
    assert b"bad\xff\xfename" in text and text.count(b"\n") == 2
