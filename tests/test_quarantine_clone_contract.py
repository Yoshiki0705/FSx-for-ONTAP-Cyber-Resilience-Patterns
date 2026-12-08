"""Contract test: the state machine's clone task and the quarantine Lambda must agree.

``CreateForensicSnapshot`` calls the FSx API (``aws-sdk:fsx:createSnapshot``), which returns an
FSx snapshot ID (``fsvolsnap-...``), not an ONTAP snapshot UUID. The ``CreateFlexClone`` task must
send the Lambda a key it reads, and the REST body must carry a parent snapshot the ONTAP API accepts.

The Lambda runs against the fakes of ``tests/quarantine_helpers.py``, so the identifiers are the FSx IDs
the state machine really sends and the REST body is checked as ONTAP would check it.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.quarantine_helpers import MGMT, SVM_FSX, SVM_UUID, VOL_FSX, VOL_UUID

TEMPLATE = Path(__file__).resolve().parent.parent / "templates" / "event-driven.yaml"

# Shape of the FSx CreateSnapshot response while the snapshot is still CREATING.
FSX_CREATE_SNAPSHOT_OUTPUT = {
    "Snapshot": {
        "Name": "forensic-2026-06-25T10:30:00Z",
        "SnapshotId": "fsvolsnap-0123456789abcdef0",
        "Lifecycle": "CREATING",
    }
}


class _CfnLoader(yaml.SafeLoader):
    """YAML loader that keeps CloudFormation intrinsic tags as plain dicts."""


def _intrinsic(loader: yaml.Loader, tag_suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return {tag_suffix: loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode):
        return {tag_suffix: loader.construct_sequence(node)}
    return {tag_suffix: loader.construct_mapping(node)}


_CfnLoader.add_multi_constructor("!", _intrinsic)


@pytest.fixture(scope="module")
def clone_state() -> dict[str, Any]:
    """Return the ``CreateFlexClone`` state of the quarantine state machine."""
    template = yaml.load(TEMPLATE.read_text(), Loader=_CfnLoader)  # noqa: S506 - SafeLoader subclass
    asl = json.loads(template["Resources"]["QuarantineStateMachine"]["Properties"]["DefinitionString"]["Sub"])
    return asl["States"]["CreateFlexClone"]


def _resolve_parameters(state: dict[str, Any], data: dict[str, Any]) -> dict[str, Any]:
    """Resolve the state's ``Parameters`` (``key.$`` -> ``$.a.b``) against ``data``."""
    event: dict[str, Any] = {}
    for key, value in state["Parameters"].items():
        if not key.endswith(".$"):
            event[key] = value
            continue
        assert re.fullmatch(r"\$(\.\w+)+", value), f"unsupported path {value}"
        node: Any = data
        for part in value[2:].split("."):
            node = node[part]
        event[key[:-2]] = node
    return event


def _clone_request(env: Any) -> Any:
    """Return the REST request that created the clone."""
    return next(r for r in env.ontap.requests if r.method == "POST" and r.path == "/storage/volumes")


def test_clone_task_output_selects_parent_snapshot(quarantine_env: Any, clone_state: dict[str, Any]) -> None:
    """The Lambda must receive the snapshot created by the first state as the clone's parent."""
    name = FSX_CREATE_SNAPSHOT_OUTPUT["Snapshot"]["Name"]
    quarantine_env.ontap.add_snapshot(VOL_UUID, name)
    data = {"detail": {"volumeId": VOL_FSX, "svmId": SVM_FSX}, "snapshot": FSX_CREATE_SNAPSHOT_OUTPUT}

    result = quarantine_env.invoke(_resolve_parameters(clone_state, data))

    assert result["status"] == "clone_created"
    body = _clone_request(quarantine_env).body
    assert body["clone"]["parent_snapshot"] == {"name": "forensic-2026-06-25T10:30:00Z"}
    assert body["clone"]["parent_volume"] == {"uuid": VOL_UUID}
    assert body["svm"] == {"uuid": SVM_UUID}
    assert {r.host for r in quarantine_env.ontap.requests} == {MGMT}


def test_clone_task_does_not_send_fsx_snapshot_id_as_uuid(quarantine_env: Any, clone_state: dict[str, Any]) -> None:
    """An FSx snapshot ID (``fsvolsnap-...``) must never reach ONTAP as a parent snapshot UUID."""
    quarantine_env.ontap.add_snapshot(VOL_UUID, FSX_CREATE_SNAPSHOT_OUTPUT["Snapshot"]["Name"])
    data = {"detail": {"volumeId": VOL_FSX, "svmId": SVM_FSX}, "snapshot": FSX_CREATE_SNAPSHOT_OUTPUT}

    quarantine_env.invoke(_resolve_parameters(clone_state, data))

    parent = _clone_request(quarantine_env).body["clone"]["parent_snapshot"]
    assert not str(parent.get("uuid") or "").startswith("fsvolsnap-")
    assert "fsvolsnap-" not in json.dumps(quarantine_env.ontap.requests[-1].body)


def test_lambda_passes_uuid_through_when_no_name(quarantine_env: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """A caller that sends only a snapshot UUID keeps working."""
    monkeypatch.setenv("FSX_MANAGEMENT_ENDPOINT", MGMT)
    snapshot_uuid = "9d0c7a1e-0b6f-4f0e-8a55-2f3a4b5c6d7e"

    quarantine_env.invoke(
        {
            "action": "create_forensic_clone",
            "volumeUuid": VOL_UUID,
            "svmUuid": SVM_UUID,
            "snapshotUuid": snapshot_uuid,
        }
    )

    assert _clone_request(quarantine_env).body["clone"]["parent_snapshot"] == {"uuid": snapshot_uuid}
