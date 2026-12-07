"""Contract test: the state machine's clone task and the quarantine Lambda must agree.

``CreateForensicSnapshot`` calls the FSx API (``aws-sdk:fsx:createSnapshot``), which returns an
FSx snapshot ID (``fsvolsnap-...``), not an ONTAP snapshot UUID. The ``CreateFlexClone`` task must
send the Lambda a key it reads, and the REST body must carry a parent snapshot the ONTAP API accepts.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
import yaml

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


@patch("quarantine_action._get_client")
def test_clone_task_output_selects_parent_snapshot(mock_get_client: MagicMock, clone_state: dict[str, Any]) -> None:
    """The Lambda must receive the snapshot created by the first state as the clone's parent."""
    mock_client = MagicMock()
    mock_client.create_clone.return_value = {"uuid": "clone-uuid"}
    mock_get_client.return_value = mock_client
    data = {"detail": {"volumeId": "vol-1", "svmId": "svm-1"}, "snapshot": FSX_CREATE_SNAPSHOT_OUTPUT}

    from quarantine_action import handler

    handler(_resolve_parameters(clone_state, data), None)

    kwargs = mock_client.create_clone.call_args.kwargs
    assert kwargs.get("snapshot_name") == "forensic-2026-06-25T10:30:00Z"


@patch("quarantine_action._get_client")
def test_clone_task_does_not_send_fsx_snapshot_id_as_uuid(
    mock_get_client: MagicMock, clone_state: dict[str, Any]
) -> None:
    """An FSx snapshot ID (``fsvolsnap-...``) must never reach ONTAP as a parent snapshot UUID."""
    mock_client = MagicMock()
    mock_client.create_clone.return_value = {}
    mock_get_client.return_value = mock_client
    data = {"detail": {"volumeId": "vol-1", "svmId": "svm-1"}, "snapshot": FSX_CREATE_SNAPSHOT_OUTPUT}

    from quarantine_action import handler

    handler(_resolve_parameters(clone_state, data), None)

    kwargs = mock_client.create_clone.call_args.kwargs
    assert not str(kwargs.get("snapshot_uuid") or "").startswith("fsvolsnap-")


def test_lambda_passes_uuid_through_when_no_name() -> None:
    """A caller that sends only a snapshot UUID keeps working."""
    with patch("quarantine_action._get_client") as mock_get_client:
        mock_client = MagicMock()
        mock_client.create_clone.return_value = {}
        mock_get_client.return_value = mock_client
        from quarantine_action import handler

        handler({"action": "create_forensic_clone", "volumeId": "v", "snapshotUuid": "u"}, None)
        assert mock_client.create_clone.call_args.kwargs["snapshot_uuid"] == "u"
        assert mock_client.create_clone.call_args.kwargs["snapshot_name"] is None
