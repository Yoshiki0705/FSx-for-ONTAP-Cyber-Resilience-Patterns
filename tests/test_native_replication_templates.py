"""Checks for templates/native-replication.yaml and templates/recovery-drill-clone.yaml.

The pinned cfn-lint has no schema for the FSx for ONTAP resource types that AWS added to
CloudFormation in November 2026 (ClusterPeer, StorageVirtualMachinePeer, SnapmirrorPolicy,
SnapmirrorRelationship) and none for Volume's CloneConfiguration, so the two templates silence
that one check per resource. These tests take over the part of the check that matters: every
property name must exist in the resource schema, and every required property must be present.
The sets below were read from the CloudFormation registry
(`aws cloudformation describe-type --type RESOURCE --type-name AWS::FSx::<Name>`, us-east-1,
2026-11-29). If the registry changes them, this test is the place to update.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parent.parent
REPLICATION = ROOT / "templates" / "native-replication.yaml"
DRILL = ROOT / "templates" / "recovery-drill-clone.yaml"


class _Loader(yaml.SafeLoader):
    """YAML loader that keeps CloudFormation short-form tags as one-key mappings."""


def _tag(loader: yaml.Loader, suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return {suffix: loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode):
        return {suffix: loader.construct_sequence(node, deep=True)}
    return {suffix: loader.construct_mapping(node, deep=True)}


_Loader.add_multi_constructor("!", _tag)


def _load(path: Path) -> dict[str, Any]:
    return yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader)  # noqa: S506


# type -> (writable properties, required properties)
_SCHEMA: dict[str, tuple[set[str], set[str]]] = {
    "AWS::FSx::ClusterPeer": (
        {"AllowedSvmIds", "AllowedSvmMode", "FileSystemId", "PassphraseSecretArn",
         "PeerAddresses", "PeerClusterName", "Tags"},
        {"FileSystemId", "PeerAddresses", "AllowedSvmMode"},
    ),
    "AWS::FSx::StorageVirtualMachinePeer": (
        {"Applications", "PeerClusterName", "PeerSvmAlias", "PeerSvmName",
         "StorageVirtualMachineId", "Tags"},
        {"StorageVirtualMachineId", "PeerSvmName", "Applications"},
    ),
    "AWS::FSx::SnapmirrorPolicy": (
        {"FileSystemId", "Name", "NetworkCompressionEnabled", "RetentionRules",
         "SnapshotCopyMode", "StorageVirtualMachineId", "Tags", "ThrottleInKbps",
         "TransferSchedule"},
        {"Name"},
    ),
    "AWS::FSx::SnapmirrorRelationship": (
        {"Destination", "PolicyId", "Source", "Tags", "ThrottleInKbps", "TransferSchedule"},
        {"Source", "Destination"},
    ),
    "AWS::FSx::Snapshot": ({"Name", "Tags", "VolumeId"}, {"VolumeId", "Name"}),
    "AWS::FSx::Volume": (
        {"Name", "OntapConfiguration", "Tags", "VolumeType", "OpenZFSConfiguration", "BackupId"},
        {"Name"},
    ),
}
_ONTAP_CONFIGURATION = {
    "AggregateConfiguration", "CloneConfiguration", "CopyTagsToBackups", "JunctionPath",
    "OntapVolumeType", "SecurityStyle", "SizeInBytes", "SizeInMegabytes",
    "SnaplockConfiguration", "SnapshotPolicy", "StorageEfficiencyEnabled",
    "StorageVirtualMachineId", "TieringPolicy", "VolumeStyle",
}
_CLONE_CONFIGURATION = ({"ParentVolumeId", "SnapshotId"}, {"ParentVolumeId"})


@pytest.mark.parametrize("path", [REPLICATION, DRILL], ids=lambda p: p.name)
def test_properties_exist_in_the_registry_schema(path: Path) -> None:
    resources = _load(path)["Resources"]
    for name, resource in resources.items():
        allowed, required = _SCHEMA[resource["Type"]]
        props = resource["Properties"]
        assert set(props) <= allowed, f"{name}: unknown {set(props) - allowed}"
        assert required <= set(props), f"{name}: missing {required - set(props)}"
        ontap = props.get("OntapConfiguration")
        if ontap is not None:
            assert set(ontap) <= _ONTAP_CONFIGURATION, f"{name}: {set(ontap) - _ONTAP_CONFIGURATION}"
            clone = ontap.get("CloneConfiguration")
            if clone is not None:
                assert set(clone) <= _CLONE_CONFIGURATION[0]
                assert _CLONE_CONFIGURATION[1] <= set(clone)


def test_silenced_lint_checks_are_only_the_schema_gaps() -> None:
    """The only checks the two templates silence are the two schema gaps, never anything else."""
    allowed = {"AWS::FSx::ClusterPeer": {"E3006"}, "AWS::FSx::StorageVirtualMachinePeer": {"E3006"},
               "AWS::FSx::SnapmirrorPolicy": {"E3006"}, "AWS::FSx::SnapmirrorRelationship": {"E3006"}}
    for path in (REPLICATION, DRILL):
        for name, resource in _load(path)["Resources"].items():
            ignored = set(
                resource.get("Metadata", {}).get("cfn-lint", {}).get("config", {}).get("ignore_checks", [])
            )
            if path == DRILL and name == "CloneVolume":
                assert ignored == {"E3002"}
            else:
                assert ignored == allowed.get(resource["Type"], set()), f"{path.name}:{name}"


def test_dp_volume_is_data_protection_and_survives_stack_deletion() -> None:
    volume = _load(REPLICATION)["Resources"]["DestinationVolume"]
    assert volume["Properties"]["OntapConfiguration"]["OntapVolumeType"] == "DP"
    assert volume["DeletionPolicy"] == "Retain"
    assert volume["UpdateReplacePolicy"] == "Retain"


def test_dp_volume_sets_none_of_the_fields_the_service_rejects() -> None:
    """FSx rejects JunctionPath, StorageEfficiencyEnabled, SnapshotPolicy and SecurityStyle on a DP volume
    (CreateVolume HTTP 400, observed 2026-12-01 when a stack was created on a real file system)."""
    ontap = _load(REPLICATION)["Resources"]["DestinationVolume"]["Properties"]["OntapConfiguration"]
    for field in ("JunctionPath", "StorageEfficiencyEnabled", "SnapshotPolicy", "SecurityStyle"):
        assert field not in ontap


def test_no_output_returns_the_boolean_healthy_attribute() -> None:
    """A boolean GetAtt as an output rolled the stack back ("Every Value member must be a string")."""
    outputs = _load(REPLICATION)["Outputs"]
    assert all("Healthy" not in str(o["Value"]) for o in outputs.values())


def test_relationship_points_the_source_by_names_and_the_destination_by_volume_id() -> None:
    props = _load(REPLICATION)["Resources"]["Relationship"]["Properties"]
    assert props["Destination"] == {"VolumeId": {"Ref": "DestinationVolume"}}
    assert "Path" in props["Source"] and "VolumeId" not in props["Source"]


def test_peering_resources_exist_only_when_requested() -> None:
    template = _load(REPLICATION)
    assert template["Resources"]["ClusterPeer"]["Condition"] == "CreateClusterPeer"
    assert template["Resources"]["SvmPeer"]["Condition"] == "CreateSvmPeer"
    assert template["Resources"]["SvmPeer"]["DependsOn"] == "ClusterPeer"
    # the relationship must wait for the SVM peer (it ran ahead of it in testing); the tag is the reference
    tags = template["Resources"]["Relationship"]["Properties"]["Tags"]
    assert any(t["Key"] == "SvmPeer" and "SvmPeer" in str(t["Value"]) for t in tags)
    assert template["Resources"]["SvmPeer"]["Properties"]["Applications"] == ["SNAPMIRROR"]
    assert template["Parameters"]["PeeringMode"]["Default"] == "Existing"
    assert template["Parameters"]["PeeringMode"]["AllowedValues"] == ["Existing", "ClusterPeerOnly", "CreateDestinationSide"]


def test_no_secret_or_address_has_a_real_looking_default() -> None:
    parameters = _load(REPLICATION)["Parameters"]
    assert parameters["PassphraseSecretArn"]["Default"] == "none"
    assert parameters["SourceInterclusterAddresses"]["Default"] == "none"


def test_drill_clone_comes_from_a_snapshot_and_only_the_snapshot_is_retained() -> None:
    """The clone goes with the stack. The snapshot is retained: deleting it from the stack failed
    in 3 of 3 live deletions (2026-11-30 and 2026-12-01) and left the stack in DELETE_FAILED."""
    template = _load(DRILL)
    clone = template["Resources"]["CloneVolume"]
    assert clone["Properties"]["OntapConfiguration"]["CloneConfiguration"]["ParentVolumeId"] == {
        "Ref": "ParentVolumeId"
    }
    assert "DeletionPolicy" not in clone
    assert template["Resources"]["DrillSnapshot"]["DeletionPolicy"] == "Retain"


def test_drill_snapshot_name_is_unique_per_stack() -> None:
    """A fixed name made the second stack on the same volume fail (the snapshot already existed)."""
    name = _load(DRILL)["Resources"]["DrillSnapshot"]["Properties"]["Name"]
    assert "AWS::StackName" in str(name)


@pytest.mark.parametrize("path", [REPLICATION, DRILL], ids=lambda p: p.name)
def test_every_resource_is_tagged(path: Path) -> None:
    for name, resource in _load(path)["Resources"].items():
        keys = {tag["Key"] for tag in resource["Properties"].get("Tags", [])}
        assert {"Project", "Layer", "Component"} <= keys, name


FIS = ROOT / "templates" / "fis-fsx-path-disruption.yaml"


def test_fis_template_only_cuts_tagged_subnets_of_one_az() -> None:
    """The experiment must never reach an untagged subnet or another AZ."""
    template = _load(FIS)["Resources"]["ExperimentTemplate"]["Properties"]
    target = template["Targets"]["ClientSubnets"]
    assert target["ResourceType"] == "aws:ec2:subnet"
    assert target["ResourceTags"] == {"fis-fsx-path-test": {"Ref": "TargetTagValue"}}
    assert target["Filters"] == [{"Path": "AvailabilityZone", "Values": [{"Ref": "TargetAvailabilityZone"}]}]
    assert "ResourceArns" not in target


def test_fis_action_denies_only_cross_az_traffic() -> None:
    action = _load(FIS)["Resources"]["ExperimentTemplate"]["Properties"]["Actions"]["CutPathToOtherAzs"]
    assert action["ActionId"] == "aws:network:disrupt-connectivity"
    assert action["Parameters"]["scope"] == "availability-zone"
    assert action["Targets"] == {"Subnets": "ClientSubnets"}


def test_fis_role_is_scoped_to_this_account_and_service() -> None:
    role = _load(FIS)["Resources"]["FisRole"]["Properties"]
    statement = role["AssumeRolePolicyDocument"]["Statement"][0]
    assert statement["Principal"] == {"Service": "fis.amazonaws.com"}
    assert "aws:SourceAccount" in statement["Condition"]["StringEquals"]
    assert "aws:SourceArn" in statement["Condition"]["ArnLike"]
    # the only extra permission is reading the stop-condition alarm, and only that alarm
    inline = role["Policies"]["If"][1][0]["PolicyDocument"]["Statement"][0]
    assert inline["Action"] == "cloudwatch:DescribeAlarms"
    assert inline["Resource"] == {"Ref": "StopConditionAlarmArn"}


def test_fis_template_creates_nothing_that_runs() -> None:
    types = {r["Type"] for r in _load(FIS)["Resources"].values()}
    assert types == {"AWS::IAM::Role", "AWS::FIS::ExperimentTemplate"}
