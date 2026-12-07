"""Structure checks for templates/recovery-measurement-client.yaml (Measurement_Client).

cfn-lint, cfn-guard and checkov do not require tags, so the Measurement_Tag and the
"SSM only" role boundary are asserted here. The template is read from disk; the
instance-type list is checked against the 128 MBps (about 1.02 Gbps) file system.
"""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

TEMPLATE = Path(__file__).resolve().parent.parent / "templates" / "recovery-measurement-client.yaml"

# Baseline network bandwidth in Gbps (EC2 DescribeInstanceTypes, ap-northeast-1, 2026-11-18).
BASELINE_GBPS = {"c7gn.large": 6.25, "c7gn.xlarge": 12.5, "c6gn.large": 3.0, "c6gn.xlarge": 6.3}
FILE_SYSTEM_GBPS = 128 * 8 / 1000  # 128 MBps, about 1.02 Gbps

REQUIRED_TAG_KEYS = {"Project", "Layer", "Component", "MeasurementId", "Teardown"}
NETWORK_TYPES = {
    "AWS::EC2::VPC",
    "AWS::EC2::Subnet",
    "AWS::EC2::SecurityGroup",
    "AWS::EC2::InternetGateway",
    "AWS::EC2::NatGateway",
    "AWS::EC2::RouteTable",
}


class _Loader(yaml.SafeLoader):
    """Safe loader that keeps CloudFormation short-form tags as plain dicts."""


def _construct(loader: yaml.Loader, suffix: str, node: yaml.Node) -> dict:
    if isinstance(node, yaml.ScalarNode):
        return {suffix: loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode):
        return {suffix: loader.construct_sequence(node, deep=True)}
    return {suffix: loader.construct_mapping(node, deep=True)}


_Loader.add_multi_constructor("!", _construct)


@pytest.fixture(scope="module")
def template() -> dict:
    return yaml.load(TEMPLATE.read_text(encoding="utf-8"), Loader=_Loader)  # noqa: S506


def test_instance_types_meet_file_system_throughput(template: dict) -> None:
    allowed = template["Parameters"]["InstanceType"]["AllowedValues"]
    assert allowed, "AllowedValues must not be empty"
    for itype in allowed:
        assert not itype.startswith("t"), f"burstable type {itype} must not be allowed"
        assert BASELINE_GBPS[itype] >= FILE_SYSTEM_GBPS
    assert template["Parameters"]["InstanceType"]["Default"] in allowed


def test_every_taggable_resource_has_measurement_tag(template: dict) -> None:
    tagged = {n: r for n, r in template["Resources"].items() if r["Type"] != "AWS::IAM::InstanceProfile"}
    assert tagged
    for name, res in tagged.items():
        keys = {t["Key"] for t in res["Properties"]["Tags"]}
        assert REQUIRED_TAG_KEYS <= keys, f"{name} lacks {REQUIRED_TAG_KEYS - keys}"
        values = {t["Key"]: t["Value"] for t in res["Properties"]["Tags"]}
        # Layer and Component follow parameters whose defaults are the second pillar's values; the third
        # pillar passes its own (tests/test_forensics_profile.py).
        assert values["Layer"] == {"Ref": "LayerTag"}
        assert values["Component"] == {"Ref": "ComponentTag"}
        assert values["Teardown"] == "required"
    params = template["Parameters"]
    assert params["LayerTag"]["Default"] == "recovery-objectives"
    assert params["ComponentTag"]["Default"] == "phase5-measurement"


def test_role_holds_only_ssm_managed_instance_core(template: dict) -> None:
    role = template["Resources"]["ClientRole"]["Properties"]
    assert "Policies" not in role
    arns = role["ManagedPolicyArns"]
    assert len(arns) == 1
    assert "AmazonSSMManagedInstanceCore" in str(arns[0])
    assert "secretsmanager" not in TEMPLATE.read_text(encoding="utf-8").lower()


def test_creates_no_network_resource(template: dict) -> None:
    types = {r["Type"] for r in template["Resources"].values()}
    assert not (types & NETWORK_TYPES)


def test_instance_hardening(template: dict) -> None:
    props = template["Resources"]["ClientInstance"]["Properties"]
    assert props["MetadataOptions"]["HttpTokens"] == "required"
    assert props["BlockDeviceMappings"][0]["Ebs"]["Encrypted"] is True
