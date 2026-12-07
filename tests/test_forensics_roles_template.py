"""Structure checks for templates/forensics-measurement-roles.yaml (task 2.7).

cfn-lint, cfn-guard and checkov do not require tags or forbid wildcard permissions here, so those rules and
the trust boundary are asserted in this file. ``assert_roles_template`` is the one checker; the last tests feed it
the inputs it must refuse (a role without tags, a wildcard permission, a wider trust), which is how it is shown
to fail on what must not pass.
"""
from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.test_recovery_measurement_client_template import _Loader

TEMPLATE = Path(__file__).resolve().parent.parent / "templates" / "forensics-measurement-roles.yaml"
REQUIRED_TAG_KEYS = {"Project", "Layer", "Component", "MeasurementId", "Teardown"}


def _load() -> dict[str, Any]:
    return yaml.load(TEMPLATE.read_text(encoding="utf-8"), Loader=_Loader)  # noqa: S506


def _statements(role: dict[str, Any]) -> list[dict[str, Any]]:
    return [s for policy in role["Properties"].get("Policies", []) for s in policy["PolicyDocument"]["Statement"]]


def assert_roles_template(template: dict[str, Any]) -> None:
    roles = {n: r for n, r in template["Resources"].items() if r["Type"] == "AWS::IAM::Role"}
    assert len(roles) == 2
    for name, role in roles.items():
        props = role["Properties"]
        tags = {t["Key"]: t["Value"] for t in props.get("Tags", [])}
        assert REQUIRED_TAG_KEYS <= set(tags), f"{name} lacks tags {REQUIRED_TAG_KEYS - set(tags)}"
        assert tags["Layer"] == "forensics" and tags["Component"] == "phase6-measurement" and tags["Teardown"] == "required"
        for st in _statements(role):
            actions = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
            assert all("*" not in a for a in actions), f"{name}: wildcard action {actions}"
            resources = st["Resource"] if isinstance(st["Resource"], list) else [st["Resource"]]
            assert all("*" not in str(r).replace("/object/*", "") for r in resources), f"{name}: wildcard resource {resources}"
        trust = props["AssumeRolePolicyDocument"]["Statement"]
        assert len(trust) == 1
        assert trust[0]["Principal"] == {"AWS": {"Ref": "ClientRoleArn"}}, f"{name}: the trust names more than the client role"
        assert trust[0]["Action"] == "sts:AssumeRole" and trust[0]["Effect"] == "Allow"
        assert trust[0]["Condition"]["StringEquals"]["aws:PrincipalTag/MeasurementId"] == {"Ref": "MeasurementId"}
        assert props["MaxSessionDuration"] <= 3600


def test_template_passes_the_checker() -> None:
    assert_roles_template(_load())


def test_the_denied_role_can_only_list_and_the_allowed_role_cannot_delete_the_bucket_or_change_policy() -> None:
    template = _load()
    denied = {a for st in _statements(template["Resources"]["DeniedRole"]) for a in (st["Action"] if isinstance(st["Action"], list) else [st["Action"]])}
    assert denied == {"s3:ListBucket"}
    allowed = {a for st in _statements(template["Resources"]["AllowedRole"]) for a in (st["Action"] if isinstance(st["Action"], list) else [st["Action"]])}
    assert not {a for a in allowed if re.search(r"Policy|Acl|Lock|Retention|Legal|DeleteBucket|Tagging", a)}


def test_names_are_p6f_prefixed_and_carry_the_measurement_id() -> None:
    template = _load()
    for role in ("AllowedRole", "DeniedRole"):
        name = template["Resources"][role]["Properties"]["RoleName"]
        assert name["Sub"].startswith("p6f-ap-") and name["Sub"].endswith("${MeasurementId}")
    for param in ("AccessPointArn", "NtfsAccessPointArn"):
        assert template["Parameters"][param]["AllowedPattern"].endswith("accesspoint/p6f-[a-z0-9-]+$")
    assert re.fullmatch(template["Parameters"]["MeasurementId"]["AllowedPattern"], "p6-fm1-20261120")
    assert not re.fullmatch(template["Parameters"]["MeasurementId"]["AllowedPattern"], "p5-m1-20261120")


def test_the_description_says_the_template_needs_named_iam() -> None:
    assert "CAPABILITY_NAMED_IAM" in _load()["Description"]


# --- inputs the checker must refuse ----------------------------------------------------------------


def test_the_checker_refuses_a_role_without_tags() -> None:
    bad = copy.deepcopy(_load())
    del bad["Resources"]["AllowedRole"]["Properties"]["Tags"]
    with pytest.raises(AssertionError, match="lacks tags"):
        assert_roles_template(bad)
    bad = copy.deepcopy(_load())
    bad["Resources"]["DeniedRole"]["Properties"]["Tags"] = [t for t in bad["Resources"]["DeniedRole"]["Properties"]["Tags"] if t["Key"] != "Teardown"]
    with pytest.raises(AssertionError, match="Teardown"):
        assert_roles_template(bad)


def test_the_checker_refuses_a_wildcard_permission() -> None:
    bad = copy.deepcopy(_load())
    bad["Resources"]["AllowedRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"][0]["Action"] = ["s3:*"]
    with pytest.raises(AssertionError, match="wildcard action"):
        assert_roles_template(bad)
    bad = copy.deepcopy(_load())
    bad["Resources"]["DeniedRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"][0]["Resource"] = "*"
    with pytest.raises(AssertionError, match="wildcard resource"):
        assert_roles_template(bad)


def test_the_checker_refuses_a_wider_trust() -> None:
    bad = copy.deepcopy(_load())
    bad["Resources"]["AllowedRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]["Principal"] = {"AWS": "arn:aws:iam::123456789012:root"}
    with pytest.raises(AssertionError, match="trust"):
        assert_roles_template(bad)
    bad = copy.deepcopy(_load())
    del bad["Resources"]["DeniedRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]["Condition"]
    with pytest.raises(KeyError):
        assert_roles_template(bad)



def test_both_roles_name_both_access_points_of_fm1() -> None:
    template = _load()
    for role in ("AllowedRole", "DeniedRole"):
        text = str(_statements(template["Resources"][role]))
        assert "AccessPointArn" in text and "NtfsAccessPointArn" in text, role
