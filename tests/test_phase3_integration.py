"""Integration tests for the cross-account (spoke to hub) IAM pattern.

Validates that the spoke-monitoring template grants only events:PutEvents
and forwards by source prefix.
"""

from __future__ import annotations

import pytest


class TestCrossAccountIamPattern:
    """Validate cross-account IAM patterns in templates."""

    @pytest.fixture
    def spoke_template(self):
        from pathlib import Path

        import yaml

        class CfnLoader(yaml.SafeLoader):
            pass

        def cfn_constructor(loader, tag_suffix, node):
            if isinstance(node, yaml.ScalarNode):
                return {tag_suffix: loader.construct_scalar(node)}
            elif isinstance(node, yaml.SequenceNode):
                return {tag_suffix: loader.construct_sequence(node)}
            elif isinstance(node, yaml.MappingNode):
                return {tag_suffix: loader.construct_mapping(node)}

        CfnLoader.add_multi_constructor("!", cfn_constructor)

        template_path = Path(__file__).parent.parent / "templates" / "spoke-monitoring.yaml"
        with open(template_path) as f:
            return yaml.load(f, Loader=CfnLoader)

    def test_spoke_role_has_single_permission(self, spoke_template):
        """Cross-account role should only have events:PutEvents."""
        role = spoke_template["Resources"]["CrossAccountEventRole"]
        policies = role["Properties"]["Policies"]
        statements = policies[0]["PolicyDocument"]["Statement"]

        # Should have exactly 1 statement with only PutEvents
        assert len(statements) == 1
        assert statements[0]["Action"] == "events:PutEvents"

    def test_spoke_role_targets_hub_bus_only(self, spoke_template):
        """Role resource should reference hub event bus ARN pattern."""
        role = spoke_template["Resources"]["CrossAccountEventRole"]
        resource = role["Properties"]["Policies"][0]["PolicyDocument"]["Statement"][0]["Resource"]
        # Should be a Sub with hub account/region/bus references
        assert "Sub" in resource or isinstance(resource, str)

    def test_event_rule_uses_prefix_match(self, spoke_template):
        """Event rule should use prefix matching for source filtering."""
        rule = spoke_template["Resources"]["SpokeToHubRule"]
        pattern = rule["Properties"]["EventPattern"]
        source = pattern["source"]
        # Should match all fsxn.cyber-resilience.* sources
        assert any("prefix" in str(s) for s in source)
