"""Hardening checks for ``templates/event-driven.yaml``.

Each class covers one decision of the hardening change. The checks read the template and resolve
its ``Conditions`` and ``Fn::If`` for a given set of parameter values, so they test what a stack
would get, not the text of the YAML. Nothing here calls AWS.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from tests.cfn_helpers import ROOT, load_template
from tests.quarantine_helpers import SVM_FSX, VOL_FSX, load_asl, run_workflow

TEMPLATE_PATH = ROOT / "templates" / "event-driven.yaml"
PACKAGE_SCRIPT = ROOT / "scripts" / "package-lambdas.sh"
RUNBOOK = ROOT / "docs" / "runbooks" / "ransomware-recovery.md"
ACCOUNT = "123456789012"
REGION = "ap-northeast-1"
SCAN_TOPIC = f"arn:aws:sns:{REGION}:{ACCOUNT}:vendor-results"


@pytest.fixture(scope="module")
def template() -> dict[str, Any]:
    return load_template(TEMPLATE_PATH)


# ---------------------------------------------------------------------------------------------
# A small CloudFormation condition evaluator
# ---------------------------------------------------------------------------------------------
def default_parameters(template: dict[str, Any], **overrides: str) -> dict[str, str]:
    values = {name: str(spec["Default"]) for name, spec in template["Parameters"].items() if "Default" in spec}
    values.update(overrides)
    return values


def _value(node: Any, params: dict[str, str]) -> Any:
    if isinstance(node, dict) and "Ref" in node:
        return params[node["Ref"]]
    return node


def condition(template: dict[str, Any], name: str, params: dict[str, str]) -> bool:
    """Evaluate the named entry of ``Conditions`` for ``params``."""
    return _condition(template, template["Conditions"][name], params)


def _condition(template: dict[str, Any], node: Any, params: dict[str, str]) -> bool:
    (function, argument), = node.items()
    if function == "Equals":
        return _value(argument[0], params) == _value(argument[1], params)
    if function == "Not":
        return not _condition(template, argument[0], params)
    if function == "And":
        return all(_condition(template, item, params) for item in argument)
    if function == "Or":
        return any(_condition(template, item, params) for item in argument)
    if function == "Condition":
        return condition(template, argument, params)
    raise AssertionError(f"condition function {function} is not handled by this test")


def resolve_if(template: dict[str, Any], node: Any, params: dict[str, str]) -> Any:
    """Resolve a top-level ``Fn::If`` (and a plain value) the way CloudFormation does."""
    if isinstance(node, dict) and "If" in node:
        name, when_true, when_false = node["If"]
        return resolve_if(template, when_true if condition(template, name, params) else when_false, params)
    return node


def resource_exists(template: dict[str, Any], name: str, params: dict[str, str]) -> bool:
    guard = template["Resources"][name].get("Condition")
    return guard is None or condition(template, guard, params)


def as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


# ---------------------------------------------------------------------------------------------
# Item 0: TLS wiring
# ---------------------------------------------------------------------------------------------
def packaged_bundle_name() -> str:
    match = re.search(r'^FSX_CA_BUNDLE_NAME="([^"]+)"', PACKAGE_SCRIPT.read_text(), re.MULTILINE)
    assert match, "scripts/package-lambdas.sh must define FSX_CA_BUNDLE_NAME"
    return match.group(1)


class TestOntapTlsWiring:
    def test_the_verify_switch_is_a_true_false_parameter_that_defaults_to_true(self, template):
        spec = template["Parameters"]["OntapTlsVerify"]
        assert spec["Default"] == "true"
        assert spec["AllowedValues"] == ["true", "false"]

    def test_the_quarantine_lambda_gets_the_switch_and_the_packaged_bundle_path(self, template):
        env = template["Resources"]["QuarantineLambda"]["Properties"]["Environment"]["Variables"]
        assert env["ONTAP_TLS_VERIFY"] == {"Ref": "OntapTlsVerify"}
        verify = default_parameters(template, OntapTlsVerify="true")
        assert resolve_if(template, env["ONTAP_CA_BUNDLE"], verify) == f"/var/task/{packaged_bundle_name()}"

    def test_the_bundle_path_is_left_out_when_verification_is_turned_off(self, template):
        env = template["Resources"]["QuarantineLambda"]["Properties"]["Environment"]["Variables"]
        off = default_parameters(template, OntapTlsVerify="false")
        assert resolve_if(template, env["ONTAP_CA_BUNDLE"], off) == {"Ref": "AWS::NoValue"}

    def test_the_path_is_where_lambda_unpacks_the_zip(self, template):
        env = template["Resources"]["QuarantineLambda"]["Properties"]["Environment"]["Variables"]
        verify = default_parameters(template)
        path = resolve_if(template, env["ONTAP_CA_BUNDLE"], verify)
        assert path.startswith("/var/task/") and "/" not in path[len("/var/task/") :]

    def test_every_lambda_that_holds_the_fsxadmin_secret_gets_the_tls_settings(self):
        """A function that reads FSX_SECRET_ARN builds an OntapClient; none may miss the switch."""
        checked = 0
        for path in sorted((ROOT / "templates").glob("*.yaml")):
            for name, resource in load_template(path)["Resources"].items():
                if resource["Type"] not in ("AWS::Lambda::Function", "AWS::Serverless::Function"):
                    continue
                env = resource["Properties"].get("Environment", {}).get("Variables", {})
                if "FSX_SECRET_ARN" not in env:
                    continue
                checked += 1
                assert "ONTAP_TLS_VERIFY" in env and "ONTAP_CA_BUNDLE" in env, f"{path.name}:{name}"
        assert checked >= 1


# ---------------------------------------------------------------------------------------------
# Item 1: who may send to the batch-scan queue
# ---------------------------------------------------------------------------------------------
class TestBatchScanQueuePolicy:
    def test_the_topics_come_from_a_parameter_that_is_empty_by_default(self, template):
        spec = template["Parameters"]["ScanResultTopicArns"]
        assert spec["Type"] == "String" and spec["Default"] == ""

    def test_the_parameter_accepts_full_topic_arns_only(self, template):
        pattern = re.compile(template["Parameters"]["ScanResultTopicArns"]["AllowedPattern"])
        assert pattern.fullmatch("")
        assert pattern.fullmatch(SCAN_TOPIC)
        assert pattern.fullmatch(f"{SCAN_TOPIC},arn:aws:sns:us-east-1:{ACCOUNT}:other-topic.fifo")
        for bad in (
            f"arn:aws:sns:{REGION}:{ACCOUNT}:*scan*",
            f"arn:aws:sns:{REGION}:*:vendor-results",
            f"arn:aws:sns:{REGION}:{ACCOUNT}:*",
            f"{SCAN_TOPIC}, {SCAN_TOPIC}",
            f"{SCAN_TOPIC},",
            f"arn:aws:sqs:{REGION}:{ACCOUNT}:vendor-results",
            "vendor-results",
        ):
            assert not pattern.fullmatch(bad), bad

    def test_with_no_topic_there_is_no_policy_and_so_no_sns_principal(self, template):
        assert not resource_exists(template, "BatchScanResultQueuePolicy", default_parameters(template))
        assert resource_exists(
            template, "BatchScanResultQueuePolicy", default_parameters(template, ScanResultTopicArns=SCAN_TOPIC)
        )

    def test_sns_may_send_only_from_the_listed_topics(self, template):
        document = template["Resources"]["BatchScanResultQueuePolicy"]["Properties"]["PolicyDocument"]
        statements = [s for s in document["Statement"] if s["Principal"] == {"Service": "sns.amazonaws.com"}]
        assert len(statements) == 1
        statement = statements[0]
        assert statement["Effect"] == "Allow" and statement["Action"] == "sqs:SendMessage"
        assert statement["Condition"]["ArnEquals"] == {
            "aws:SourceArn": {"Split": [",", {"Ref": "ScanResultTopicArns"}]}
        }
        # The full ARN names the topic's account, so a listed topic of another account may send.
        # A SourceAccount condition equal to this account would refuse it.
        assert set(statement["Condition"]) == {"ArnEquals"}

    def test_no_wildcard_remains_in_the_policy(self, template):
        text = json.dumps(template["Resources"]["BatchScanResultQueuePolicy"])
        assert "*" not in text.replace("'*'", "")
        assert "scan*" not in text


# ---------------------------------------------------------------------------------------------
# Item 2: SNS -> SQS encryption
# ---------------------------------------------------------------------------------------------
class TestBatchScanQueueEncryption:
    def _key_name(self, template: dict[str, Any]) -> str:
        key_id = template["Resources"]["BatchScanResultQueue"]["Properties"]["KmsMasterKeyId"]
        assert key_id != "alias/aws/sqs", "SNS cannot deliver to a queue under the AWS managed key"
        assert isinstance(key_id, dict) and "GetAtt" in key_id
        name = key_id["GetAtt"].split(".")[0]
        assert template["Resources"][name]["Type"] == "AWS::KMS::Key"
        return name

    def test_the_queue_uses_a_customer_managed_key(self, template):
        self._key_name(template)

    def test_the_key_policy_lets_sns_decrypt_and_generate_data_keys(self, template):
        key = template["Resources"][self._key_name(template)]["Properties"]
        assert key["EnableKeyRotation"] is True
        sns = [s for s in key["KeyPolicy"]["Statement"] if s.get("Principal") == {"Service": "sns.amazonaws.com"}]
        assert len(sns) == 1 and sns[0]["Effect"] == "Allow"
        assert set(as_list(sns[0]["Action"])) == {"kms:Decrypt", "kms:GenerateDataKey*"}

    def test_the_key_keeps_account_administration(self, template):
        key = template["Resources"][self._key_name(template)]["Properties"]
        assert any(s["Sid"] == "EnableAccountAdministration" for s in key["KeyPolicy"]["Statement"])

    def test_the_transformer_role_may_decrypt_with_that_key(self, template):
        name = self._key_name(template)
        role = template["Resources"]["EventTransformerLambdaRole"]["Properties"]["Policies"]
        statements = [s for p in role for s in p["PolicyDocument"]["Statement"]]
        grants = [s for s in statements if "kms:Decrypt" in as_list(s["Action"])]
        assert any({"GetAtt": f"{name}.Arn"} in as_list(s["Resource"]) for s in grants)


# ---------------------------------------------------------------------------------------------
# Item 3: retries, dead-letter queues and alarms
# ---------------------------------------------------------------------------------------------
def alarms_on(template: dict[str, Any], namespace: str, metric: str) -> list[tuple[str, dict[str, Any]]]:
    found = []
    for name, resource in template["Resources"].items():
        props = resource.get("Properties", {})
        if resource["Type"] == "AWS::CloudWatch::Alarm" and (props["Namespace"], props["MetricName"]) == (namespace, metric):
            found.append((name, props))
    return found


def alarm_dimension(props: dict[str, Any]) -> Any:
    (dimension,) = props["Dimensions"]
    return dimension["Value"]


class TestQuarantineRuleDelivery:
    def _target(self, template: dict[str, Any]) -> dict[str, Any]:
        (target,) = template["Resources"]["RuleQuarantine"]["Properties"]["Targets"]
        assert target["Arn"] == {"Ref": "QuarantineStateMachine"}
        return target

    def test_the_target_retries_for_a_bounded_time(self, template):
        policy = self._target(template)["RetryPolicy"]
        assert 60 <= policy["MaximumEventAgeInSeconds"] <= 86400
        assert 1 <= policy["MaximumRetryAttempts"] <= 185

    def test_the_target_has_a_dead_letter_queue_with_sqs_managed_encryption(self, template):
        arn = self._target(template)["DeadLetterConfig"]["Arn"]
        queue = template["Resources"][arn["GetAtt"].split(".")[0]]
        assert queue["Type"] == "AWS::SQS::Queue"
        assert queue["Properties"]["SqsManagedSseEnabled"] is True
        assert "KmsMasterKeyId" not in queue["Properties"]

    def test_only_this_rule_may_send_to_that_queue(self, template):
        arn = self._target(template)["DeadLetterConfig"]["Arn"]
        queue_name = arn["GetAtt"].split(".")[0]
        policies = [
            r["Properties"]
            for r in template["Resources"].values()
            if r["Type"] == "AWS::SQS::QueuePolicy" and {"Ref": queue_name} in r["Properties"]["Queues"]
        ]
        assert len(policies) == 1
        (statement,) = policies[0]["PolicyDocument"]["Statement"]
        assert statement["Principal"] == {"Service": "events.amazonaws.com"}
        assert statement["Action"] == "sqs:SendMessage"
        assert statement["Resource"] == {"GetAtt": f"{queue_name}.Arn"}
        assert statement["Condition"]["ArnEquals"] == {"aws:SourceArn": {"GetAtt": "RuleQuarantine.Arn"}}


class TestAlarms:
    def _queue_alarm(self, template: dict[str, Any], queue: str) -> dict[str, Any]:
        matches = [
            props
            for _, props in alarms_on(template, "AWS/SQS", "ApproximateNumberOfMessagesVisible")
            if alarm_dimension(props) == {"GetAtt": f"{queue}.QueueName"}
        ]
        assert len(matches) == 1, f"expected one depth alarm on {queue}"
        return matches[0]

    def _rule_dlq(self, template: dict[str, Any]) -> str:
        (target,) = template["Resources"]["RuleQuarantine"]["Properties"]["Targets"]
        return target["DeadLetterConfig"]["Arn"]["GetAtt"].split(".")[0]

    def test_the_batch_scan_dlq_has_a_depth_alarm(self, template):
        alarm = self._queue_alarm(template, "BatchScanResultDlq")
        assert alarm["Threshold"] == 1 and alarm["ComparisonOperator"] == "GreaterThanOrEqualToThreshold"
        assert alarm["AlarmActions"] == [{"Ref": "SecurityAlertTopic"}]

    def test_the_rule_dlq_has_a_depth_alarm(self, template):
        alarm = self._queue_alarm(template, self._rule_dlq(template))
        assert alarm["Threshold"] == 1 and alarm["AlarmActions"] == [{"Ref": "SecurityAlertTopic"}]

    @pytest.mark.parametrize("metric", ["ExecutionsFailed", "ExecutionsTimedOut"])
    def test_the_state_machine_alarms_exist(self, template, metric):
        matches = [p for _, p in alarms_on(template, "AWS/States", metric) if alarm_dimension(p) == {"Ref": "QuarantineStateMachine"}]
        assert len(matches) == 1
        assert matches[0]["AlarmActions"] == [{"Ref": "SecurityAlertTopic"}]
        assert matches[0]["TreatMissingData"] == "notBreaching"

    def test_a_timed_out_execution_is_possible(self, template):
        """ExecutionsTimedOut only counts when the state machine itself has a timeout."""
        asl = load_asl()
        assert 86400 < asl["TimeoutSeconds"] <= 604800

    def test_every_new_alarm_description_names_the_runbook_section_and_the_table_lists_it(self, template):
        logical_ids = [
            "BatchScanResultDlqAlarm",
            "QuarantineRuleDlqAlarm",
            "QuarantineExecutionsFailedAlarm",
            "QuarantineExecutionsTimedOutAlarm",
        ]
        text = RUNBOOK.read_text()
        table = text.split("### アラームと手順の対応 / Alarms and the runbook sections", 1)[1].split("\n## ", 1)[0]
        headings = {line.lstrip("#").strip() for line in text.splitlines() if line.startswith("#")}
        for logical_id in logical_ids:
            description = template["Resources"][logical_id]["Properties"]["AlarmDescription"]
            assert "docs/runbooks/ransomware-recovery.md" in description, logical_id
            row = next((r for r in table.splitlines() if r.startswith("|") and f"`{logical_id}`" in r), None)
            assert row, f"{logical_id} is not in the alarm table of the runbook"
            sections = re.findall(r"「([^」]+)」", row)
            assert sections, f"{logical_id}: the row names no section"
            for section in sections:
                assert section in headings, f"{logical_id}: '{section}' is not a heading of the runbook"


# ---------------------------------------------------------------------------------------------
# Item 4: DeletionPolicy by environment
# ---------------------------------------------------------------------------------------------
STATEFUL = ("AWS::SQS::Queue", "AWS::KMS::Key", "AWS::Logs::LogGroup")


class TestDeletionPolicy:
    @pytest.mark.parametrize("environment", ["dev", "staging", "production"])
    def test_stateful_resources_are_kept_only_in_production(self, template, environment):
        params = default_parameters(template, Environment=environment)
        expected = "Retain" if environment == "production" else "Delete"
        names = [n for n, r in template["Resources"].items() if r["Type"] in STATEFUL]
        assert len(names) >= 10
        for name in names:
            resource = template["Resources"][name]
            for attribute in ("DeletionPolicy", "UpdateReplacePolicy"):
                assert attribute in resource, f"{name} has no {attribute}"
                assert resolve_if(template, resource[attribute], params) == expected, f"{name} {attribute}"


# ---------------------------------------------------------------------------------------------
# Item 5: the switch for automatic quarantine
# ---------------------------------------------------------------------------------------------
class TestAutoQuarantineSwitch:
    def test_the_parameter_defaults_to_true(self, template):
        spec = template["Parameters"]["AutoQuarantineEnabled"]
        assert spec["Default"] == "true" and spec["AllowedValues"] == ["true", "false"]

    @pytest.mark.parametrize(("value", "state"), [("true", "ENABLED"), ("false", "DISABLED")])
    def test_the_quarantine_rule_follows_the_switch(self, template, value, state):
        params = default_parameters(template, AutoQuarantineEnabled=value)
        rule = template["Resources"]["RuleQuarantine"]["Properties"]
        assert resolve_if(template, rule["State"], params) == state

    def test_alerts_flow_whatever_the_switch_says(self, template):
        params = default_parameters(template, AutoQuarantineEnabled="false")
        notify = template["Resources"]["RuleNotification"]["Properties"]
        assert resolve_if(template, notify["State"], params) == "ENABLED"
        assert resource_exists(template, "SecurityAlertTopic", params)


# ---------------------------------------------------------------------------------------------
# Item 6: the forensic snapshot name
# ---------------------------------------------------------------------------------------------
FSX_SNAPSHOT_NAME = re.compile(r"[a-zA-Z0-9_:.-]{1,203}")


class TestForensicSnapshotName:
    def test_the_name_does_not_embed_the_producer_timestamp(self):
        expression = load_asl()["States"]["CreateForensicSnapshot"]["Parameters"]["Name.$"]
        assert "timestamp" not in expression
        assert "$$.Execution.Name" in expression

    @pytest.mark.parametrize(
        "timestamp",
        ["2026-06-25T10:30:00+00:00", "2026-06-25T10:30:00.123456+09:00", "2026-06-25 10:30:00 UTC", "t#1/2"],
    )
    def test_a_timestamp_outside_the_fsx_pattern_still_gives_a_valid_name(self, quarantine_env, timestamp):
        detail = {
            "fileSystemId": "fs-0123456789abcdef0",
            "svmId": SVM_FSX,
            "volumeId": VOL_FSX,
            "timestamp": timestamp,
            "severity": "CRITICAL",
        }
        result = run_workflow(quarantine_env, detail=detail, approval=None)
        assert "NotifyFailure" not in result.visited
        (name,) = result.fsx_snapshot_names
        assert FSX_SNAPSHOT_NAME.fullmatch(name), name


# ---------------------------------------------------------------------------------------------
# Item 7: IAM resources
# ---------------------------------------------------------------------------------------------
# Actions whose Resource has to be '*': the Service Authorization Reference lists no resource type.
NO_RESOURCE_LEVEL = {
    "fsx:DescribeVolumes",
    "fsx:DescribeFileSystems",
    "fsx:DescribeStorageVirtualMachines",
    "logs:CreateLogDelivery",
    "logs:GetLogDelivery",
    "logs:UpdateLogDelivery",
    "logs:DeleteLogDelivery",
    "logs:ListLogDeliveries",
    "logs:PutResourcePolicy",
    "logs:DescribeResourcePolicies",
    "logs:DescribeLogGroups",
    "codedeploy:PutLifecycleEventHookExecutionStatus",
}


def role_statements(template: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    found = []
    for name, resource in template["Resources"].items():
        if resource["Type"] != "AWS::IAM::Role":
            continue
        for policy in resource["Properties"].get("Policies", []):
            found.extend((name, s) for s in policy["PolicyDocument"]["Statement"])
    return found


class TestIamResources:
    def test_a_wildcard_resource_is_kept_only_for_actions_without_resource_level_permissions(self, template):
        wildcards = [(role, s) for role, s in role_statements(template) if "*" in as_list(s["Resource"])]
        assert wildcards
        for role, statement in wildcards:
            extra = set(as_list(statement["Action"])) - NO_RESOURCE_LEVEL
            assert not extra, f"{role}: {sorted(extra)} accept resource-level permissions"

    def test_fsx_describe_actions_stay_inside_the_region(self, template):
        for role, statement in role_statements(template):
            if any(a.startswith("fsx:") for a in as_list(statement["Action"])) and "*" in as_list(statement["Resource"]):
                assert statement["Condition"]["StringEquals"]["aws:RequestedRegion"] == {"Ref": "AWS::Region"}, role

    def test_create_snapshot_names_volumes_and_snapshots_of_this_account_and_region(self, template):
        grants = [s for _, s in role_statements(template) if "fsx:CreateSnapshot" in as_list(s["Action"])]
        assert len(grants) == 1
        resources = [r["Sub"] for r in as_list(grants[0]["Resource"])]
        prefix = "arn:${AWS::Partition}:fsx:${AWS::Region}:${AWS::AccountId}:"
        assert sorted(resources) == [f"{prefix}snapshot/*/*", f"{prefix}volume/*/*"]


# ---------------------------------------------------------------------------------------------
# Documents that carry the new parameters
# ---------------------------------------------------------------------------------------------
NEW_PARAMETERS = ("OntapTlsVerify", "ScanResultTopicArns", "AutoQuarantineEnabled")


class TestDocuments:
    def test_the_quickstart_names_each_new_parameter_and_the_packaging_flag(self):
        text = (ROOT / "docs" / "quickstart-deployment.md").read_text()
        for name in NEW_PARAMETERS:
            assert f"`{name}`" in text, name
        assert "--with-ca-bundle" in text

    def test_the_existing_fsx_guide_explains_the_tls_parameter(self):
        text = (ROOT / "docs" / "deployment-guide-existing-fsxn.md").read_text()
        assert "OntapTlsVerify" in text and "--with-ca-bundle" in text

    def test_the_quickstart_no_longer_calls_the_quarantine_rule_fixed(self):
        text = (ROOT / "docs" / "quickstart-deployment.md").read_text()
        assert "`RuleQuarantine` は `State: ENABLED` 固定" not in text
