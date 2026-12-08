"""Regression tests for the defects found when the stacks were deployed on AWS.

Each class pins one fix: the SNS envelope in the event transformer, the scanner source of the
quarantine rule, the notification rule's dead-letter queue, the ingestion queue age alarms, the
quarantine workflow when the forensic snapshot fails, the UUIDs the ONTAP client returns, the
network template in existing-VPC mode, and the deploy inputs. The checks read the templates, the
scripts and the Lambda code; nothing here calls AWS.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

os.environ.setdefault("EVENT_BUS_NAME", "test-security-bus")
os.environ.setdefault("ENVIRONMENT", "dev")

import event_transformer  # noqa: E402
from ontap_client import OntapApiError, OntapClient  # noqa: E402

from tests.cfn_helpers import ROOT, load_template  # noqa: E402
from tests.quarantine_helpers import (  # noqa: E402
    FS_ID,
    VOL_FSX,
    VOL_UUID,
    load_asl,
    run_workflow,
)

EVENT_DRIVEN = ROOT / "templates" / "event-driven.yaml"
NETWORK = ROOT / "templates" / "network.yaml"
DEPLOY_SH = ROOT / "scripts" / "deploy.sh"
MAKEFILE = ROOT / "Makefile"
TOPIC_ARN = "arn:aws:sns:ap-northeast-1:123456789012:scan-results"
SCANNER_SOURCE = "fsxn.cyber-resilience.scanner"


@pytest.fixture(scope="module")
def template() -> dict[str, Any]:
    return load_template(EVENT_DRIVEN)


@pytest.fixture(scope="module")
def asl() -> dict[str, Any]:
    return load_asl()


def _scan_result(**overrides: object) -> dict[str, object]:
    body: dict[str, object] = {
        "source": "scanner",
        "scanner_name": "vendor",
        "verdict": "MALICIOUS",
        "file_path": "/vol/a.exe",
        "volume_id": VOL_FSX,
        "svm_id": "svm-0123456789abcdef0",
        "file_system_id": FS_ID,
        "timestamp": "2026-06-25T10:30:00Z",
    }
    body.update(overrides)
    return body


def _envelope(message: object, kind: str = "Notification") -> dict[str, object]:
    return {"Type": kind, "TopicArn": TOPIC_ARN, "MessageId": "m-1", "Message": message}


def _run_handler(*bodies: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Run the handler on one record per body; return its result and the published entries."""
    records = [{"messageId": f"msg-{i}", "body": body} for i, body in enumerate(bodies)]
    with (
        patch.object(event_transformer, "EVENT_BUS_NAME", "test-security-bus"),
        patch.object(event_transformer, "events_client") as events,
    ):
        events.put_events.return_value = {"FailedEntryCount": 0}
        result = event_transformer.handler({"Records": records}, None)
    entries = [e for call in events.put_events.call_args_list for e in call[1]["Entries"]]
    return result, entries


# ---------------------------------------------------------------------------------------------
# 1. SNS envelope
# ---------------------------------------------------------------------------------------------
class TestSnsEnvelope:
    def test_a_raw_body_is_not_changed(self) -> None:
        body = _scan_result()
        assert event_transformer._unwrap_sns_envelope(body) is body

    @pytest.mark.parametrize("body", [[1, 2], "text", 7, None, {"Type": "Notification"}, {"TopicArn": TOPIC_ARN}])
    def test_a_body_without_both_envelope_keys_is_returned_as_is(self, body: Any) -> None:
        assert event_transformer._unwrap_sns_envelope(body) == body

    def test_a_notification_is_unwrapped_and_becomes_a_malware_event_with_the_volume_id(self) -> None:
        result, entries = _run_handler(json.dumps(_envelope(json.dumps(_scan_result()))))
        assert result["published"] == 1 and not result.get("batchItemFailures")
        assert entries[0]["DetailType"] == "MalwareDetected"
        assert json.loads(entries[0]["Detail"])["volumeId"] == VOL_FSX

    def test_an_unwrapped_message_equals_the_raw_message(self) -> None:
        raw = _scan_result()
        _, from_raw = _run_handler(json.dumps(raw))
        _, from_envelope = _run_handler(json.dumps(_envelope(json.dumps(raw))))
        assert from_envelope[0]["Source"] == from_raw[0]["Source"]
        assert from_envelope[0]["DetailType"] == from_raw[0]["DetailType"]

    def test_a_subscription_confirmation_goes_to_batch_item_failures(self) -> None:
        body = _envelope(json.dumps(_scan_result()), kind="SubscriptionConfirmation")
        result, entries = _run_handler(json.dumps(body))
        assert result["batchItemFailures"] == [{"itemIdentifier": "msg-0"}]
        assert entries == []

    @pytest.mark.parametrize("message", ["not json {", "[1, 2]", '"text"', "42", "null"])
    def test_a_message_that_is_not_a_json_object_goes_to_batch_item_failures(self, message: str) -> None:
        result, entries = _run_handler(json.dumps(_envelope(message)))
        assert result["batchItemFailures"] == [{"itemIdentifier": "msg-0"}]
        assert entries == []

    def test_a_notification_whose_message_is_not_a_string_is_refused(self) -> None:
        result, _ = _run_handler(json.dumps(_envelope(_scan_result())))
        assert result["batchItemFailures"] == [{"itemIdentifier": "msg-0"}]

    def test_one_bad_record_does_not_stop_the_good_one(self) -> None:
        good = json.dumps(_envelope(json.dumps(_scan_result())))
        bad = json.dumps(_envelope("x", kind="UnsubscribeConfirmation"))
        result, entries = _run_handler(bad, good)
        assert result["batchItemFailures"] == [{"itemIdentifier": "msg-0"}]
        assert len(entries) == 1

    @settings(max_examples=50, deadline=None)
    @given(st.dictionaries(st.text(min_size=1, max_size=8), st.integers(), max_size=4))
    def test_a_dict_without_both_keys_is_never_changed(self, body: dict[str, int]) -> None:
        body = {k: v for k, v in body.items() if k not in ("TopicArn", "Type")}
        assert event_transformer._unwrap_sns_envelope(body) == body


# ---------------------------------------------------------------------------------------------
# 2. Quarantine rule sources
# ---------------------------------------------------------------------------------------------
def _pattern_matches(pattern: dict[str, list[str]], event: dict[str, Any]) -> bool:
    """EventBridge matching for top-level source and detail-type lists."""
    return event["source"] in pattern["source"] and event["detail-type"] in pattern["detail-type"]


class TestQuarantineRuleSources:
    def test_the_rule_lists_the_fpolicy_arp_and_scanner_sources(self, template: dict[str, Any]) -> None:
        pattern = template["Resources"]["RuleQuarantine"]["Properties"]["EventPattern"]
        assert pattern["source"] == [
            "fsxn.cyber-resilience.fpolicy",
            "fsxn.cyber-resilience.arp",
            SCANNER_SOURCE,
        ]

    def test_a_malicious_scanner_body_maps_to_a_source_and_type_the_rule_matches(
        self, template: dict[str, Any]
    ) -> None:
        pattern = template["Resources"]["RuleQuarantine"]["Properties"]["EventPattern"]
        _, entries = _run_handler(json.dumps(_scan_result()))
        entry = entries[0]
        assert entry["Source"] == SCANNER_SOURCE
        assert _pattern_matches(pattern, {"source": entry["Source"], "detail-type": entry["DetailType"]})

    def test_a_clean_scanner_body_does_not_match(self, template: dict[str, Any]) -> None:
        pattern = template["Resources"]["RuleQuarantine"]["Properties"]["EventPattern"]
        _, entries = _run_handler(json.dumps(_scan_result(verdict="CLEAN")))
        assert not _pattern_matches(pattern, {"source": entries[0]["Source"], "detail-type": entries[0]["DetailType"]})

    def test_every_source_the_transformer_can_emit_is_matched_for_a_detection(self, template: dict[str, Any]) -> None:
        pattern = template["Resources"]["RuleQuarantine"]["Properties"]["EventPattern"]
        assert set(event_transformer.SOURCE_MAP.values()) <= set(pattern["source"])


# ---------------------------------------------------------------------------------------------
# 3. Notification rule DLQ
# ---------------------------------------------------------------------------------------------
class TestNotificationRuleDlq:
    def test_the_rule_target_has_a_retry_policy_and_a_dead_letter_queue(self, template: dict[str, Any]) -> None:
        (target,) = template["Resources"]["RuleNotification"]["Properties"]["Targets"]
        assert target["RetryPolicy"] == {"MaximumEventAgeInSeconds": 3600, "MaximumRetryAttempts": 24}
        assert target["DeadLetterConfig"] == {"Arn": {"GetAtt": "NotificationRuleDlq.Arn"}}

    def test_the_queue_is_encrypted_and_kept_in_production(self, template: dict[str, Any]) -> None:
        queue = template["Resources"]["NotificationRuleDlq"]
        assert queue["Type"] == "AWS::SQS::Queue"
        assert queue["Properties"]["SqsManagedSseEnabled"] is True
        assert queue["DeletionPolicy"] == {"If": ["IsProduction", "Retain", "Delete"]}

    def test_the_queue_policy_lets_only_this_rule_send(self, template: dict[str, Any]) -> None:
        policy = template["Resources"]["NotificationRuleDlqPolicy"]["Properties"]
        assert policy["Queues"] == [{"Ref": "NotificationRuleDlq"}]
        (statement,) = policy["PolicyDocument"]["Statement"]
        assert statement["Effect"] == "Allow"
        assert statement["Principal"] == {"Service": "events.amazonaws.com"}
        assert statement["Action"] == "sqs:SendMessage"
        assert statement["Resource"] == {"GetAtt": "NotificationRuleDlq.Arn"}
        assert statement["Condition"] == {"ArnEquals": {"aws:SourceArn": {"GetAtt": "RuleNotification.Arn"}}}

    def test_the_alarm_watches_the_queue_and_notifies_the_fallback_topic(self, template: dict[str, Any]) -> None:
        alarm = template["Resources"]["NotificationRuleDlqAlarm"]["Properties"]
        assert alarm["MetricName"] == "ApproximateNumberOfMessagesVisible"
        assert alarm["Dimensions"] == [{"Name": "QueueName", "Value": {"GetAtt": "NotificationRuleDlq.QueueName"}}]
        assert alarm["AlarmActions"] == [{"Ref": "AlertFallbackTopic"}]
        assert alarm["Threshold"] == 1 and alarm["ComparisonOperator"] == "GreaterThanOrEqualToThreshold"


# ---------------------------------------------------------------------------------------------
# 4. Queue age alarms
# ---------------------------------------------------------------------------------------------
class TestQueueAgeAlarms:
    @pytest.mark.parametrize(
        ("alarm", "queue"),
        [
            ("SecurityEventQueueAgeAlarm", "SecurityEventQueue"),
            ("BatchScanResultQueueAgeAlarm", "BatchScanResultQueue"),
        ],
    )
    def test_the_alarm_reads_the_age_of_the_oldest_message_of_its_queue(
        self, template: dict[str, Any], alarm: str, queue: str
    ) -> None:
        props = template["Resources"][alarm]["Properties"]
        assert props["Namespace"] == "AWS/SQS"
        assert props["MetricName"] == "ApproximateAgeOfOldestMessage"
        assert props["Dimensions"] == [{"Name": "QueueName", "Value": {"GetAtt": f"{queue}.QueueName"}}]
        assert props["Statistic"] == "Maximum"
        assert props["Period"] == 60 and props["EvaluationPeriods"] == 5
        assert props["Threshold"] == {"Ref": "IngestionQueueAgeAlarmThresholdSeconds"}
        assert props["ComparisonOperator"] == "GreaterThanThreshold"
        assert props["AlarmActions"] == [{"Ref": "SecurityAlertTopic"}]

    def test_the_threshold_parameter_has_a_sane_range_and_default(self, template: dict[str, Any]) -> None:
        param = template["Parameters"]["IngestionQueueAgeAlarmThresholdSeconds"]
        assert param["Type"] == "Number"
        assert (param["MinValue"], param["Default"], param["MaxValue"]) == (60, 300, 86400)

    def test_the_two_alarms_watch_different_queues(self, template: dict[str, Any]) -> None:
        queues = {
            template["Resources"][a]["Properties"]["Dimensions"][0]["Value"]["GetAtt"]
            for a in ("SecurityEventQueueAgeAlarm", "BatchScanResultQueueAgeAlarm")
        }
        assert len(queues) == 2


# ---------------------------------------------------------------------------------------------
# 5. State machine: a failed snapshot does not stop the containment
# ---------------------------------------------------------------------------------------------
def _edges(state: dict[str, Any]) -> list[str]:
    targets = [state["Next"]] if "Next" in state else []
    targets += [c["Next"] for c in state.get("Catch", [])]
    targets += [c["Next"] for c in state.get("Choices", [])]
    if "Default" in state:
        targets.append(state["Default"])
    return targets


def _is_terminal(state: dict[str, Any]) -> bool:
    return state.get("End") is True or state["Type"] in ("Fail", "Succeed")


def _reachable(asl: dict[str, Any], start: str, blocked: str | None = None) -> set[str]:
    seen: set[str] = set()
    stack = [start]
    while stack:
        name = stack.pop()
        if name in seen or name == blocked:
            continue
        seen.add(name)
        stack.extend(_edges(asl["States"][name]))
    return seen


class TestSnapshotFailureKeepsContainment:
    def test_no_path_from_the_snapshot_task_ends_before_the_export_policy_is_restricted(
        self, asl: dict[str, Any]
    ) -> None:
        reached = _reachable(asl, "CreateForensicSnapshot", blocked="RestrictExportPolicy")
        assert not [n for n in reached if _is_terminal(asl["States"][n])], reached

    def test_every_catch_of_the_snapshot_task_continues_to_the_restriction(self, asl: dict[str, Any]) -> None:
        state = asl["States"]["CreateForensicSnapshot"]
        assert state["Next"] == "RestrictExportPolicy"
        assert {c["Next"] for c in state["Catch"]} == {"RestrictExportPolicy"}
        assert {c["ResultPath"] for c in state["Catch"]} == {"$.snapshotError"}

    def test_the_alert_for_a_missing_snapshot_is_wired_to_the_approval_wait(self, asl: dict[str, Any]) -> None:
        state = asl["States"]["SendAlertNoSnapshot"]
        assert state["Next"] == "WaitForApproval"
        assert [c["Next"] for c in state["Catch"]] == ["NotifyFallback"]
        message = state["Parameters"]["Message.$"]
        assert "$.snapshotError.Error" in message and "$.snapshotError.Cause" in message
        assert "NOT" not in state["Parameters"]["Subject"]

    def test_a_rejection_without_a_snapshot_notifies_and_ends_without_a_clone(self, asl: dict[str, Any]) -> None:
        states = asl["States"]
        check = states["CheckSnapshotForClone"]
        assert [(c["Variable"], c["IsPresent"], c["Next"]) for c in check["Choices"]] == [
            ("$.snapshot.Snapshot.Name", True, "CreateFlexClone")
        ]
        assert check["Default"] == "NotifyNoClone"
        no_clone = states["NotifyNoClone"]
        assert no_clone["End"] is True
        assert [c["Next"] for c in no_clone["Catch"]] == ["NotificationFailed"]
        assert "CreateFlexClone" not in _edges(no_clone)

    def test_the_clone_is_reachable_only_through_the_snapshot_check(self, asl: dict[str, Any]) -> None:
        into_clone = [n for n, s in asl["States"].items() if "CreateFlexClone" in _edges(s)]
        assert into_clone == ["CheckSnapshotForClone"]

    def test_the_snapshot_check_is_reached_only_from_the_approval_decision(self, asl: dict[str, Any]) -> None:
        into_check = [n for n, s in asl["States"].items() if "CheckSnapshotForClone" in _edges(s)]
        assert into_check == ["ApprovalDecision"]

    def test_a_run_with_a_failed_snapshot_still_quarantines_and_alerts_without_a_snapshot(
        self, quarantine_env: Any
    ) -> None:
        # A snapshot with the name the workflow will use makes the fake createSnapshot fail.
        quarantine_env.ontap.add_snapshot(VOL_UUID, "forensic-exec-1")
        approval = {"approved": False, "approvedBy": "arn:aws:iam::123456789012:role/a", "reason": "keep"}
        result = run_workflow(quarantine_env, approval=approval, execution_name="exec-1")
        assert "CreateForensicSnapshot" in result.errors
        assert result.visited[:3] == ["CreateForensicSnapshot", "RestrictExportPolicy", "CheckQuarantineResult"]
        assert "SendAlertNoSnapshot" in result.visited and "SendAlert" not in result.visited
        assert "CreateFlexClone" not in result.visited
        assert result.visited[-2:] == ["CheckSnapshotForClone", "NotifyNoClone"]
        assert quarantine_env.ontap.volumes[VOL_UUID]["policy"] == "fsxn-quarantine-deny-all"

    def test_a_run_with_a_snapshot_sends_the_normal_alert(self, quarantine_env: Any) -> None:
        result = run_workflow(quarantine_env, approval=None, execution_name="exec-2")
        assert "SendAlert" in result.visited and "SendAlertNoSnapshot" not in result.visited


# ---------------------------------------------------------------------------------------------
# 6. ONTAP client returns the object's own UUID
# ---------------------------------------------------------------------------------------------
def _response(status: int, payload: dict[str, Any]) -> MagicMock:
    response = MagicMock()
    response.status = status
    response.data = json.dumps(payload).encode()
    return response


@pytest.fixture
def ontap() -> OntapClient:
    with patch("ontap_client.boto3.client") as boto:
        boto.return_value.get_secret_value.return_value = {
            "SecretString": json.dumps({"username": "fsxadmin", "password": "test-password"})
        }
        return OntapClient(
            management_endpoint=f"management.{FS_ID}.fsx.ap-northeast-1.amazonaws.com",
            secret_arn="arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:test-secret",
        )


class TestOntapClientReturnsTheObjectUuid:
    JOB = "job-0000-aaaa"

    def _script(self, ontap: OntapClient, lookup: list[dict[str, Any]]) -> None:
        ontap._http.request = MagicMock(
            side_effect=[_response(201, {"uuid": self.JOB}), _response(200, {"records": lookup})]
        )

    def test_create_clone_returns_the_looked_up_uuid_not_the_job_uuid(self, ontap: OntapClient) -> None:
        self._script(ontap, [{"uuid": "vol-1111", "name": "c1"}])
        result = ontap.create_clone(svm_uuid="svm-1", parent_volume_uuid="p", clone_name="c1", snapshot_name="s")
        assert result["uuid"] == "vol-1111" and result["uuid"] != self.JOB
        assert result["job"] == self.JOB and result["name"] == "c1"

    def test_create_snapshot_returns_the_looked_up_uuid_not_the_job_uuid(self, ontap: OntapClient) -> None:
        self._script(ontap, [{"uuid": "snap-2222", "name": "s1"}])
        result = ontap.create_snapshot("vol-1", "s1")
        assert result["uuid"] == "snap-2222" and result["uuid"] != self.JOB
        assert result["job"] == self.JOB and result["name"] == "s1"

    @pytest.mark.parametrize("count", [0, 2])
    def test_create_clone_raises_404_unless_exactly_one_record_is_found(self, ontap: OntapClient, count: int) -> None:
        self._script(ontap, [{"uuid": f"u{i}", "name": "c1"} for i in range(count)])
        with pytest.raises(OntapApiError) as error:
            ontap.create_clone(svm_uuid="svm-1", parent_volume_uuid="p", clone_name="c1", snapshot_name="s")
        assert error.value.status_code == 404

    @pytest.mark.parametrize("count", [0, 2])
    def test_create_snapshot_raises_404_unless_exactly_one_record_is_found(
        self, ontap: OntapClient, count: int
    ) -> None:
        self._script(ontap, [{"uuid": f"u{i}", "name": "s1"} for i in range(count)])
        with pytest.raises(OntapApiError) as error:
            ontap.create_snapshot("vol-1", "s1")
        assert error.value.status_code == 404

    def test_the_clone_lookup_is_scoped_to_the_svm(self, ontap: OntapClient) -> None:
        self._script(ontap, [{"uuid": "vol-1111", "name": "c1"}])
        ontap.create_clone(svm_uuid="svm-1", parent_volume_uuid="p", clone_name="c1", snapshot_name="s")
        method, url = ontap._http.request.call_args_list[1][0][:2]
        assert method == "GET" and "svm.uuid=svm-1" in url and "name=c1" in url


# ---------------------------------------------------------------------------------------------
# 7. network.yaml in existing-VPC mode
# ---------------------------------------------------------------------------------------------
def _references(node: Any) -> set[str]:
    """Logical IDs a node refers to through Ref, GetAtt, Sub or DependsOn."""
    found: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "Ref" and isinstance(value, str):
                found.add(value)
            elif key in ("GetAtt", "Fn::GetAtt"):
                found.add((value if isinstance(value, str) else value[0]).split(".")[0])
            elif key in ("Sub", "Fn::Sub"):
                text = value if isinstance(value, str) else value[0]
                found |= {m.split(".")[0] for m in re.findall(r"\$\{([^}!]+)\}", text)}
                if isinstance(value, list):
                    found |= _references(value[1:])
            else:
                found |= _references(value)
    elif isinstance(node, list):
        for item in node:
            found |= _references(item)
    return found


class TestNetworkTemplateInExistingVpcMode:
    @pytest.fixture(scope="class")
    def resources(self) -> dict[str, Any]:
        return load_template(NETWORK)["Resources"]

    def test_the_template_has_resources_that_exist_only_with_a_new_vpc(self, resources: dict[str, Any]) -> None:
        conditioned = [n for n, r in resources.items() if r.get("Condition") == "CreateNewVpc"]
        assert "Vpc" in conditioned and len(conditioned) >= 35

    def test_no_unconditional_resource_refers_to_a_conditional_one(self, resources: dict[str, Any]) -> None:
        conditional = {n for n, r in resources.items() if r.get("Condition") in ("CreateNewVpc", "CreateNatGateway")}
        offenders = {
            name: sorted((_references(res) | _references(res.get("DependsOn", []))) & conditional)
            for name, res in resources.items()
            if "Condition" not in res
        }
        assert {n: refs for n, refs in offenders.items() if refs} == {}

    def test_a_nat_resource_is_never_referenced_by_a_resource_that_exists_without_the_nat(
        self, resources: dict[str, Any]
    ) -> None:
        nat = {n for n, r in resources.items() if r.get("Condition") == "CreateNatGateway"}
        for name, res in resources.items():
            if res.get("Condition") in ("CreateNatGateway", "CreateNewVpc"):
                continue
            assert not _references(res) & nat, name

    def test_every_vpc_resource_the_template_creates_is_gated(self, resources: dict[str, Any]) -> None:
        vpc_types = {
            "AWS::EC2::VPC",
            "AWS::EC2::Subnet",
            "AWS::EC2::RouteTable",
            "AWS::EC2::Route",
            "AWS::EC2::SecurityGroup",
            "AWS::EC2::SecurityGroupIngress",
            "AWS::EC2::SecurityGroupEgress",
            "AWS::EC2::VPCEndpoint",
            "AWS::EC2::SubnetRouteTableAssociation",
            "AWS::EC2::InternetGateway",
            "AWS::EC2::VPCGatewayAttachment",
        }
        ungated = [n for n, r in resources.items() if r["Type"] in vpc_types and "Condition" not in r]
        assert ungated == []


# ---------------------------------------------------------------------------------------------
# 8. Deploy inputs
# ---------------------------------------------------------------------------------------------
EVENT_PARAMETERS = (
    "NotificationEmail",
    "FallbackNotificationEmail",
    "ScanResultTopicArns",
    "OntapTlsVerify",
    "AutoQuarantineEnabled",
)


class TestDeployInputs:
    def test_the_five_parameters_are_declared_by_the_template(self, template: dict[str, Any]) -> None:
        assert set(EVENT_PARAMETERS) <= set(template["Parameters"])

    @pytest.mark.parametrize("name", EVENT_PARAMETERS)
    def test_deploy_sh_passes_the_event_driven_parameter(self, name: str) -> None:
        assert f'"{name}=' in DEPLOY_SH.read_text()

    @pytest.mark.parametrize("name", [*EVENT_PARAMETERS[1:]])
    def test_the_makefile_passes_the_event_driven_parameter(self, name: str) -> None:
        assert re.search(rf"^\s+{name}=\$\(", MAKEFILE.read_text(), re.MULTILINE), name

    def test_the_makefile_passes_the_notification_email(self) -> None:
        # deploy-existing already fed NotificationEmail before the hardening.
        assert "NotificationEmail=" in MAKEFILE.read_text()

    def test_deploy_sh_enables_auto_expand_and_uploads_the_template(self) -> None:
        text = DEPLOY_SH.read_text()
        assert "CAPABILITY_NAMED_IAM CAPABILITY_AUTO_EXPAND" in text
        assert '--s3-bucket "$LAMBDA_ARTIFACT_BUCKET" --s3-prefix templates' in text

    def test_the_makefile_enables_auto_expand_and_uploads_the_template(self) -> None:
        text = MAKEFILE.read_text()
        assert "--capabilities CAPABILITY_NAMED_IAM CAPABILITY_AUTO_EXPAND" in text
        assert "--s3-bucket $(LAMBDA_ARTIFACT_BUCKET)" in text and "--s3-prefix templates" in text

    def test_deploy_sh_refuses_tls_verification_without_a_ca_bundle(self) -> None:
        text = DEPLOY_SH.read_text()
        assert "fsx-ca-bundle-sha256" in text
        assert 'tls_verify="${ONTAP_TLS_VERIFY:-true}"' in text
        assert text.index("fsx-ca-bundle-sha256") < text.index('deploy_stack "${PROJECT_NAME}-events-${ENV}"')

    @pytest.mark.parametrize(
        ("manifest", "tls", "fails", "message"),
        [
            ({"quarantine-action": "q.zip"}, "true", True, "ERROR"),
            ({"quarantine-action": "q.zip", "fsx-ca-bundle-sha256": "ab"}, "true", False, ""),
            ({"quarantine-action": "q.zip"}, "false", False, ""),
            (None, "true", False, "WARNING"),
        ],
        ids=["no-bundle-refused", "bundle-passes", "verify-off-passes", "no-manifest-warns"],
    )
    def test_the_makefile_pre_flight_checks_the_ca_bundle_of_the_manifest(
        self, tmp_path: Any, manifest: dict[str, str] | None, tls: str, fails: bool, message: str
    ) -> None:
        from tests.test_deploy_inputs import PREFLIGHT_TARGET, _arguments, pre_flight_values, run_make

        path = tmp_path / "manifest.json"
        if manifest is not None:
            path.write_text(json.dumps(manifest))
        values = pre_flight_values("deploy-existing")
        result = run_make(
            MAKEFILE, PREFLIGHT_TARGET, *_arguments(values), f"LAMBDA_MANIFEST={path}", f"ONTAP_TLS_VERIFY={tls}"
        )
        assert (result.returncode != 0) is fails, result.stderr
        if message:
            assert message in result.stderr and "CA bundle" in result.stderr

    def test_the_makefile_defaults_match_the_template_defaults(self, template: dict[str, Any]) -> None:
        text = MAKEFILE.read_text()
        params = template["Parameters"]
        assert re.search(r"^ONTAP_TLS_VERIFY \?= " + params["OntapTlsVerify"]["Default"] + "$", text, re.MULTILINE)
        assert re.search(
            r"^AUTO_QUARANTINE_ENABLED \?= " + params["AutoQuarantineEnabled"]["Default"] + "$", text, re.MULTILINE
        )


# ---------------------------------------------------------------------------------------------
# 9. Optional tamperproof lock of the forensic snapshot (default off)
# ---------------------------------------------------------------------------------------------
class TestForensicSnapshotLock:
    def test_the_parameter_defaults_to_no_lock(self, template: dict[str, Any]) -> None:
        parameter = template["Parameters"]["ForensicSnapshotLockHours"]
        assert parameter["Default"] == 0
        assert parameter["MinValue"] == 0 and parameter["MaxValue"] == 8760

    def test_the_lock_comes_after_containment_and_every_exit_reaches_the_alert(self) -> None:
        states = load_asl("24")["States"]
        assert states["CreateForensicSnapshot"]["Next"] == "RestrictExportPolicy"
        assert states["CheckSnapshotResult"]["Default"] == "SetLockHours"
        assert states["CheckSnapshotLock"]["Default"] == "SendAlert"
        lock = states["LockForensicSnapshot"]
        assert lock["Next"] == "SendAlert"
        assert [c["Next"] for c in lock["Catch"]] == ["SendAlert"]
        assert lock["Catch"][0]["ErrorEquals"] == ["States.ALL"]

    def test_with_the_default_no_lock_step_runs(self, quarantine_env: Any) -> None:
        result = run_workflow(quarantine_env, approval=None, execution_name="exec-lock-0", asl=load_asl())
        assert "LockForensicSnapshot" not in result.visited
        assert "SendAlert" in result.visited

    def test_a_failed_lock_still_quarantines_and_alerts(self, quarantine_env: Any) -> None:
        with patch("ontap_client.OntapClient.lock_snapshot", side_effect=ValueError("refused")):
            result = run_workflow(quarantine_env, approval=None, execution_name="exec-lock-1", asl=load_asl("24"))
        visited = result.visited
        assert visited.index("RestrictExportPolicy") < visited.index("LockForensicSnapshot")
        assert "LockForensicSnapshot" in result.errors
        assert "SendAlert" in visited and "WaitForApproval" in visited
        assert result.errors["LockForensicSnapshot"]["Error"] == "ValueError"
        assert quarantine_env.ontap.volumes[VOL_UUID]["policy"] == "fsxn-quarantine-deny-all"

    def test_a_lock_is_requested_for_the_forensic_snapshot_with_the_hours(self, quarantine_env: Any) -> None:
        record = {"uuid": "snap-1", "name": "forensic-exec-lock-2", "snaplock_expiry_time": "2026-12-09T00:00:00Z"}
        with patch("ontap_client.OntapClient.lock_snapshot", return_value=record) as lock:
            result = run_workflow(quarantine_env, approval=None, execution_name="exec-lock-2", asl=load_asl("24"))
        assert result.results["LockForensicSnapshot"]["status"] == "locked"
        _, name, expiry = lock.call_args[0]
        assert name == "forensic-exec-lock-2" and expiry.endswith("Z")

    @pytest.mark.parametrize("hours", [0, -1, 8761, "abc", "", True, None, 1.5])
    def test_the_lambda_refuses_an_out_of_range_lock(self, hours: object) -> None:
        import quarantine_action

        targets = quarantine_action.Targets("fsvol-0123456789abcdef0", "", "vol-uuid", "", "mgmt")
        with pytest.raises(ValueError):
            quarantine_action._lock_forensic_snapshot(
                MagicMock(), {"snapshotName": "forensic-x", "lockHours": hours}, targets
            )

    def test_the_lambda_accepts_digits_and_sets_the_expiry_that_many_hours_ahead(self) -> None:
        from datetime import datetime, timedelta, timezone

        import quarantine_action

        client = MagicMock()
        client.lock_snapshot.return_value = {"uuid": "snap-1", "snaplock_expiry_time": "x"}
        targets = quarantine_action.Targets("fsvol-0123456789abcdef0", "", "vol-uuid", "", "mgmt")
        before = datetime.now(timezone.utc)
        out = quarantine_action._lock_forensic_snapshot(
            client, {"snapshotName": "forensic-x", "lockHours": "24"}, targets
        )
        expiry = datetime.fromisoformat(client.lock_snapshot.call_args[0][2].replace("Z", "+00:00"))
        assert timedelta(hours=23, minutes=59) <= expiry - before <= timedelta(hours=24, minutes=1)
        assert out["status"] == "locked" and out["snapshotUuid"] == "snap-1"


class TestOntapClientLockSnapshot:
    def test_it_patches_the_lock_field_and_reads_it_back(self, ontap: OntapClient) -> None:
        ontap._http.request = MagicMock(
            side_effect=[
                _response(200, {"records": [{"uuid": "snap-1", "name": "s1"}]}),
                _response(200, {}),
                _response(200, {"uuid": "snap-1", "name": "s1", "snaplock_expiry_time": "2026-12-09T00:00:00Z"}),
            ]
        )
        after = ontap.lock_snapshot("vol-1", "s1", "2026-12-09T00:00:00Z")
        assert after["snaplock_expiry_time"] == "2026-12-09T00:00:00Z"
        method, url = ontap._http.request.call_args_list[1][0][:2]
        body = json.loads(ontap._http.request.call_args_list[1][1]["body"])
        assert method == "PATCH" and url.endswith("/storage/volumes/vol-1/snapshots/snap-1")
        assert body == {"snaplock_expiry_time": "2026-12-09T00:00:00Z"}

    def test_it_raises_when_the_read_back_has_no_lock(self, ontap: OntapClient) -> None:
        ontap._http.request = MagicMock(
            side_effect=[
                _response(200, {"records": [{"uuid": "snap-1", "name": "s1"}]}),
                _response(200, {}),
                _response(200, {"uuid": "snap-1", "name": "s1"}),
            ]
        )
        with pytest.raises(OntapApiError) as error:
            ontap.lock_snapshot("vol-1", "s1", "2026-12-09T00:00:00Z")
        assert error.value.status_code == 409

    @pytest.mark.parametrize("count", [0, 2])
    def test_it_raises_unless_the_snapshot_is_found_once(self, ontap: OntapClient, count: int) -> None:
        ontap._http.request = MagicMock(
            side_effect=[_response(200, {"records": [{"uuid": f"u{i}", "name": "s1"} for i in range(count)]})]
        )
        with pytest.raises(OntapApiError) as error:
            ontap.lock_snapshot("vol-1", "s1", "2026-12-09T00:00:00Z")
        assert error.value.status_code == 404
