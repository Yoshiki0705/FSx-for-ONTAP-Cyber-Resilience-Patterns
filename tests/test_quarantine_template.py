"""Template-level checks for the quarantine pipeline in ``templates/event-driven.yaml``.

The Lambda code and the template have to agree on three things the original pair did not: the
environment variables the code reads, the IAM actions the code needs, and the inputs the state
machine sends. These tests read both sides and compare them.
"""

from __future__ import annotations

import ast
import re
from typing import Any

import pytest

from tests.quarantine_helpers import (
    LAMBDA_SOURCE,
    MAIN_TEMPLATE,
    SECRET_ARN,
    SVM_FSX,
    VOL_FSX,
    load_asl,
    load_template,
)


@pytest.fixture(scope="module")
def template() -> dict[str, Any]:
    return load_template()


@pytest.fixture(scope="module")
def asl() -> dict[str, Any]:
    return load_asl()


def _statements(template: dict[str, Any], role: str) -> list[dict[str, Any]]:
    policies = template["Resources"][role]["Properties"]["Policies"]
    return [s for p in policies for s in p["PolicyDocument"]["Statement"]]


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


class TestSecretArn:
    """``FSX_SECRET_ARN`` is a concrete ARN from a parameter, and the IAM statement names the same one."""

    def test_the_parameter_has_no_default_and_takes_one_concrete_arn(self, template):
        param = template["Parameters"]["FsxAdminSecretArn"]
        assert "Default" not in param
        pattern = re.compile(param["AllowedPattern"])
        assert pattern.fullmatch(SECRET_ARN)
        assert not pattern.fullmatch(SECRET_ARN.rsplit("-", 1)[0] + "-*")
        assert not pattern.fullmatch("arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:*")

    def test_the_lambda_gets_the_parameter_not_a_pattern(self, template):
        env = template["Resources"]["QuarantineLambda"]["Properties"]["Environment"]["Variables"]
        assert env["FSX_SECRET_ARN"] == {"Ref": "FsxAdminSecretArn"}
        assert all("*" not in str(v) for v in env.values())

    def test_the_role_reads_exactly_that_secret(self, template):
        reads = [
            s
            for s in _statements(template, "QuarantineLambdaRole")
            if "secretsmanager:GetSecretValue" in _as_list(s["Action"])
        ]
        assert len(reads) == 1
        assert _as_list(reads[0]["Resource"]) == [{"Ref": "FsxAdminSecretArn"}]
        assert _as_list(reads[0]["Action"]) == ["secretsmanager:GetSecretValue"]

    def test_the_template_creates_no_secret(self, template):
        assert not [n for n, r in template["Resources"].items() if r["Type"].startswith("AWS::SecretsManager::")]


class TestManagementEndpoint:
    def test_the_override_is_an_optional_host_name(self, template):
        param = template["Parameters"]["FsxManagementEndpoint"]
        assert param["Default"] == ""
        pattern = re.compile(param["AllowedPattern"])
        assert pattern.fullmatch("")
        assert pattern.fullmatch("management.fs-0123456789abcdef0.fsx.ap-northeast-1.amazonaws.com")
        assert not pattern.fullmatch("https://management.example.com")
        assert not pattern.fullmatch("host/path")

    def test_the_lambda_environment_carries_the_override(self, template):
        env = template["Resources"]["QuarantineLambda"]["Properties"]["Environment"]["Variables"]
        assert env["FSX_MANAGEMENT_ENDPOINT"] == {"Ref": "FsxManagementEndpoint"}

    def test_the_root_stack_passes_both_new_parameters(self):
        main = load_template(MAIN_TEMPLATE)
        nested = next(
            r for r in main["Resources"].values() if "event-driven.yaml" in str(r["Properties"]["TemplateURL"])
        )
        for name in ("FsxAdminSecretArn", "FsxManagementEndpoint"):
            assert nested["Properties"]["Parameters"][name] == {"Ref": name}
            assert name in main["Parameters"]


class TestLambdaEnvironmentContract:
    """Every environment variable the code reads is set by the template."""

    @staticmethod
    def _environment_reads() -> set[str]:
        tree = ast.parse(LAMBDA_SOURCE.read_text())
        names: set[str] = set()
        for node in ast.walk(tree):
            # os.environ.get("X"), os.getenv("X")
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args:
                target = ast.unparse(node.func)
                if target in {"os.environ.get", "os.getenv"} and isinstance(node.args[0], ast.Constant):
                    names.add(node.args[0].value)
            # os.environ["X"]
            if isinstance(node, ast.Subscript) and ast.unparse(node.value) == "os.environ":
                if isinstance(node.slice, ast.Constant):
                    names.add(node.slice.value)
        return names

    def test_the_lambda_reads_two_variables_and_the_template_sets_both(self, template):
        reads = self._environment_reads()
        assert reads == {"FSX_SECRET_ARN", "FSX_MANAGEMENT_ENDPOINT"}
        env = template["Resources"]["QuarantineLambda"]["Properties"]["Environment"]["Variables"]
        assert reads <= set(env), f"the template does not set {sorted(reads - set(env))}"


class TestRolePermissions:
    """The role holds the three FSx describe actions the code uses and nothing else from FSx."""

    def test_the_fsx_actions_are_exactly_the_three_describe_calls(self, template):
        actions: set[str] = set()
        for statement in _statements(template, "QuarantineLambdaRole"):
            actions |= {a for a in _as_list(statement["Action"]) if a.startswith("fsx:")}
        assert actions == {"fsx:DescribeVolumes", "fsx:DescribeFileSystems", "fsx:DescribeStorageVirtualMachines"}

    def test_the_actions_granted_are_the_actions_called(self, template, quarantine_env):
        quarantine_env.invoke({"action": "restrict_export_policy", "volumeId": VOL_FSX, "svmId": SVM_FSX})
        called = {f"fsx:{name}" for name in quarantine_env.fsx.calls}
        granted = {
            a
            for s in _statements(template, "QuarantineLambdaRole")
            for a in _as_list(s["Action"])
            if a.startswith("fsx:")
        }
        assert called == granted

    def test_no_statement_grants_a_write_action_on_fsx(self, template):
        for statement in _statements(template, "QuarantineLambdaRole"):
            for action in _as_list(statement["Action"]):
                assert not action.startswith(("fsx:Create", "fsx:Update", "fsx:Delete")), action


class TestStateMachineDefinition:
    def test_the_forensic_snapshot_name_carries_the_execution_name_and_not_the_event_timestamp(self, asl):
        """The producer timestamp may hold "+00:00", which the FSx snapshot name pattern does not allow."""
        name = asl["States"]["CreateForensicSnapshot"]["Parameters"]["Name.$"]
        assert "$$.Execution.Name" in name and "timestamp" not in name

    def test_the_forensic_snapshot_is_retried_before_it_is_given_up(self, asl):
        retriers = asl["States"]["CreateForensicSnapshot"]["Retry"]
        assert retriers and retriers[0]["ErrorEquals"] == ["States.TaskFailed"]
        assert (
            2 <= retriers[0]["MaxAttempts"] <= 5
            and retriers[0]["IntervalSeconds"] >= 1
            and retriers[0]["BackoffRate"] >= 1.5
        )
        # A snapshot that cannot be made must not stop the containment: the Catch continues to
        # the export policy restriction and keeps the error for the alert.
        catch = asl["States"]["CreateForensicSnapshot"]["Catch"][-1]
        assert catch["ErrorEquals"] == ["States.ALL"]
        assert catch["Next"] == "RestrictExportPolicy"
        assert catch["ResultPath"] == "$.snapshotError"

    def test_the_clone_task_sends_the_svm(self, asl):
        params = asl["States"]["CreateFlexClone"]["Parameters"]
        assert params["svmId.$"] == "$.detail.svmId"
        assert params["volumeId.$"] == "$.detail.volumeId"

    def test_restore_sends_the_recorded_policy_from_the_state(self, asl):
        params = asl["States"]["RestoreAccess"]["Parameters"]
        assert params["originalExportPolicy.$"] == "$.quarantine.originalExportPolicy"
        assert "clientMatch" not in params and "clientMatch.$" not in params

    def test_the_only_way_to_the_executed_alert_is_a_quarantined_status(self, asl):
        states = asl["States"]
        assert states["RestrictExportPolicy"]["Next"] == "CheckQuarantineResult"
        choice = states["CheckQuarantineResult"]
        assert choice["Type"] == "Choice"
        routes = {c["Next"]: c for c in choice["Choices"]}
        # The quarantined status leads to the snapshot check, which picks the executed alert.
        assert set(routes) == {"CheckSnapshotResult"}
        assert {"Variable": "$.quarantine.status", "StringEquals": "quarantined"} in routes["CheckSnapshotResult"]["And"]
        assert {"Variable": "$.quarantine.status", "IsPresent": True} in routes["CheckSnapshotResult"]["And"]
        assert choice["Default"] == "NotifyQuarantineIncomplete"
        snapshot_choice = states["CheckSnapshotResult"]
        assert snapshot_choice["Type"] == "Choice"
        assert [(c["Variable"], c["IsPresent"], c["Next"]) for c in snapshot_choice["Choices"]] == [
            ("$.snapshotError", True, "SendAlertNoSnapshot")
        ]
        # With a snapshot, the optional lock step runs first; every exit of it reaches the alert.
        assert snapshot_choice["Default"] == "SetLockHours"
        assert states["SetLockHours"]["Next"] == "CheckSnapshotLock"
        lock_choice = states["CheckSnapshotLock"]
        assert lock_choice["Default"] == "SendAlert"
        assert [c["Next"] for c in lock_choice["Choices"]] == ["LockForensicSnapshot"]
        lock = states["LockForensicSnapshot"]
        assert lock["Next"] == "SendAlert" and [c["Next"] for c in lock["Catch"]] == ["SendAlert"]
        incomplete = states["NotifyQuarantineIncomplete"]
        assert "Executed" not in incomplete["Parameters"]["Subject"]
        assert "NOT" in incomplete["Parameters"]["Subject"]
        assert incomplete.get("End") is True and incomplete["Catch"][-1]["Next"] == "NotificationFailed"

    @staticmethod
    def _leading_to(asl, target):
        return sorted(
            n
            for n, s in asl["States"].items()
            if s.get("Next") == target
            or any(c.get("Next") == target for c in s.get("Catch", []) + s.get("Choices", []))
            or s.get("Default") == target
        )

    def test_no_other_state_leads_to_the_executed_alert(self, asl):
        assert self._leading_to(asl, "SendAlert") == ["CheckSnapshotLock", "LockForensicSnapshot"]
        assert self._leading_to(asl, "LockForensicSnapshot") == ["CheckSnapshotLock"]
        assert self._leading_to(asl, "CheckSnapshotLock") == ["SetLockHours"]
        assert self._leading_to(asl, "SetLockHours") == ["CheckSnapshotResult"]
        assert self._leading_to(asl, "SendAlertNoSnapshot") == ["CheckSnapshotResult"]
        assert self._leading_to(asl, "CheckSnapshotResult") == ["CheckQuarantineResult"]
        for alert in ("SendAlert", "SendAlertNoSnapshot"):
            assert "Quarantine Executed" in asl["States"][alert]["Parameters"]["Subject"]

    def test_the_approval_decision_asks_for_who_and_why(self, asl):
        for rule in asl["States"]["ApprovalDecision"]["Choices"]:
            conditions = rule["And"]
            for field in ("approvedBy", "reason"):
                variable = f"$.approval.{field}"
                assert {"Variable": variable, "IsPresent": True} in conditions
                assert {"Variable": variable, "IsString": True} in conditions
                assert {"Not": {"Variable": variable, "StringEquals": ""}} in conditions
        assert asl["States"]["ApprovalDecision"]["Default"] == "NotifyFailure"

    def test_every_presence_guard_comes_before_the_comparison_it_guards(self, asl):
        """``And`` stops at the first false condition, so the guard has to come first."""
        for rule in asl["States"]["ApprovalDecision"]["Choices"]:
            seen: set[str] = set()
            for condition in rule["And"]:
                inner = condition.get("Not", condition)
                variable = inner["Variable"]
                if "IsPresent" in inner:
                    seen.add(variable)
                else:
                    assert variable in seen, f"{variable} is compared before it is known to exist"
