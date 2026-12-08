"""The quarantine state machine, run end to end against the fakes.

``run_workflow`` interprets the definition in ``templates/event-driven.yaml`` and calls the real Lambda
handler for each Lambda task, so these tests cover the contract between the two: what the state machine
sends, what the Lambda returns, and what each branch does to the volume and to the notifications.
"""

from __future__ import annotations

import copy

import pytest

from tests.quarantine_helpers import (
    ORIGINAL_POLICY,
    QUARANTINE_POLICY,
    SVM_FSX,
    SVM_UUID,
    VOL_FSX,
    VOL_UUID,
    lambda_tasks,
    load_asl,
    run_workflow,
)

APPROVE = {
    "approved": True,
    "approvedBy": "arn:aws:iam::123456789012:role/incident-approver",
    "reason": "false positive confirmed",
}
DENY = {**APPROVE, "approved": False, "reason": "keep for investigation"}


def policy_of(env, volume_uuid: str = VOL_UUID) -> str:
    return env.ontap.volumes[volume_uuid]["policy"]


def subjects(result) -> list[str]:
    return [p.subject for p in result.published]


class TestApprovedRestore:
    def test_the_volume_is_quarantined_then_restored_to_its_own_policy(self, quarantine_env):
        env = quarantine_env
        before = copy.deepcopy(env.ontap.policies)
        seen: list[str] = []

        def approve():
            seen.append(policy_of(env))  # what the approver would find while the workflow waits
            return APPROVE

        result = run_workflow(env, approval=approve)
        assert seen == [QUARANTINE_POLICY]
        assert result.visited[:3] == ["CreateForensicSnapshot", "RestrictExportPolicy", "CheckQuarantineResult"]
        assert result.visited[-1] == "RestoreAccess"
        assert policy_of(env) == ORIGINAL_POLICY
        # Only the quarantine policy was added. No existing policy changed.
        for policy_id, policy in before.items():
            assert env.ontap.policies[policy_id] == policy
        assert env.ontap.requests_by("DELETE") == []

    def test_the_alert_says_executed_only_after_the_volume_was_restricted(self, quarantine_env):
        result = run_workflow(quarantine_env, approval=APPROVE)
        assert subjects(result) == ["CRITICAL: Security Event - Quarantine Executed"]

    def test_the_recorded_policy_travels_in_the_workflow_state(self, quarantine_env):
        result = run_workflow(quarantine_env, approval=APPROVE)
        assert result.results["RestrictExportPolicy"]["originalExportPolicy"] == ORIGINAL_POLICY
        assert result.lambda_events["RestoreAccess"]["originalExportPolicy"] == ORIGINAL_POLICY

    def test_an_approval_that_times_out_leaves_the_volume_quarantined(self, quarantine_env):
        result = run_workflow(quarantine_env, approval=None)
        assert result.visited[-1] == "EscalateTimeout"
        assert policy_of(quarantine_env) == QUARANTINE_POLICY


class TestQuarantineThatRestrictedNothing:
    """A Lambda result that is not ``quarantined`` must never be reported as an executed quarantine."""

    def _run(self, env, execution_name="second-execution"):
        result = run_workflow(env, approval=APPROVE, execution_name=execution_name)
        assert result.outcome == "end"
        return result

    def test_a_warning_is_notified_as_not_quarantined(self, quarantine_env):
        quarantine_env.ontap.volumes[VOL_UUID]["policy"] = ""
        result = self._run(quarantine_env)
        assert result.results["RestrictExportPolicy"]["status"] == "warning"
        assert "SendAlert" not in result.visited
        assert "WaitForApproval" not in result.visited
        assert not any("Quarantine Executed" in s for s in subjects(result))
        message = result.published[-1]
        assert "NOT" in message.subject
        assert VOL_FSX in message.message and "warning" in message.message
        assert result.results["RestrictExportPolicy"]["message"] in message.message

    def test_an_already_quarantined_volume_is_not_reported_as_quarantined_by_this_run(self, quarantine_env):
        run_workflow(quarantine_env, approval=None)  # first execution quarantines and times out
        result = self._run(quarantine_env)
        assert result.results["RestrictExportPolicy"]["status"] == "already_quarantined"
        assert "SendAlert" not in result.visited and "RestoreAccess" not in result.visited
        assert not any("Quarantine Executed" in s for s in subjects(result))
        assert policy_of(quarantine_env) == QUARANTINE_POLICY

    def test_a_status_the_state_machine_does_not_know_is_not_a_success(self, quarantine_env, monkeypatch):
        import quarantine_action

        monkeypatch.setattr(quarantine_action, "handler", lambda event, context: {"status": "ok", "message": "m"})
        result = self._run(quarantine_env)
        assert "SendAlert" not in result.visited
        assert not any("Quarantine Executed" in s for s in subjects(result))

    def test_a_lambda_error_is_notified_as_a_failed_workflow(self, quarantine_env):
        quarantine_env.ontap.policies[8589934800] = {
            "name": QUARANTINE_POLICY,
            "svm": SVM_UUID,
            "rules": [
                {"clients": [{"match": "0.0.0.0/0"}], "ro_rule": ["sys"], "rw_rule": ["sys"], "superuser": ["none"]}
            ],
        }
        result = run_workflow(quarantine_env, approval=APPROVE)
        assert "allows access" in result.errors["RestrictExportPolicy"]["Cause"]
        assert result.visited[-1] == "NotifyFailure"
        assert subjects(result) == ["ERROR: Quarantine Workflow Failed"]
        assert policy_of(quarantine_env) == ORIGINAL_POLICY


class TestApprovalIsAttributed:
    """An approval carries who gave it and why. Without both, nothing is changed."""

    @pytest.mark.parametrize(
        "approval",
        [
            {"approved": True},
            {"approved": True, "approvedBy": "alice"},
            {"approved": True, "reason": "ok"},
            {"approved": True, "approvedBy": "", "reason": "ok"},
            {"approved": True, "approvedBy": "alice", "reason": ""},
            {"approved": True, "approvedBy": 7, "reason": "ok"},
            {"approved": True, "approvedBy": "alice", "reason": ["ok"]},
            {"approved": False, "approvedBy": "alice"},
            {"approved": "yes", "approvedBy": "alice", "reason": "ok"},
            {},
        ],
    )
    def test_an_incomplete_approval_changes_nothing(self, quarantine_env, approval):
        result = run_workflow(quarantine_env, approval=approval)
        assert result.visited[-1] == "NotifyFailure"
        assert "RestoreAccess" not in result.visited and "CreateFlexClone" not in result.visited
        assert policy_of(quarantine_env) == QUARANTINE_POLICY

    def test_a_denial_with_attribution_creates_the_forensic_clone_and_keeps_the_quarantine(self, quarantine_env):
        result = run_workflow(quarantine_env, approval=DENY)
        assert result.visited[-2:] == ["CheckSnapshotForClone", "CreateFlexClone"]
        assert policy_of(quarantine_env) == QUARANTINE_POLICY
        clones = [v for v in quarantine_env.ontap.volumes.values() if v["name"].startswith("forensic_clone_")]
        assert len(clones) == 1
        assert clones[0]["svm"] == SVM_UUID


class TestRestoreFailsClosed:
    def test_restore_refuses_and_notifies_when_the_recorded_policy_is_gone(self, quarantine_env):
        env = quarantine_env

        def approve_after_the_policy_was_deleted():
            del env.ontap.policies[8589934600]
            return APPROVE

        result = run_workflow(env, approval=approve_after_the_policy_was_deleted)
        assert result.visited[-2:] == ["RestoreAccess", "NotifyFailure"]
        assert subjects(result)[-1] == "ERROR: Quarantine Workflow Failed"
        assert policy_of(env) == QUARANTINE_POLICY

    def test_restore_refuses_when_nothing_was_recorded(self, quarantine_env):
        asl = load_asl()
        asl["States"]["RestoreAccess"]["Parameters"].pop("originalExportPolicy.$", None)
        result = run_workflow(quarantine_env, approval=APPROVE, asl=asl)
        assert result.visited[-2:] == ["RestoreAccess", "NotifyFailure"]
        assert policy_of(quarantine_env) == QUARANTINE_POLICY


class TestForensicSnapshotName:
    def test_two_events_in_the_same_second_get_two_snapshots(self, quarantine_env):
        first = run_workflow(quarantine_env, approval=None, execution_name="exec-aaaa")
        second = run_workflow(quarantine_env, approval=None, execution_name="exec-bbbb")
        assert "NotifyFailure" not in first.visited + second.visited
        names = first.fsx_snapshot_names + second.fsx_snapshot_names
        assert len(names) == 2 and len(set(names)) == 2
        assert names[0].endswith("exec-aaaa") and names[1].endswith("exec-bbbb")

    def test_the_name_is_a_valid_fsx_snapshot_name(self, quarantine_env):
        import re

        result = run_workflow(quarantine_env, approval=None)
        assert re.fullmatch(r"[a-zA-Z0-9_:.-]{1,203}", result.fsx_snapshot_names[0])


class TestEveryLambdaTaskSendsWhatTheLambdaReads:
    """Contract: each key a task sends is read by the handler, and the handler reads nothing else.

    A key the handler reads and the state machine does not send would be empty at run time. The
    only keys allowed to be unsent are the documented overrides for a manual invocation.
    """

    MANUAL_OVERRIDES = {"volumeUuid", "svmUuid", "snapshotUuid"}

    def _runs(self, env):
        approved = run_workflow(env, approval=APPROVE)
        return approved.lambda_events

    def test_the_tasks_under_test_are_the_four_lambda_tasks(self):
        assert set(lambda_tasks(load_asl())) == {
            "RestrictExportPolicy",
            "RestoreAccess",
            "CreateFlexClone",
            "LockForensicSnapshot",
        }

    def test_the_lock_task_sends_and_the_handler_reads_the_same_keys(self, quarantine_env):
        from unittest.mock import patch

        record = {"uuid": "snap-1", "snaplock_expiry_time": "2026-12-09T00:00:00Z"}
        with patch("ontap_client.OntapClient.lock_snapshot", return_value=record):
            events = run_workflow(quarantine_env, approval=APPROVE, asl=load_asl("24")).lambda_events
        event = events["LockForensicSnapshot"]
        sent = set(event) - {"action"}
        assert sent <= event.reads, f"sends {sorted(sent - event.reads)}, which the handler never reads"
        unsent = event.reads - {"action"} - sent - self.MANUAL_OVERRIDES
        assert not unsent, f"the handler reads {sorted(unsent)}, which the task does not send"
        assert {"volumeId", "snapshotName", "lockHours"} <= sent

    def test_restrict_and_restore_send_and_read_the_same_keys(self, quarantine_env):
        events = self._runs(quarantine_env)
        for name in ("RestrictExportPolicy", "RestoreAccess"):
            event = events[name]
            sent = set(event) - {"action"}
            assert sent <= event.reads, f"{name} sends {sorted(sent - event.reads)}, which the handler never reads"
            unsent = event.reads - {"action"} - sent - self.MANUAL_OVERRIDES
            assert not unsent, f"{name}: the handler reads {sorted(unsent)}, which the task does not send"

    def test_the_clone_task_sends_and_the_handler_reads_the_same_keys(self, quarantine_env):
        events = run_workflow(quarantine_env, approval=DENY).lambda_events
        event = events["CreateFlexClone"]
        sent = set(event) - {"action"}
        assert sent <= event.reads, f"sends {sorted(sent - event.reads)}, which the handler never reads"
        unsent = event.reads - {"action"} - sent - self.MANUAL_OVERRIDES
        assert not unsent, f"the handler reads {sorted(unsent)}, which the task does not send"
        assert {"volumeId", "svmId", "snapshotName"} <= sent

    def test_the_tasks_send_fsx_ids_and_the_lambda_resolves_them(self, quarantine_env):
        approved = run_workflow(quarantine_env, approval=APPROVE)
        sent = approved.lambda_events["RestrictExportPolicy"]
        assert (sent["volumeId"], sent["svmId"]) == (VOL_FSX, SVM_FSX)
        restricted = approved.results["RestrictExportPolicy"]
        assert restricted["status"] == "quarantined"
        assert (restricted["volumeUuid"], restricted["svmUuid"]) == (VOL_UUID, SVM_UUID)
