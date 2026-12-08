"""Unit tests for the quarantine action Lambda.

The handler and the real ``OntapClient`` run against in-memory fakes of the FSx API, Secrets Manager
and the ONTAP REST API (``tests/quarantine_helpers.py``). The fakes enforce what the real services
enforce: ONTAP paths take UUIDs, the management endpoint is the file system's, a secret is addressed
by a concrete ARN. Nothing here calls AWS or a file system.

The Lambda environment is what ``templates/event-driven.yaml`` sets. The module sets no environment
variable of its own: an endpoint that the template never provided used to be hidden by a variable
this file exported at import time.
"""

from __future__ import annotations

import copy
import logging

import pytest
from botocore.exceptions import ClientError
from hypothesis import given
from hypothesis import strategies as st

from tests.quarantine_helpers import (
    CLIENT_NET,
    FS_ID,
    MGMT,
    ORIGINAL_POLICY,
    OTHER_VOL_FSX,
    OTHER_VOL_UUID,
    QUARANTINE_POLICY,
    SECRET_ARN,
    SVM_FSX,
    SVM_UUID,
    VOL_FSX,
    VOL_UUID,
    QuarantineEnv,
    allow_rule,
    deny_rule,
)


def restrict(env: QuarantineEnv, volume: str = VOL_FSX) -> dict:
    """Invoke ``restrict_export_policy`` the way the state machine does."""
    return env.invoke({"action": "restrict_export_policy", "volumeId": volume, "svmId": SVM_FSX})


def restore(env: QuarantineEnv, original: str | None = ORIGINAL_POLICY, volume: str = VOL_FSX) -> dict:
    """Invoke ``restore_export_policy`` the way the state machine does."""
    event = {"action": "restore_export_policy", "volumeId": volume, "svmId": SVM_FSX}
    if original is not None:
        event["originalExportPolicy"] = original
    return env.invoke(event)


def policy_of(env: QuarantineEnv, volume_uuid: str = VOL_UUID) -> str:
    return env.ontap.volumes[volume_uuid]["policy"]


class TestRestrictExportPolicy:
    """Quarantine moves one volume to a deny-all policy and records the policy it had."""

    def test_the_volume_moves_to_the_quarantine_policy_and_its_original_is_recorded(self, quarantine_env):
        result = restrict(quarantine_env)
        assert result["status"] == "quarantined"
        assert result["originalExportPolicy"] == ORIGINAL_POLICY
        assert result["quarantinePolicy"] == QUARANTINE_POLICY
        assert policy_of(quarantine_env) == QUARANTINE_POLICY

    def test_the_result_names_the_resolved_uuids(self, quarantine_env):
        result = restrict(quarantine_env)
        assert (result["volumeUuid"], result["svmUuid"]) == (VOL_UUID, SVM_UUID)

    def test_the_quarantine_policy_has_one_deny_all_rule(self, quarantine_env):
        restrict(quarantine_env)
        policy = quarantine_env.ontap.policy_by_name(QUARANTINE_POLICY)
        assert policy is not None
        assert policy["rules"] == [deny_rule()]

    def test_no_rule_of_any_existing_policy_is_changed(self, quarantine_env):
        before = copy.deepcopy(quarantine_env.ontap.policies)
        restrict(quarantine_env)
        for policy_id, policy in before.items():
            assert quarantine_env.ontap.policies[policy_id] == policy
        assert quarantine_env.ontap.policy_by_name("default")["rules"] == [allow_rule("198.51.100.0/24")]

    def test_nothing_is_deleted(self, quarantine_env):
        restrict(quarantine_env)
        restore(quarantine_env)
        assert quarantine_env.ontap.requests_by("DELETE") == []

    def test_another_volume_of_the_svm_keeps_its_access(self, quarantine_env):
        restrict(quarantine_env)
        assert policy_of(quarantine_env, OTHER_VOL_UUID) == "default"

    def test_the_second_volume_reuses_the_policy(self, quarantine_env):
        restrict(quarantine_env)
        restrict(quarantine_env, OTHER_VOL_FSX)
        names = [p["name"] for p in quarantine_env.ontap.policies.values()]
        assert names.count(QUARANTINE_POLICY) == 1
        assert policy_of(quarantine_env, OTHER_VOL_UUID) == QUARANTINE_POLICY

    def test_a_volume_without_an_export_policy_is_reported_as_not_restricted(self, quarantine_env):
        quarantine_env.ontap.volumes[VOL_UUID]["policy"] = ""
        result = restrict(quarantine_env)
        assert result["status"] == "warning"
        assert "not found" in result["message"].lower()
        assert "originalExportPolicy" not in result
        assert quarantine_env.ontap.requests_by("PATCH") == []

    def test_a_volume_already_in_quarantine_keeps_the_recorded_original_out_of_the_result(self, quarantine_env):
        restrict(quarantine_env)
        second = restrict(quarantine_env)
        assert second["status"] == "already_quarantined"
        assert "originalExportPolicy" not in second
        assert second["message"]
        assert policy_of(quarantine_env) == QUARANTINE_POLICY

    def test_a_quarantine_policy_that_allows_access_stops_the_quarantine(self, quarantine_env):
        quarantine_env.ontap.policies[8589934800] = {
            "name": QUARANTINE_POLICY,
            "svm": SVM_UUID,
            "rules": [deny_rule(), allow_rule(CLIENT_NET)],
        }
        with pytest.raises(ValueError, match="allows access"):
            restrict(quarantine_env)
        assert policy_of(quarantine_env) == ORIGINAL_POLICY

    def test_a_volume_of_another_svm_is_refused(self, quarantine_env):
        quarantine_env.fsx.svms["svm-0aaaaaaaaaaaaaaaa"] = {
            **quarantine_env.fsx.svms[SVM_FSX],
            "StorageVirtualMachineId": "svm-0aaaaaaaaaaaaaaaa",
            "UUID": "0a1b2c3d-2222-4333-8444-5a5b5c5d5e5f",
        }
        event = {"action": "restrict_export_policy", "volumeId": VOL_FSX, "svmId": "svm-0aaaaaaaaaaaaaaaa"}
        with pytest.raises(ValueError, match="does not belong"):
            quarantine_env.invoke(event)
        assert quarantine_env.ontap.requests == []

    def test_the_svm_that_ontap_reports_for_the_volume_must_match(self, quarantine_env):
        quarantine_env.fsx.svms[SVM_FSX]["UUID"] = "0a1b2c3d-2222-4333-8444-5a5b5c5d5e5f"
        with pytest.raises(ValueError, match="SVM"):
            restrict(quarantine_env)
        assert quarantine_env.ontap.requests_by("PATCH") == []


class TestRestoreExportPolicy:
    """Restore moves the volume back to the recorded policy and refuses when it cannot."""

    def test_the_volume_returns_to_the_recorded_policy(self, quarantine_env):
        restrict(quarantine_env)
        result = restore(quarantine_env)
        assert result["status"] == "restored"
        assert result["exportPolicy"] == ORIGINAL_POLICY
        assert policy_of(quarantine_env) == ORIGINAL_POLICY

    def test_the_policy_rules_are_what_they_were(self, quarantine_env):
        before = copy.deepcopy(quarantine_env.ontap.policies)
        restrict(quarantine_env)
        restore(quarantine_env)
        for policy_id, policy in before.items():
            assert quarantine_env.ontap.policies[policy_id] == policy

    def test_restore_without_a_recorded_policy_is_refused(self, quarantine_env):
        restrict(quarantine_env)
        with pytest.raises(ValueError, match="originalExportPolicy"):
            restore(quarantine_env, original=None)
        assert policy_of(quarantine_env) == QUARANTINE_POLICY

    @pytest.mark.parametrize("recorded", ["", "  ", None, QUARANTINE_POLICY, "has space", "x\ny", "a" * 300])
    def test_restore_refuses_an_unusable_recorded_policy(self, quarantine_env, recorded):
        restrict(quarantine_env)
        event = {"action": "restore_export_policy", "volumeId": VOL_FSX, "svmId": SVM_FSX}
        if recorded is not None:
            event["originalExportPolicy"] = recorded
        with pytest.raises(ValueError):
            quarantine_env.invoke(event)
        assert policy_of(quarantine_env) == QUARANTINE_POLICY

    def test_restore_never_opens_access_when_the_recorded_policy_is_gone(self, quarantine_env):
        restrict(quarantine_env)
        del quarantine_env.ontap.policies[8589934600]
        with pytest.raises(ValueError, match="no longer exists"):
            restore(quarantine_env)
        assert policy_of(quarantine_env) == QUARANTINE_POLICY

    def test_a_volume_on_a_third_policy_is_not_overwritten(self, quarantine_env):
        quarantine_env.ontap.volumes[VOL_UUID]["policy"] = "default"
        with pytest.raises(ValueError, match="neither"):
            restore(quarantine_env)
        assert policy_of(quarantine_env) == "default"
        assert quarantine_env.ontap.requests_by("PATCH") == []

    def test_a_volume_already_on_the_recorded_policy_is_left_alone(self, quarantine_env):
        result = restore(quarantine_env)
        assert result["status"] == "restored"
        assert quarantine_env.ontap.requests_by("PATCH") == []

    def test_a_client_match_in_the_event_cannot_add_a_rule(self, quarantine_env):
        restrict(quarantine_env)
        before = copy.deepcopy(quarantine_env.ontap.policies)
        event = {
            "action": "restore_export_policy",
            "volumeId": VOL_FSX,
            "svmId": SVM_FSX,
            "originalExportPolicy": ORIGINAL_POLICY,
            "clientMatch": "0.0.0.0/0",
        }
        quarantine_env.invoke(event)
        assert quarantine_env.ontap.policies == before
        assert quarantine_env.ontap.requests_by("POST")[-1].path.endswith("/export-policies")


class TestResolution:
    """FSx IDs become ONTAP UUIDs, and the management endpoint comes from the file system."""

    def test_ontap_is_asked_with_uuids_only(self, quarantine_env):
        restrict(quarantine_env)
        joined = " ".join(f"{r.path}?{r.query}" for r in quarantine_env.ontap.requests)
        assert "fsvol-" not in joined and "svm-0" not in joined
        assert VOL_UUID in joined and SVM_UUID in joined

    def test_the_management_endpoint_is_the_file_systems_not_the_svms(self, quarantine_env):
        restrict(quarantine_env)
        assert {r.host for r in quarantine_env.ontap.requests} == {MGMT}

    def test_the_fsx_calls_are_the_three_describe_calls(self, quarantine_env):
        restrict(quarantine_env)
        assert set(quarantine_env.fsx.calls) == {
            "DescribeVolumes",
            "DescribeStorageVirtualMachines",
            "DescribeFileSystems",
        }

    def test_an_endpoint_override_in_the_environment_wins(self, quarantine_env, monkeypatch):
        override = "management.fs-0fedcba9876543210.fsx.ap-northeast-1.amazonaws.com"
        monkeypatch.setenv("FSX_MANAGEMENT_ENDPOINT", override)
        quarantine_env.ontap.host = override
        assert restrict(quarantine_env)["status"] == "quarantined"
        assert {r.host for r in quarantine_env.ontap.requests} == {override}
        assert "DescribeFileSystems" not in quarantine_env.fsx.calls

    def test_ontap_uuids_need_no_fsx_call_when_the_endpoint_is_set(self, quarantine_env, monkeypatch):
        monkeypatch.setenv("FSX_MANAGEMENT_ENDPOINT", MGMT)
        result = quarantine_env.invoke(
            {"action": "restrict_export_policy", "volumeUuid": VOL_UUID, "svmUuid": SVM_UUID}
        )
        assert result["status"] == "quarantined"
        assert quarantine_env.fsx.calls == []

    def test_ontap_uuids_without_an_endpoint_name_the_missing_setting(self, quarantine_env):
        with pytest.raises(ValueError, match="FSX_MANAGEMENT_ENDPOINT"):
            quarantine_env.invoke({"action": "restrict_export_policy", "volumeUuid": VOL_UUID, "svmUuid": SVM_UUID})
        assert quarantine_env.ontap.requests == []

    def test_an_endpoint_in_the_event_is_ignored(self, quarantine_env):
        """The credentials go to the endpoint the Lambda resolves, never to one the caller names."""
        event = {
            "action": "restrict_export_policy",
            "volumeId": VOL_FSX,
            "svmId": SVM_FSX,
            "managementEndpoint": "attacker.example.net",
        }
        quarantine_env.invoke(event)
        assert {r.host for r in quarantine_env.ontap.requests} == {MGMT}

    @pytest.mark.parametrize(
        "volume_id",
        ["", "fsvol-123", "../../cluster", "a2564f80-25fb-41e8-9b49", "vol-1", "fsvol-0123456789abcdef0/../x", "x?y=z"],
    )
    def test_a_volume_id_of_neither_kind_is_refused_before_any_call(self, quarantine_env, monkeypatch, volume_id):
        monkeypatch.setenv("FSX_MANAGEMENT_ENDPOINT", MGMT)  # so that only the identifier can be at fault
        with pytest.raises(ValueError):
            quarantine_env.invoke({"action": "restrict_export_policy", "volumeId": volume_id, "svmId": SVM_FSX})
        assert quarantine_env.ontap.requests == []
        assert quarantine_env.secrets.requested == []

    def test_an_svm_id_of_neither_kind_is_refused_before_any_call(self, quarantine_env, monkeypatch):
        monkeypatch.setenv("FSX_MANAGEMENT_ENDPOINT", MGMT)
        with pytest.raises(ValueError):
            quarantine_env.invoke({"action": "restrict_export_policy", "volumeId": VOL_FSX, "svmId": "svm-1&x=y"})
        assert quarantine_env.ontap.requests == []

    def test_a_missing_svm_is_refused_where_the_action_needs_one(self, quarantine_env, monkeypatch):
        monkeypatch.setenv("FSX_MANAGEMENT_ENDPOINT", MGMT)
        with pytest.raises(ValueError, match="svmId"):
            quarantine_env.invoke({"action": "restrict_export_policy", "volumeId": VOL_FSX})
        assert quarantine_env.ontap.requests == []

    def test_the_secret_is_read_by_its_concrete_arn(self, quarantine_env):
        restrict(quarantine_env)
        assert quarantine_env.secrets.requested == [SECRET_ARN]

    def test_an_iam_wildcard_is_not_accepted_as_the_secret(self, quarantine_env, monkeypatch):
        monkeypatch.setenv(
            "FSX_SECRET_ARN",
            "arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:fsxn-cyber-resilience-fsxadmin-*",
        )
        with pytest.raises(ValueError, match="concrete"):
            restrict(quarantine_env)
        assert quarantine_env.secrets.requested == []

    def test_a_missing_secret_setting_is_named(self, quarantine_env, monkeypatch):
        monkeypatch.delenv("FSX_SECRET_ARN")
        with pytest.raises(ValueError, match="FSX_SECRET_ARN"):
            restrict(quarantine_env)

    def test_a_volume_that_fsx_does_not_know_stops_the_action(self, quarantine_env):
        with pytest.raises(ClientError, match="VolumeNotFound"):
            restrict(quarantine_env, "fsvol-0aaaaaaaaaaaaaaaa")
        assert quarantine_env.ontap.requests == []

    def test_a_file_system_without_a_management_endpoint_stops_the_action(self, quarantine_env):
        quarantine_env.fsx.file_systems[FS_ID]["OntapConfiguration"]["Endpoints"] = {}
        with pytest.raises(ValueError, match="management endpoint"):
            restrict(quarantine_env)

    def test_an_unknown_action_is_refused(self, quarantine_env):
        with pytest.raises(ValueError, match="Unknown action"):
            quarantine_env.invoke({"action": "invalid_action"})
        assert quarantine_env.fsx.calls == []


class TestForensicSnapshotAndClone:
    """The snapshot name is unique, and the clone is created in the volume's SVM."""

    def test_two_snapshots_at_the_same_second_get_different_names(self, quarantine_env):
        event = {"action": "create_forensic_snapshot", "volumeId": VOL_FSX, "timestamp": "2026-06-25T10:30:00Z"}
        first = quarantine_env.invoke(event)
        second = quarantine_env.invoke(event)
        assert first["snapshotName"] != second["snapshotName"]
        assert first["snapshotName"].startswith("forensic-2026-06-25T10-30-00")
        assert len(quarantine_env.ontap.volumes[VOL_UUID]["snapshots"]) == 2

    def test_the_clone_is_created_in_the_svm_from_the_named_snapshot(self, quarantine_env):
        quarantine_env.ontap.add_snapshot(VOL_UUID, "forensic-2026-06-25T10:30:00Z-x")
        result = quarantine_env.invoke(
            {
                "action": "create_forensic_clone",
                "volumeId": VOL_FSX,
                "svmId": SVM_FSX,
                "snapshotName": "forensic-2026-06-25T10:30:00Z-x",
            }
        )
        assert result["status"] == "clone_created"
        body = quarantine_env.ontap.requests_by("POST")[-1].body
        assert body["svm"] == {"uuid": SVM_UUID}
        assert body["clone"]["parent_volume"] == {"uuid": VOL_UUID}
        assert body["clone"]["parent_snapshot"] == {"name": "forensic-2026-06-25T10:30:00Z-x"}

    def test_a_clone_without_an_svm_is_refused(self, quarantine_env):
        with pytest.raises(ValueError, match="svmId"):
            quarantine_env.invoke({"action": "create_forensic_clone", "volumeId": VOL_FSX, "snapshotName": "s"})
        assert quarantine_env.ontap.requests == []


class TestLogging:
    """The Lambda logs the action, the identifiers and the status. It never logs the event."""

    def test_extra_event_fields_do_not_reach_the_log(self, quarantine_env, caplog):
        event = {
            "action": "restrict_export_policy",
            "volumeId": VOL_FSX,
            "svmId": SVM_FSX,
            "note": "marker-that-must-not-be-logged",
            "approval": {"approvedBy": "marker-person", "reason": "marker-reason"},
        }
        with caplog.at_level(logging.DEBUG):
            quarantine_env.invoke(event)
        text = "\n".join(r.getMessage() for r in caplog.records)
        assert "marker-" not in text
        assert "restrict_export_policy" in text
        assert VOL_FSX in text
        assert "quarantined" in text

    def test_a_hostile_identifier_cannot_forge_a_log_line(self, quarantine_env, caplog):
        with caplog.at_level(logging.DEBUG), pytest.raises(ValueError):
            quarantine_env.invoke(
                {"action": "restrict_export_policy", "volumeId": "fsvol-1\nINFO forged line", "svmId": SVM_FSX}
            )
        assert all("\n" not in r.getMessage() for r in caplog.records)


class TestInputValidationProperties:
    """What reaches a REST path or a request body is either a well-formed identifier or nothing."""

    SAFE = set("0123456789abcdefABCDEF-fsvolm")

    @given(st.text())
    def test_an_identifier_is_returned_unchanged_or_refused(self, value):
        import quarantine_action as qa

        try:
            result = qa._identifier({"volumeId": value}, "volumeUuid", "volumeId", qa._FSX_VOLUME_ID, required=True)
        except ValueError:
            return
        assert result == value
        assert set(result) <= self.SAFE
        assert "/" not in result and "?" not in result and "&" not in result

    @given(st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=300))
    def test_a_recorded_policy_name_has_no_whitespace_and_is_never_the_quarantine_policy(self, value):
        import quarantine_action as qa

        try:
            result = qa._recorded_policy(value)
        except ValueError:
            return
        assert result == value
        assert result and len(result) <= 256 and result != QUARANTINE_POLICY
        assert not any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in result)

    @given(st.one_of(st.none(), st.integers(), st.lists(st.text()), st.dictionaries(st.text(), st.text())))
    def test_a_non_string_recorded_policy_is_refused(self, value):
        import quarantine_action as qa

        with pytest.raises(ValueError):
            qa._recorded_policy(value)
