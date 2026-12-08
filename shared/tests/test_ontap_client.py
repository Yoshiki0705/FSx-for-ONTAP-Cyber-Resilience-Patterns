"""Unit tests for OntapClient — ONTAP REST API client.

Uses unittest.mock to avoid real network/Secrets Manager calls.
"""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest
from ontap_client import OntapApiError, OntapClient


@pytest.fixture
def mock_credentials():
    """Mock Secrets Manager response for fsxadmin credentials."""
    return {"username": "fsxadmin", "password": "test-password-123"}


@pytest.fixture
def client(mock_credentials):
    """Create an OntapClient with mocked credentials."""
    with patch("ontap_client.boto3.client") as mock_boto:
        mock_sm = MagicMock()
        mock_sm.get_secret_value.return_value = {
            "SecretString": json.dumps(mock_credentials),
        }
        mock_boto.return_value = mock_sm
        return OntapClient(
            management_endpoint="management.fs-0123456789abcdef0.fsx.ap-northeast-1.amazonaws.com",
            secret_arn="arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:test-secret",
        )


def _json_response(status: int, payload: dict) -> MagicMock:
    """Return a mock HTTP response with a JSON body."""
    response = MagicMock()
    response.status = status
    response.data = json.dumps(payload).encode()
    return response


class TestOntapClientInit:
    """Tests for OntapClient initialization."""

    def test_base_url(self, client):
        expected = "https://management.fs-0123456789abcdef0.fsx.ap-northeast-1.amazonaws.com/api"
        assert client._base_url == expected

    def test_auth_headers_contain_basic(self, client):
        headers = client._auth_headers
        assert "Authorization" in headers
        assert headers["Authorization"].startswith("Basic ")
        assert headers["Content-Type"] == "application/json"

    def test_credentials_loaded(self, client):
        assert client._credentials["username"] == "fsxadmin"
        assert client._credentials["password"] == "test-password-123"


class TestOntapApiError:
    """Tests for OntapApiError exception class."""

    def test_str_representation(self):
        error = OntapApiError(status_code=404, message="Not found", target="/api/test")
        assert "404" in str(error)
        assert "Not found" in str(error)
        assert "/api/test" in str(error)

    def test_default_target(self):
        error = OntapApiError(status_code=500, message="Server error")
        assert error.target == ""


class TestVolumeOperations:
    """Tests for volume-related API operations."""

    def test_list_volumes(self, client):
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.data = json.dumps(
            {
                "records": [
                    {"name": "vol1", "uuid": "uuid-1", "svm": {"name": "svm-prod"}},
                    {"name": "vol2", "uuid": "uuid-2", "svm": {"name": "svm-prod"}},
                ]
            }
        ).encode()

        client._http.request = MagicMock(return_value=mock_response)
        volumes = client.list_volumes(svm_name="svm-prod")

        assert len(volumes) == 2
        assert volumes[0]["name"] == "vol1"
        # Verify SVM filter was applied
        call_args = client._http.request.call_args
        assert "svm.name=svm-prod" in call_args[0][1]

    def test_list_volumes_no_filter(self, client):
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.data = json.dumps({"records": []}).encode()

        client._http.request = MagicMock(return_value=mock_response)
        volumes = client.list_volumes()

        assert volumes == []
        call_args = client._http.request.call_args
        assert "svm.name" not in call_args[0][1]

    def test_get_volume(self, client):
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.data = json.dumps({"name": "vol1", "uuid": "uuid-1", "state": "online"}).encode()

        client._http.request = MagicMock(return_value=mock_response)
        volume = client.get_volume("uuid-1")

        assert volume["name"] == "vol1"
        assert volume["state"] == "online"

    def test_create_snapshot(self, client):
        """The result carries the snapshot's own UUID (read back by name), not the job's."""
        client._http.request = MagicMock(
            side_effect=[
                _json_response(201, {"uuid": "job-uuid-9"}),
                _json_response(200, {"records": [{"uuid": "snap-uuid-1", "name": "forensic-snap-001"}]}),
            ]
        )
        result = client.create_snapshot("vol-uuid-1", "forensic-snap-001")
        assert result == {"uuid": "snap-uuid-1", "name": "forensic-snap-001", "job": "job-uuid-9"}
        post, lookup = client._http.request.call_args_list
        assert post[0][0] == "POST" and "/storage/volumes/vol-uuid-1/snapshots" in post[0][1]
        assert lookup[0][0] == "GET"
        assert "/storage/volumes/vol-uuid-1/snapshots?name=forensic-snap-001&fields=uuid,name" in lookup[0][1]

    def test_create_clone(self, client):
        """The result carries the clone volume's own UUID (read back by name), not the job's."""
        client._http.request = MagicMock(
            side_effect=[
                _json_response(201, {"uuid": "job-uuid-9"}),
                _json_response(200, {"records": [{"uuid": "clone-uuid-1", "name": "forensic-clone"}]}),
            ]
        )
        result = client.create_clone(
            svm_uuid="svm-uuid-1",
            parent_volume_uuid="vol-uuid-1",
            clone_name="forensic-clone",
            snapshot_uuid="snap-uuid-1",
        )
        assert result == {"uuid": "clone-uuid-1", "name": "forensic-clone", "job": "job-uuid-9"}
        post, lookup = client._http.request.call_args_list
        body = json.loads(post[1]["body"])
        assert body["clone"]["is_flexclone"] is True
        assert body["clone"]["parent_snapshot"]["uuid"] == "snap-uuid-1"
        assert lookup[0][0] == "GET"
        assert "/storage/volumes?name=forensic-clone&svm.uuid=svm-uuid-1&fields=uuid,name" in lookup[0][1]

    def test_create_clone_with_snapshot_name(self, client):
        """The parent snapshot can be named; ONTAP REST accepts ``parent_snapshot.name``."""
        client._http.request = MagicMock(
            side_effect=[
                _json_response(201, {"uuid": "job-uuid-9"}),
                _json_response(200, {"records": [{"uuid": "clone-uuid-1", "name": "forensic-clone"}]}),
            ]
        )
        client.create_clone(
            svm_uuid="svm-uuid-1",
            parent_volume_uuid="vol-uuid-1",
            clone_name="forensic-clone",
            snapshot_name="forensic-2026-06-25T10:30:00Z",
        )
        body = json.loads(client._http.request.call_args_list[0][1]["body"])
        assert body["clone"]["parent_snapshot"] == {"name": "forensic-2026-06-25T10:30:00Z"}

    @pytest.mark.parametrize("records", [[], [{"uuid": "a", "name": "n"}, {"uuid": "b", "name": "n"}]])
    def test_create_clone_raises_when_the_lookup_is_not_exactly_one_record(self, client, records):
        client._http.request = MagicMock(
            side_effect=[_json_response(201, {"uuid": "job-uuid-9"}), _json_response(200, {"records": records})]
        )
        with pytest.raises(OntapApiError) as exc_info:
            client.create_clone(svm_uuid="s", parent_volume_uuid="v", clone_name="n", snapshot_name="snap")
        assert exc_info.value.status_code == 404
        assert f"{len(records)} records" in exc_info.value.message

    @pytest.mark.parametrize("records", [[], [{"uuid": "a", "name": "n"}, {"uuid": "b", "name": "n"}]])
    def test_create_snapshot_raises_when_the_lookup_is_not_exactly_one_record(self, client, records):
        client._http.request = MagicMock(
            side_effect=[_json_response(201, {"uuid": "job-uuid-9"}), _json_response(200, {"records": records})]
        )
        with pytest.raises(OntapApiError) as exc_info:
            client.create_snapshot("vol-uuid-1", "n")
        assert exc_info.value.status_code == 404
        assert f"{len(records)} records" in exc_info.value.message

    def test_the_job_uuid_is_never_returned_as_the_object_uuid(self, client):
        client._http.request = MagicMock(
            side_effect=[
                _json_response(201, {"uuid": "job-uuid-9"}),
                _json_response(200, {"records": [{"uuid": "clone-uuid-1", "name": "c"}]}),
            ]
        )
        result = client.create_clone(svm_uuid="s", parent_volume_uuid="v", clone_name="c", snapshot_name="snap")
        assert result["uuid"] != "job-uuid-9" and result["job"] == "job-uuid-9"


class TestArpOperations:
    """Tests for ARP (Autonomous Ransomware Protection) operations."""

    @staticmethod
    def _responses(client, *states):
        """Return one mock response per state, in order.

        Args:
            client: Client whose transport is replaced.
            states: ARP states the successive calls should report.
        """
        mocks = []
        for state in states:
            response = MagicMock()
            response.status = 200
            response.data = json.dumps({"state": state}).encode()
            mocks.append(response)
        client._http.request = MagicMock(side_effect=mocks)

    def test_enable_arp_reads_the_state_back(self, client):
        """The PATCH is followed by a GET, and the GET is what gets reported."""
        self._responses(client, "enabled", "enabled")

        result = client.enable_arp("vol-uuid-1", state="enabled")

        assert result["state"] == "enabled"
        assert result["requested"] == "enabled"
        assert result["differs"] is False
        methods = [call[0][0] for call in client._http.request.call_args_list]
        assert methods == ["PATCH", "GET"]
        body = json.loads(client._http.request.call_args_list[0][1]["body"])
        assert body["state"] == "enabled"

    def test_a_dry_run_request_that_lands_as_enabled_is_reported_as_enabled(self, client):
        """ARP/AI has no learning period: dry_run returns 200 and lands as enabled.

        Measured 2026-08-15 on ONTAP 9.18.1P3D1. Echoing the request would report a volume
        that is actively protecting as still learning, so the difference is surfaced.
        """
        self._responses(client, "dry_run", "enabled")

        result = client.enable_arp("vol-uuid-1", state="dry_run")

        assert result["state"] == "enabled"
        assert result["requested"] == "dry_run"
        assert result["differs"] is True

    def test_hyphen_and_underscore_spellings_compare_equal(self, client):
        """REST returns underscores and the CLI prints hyphens; neither is a difference."""
        self._responses(client, "disable_in_progress", "disable-in-progress")

        result = client.enable_arp("vol-uuid-1", state="disable_in_progress")

        assert result["differs"] is False

    def test_get_arp_status(self, client):
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.data = json.dumps(
            {
                "state": "enabled",
                "suspect_files": [],
            }
        ).encode()

        client._http.request = MagicMock(return_value=mock_response)
        result = client.get_arp_status("vol-uuid-1")

        assert result["state"] == "enabled"


class TestFpolicyOperations:
    """Tests for FPolicy operations."""

    def test_create_fpolicy_engine(self, client):
        mock_response = MagicMock()
        mock_response.status = 201
        mock_response.data = json.dumps({"name": "vscan-engine"}).encode()

        client._http.request = MagicMock(return_value=mock_response)
        result = client.create_fpolicy_engine(
            svm_uuid="svm-uuid-1",
            name="vscan-engine",
            primary_servers=["10.0.3.10"],
            port=1344,
        )

        assert result["name"] == "vscan-engine"
        call_args = client._http.request.call_args
        body = json.loads(call_args[1]["body"])
        assert body["primary_servers"] == ["10.0.3.10"]
        assert body["port"] == 1344
        assert body["type"] == "synchronous"

    def test_create_fpolicy_event(self, client):
        mock_response = MagicMock()
        mock_response.status = 201
        mock_response.data = json.dumps({"name": "write-event"}).encode()

        client._http.request = MagicMock(return_value=mock_response)
        result = client.create_fpolicy_event(
            svm_uuid="svm-uuid-1",
            name="write-event",
            file_operations={"write": True, "create": True},
            protocol="cifs",
        )

        assert result["name"] == "write-event"
        call_args = client._http.request.call_args
        body = json.loads(call_args[1]["body"])
        assert body["file_operations"]["write"] is True
        assert body["protocol"] == "cifs"

    def test_create_fpolicy_policy(self, client):
        mock_response = MagicMock()
        mock_response.status = 201
        mock_response.data = json.dumps({"name": "malware-scan"}).encode()

        client._http.request = MagicMock(return_value=mock_response)
        result = client.create_fpolicy_policy(
            svm_uuid="svm-uuid-1",
            name="malware-scan",
            engine_name="vscan-engine",
            events=["write-event"],
            is_mandatory=False,
        )

        assert result["name"] == "malware-scan"
        call_args = client._http.request.call_args
        body = json.loads(call_args[1]["body"])
        assert body["engine"]["name"] == "vscan-engine"
        assert body["mandatory"] is False


class _FakeRest:
    """A route-based stand-in for the HTTP layer: ``(method, path)`` -> list of responses, in order.

    Every request is recorded, so a test can check the paths and bodies the client sends.
    """

    def __init__(self, routes: dict[tuple[str, str], list[tuple[int, dict]]]) -> None:
        self.routes = {key: list(value) for key, value in routes.items()}
        self.sent: list[tuple[str, str, dict | None]] = []

    def request(self, method, url, headers=None, body=None, **_):
        path = url.split("/api", 1)[1]
        self.sent.append((method, path, json.loads(body.decode()) if body else None))
        key = (method, path.split("?", 1)[0] if (method, path.split("?", 1)[0]) in self.routes else path)
        if key not in self.routes or not self.routes[key]:
            raise AssertionError(f"unexpected request {method} {path}")
        status, payload = self.routes[key].pop(0)
        response = MagicMock()
        response.status = status
        response.data = json.dumps(payload).encode()
        return response

    def methods(self) -> list[str]:
        return [m for m, _, _ in self.sent]


DENY_RULE = {
    "clients": [{"match": "0.0.0.0/0"}],
    "ro_rule": ["never"],
    "rw_rule": ["never"],
    "superuser": ["none"],
    "protocols": ["any"],
}
SVM = "3f2b9a10-5c3e-4d7a-8f10-0a1b2c3d4e5f"
VOL = "a2564f80-25fb-41e8-9b49-44de2600991f"
POLICY_LIST = f"/protocols/nfs/export-policies?svm.uuid={SVM}&name=fsxn-quarantine-deny-all"


class TestVolumeExportPolicy:
    """The quarantine moves one volume to a deny-all policy and back. It never edits rules."""

    def test_reads_the_volume_policy_name(self, client):
        fake = _FakeRest(
            {
                ("GET", f"/storage/volumes/{VOL}"): [
                    (
                        200,
                        {
                            "uuid": VOL,
                            "name": "projects",
                            "svm": {"uuid": SVM, "name": "svm1"},
                            "nas": {"export_policy": {"name": "app-data-policy", "id": 8589934600}},
                        },
                    )
                ]
            }
        )
        client._http = fake
        result = client.get_volume_export_policy(VOL)
        assert result == {"volume_name": "projects", "svm_uuid": SVM, "export_policy": "app-data-policy"}
        assert fake.sent[0][1].startswith(f"/storage/volumes/{VOL}?fields=")
        assert "nas.export_policy" in fake.sent[0][1]

    def test_a_volume_without_nas_fields_has_no_policy_name(self, client):
        client._http = _FakeRest({("GET", f"/storage/volumes/{VOL}"): [(200, {"uuid": VOL, "name": "lun-vol"})]})
        assert client.get_volume_export_policy(VOL)["export_policy"] == ""

    def test_sets_the_policy_with_one_patch_on_the_volume(self, client):
        fake = _FakeRest({("PATCH", f"/storage/volumes/{VOL}"): [(200, {})]})
        client._http = fake
        client.set_volume_export_policy(VOL, "fsxn-quarantine-deny-all")
        assert fake.sent == [
            ("PATCH", f"/storage/volumes/{VOL}", {"nas": {"export_policy": {"name": "fsxn-quarantine-deny-all"}}})
        ]

    def test_creates_the_deny_all_policy_with_its_rule_in_one_request(self, client):
        fake = _FakeRest(
            {
                ("GET", "/protocols/nfs/export-policies"): [
                    (200, {"records": []}),
                    (200, {"records": [{"id": 8589934700, "name": "fsxn-quarantine-deny-all"}]}),
                ],
                ("POST", "/protocols/nfs/export-policies"): [(201, {})],
            }
        )
        client._http = fake
        policy = client.ensure_deny_all_export_policy(SVM, "fsxn-quarantine-deny-all")
        assert policy["id"] == 8589934700
        post = next(s for s in fake.sent if s[0] == "POST")
        assert post[2] == {"name": "fsxn-quarantine-deny-all", "svm": {"uuid": SVM}, "rules": [DENY_RULE]}
        assert "DELETE" not in fake.methods()

    def test_a_policy_created_by_a_concurrent_run_is_reused_not_an_error(self, client):
        """Two quarantines in one SVM can both see no policy; the loser of the POST must carry on."""
        fake = _FakeRest(
            {
                ("GET", "/protocols/nfs/export-policies"): [
                    (200, {"records": []}),
                    (200, {"records": [{"id": 8589934700, "name": "fsxn-quarantine-deny-all"}]}),
                ],
                ("POST", "/protocols/nfs/export-policies"): [(409, {"error": {"message": "duplicate entry"}})],
                ("GET", "/protocols/nfs/export-policies/8589934700/rules"): [
                    (200, {"records": [{"index": 1, **DENY_RULE}]})
                ],
            }
        )
        client._http = fake
        assert client.ensure_deny_all_export_policy(SVM, "fsxn-quarantine-deny-all")["id"] == 8589934700
        assert "DELETE" not in fake.methods()

    def test_a_failed_create_with_no_policy_behind_it_is_still_an_error(self, client):
        fake = _FakeRest(
            {
                ("GET", "/protocols/nfs/export-policies"): [(200, {"records": []}), (200, {"records": []})],
                ("POST", "/protocols/nfs/export-policies"): [(400, {"error": {"message": "invalid svm"}})],
            }
        )
        client._http = fake
        with pytest.raises(OntapApiError, match="invalid svm"):
            client.ensure_deny_all_export_policy(SVM, "fsxn-quarantine-deny-all")

    def test_reuses_an_existing_deny_all_policy_without_writing(self, client):
        fake = _FakeRest(
            {
                ("GET", "/protocols/nfs/export-policies"): [
                    (200, {"records": [{"id": 8589934700, "name": "fsxn-quarantine-deny-all"}]})
                ],
                ("GET", "/protocols/nfs/export-policies/8589934700/rules"): [
                    (200, {"records": [{"index": 1, **DENY_RULE}]})
                ],
            }
        )
        client._http = fake
        assert client.ensure_deny_all_export_policy(SVM, "fsxn-quarantine-deny-all")["id"] == 8589934700
        assert set(fake.methods()) == {"GET"}

    def test_refuses_to_reuse_a_policy_that_allows_access(self, client):
        allow = {**DENY_RULE, "clients": [{"match": "192.0.2.0/24"}], "ro_rule": ["sys"], "rw_rule": ["sys"]}
        fake = _FakeRest(
            {
                ("GET", "/protocols/nfs/export-policies"): [
                    (200, {"records": [{"id": 8589934700, "name": "fsxn-quarantine-deny-all"}]})
                ],
                ("GET", "/protocols/nfs/export-policies/8589934700/rules"): [
                    (200, {"records": [{"index": 1, **DENY_RULE}, {"index": 2, **allow}]})
                ],
            }
        )
        client._http = fake
        with pytest.raises(ValueError, match="allows access"):
            client.ensure_deny_all_export_policy(SVM, "fsxn-quarantine-deny-all")
        assert set(fake.methods()) == {"GET"}

    def test_a_rule_whose_fields_are_not_reported_is_not_taken_as_a_deny(self, client):
        client._http = _FakeRest(
            {
                ("GET", "/protocols/nfs/export-policies"): [
                    (200, {"records": [{"id": 8589934700, "name": "fsxn-quarantine-deny-all"}]})
                ],
                ("GET", "/protocols/nfs/export-policies/8589934700/rules"): [(200, {"records": [{"index": 1}]})],
            }
        )
        with pytest.raises(ValueError, match="allows access"):
            client.ensure_deny_all_export_policy(SVM, "fsxn-quarantine-deny-all")

    def test_an_existing_policy_without_rules_gets_the_deny_rule(self, client):
        fake = _FakeRest(
            {
                ("GET", "/protocols/nfs/export-policies"): [
                    (200, {"records": [{"id": 8589934700, "name": "fsxn-quarantine-deny-all"}]})
                ],
                ("GET", "/protocols/nfs/export-policies/8589934700/rules"): [(200, {"records": []})],
                ("POST", "/protocols/nfs/export-policies/8589934700/rules"): [(201, {})],
            }
        )
        client._http = fake
        client.ensure_deny_all_export_policy(SVM, "fsxn-quarantine-deny-all")
        assert fake.sent[-1] == ("POST", "/protocols/nfs/export-policies/8589934700/rules", DENY_RULE)

    def test_the_client_has_no_operation_that_rewrites_the_rules_of_a_policy(self):
        """The old operations deleted every rule of a policy and created a permissive one."""
        assert not hasattr(OntapClient, "restrict_export_policy")
        assert not hasattr(OntapClient, "restore_export_policy")

    def test_policy_names_are_url_encoded_in_the_lookup(self, client):
        fake = _FakeRest({("GET", "/protocols/nfs/export-policies"): [(200, {"records": []})]})
        client._http = fake
        client.get_export_policy(SVM, "a&svm.name=other")
        assert "&name=a%26svm.name%3Dother" in fake.sent[0][1]
        assert fake.sent[0][1].count("&name=") == 1

    def test_clone_body_names_the_svm_and_the_parent_volume(self, client):
        fake = _FakeRest(
            {
                ("POST", "/storage/volumes"): [(201, {"uuid": "job-1"})],
                ("GET", "/storage/volumes"): [(200, {"records": [{"uuid": "c1", "name": "forensic_clone_1"}]})],
            }
        )
        client._http = fake
        client.create_clone(svm_uuid=SVM, parent_volume_uuid=VOL, clone_name="forensic_clone_1", snapshot_name="snap")
        body = fake.sent[0][2]
        assert body["svm"] == {"uuid": SVM}
        assert body["clone"]["parent_volume"] == {"uuid": VOL}
        assert body["clone"]["parent_snapshot"] == {"name": "snap"}


class TestErrorHandling:
    """Tests for error handling and async job polling."""

    def test_api_error_on_4xx(self, client):
        mock_response = MagicMock()
        mock_response.status = 404
        mock_response.data = json.dumps({"error": {"message": "Volume not found"}}).encode()

        client._http.request = MagicMock(return_value=mock_response)

        with pytest.raises(OntapApiError) as exc_info:
            client.get_volume("nonexistent-uuid")

        assert exc_info.value.status_code == 404
        assert "Volume not found" in exc_info.value.message

    def test_api_error_on_5xx(self, client):
        mock_response = MagicMock()
        mock_response.status = 500
        mock_response.data = json.dumps({"error": {"message": "Internal error"}}).encode()

        client._http.request = MagicMock(return_value=mock_response)

        with pytest.raises(OntapApiError) as exc_info:
            client.list_svms()

        assert exc_info.value.status_code == 500

    def test_async_job_polling_success(self, client):
        # Initial 202 response with job link
        async_response = MagicMock()
        async_response.status = 202
        async_response.data = json.dumps(
            {
                "job": {
                    "_links": {"self": {"href": "/api/cluster/jobs/job-uuid-1"}},
                }
            }
        ).encode()

        # Polling response: running
        running_response = MagicMock()
        running_response.status = 200
        running_response.data = json.dumps({"state": "running"}).encode()

        # Polling response: success
        success_response = MagicMock()
        success_response.status = 200
        success_response.data = json.dumps({"state": "success", "result": "done"}).encode()

        lookup_response = _json_response(200, {"records": [{"uuid": "snap-uuid", "name": "snap-name"}]})
        client._http.request = MagicMock(
            side_effect=[async_response, running_response, success_response, lookup_response]
        )

        with patch("ontap_client.time.sleep") as sleep:
            result = client.create_snapshot("vol-uuid", "snap-name")

        # The job finished; the result is the snapshot read back by name.
        assert result["uuid"] == "snap-uuid" and result["name"] == "snap-name"
        # The wait starts short and doubles: 0.25 s, then 0.5 s.
        assert [c.args[0] for c in sleep.call_args_list] == [0.25, 0.5]

    def test_job_polling_backoff_is_capped_at_the_poll_interval(self, client):
        job = {"job": {"_links": {"self": {"href": "/api/cluster/jobs/j"}}}}
        responses = [_json_response(200, {"state": "running"})] * 6 + [_json_response(200, {"state": "success"})]
        client._http.request = MagicMock(side_effect=responses)
        with patch("ontap_client.time.sleep") as sleep:
            result = client._poll_job(_json_response(202, job))
        assert result["state"] == "success"
        assert [c.args[0] for c in sleep.call_args_list] == [0.25, 0.5, 1.0, 2.0, 2.0, 2.0, 2.0]

    def test_job_polling_gives_up_after_the_two_minute_deadline(self, client):
        job = {"job": {"_links": {"self": {"href": "/api/cluster/jobs/j"}}}}
        client._http.request = MagicMock(return_value=_json_response(200, {"state": "running"}))
        clock = iter([0.0, 10.0, 60.0, 119.0, 121.0])
        with patch("ontap_client.time.sleep"), patch("ontap_client.time.monotonic", side_effect=lambda: next(clock)):
            with pytest.raises(OntapApiError) as exc_info:
                client._poll_job(_json_response(202, job))
        assert exc_info.value.status_code == 408
        assert client._http.request.call_count == 3

    def test_async_job_polling_failure(self, client):
        async_response = MagicMock()
        async_response.status = 202
        async_response.data = json.dumps(
            {
                "job": {
                    "_links": {"self": {"href": "/api/cluster/jobs/job-uuid-2"}},
                }
            }
        ).encode()

        failure_response = MagicMock()
        failure_response.status = 200
        failure_response.data = json.dumps(
            {
                "state": "failure",
                "error": {"message": "Disk full"},
            }
        ).encode()

        client._http.request = MagicMock(side_effect=[async_response, failure_response])

        with patch("ontap_client.time.sleep"):
            with pytest.raises(OntapApiError) as exc_info:
                client.create_snapshot("vol-uuid", "snap-name")

        assert "Disk full" in exc_info.value.message


class TestSvmOperations:
    """Tests for SVM operations."""

    def test_list_svms(self, client):
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.data = json.dumps(
            {
                "records": [
                    {"name": "svm-prod", "uuid": "svm-uuid-1", "state": "running"},
                    {"name": "svm-audit", "uuid": "svm-uuid-2", "state": "running"},
                ]
            }
        ).encode()

        client._http.request = MagicMock(return_value=mock_response)
        svms = client.list_svms()

        assert len(svms) == 2
        assert svms[0]["name"] == "svm-prod"

    def test_get_svm(self, client):
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.data = json.dumps({"name": "svm-prod", "uuid": "svm-uuid-1", "state": "running"}).encode()

        client._http.request = MagicMock(return_value=mock_response)
        svm = client.get_svm("svm-uuid-1")

        assert svm["name"] == "svm-prod"
        assert svm["state"] == "running"
