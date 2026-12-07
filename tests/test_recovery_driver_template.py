"""Driver instance (M2 onward): the IAM boundary, the artifact bucket and the direct ONTAP connection mode.

The role must read exactly one secret, named by the ``FsxAdminSecretArn`` parameter. These checks read the
template from disk; cfn-lint and cfn-guard do not look at the secret scope.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from benchmarks.recovery import driver_ctl
from benchmarks.recovery import m0_capability as m0
from benchmarks.recovery import ontap as ontap_mod

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "templates" / "recovery-measurement-driver.yaml"
CLIENT_TEMPLATE = ROOT / "templates" / "recovery-measurement-client.yaml"
FS_ID = "fs-0123456789abcdef0"
FINGERPRINT = "ab" * 32
SECRET_ARN = "arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:test-fsxadmin-AbCdEf"  # noqa: S105 - placeholder ARN


class _Loader(yaml.SafeLoader):
    """Safe loader that keeps CloudFormation short-form tags as plain dicts."""


def _construct(loader: yaml.Loader, suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return {suffix: loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode):
        return {suffix: loader.construct_sequence(node, deep=True)}
    return {suffix: loader.construct_mapping(node, deep=True)}


_Loader.add_multi_constructor("!", _construct)


@pytest.fixture(scope="module")
def template() -> dict:
    return yaml.load(TEMPLATE.read_text(encoding="utf-8"), Loader=_Loader)  # noqa: S506


def _statements(template: dict) -> list[dict]:
    out: list[dict] = []
    for policy in template["Resources"]["DriverRole"]["Properties"]["Policies"]:
        out += policy["PolicyDocument"]["Statement"]
    return out


def _actions(stmt: dict) -> list[str]:
    a = stmt["Action"]
    return [a] if isinstance(a, str) else list(a)


# -- IAM least privilege --------------------------------------------------------------------------------------------
def test_secret_read_is_granted_on_the_one_arn_parameter_only(template: dict) -> None:
    granting = [s for s in _statements(template) if s["Effect"] == "Allow" and any(a.lower().startswith("secretsmanager:") or a in {"*", "secretsmanager:*"} for a in _actions(s))]
    assert granting, "the driver must be able to read its secret"
    for stmt in granting:
        assert stmt["Resource"] == {"Ref": "FsxAdminSecretArn"}, stmt
        assert set(_actions(stmt)) <= {"secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"}
    assert not [s for s in _statements(template) if s["Effect"] == "Allow" and "secretsmanager:ListSecrets" in _actions(s)]


def test_the_secret_parameter_accepts_only_a_full_secret_arn(template: dict) -> None:
    import re

    pattern = template["Parameters"]["FsxAdminSecretArn"]["AllowedPattern"]
    assert re.fullmatch(pattern, SECRET_ARN)
    for bad in ("*", "arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:*", "fsx-ontap-fsxadmin-credentials", ""):
        assert not re.fullmatch(pattern, bad)


def test_no_statement_grants_a_wildcard_action_or_credential_reach(template: dict) -> None:
    for stmt in _statements(template):
        if stmt["Effect"] != "Allow":
            continue
        for action in _actions(stmt):
            assert action != "*" and not action.endswith(":*"), action
            assert not action.startswith(("iam:", "kms:", "sts:AssumeRole", "cloudformation:Create", "cloudformation:Delete", "cloudformation:Update")), action


def test_wildcard_resource_is_for_read_only_actions(template: dict) -> None:
    for stmt in _statements(template):
        if stmt["Effect"] == "Allow" and stmt["Resource"] == "*":
            for action in _actions(stmt):
                assert action.split(":", 1)[1].startswith(("Describe", "Get", "List")), action


def test_fsx_writes_are_limited_by_the_measurement_tag(template: dict) -> None:
    writes = [s for s in _statements(template) if s["Effect"] == "Allow" and any(a.startswith("fsx:") and not a.split(":")[1].startswith("Describe") for a in _actions(s))]
    assert writes
    for stmt in writes:
        cond = json.dumps(stmt.get("Condition", {}))
        res = json.dumps(stmt["Resource"])
        if "MeasurementId" in cond:
            continue
        # without the tag condition: only the existing parents of a new volume (the file system, SVMs)
        assert "volume/" not in res and "backup/" not in res, stmt
        assert all(a in {"fsx:CreateVolume", "fsx:CreateVolumeFromBackup"} for a in _actions(stmt)), stmt


def test_restoring_or_backing_up_needs_the_source_to_carry_the_measurement_tag(template: dict) -> None:
    # The first live restores were refused on the backup, then on the SVM: a request-tag condition does not apply to
    # existing resources, so each existing resource is authorised on its own tag or as a parent.
    tagged = [s for s in _statements(template) if s["Effect"] == "Allow" and "aws:ResourceTag/MeasurementId" in json.dumps(s.get("Condition", {})) and any(a.startswith("fsx:Create") for a in _actions(s))]
    assert tagged and {"fsx:CreateVolumeFromBackup", "fsx:CreateBackup"} <= {a for s in tagged for a in _actions(s)}


def test_client_control_is_limited_to_the_tagged_client_and_never_the_driver(template: dict) -> None:
    stmts = _statements(template)
    for stmt in stmts:
        acts = _actions(stmt)
        if stmt["Effect"] == "Allow" and any(a in {"ec2:StartInstances", "ec2:StopInstances"} for a in acts):
            cond = json.dumps(stmt["Condition"])
            assert "MeasurementId" in cond and "measurement-client" in cond
        if stmt["Effect"] == "Allow" and acts == ["ssm:SendCommand"] and "instance/" in json.dumps(stmt["Resource"]):
            cond = json.dumps(stmt["Condition"])
            assert "MeasurementId" in cond and "measurement-client" in cond
    deny = [s for s in stmts if s["Effect"] == "Deny"]
    assert any("ec2:StopInstances" in _actions(s) and "measurement-driver" in json.dumps(s["Condition"]) for s in deny)


_DRIVER_MANAGED_POLICIES = frozenset({
    "DriverRebuildManagedPolicy", "DriverSnapMirrorStackManagedPolicy", "DriverSnapMirrorManagedPolicy", "DriverRestoreTestingManagedPolicy",
    "DriverPeerTeardownManagedPolicy", "DriverCrossFsManagedPolicy", "ForensicsManagedPolicy", "ForensicsPeerReadManagedPolicy",
})


def _driver_attached(template: dict) -> dict[str, dict]:
    return {
        k: v for k, v in template["Resources"].items()
        if v["Type"] in ("AWS::IAM::ManagedPolicy", "AWS::IAM::Policy") and v["Properties"]["Roles"] == [{"Ref": "DriverRole"}]
    }


def test_role_carries_the_ssm_core_and_exactly_the_expected_managed_policies(template: dict) -> None:
    managed = template["Resources"]["DriverRole"]["Properties"]["ManagedPolicyArns"]
    assert len(managed) == 1 and "AmazonSSMManagedInstanceCore" in json.dumps(managed)
    attached = _driver_attached(template)
    assert set(attached) == _DRIVER_MANAGED_POLICIES
    assert all(v["Type"] == "AWS::IAM::ManagedPolicy" for v in attached.values())  # no further inline policy on the role
    assert 1 + len(attached) <= 10  # the IAM quota is 10 managed policies per role


def _compact(doc: Any) -> int:
    return len(json.dumps(doc, separators=(",", ":")))


def test_the_policy_sizes_stay_below_the_iam_limits(template: dict) -> None:
    inline = template["Resources"]["DriverRole"]["Properties"]["Policies"]
    assert sum(_compact(p["PolicyDocument"]) for p in inline) < 10240  # inline total per role
    for name, res in _driver_attached(template).items():
        assert _compact(res["Properties"]["PolicyDocument"]) < 6144, name  # per managed policy


def test_the_client_template_marks_the_instance_the_driver_may_control() -> None:
    client = yaml.load(CLIENT_TEMPLATE.read_text(encoding="utf-8"), Loader=_Loader)  # noqa: S506
    tags = {t["Key"]: t["Value"] for t in client["Resources"]["ClientInstance"]["Properties"]["Tags"]}
    assert tags["Role"] == "measurement-client"
    managed = client["Resources"]["ClientRole"]["Properties"]["ManagedPolicyArns"]
    assert len(managed) == 1 and "Policies" not in client["Resources"]["ClientRole"]["Properties"]


# -- bucket and instance --------------------------------------------------------------------------------------------
def test_artifact_bucket_is_private_encrypted_expiring_and_removed_with_the_stack(template: dict) -> None:
    bucket = template["Resources"]["ArtifactBucket"]
    assert bucket["DeletionPolicy"] == "Delete"
    props = bucket["Properties"]
    assert props["BucketEncryption"]["ServerSideEncryptionConfiguration"][0]["ServerSideEncryptionByDefault"]["SSEAlgorithm"] == "AES256"
    assert all(v is True for v in props["PublicAccessBlockConfiguration"].values()) and len(props["PublicAccessBlockConfiguration"]) == 4
    assert props["LifecycleConfiguration"]["Rules"][0]["Status"] == "Enabled"
    assert "ExpirationInDays" in props["LifecycleConfiguration"]["Rules"][0]
    policy = json.dumps(template["Resources"]["ArtifactBucketPolicy"])
    assert "aws:SecureTransport" in policy and "Deny" in policy


def test_driver_instance_is_tagged_and_hardened(template: dict) -> None:
    inst = template["Resources"]["DriverInstance"]["Properties"]
    tags = {t["Key"] for t in inst["Tags"]}
    assert {"Project", "Layer", "Component", "MeasurementId", "Role", "Teardown"} <= tags
    assert inst["MetadataOptions"]["HttpTokens"] == "required"
    assert inst["BlockDeviceMappings"][0]["Ebs"]["Encrypted"] is True
    assert not [r for r in template["Resources"].values() if r["Type"] in {"AWS::EC2::VPC", "AWS::EC2::Subnet", "AWS::EC2::SecurityGroup"}]


# -- direct connection mode -----------------------------------------------------------------------------------------
MGMT = f"management.{FS_ID}.fsx.ap-northeast-1.amazonaws.com"


def test_direct_pool_goes_to_the_fsx_management_name_on_443_with_the_pin() -> None:
    pool = ontap_mod.build_direct_pool(MGMT, FINGERPRINT)
    assert (pool.host, pool.port) == (MGMT, 443)
    assert pool.assert_fingerprint == FINGERPRINT


@pytest.mark.parametrize("host", ["127.0.0.1", "example.com", "management.fs-0123456789abcdef0.example.com", "management.fs-0123456789abcdef0.fsx.ap-northeast-1.amazonaws.com/x"])
def test_direct_pool_refuses_anything_but_an_fsx_management_name(host: str) -> None:
    with pytest.raises(ValueError):
        ontap_mod.build_direct_pool(host, FINGERPRINT)


def test_direct_pool_refuses_a_malformed_fingerprint() -> None:
    with pytest.raises(ValueError):
        ontap_mod.build_direct_pool(MGMT, "not-a-fingerprint")


class _FakeSecrets:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def describe_secret(self, SecretId: str) -> dict:  # noqa: N803
        self.calls.append(("describe", SecretId))
        return {"ARN": SecretId, "Name": "x", "Tags": [{"Key": "FileSystemId", "Value": FS_ID}]}

    def get_secret_value(self, SecretId: str) -> dict:  # noqa: N803
        self.calls.append(("get", SecretId))
        return {"SecretString": json.dumps({"username": "fsxadmin", "password": "pw"})}  # noqa: S105

    def list_secrets(self, **_: Any) -> dict:
        raise AssertionError("direct mode must not list secrets")


class _FakeSession:
    def __init__(self, secrets: _FakeSecrets) -> None:
        self.secrets = secrets

    def client(self, name: str, **_: Any) -> _FakeSecrets:
        assert name == "secretsmanager"
        return self.secrets


def _probe(secrets: _FakeSecrets) -> m0.Probe:
    p = m0.Probe.__new__(m0.Probe)
    p.sess = _FakeSession(secrets)  # type: ignore[assignment]
    p.fs_id, p.mgmt = FS_ID, MGMT
    p.baseline = {"management_certificate": {"sha256_fingerprint": FINGERPRINT}, "ontap": {"cluster_name": "c", "cluster_uuid": "u", "version": "v"}}
    p.fwd, p.client = None, None
    return p


def test_direct_mode_reads_the_one_secret_by_arn_and_opens_no_port_forward(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("P5_ONTAP_MODE", "direct")
    monkeypatch.setenv("P5_SECRET_ARN", SECRET_ARN)
    monkeypatch.setattr(ontap_mod.RecoveryOntapClient, "verify_cluster", lambda self, baseline: None)
    monkeypatch.setattr(ontap_mod.PortForward, "start", lambda self: (_ for _ in ()).throw(AssertionError("no port forward in direct mode")))
    secrets = _FakeSecrets()
    p = _probe(secrets)
    p.open_session()
    assert secrets.calls == [("describe", SECRET_ARN), ("get", SECRET_ARN)]
    assert p.fwd is None and p.client is not None
    assert p.client._base_url == f"https://{MGMT}/api"  # noqa: SLF001
    assert isinstance(p.reopen_forward(), type(ontap_mod.build_direct_pool(MGMT, FINGERPRINT)))
    p.close_session()


def test_direct_mode_refuses_a_secret_that_belongs_to_another_file_system(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("P5_ONTAP_MODE", "direct")
    monkeypatch.setenv("P5_SECRET_ARN", SECRET_ARN)
    secrets = _FakeSecrets()
    secrets.describe_secret = lambda SecretId: {"ARN": SecretId, "Tags": [{"Key": "FileSystemId", "Value": "fs-0fedcba9876543210"}]}  # type: ignore[method-assign]  # noqa: N803
    with pytest.raises(ValueError, match="exactly one is required"):
        _probe(secrets).open_session()
    assert ("get", SECRET_ARN) not in secrets.calls


def test_direct_mode_requires_the_secret_arn(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("P5_ONTAP_MODE", "direct")
    monkeypatch.delenv("P5_SECRET_ARN", raising=False)
    with pytest.raises(RuntimeError, match="P5_SECRET_ARN"):
        _probe(_FakeSecrets()).open_session()


# -- code package ---------------------------------------------------------------------------------------------------
def test_package_is_reproducible_and_carries_the_driver_files(tmp_path: Path) -> None:
    import tarfile

    gz1, sha1 = driver_ctl.package(tmp_path / "a")
    _, sha2 = driver_ctl.package(tmp_path / "b")
    assert sha1 == sha2
    with tarfile.open(gz1) as tar:
        names = set(tar.getnames())
    for need in ("benchmarks/recovery/m2_backup_restore.py", "benchmarks/recovery/driver-requirements.txt", "solutions/shared/ontap_client.py", "scripts/recovery/driver-instance.sh"):
        assert need in names, need
    assert not [n for n in names if "__pycache__" in n or n.endswith(".pyc") or ".private" in n or "environment-baseline" in n]
# -- AdditionalMeasurementIds: exact strings only ---------------------------------------------------------------------
def _own_mid_conditions(node: Any, found: list[tuple[str, Any]]) -> None:
    """Collect every condition value keyed on a MeasurementId tag that is not the peer's."""
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(k, str) and k.lower().endswith("tag/measurementid") and v != {"Ref": "PeerMeasurementId"}:
                found.append((k, v))
            _own_mid_conditions(v, found)
    elif isinstance(node, list):
        for v in node:
            _own_mid_conditions(v, found)
def test_every_measurement_tag_condition_accepts_the_stack_id_plus_the_exact_additional_list(template: dict) -> None:
    found: list[tuple[str, Any]] = []
    _own_mid_conditions(template["Resources"], found)
    assert len(found) >= 20
    expected = {"If": ["HasAdditionalMeasurementIds",
                      {"Split": [",", {"Join": [",", [{"Ref": "MeasurementId"}, {"Join": [",", {"Ref": "AdditionalMeasurementIds"}]}]]}]},
                      [{"Ref": "MeasurementId"}]]}
    assert [(k, v) for k, v in found if v != expected] == []
def test_the_additional_list_is_a_comma_delimited_list_that_is_empty_by_default(template: dict) -> None:
    param = template["Parameters"]["AdditionalMeasurementIds"]
    assert param["Type"] == "CommaDelimitedList" and param["Default"] == ""
    assert "HasAdditionalMeasurementIds" in template["Conditions"]
def test_no_measurement_tag_condition_in_the_template_uses_a_wildcard() -> None:
    text = TEMPLATE.read_text(encoding="utf-8")
    for line in text.splitlines():
        if "tag/MeasurementId" in line or "tag/measurementid" in line.lower():
            assert "*" not in line and "StringLike" not in line, line
def test_the_additional_ids_given_for_the_sequence_driver_are_exact_strings() -> None:
    import re
    ids = "p5-m3-20261120,p5-m5-20261122,p6-fm1-20261122,p6-fm2-20261122,p6-fm3-20261122,p6-fm4-20261122,p6-fm5-20261122".split(",")
    assert all(re.fullmatch(r"p[56]-(m[1-6]|fm[1-6])-[0-9]{8}", i) for i in ids)
def test_the_peer_may_delete_its_restore_testing_plan_without_enabling_restore_testing(template: dict) -> None:
    policy = template["Resources"]["DriverPeerTeardownManagedPolicy"]
    assert policy["Condition"] == "HasPeer"
    by_sid = {s["Sid"]: s for s in policy["Properties"]["PolicyDocument"]["Statement"]}
    delete = by_sid["DeleteThePeerTaggedP5m3Plans"]
    assert set(_actions(delete)) == {"backup:DeleteRestoreTestingSelection", "backup:DeleteRestoreTestingPlan"}
    assert delete["Condition"]["StringEquals"]["aws:ResourceTag/MeasurementId"] == {"Ref": "PeerMeasurementId"}
    assert "restore-testing-plan:p5m3_*" in json.dumps(delete["Resource"])
    assert "backup:GetRestoreTestingPlan" in _actions(by_sid["ReadPeerP5m3Plans"])
def test_the_stack_roles_tag_check_the_instance_and_not_the_volume_or_network_interface_of_the_launch(template: dict) -> None:
    """A client stack's launch creates a root volume and a network interface that carry no request tag; requiring one refused RunInstances."""
    for role in ("RebuildStackRole", "SnapMirrorStackRole"):
        stmts = [s for p in template["Resources"][role]["Properties"]["Policies"] for s in p["PolicyDocument"]["Statement"] if "ec2:RunInstances" in _actions(s)]
        tagged = [s for s in stmts if "Condition" in s]
        assert len(tagged) == 1 and json.dumps(tagged[0]["Resource"]).count("arn:") == 1 and "instance/*" in json.dumps(tagged[0]["Resource"])
        untagged = json.dumps([s["Resource"] for s in stmts if "Condition" not in s])
        assert "network-interface/*" in untagged and "volume/*" in untagged and "instance/*" not in untagged
def test_install_refuses_an_empty_or_malformed_secret_arn(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    monkeypatch.setenv("P5_PRIVATE_DIR", str(tmp_path))
    monkeypatch.setattr(driver_ctl, "stack_outputs", lambda stack: {"InstanceId": "i-0123456789abcdef0", "ArtifactBucketName": "b"})
    monkeypatch.setattr(driver_ctl, "package", lambda *a, **k: (_ for _ in ()).throw(AssertionError("nothing is packaged")))
    for bad in ("", "arn:aws:secretsmanager:ap-northeast-1:123:secret:x", "fsxadmin"):
        assert driver_ctl.main(["install", "--stack", "s", "--mid", "p5-m4-20261122", "--secret-arn", bad]) == 2
    assert "--secret-arn must be" in capsys.readouterr().err
