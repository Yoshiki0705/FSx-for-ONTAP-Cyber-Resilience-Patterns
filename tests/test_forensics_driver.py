"""Third pillar on the driver instance: the IAM boundary of the forensics policy, the read-only session, the
dry-run entry point and the phase-aware code delivery.

The template checker ``assert_forensics_policy`` is the one place the boundary is written down. The last
template tests feed it the inputs it must refuse (a write on the trail bucket, a wildcard resource on a write,
``kms:``, a trail write, a missing tag condition, a tag condition that lets the measurement's own tags move), so
that a broader policy fails here instead of passing because nothing looked.
"""

from __future__ import annotations

import copy
import json
import re
import tarfile
from pathlib import Path
from typing import Any

import pytest
import yaml

from benchmarks.forensics import driver
from benchmarks.recovery import driver_ctl
from benchmarks.recovery import ontap as ontap_mod
from tests.test_recovery_driver_template import FINGERPRINT, FS_ID, MGMT, SECRET_ARN, _FakeSecrets, _Loader

STACK_MIDS = {"If": ["HasAdditionalMeasurementIds", {"Split": [",", {"Join": [",", [{"Ref": "MeasurementId"}, {"Join": [",", {"Ref": "AdditionalMeasurementIds"}]}]]}]}, [{"Ref": "MeasurementId"}]]}  # stack id plus the exact additional list

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "templates" / "recovery-measurement-driver.yaml"
SCRIPT = ROOT / "scripts" / "recovery" / "driver-instance.sh"

#: Sid -> the exact actions it may grant. A new action or a new statement fails the checker until it is added here on purpose.
EXPECTED: dict[str, frozenset[str]] = {
    "ReadTheOneTrailConfiguration": frozenset(
        {"cloudtrail:GetTrail", "cloudtrail:GetTrailStatus", "cloudtrail:GetEventSelectors"}
    ),
    "LookupEventsAndPublicKeys": frozenset(
        {"cloudtrail:LookupEvents", "cloudtrail:ListPublicKeys", "cloudtrail:DescribeTrails"}
    ),
    "ReadTheTrailLogsOfThisAccount": frozenset({"s3:GetObject"}),
    "ListTheTrailLogsOfThisAccount": frozenset({"s3:ListBucket"}),
    "DescribeAccessPointAttachments": frozenset({"fsx:DescribeS3AccessPointAttachments"}),
    "AttachAndDetachAccessPointOnTaggedVolumes": frozenset(
        {"fsx:CreateAndAttachS3AccessPoint", "fsx:DetachAndDeleteS3AccessPoint"}
    ),
    "ManageP6fAccessPointNames": frozenset({"s3:CreateAccessPoint", "s3:GetAccessPoint", "s3:DeleteAccessPoint"}),
    "CreateTaggedSvmOnly": frozenset({"fsx:CreateStorageVirtualMachine", "fsx:TagResource"}),
    "AttachSvmToTheFileSystem": frozenset({"fsx:CreateStorageVirtualMachine"}),
    "DeleteTaggedSvmOnly": frozenset({"fsx:DeleteStorageVirtualMachine"}),
    "TagProbeOnTaggedVolumes": frozenset({"fsx:TagResource", "fsx:UntagResource"}),
}
#: The only actions that may name ``*`` as the resource. All read; none takes a resource.
WILDCARD_RESOURCE_ACTIONS = frozenset(
    {
        "cloudtrail:LookupEvents",
        "cloudtrail:ListPublicKeys",
        "cloudtrail:DescribeTrails",
        "fsx:DescribeS3AccessPointAttachments",
    }
)
#: Statements allowed to write without a MeasurementId condition, and why.
UNTAGGED_WRITES = {
    "ManageP6fAccessPointNames": "limited by the p6f- name",
    "AttachSvmToTheFileSystem": "the existing parent: the file system named by the FileSystemId parameter",
}
MEASUREMENT_TAG_KEYS = {"MeasurementId", "Project", "Layer", "Component", "Teardown"}


def _template() -> dict[str, Any]:
    return yaml.load(TEMPLATE.read_text(encoding="utf-8"), Loader=_Loader)  # noqa: S506


def _acts(stmt: dict[str, Any]) -> list[str]:
    a = stmt["Action"]
    return [a] if isinstance(a, str) else list(a)


def assert_forensics_policy(template: dict[str, Any]) -> None:
    """The boundary of the third pillar's permissions. Raises ``AssertionError`` on anything broader."""
    res = template["Resources"]["ForensicsManagedPolicy"]
    assert res["Condition"] == "EnableForensics"
    props = res["Properties"]
    assert props["Roles"] == [{"Ref": "DriverRole"}], "the policy attaches to the driver role only"
    stmts = props["PolicyDocument"]["Statement"]
    assert {s["Sid"] for s in stmts} == set(
        EXPECTED
    ), f"statements differ from the expected set: {sorted({s['Sid'] for s in stmts} ^ set(EXPECTED))}"
    for s in stmts:
        assert s["Effect"] == "Allow", s["Sid"]
        assert (
            set(_acts(s)) == EXPECTED[s["Sid"]]
        ), f"{s['Sid']}: actions {sorted(set(_acts(s)) ^ EXPECTED[s['Sid']])} differ"
        for a in _acts(s):
            assert a != "*" and not a.endswith(":*"), (s["Sid"], a)
            assert not a.startswith(("iam:", "kms:", "sts:", "cloudformation:", "secretsmanager:", "ec2:", "ssm:")), (
                s["Sid"],
                a,
            )
            if a.startswith("cloudtrail:"):
                assert a.split(":")[1].startswith(("Get", "Describe", "List", "Lookup")), f"a cloudtrail write: {a}"
        resources = s["Resource"] if isinstance(s["Resource"], list) else [s["Resource"]]
        if "*" in resources:
            assert (
                set(_acts(s)) <= WILDCARD_RESOURCE_ACTIONS
            ), f"{s['Sid']}: a wildcard resource on {sorted(set(_acts(s)) - WILDCARD_RESOURCE_ACTIONS)}"
        cond = json.dumps(s.get("Condition", {}))
        is_write = any(
            a.startswith("fsx:")
            and not a.split(":")[1].startswith("Describe")
            or a.startswith("s3:")
            and a.split(":")[1] not in {"GetObject", "ListBucket"}
            for a in _acts(s)
        )
        if is_write and s["Sid"] not in UNTAGGED_WRITES:
            assert "MeasurementId" in cond, f"{s['Sid']}: a write without the series tag condition"
    by = {s["Sid"]: s for s in stmts}
    # the trail bucket: read only, this account's AWSLogs only
    get = by["ReadTheTrailLogsOfThisAccount"]["Resource"]
    assert "ForensicsTrailBucketName" in json.dumps(get) and "AWSLogs/${AWS::AccountId}/*" in json.dumps(get), get
    lst = by["ListTheTrailLogsOfThisAccount"]
    assert "AWSLogs/${AWS::AccountId}/*" in json.dumps(lst["Condition"]["StringLike"]["s3:prefix"])
    # the trail configuration: the one trail named by the parameter
    assert by["ReadTheOneTrailConfiguration"]["Resource"] == {"Ref": "ForensicsTrailArn"}
    # access point names
    assert by["ManageP6fAccessPointNames"]["Resource"]["Sub"].endswith(":accesspoint/p6f-*")
    # the tag probe cannot move or unmark a volume
    probe = by["TagProbeOnTaggedVolumes"]["Condition"]
    assert "ForAllValues:StringNotEquals" in probe, "the tag probe must not be able to touch the measurement's own tags"
    assert set(probe["ForAllValues:StringNotEquals"]["aws:TagKeys"]) == MEASUREMENT_TAG_KEYS
    assert probe["StringEquals"]["aws:ResourceTag/MeasurementId"] == STACK_MIDS
    # created things carry the series tag in the request; deleted things must carry it already
    assert by["CreateTaggedSvmOnly"]["Condition"]["StringEquals"]["aws:RequestTag/MeasurementId"] == STACK_MIDS
    assert by["DeleteTaggedSvmOnly"]["Condition"]["StringEquals"]["aws:ResourceTag/MeasurementId"] == STACK_MIDS
    assert "file-system/${FileSystemId}" in json.dumps(by["AttachSvmToTheFileSystem"]["Resource"])


# -- template boundary ----------------------------------------------------------------------------------------------
def test_the_forensics_policy_stays_inside_its_boundary() -> None:
    assert_forensics_policy(_template())


def _mutated(edit: Any) -> dict[str, Any]:
    t = copy.deepcopy(_template())
    edit(t["Resources"]["ForensicsManagedPolicy"]["Properties"]["PolicyDocument"]["Statement"])
    return t


def _by_sid(stmts: list[dict[str, Any]], sid: str) -> dict[str, Any]:
    return next(s for s in stmts if s["Sid"] == sid)


@pytest.mark.parametrize(
    ("name", "edit"),
    [
        (
            "a write on the trail bucket",
            lambda st: _by_sid(st, "ReadTheTrailLogsOfThisAccount").update(Action=["s3:GetObject", "s3:PutObject"]),
        ),
        ("a wildcard resource on a write", lambda st: _by_sid(st, "CreateTaggedSvmOnly").update(Resource="*")),
        (
            "a kms action",
            lambda st: _by_sid(st, "LookupEventsAndPublicKeys").update(
                Action=["cloudtrail:LookupEvents", "kms:Decrypt"]
            ),
        ),
        (
            "a trail write",
            lambda st: _by_sid(st, "ReadTheOneTrailConfiguration").update(
                Action=["cloudtrail:GetTrail", "cloudtrail:StopLogging"]
            ),
        ),
        (
            "the whole bucket instead of this account's AWSLogs",
            lambda st: _by_sid(st, "ReadTheTrailLogsOfThisAccount").update(
                Resource={"Sub": "arn:aws:s3:::${ForensicsTrailBucketName}/*"}
            ),
        ),
        ("a delete without the series tag", lambda st: _by_sid(st, "DeleteTaggedSvmOnly").pop("Condition")),
        (
            "a tag probe that may move a volume to another series",
            lambda st: _by_sid(st, "TagProbeOnTaggedVolumes")["Condition"].pop("ForAllValues:StringNotEquals"),
        ),
        (
            "a tag probe that may rewrite the series tag",
            lambda st: _by_sid(st, "TagProbeOnTaggedVolumes")["Condition"]["ForAllValues:StringNotEquals"][
                "aws:TagKeys"
            ].remove("MeasurementId"),
        ),
        (
            "access point names that are not p6f-",
            lambda st: _by_sid(st, "ManageP6fAccessPointNames").update(
                Resource={"Sub": "arn:aws:s3:${AWS::Region}:${AWS::AccountId}:accesspoint/*"}
            ),
        ),
        (
            "a new statement",
            lambda st: st.append({"Sid": "Extra", "Effect": "Allow", "Action": "fsx:DescribeVolumes", "Resource": "*"}),
        ),
        (
            "a trail that is not the parameter",
            lambda st: _by_sid(st, "ReadTheOneTrailConfiguration").update(Resource="*"),
        ),
        ("a wildcard action", lambda st: _by_sid(st, "DeleteTaggedSvmOnly").update(Action="fsx:*")),
    ],
)
def test_the_checker_refuses_a_broader_policy(name: str, edit: Any) -> None:
    with pytest.raises(AssertionError):
        assert_forensics_policy(_mutated(edit))


def test_the_policy_exists_only_when_both_trail_parameters_are_set() -> None:
    t = _template()
    assert t["Conditions"]["EnableForensics"] == {
        "And": [
            {"Not": [{"Equals": [{"Ref": "ForensicsTrailArn"}, ""]}]},
            {"Not": [{"Equals": [{"Ref": "ForensicsTrailBucketName"}, ""]}]},
        ]
    }
    assert (
        t["Parameters"]["ForensicsTrailArn"]["Default"] == ""
        and t["Parameters"]["ForensicsTrailBucketName"]["Default"] == ""
    )
    assert "ForensicsTrailParametersTogether" in t["Rules"]


def test_the_second_pillars_role_policies_are_not_widened() -> None:
    # The second pillar's checks read the inline policies of the role; the third pillar's live in a separate resource.
    inline = {
        a
        for p in _template()["Resources"]["DriverRole"]["Properties"]["Policies"]
        for s in p["PolicyDocument"]["Statement"]
        for a in _acts(s)
    }
    assert not {
        a
        for a in inline
        if a.startswith(
            (
                "cloudtrail:",
                "fsx:CreateStorageVirtualMachine",
                "fsx:DeleteStorageVirtualMachine",
                "fsx:CreateAndAttach",
                "fsx:DetachAndDelete",
            )
        )
    }
    assert {a for a in inline if a.startswith("s3:")} == {
        "s3:GetObject",
        "s3:PutObject",
        "s3:ListBucket",
    }  # the artifact bucket, as before


def test_the_measurement_id_accepts_both_pillars_and_nothing_else() -> None:
    pattern = _template()["Parameters"]["MeasurementId"]["AllowedPattern"]
    for good in ("p5-m2-20261120", "p6-fm1-20261121", "p6-fm6-20270101"):
        assert re.fullmatch(pattern, good), good
    for bad in (
        "p6-m1-20261121",
        "p5-fm1-20261121",
        "p6-fm7-20261121",
        "p7-fm1-20261121",
        "p6-fm1-2026112",
        "p6-fm1-20261121x",
        "",
    ):
        assert not re.fullmatch(pattern, bad), bad


def test_the_forensics_trail_parameters_accept_only_one_trail_and_one_bucket() -> None:
    params = _template()["Parameters"]
    arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/example-trail"
    assert re.fullmatch(params["ForensicsTrailArn"]["AllowedPattern"], arn) and re.fullmatch(
        params["ForensicsTrailArn"]["AllowedPattern"], ""
    )
    for bad in (
        "*",
        "arn:aws:cloudtrail:us-east-1:123456789012:trail/*",
        "arn:aws:cloudtrail:us-east-1:123456789012:*",
    ):
        assert not re.fullmatch(params["ForensicsTrailArn"]["AllowedPattern"], bad), bad
    assert re.fullmatch(params["ForensicsTrailBucketName"]["AllowedPattern"], "example-trail-bucket")
    for bad in ("*", "bucket/prefix", "Upper"):
        assert not re.fullmatch(params["ForensicsTrailBucketName"]["AllowedPattern"], bad), bad
    prefix = params["ForensicsTrailLogPrefix"]["AllowedPattern"]
    assert re.fullmatch(prefix, "org/trail/") and re.fullmatch(prefix, "")
    for bad in ("../x/", "a/../b/", "a//b/", "/a/", "a", "*/"):
        assert not re.fullmatch(prefix, bad), bad


def test_a_forensics_series_is_tagged_as_the_third_pillar() -> None:
    t = _template()
    assert t["Conditions"]["IsForensicsSeries"] == {
        "Equals": [{"Select": [0, {"Split": ["-", {"Ref": "MeasurementId"}]}]}, "p6"]
    }
    for name in ("ArtifactBucket", "DriverRole", "DriverInstance"):
        tags = {x["Key"]: x["Value"] for x in t["Resources"][name]["Properties"]["Tags"]}
        assert tags["Layer"] == {"If": ["IsForensicsSeries", "forensics", "recovery-objectives"]}, name
        assert tags["Component"]["If"][0] == "IsForensicsSeries", name


# -- the read-only session --------------------------------------------------------------------------------------------
class _Recorder:
    def __init__(self, answers: dict[str, Any] | None = None) -> None:
        self.calls: list[tuple[str, str]] = []
        self.answers = answers or {}

    def request(self, method: str, path: str, body: Any = None, query: Any = None, **_: Any) -> dict[str, Any]:
        self.calls.append((method, path))
        answer = self.answers.get(path, {"records": []})
        if isinstance(answer, Exception):
            raise answer
        return answer  # type: ignore[no-any-return]

    def verify_cluster(self, baseline: Any) -> None:
        self.calls.append(("VERIFY", "/cluster"))


@pytest.mark.parametrize("method", ["POST", "PATCH", "DELETE", "PUT", "post"])
def test_the_read_only_client_refuses_every_write_before_a_request_is_built(method: str) -> None:
    rec = _Recorder()
    ro = driver.ReadOnlyOntap(rec)
    with pytest.raises(driver.ReadOnlyViolation):
        ro.request(method, "/storage/volumes", {"name": "p6f_x"})
    with pytest.raises(driver.ReadOnlyViolation):
        ro.cli(method, "volume/snapshot/create", {"volume": "p6f_x"})
    assert rec.calls == []
    with pytest.raises(driver.ReadOnlyViolation):
        ro.patch("/x")


def test_the_read_only_client_passes_a_get_through() -> None:
    rec = _Recorder({"/cluster": {"name": "c"}})
    ro = driver.ReadOnlyOntap(rec)
    assert ro.request("GET", "/cluster") == {"name": "c"}
    assert ro.cli("GET", "snaplock/compliance-clock") == {"records": []}
    assert rec.calls == [("GET", "/cluster"), ("GET", "/private/cli/snaplock/compliance-clock")]


def test_every_preflight_read_is_a_get_on_a_distinct_path_and_covers_the_deferred_list() -> None:
    keys = [k for k, *_ in driver.PREFLIGHT_READS]
    assert len(set(keys)) == len(keys) == 9
    assert {
        "audit-configuration",
        "nfs-services",
        "volume-security-style",
        "security-audit",
        "ntp-servers",
        "cluster-date",
        "ems-events",
        "snaplock-compliance-clock",
        "login-role-config",
    } == set(keys)
    for _key, kind, path, query in driver.PREFLIGHT_READS:
        assert kind in {"rest", "cli"} and path.startswith(("/", "c", "s")), path
        assert not any(w in path for w in ("create", "delete", "modify", "rotate", "enable", "disable")), path
        assert all(isinstance(v, str) for v in query.values())


def _baseline(tmp_path: Path) -> Path:
    p5 = tmp_path / "measurements" / "phase5"
    p5.mkdir(parents=True)
    (p5 / "environment-baseline.json").write_text(
        json.dumps(
            {
                "file_system": {"id": FS_ID, "management_endpoint_dns": MGMT},
                "management_certificate": {"sha256_fingerprint": FINGERPRINT},
                "ontap": {"cluster_name": "c", "cluster_uuid": "u", "version": "v"},
            }
        )
    )
    return tmp_path


def test_the_session_keeps_third_pillar_state_apart_and_reads_the_shared_baseline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("P5_PRIVATE_DIR", str(_baseline(tmp_path)))
    s = driver.ForensicsSession(dry=False)
    assert s.base == tmp_path / "measurements" / "phase6" / driver.INSPECT_MID
    assert s.fs_id == FS_ID and s.mgmt == MGMT
    assert not (tmp_path / "measurements" / "phase5" / driver.INSPECT_MID).exists()


def test_the_session_refuses_a_port_forward(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("P5_PRIVATE_DIR", str(_baseline(tmp_path)))
    monkeypatch.delenv("P5_ONTAP_MODE", raising=False)
    monkeypatch.setattr(
        ontap_mod.PortForward, "start", lambda self: (_ for _ in ()).throw(AssertionError("no port forward"))
    )
    with pytest.raises(RuntimeError, match="direct"):
        driver.ForensicsSession(dry=False).open_session()


def test_the_session_connects_directly_with_the_one_secret_and_then_only_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("P5_PRIVATE_DIR", str(_baseline(tmp_path)))
    monkeypatch.setenv("P5_ONTAP_MODE", "direct")
    monkeypatch.setenv("P5_SECRET_ARN", SECRET_ARN)
    monkeypatch.setattr(ontap_mod.RecoveryOntapClient, "verify_cluster", lambda self, baseline: None)
    monkeypatch.setattr(
        ontap_mod.PortForward, "start", lambda self: (_ for _ in ()).throw(AssertionError("no port forward"))
    )
    secrets = _FakeSecrets()

    class _Sess:
        def client(self, name: str, **_: Any) -> _FakeSecrets:
            assert name == "secretsmanager"
            return secrets

    s = driver.ForensicsSession(dry=False)
    s.sess = _Sess()  # type: ignore[assignment]
    s.open_session()
    assert secrets.calls == [("describe", SECRET_ARN), ("get", SECRET_ARN)]
    assert isinstance(s.client, driver.ReadOnlyOntap) and s.fwd is None
    with pytest.raises(driver.ReadOnlyViolation):
        s.client.request("POST", "/storage/volumes", {"name": "p6f_x"})
    s.close_session()


def test_preflight_reads_run_each_read_once_record_a_refusal_and_stop_on_a_failed_login() -> None:
    err = ontap_mod.OntapError(403, "not allowed", "/api/security/audit", "6691623", "role-denied")
    rec = _Recorder({"/security/audit": err, "/cluster/ntp/servers": {"records": [{"server": "x"}], "num_records": 1}})
    s = driver.ForensicsSession.__new__(driver.ForensicsSession)
    s.client = driver.ReadOnlyOntap(rec)  # type: ignore[assignment]
    report = s.preflight_reads()
    assert [m for m, _ in rec.calls] == ["GET"] * 9 and len({p for _, p in rec.calls}) == 9
    assert (
        report["reads"]["security-audit"]["outcome"] == "role-denied"
        and report["reads"]["security-audit"]["http_status"] == 403
    )
    assert report["reads"]["ntp-servers"]["data"]["num_records"] == 1
    assert report["reads"]["audit-configuration"]["outcome"] == "ok"
    stop = _Recorder({"/protocols/nfs/services": ontap_mod.AuthenticationStop(401, "auth", "/x", None, "auth")})
    s.client = driver.ReadOnlyOntap(stop)  # type: ignore[assignment]
    with pytest.raises(ontap_mod.AuthenticationStop):
        s.preflight_reads()
    assert [p for _, p in stop.calls][-1] == "/protocols/nfs/services"


def test_inspect_lists_only_p6f_volumes_and_queue_entries() -> None:
    rec = _Recorder(
        {
            "/svm/svms": {"records": [{"name": "a"}, {"name": "b"}]},
            "/storage/volumes": {"records": [{"name": "p6f_data1"}]},
            "/private/cli/volume/recovery-queue": {
                "records": [{"volume": "p6f_data1_1", "vserver": "s"}, {"volume": "p5m_x_1", "vserver": "s"}]
            },
        }
    )
    s = driver.ForensicsSession.__new__(driver.ForensicsSession)
    s.client = driver.ReadOnlyOntap(rec)  # type: ignore[assignment]
    s.fwd = None
    out = s.inspect()
    assert out["svm_count"] == 2 and out["p6f_volumes"] == ["p6f_data1"]
    assert [e["name"] for e in out["p6f_recovery_queue"]] == ["p6f_data1_1"]
    assert {m for m, _ in rec.calls} == {"GET"}


# -- the command line -------------------------------------------------------------------------------------------------
def test_dry_run_prints_one_plan_id_for_the_stages_and_twice_the_same(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("P5_PRIVATE_DIR", str(_baseline(tmp_path)))
    assert driver.main(["dry-run", "--stages", "fm1:prep"]) == 0
    first = capsys.readouterr().out.strip().splitlines()[-1]
    assert driver.main(["dry-run", "--stages", "fm1:prep"]) == 0
    second = capsys.readouterr().out.strip().splitlines()[-1]
    assert re.fullmatch(r"plan_id=[0-9a-f]{64} stages=1", first) and first == second
    assert (tmp_path / "measurements" / "phase6" / "dryrun" / "plan.json").exists()
    assert driver.main(["dry-run"]) == 0
    assert re.fullmatch(r"plan_id=[0-9a-f]{64} stages=\d+", capsys.readouterr().out.strip().splitlines()[-1])


def test_combined_plan_id_depends_on_every_stage_id() -> None:
    a = driver.combined_plan_id({"fm1:prep": "a" * 64, "fm2:prep": "b" * 64})
    assert a == driver.combined_plan_id({"fm2:prep": "b" * 64, "fm1:prep": "a" * 64})
    assert a != driver.combined_plan_id({"fm1:prep": "a" * 64, "fm2:prep": "c" * 64})
    assert a != driver.combined_plan_id({"fm1:prep": "a" * 64})


def test_run_is_refused_without_the_plan_id_of_a_dry_run_and_names_the_reason(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("P5_PRIVATE_DIR", str(_baseline(tmp_path)))
    assert driver.main(["run", "--stages", "fm1:prep", "--plan-id", "0" * 64]) == 2
    assert "differs from the dry-run" in capsys.readouterr().err
    assert driver.main(["run", "--stages", "fm1:prep"]) == 2
    assert "--plan-id" in capsys.readouterr().err
# -- code delivery by phase -------------------------------------------------------------------------------------------
def test_the_second_pillars_package_is_unchanged_and_the_third_adds_its_modules(tmp_path: Path) -> None:
    def names(phase: str) -> set[str]:
        gz, _ = driver_ctl.package(tmp_path / phase, phase)
        with tarfile.open(gz) as tar:
            return set(tar.getnames())

    second, third = names("phase5"), names("phase6")
    assert not [n for n in second if n.startswith("benchmarks/forensics")]
    assert second < third
    for need in (
        "benchmarks/forensics/driver.py",
        "benchmarks/forensics/plan.py",
        "benchmarks/recovery/m0_capability.py",
        "docs/agent/recovery-point-record.schema.json",
    ):
        assert need in third, need
    assert not [
        n
        for n in third
        if "__pycache__" in n
        or n.endswith(".pyc")
        or ".private" in n
        or "environment-baseline" in n
        or n.startswith("tests/")
        and "fixtures" not in n
    ]


def test_the_phase_prefix_is_added_only_for_the_third_pillar() -> None:
    assert driver_ctl._on_instance("phase5", "bash x") == "bash x"  # noqa: SLF001
    assert driver_ctl._on_instance("phase6", "bash x") == "P5_PHASE=measurements/phase6 bash x"  # noqa: SLF001
    assert "cost-ledger.json" in driver_ctl._filters(
        "p5-m2-20261120"
    ) and "environment-baseline.json" in driver_ctl._filters("p5-m2-20261120")  # noqa: SLF001
    third = driver_ctl._filters("p6-fm1-20261121", "phase6")  # noqa: SLF001
    assert third == ["--exclude", "*", "--include", "p6-fm1-20261121/*"]


class _Aws:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.sent: list[str] = []

    def aws(self, *argv: str, capture: bool = True) -> str:
        self.calls.append(list(argv))
        return ""

    def send(self, instance: str, commands: list[str], **_: Any) -> dict[str, str]:
        self.sent += commands
        return {"Status": "Success", "stdout": "", "stderr": "", "CommandId": "c"}


def _ctl(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> _Aws:
    fake = _Aws()
    monkeypatch.setenv("P5_PRIVATE_DIR", str(tmp_path))
    monkeypatch.setattr(driver_ctl, "_aws", fake.aws)
    monkeypatch.setattr(driver_ctl, "send", fake.send)
    monkeypatch.setattr(
        driver_ctl, "stack_outputs", lambda stack: {"ArtifactBucketName": "bkt", "InstanceId": "i-0123456789abcdef0"}
    )
    return fake


def test_push_for_the_third_pillar_sends_its_records_and_only_the_baseline_of_the_second(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake = _ctl(monkeypatch, tmp_path)
    assert driver_ctl.main(["push", "--stack", "s", "--mid", "p6-fm1-20261121", "--phase", "phase6"]) == 0
    syncs = [c for c in fake.calls if c[:2] == ["s3", "sync"]]
    assert len(syncs) == 2
    assert (
        syncs[0][3] == "s3://bkt/private/measurements/phase6"
        and "p6-fm1-20261121/*" in syncs[0]
        and "cost-ledger.json" not in syncs[0]
    )
    assert syncs[1][3] == "s3://bkt/private/measurements/phase5" and syncs[1][-2:] == [
        "--include",
        "environment-baseline.json",
    ]
    assert fake.sent == [
        "P5_PHASE=measurements/phase6 bash /opt/p5/code/current/scripts/recovery/driver-instance.sh pull-state bkt"
    ]


def test_push_for_the_second_pillar_is_what_it_was(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake = _ctl(monkeypatch, tmp_path)
    assert driver_ctl.main(["push", "--stack", "s", "--mid", "p5-m2-20261120"]) == 0
    syncs = [c for c in fake.calls if c[:2] == ["s3", "sync"]]
    assert len(syncs) == 1 and syncs[0][3] == "s3://bkt/private/measurements/phase5"
    assert "cost-ledger.json" in syncs[0] and "environment-baseline.json" in syncs[0]
    assert fake.sent == ["bash /opt/p5/code/current/scripts/recovery/driver-instance.sh pull-state bkt"]


def test_exec_and_pull_carry_the_phase(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake = _ctl(monkeypatch, tmp_path)
    assert (
        driver_ctl.main(
            [
                "exec",
                "--stack",
                "s",
                "--phase",
                "phase6",
                "--",
                "dry-run",
                "p6-fm1-20261121",
                "benchmarks.forensics.driver",
                "all",
            ]
        )
        == 0
    )
    assert (
        fake.sent[-1].startswith("P5_PHASE=measurements/phase6 bash ")
        and "benchmarks.forensics.driver" in fake.sent[-1]
    )
    assert driver_ctl.main(["pull", "--stack", "s", "--mid", "p6-fm1-20261121", "--phase", "phase6"]) == 0
    assert (
        fake.sent[-1]
        == "P5_PHASE=measurements/phase6 bash /opt/p5/code/current/scripts/recovery/driver-instance.sh sync-now bkt"
    )
    pulled = [c for c in fake.calls if c[:3] == ["s3", "sync", "s3://bkt/private/measurements/phase6"]]
    assert len(pulled) == 1


def test_the_instance_script_defaults_to_the_second_pillars_directory_and_takes_the_phase_from_the_environment() -> (
    None
):
    text = SCRIPT.read_text(encoding="utf-8")
    assert 'PHASE="${P5_PHASE:-measurements/phase5}"' in text
    assert "environment-baseline.json" in text  # the third pillar's pull-state also fetches the shared baseline


# -- chain: read of the second pillar's bucket ------------------------------------------------------------------------


def assert_peer_read_policy(template: dict[str, Any]) -> None:
    """The chain reads M3's state and cost ledger: s3:GetObject under one prefix and s3:ListBucket limited to it."""
    res = template["Resources"]["ForensicsPeerReadManagedPolicy"]
    assert res.get("Condition") == "HasForensicsPeer"
    assert template["Conditions"]["HasForensicsPeer"] == {"Not": [{"Equals": [{"Ref": "ForensicsPeerBucketName"}, ""]}]}
    stmts = res["Properties"]["PolicyDocument"]["Statement"]
    assert len(stmts) == 2, stmts
    by = {s["Sid"]: s for s in stmts}
    get, lst = by["ReadThePeerPhase5Records"], by["ListThePeerPhase5Prefix"]
    assert get["Effect"] == lst["Effect"] == "Allow"
    assert _acts(get) == ["s3:GetObject"] and _acts(lst) == ["s3:ListBucket"]
    assert get["Resource"] == {"Sub": "arn:${AWS::Partition}:s3:::${ForensicsPeerBucketName}/private/measurements/phase5/*"}
    assert lst["Resource"] == {"Sub": "arn:${AWS::Partition}:s3:::${ForensicsPeerBucketName}"}
    assert lst.get("Condition") == {"StringLike": {"s3:prefix": "private/measurements/phase5/*"}}


def test_peer_read_is_prefix_scoped_and_conditional() -> None:
    t = yaml.load(TEMPLATE.read_text(encoding="utf-8"), Loader=_Loader)  # noqa: S506
    assert t["Parameters"]["ForensicsPeerBucketName"]["Default"] == ""
    assert_peer_read_policy(t)


@pytest.mark.parametrize("mutation", ["wider-object", "no-prefix-condition", "extra-action", "wider-prefix", "unconditional"])
def test_peer_read_checker_refuses_a_broader_policy(mutation: str) -> None:
    t = yaml.load(TEMPLATE.read_text(encoding="utf-8"), Loader=_Loader)  # noqa: S506
    res = t["Resources"]["ForensicsPeerReadManagedPolicy"]
    stmts = res["Properties"]["PolicyDocument"]["Statement"]
    if mutation == "wider-object":
        stmts[0]["Resource"] = {"Sub": "arn:${AWS::Partition}:s3:::${ForensicsPeerBucketName}/*"}
    elif mutation == "no-prefix-condition":
        del stmts[1]["Condition"]
    elif mutation == "extra-action":
        stmts[0]["Action"] = ["s3:GetObject", "s3:PutObject"]
    elif mutation == "wider-prefix":
        stmts[1]["Condition"]["StringLike"]["s3:prefix"] = "private/*"
    else:
        del res["Condition"]
    with pytest.raises(AssertionError):
        assert_peer_read_policy(t)
