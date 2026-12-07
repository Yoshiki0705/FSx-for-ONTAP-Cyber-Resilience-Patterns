"""M4 driver pieces that run without AWS (task 8): the pinned inputs (8.1), the rebuild operations, the dry-run plan of every variant, the
timings and checks of a rebuild, and the extra IAM of the driver role (the CloudFormation service role and the tag-limited stack rights)."""
from __future__ import annotations

import base64
import copy
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from benchmarks.recovery import guards, ops, teardown
from benchmarks.recovery import m4_clean_rebuild as m4
from benchmarks.recovery.common import RecordError, validate_record
from tests.recovery_helpers import valid_record

STACK_MIDS = {"If": ["HasAdditionalMeasurementIds", {"Split": [",", {"Join": [",", [{"Ref": "MeasurementId"}, {"Join": [",", {"Ref": "AdditionalMeasurementIds"}]}]]}]}, [{"Ref": "MeasurementId"}]]}  # stack id plus the exact additional list

ACCOUNT = "123456789012"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/p5m-m4-rebuild-role"
SVM_ID = "svm-0123456789abcdef0"
TEMPLATE = Path(__file__).resolve().parent.parent / "templates" / "recovery-measurement-driver.yaml"
HASH = "a" * 64


# -- the pinned inputs (8.1) ---------------------------------------------------------------------------------------------------
def test_the_lock_is_one_exact_hashed_package_and_the_bump_changes_exactly_that_version() -> None:
    inputs = m4.rebuild_inputs(ami_id="ami-0123456789abcdef0", ami_resolved_on="2026-11-21")
    assert inputs["lock"]["packages"] == ["packaging==26.1"] and inputs["bump_lock"]["packages"] == ["packaging==26.2"]
    assert inputs["bump_lock"]["change"] == {"package": "packaging", "from": "26.1", "to": "26.2"}
    for key in ("lock", "bump_lock", "app"):
        assert re.fullmatch(r"[0-9a-f]{64}", inputs[key]["sha256"])
    assert inputs["ami"] == {"id": "ami-0123456789abcdef0", "resolved_on": "2026-11-21", "ssm_parameter": m4.AMI_PARAMETER, "basis": inputs["ami"]["basis"]}
    assert inputs["template"]["file"] == "templates/recovery-measurement-client.yaml" and re.fullmatch(r"[0-9a-f]{64}", inputs["template"]["sha256"])
    assert inputs["first_pillar_pins"]["hashes"] is False, "the repository's requirements pin versions without hashes; the record must say so"


@pytest.mark.parametrize("text", ["packaging>=26.0 --hash=sha256:" + HASH, "packaging==26.1", "packaging==26.1 --hash=sha256:abc", "# only a comment\n", "packaging==latest --hash=sha256:" + HASH])
def test_a_requirement_without_an_exact_version_or_a_full_hash_is_refused(text: str) -> None:
    with pytest.raises(ValueError):
        m4.parse_lock(text)


def test_the_multi_hash_continuation_form_is_read() -> None:
    got = m4.parse_lock(f"packaging==26.1 \\\n    --hash=sha256:{HASH} \\\n    --hash=sha256:{'b' * 64}\n")
    assert got == [{"name": "packaging", "version": "26.1", "hashes": [HASH, "b" * 64]}]


def test_a_bump_that_changes_nothing_or_two_packages_is_refused() -> None:
    a = [{"name": "p", "version": "1", "hashes": [HASH]}, {"name": "q", "version": "1", "hashes": [HASH]}]
    with pytest.raises(ValueError):
        m4.bump_difference(a, copy.deepcopy(a))
    both = [{**a[0], "version": "2"}, {**a[1], "version": "2"}]
    with pytest.raises(ValueError):
        m4.bump_difference(a, both)
    with pytest.raises(ValueError):
        m4.bump_difference(a, a[:1])


def test_without_an_attested_artifact_the_record_says_unverified_and_why() -> None:
    got = m4.attestation_status()
    assert got["attestation_verified"] is False and "Observability" in got["attestation_reason"] and "not a gap of the first pillar" in got["attestation_reason"]


def test_the_app_is_standard_library_only_and_reports_hashes_and_the_package_version() -> None:
    src = (m4.INPUT_DIR / "app.py").read_text()
    imports = {m.group(1) for m in re.finditer(r"^(?:import|from) (\w+)", src, re.M)}
    assert imports <= {"hashlib", "http", "importlib", "json", "sys", "pathlib", "__future__"}
    assert "app_sha256" in src and "manifest_sha256" in src and "packaging_version" in src


# -- operations ---------------------------------------------------------------------------------------------------------------
def _stack_op(**over: Any) -> ops.Op:
    kw: dict[str, Any] = dict(stack_name="p5m-m4-20261121-c01", template_file=m4.TEMPLATE_FILE, parameters=["ParameterKey=MeasurementId,ParameterValue=p5-m4-20261121"], measurement_id="p5-m4-20261121", role_arn=ROLE_ARN)
    kw.update(over)
    return ops.cfn_create_stack(kw.pop("stack_name"), kw.pop("template_file"), kw.pop("parameters"), **kw)[0]


def test_the_stack_is_created_through_the_service_role_with_the_measurement_tag() -> None:
    op = _stack_op()
    assert op.argv is not None and op.argv[:3] == ("aws", "cloudformation", "create-stack")
    assert op.argv[op.argv.index("--role-arn") + 1] == ROLE_ARN and "MeasurementId" in " ".join(op.argv)
    ops.assert_real_plan([op.as_plan()])
    ops.check_op_is_safe(op.as_plan(), "p5-m4-20261121")


@pytest.mark.parametrize("over", [{"stack_name": "other-stack"}, {"stack_name": "p5m-m4-2026-c01"}, {"role_arn": "not-an-arn"}, {"parameters": []}, {"parameters": ["x=y"]}])
def test_a_stack_outside_the_name_pattern_or_without_a_role_or_parameters_is_not_built(over: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        _stack_op(**over)


def test_the_export_rule_and_snapshot_operations_are_real_rest_calls() -> None:
    add = ops.export_rule_add("<uuid-of:p5m_m4_policy>", "10.0.0.5")[0].as_plan()
    assert add["method"] == "POST" and add["path"].endswith("/rules") and add["body"]["clients"] == [{"match": "10.0.0.5/32"}]
    dele = ops.export_rule_delete("<uuid-of:p5m_m4_policy>", "2")[0].as_plan()
    assert dele["method"] == "DELETE" and dele["path"].endswith("/rules/2")
    ops.assert_real_plan([add, dele])
    with pytest.raises(guards.GuardError):
        ops.create_snapshot("<uuid-of:vol>", "snap_without_prefix")


# -- timings, checks, records ------------------------------------------------------------------------------------------------
STAMPS = {"PREP_START": "2026-11-21T01:02:10Z", "PREP_END": "2026-11-21T01:03:30Z", "MAN_START": "2026-11-21T01:03:31Z", "MAN_END": "2026-11-21T01:03:33Z", "MAN_SHA": HASH,
          "MOUNT_START": "2026-11-21T01:04:00Z", "MOUNT_OK": "2026-11-21T01:04:02Z", "APP_START": "2026-11-21T01:04:03Z", "APP_RESPONSE": "2026-11-21T01:04:04Z",
          "APP_JSON": json.dumps({"app_sha256": "x", "manifest_sha256": HASH, "packaging_version": "26.1"})}


T0 = datetime(2026, 11, 21, 1, 0, 0, tzinfo=UTC).timestamp()


def _timings(**over: Any) -> dict[str, Any]:
    kw: dict[str, Any] = dict(t_inputs=T0 - 1, t_create_start=T0, t_created=T0 + 60, t_reachable=T0 + 100, stamps=STAMPS, quick_done="2026-11-21T01:04:10Z", full_done="2026-11-21T01:05:00Z",
                              full_seconds=50.0, poll_seconds=5.0)  # fmt: skip
    kw.update(over)
    return m4.rebuild_timings(**kw)


def test_the_parts_are_single_clock_intervals_and_s_rebuild_runs_from_the_create_call_to_t5() -> None:
    t = _timings(quick_done="2026-11-21T01:04:10Z")
    assert t["s_rebuild_seconds"] == 250.0 and t["s_rebuild_clock_pair"] == ["operator", "client"]
    assert t["stack_create_seconds"] == 60.0 and t["ssm_reachable_seconds"] == 40.0
    assert (t["os_prepare_seconds"], t["manifest_delivery_seconds"], t["mount_seconds"], t["app_seconds"], t["quick_check_seconds"]) == (80.0, 2.0, 2.0, 1.0, 6.0)
    assert t["timings_error_ms"] >= 5000.0


def test_the_volume_restore_of_variant_b_has_its_own_interval_that_is_never_the_primary_metric() -> None:
    t = _timings(volume_restore_seconds=2.5)
    assert t["volume_restore_seconds"] == 2.5 and "s_restore_seconds" not in t
    assert m4.rebuild_timings.__doc__ and "s_rebuild_seconds" in t


def test_an_interval_that_was_not_captured_has_no_key_not_a_zero() -> None:
    stamps = {k: v for k, v in STAMPS.items() if k not in {"APP_START", "APP_RESPONSE"}}
    t = _timings(stamps=stamps)
    assert "app_seconds" not in t and "quick_check_seconds" not in t


INPUTS = m4.rebuild_inputs(ami_id="ami-0123456789abcdef0", ami_resolved_on="2026-11-21")


def _checks(variant: str, **over: Any) -> list[dict[str, Any]]:
    kw: dict[str, Any] = dict(variant=variant, inputs=INPUTS, stamps=STAMPS, manifest_sha=HASH, quick_ok=True, full_ok=True)
    kw.update(over)
    return m4.rebuild_checks(**kw)


@pytest.mark.parametrize("variant", [m4.VARIANT_A, m4.VARIANT_B])
def test_a_rebuild_is_ok_only_when_the_manifest_the_app_and_the_version_agree(variant: str) -> None:
    assert all(c["ok"] for c in _checks(variant))
    assert {c["name"] for c in _checks(variant)} >= {"manifest_delivered_sha256", "app_manifest_sha256", "app_package_version", "quick_check", "full_sha256_manifest"}


def test_variant_c_expects_the_bumped_version_and_the_others_the_base_version() -> None:
    assert m4.expected_package_version(m4.VARIANT_C, INPUTS) == "26.2" and m4.expected_package_version(m4.VARIANT_A, INPUTS) == "26.1"
    assert not next(c for c in _checks(m4.VARIANT_C) if c["name"] == "app_package_version")["ok"], "26.1 answered where 26.2 was pinned"
    bumped = {**STAMPS, "APP_JSON": json.dumps({"manifest_sha256": HASH, "packaging_version": "26.2"})}
    assert all(c["ok"] for c in _checks(m4.VARIANT_C, stamps=bumped))


@pytest.mark.parametrize("over", [{"manifest_sha": "b" * 64}, {"quick_ok": False}, {"full_ok": False}, {"stamps": {**STAMPS, "APP_JSON": "not json"}}])
def test_any_mismatch_makes_a_check_fail(over: dict[str, Any]) -> None:
    assert not all(c["ok"] for c in _checks(m4.VARIANT_A, **over))


def _record(variant: str = m4.VARIANT_A, key: str = "g10l", **over: Any) -> dict[str, Any]:
    env = valid_record()["environment"]
    stamps = {**STAMPS, "APP_JSON": json.dumps({"manifest_sha256": HASH, "packaging_version": "26.2" if variant == m4.VARIANT_C else "26.1"})}
    kw: dict[str, Any] = dict(key=key, variant=variant, rep=1, order=1, started_at="2026-11-21T01:00:00Z", ended_at="2026-11-21T01:06:00Z", timings=_timings(), checks=_checks(variant, stamps=stamps),
                              result="ok", error=None, env=env, plan_id=HASH, caveats=["c"], stack="p5m-m4-20261121-c02", cost_usd=0.08, config_extra={"inputs": INPUTS},
                              purpose="new-condition")  # fmt: skip
    kw.update(over)
    rec = m4.build_record(**kw)
    rec["measurement_id"] = "p5-m4-20261121"
    rec["run_id"] = rec["run_id"].replace(m4.MID, "p5-m4-20261121")
    return rec


@pytest.mark.parametrize(("variant", "key"), [(m4.VARIANT_A, "g10l"), (m4.VARIANT_B, "g10l"), (m4.VARIANT_C, "g10l"), (m4.VARIANT_A, "g1"), (m4.VARIANT_A, "g50")])
def test_every_variant_and_size_makes_a_schema_valid_record_in_its_own_group(variant: str, key: str) -> None:
    rec = _record(variant, key)
    validate_record(rec)
    assert rec["variance"]["group"] == f"m4-{variant}-{m4.SERIES_GIB[key]}gib-large-file-cloudformation" and rec["config"]["route"] == "cloudformation"


def test_an_ok_record_of_a_reattach_variant_needs_the_full_content_check() -> None:
    bad = _record(checks=[c for c in _checks(m4.VARIANT_A) if c["name"] != "full_sha256_manifest"])
    with pytest.raises(RecordError):
        validate_record(bad)


# -- the dry-run plan ---------------------------------------------------------------------------------------------------------------
class _Manifest:
    def live(self) -> list[dict[str, Any]]:
        return []

    def created(self) -> list[dict[str, Any]]:
        return []


class DryStub(m4.M4):
    """M4 for a dry-run: no session, no files."""

    def __init__(self, keys: list[str], tmp: Path) -> None:  # noqa: D107 - test double
        self.dry = True
        self.state: dict[str, Any] = {"nfs_dns": "nfs.example", "ami": "ami-0123456789abcdef0", "inputs": INPUTS}
        self.plan: list[dict[str, Any]] = []
        self.keys = keys
        self.cfn_role_arn = ROLE_ARN
        self.client_up = False
        self.manifest = _Manifest()  # type: ignore[assignment]
        self.baseline = {"fsxsvm03_users": {"svm_id": SVM_ID}, "client_placement": {"recommended_subnet": "subnet-0123456789abcdef0 (x)", "recommended_security_group": "sg-0123456789abcdef0 (x)"}}
        self.order = 0
        self.dry_n = None
        self.manifests_dir = tmp
        self.fs_id = "fs-0123456789abcdef0"

    def save_state(self) -> None:
        raise AssertionError("a dry-run writes no state")


def _labels(stub: DryStub) -> list[str]:
    return [x["label"] for x in stub.plan]


def _plan(keys: list[str], tmp: Path) -> DryStub:
    stub = DryStub(keys, tmp)
    stub.sequence()
    return stub


def test_the_default_plan_has_twenty_rebuilds_each_deleting_the_old_stack_before_creating_the_new_one(tmp_path: Path) -> None:
    stub = _plan(list(m4.STAGES_DEFAULT), tmp_path)
    labels = _labels(stub)
    deletes = [lbl for lbl in labels if lbl.endswith("-delete-stack")]
    creates = [lbl for lbl in labels if lbl.endswith("-create-stack")]
    assert len(creates) == 1 + 20 and len(deletes) == 20 + 1, "the first client, 20 rebuilds, and the last stack removed at the end"
    for i in range(len(deletes) - 1):
        assert labels.index(deletes[i]) < labels.index(creates[i + 1]) < labels.index(deletes[i + 1])


def test_stack_names_are_distinct_follow_the_pattern_and_each_stack_is_deleted_once(tmp_path: Path) -> None:
    plan = _plan(list(m4.STAGES_DEFAULT), tmp_path).plan
    made = [x["argv"][x["argv"].index("--stack-name") + 1] for x in plan if x["kind"] == "aws-cli" and x["argv"][2] == "create-stack"]
    gone = [x["argv"][x["argv"].index("--stack-name") + 1] for x in plan if x["kind"] == "aws-cli" and x["argv"][2] == "delete-stack"]
    assert len(set(made)) == len(made) and made == gone, "each stack is deleted by the step that follows its use, in order"
    assert all(re.fullmatch(r"p5m-m4-\d{8}-c\d{2}", n) for n in made)


def test_every_create_goes_through_the_service_role_and_carries_the_tag(tmp_path: Path) -> None:
    for x in _plan(["g1"], tmp_path).plan:
        if x["kind"] == "aws-cli" and x["argv"][2] == "create-stack":
            assert x["argv"][x["argv"].index("--role-arn") + 1] == ROLE_ARN and "MeasurementId" in " ".join(x["argv"])
        if x["kind"] == "aws-cli" and x["argv"][2] == "create-volume":
            assert "MeasurementId" in " ".join(x["argv"]) and "CopyTagsToBackups=true" in " ".join(x["argv"])


def test_variant_b_takes_the_snapshot_before_the_old_stack_goes_and_restores_it_before_the_mount(tmp_path: Path) -> None:
    labels = _labels(_plan(["g10l"], tmp_path))
    first = f"g10l-{m4.VARIANT_B}-1"
    seq = [labels.index(f"{first}-{x}") for x in ("snapshot-create", "mutate", "delete-stack", "create-stack", "os-prepare", "snapshot-restore", "quick", "full")]
    assert seq == sorted(seq)
    others = [lbl for lbl in labels if re.match(rf"g10l-(?:{m4.VARIANT_A}|{m4.VARIANT_C})-\d-", lbl)]
    assert others and not any("snapshot" in lbl for lbl in others)


def test_variant_c_installs_the_bumped_lock_and_the_others_the_base_lock(tmp_path: Path) -> None:
    plan = _plan(["g10l"], tmp_path).plan

    def installed(variant: str) -> str:
        x = next(p for p in plan if p["label"] == f"g10l-{variant}-1-os-prepare")
        blob = next(c for c in json.loads(x["argv"][x["argv"].index("--parameters") + 1])["commands"] if "requirements.lock" in c and "base64 -d" in c)
        return base64.b64decode(blob.split()[1]).decode()
    assert "packaging==26.2" in installed(m4.VARIANT_C) and "packaging==26.1" in installed(m4.VARIANT_A) and "packaging==26.1" in installed(m4.VARIANT_B)
    assert "--require-hashes" in json.dumps(plan)


def test_the_client_install_uses_hashes_and_stages_the_tool_the_app_and_the_manifest(tmp_path: Path) -> None:
    x = next(p for p in _plan(["g1"], tmp_path).plan if p["label"].endswith("-os-prepare"))
    text = x["argv"][x["argv"].index("--parameters") + 1]
    for needle in ("pip install --require-hashes --no-deps --target /opt/p5m/lib", "/opt/p5m/app.py", m4.m1.TOOL, "sha256sum", "PREP_START", "PREP_END", "MAN_SHA"):
        assert needle in text


def test_the_volume_is_deleted_with_skip_final_backup_and_only_its_own_queue_entry_is_purged(tmp_path: Path) -> None:
    plan = _plan(["g1"], tmp_path).plan
    deletes = [x for x in plan if x["label"].endswith("delete-volume")]
    assert len(deletes) == 1 and "SkipFinalBackup=true" in " ".join(deletes[0]["argv"])
    assert [p["body"]["volume"].startswith("p5m_m4_g1_") for p in plan if p["label"].endswith("purge-queue")] == [True]


def test_the_new_clients_address_is_allowed_and_the_old_rule_removed_in_every_rebuild(tmp_path: Path) -> None:
    labels = _labels(_plan(["g1"], tmp_path))
    assert len([lbl for lbl in labels if lbl.endswith("export-rule-add")]) == 4 == len([lbl for lbl in labels if lbl.endswith("export-rule-delete")])


def test_the_plan_is_the_same_on_a_second_dry_run_and_a_started_block_stops_the_dry_run(tmp_path: Path) -> None:
    a, b = _plan(["g1"], tmp_path), _plan(["g1"], tmp_path)
    assert guards.plan_id(a.plan_ops()) == guards.plan_id(b.plan_ops()) and len(a.plan) > 40
    stub = DryStub(["g1"], tmp_path)
    stub.state["blocks"] = {"g1:reattach:2": "started"}
    with pytest.raises(SystemExit, match="mid-way resume"):
        stub.sequence()


def test_the_estimate_stays_under_the_ceiling_of_one_measurement() -> None:
    assert 0 < m4.total_estimate_usd() < guards.PER_RUN_COST_LIMIT_USD


def test_unknown_stage_is_refused_and_main_needs_an_m4_id(capsys: pytest.CaptureFixture[str]) -> None:
    assert m4.parse_stages("g10l, g1") == ["g10l", "g1"]
    with pytest.raises(ValueError):
        m4.parse_stages("g99")
    if m4.MID == m4.PLACEHOLDER_MID:
        assert m4.main(["status"]) == 2 and "P5_M4_MID" in capsys.readouterr().err


def test_a_stack_is_gone_on_does_not_exist_or_delete_complete() -> None:
    class Cf:
        def __init__(self, behaviour: str) -> None:
            self.behaviour = behaviour

        def describe_stacks(self, StackName: str) -> dict:  # noqa: N803
            if self.behaviour == "missing":
                raise RuntimeError(f"Stack with id {StackName} does not exist")
            return {"Stacks": [{"StackStatus": self.behaviour}]}

    class Sess:
        def __init__(self, behaviour: str) -> None:
            self.behaviour = behaviour

        def client(self, name: str) -> Cf:
            return Cf(self.behaviour)

    for behaviour, gone in (("missing", True), ("DELETE_COMPLETE", True), ("CREATE_COMPLETE", False)):
        stub = DryStub(["g1"], Path("."))
        stub.sess = Sess(behaviour)  # type: ignore[assignment]
        assert stub.stack_gone("p5m-m4-20261121-c01") is gone


# -- the driver role (IAM) ------------------------------------------------------------------------------------------------------------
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


def _acts(stmt: dict) -> list[str]:
    a = stmt["Action"]
    return [a] if isinstance(a, str) else list(a)


def _res(stmt: dict) -> str:
    return json.dumps(stmt["Resource"])


def check_driver_rebuild(stmts: list[dict]) -> None:
    """What the driver role may do for M4: stacks named p5m-m4-* only; creation only through the service role and with the tag; no EC2 or IAM of its own."""
    for s in stmts:
        assert s["Effect"] == "Allow"
        for a in _acts(s):
            assert a in {"cloudformation:CreateStack", "cloudformation:DeleteStack", "cloudformation:DescribeStacks", "cloudformation:DescribeStackEvents",
                         "cloudformation:DescribeStackResources", "iam:PassRole"}, a  # fmt: skip
        assert "*" != s["Resource"]
        if "cloudformation:CreateStack" in _acts(s):
            assert "stack/p5m-m4-*/*" in _res(s)
            cond = s.get("Condition", {}).get("StringEquals", {})
            assert cond.get("aws:RequestTag/MeasurementId") == STACK_MIDS and cond.get("cloudformation:RoleARN") == {"GetAtt": "RebuildStackRole.Arn"}
        elif "iam:PassRole" in _acts(s):
            assert s["Resource"] == {"GetAtt": "RebuildStackRole.Arn"} and s["Condition"]["StringEquals"]["iam:PassedToService"] == "cloudformation.amazonaws.com"
        else:
            assert "stack/p5m-m4-*/*" in _res(s)


def check_service_role(stmts: list[dict]) -> None:
    for s in stmts:
        assert s["Effect"] == "Allow"
        for a in _acts(s):
            assert not a.endswith(":*") and a != "*", a
            assert a.split(":")[0] in {"ec2", "iam"}, a
            if a.startswith("iam:"):
                assert a not in {"iam:PutRolePolicy", "iam:AttachUserPolicy", "iam:CreatePolicy", "iam:CreateUser", "iam:UpdateAssumeRolePolicy"}
        if s["Resource"] == "*":
            assert all(a.startswith("ec2:Describe") for a in _acts(s))
        if any(a.startswith("iam:") for a in _acts(s)):
            assert "role/p5m-m4-*" in _res(s) or "instance-profile/p5m-m4-*" in _res(s)
        if "ec2:RunInstances" in _acts(s) and "Condition" in s:
            assert s["Condition"]["StringEquals"]["aws:RequestTag/MeasurementId"] == STACK_MIDS
        if "ec2:TerminateInstances" in _acts(s):
            assert s.get("Condition", {}).get("StringEquals", {}).get("aws:ResourceTag/MeasurementId") == STACK_MIDS
        if "iam:AttachRolePolicy" in _acts(s):
            assert "AmazonSSMManagedInstanceCore" in json.dumps(s.get("Condition", {}))
        if "iam:PassRole" in _acts(s):
            assert s["Condition"]["StringEquals"]["iam:PassedToService"] == "ec2.amazonaws.com"


def _driver(template: dict) -> list[dict]:
    return template["Resources"]["DriverRebuildManagedPolicy"]["Properties"]["PolicyDocument"]["Statement"]


def _service(template: dict) -> list[dict]:
    return template["Resources"]["RebuildStackRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]


def test_the_m4_grant_is_off_by_default_and_exists_only_with_the_parameter(template: dict) -> None:
    assert template["Parameters"]["EnableRebuild"]["Default"] == "false"
    for name in ("RebuildStackRole", "DriverRebuildManagedPolicy"):
        assert template["Resources"][name]["Condition"] == "RebuildEnabled"
    assert template["Outputs"]["RebuildStackRoleArn"]["Condition"] == "RebuildEnabled"


def test_the_m4_grants_keep_their_rules(template: dict) -> None:
    check_driver_rebuild(_driver(template))
    check_service_role(_service(template))
    assert template["Resources"]["RebuildStackRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]["Principal"] == {"Service": "cloudformation.amazonaws.com"}


def test_the_driver_gets_no_ec2_or_iam_create_rights_of_its_own(template: dict) -> None:
    acts = {a for s in _driver(template) for a in _acts(s)}
    assert not any(a.startswith(("ec2:", "iam:Create", "iam:Put", "iam:Attach")) for a in acts)


@pytest.mark.parametrize("mutation", ["any-role", "no-tag", "star-resource", "wide-stack", "ec2", "create-role", "terminate-without-tag", "attach-any-policy", "passrole-star"])
def test_a_broader_grant_fails_the_checks(template: dict, mutation: str) -> None:
    drv, svc = copy.deepcopy(_driver(template)), copy.deepcopy(_service(template))
    create = next(s for s in drv if "cloudformation:CreateStack" in _acts(s))
    if mutation == "any-role":
        del create["Condition"]["StringEquals"]["cloudformation:RoleARN"]
    elif mutation == "no-tag":
        del create["Condition"]["StringEquals"]["aws:RequestTag/MeasurementId"]
    elif mutation == "star-resource":
        create["Resource"] = "*"
    elif mutation == "wide-stack":
        create["Resource"] = "arn:aws:cloudformation:ap-northeast-1:123456789012:stack/*"
    elif mutation == "ec2":
        drv.append({"Effect": "Allow", "Action": "ec2:RunInstances", "Resource": "arn:aws:ec2:ap-northeast-1:123456789012:instance/*"})
    elif mutation == "create-role":
        svc.append({"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": {"Fn::Sub": "arn:aws:iam::123456789012:role/p5m-m4-*"}})
    elif mutation == "terminate-without-tag":
        next(s for s in svc if "ec2:TerminateInstances" in _acts(s)).pop("Condition")
    elif mutation == "attach-any-policy":
        next(s for s in svc if "iam:AttachRolePolicy" in _acts(s))["Condition"] = {"StringEquals": {"x": "y"}}
    elif mutation == "passrole-star":
        next(s for s in drv if "iam:PassRole" in _acts(s))["Resource"] = "*"
    with pytest.raises(AssertionError):
        check_driver_rebuild(drv)
        check_service_role(svc)
def test_the_template_commit_falls_back_to_the_package_commit_when_the_driver_has_no_git(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_git(*a: Any, **k: Any) -> Any:
        raise FileNotFoundError("git")
    monkeypatch.setattr(m4.subprocess, "run", no_git)
    monkeypatch.delenv("P5_M4_TEMPLATE_COMMIT", raising=False)
    monkeypatch.setenv("P5_GIT_SHA", "a" * 40)
    assert m4.template_commit() == ("a" * 40, "the code commit of the driver package (no .git on the driver)")
    monkeypatch.setenv("P5_GIT_SHA", "abc1234")
    assert m4.template_commit() == ("unknown", "not available")
def test_the_delivered_manifest_matches_the_planned_symbol_once_it_is_bound(tmp_path: Path) -> None:
    """The dry-run cannot know the manifest the client makes; the run binds the symbol, so the plan gate maps the content back."""
    planned = DryStub(["g10l"], tmp_path).manifest_b64("g10l")
    assert planned == "<manifest-base64:g10l>"
    (tmp_path / "g10l.json").write_bytes(b'{"files": [["ds/f0001", "ab"]]}')
    real = DryStub(["g10l"], tmp_path)
    real.dry, real.save_state = False, lambda: None  # type: ignore[method-assign]
    content = real.manifest_b64("g10l")
    cmd = lambda b: {"argv": ["aws", "ssm", "send-command", "--parameters", json.dumps({"commands": [f"echo {b} | base64 -d > /root/m.json"]})]}  # noqa: E731
    assert guards._symbolize(cmd(content), real.bindings()) == guards._symbolize(cmd(planned), {})  # noqa: SLF001
def test_a_plan_gate_refusal_names_the_first_difference() -> None:
    gate = guards.PlanGate()
    gate.start(gate.register_dry_run([{"kind": "aws-cli", "argv": ["aws", "x", "--name", "c04"]}]))
    with pytest.raises(guards.GuardError, match=r"\.argv\[3\] at character 2: planned 'c04', actual 'c05'"):
        gate.authorize({"kind": "aws-cli", "argv": ["aws", "x", "--name", "c05"]}, {})
def test_the_export_rule_index_binding_leaves_the_region_of_later_calls_alone() -> None:
    swaps = {"<uuid-of:p5m_m4_policy>": "47244640265", "rules/<index:old-export-rule>": "rules/1"}
    bindings = {v: k for k, v in swaps.items()}
    delete = ops.export_rule_delete("<uuid-of:p5m_m4_policy>", "<index:old-export-rule>")[0]
    real = teardown._swap(delete, swaps).as_plan()  # noqa: SLF001
    assert real["path"].endswith("/47244640265/rules/1") and guards._symbolize(real, bindings) == delete.as_plan()  # noqa: SLF001
    later = {"kind": "aws-cli", "argv": ["aws", "cloudformation", "create-stack", "--region", "ap-northeast-1"]}
    assert guards._symbolize(later, bindings) == later  # noqa: SLF001
def test_a_repetition_resumed_at_the_client_creation_plans_neither_the_old_client_nor_its_deletion(tmp_path: Path) -> None:
    full = _labels(_plan(["g10l"], tmp_path))
    stub = DryStub(["g10l"], tmp_path)
    stub.state["resume_at_create"] = {"g10l:reattach-and-restore:1": "EC2 capacity refusal"}
    stub.state["blocks"] = {"g10l:reattach-and-restore:1": "started"}
    stub.sequence()
    resumed = _labels(stub)
    b1 = [lbl for lbl in resumed if lbl.startswith("g10l-reattach-and-restore-1-")]
    assert b1[0] == "g10l-reattach-and-restore-1-create-stack" and "g10l-reattach-and-restore-1-snapshot-create" not in b1
    assert "g10l-reattach-and-restore-1-snapshot-restore" in b1 and "g10l-reattach-and-restore-1-delete-stack" not in b1
    assert [lbl for lbl in full if lbl.startswith("g10l-reattach-and-restore-2-")] == [lbl for lbl in resumed if lbl.startswith("g10l-reattach-and-restore-2-")]
def test_the_dry_pass_leaves_the_old_client_address_of_a_resumed_repetition_in_place(tmp_path: Path) -> None:
    stub = DryStub(["g10l"], tmp_path)
    stub.state |= {"prev_client_ip": "10.0.0.7", "client_ip": "10.0.0.7", "resume_at_create": {"g10l:reattach-and-restore:1": "capacity"}, "blocks": {"g10l:reattach-and-restore:1": "started"}}
    stub.sequence()
    assert stub.state["prev_client_ip"] == "10.0.0.7"
def test_client_seconds_never_go_back_when_a_client_comes_up_without_a_recorded_stop() -> None:
    from benchmarks.recovery import m2_backup_restore as m2  # noqa: PLC0415
    x = object.__new__(m2.M2)
    x.state, x.dry = {"client": {"up_since": 1000.0, "seconds": 50.0}}, False
    x.persist = lambda: None  # type: ignore[method-assign]
    x._client_up(1600.0)  # noqa: SLF001
    assert x.state["client"] == {"up_since": 1600.0, "seconds": 650.0}
def test_a_capacity_refusal_switches_to_the_fallback_type_and_the_resumed_plan_removes_the_rolled_back_stack(tmp_path: Path) -> None:
    stub = DryStub(["g10l"], tmp_path)
    assert "ParameterKey=InstanceType,ParameterValue=c7gn.large" in stub.stack_params()
    real = DryStub(["g10l"], tmp_path)
    real.dry, real.current_bid = False, "g10l:reattach-and-restore:1"
    real.save_state = lambda: None  # type: ignore[method-assign]
    with pytest.raises(SystemExit, match="capacity fallback"):
        real.fall_back("p5m-m4-20261122-c08", "We currently do not have sufficient c7gn.large capacity")
    assert real.state["client_instance_type"] == "c6gn.large" and real.state["retry_requested"] and "g10l:reattach-and-restore:1" in real.state["resume_at_create"]
    assert m4.CAPACITY_REFUSAL.search("We currently do not have sufficient c7gn.large capacity in the Availability Zone") and not m4.CAPACITY_REFUSAL.search("not authorized")
    resumed = DryStub(["g10l"], tmp_path)
    resumed.state |= {k: real.state[k] for k in ("client_instance_type", "rolled_back_stack", "resume_at_create")} | {"blocks": {"g10l:reattach-and-restore:1": "started"}}
    resumed.sequence()
    labels = [x["label"] for x in resumed.plan]
    i = labels.index("g10l-reattach-and-restore-1-delete-rolled-back-stack")
    assert labels[i + 1] == "g10l-reattach-and-restore-1-create-stack"
    create = resumed.plan[i + 1]
    assert "ParameterKey=InstanceType,ParameterValue=c6gn.large" in create["argv"]
    assert not [lbl for lbl in labels if lbl.endswith("delete-rolled-back-stack") and not lbl.startswith("g10l-reattach-and-restore-1-")]
class _Created:
    def __init__(self, created: list[dict[str, Any]]) -> None:
        self._c = created
    def created(self) -> list[dict[str, Any]]:
        return self._c
def test_a_planned_stack_left_by_a_stopped_attempt_is_abandoned(tmp_path: Path) -> None:
    stub = DryStub(["g10l"], tmp_path)
    stub.manifest = _Created([{"entry_id": "e5", "kind": "stack", "name": "p5m-m4-20261122-c04", "state": "created"}])  # type: ignore[assignment]
    assert stub.find_planned({"entry_id": "e7", "kind": "stack", "name": "p5m-m4-20261122-c04"}) is None
    stub.manifest = _Created([])  # type: ignore[assignment]
    stub.stack_gone = lambda name: True  # type: ignore[method-assign]
    assert stub.find_planned({"entry_id": "e9", "kind": "stack", "name": "p5m-m4-20261122-c08"}) is None
def test_a_later_stage_installs_its_own_client_and_makes_the_export_policy_again(tmp_path: Path) -> None:
    after_g10l = {"client-install": True, "export-policy": True, "tool-228b732d1253": True, "client-for": "p5m-m4-20261122-c18"}
    stub = DryStub(["g1"], tmp_path)
    stub.state["flags"] = dict(after_g10l)
    stub.sequence()
    labels = _labels(stub)
    assert {"up-export-policy", "client-install", "client-stage-tool"} <= set(labels)
    assert stub.state["flags"] == after_g10l  # the dry-run leaves the flags as it found them
    resumed = DryStub(["g1"], tmp_path)  # the first client exists and the volume was made before the policy was gone
    resumed.state |= {"flags": {**after_g10l, "g1:setup:volume": True}, "cur_stack": {"name": "p5m-m4-20261122-c19"}}
    resumed.sequence()
    rl = _labels(resumed)
    assert "g1-setup-first-create-stack" not in rl and "client-install" in rl and rl.index("up-export-policy") < rl.index("g1-setup-volume-export-policy") < rl.index("g1-setup-mount")
def test_every_stage_deletes_its_own_last_client_even_when_an_earlier_stage_ended_first(tmp_path: Path) -> None:
    stub = DryStub(["g1"], tmp_path)
    stub.state["blocks"] = {"final": "done"}  # what the first stage of the series left
    stub.sequence()
    assert _labels(stub)[-1] == "final-delete-stack"


def test_g10r_plans_variant_b_four_times_on_its_own_volume(tmp_path: Path) -> None:
    labels = _labels(_plan(["g10r"], tmp_path))
    text = " ".join(labels)
    assert "g10r" in text and "reattach-and-restore" in text and "bump-and-reattach" not in text
    assert m4.VARIANTS_BY_KEY["g10r"] == (m4.VARIANT_B,) and m4.vol_name("g10r") == "p5m_m4_g10r_v1" and m4.SERIES_GIB["g10r"] == 10
    assert m4.parse_stages("g10r") == ["g10r"]
