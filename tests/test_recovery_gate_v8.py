"""Gate V8 repetitions: the stack keeps repetition 1's shape with its own vault; a KMS refusal is the expected copy result."""
from __future__ import annotations

from benchmarks.recovery import gate_v8 as v8


def test_the_stack_uses_the_aws_managed_key_and_its_own_vault() -> None:
    params = dict(p.split(",", 1)[0].split("=", 1)[1:] + [p.split("ParameterValue=", 1)[1]] for p in v8.stack_parameters("subnet-0123456789abcdef0", "sg-0123456789abcdef0"))
    assert params["KeyMode"] == "aws-managed" and params["StandardVaultName"] == "p5-gate-20261121-v8b-std" and params["MeasurementId"] == "p5-gate-20261121"


def test_the_copy_outcome_names_the_kms_refusal() -> None:
    assert v8.outcome({"State": "FAILED", "MessageCategory": "KMS_KEY_ERROR"}) == "refused-kms"
    assert v8.outcome({"State": "COMPLETED"}) == "copied"
    assert v8.outcome({"State": "FAILED", "MessageCategory": "ACCESS_DENIED"}) == "other:FAILED"


def test_the_copy_names_the_vaults_retention_so_only_the_key_can_refuse_it() -> None:
    from pathlib import Path  # noqa: PLC0415
    src = Path(v8.__file__).read_text()
    assert v8.LAG_RETENTION_DAYS == 7 and '"--lifecycle", f"DeleteAfterDays={LAG_RETENTION_DAYS}"' in src
