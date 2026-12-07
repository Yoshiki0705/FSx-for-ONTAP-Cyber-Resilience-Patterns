"""Builders of the executor tests: a private directory with a baseline and the synced ledger, and a fake ONTAP client."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from benchmarks.forensics import runner
from benchmarks.recovery import ontap as ontap_mod
from tests.forensics_helpers import FS_ID

DATE = "20261121"
CLIENT = "i-0123456789abcdef0"
BASELINE = {
    "file_system": {"id": FS_ID, "management_endpoint_dns": "mgmt.example.invalid", "generation": 1, "deployment_type": "SINGLE_AZ_1", "throughput_capacity_mbps": 128, "ssd_capacity_gib": 1024},
    "management_certificate": {"sha256_fingerprint": "aa" * 32},
    "ontap": {"cluster_name": "c", "cluster_uuid": "u", "version": "9.18.1P6"},
    "ssd_usage": {"storage_used_ssd_gib_approx": 100},
}
def make_private(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, ledger: dict[str, float] | None = None, options: dict[str, Any] | None = None) -> Path:
    """``P5_PRIVATE_DIR`` with the second pillar's baseline, the synced ledger and a ``run.json``."""
    priv = tmp_path / "private"
    (priv / "measurements" / "phase5").mkdir(parents=True)
    (priv / "measurements" / "phase5" / "environment-baseline.json").write_text(json.dumps(BASELINE))
    (priv / "measurements" / "phase6").mkdir(parents=True)
    (priv / "measurements" / "phase6" / "cost-ledger.json").write_text(json.dumps({"measurements_usd": ledger if ledger is not None else {"p5-m2-20261120": 2.0}}))
    monkeypatch.setenv("P5_PRIVATE_DIR", str(priv))
    monkeypatch.delenv("P6_DATE", raising=False)
    runner.save_settings({"date": DATE, "client": {"instance_id": CLIENT}, "client_up": False, "options": {"client_address": "10.0.0.5", **(options or {})}})
    return priv
class FakeOntap:
    """Records every request; ``routes`` maps ``(METHOD, path prefix)`` to a value, a callable or an exception to raise."""
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, Any, Any]] = []
        self.routes: dict[tuple[str, str], Any] = {}
    def request(self, method: str, path: str, body: Any = None, query: Any = None, **_: Any) -> dict[str, Any]:
        self.calls.append((method, path, body, query))
        for (m, prefix), value in sorted(self.routes.items(), key=lambda kv: -len(kv[0][1])):
            if m == method and path.startswith(prefix):
                if isinstance(value, BaseException):
                    raise value
                return value(body, query) if callable(value) else value
        return {}
    def cli(self, method: str, cli_path: str, body: Any = None, query: Any = None) -> dict[str, Any]:
        return self.request(method, f"/private/cli/{cli_path.strip('/')}", body, query)
    def writes(self) -> list[tuple[str, str, Any, Any]]:
        return [c for c in self.calls if c[0] != "GET"]
def ontap_error(status: int = 400, kind: str = "validation", code: str = "917505") -> ontap_mod.OntapError:
    return ontap_mod.OntapError(status, "refused", "/x", code, kind)
def real_instance(cls: Any, fake: FakeOntap, stages: list[str]) -> Any:
    """A run-mode instance of an executor, armed with the plan its own dry sequence made (what ``driver run`` does once the plan id matches)."""
    inst = cls(dry=True)
    inst.sequence(stages)
    inst.prepare_run("f" * 64, ontap_session=False)
    inst.client = fake
    return inst
@pytest.fixture(autouse=True)
def no_aws(monkeypatch: pytest.MonkeyPatch) -> None:
    """A unit test never reaches AWS: any boto3 client of the executors' session raises (``reconcile_client`` logs it and goes on)."""
    from benchmarks.recovery import m0_capability as m0  # noqa: PLC0415
    def refuse(self: Any, name: str, *a: Any, **k: Any) -> Any:
        raise AssertionError(f"unit tests do not call AWS ({name})")
    monkeypatch.setattr(m0._TimeoutSession, "client", refuse)  # noqa: SLF001
