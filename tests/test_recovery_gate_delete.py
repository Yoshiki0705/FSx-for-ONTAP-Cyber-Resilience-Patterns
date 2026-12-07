"""gate_delete: the gate file system goes only when everything on it is the gate's, in the order FSx requires (volumes, SVM, file system)."""
from __future__ import annotations

from typing import Any

import pytest

from benchmarks.recovery import gate_delete as gd

FS = "fs-0123456789abcdef0"


class VolumeNotFound(Exception):
    pass


class FileSystemNotFound(Exception):
    pass


class FakeFsx:
    def __init__(self, volumes: list[str], svms: list[str] | None = None, tag: str = gd.GATE_MID) -> None:
        self.vols = {f"fsvol-{n:017x}": {"VolumeId": f"fsvol-{n:017x}", "Name": name, "Lifecycle": "CREATED"} for n, name in enumerate([f"{gd.SVM_NAME}_root", *volumes])}
        self.svms = {f"svm-{n:017x}": {"StorageVirtualMachineId": f"svm-{n:017x}", "Name": name, "Lifecycle": "CREATED"} for n, name in enumerate(svms or [gd.SVM_NAME])}
        self.fs: dict[str, Any] | None = {"FileSystemId": FS, "Tags": [{"Key": "MeasurementId", "Value": tag}], "Lifecycle": "AVAILABLE"}
        self.calls: list[str] = []
        self.polls = 0

    def _tick(self) -> None:  # a DELETING object is gone at the next look
        self.polls += 1
        for d in (self.vols, self.svms):
            for k in [k for k, v in d.items() if v["Lifecycle"] == "DELETING"]:
                d.pop(k)
        if self.fs and self.fs["Lifecycle"] == "DELETING":
            self.fs = None

    def describe_file_systems(self, FileSystemIds: list[str]) -> dict[str, Any]:  # noqa: N803
        if self.fs is None:
            raise FileSystemNotFound("gone")
        return {"FileSystems": [self.fs]}

    def describe_storage_virtual_machines(self, Filters: Any) -> dict[str, Any]:  # noqa: N803
        return {"StorageVirtualMachines": list(self.svms.values())}

    def describe_volumes(self, Filters: Any) -> dict[str, Any]:  # noqa: N803
        return {"Volumes": list(self.vols.values())}

    def delete_volume(self, VolumeId: str, OntapConfiguration: dict[str, Any]) -> None:  # noqa: N803
        assert OntapConfiguration == {"SkipFinalBackup": True}
        self.calls.append(f"vol {self.vols[VolumeId]['Name']}")
        self.vols[VolumeId]["Lifecycle"] = "DELETING"

    def delete_storage_virtual_machine(self, StorageVirtualMachineId: str) -> None:  # noqa: N803
        assert all(v["Name"].endswith("_root") for v in self.vols.values()), "an SVM is deleted only after its volumes are gone"
        self.calls.append("svm")
        self.svms[StorageVirtualMachineId]["Lifecycle"] = "DELETING"
        for k in [k for k, v in self.vols.items() if v["Name"].endswith("_root")]:
            self.vols.pop(k)

    def delete_file_system(self, FileSystemId: str) -> None:  # noqa: N803
        assert not self.svms and not self.vols, "the file system is deleted only after its SVMs and volumes are gone"
        self.calls.append("fs")
        assert self.fs is not None
        self.fs["Lifecycle"] = "DELETING"


def test_volumes_then_the_svm_then_the_file_system_each_after_the_previous_is_gone() -> None:
    fsx = FakeFsx(["p5m_gate_s01", "p5m_gate_s120", "p5m_m5x_clag"])
    sent = gd.run(fsx, FS, sleep=lambda _s: fsx._tick(), now=lambda: 0.0)
    assert fsx.calls == ["vol p5m_gate_s01", "vol p5m_gate_s120", "vol p5m_m5x_clag", "svm", "fs"] and len(sent) == 5
    assert gd.inventory(fsx, FS)["file_system"] is None


@pytest.mark.parametrize(("volumes", "svms", "tag"), [(["p5m_gate_s01", "marutest_s3ap01"], None, gd.GATE_MID), (["p5m_gate_s01"], [gd.SVM_NAME, "fsxsvm03"], gd.GATE_MID),
                                                      (["p5m_gate_s01"], None, "p5-m4-20261122")])
def test_anything_that_is_not_the_gate_stops_the_run_before_a_delete(volumes: list[str], svms: list[str] | None, tag: str) -> None:
    fsx = FakeFsx(volumes, svms, tag)
    with pytest.raises(gd.Refused):
        gd.run(fsx, FS, sleep=lambda _s: None, now=lambda: 0.0)
    assert fsx.calls == []


def test_a_file_system_that_is_already_gone_is_complete() -> None:
    fsx = FakeFsx([])
    fsx.fs = None
    assert gd.run(fsx, FS) == [] and fsx.calls == []
