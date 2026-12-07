"""Shared builders for the third pillar's tests (placeholders only, no real identifiers)."""
from __future__ import annotations

import copy
from typing import Any

from tests.recovery_helpers import ACCOUNT, FS_ID, UUID_A, UUID_B  # noqa: F401 - re-exported for the tests

MID = "p6-fm1-20261120"


def fm1_record(**over: Any) -> dict[str, Any]:
    """The FM1 record from the design document's "Run_Record の拡張" section (schema-valid)."""
    rec: dict[str, Any] = {
        "schema_version": "1",
        "measurement_id": MID,
        "run_id": f"{MID}-ap-probe-head-r02",
        "measurement": "FM1",
        "variant": "ap-probe",
        "purpose": "new-condition",
        "started_at": "2026-11-20T01:00:12Z",
        "ended_at": "2026-11-20T01:21:40Z",
        "environment": {
            "ontap_version": "9.18.1P6",
            "region": "ap-northeast-1",
            "fs_generation": 1,
            "fs_deployment": "SINGLE_AZ_1",
            "throughput_capacity_mbps": 128,
            "ssd_capacity_gib": 1024,
            "ssd_used_gib_before": 100,
            "recovery_queue_used_gib_before": 0,
            "client_instance_type": "c7gn.large",
            "client_baseline_gbps": 1.0,
            "data_shape": {"profile": "none"},
            "storage_efficiency": {"compression": False, "dedupe": False},
            "test_volume": {"snapshot_policy": "none", "autosize": False, "tiering_policy": "none"},
            "background_load": {
                "file_server_disk_throughput_utilization_max_pct": 1.0,
                "network_throughput_utilization_max_pct": 1.0,
            },
            "clock_offsets_ms": {"client_chrony": 3.1},
            "script_git_sha": "abc1234",
            "aws_cli_version": "2.x",
            "boto3_version": "1.x",
            "audit": {"format": "xml", "destination_volume_gib": 10, "rotate_size_mb": 100, "rotate_limit": 0, "audit_guarantee": True},
            "cloudtrail": {"trail_kind": "existing", "selector": "AWS::S3::AccessPoint", "log_file_validation": True},
        },
        "config": {
            "route": "s3-access-point",
            "operation": "HeadObject",
            "principal": "allowed",
            "probe_id": "p6f_k0007_head",
            "repetition": 2,
            "of": 4,
            "plan_id": "0" * 64,
            "fields_observed": {"cloudtrail": ["eventName", "resources", "additionalEventData.startTime"], "ontap_audit": []},
            "time_differences_ms": {"cloudtrail_event_time_outside_interval": 0},
        },
        "timings": {
            "probe_sent_at": "2026-11-20T01:02:03.412Z",
            "probe_returned_at": "2026-11-20T01:02:03.615Z",
            "cloudtrail_event_time_at": "2026-11-20T01:02:03Z",
            "cloudtrail_logfile_available_at": "2026-11-20T01:05:11Z",
            "cloudtrail_delivery_seconds": 188.0,
        },
        "result": "ok",
        "error": None,
        "control": True,
        "checks": [
            {"name": "control_ok", "ok": True},
            {"name": "cloudtrail_recorded", "ok": True},
            {"name": "ontap_audit_not_recorded", "ok": True},
        ],
        "resources": [{"kind": "ontap-volume", "ref": "<volume>"}, {"kind": "s3-access-point", "ref": "<access-point>"}],
        "estimated_cost_usd": 0.01,
        "caveats": ["sample result; existing trail"],
        "variance": {"group": "fm1-ap-probe-head-s3-access-point", "n": 4, "min": 151.0, "median": 188.0, "max": 241.0},
    }
    rec = copy.deepcopy(rec)
    rec.update(over)
    return rec
