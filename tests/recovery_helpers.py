"""Shared builders for the recovery-measurement tests (placeholders only, no real identifiers)."""

from __future__ import annotations

import copy
from typing import Any

FS_ID = "fs-0123456789abcdef0"
ACCOUNT = "123456789012"
UUID_A = "11111111-2222-3333-4444-123456789012"
UUID_B = "66666666-7777-8888-9999-aaaaaaaaaaaa"


def valid_record(**over: Any) -> dict[str, Any]:
    """Return a schema-valid Run_Record; keyword arguments replace top-level keys."""
    rec: dict[str, Any] = {
        "schema_version": "1",
        "measurement_id": "p5-m1-20261120",
        "run_id": "p5-m1-20261120-volume-snapshot-restore-10gib-large-r02",
        "measurement": "M1",
        "variant": "volume-snapshot-restore",
        "purpose": "new-condition",
        "started_at": "2026-11-20T01:00:12Z",
        "ended_at": "2026-11-20T01:03:40Z",
        "environment": {
            "ontap_version": "9.18.1P6",
            "region": "ap-northeast-1",
            "fs_generation": 1,
            "fs_deployment": "SINGLE_AZ_1",
            "throughput_capacity_mbps": 128,
            "ssd_capacity_gib": 1024,
            "ssd_used_gib_before": 54,
            "recovery_queue_used_gib_before": 0,
            "client_instance_type": "c7gn.large",
            "client_baseline_gbps": 6.25,
            "data_shape": {"profile": "large-file", "file_size_mib": 1024, "file_count": 10, "incompressible": True},
            "storage_efficiency": {"compression": False, "dedupe": False},
            "test_volume": {"snapshot_policy": "none", "autosize": False, "tiering_policy": "none"},
            "background_load": {
                "file_server_disk_throughput_utilization_max_pct": 2.1,
                "network_throughput_utilization_max_pct": 1.4,
            },
            "clock_offsets_ms": {"client_vs_ontap_start": 12, "client_vs_ontap_end": 15},
            "script_git_sha": "0" * 40,
            "aws_cli_version": "2.x",
            "boto3_version": "1.x",
        },
        "config": {"size_gib": 10, "route": "rest-patch", "order": 3, "cold": False, "repetition": 2, "of": 4},
        "timings": {
            "t_ontap_job_start_at": "2026-11-20T01:00:13Z",
            "t_ontap_job_end_at": "2026-11-20T01:00:41Z",
            "t5_quick_check_done_at": "2026-11-20T01:00:44Z",
            "full_check_done_at": "2026-11-20T01:02:16Z",
            "s_restore_seconds": 31.4,
            "s_restore_clock_pair": ["ontap", "client"],
            "timings_error_ms": 63,
            "full_check_seconds": 92.1,
        },
        "result": "ok",
        "error": None,
        "checks": [{"name": "quick_check", "ok": True}, {"name": "full_sha256_manifest", "ok": True}],
        "resources": [{"kind": "ontap-volume", "ref": "<volume>"}],
        "estimated_cost_usd": 0.02,
        "caveats": [],
        "variance": {"group": "m1-volume-snapshot-restore-10gib-large-rest-patch"},
    }
    rec = copy.deepcopy(rec)
    rec.update(over)
    return rec
