# Performance Benchmark Suite

## Overview

Measures scan latency, event pipeline throughput, and quarantine response time
for the FSx for ONTAP Cyber Resilience architecture.

## Methodology

| Benchmark | Measurement | Load Profile |
|-----------|------------|--------------|
| Scan Latency | File write → ICAP → verdict → EventBridge | 100, 500, 1000 files/min |
| Pipeline Throughput | Max events/second before DLQ overflow | Increasing load until failure |
| Quarantine Response | EventBridge event → export policy restricted | Single event, isolated |

## Caveats

> **Important**: These benchmarks are run in a specific test environment and
> should NOT be interpreted as production performance guarantees. Results may
> vary based on FSx for ONTAP throughput capacity, scanner instance types,
> network configuration, and concurrent workload.

- Test environment: single-AZ, dedicated scanners, no competing workload
- FSx for ONTAP throughput: configurable (documented per run)
- Results include percentile distributions (p50, p95, p99)
- Each result includes estimated execution cost

## Usage

```bash
# Dry-run mode (no real infrastructure, for CI validation)
python3 benchmarks/run_benchmark.py --dry-run

# Full run (requires deployed environment)
python3 benchmarks/run_benchmark.py \
  --management-endpoint <fsx-management-dns> \
  --queue-url <sqs-queue-url> \
  --output results/run-$(date +%Y%m%d).json
```

## Output Format

```json
{
  "benchmark_id": "scan-latency-1000-fpm",
  "timestamp": "2026-07-15T10:00:00Z",
  "environment": {
    "instance_type": "c6g.xlarge",
    "fsx_throughput_mbps": 512,
    "region": "ap-northeast-1"
  },
  "results": {
    "p50_ms": 12,
    "p95_ms": 25,
    "p99_ms": 42,
    "max_ms": 85,
    "total_files": 1000,
    "duration_seconds": 60
  },
  "estimated_cost_usd": 3.50,
  "caveats": [
    "Single AZ deployment",
    "Synthetic workload (uniform file sizes)",
    "Not a production performance estimate"
  ]
}
```

## Recovery measurements

Timing of recovery operations (snapshot restore, FlexClone, backup restore, AWS Backup restore
testing, clean rebuild, SnapMirror) uses a separate toolset with its own record format, safety
guards and teardown rules. See [`recovery/README.md`](recovery/README.md).

Evidence left by each access path, clock offsets between evidence sources, and evidence preservation on the
data side use another separate toolset that builds on the recovery one. See [`forensics/README.md`](forensics/README.md).

Public aggregates of the recovery measurements (one file per measurement, sample runs on one verification file system) are in [`recovery/results/`](recovery/results/). They include the aggregates written by `recovery/extra_summarize.py`: the gate for AWS Backup with a logically air-gapped vault (`phase5-gate-<date>.json`) and the M2 "readable" restore measurement (`phase5-m2-readable-<date>.json`). The numbers in [the recovery measurement results](../docs/en/recovery-measurement-results.md) are checked against them with `python3 -m benchmarks.recovery.summarize --check`.

Public aggregates of the forensics measurements (FM1 to FM5, sample runs on one verification file system) are in [`forensics/results/`](forensics/results/). The numbers in [the forensics measurement results](../docs/en/forensics-measurement-results.md) are checked against them with `python3 -m benchmarks.forensics.summarize --check`.
