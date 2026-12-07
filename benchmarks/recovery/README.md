# Recovery measurement tooling

Scripts and checks for measuring how long recovery operations take on Amazon FSx for NetApp
ONTAP (snapshot restore, FlexClone, backup restore, AWS Backup restore testing, clean rebuild,
SnapMirror, freshness). This directory holds the shared foundation. The per-measurement scripts
(`m1_*.py` to `m6_*.py`) are added with each measurement.

Nothing here is a production performance claim. A run is a sample taken on one file system, in one
Region, on one ONTAP version, and every record carries that environment.

## Modules

| Module | Role |
|---|---|
| `common.py` | Run record validation (`schemas/run-record.schema.json`), group names, tags, the chained `index.jsonl`, the `P5_PRIVATE_DIR` rule |
| `variance.py` | Min, median and max of a group; the comparison rule (a difference needs 4 or more runs per group, measured alternately, with non-overlapping ranges); clock-error rule; evidence tier |
| `guards.py` | Refusals: name prefix and tags, manifest UUID match for destructive operations, account, Region and cluster identity, SSD headroom, data and cost limits, irreversible operations, `SkipFinalBackup`, dry-run plan identity |
| `ontap.py` | ONTAP REST route on top of `solutions/shared/ontap_client.py`: error codes, one-shot stop on a failed login, controls for capability probes, certificate pin, port forward |
| `ops.py` | Operations as data (REST calls, `aws` calls, ONTAP CLI lines), the check that a plan holds real calls only, and the executor |
| `dataset.py` | Test data, manifests, the quick check (T5) and the full check |
| `teardown.py` | Teardown manifest, Export gate, ordered teardown, recovery queue purge, two not-found rounds |
| `sanitize.py`, `summarize.py` | Public aggregate (allow-list projection and scan), and the check of published numbers |

## Working rules

1. Set `P5_PRIVATE_DIR` to the absolute path of the main working tree's `.private/`. Raw records,
   the teardown manifest and `index.jsonl` live there, never inside a worktree (a worktree removal
   deletes them). The tooling refuses to start otherwise.
2. Build the operations, show them as the dry-run, and register them with `guards.PlanGate`. An
   execution is allowed only as the exact list the dry-run showed. Runtime values (UUIDs, job IDs,
   timestamps) are replaced by symbols before comparing; names, API paths and arguments are not.
3. Destructive operations (snapshot restore, break, resync, release, delete, queue purge) run only on
   resources recorded as `created` in the teardown manifest with the same UUID. A name prefix alone
   is not enough.
4. Export what teardown destroys before tearing down. Teardown refuses to start without an Export.
5. A teardown is complete only after two read-only rounds, 60 seconds and then 10 minutes after the
   last delete, in which every manifest entry is not found.

## Citing a number

Write the number followed by a comment naming the group and the statistic:

```
31.5<!-- p5:m1-volume-snapshot-restore-10gib-large-rest-patch:median -->
```

`python3 -m benchmarks.recovery.summarize --check` (part of `make test`) compares each annotated
number with the tracked aggregate under `results/`. It reads no raw record.
`--verify-source` rebuilds the aggregate from the raw records on the maintainer's machine.

## Tests

```bash
.venv/bin/python -m pytest tests/test_recovery_*.py -q
```

The ONTAP and AWS calls are replaced by fakes. A passing test run shows the logic, the guards and
the shape of each call. It does not show that the call works on a real file system; each
measurement's run records do that.
