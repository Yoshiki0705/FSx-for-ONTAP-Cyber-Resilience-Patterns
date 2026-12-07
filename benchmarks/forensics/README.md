# Forensics measurement tooling

Scripts and checks for measuring which evidence the access paths of Amazon FSx for NetApp ONTAP leave
behind (NFS, SMB, S3 Access Points, the ONTAP management plane, the AWS control plane), how their clocks
line up, and how long it takes to preserve evidence on the data side. It imports the recovery
measurement tooling in `../recovery/` (records, guards, ONTAP client, teardown, public projection) and
adds only what differs.

Nothing here is a legal or compliance judgement, and nothing here is a production performance claim. A run
is a sample taken on one file system, in one Region, on one ONTAP version, and every record carries that
environment. FM1 to FM5 ran on one verification file system in ap-northeast-1 (ONTAP 9.19.1P4) between 2026-11-25 and
2026-11-30 (UTC). The public aggregates are in `results/` (built by `summarize.py --build ... --reanalysis <reanalysis dir>`,
checked against the documents by `summarize.py --check`); the results are explained in
`docs/{ja,en}/forensics-measurement-results.md` and the guide is `docs/{ja,en}/forensics-evidence-guide.md`.

## Modules

| Module | Role |
|---|---|
| `profile.py` | The names and tags of this tooling: ONTAP resources start with `p6f_`, AWS resources with `p6f-`, tags `Layer=forensics`, `Component=phase6-measurement`, measurement ids `p6-fm<1-6>-<date>` |
| `evidence.py` | The evidence file list (path, size and SHA-256 of every file, root hash) and the chain-of-custody log (each line carries the hash of the line before it). Reads trees without following links |
| `cloudtrail_reader.py`, `audit_reader.py` | Read-only readers: an existing trail's log files, and ONTAP XML audit logs (a DOCTYPE or an entity is refused; sizes are bounded) |
| `correlate.py` | Clock offsets from a round trip, signed distance of a source's time to an operation's interval, and the matching window |
| `ops_forensics.py`, `plan.py` | Operations as data (`vserver audit`, access points, volumes, reads of the trail) and the dry-run of every stage |
| `runner.py`, `fm1_s3ap.py` to `fm5_preservation.py` | The executors: one `sequence()` lists the operations (dry-run) and runs them (state and blocks, a read is repeated after a lost connection, a write is sent once and stops the run if it fails, every created resource enters the teardown manifest first) |
| `fm_guards.py`, `cli_rest.py` | The allow-list of writes (only `p6f_` objects, no SnapLock or Snapshot locking, one approved `PATCH /api/security/audit`) and the translation of ONTAP CLI lines to the REST private-CLI passthrough |
| `client_probe.py` | The tool copied to the Measurement_Client (S3 probe operations, NFS operations, hashing and tamper checks) |
| `chain.py` | The unattended chain after the second pillar's M3 on the driver instance |
| `teardown_kinds.py` | Resource kinds added to the shared teardown (access point, audit configuration, accounts, buckets, trail, NFSv4 ACL setting) |
| `state_gate.py` | Leaves a measurement out of the aggregate when the file system changed during it or a maintenance window overlapped it |
| `decision_record.py` | Builds the decision side of the recovery point record and checks it against that record's schema |
| `sanitize.py`, `summarize.py` | Public projection with extra identifier patterns, and the aggregate and the check of published numbers |

## Working rules

1. The dry-run comes first. `python3 -m benchmarks.forensics.plan --dry-run --all` builds every stage, refuses
   a step that is not a real call, an irreversible or approval-needing step, or a name outside the profile,
   and prints a plan id. It writes one file, the access point request, under the private directory.
2. Irreversible features (SnapLock, locked Snapshots, Object Lock, Vault Lock, an organization trail) and
   cluster-wide log forwarding are refused in the plan. They are not part of these measurements.
3. A claim that something is not recorded needs a control from the same run (an operation that is recorded)
   and at least three runs that agree. A group whose runs disagree is reported as disagreeing.
4. Raw records, the teardown manifest, the shared cost ledger and the session lock live under
   `P5_PRIVATE_DIR` (the main working tree's `.private/`), never inside a worktree.
5. `python3 -m benchmarks.forensics.summarize --check` compares the numbers in the results documents with the
   tracked aggregate. It reads no raw record, so it runs in CI.
6. `templates/forensics-measurement-roles.yaml` names its IAM roles, so it needs `--capabilities CAPABILITY_NAMED_IAM`
   when it is deployed. It is validated here (cfn-lint, cfn-guard, the structure tests) and is not deployed by this change.
7. Driver instance (direct ONTAP connection). The third pillar uses the second pillar's driver stack template
   (`templates/recovery-measurement-driver.yaml`), `driver_ctl` and `scripts/recovery/driver-instance.sh`, with one
   stack per series (`MeasurementId` `p6-fm<N>-<date>`). The forensics permissions (one trail, its log bucket, access
   point attach and delete, a tagged SVM, tag probes) exist only when `ForensicsTrailArn` and `ForensicsTrailBucketName`
   are set. `driver_ctl ... --phase phase6` delivers `benchmarks/forensics`, keeps state under `measurements/phase6`
   and takes the cluster identity and certificate pin from the shared `measurements/phase5/environment-baseline.json`.
   `python3 -m benchmarks.forensics.driver` offers `dry-run` (the executors' plan; the last line is `plan_id=<sha256> stages=<n>`),
   `inspect`, `preflight-reads` (GET only), `bind` (the start date, the client and the options, written locally), `run --stages
   --plan-id` (refused unless the plan id equals a dry-run's), and `export`, `teardown` and `verify` per measurement.
8. The cost ledger is the second pillar's file format and is shared: US$10 for one measurement and US$50 in total. The authoritative
   ledger is the one on the second pillar's driver; a run does not start until it holds that ledger's entries.
