# On one test file system, recovery time ranged from seconds to over a thousand seconds, and it varied more with the recovery path and the file shape than with the data size

> **Summary**: This document reports how long six recovery-related operations (M1 to M6) took on Amazon FSx for NetApp ONTAP, measured on one verification file system in the Tokyo Region. Every value comes from one test file system with one configuration, repeated several times (a sample run); it is not a production estimate and not a value for other configurations. Production estimates are kept in a separate section as extrapolated hypotheses. How to set recovery targets (RTO and RPO) is in the [guide to recovery time and recovery point objectives](recovery-objectives-guide.md); this document holds only the measured values that the guide takes as input.

## What was measured and what was not

Six kinds of operation were measured. On one file system (first generation, SINGLE_AZ_1, throughput capacity 128 MBps), each condition was run in the same configuration, one after another, four times each for 1 GiB, 10 GiB and 50 GiB of data (exceptions are in the attempt counts of each table). As a continuation of M3, the logically air-gapped vault path (backup, copy, restore) was measured separately.

- M1: restore from an ONTAP Snapshot (whole volume and single file), copy from `.snapshot`, and FlexClone creation
- M2: creating a backup of FSx for ONTAP, and restoring a volume from it
- M3: creating a backup with AWS Backup, and restore testing
- M4: clean rebuild of compute from pinned versions
- M5: SnapMirror initialization, update, break and resync, and lag
- M6: reading the age of the newest recovery point (a state at one point in time, not a distribution of durations)

The main observations follow. Environment and counts are in the tables of the later sections.

- Restoring a volume from an ONTAP Snapshot took a median of 2.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:median --> s at 1 GiB, 2.5<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:median --> s at 10 GiB and 7.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:median --> s at 50 GiB with large files. At the same 10 GiB with small files (81920 files), the median was 168.5<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:median --> s.
  At the same 10 GiB, the small-file shape took about 67 times as long for restore (medians 168.5 and 2.5 seconds) and about 77 times as long for clone creation (193.0 and 2.5 seconds) (first run; the restore was on ONTAP 9.18.1P6, and 4 of the 8 clone creations at 10 GiB may have been on 9.19.1P4; 4 runs each; the values are those of the M1 tables). The reason was not checked.

- Restoring from an FSx for ONTAP backup took a median of 352.75<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:median --> s at 1 GiB, 368.35<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:median --> s at 10 GiB and 551.7<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:median --> s at 50 GiB with large files. Ten GiB of small files took 1022.9<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:median --> s.
- In AWS Backup restore testing, the restore job itself took a median of 496.1<!-- p5:m3-restore-testing-1gib-large-file-aws-backup:median --> s at 1 GiB, 496.1<!-- p5:m3-restore-testing-10gib-large-file-aws-backup:median --> s at 10 GiB and 977.25<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:median --> s at 50 GiB. The wait from the scheduled time until the job was created had medians between 808.9<!-- p5:m3-restore-testing-1gib-large-file-aws-backup@start_wait_seconds:median --> s and 1984.65<!-- p5:m3-restore-testing-50gib-large-file-aws-backup@start_wait_seconds:median --> s.
- Rebuilding compute from pinned versions, reattaching the same volume and reading the data took a median of 198.1<!-- p5:m4-reattach-1gib-large-file-cloudformation:median --> s to 199.35<!-- p5:m4-reattach-50gib-large-file-cloudformation:median --> s at 1 GiB, 10 GiB and 50 GiB alike.
- For SnapMirror initialization within one cluster, no difference between a same-SVM relationship and a two-SVM relationship was claimed in the range measured (the ranges overlapped). In the 24-hour lag, one window each for a same-SVM relationship and a relationship between file systems, the maximum was 293.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch@lag_max_seconds:max --> s and 294.0<!-- p5:m5-lag-24h-cross-fs-1gib-large-file-rest-patch@lag_max_seconds:max --> s (the maximum of the time collected is inside the 300-second update interval; the same-SVM window has no values for about 3.9 hours). In the second run, the median initialization of 100 GiB on a same-SVM relationship was 654.15<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2:median --> s and the maximum 24-hour lag on a same-SVM relationship was 247.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch-run2@lag_max_seconds:max --> s (aggregated under IDs separate from the first run).

The figure below puts the RTO intervals and the measured value of each path on one page. Its content is in the table directly below and in the [definition of the RTO time points and intervals](recovery-objectives-guide.md#definition-of-the-rto-time-points-and-intervals). Only the S_restore box is an interval measured here. S_decide, S_prepare and S_accept carry no measured value.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/recovery/recovery-rto-intervals-en-dark%402x.png">
  <img src="../images/recovery/recovery-rto-intervals-en%402x.png" alt="The four RTO intervals (S_decide, S_prepare, S_restore, S_accept) and a table of the medians of six recovery paths. The values are the same as in the table below." width="920">
</picture>

| Path | Interval | 1 GiB (s) | 10 GiB (s) | 50 GiB (s) |
|---|---|---|---|---|
| ONTAP Snapshot restore (volume) | S_restore | 2.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:median --> | 2.5<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:median --> | 7.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:median --> |
| FSx for ONTAP backup restore | S_restore | 352.75<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:median --> | 368.35<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:median --> | 551.7<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:median --> |
| AWS Backup restore testing (restore job) | S_restore | 496.1<!-- p5:m3-restore-testing-1gib-large-file-aws-backup:median --> | 496.1<!-- p5:m3-restore-testing-10gib-large-file-aws-backup:median --> | 977.25<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:median --> |
| Restore from a logically air-gapped vault | S_restore | 1279.65<!-- p5:gate-lag-restore-s01:median --> | 1281.75<!-- p5:gate-lag-restore-s10:median --> | 1881.85<!-- p5:gate-lag-restore-s50:median --> |
| Compute rebuild | S_rebuild | 198.1<!-- p5:m4-reattach-1gib-large-file-cloudformation:median --> | 198.3<!-- p5:m4-reattach-10gib-large-file-cloudformation:median --> | 199.35<!-- p5:m4-reattach-50gib-large-file-cloudformation:median --> |
| SnapMirror break (two SVMs, 1 GiB, first run) | break | 8.9<!-- p5:m5-two-svm-1gib-large-file-rest-patch@break_seconds:median --> | after the break, 1017.65<!-- p5:m5-two-svm-1gib-large-file-rest-patch@fsx_volume_type_sync_seconds:median --> until the Amazon FSx API reports RW | |

Values are medians of each group (large files, 4 runs per group; SnapMirror break 3 runs, and 2 runs until the Amazon FSx API reports RW). ONTAP is 9.18.1P6 for the Snapshot restore and 9.19.1P4 for the rest. The whole environment is in the table in [Environment](#environment).

What was not measured is listed with reasons in [What was not measured](#what-was-not-measured). It includes SSD capacity expansion, Multi-Admin Verification, SnapLock and Snapshot locking, Multi-AZ, the second generation, cross-Region, and SMB auditing on an SVM joined to Active Directory. Whether the ONTAP version (9.18.1P6 or 9.19.1P4) changed the durations was not decided by the range measured.

## Measurement conditions

This section gives the conditions common to all measurements: the environment, the data shapes and counts, the definition of the intervals, and how the basis column is worded.

### Environment

The table below shows the environment common to all measurements. Differences per measurement are written just before each table.

| Item | Value |
|---|---|
| Region | ap-northeast-1 (Tokyo) |
| File system | One verification file system. First generation, SINGLE_AZ_1, one HA pair, SSD capacity 1024 GiB, throughput capacity 128 MBps |
| ONTAP version | 9.18.1P6 for the first M1 run; 9.19.1P4 for the second M1 run (`-r2`) and for M2 to M6 |
| Client | c7gn.large (network baseline 6.25 Gbps), connected over NFS |
| Test volume | No automatic capacity growth, no tiering, no deduplication or compression, no scheduled Snapshot policy |
| Background-load condition | In the 15 minutes before each run, the maximum disk and network utilization from other work (`FileServerDiskThroughputUtilization`, `NetworkThroughputUtilization`) was under 10% for both. The client's own I/O intervals are excluded from the check |
| Measurement period | First M1 run: 2026-11-18 to 11-19. Second M1 run: 12-04. M2: 11-20 to 11-21. M3: 11-21 to 12-02. M4: 11-22 to 11-23 and 12-02. M5: 11-23 to 11-25 (second run: 12-04 to 12-06). M6: 11-23 and 12-05 |

Dates are given by day. The time base of the records mixes Japan Standard Time and UTC, so a date can be off by one day. Other work also ran on the same file system. The background-load condition reduces that influence; it does not remove it.

ONTAP changed from 9.18.1P6 to 9.19.1P4 in the early hours of 2026-11-20 (Japan time). It was noticed at the M1 teardown that day, when the recorded version and the actual version differed. Failover events had followed in the file system's maintenance-window hours. How the update came about was not checked. The only thing a user sets on a file system is the start time of the weekly maintenance window, and the version is not user-selectable [E-058], so the version can change in the middle of a measurement. M1 records measured before that point are on 9.18.1P6. Of the eight M1 records for FlexClone creation at 10 GiB, one taken during the update and three estimated to be after it still carry 9.18.1P6 in the record (the records were not rewritten; a correction was filed separately, and the corrected version is an estimate). The second M1 run repeats all groups of the first run on 9.19.1P4; in the aggregate, its group names end in `-r2`.

### Data shapes and counts

| Name | Files | Size per file | Total |
|---|---|---|---|
| Large files (1 GiB) | 1 | 1024 MiB | 1 GiB |
| Large files (10 GiB) | 10 | 1024 MiB | 10 GiB |
| Large files (50 GiB) | 50 | 1024 MiB | 50 GiB |
| Small files (10 GiB) | 81920 | 128 KiB | 10 GiB |

All data is random bytes and does not shrink when compressed. Each group ran the same configuration one run after another, and only one measurement ran at a time. In the tables, "Attempted" is the number of runs and "Succeeded" is the number of runs whose record counted as successful. The success condition differs by measurement. For restore and rebuild, every file's SHA-256 matched the manifest. For backup creation, the backup reached `AVAILABLE`. For SnapMirror initialization and update, the transfer succeeded and the relationship was `snapmirrored` and healthy. Records left out are given with their count and reason in each section.

### Definition of the intervals

The start and end points follow the guide's [definition of RTO points and intervals](recovery-objectives-guide.md). The intervals used in this document are as follows.

| Interval | Start | End | Error |
|---|---|---|---|
| M1 restore and FlexClone creation | Start of the ONTAP job | The client's quick check matches the manifest (T5) | About 2 s, because ONTAP timestamps have 1-second resolution |
| M2 restore | The `create-volume-from-backup` call | The sum of the time from that call until the FSx API returns `CREATED`, and the time from the client's mount to T5 | About 12 s (10-second polling plus 2 s) |
| M3 restore job | AWS Backup creates the restore job | Job completion | About 1 s |
| M4 rebuild | The `create-stack` call | T5 | About 8 s (spans two clocks) |
| M5 initialization and update | The POST that starts the transfer | The poll (every 2 s) sees the transfer end in success | About 2 s |

The quick check (T5) compares the size of every file and the SHA-256 of the first and last 4 MiB of each file with the manifest. The full check compares the SHA-256 of every file; it runs after T5 and is not part of any interval. In the M2 restore, the client was stopped while waiting and started after `CREATED`. The interval from `CREATED` to the start of the mount (starting the client, about 17 s) is not included in the restore time. The values are not those of a client that waited during the restore.

### How the basis column is worded

The "Basis" column uses these three phrasings.

| Wording | Meaning |
|---|---|
| Measured n times; confirmed under the stated conditions | Measured three or more times, and the success condition of that measurement held in every run. A confirmation within the stated environment, data and counts, not a general performance figure |
| Measured n time(s) only; not reproduced | Fewer than three measurements |
| Hypothesis (reason) | Measured, but part of the confirmation was not done. The reason is in parentheses |

A difference is claimed only when both groups have four or more runs, their ranges (minimum to maximum) do not overlap, and the difference is larger than the clock error. A difference between groups of three runs is described as an indication and is not claimed.

## Relation to earlier records

This document does not re-measure conditions that earlier records already measured; it adds only conditions that were not measured. Earlier records carry a reference number. The repositories are the Hub ([FSx-for-ONTAP-Adoption-Playbook](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook)), the S3 Access Points serverless patterns ([FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns)), Observability ([FSx-for-ONTAP-Observability-integrations](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations)), Container Datastore ([FSx-for-ONTAP-Container-Datastore-Patterns](https://github.com/Yoshiki0705/FSx-for-ONTAP-Container-Datastore-Patterns)), RAG ([FSx-for-ONTAP-Agentic-Access-Aware-RAG](https://github.com/Yoshiki0705/FSx-for-ONTAP-Agentic-Access-Aware-RAG)) and lakehouse ([FSx-for-ONTAP-Lakehouse-Integrations](https://github.com/Yoshiki0705/FSx-for-ONTAP-Lakehouse-Integrations)).

| Measurement | Earlier record (place, date, environment, count) | What the earlier record shows | Condition added here |
|---|---|---|---|
| M1 Snapshot restore and FlexClone | FlexClone verification in the S3 Access Points serverless patterns [15] (2026-08-15, ONTAP 9.18.1P3D1, a 20 GiB clone). The runbook in this repository gives steps without durations | Clone creation, split and deletion work. Deleting the parent volume is refused while a deleted clone stays in the volume recovery queue | Durations at 1, 10 and 50 GiB with large and small files. Two runs on two ONTAP versions |
| M2 Restore of FSx for ONTAP backups | The Hub's backup-copy measurement [13] (2026-08-28 to 29, first generation SINGLE_AZ_1, a 1 GiB volume holding about 9.4 MiB of data, restore 13 min 21 s, one run) and the shared-vault lab V7 in the S3 Access Points serverless patterns [14] (2026-10-12, 1 GiB, 1362 s, one run, another account through sharing) | The Hub states that this duration is dominated by a fixed part and is no basis for an RTO. The status line of the V7 record says that V7 is not recorded for the current portal | 10 GiB, 50 GiB, small files, and backup creation time. The 1362 s of V7 crosses accounts through sharing and is not compared with M2 |
| M3 AWS Backup restore testing | The [guide to the logically air-gapped vault](../data-protection/aws-backup-logically-air-gapped-vault.md) in this repository ("Restore and restore testing") and AWS documentation [12]. Both are written descriptions, not measurements | Restore testing includes FSx for ONTAP, and the destination SVM must be given as an override | The result of actually running a plan (restore job duration, wait from the scheduled time, time to automatic deletion) |
| M4 Clean rebuild | Container Datastore verification [16] (2026-11-10, ap-northeast-1, a disposable SVM, 1 GiB, one run each). After replacing ECS on EC2 tasks and instances and EKS on Fargate Pods, the written data matched and could be read | Replacing compute leaves the data matching and readable | Per-interval rebuild times from pinned versions, up to 50 GiB, a rebuild with one version raised, and the combination with a Snapshot restore |
| M5 SnapMirror | A same-SVM relationship in Observability [17] (2026-10-08, ONTAP 9.18.1P6, one run). The fsxn-ops report in RAG [18] (2026-05-01, ONTAP 9.17.1P4D3, same cluster, 11 items from create to cleanup, one run each). SVM peering and the cross-Region setup and break in lakehouse [19] (2026-07) | The relationship comes up and each operation works (pass or fail only) | Duration of each operation, a comparison of same-SVM, two-SVM and cross-file-system relationships, and 24-hour lag on a 5-minute schedule |
| M6 Freshness reads | The AWS Backup event template in Observability (no record of running in a real environment was found). AWS metrics documentation (no SnapMirror-specific metric in the part read) | The definition of metrics that count failures | One read on the verification file system, and a check of the metric list |
| Shared vault and logically air-gapped vault | The shared-vault lab V1 to V7 in the S3 Access Points serverless patterns [14] (2026-10-12, two accounts, one run each) | Visibility through sharing, and reflection of revocation | Not re-measured. V6 and V7 are single-run rows, and the status line says they are not recorded for the current portal |
| Multi-AZ failover | The Hub's block-storage note [21] (2026-09-05, second generation MULTI_AZ_2, ONTAP 9.18.1P5, triggered by a configuration change, one run) | One measured failover exists | Cited only. The verification file system is SINGLE_AZ_1, so it is not measured here |

The S3-Burst-on-ONTAP-Files [performance testing guide](https://github.com/Yoshiki0705/S3-Burst-on-ONTAP-Files/blob/main/docs/en/reference/performance-testing-guide.md) lists, among the items it hit, that a 280 GiB data set (18% over the 256 GB in-memory tier) still had 98.5% to 99.9% of its reads not going to disk. Remounting the client does not clear storage-side memory, so the read-back time right after an M2 restore may include a cache effect (an inference, not measured here).

## Results of M1 to M6

Each section gives the conditions (data size, file shape, count, unit) in one line just before the table. What the "Basis" column means is in [How the basis column is worded](#how-the-basis-column-is-worded).

### M1: ONTAP Snapshot restore and FlexClone creation

In the capability check (34 reads and one execution of each operation), restoring a volume worked with `fsxadmin` through both the REST PATCH and the CLI pass-through, and after remounting the SHA-256 values matched. FlexClone creation and each SnapMirror operation were also accepted. This check is not a duration measurement, so the aggregate treats it as not measured.

The table below shows the time to run `volume snapshot restore` through a REST PATCH (`restore_to.snapshot.name`). Four runs per group. Each run changed the data before returning to the Snapshot, and the client remounted before checking. Data sizes are 1 GiB, 10 GiB and 50 GiB of large files and 10 GiB of small files. Unit: seconds (`s_restore_seconds`). ONTAP was 9.18.1P6 in the "first run" and 9.19.1P4 in the "second run".

| Data size and shape | Run | Attempted | Succeeded | Min (s) | Median (s) | Max (s) | Basis |
|---|---|---|---|---|---|---|---|
| 1 GiB large files | First | 4 | 4<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:n --> | 1.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:min --> | 2.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:median --> | 2.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:max --> | measured 4<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:n --> times; confirmed under the stated conditions |
| 1 GiB large files | Second | 4 | 4<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch-r2:n --> | 1.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch-r2:min --> | 1.5<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch-r2:median --> | 2.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch-r2:max --> | measured 4<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch-r2:n --> times; confirmed under the stated conditions |
| 10 GiB large files | First | 4 | 4<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:n --> | 2.0<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:min --> | 2.5<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:median --> | 3.0<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:max --> | measured 4<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:n --> times; confirmed under the stated conditions |
| 10 GiB large files | Second | 4 | 4<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch-r2:n --> | 2.0<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch-r2:min --> | 3.0<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch-r2:median --> | 3.0<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch-r2:max --> | measured 4<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch-r2:n --> times; confirmed under the stated conditions |
| 10 GiB small files | First | 4 | 4<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:n --> | 168.0<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:min --> | 168.5<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:median --> | 170.0<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:max --> | measured 4<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:n --> times; confirmed under the stated conditions |
| 10 GiB small files | Second | 4 | 4<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2:n --> | 163.0<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2:min --> | 165.5<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2:median --> | 166.0<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2:max --> | measured 4<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2:n --> times; confirmed under the stated conditions |
| 50 GiB large files | First | 4 | 4<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:n --> | 7.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:min --> | 7.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:median --> | 15.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:max --> | measured 4<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:n --> times; confirmed under the stated conditions |
| 50 GiB large files | Second | 4 | 4<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch-r2:n --> | 7.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch-r2:min --> | 7.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch-r2:median --> | 8.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch-r2:max --> | measured 4<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch-r2:n --> times; confirmed under the stated conditions |

In the first run at 50 GiB, three of the four runs took 7.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:median --> s and one took 15.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:max --> s. The 50 GiB large-file group (minimum 7.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:min --> s) took longer than 10 GiB (maximum 3.0<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:max --> s), and the ranges do not overlap. The ranges at 1 GiB and 10 GiB do overlap.

Ten GiB of small files took longer than 10 GiB of large files (first-run medians 168.5<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:median --> s and 2.5<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:median --> s, with non-overlapping ranges). The table below lines up the breakdown of the interval for the same 10 GiB in the two shapes. The ONTAP call time is the time from sending the PATCH to ONTAP until the job completed, measured on a single clock. Four runs per group, with the first and second runs in separate rows. Unit: seconds.

| Data size and shape | Run | Median of `s_restore_seconds` (s) | Median ONTAP call time (s) | Median full check of all files (s) |
|---|---|---|---|---|
| 10 GiB large files | First | 2.5<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:median --> | 0.63<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch@operator_call_seconds:median --> | 33.4<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch@full_check_seconds:median --> |
| 10 GiB large files | Second | 3.0<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch-r2:median --> | 0.60<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch-r2@operator_call_seconds:median --> | 33.69<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch-r2@full_check_seconds:median --> |
| 10 GiB small files | First | 168.5<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:median --> | 0.96<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch@operator_call_seconds:median --> | 135.65<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch@full_check_seconds:median --> |
| 10 GiB small files | Second | 165.5<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2:median --> | 1.12<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2@operator_call_seconds:median --> | 141.84<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2@full_check_seconds:median --> |

The ONTAP call time is about one second in every row. `s_restore_seconds` runs from the start of the ONTAP job to the match of the client's quick check, so it is longer than the call time. Why this interval is longer for small files was not checked.

The next table shows the time for other restore paths on 1 GiB of large files. The single-file restore is a REST PATCH (`restore_to.path`, `restore_to.restore_path`). The copy from `.snapshot` is the time for the client to copy a file out of `.snapshot`, measured after a remount. Four runs per group. Unit: seconds.

| Path | Run | Attempted | Succeeded | Min (s) | Median (s) | Max (s) | Basis |
|---|---|---|---|---|---|---|---|
| Single-file restore | First | 4 | 4<!-- p5:m1-restore-file-1gib-large-file-rest-patch:n --> | 1.0<!-- p5:m1-restore-file-1gib-large-file-rest-patch:min --> | 1.0<!-- p5:m1-restore-file-1gib-large-file-rest-patch:median --> | 2.0<!-- p5:m1-restore-file-1gib-large-file-rest-patch:max --> | measured 4<!-- p5:m1-restore-file-1gib-large-file-rest-patch:n --> times; confirmed under the stated conditions |
| Single-file restore | Second | 4 | 4<!-- p5:m1-restore-file-1gib-large-file-rest-patch-r2:n --> | 1.0<!-- p5:m1-restore-file-1gib-large-file-rest-patch-r2:min --> | 1.0<!-- p5:m1-restore-file-1gib-large-file-rest-patch-r2:median --> | 2.0<!-- p5:m1-restore-file-1gib-large-file-rest-patch-r2:max --> | measured 4<!-- p5:m1-restore-file-1gib-large-file-rest-patch-r2:n --> times; confirmed under the stated conditions |
| Copy from `.snapshot` | First | 4 | 4<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch:n --> | 6.86<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch:min --> | 7.3<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch:median --> | 7.46<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch:max --> | measured 4<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch:n --> times; confirmed under the stated conditions |
| Copy from `.snapshot` | Second | 4 | 4<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch-r2:n --> | 6.95<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch-r2:min --> | 7.35<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch-r2:median --> | 7.58<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch-r2:max --> | measured 4<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch-r2:n --> times; confirmed under the stated conditions |

The table below shows the time to create a FlexClone from a Snapshot (`clone.is_flexclone: true`). The start is the start of the ONTAP job and the end is the match of the client's quick check on the clone. Four runs per group. Each clone was split and deleted after the check. Unit: seconds (`clone_create_seconds`).

| Data size and shape | Run | Attempted | Succeeded | Min (s) | Median (s) | Max (s) | Basis |
|---|---|---|---|---|---|---|---|
| 1 GiB large files | First | 4 | 4<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch:n --> | 1.0<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch:min --> | 1.5<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch:median --> | 2.0<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch:max --> | measured 4<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch:n --> times; confirmed under the stated conditions |
| 1 GiB large files | Second | 4 | 4<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch-r2:n --> | 2.0<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch-r2:min --> | 2.0<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch-r2:median --> | 3.0<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch-r2:max --> | measured 4<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch-r2:n --> times; confirmed under the stated conditions |
| 10 GiB large files | First | 4 | 4<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch:n --> | 2.0<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch:min --> | 2.5<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch:median --> | 4.0<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch:max --> | measured 4<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch:n --> times; confirmed under the stated conditions |
| 10 GiB large files | Second | 4 | 4<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch-r2:n --> | 2.0<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch-r2:min --> | 2.0<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch-r2:median --> | 2.0<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch-r2:max --> | measured 4<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch-r2:n --> times; confirmed under the stated conditions |
| 10 GiB small files | First | 4 | 4<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch:n --> | 175.0<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch:min --> | 193.0<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch:median --> | 202.0<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch:max --> | measured 4<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch:n --> times; confirmed under the stated conditions |
| 10 GiB small files | Second | 4 | 4<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch-r2:n --> | 186.0<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch-r2:min --> | 192.5<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch-r2:median --> | 197.0<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch-r2:max --> | measured 4<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch-r2:n --> times; confirmed under the stated conditions |
| 50 GiB large files | First | 4 | 4<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch:n --> | 4.0<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch:min --> | 4.0<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch:median --> | 6.0<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch:max --> | measured 4<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch:n --> times; confirmed under the stated conditions |
| 50 GiB large files | Second | 4 | 4<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch-r2:n --> | 3.0<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch-r2:min --> | 4.0<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch-r2:median --> | 4.0<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch-r2:max --> | measured 4<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch-r2:n --> times; confirmed under the stated conditions |

In the tables so far, the first and second runs are on different ONTAP versions. Except for the 10 GiB small-file restore, the ranges of the two runs overlap, and the differences are not read as an effect of the ONTAP version. Only the 10 GiB small-file restore has non-overlapping ranges (first-run minimum 168.0<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:min --> s, second-run maximum 166.0<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2:max --> s). That difference is 2 s, the same size as the clock error (about 2 s) of a 1-second clock, so it is not claimed as an effect. The cause was not checked.

### M2: Creating and restoring FSx for ONTAP backups

Backup creation runs from the FSx API `create-backup` call until `AVAILABLE`. Each backup was taken from a separate newly created volume (so none is incremental). Restores used `create-volume-from-backup`, one at a time. Data sizes are 1 GiB, 10 GiB and 50 GiB of large files and 10 GiB of small files. Four runs per group. Unit: seconds. ONTAP was 9.19.1P4, measured 2026-11-20 to 11-21. The error is about 12 s.

The AWS user guide describes backup and restore as background processes that use only the unused throughput capacity of the file system and take from a few minutes to a few hours [8]. This measurement ran on a 128 MBps file system with no other workload. A restore can take longer on a busy file system, but how much longer was not measured. The restore rates AWS gives (250 MBps and 100 MBps across several concurrent restores) have different conditions from the single restores measured here.
The table below shows the backup creation time (`backup_create_seconds`). Large files at 1 GiB, 10 GiB and 50 GiB and small files at 10 GiB, four runs per group, unit: seconds.

| Data size and shape | Attempted | Succeeded | Min (s) | Median (s) | Max (s) | Basis |
|---|---|---|---|---|---|---|
| 1 GiB large files | 4 | 4<!-- p5:m2-backup-create-1gib-large-file-fsx-api:n --> | 161.8<!-- p5:m2-backup-create-1gib-large-file-fsx-api:min --> | 192.0<!-- p5:m2-backup-create-1gib-large-file-fsx-api:median --> | 242.4<!-- p5:m2-backup-create-1gib-large-file-fsx-api:max --> | measured 4<!-- p5:m2-backup-create-1gib-large-file-fsx-api:n --> times; confirmed under the stated conditions |
| 10 GiB large files | 4 | 4<!-- p5:m2-backup-create-10gib-large-file-fsx-api:n --> | 222.2<!-- p5:m2-backup-create-10gib-large-file-fsx-api:min --> | 272.3<!-- p5:m2-backup-create-10gib-large-file-fsx-api:median --> | 312.5<!-- p5:m2-backup-create-10gib-large-file-fsx-api:max --> | measured 4<!-- p5:m2-backup-create-10gib-large-file-fsx-api:n --> times; confirmed under the stated conditions |
| 10 GiB small files | 4 | 4<!-- p5:m2-backup-create-10gib-small-file-fsx-api:n --> | 212.2<!-- p5:m2-backup-create-10gib-small-file-fsx-api:min --> | 247.35<!-- p5:m2-backup-create-10gib-small-file-fsx-api:median --> | 272.2<!-- p5:m2-backup-create-10gib-small-file-fsx-api:max --> | measured 4<!-- p5:m2-backup-create-10gib-small-file-fsx-api:n --> times; confirmed under the stated conditions |
| 50 GiB large files | 4 | 4<!-- p5:m2-backup-create-50gib-large-file-fsx-api:n --> | 352.7<!-- p5:m2-backup-create-50gib-large-file-fsx-api:min --> | 387.85<!-- p5:m2-backup-create-50gib-large-file-fsx-api:median --> | 463.3<!-- p5:m2-backup-create-50gib-large-file-fsx-api:max --> | measured 4<!-- p5:m2-backup-create-50gib-large-file-fsx-api:n --> times; confirmed under the stated conditions |

The 50 GiB minimum (352.7<!-- p5:m2-backup-create-50gib-large-file-fsx-api:min --> s) is longer than the maximum of the other three groups (312.5<!-- p5:m2-backup-create-10gib-large-file-fsx-api:max --> s or less). The ranges of 1 GiB, 10 GiB large files and 10 GiB small files overlap.

The table below shows the restore time from a backup (`s_restore_seconds`). Same data sizes and shapes as above, four runs per group, unit: seconds.

| Data size and shape | Attempted | Succeeded | Min (s) | Median (s) | Max (s) | Basis |
|---|---|---|---|---|---|---|
| 1 GiB large files | 4 | 4<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:n --> | 344.0<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:min --> | 352.75<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:median --> | 353.5<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:max --> | measured 4<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:n --> times; confirmed under the stated conditions |
| 10 GiB large files | 4 | 4<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:n --> | 353.9<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:min --> | 368.35<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:median --> | 373.7<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:max --> | measured 4<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:n --> times; confirmed under the stated conditions |
| 10 GiB small files | 4 | 4<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:n --> | 1004.0<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:min --> | 1022.9<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:median --> | 1056.1<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:max --> | measured 4<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:n --> times; confirmed under the stated conditions |
| 50 GiB large files | 4 | 4<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:n --> | 537.0<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:min --> | 551.7<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:median --> | 576.7<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:max --> | measured 4<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:n --> times; confirmed under the stated conditions |

The table below shows the breakdown of the restore. Each row is the median of four runs, in seconds. "Until CREATED" runs from the call until the FSx API returns `CREATED` (polled every 10 s). "Mount to T5" runs from the start of the client's mount to the match of the quick check. "Full check" is the check of all files after T5 and is not part of `s_restore_seconds`.

| Data size and shape | Until CREATED (s) | Client start (s) | Mount to T5 (s) | Full check (s) |
|---|---|---|---|---|
| 1 GiB large files | 352.5<!-- p5:m2-backup-restore-1gib-large-file-fsx-api@restore_created_seconds:median --> | 16.9<!-- p5:m2-backup-restore-1gib-large-file-fsx-api@client_start_seconds:median --> | 0.5<!-- p5:m2-backup-restore-1gib-large-file-fsx-api@mount_to_t5_seconds:median --> | 1.19<!-- p5:m2-backup-restore-1gib-large-file-fsx-api@full_check_seconds:median --> |
| 10 GiB large files | 367.8<!-- p5:m2-backup-restore-10gib-large-file-fsx-api@restore_created_seconds:median --> | 16.8<!-- p5:m2-backup-restore-10gib-large-file-fsx-api@client_start_seconds:median --> | 1.0<!-- p5:m2-backup-restore-10gib-large-file-fsx-api@mount_to_t5_seconds:median --> | 33.73<!-- p5:m2-backup-restore-10gib-large-file-fsx-api@full_check_seconds:median --> |
| 10 GiB small files | 859.9<!-- p5:m2-backup-restore-10gib-small-file-fsx-api@restore_created_seconds:median --> | 16.95<!-- p5:m2-backup-restore-10gib-small-file-fsx-api@client_start_seconds:median --> | 162.0<!-- p5:m2-backup-restore-10gib-small-file-fsx-api@mount_to_t5_seconds:median --> | 131.79<!-- p5:m2-backup-restore-10gib-small-file-fsx-api@full_check_seconds:median --> |
| 50 GiB large files | 548.7<!-- p5:m2-backup-restore-50gib-large-file-fsx-api@restore_created_seconds:median --> | 16.9<!-- p5:m2-backup-restore-50gib-large-file-fsx-api@client_start_seconds:median --> | 3.0<!-- p5:m2-backup-restore-50gib-large-file-fsx-api@mount_to_t5_seconds:median --> | 173.06<!-- p5:m2-backup-restore-50gib-large-file-fsx-api@full_check_seconds:median --> |

In every group, most of the restore time was the wait until `CREATED`. For 1 GiB and 10 GiB of large files, the gap between the ranges (353.5<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:max --> s and 353.9<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:min --> s) is smaller than the error of about 12 s, so no difference is claimed. The 50 GiB group is longer than both, and the ranges do not overlap. Ten GiB of small files took longer than the same 10 GiB of large files (the small-file minimum of 1004.0<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:min --> s is longer than the large-file maximum of 373.7<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:max --> s), and the time from mount to T5 was also 162.0<!-- p5:m2-backup-restore-10gib-small-file-fsx-api@mount_to_t5_seconds:median --> s. The AWS user guide says that the time until the volume can be read is proportional to the amount of file metadata in the backup and that data sets with many small files hold more metadata [8]. Whether the difference in this measurement is the size that proportion would explain was not checked.

On the first generation, the volume is not readable while a restore from a backup is running [8]. The T5 here is the value after starting the client again once `CREATED` was returned and mounting afresh. It is not the value of a client that waited during the restore.

For the M2 restore, the time at which the volume became readable over NFS was also measured. Large file of 1 GiB, 4 runs, all 4 succeeded. ONTAP was 9.19.1P4, the measurement date was 2026-11-29, and the unit is seconds. The FSx API state was read by a 5-second poll. The full-file comparison ran in all 4 runs and found 0 mismatches. The start and end points differ from those of the restore above (`s_restore_seconds`), so the values are not compared with it.

| Interval | Min (s) | Median (s) | Max (s) |
|---|---|---|---|
| From the restore request to the first successful NFS read (`request_to_first_read_seconds`) | 291.2<!-- p5:m2-readable-1gib-large-file:min --> | 316.1<!-- p5:m2-readable-1gib-large-file:median --> | 341.6<!-- p5:m2-readable-1gib-large-file:max --> |
| From the restore request to the quick check matching | 291.3<!-- p5:m2-readable-1gib-large-file@request_to_quick_ok_seconds:min --> | 316.1<!-- p5:m2-readable-1gib-large-file@request_to_quick_ok_seconds:median --> | 341.6<!-- p5:m2-readable-1gib-large-file@request_to_quick_ok_seconds:max --> |
| From the restore request until the 5-second poll saw `CREATED` in the FSx API | 301.9<!-- p5:m2-readable-1gib-large-file@request_to_created_seen_seconds:min --> | 328.8<!-- p5:m2-readable-1gib-large-file@request_to_created_seen_seconds:median --> | 356.7<!-- p5:m2-readable-1gib-large-file@request_to_created_seen_seconds:max --> |
| From the time `CREATED` was seen to the first successful read (negative: the read came first) | -15.1<!-- p5:m2-readable-1gib-large-file@created_seen_to_first_read_seconds:min --> | -12.9<!-- p5:m2-readable-1gib-large-file@created_seen_to_first_read_seconds:median --> | -10.3<!-- p5:m2-readable-1gib-large-file@created_seen_to_first_read_seconds:max --> |
| Full check | 1.10<!-- p5:m2-readable-1gib-large-file@full_check_seconds:min --> | 1.11<!-- p5:m2-readable-1gib-large-file@full_check_seconds:median --> | 1.15<!-- p5:m2-readable-1gib-large-file@full_check_seconds:max --> |

In all 4 runs, the first NFS read succeeded before the poll saw the FSx API return `CREATED`. The difference was 10.3 s to 15.1 s. The cause was not checked. The number of runs was 4<!-- p5:m2-readable-1gib-large-file:n -->, and the basis is: measured 4 times, confirmed under the stated conditions.

### M3: AWS Backup backup creation and restore testing

Backup creation runs from AWS Backup `start-backup-job` to completion. Restore testing creates a plan and a selection, and AWS Backup creates a restore job at the scheduled time, with the destination SVM given as an override. Data is 1 GiB, 10 GiB and 50 GiB of large files. Unit: seconds. ONTAP was 9.19.1P4, measured 2026-11-21 to 12-02. The "restore job" of restore testing runs from job creation to completion. The "start wait" runs from the scheduled time to job creation. "To automatic deletion" runs from job completion until AWS Backup was confirmed to have removed the restored volume.

The table below shows backup creation time (`backup_create_seconds`). The counts differ by group (1, 2 and 2 runs).

| Data size and shape | Attempted | Succeeded | Min (s) | Median (s) | Max (s) | Basis |
|---|---|---|---|---|---|---|
| 1 GiB large files | 1 | 1<!-- p5:m3-backup-create-1gib-large-file-aws-backup:n --> | 241.4<!-- p5:m3-backup-create-1gib-large-file-aws-backup:min --> | 241.4<!-- p5:m3-backup-create-1gib-large-file-aws-backup:median --> | 241.4<!-- p5:m3-backup-create-1gib-large-file-aws-backup:max --> | measured 1<!-- p5:m3-backup-create-1gib-large-file-aws-backup:n --> time only; not reproduced |
| 10 GiB large files | 2 | 2<!-- p5:m3-backup-create-10gib-large-file-aws-backup:n --> | 481.2<!-- p5:m3-backup-create-10gib-large-file-aws-backup:min --> | 481.2<!-- p5:m3-backup-create-10gib-large-file-aws-backup:median --> | 481.2<!-- p5:m3-backup-create-10gib-large-file-aws-backup:max --> | measured 2<!-- p5:m3-backup-create-10gib-large-file-aws-backup:n --> times only; not reproduced |
| 50 GiB large files | 2 | 2<!-- p5:m3-backup-create-50gib-large-file-aws-backup:n --> | 481.1<!-- p5:m3-backup-create-50gib-large-file-aws-backup:min --> | 481.5<!-- p5:m3-backup-create-50gib-large-file-aws-backup:median --> | 481.9<!-- p5:m3-backup-create-50gib-large-file-aws-backup:max --> | measured 2<!-- p5:m3-backup-create-50gib-large-file-aws-backup:n --> times only; not reproduced |

At the three data sizes the values were 241.4<!-- p5:m3-backup-create-1gib-large-file-aws-backup:median --> s, 481.2<!-- p5:m3-backup-create-10gib-large-file-aws-backup:median --> s and 481.5<!-- p5:m3-backup-create-50gib-large-file-aws-backup:median --> s, close to whole multiples of about 240 s. With so few runs, no relation to data size can be read.

The table below shows the restore job time of restore testing (`restore_job_seconds`). Large files at 1 GiB, 10 GiB and 50 GiB; each group had four successful runs; unit: seconds.

| Data size and shape | Attempted | Succeeded | Min (s) | Median (s) | Max (s) | Basis |
|---|---|---|---|---|---|---|
| 1 GiB large files | 4 | 4<!-- p5:m3-restore-testing-1gib-large-file-aws-backup:n --> | 496.1<!-- p5:m3-restore-testing-1gib-large-file-aws-backup:min --> | 496.1<!-- p5:m3-restore-testing-1gib-large-file-aws-backup:median --> | 497.2<!-- p5:m3-restore-testing-1gib-large-file-aws-backup:max --> | hypothesis (the content of the restored volume was not compared) |
| 10 GiB large files | 5 | 4<!-- p5:m3-restore-testing-10gib-large-file-aws-backup:n --> | 496.0<!-- p5:m3-restore-testing-10gib-large-file-aws-backup:min --> | 496.1<!-- p5:m3-restore-testing-10gib-large-file-aws-backup:median --> | 497.2<!-- p5:m3-restore-testing-10gib-large-file-aws-backup:max --> | hypothesis (the content of the restored volume was not compared) |
| 50 GiB large files | 6 | 4<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:n --> | 976.2<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:min --> | 977.25<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:median --> | 977.3<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:max --> | measured 4<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:n --> times; confirmed under the stated conditions |

The table below shows the start wait and the time to automatic deletion for the same groups. Unit: seconds.

| Data size and shape | Start wait, min (s) | Start wait, median (s) | Start wait, max (s) | Median to automatic deletion (s) |
|---|---|---|---|---|
| 1 GiB large files | 594.2<!-- p5:m3-restore-testing-1gib-large-file-aws-backup@start_wait_seconds:min --> | 808.9<!-- p5:m3-restore-testing-1gib-large-file-aws-backup@start_wait_seconds:median --> | 2312.9<!-- p5:m3-restore-testing-1gib-large-file-aws-backup@start_wait_seconds:max --> | 4379.7<!-- p5:m3-restore-testing-1gib-large-file-aws-backup@delete_after_completion_seconds:median --> |
| 10 GiB large files | 458.9<!-- p5:m3-restore-testing-10gib-large-file-aws-backup@start_wait_seconds:min --> | 1047.5<!-- p5:m3-restore-testing-10gib-large-file-aws-backup@start_wait_seconds:median --> | 1564.4<!-- p5:m3-restore-testing-10gib-large-file-aws-backup@start_wait_seconds:max --> | 4392.2<!-- p5:m3-restore-testing-10gib-large-file-aws-backup@delete_after_completion_seconds:median --> |
| 50 GiB large files | 1324.9<!-- p5:m3-restore-testing-50gib-large-file-aws-backup@start_wait_seconds:min --> | 1984.65<!-- p5:m3-restore-testing-50gib-large-file-aws-backup@start_wait_seconds:median --> | 2094.0<!-- p5:m3-restore-testing-50gib-large-file-aws-backup@start_wait_seconds:max --> | 4503.0<!-- p5:m3-restore-testing-50gib-large-file-aws-backup@delete_after_completion_seconds:median --> |

Records left out: one at 10 GiB and two at 50 GiB. The one at 10 GiB was recorded as a failure because no restore job was created within 6060 s of the scheduled time. The cause was not checked. The recovery point of that run was more than 24 hours old. The run was repeated with a recovery point created anew in a separate series, and that repeat is one of the four runs at 10 GiB. The two at 50 GiB completed the restore job, but the step that compares the content of the restored volume did not run because of a wrong manifest path, so they were recorded as failures. AWS Backup deletes the restored volume automatically, so the comparison could not be redone. After fixing the step, four runs were measured, including two added runs, and the content comparison was done in all four of the 50 GiB runs.

The 1 GiB and 10 GiB groups did not compare the content of the restored volume with the manifest, so their basis is a hypothesis. One run of the 10 GiB group overlapped in time with another restore (from the logically air-gapped vault). The overlapping run was not discarded and not tallied separately. The medians at 1 GiB and 10 GiB are equal (496.1<!-- p5:m3-restore-testing-1gib-large-file-aws-backup:median --> s), and the 50 GiB minimum (976.2<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:min --> s) is longer than the 10 GiB maximum (497.2<!-- p5:m3-restore-testing-10gib-large-file-aws-backup:max --> s).

The AWS Backup Audit Manager control "Restore time for resources meet target" was evaluated once in each of two frameworks (targets of 10 and 5 minutes). Both evaluations returned 0 results, so no compliant or non-compliant value was obtained. The cause was not checked.

### The logically air-gapped vault path (backup, copy, restore)

This section gives the values measured for an AWS Backup backup, the copy to a logically air-gapped vault, and the restore from the vault. How the vault works and how to set it up is in the [logically air-gapped vault guide](../data-protection/aws-backup-logically-air-gapped-vault.md); only values are given here. The backups and copies were measured on a separate file system built only for this measurement (the gate file system; first generation, SINGLE_AZ_1). The restores went to the same verification file system as the other sections. The backups and copies were measured on 2026-11-21 to 22 (UTC) and the restores on 2026-11-28 to 29 (UTC). The verification file system that received the restores ran ONTAP 9.19.1P4; the ONTAP version of the gate file system is not recorded.

The next table gives the AWS Backup backup job time (`backup_job_seconds`, from the job's `CreationDate` to `CompletionDate`). Large files of 1 GiB, 10 GiB, 50 GiB and 120 GiB, 4 runs per group, in seconds.

| Data size and shape | Attempts | Succeeded | Min (s) | Median (s) | Max (s) | Basis |
|---|---|---|---|---|---|---|
| 1 GiB large files | 4 | 4<!-- p5:gate-backup-s01:n --> | 241.2<!-- p5:gate-backup-s01:min --> | 241.45<!-- p5:gate-backup-s01:median --> | 481.2<!-- p5:gate-backup-s01:max --> | Measured 4 times; confirmed under the stated conditions |
| 10 GiB large files | 4 | 4<!-- p5:gate-backup-s10:n --> | 241.3<!-- p5:gate-backup-s10:min --> | 481.55<!-- p5:gate-backup-s10:median --> | 481.6<!-- p5:gate-backup-s10:max --> | Measured 4 times; confirmed under the stated conditions |
| 50 GiB large files | 4 | 4<!-- p5:gate-backup-s50:n --> | 481.6<!-- p5:gate-backup-s50:min --> | 481.85<!-- p5:gate-backup-s50:median --> | 961.5<!-- p5:gate-backup-s50:max --> | Measured 4 times; confirmed under the stated conditions |
| 120 GiB large files | 4 | 4<!-- p5:gate-backup-s120:n --> | 961.3<!-- p5:gate-backup-s120:min --> | 961.55<!-- p5:gate-backup-s120:median --> | 961.8<!-- p5:gate-backup-s120:max --> | Measured 4 times; confirmed under the stated conditions |

The values are differences between times the job recorded. They lined up in steps of about 240 s (241 s, 481 s, 961 s). The reason for the steps was not checked.

The next table gives the time of the copy job to the logically air-gapped vault (`copy_job_seconds`) that followed the same job. Conditions are the same as above, 4 runs per group, in seconds.

| Data size and shape | Min (s) | Median (s) | Max (s) | Runs |
|---|---|---|---|---|
| 1 GiB large files | 810<!-- p5:gate-backup-s01@copy_job_seconds:min --> | 852.15<!-- p5:gate-backup-s01@copy_job_seconds:median --> | 906<!-- p5:gate-backup-s01@copy_job_seconds:max --> | 4<!-- p5:gate-backup-s01@copy_job_seconds:n --> |
| 10 GiB large files | 773.9<!-- p5:gate-backup-s10@copy_job_seconds:min --> | 832.45<!-- p5:gate-backup-s10@copy_job_seconds:median --> | 909<!-- p5:gate-backup-s10@copy_job_seconds:max --> | 4<!-- p5:gate-backup-s10@copy_job_seconds:n --> |
| 50 GiB large files | 803.3<!-- p5:gate-backup-s50@copy_job_seconds:min --> | 835.45<!-- p5:gate-backup-s50@copy_job_seconds:median --> | 897<!-- p5:gate-backup-s50@copy_job_seconds:max --> | 4<!-- p5:gate-backup-s50@copy_job_seconds:n --> |
| 120 GiB large files | 888<!-- p5:gate-backup-s120@copy_job_seconds:min --> | 1435.05<!-- p5:gate-backup-s120@copy_job_seconds:median --> | 1490<!-- p5:gate-backup-s120@copy_job_seconds:max --> | 4<!-- p5:gate-backup-s120@copy_job_seconds:n --> |

The 120 GiB group ranged from 888<!-- p5:gate-backup-s120@copy_job_seconds:min --> s to 1490<!-- p5:gate-backup-s120@copy_job_seconds:max --> s. The other three groups stayed within 773.9 s to 909.0 s. The reason for the wider range was not checked.

The next table gives the time of the restore from the logically air-gapped vault to the verification file system (`job_seconds`, the AWS Backup job). Large files of 1 GiB, 10 GiB, 50 GiB and 120 GiB, 4 runs per group, all 4 succeeded. The second column from the right gives the median of the time derived from a 20-second poll on the maintainer's clock (`operator_seconds`). Runs 1 to 3 checked only the file count and size; run 4 compared every file with the manifest (once per data size, 0 mismatches). The restore itself set the tiering policy of the restored volumes to SNAPSHOT_ONLY.

| Data size and shape | Attempts | Succeeded | Min (s) | Median (s) | Max (s) | Median on the maintainer's clock (s) | Basis |
|---|---|---|---|---|---|---|---|
| 1 GiB large files | 4 | 4<!-- p5:gate-lag-restore-s01:n --> | 1279.6<!-- p5:gate-lag-restore-s01:min --> | 1279.65<!-- p5:gate-lag-restore-s01:median --> | 1283.8<!-- p5:gate-lag-restore-s01:max --> | 1286.15<!-- p5:gate-lag-restore-s01@operator_seconds:median --> | Hypothesis (the full manifest check ran in 1 of the 4 runs only) |
| 10 GiB large files | 4 | 4<!-- p5:gate-lag-restore-s10:n --> | 1279.7<!-- p5:gate-lag-restore-s10:min --> | 1281.75<!-- p5:gate-lag-restore-s10:median --> | 1283.9<!-- p5:gate-lag-restore-s10:max --> | 1284.65<!-- p5:gate-lag-restore-s10@operator_seconds:median --> | Hypothesis (the full manifest check ran in 1 of the 4 runs only) |
| 50 GiB large files | 4 | 4<!-- p5:gate-lag-restore-s50:n --> | 1879.7<!-- p5:gate-lag-restore-s50:min --> | 1881.85<!-- p5:gate-lag-restore-s50:median --> | 1883.9<!-- p5:gate-lag-restore-s50:max --> | 1885.1<!-- p5:gate-lag-restore-s50@operator_seconds:median --> | Hypothesis (the full manifest check ran in 1 of the 4 runs only) |
| 120 GiB large files | 4 | 4<!-- p5:gate-lag-restore-s120:n --> | 1877.7<!-- p5:gate-lag-restore-s120:min --> | 1877.75<!-- p5:gate-lag-restore-s120:median --> | 1892.1<!-- p5:gate-lag-restore-s120:max --> | 1887.05<!-- p5:gate-lag-restore-s120@operator_seconds:median --> | Hypothesis (the full manifest check ran in 1 of the 4 runs only) |

The ranges of 1 GiB and 10 GiB overlap, and so do those of 50 GiB and 120 GiB. The two pairs are about 600 s apart. The path and conditions differ from the restore job of the M3 restore testing (about 496 s for 1 GiB and 10 GiB), so the values are not compared.

The next table gives a restore made while the customer managed key of the source file system was pending deletion (PendingDeletion). Large file, 1 run, in seconds.

| Condition | Succeeded | Time (s) | Basis |
|---|---|---|---|
| Restore from the vault while the source file system's customer managed key was pending deletion | 1<!-- p5:gate-lag-restore-cmk-pending-deletion:n --> | 1279.7<!-- p5:gate-lag-restore-cmk-pending-deletion:median --> | Measured only 1<!-- p5:gate-lag-restore-cmk-pending-deletion:n --> time; reproduction not confirmed |

This restore ended as COMPLETED. The recovery point's own key type was an AWS owned key. One run completed with the source key pending deletion; reproduction under this condition is not confirmed.

The next table gives the result of copying a backup of a file system encrypted with the AWS managed key to the logically air-gapped vault.

| Condition | Repetitions | Result | Basis |
|---|---|---|---|
| Copy of a backup of a file system encrypted with the AWS managed key | Repetitions 2 and 3 (n is 2 in the aggregate) | The copy was refused in both [E-009] | Measured twice only; not reproduced |

The record's note says repetition 1 had the same shape, but that record is not in the aggregate, so it is not counted in this table. The AWS Backup documentation says that for a resource without full AWS Backup management, a backup under an AWS managed key cannot be copied to this vault [E-009]. This observation agrees with that statement.

### M4: Clean rebuild

A rebuild creates the client stack anew with CloudFormation and reattaches the same ONTAP volume. The AMI, packages and template were pinned, and packages were installed from a hash-locked file. The end condition is that the application responds with the expected package version and manifest and the quick check matches. The interval `s_rebuild_seconds` runs from the `create-stack` call to T5 (two clocks, the operator's terminal and the client, with an error of about 8 s). The boot disk stays on EBS. There are three variants: "reattach" rebuilds with the pinned versions unchanged, "bump-and-reattach" raises the version of one package by one release and rebuilds, and "reattach-and-restore" first restores the volume from an earlier Snapshot and then rebuilds. Data is large files. Four runs per group (seven in total for reattach-and-restore, from two executions). Unit: seconds. ONTAP was 9.19.1P4, measured 2026-11-22 to 11-23 and 12-02.

| Variant and data size | Attempted | Succeeded | Min (s) | Median (s) | Max (s) | Basis |
|---|---|---|---|---|---|---|
| reattach 1 GiB | 4 | 4<!-- p5:m4-reattach-1gib-large-file-cloudformation:n --> | 193.2<!-- p5:m4-reattach-1gib-large-file-cloudformation:min --> | 198.1<!-- p5:m4-reattach-1gib-large-file-cloudformation:median --> | 198.9<!-- p5:m4-reattach-1gib-large-file-cloudformation:max --> | measured 4<!-- p5:m4-reattach-1gib-large-file-cloudformation:n --> times; confirmed under the stated conditions |
| reattach 10 GiB | 4 | 4<!-- p5:m4-reattach-10gib-large-file-cloudformation:n --> | 198.1<!-- p5:m4-reattach-10gib-large-file-cloudformation:min --> | 198.3<!-- p5:m4-reattach-10gib-large-file-cloudformation:median --> | 198.4<!-- p5:m4-reattach-10gib-large-file-cloudformation:max --> | measured 4<!-- p5:m4-reattach-10gib-large-file-cloudformation:n --> times; confirmed under the stated conditions |
| reattach 50 GiB | 4 | 4<!-- p5:m4-reattach-50gib-large-file-cloudformation:n --> | 198.9<!-- p5:m4-reattach-50gib-large-file-cloudformation:min --> | 199.35<!-- p5:m4-reattach-50gib-large-file-cloudformation:median --> | 199.6<!-- p5:m4-reattach-50gib-large-file-cloudformation:max --> | measured 4<!-- p5:m4-reattach-50gib-large-file-cloudformation:n --> times; confirmed under the stated conditions |
| bump-and-reattach 10 GiB | 4 | 4<!-- p5:m4-bump-and-reattach-10gib-large-file-cloudformation:n --> | 197.6<!-- p5:m4-bump-and-reattach-10gib-large-file-cloudformation:min --> | 198.25<!-- p5:m4-bump-and-reattach-10gib-large-file-cloudformation:median --> | 198.4<!-- p5:m4-bump-and-reattach-10gib-large-file-cloudformation:max --> | measured 4<!-- p5:m4-bump-and-reattach-10gib-large-file-cloudformation:n --> times; confirmed under the stated conditions |
| reattach-and-restore 10 GiB | 7 | 7<!-- p5:m4-reattach-and-restore-10gib-large-file-cloudformation:n --> | 200.4<!-- p5:m4-reattach-and-restore-10gib-large-file-cloudformation:min --> | 204.8<!-- p5:m4-reattach-and-restore-10gib-large-file-cloudformation:median --> | 205.4<!-- p5:m4-reattach-and-restore-10gib-large-file-cloudformation:max --> | measured 7<!-- p5:m4-reattach-and-restore-10gib-large-file-cloudformation:n --> times; confirmed under the stated conditions |

The ranges of the three reattach groups at 1 GiB, 10 GiB and 50 GiB overlap or touch, and no difference by data size could be read. The range of bump-and-reattach overlaps that of reattach at 10 GiB, so raising a version by one release shows no difference. Reattach-and-restore is longer than reattach, and the ranges do not overlap. However, that group combines two executions on different days, and whether the Snapshot restore (2.1<!-- p5:m4-reattach-and-restore-10gib-large-file-cloudformation@volume_restore_seconds:median --> s) made the difference was not checked. One more run lost its record midway and is not in the table.

The table below shows the breakdown of reattach. Each cell is the median of four runs, in seconds. The "full check" is not part of `s_rebuild_seconds`. The sum of the median breakdown values does not equal the median of `s_rebuild_seconds` (a sum of medians is not the median of a sum, and some time is not in the breakdown).

| Breakdown | 1 GiB (s) | 10 GiB (s) | 50 GiB (s) |
|---|---|---|---|
| Stack creation (including EC2 launch) | 172.5<!-- p5:m4-reattach-1gib-large-file-cloudformation@stack_create_seconds:median --> | 172.45<!-- p5:m4-reattach-10gib-large-file-cloudformation@stack_create_seconds:median --> | 172.5<!-- p5:m4-reattach-50gib-large-file-cloudformation@stack_create_seconds:median --> |
| OS preparation | 20.0<!-- p5:m4-reattach-1gib-large-file-cloudformation@os_prepare_seconds:median --> | 19.0<!-- p5:m4-reattach-10gib-large-file-cloudformation@os_prepare_seconds:median --> | 20.5<!-- p5:m4-reattach-50gib-large-file-cloudformation@os_prepare_seconds:median --> |
| Until reachable through SSM | 0.2<!-- p5:m4-reattach-1gib-large-file-cloudformation@ssm_reachable_seconds:median --> | 0.2<!-- p5:m4-reattach-10gib-large-file-cloudformation@ssm_reachable_seconds:median --> | 0.2<!-- p5:m4-reattach-50gib-large-file-cloudformation@ssm_reachable_seconds:median --> |
| Quick check | 0.5<!-- p5:m4-reattach-1gib-large-file-cloudformation@quick_check_seconds:median --> | 0.5<!-- p5:m4-reattach-10gib-large-file-cloudformation@quick_check_seconds:median --> | 1.5<!-- p5:m4-reattach-50gib-large-file-cloudformation@quick_check_seconds:median --> |
| Full check (outside `s_rebuild_seconds`) | 0.91<!-- p5:m4-reattach-1gib-large-file-cloudformation@full_check_seconds:median --> | 31.61<!-- p5:m4-reattach-10gib-large-file-cloudformation@full_check_seconds:median --> | 166.78<!-- p5:m4-reattach-50gib-large-file-cloudformation@full_check_seconds:median --> |

Most of the rebuild time was stack creation (172.45<!-- p5:m4-reattach-10gib-large-file-cloudformation@stack_create_seconds:median --> s, against a median `s_rebuild_seconds` of 198.3<!-- p5:m4-reattach-10gib-large-file-cloudformation:median --> s). Once during the measurement, creating the client failed for lack of EC2 capacity and the stack rolled back. The rebuild presumes that an instance of the same type can be obtained in the same Availability Zone. Verification of the build's provenance attestation was not part of this measurement.

### M5: SnapMirror initialization, update and lag

This is the first M5 run. A same-SVM relationship (created within one SVM) was the baseline, measured alternately with a relationship between two SVMs of the same cluster (with an SVM peer), in the order same-SVM, two-SVM, same-SVM, two-SVM. The destination DP volume was created through the FSx API, and initialization was done with a transfer POST. An "update" is an update after writing 100 MiB of random data on the source. Data is large files, 1 GiB and 10 GiB. Unit: seconds. ONTAP was 9.19.1P4, measured 2026-11-23 to 11-25. The error is about 2 s. The two-SVM groups have three runs because the record of the first run was lost.

| Data size and relationship | Attempted | Succeeded | Min (s) | Median (s) | Max (s) | Basis |
|---|---|---|---|---|---|---|
| 1 GiB same-SVM | 4 | 4<!-- p5:m5-same-svm-1gib-large-file-rest-patch:n --> | 20.4<!-- p5:m5-same-svm-1gib-large-file-rest-patch:min --> | 49.85<!-- p5:m5-same-svm-1gib-large-file-rest-patch:median --> | 73.3<!-- p5:m5-same-svm-1gib-large-file-rest-patch:max --> | measured 4<!-- p5:m5-same-svm-1gib-large-file-rest-patch:n --> times; confirmed under the stated conditions |
| 1 GiB two-SVM | 3 | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch:n --> | 46.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch:min --> | 61.1<!-- p5:m5-two-svm-1gib-large-file-rest-patch:median --> | 67.2<!-- p5:m5-two-svm-1gib-large-file-rest-patch:max --> | measured 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch:n --> times; confirmed under the stated conditions |
| 10 GiB same-SVM | 4 | 4<!-- p5:m5-same-svm-10gib-large-file-rest-patch:n --> | 65.6<!-- p5:m5-same-svm-10gib-large-file-rest-patch:min --> | 69.65<!-- p5:m5-same-svm-10gib-large-file-rest-patch:median --> | 73.7<!-- p5:m5-same-svm-10gib-large-file-rest-patch:max --> | measured 4<!-- p5:m5-same-svm-10gib-large-file-rest-patch:n --> times; confirmed under the stated conditions |
| 10 GiB two-SVM | 3 | 3<!-- p5:m5-two-svm-10gib-large-file-rest-patch:n --> | 69.6<!-- p5:m5-two-svm-10gib-large-file-rest-patch:min --> | 71.8<!-- p5:m5-two-svm-10gib-large-file-rest-patch:median --> | 75.8<!-- p5:m5-two-svm-10gib-large-file-rest-patch:max --> | measured 3<!-- p5:m5-two-svm-10gib-large-file-rest-patch:n --> times; confirmed under the stated conditions |

The table above is initialization (`initialize_seconds`). At both data sizes, the ranges of the same-SVM and two-SVM relationships overlap and no difference is claimed. The 1 GiB same-SVM group is wide, from a minimum of 20.4<!-- p5:m5-same-svm-1gib-large-file-rest-patch:min --> s to a maximum of 73.3<!-- p5:m5-same-svm-1gib-large-file-rest-patch:max --> s. Creating the DP volume (FSx API) is not part of initialization and was measured separately (a median of about 56.2<!-- p5:m5-same-svm-10gib-large-file-rest-patch@dp_create_seconds:median --> s).

The table below shows the update (`update_seconds`, after a 100 MiB change). Large files at 1 GiB and 10 GiB, three or four runs per group (last column), unit: seconds.

| Data size and relationship | Min (s) | Median (s) | Max (s) | Runs |
|---|---|---|---|---|
| 1 GiB same-SVM | 4.7<!-- p5:m5-same-svm-1gib-large-file-rest-patch@update_seconds:min --> | 16.3<!-- p5:m5-same-svm-1gib-large-file-rest-patch@update_seconds:median --> | 16.9<!-- p5:m5-same-svm-1gib-large-file-rest-patch@update_seconds:max --> | 4<!-- p5:m5-same-svm-1gib-large-file-rest-patch@update_seconds:n --> |
| 1 GiB two-SVM | 26.5<!-- p5:m5-two-svm-1gib-large-file-rest-patch@update_seconds:min --> | 27.0<!-- p5:m5-two-svm-1gib-large-file-rest-patch@update_seconds:median --> | 27.0<!-- p5:m5-two-svm-1gib-large-file-rest-patch@update_seconds:max --> | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@update_seconds:n --> |
| 10 GiB same-SVM | 14.8<!-- p5:m5-same-svm-10gib-large-file-rest-patch@update_seconds:min --> | 17.6<!-- p5:m5-same-svm-10gib-large-file-rest-patch@update_seconds:median --> | 18.9<!-- p5:m5-same-svm-10gib-large-file-rest-patch@update_seconds:max --> | 4<!-- p5:m5-same-svm-10gib-large-file-rest-patch@update_seconds:n --> |
| 10 GiB two-SVM | 16.9<!-- p5:m5-two-svm-10gib-large-file-rest-patch@update_seconds:min --> | 26.5<!-- p5:m5-two-svm-10gib-large-file-rest-patch@update_seconds:median --> | 27.0<!-- p5:m5-two-svm-10gib-large-file-rest-patch@update_seconds:max --> | 3<!-- p5:m5-two-svm-10gib-large-file-rest-patch@update_seconds:n --> |

In the 1 GiB update, the two-SVM values are longer and the ranges do not overlap, but the two-SVM group has only three runs, so this is an indication and is not claimed. At 10 GiB the ranges overlap.

The table below shows the failback chain run on 1 GiB between two SVMs. It makes the destination writable (break), writes 100 MiB to the destination, creates a reverse relationship from the destination back to the source, resyncs, updates and breaks it, and then resyncs the original direction. Three runs per row (two for the FSx API row). Unit: seconds.

| Step | Min (s) | Median (s) | Max (s) | Runs |
|---|---|---|---|---|
| break | 8.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch@break_seconds:min --> | 8.9<!-- p5:m5-two-svm-1gib-large-file-rest-patch@break_seconds:median --> | 10.3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@break_seconds:max --> | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@break_seconds:n --> |
| Writing 100 MiB to the destination | 1.0<!-- p5:m5-two-svm-1gib-large-file-rest-patch@dst_write_seconds:min --> | 1.0<!-- p5:m5-two-svm-1gib-large-file-rest-patch@dst_write_seconds:median --> | 1.0<!-- p5:m5-two-svm-1gib-large-file-rest-patch@dst_write_seconds:max --> | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@dst_write_seconds:n --> |
| Creating the reverse relationship | 0.6<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_create_seconds:min --> | 0.6<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_create_seconds:median --> | 2.1<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_create_seconds:max --> | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_create_seconds:n --> |
| Reverse resync | 14.3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_resync_seconds:min --> | 16.3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_resync_seconds:median --> | 18.4<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_resync_seconds:max --> | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_resync_seconds:n --> |
| Reverse update | 14.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_update_seconds:min --> | 16.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_update_seconds:median --> | 16.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_update_seconds:max --> | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_update_seconds:n --> |
| Reverse break | 8.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_break_seconds:min --> | 10.3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_break_seconds:median --> | 10.3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_break_seconds:max --> | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_break_seconds:n --> |
| Resync of the original direction | 4.2<!-- p5:m5-two-svm-1gib-large-file-rest-patch@forward_resync_seconds:min --> | 4.2<!-- p5:m5-two-svm-1gib-large-file-rest-patch@forward_resync_seconds:median --> | 4.2<!-- p5:m5-two-svm-1gib-large-file-rest-patch@forward_resync_seconds:max --> | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@forward_resync_seconds:n --> |
| From break until the FSx API reports the destination as RW | 420.7<!-- p5:m5-two-svm-1gib-large-file-rest-patch@fsx_volume_type_sync_seconds:min --> | 1017.65<!-- p5:m5-two-svm-1gib-large-file-rest-patch@fsx_volume_type_sync_seconds:median --> | 1614.6<!-- p5:m5-two-svm-1gib-large-file-rest-patch@fsx_volume_type_sync_seconds:max --> | 2<!-- p5:m5-two-svm-1gib-large-file-rest-patch@fsx_volume_type_sync_seconds:n --> |

The last row is the time after the ONTAP break until the volume type shown by the FSx API changed to RW. The wait limit was 1800 s, and in one of the three runs RW was not returned within the limit. Between the ONTAP state and the FSx API display there was a gap of several hundred seconds to over a thousand seconds.

The table below shows the 24-hour lag. On a 5-minute schedule, 100 MiB was written every 5 minutes and the lag was read from ONTAP every minute. One window each, on 1 GiB of large files. Unit: seconds. "Same-SVM" is a relationship inside one SVM, and "Between file systems" is a relationship between two file systems in the same Region; both were taken in the same window at the same time.

| Relationship | Min (s) | Median (s) | 95th percentile (s) | Max (s) | Basis |
|---|---|---|---|---|---|
| Same-SVM | 38.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch@lag_min_seconds:min --> | 172.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch:median --> | 293.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch@lag_p95_seconds:max --> | 293.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch@lag_max_seconds:max --> | measured 1<!-- p5:m5-lag-24h-1gib-large-file-rest-patch:n --> time only; not reproduced |
| Between file systems | 11.0<!-- p5:m5-lag-24h-cross-fs-1gib-large-file-rest-patch@lag_min_seconds:min --> | 173.0<!-- p5:m5-lag-24h-cross-fs-1gib-large-file-rest-patch:median --> | 293.0<!-- p5:m5-lag-24h-cross-fs-1gib-large-file-rest-patch@lag_p95_seconds:max --> | 294.0<!-- p5:m5-lag-24h-cross-fs-1gib-large-file-rest-patch@lag_max_seconds:max --> | measured 1<!-- p5:m5-lag-24h-cross-fs-1gib-large-file-rest-patch:n --> time only; not reproduced |
| Same-SVM (second run) | 6.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch-run2@lag_min_seconds:min --> | 127.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch-run2:median --> | 247.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch-run2@lag_p95_seconds:max --> | 247.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch-run2@lag_max_seconds:max --> | measured 1<!-- p5:m5-lag-24h-1gib-large-file-rest-patch-run2:n --> time only; not reproduced |

In both, the maximum of the time collected stayed inside the 5-minute (300-second) update interval. In the same-SVM window, ONTAP authentication stopped for part of the collection, and about 3.9 hours of the 24 (about 16%) have no values, so 293.0 s is a lower bound and it is unknown whether the lag exceeded 300 s in the missing time. The check for "at least 95% of samples" in this window counted attempts rather than values, so it did not detect the gap (the measurement script now counts the time for which values were obtained). Change over time within a single window was not examined.

SnapMirror between file systems was measured four times each at 1 GiB and 10 GiB in the first run, and initialization and update succeeded in all eight runs. The values are in the table under "Separate file system as the destination" below.

In the second run, the maximum of the same-SVM window was 247.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch-run2@lag_max_seconds:max --> s, inside the 5-minute (300-second) update interval. As with the first run's same-SVM window (maximum of the time collected 293.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch@lag_max_seconds:max --> s), it is one window, and change over time was not examined. No separate-file-system window was taken in the second run.

#### Second run

The second run repeats the first in the same configuration. It was measured 2026-12-04 to 12-06 (UTC) on ONTAP 9.19.1P4, on the same verification file system as the first run (first generation, SINGLE_AZ_1, 128 MBps), with the same clock error of about 2 s. The separate-file-system destination was another first-generation SINGLE_AZ_1 file system created for this measurement. 100 GiB is a data size added in the second run. The failback chain ran once per repetition on every group (a combination of data size and relationship). Pairs that were stopped partway through the chain were re-run as additional repetitions under new names; only pairs that completed are in the groups. Each group has 4 runs (5 for the 1 GiB separate-file-system group), and none is merged with a first-run group; they are aggregated under separate IDs.

The table below shows initialization (`initialize_seconds`) in the second run.

| Data size and relationship | Succeeded | Min (s) | Median (s) | Max (s) |
|---|---|---|---|---|
| 1 GiB same-SVM | 4<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2:n --> | 18.5<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2:min --> | 21.7<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2:median --> | 30.7<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2:max --> |
| 1 GiB two SVMs | 4<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2:n --> | 20.5<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2:min --> | 24.5<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2:median --> | 26.6<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2:max --> |
| 10 GiB same-SVM | 4<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2:n --> | 67.6<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2:min --> | 72.8<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2:median --> | 75.8<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2:max --> |
| 10 GiB two SVMs | 4<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2:n --> | 67.9<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2:min --> | 71.7<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2:median --> | 73.7<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2:max --> |
| 100 GiB same-SVM | 4<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2:n --> | 630.8<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2:min --> | 654.15<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2:median --> | 726.5<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2:max --> |

In the second run too, the ranges of the same-SVM and two-SVM groups overlap at both 1 GiB and 10 GiB, and no difference is claimed. 100 GiB was measured for the same-SVM relationship only.

The table below shows the update (`update_seconds`, after a 100 MiB change) in the second run. The separate-file-system rows are hypotheses, as the note below explains.

| Data size and relationship | Min (s) | Median (s) | Max (s) | Runs |
|---|---|---|---|---|
| 1 GiB same-SVM | 6.7<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@update_seconds:min --> | 14.8<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@update_seconds:median --> | 16.3<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@update_seconds:max --> | 4<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@update_seconds:n --> |
| 1 GiB two SVMs | 10.7<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@update_seconds:min --> | 15.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@update_seconds:median --> | 24.9<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@update_seconds:max --> | 4<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@update_seconds:n --> |
| 10 GiB same-SVM | 12.8<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@update_seconds:min --> | 14.55<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@update_seconds:median --> | 16.8<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@update_seconds:max --> | 4<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@update_seconds:n --> |
| 10 GiB two SVMs | 10.3<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@update_seconds:min --> | 16.6<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@update_seconds:median --> | 22.9<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@update_seconds:max --> | 4<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@update_seconds:n --> |
| 100 GiB same-SVM | 16.4<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2@update_seconds:min --> | 16.6<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2@update_seconds:median --> | 16.9<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2@update_seconds:max --> | 4<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2@update_seconds:n --> |
| 1 GiB separate file system | 14.3<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@update_seconds:min --> | 24.9<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@update_seconds:median --> | 25.0<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@update_seconds:max --> | 5<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@update_seconds:n --> |
| 10 GiB separate file system | 14.8<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@update_seconds:min --> | 23.65<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@update_seconds:median --> | 26.5<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@update_seconds:max --> | 4<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@update_seconds:n --> |
| 100 GiB separate file system | 12.8<!-- p5:m5-cross-fs-100gib-large-file-rest-patch-run2@update_seconds:min --> | 15.8<!-- p5:m5-cross-fs-100gib-large-file-rest-patch-run2@update_seconds:median --> | 16.8<!-- p5:m5-cross-fs-100gib-large-file-rest-patch-run2@update_seconds:max --> | 4<!-- p5:m5-cross-fs-100gib-large-file-rest-patch-run2@update_seconds:n --> |

The table below shows the median of each step of the failback chain in the second run. The first run did this for 1 GiB between two SVMs only; the second run did it on six groups at 1 GiB and 10 GiB. The runs are 5 for the 1 GiB separate-file-system group and 4 for the others. Only the last row (from the break until the FSx API returns the destination as RW) has fewer runs: 3 each for 1 GiB between two SVMs and for 1 GiB on the separate file system, and 4 for 1 GiB same-SVM. "No value" in the last row means the aggregate has no such value for that group. The 100 GiB groups have no failback values in the aggregate. Minimums and maximums are in the aggregate file.

| Step (median, s) | 1 GiB same-SVM | 10 GiB same-SVM | 1 GiB two SVMs | 10 GiB two SVMs | 1 GiB separate file system | 10 GiB separate file system |
|---|---|---|---|---|---|---|
| break | 9.55<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@break_seconds:median --> | 9.6<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@break_seconds:median --> | 8.9<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@break_seconds:median --> | 9.6<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@break_seconds:median --> | 8.8<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@break_seconds:median --> | 8.3<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@break_seconds:median --> |
| 100 MiB write to the destination | 1.0<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@dst_write_seconds:median --> | 0.5<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@dst_write_seconds:median --> | 0.5<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@dst_write_seconds:median --> | 1.0<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@dst_write_seconds:median --> | 1.0<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@dst_write_seconds:median --> | 0.0<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@dst_write_seconds:median --> |
| reverse relationship create | 1.35<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@reverse_create_seconds:median --> | 0.6<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@reverse_create_seconds:median --> | 0.6<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@reverse_create_seconds:median --> | 1.35<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@reverse_create_seconds:median --> | 2.1<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@reverse_create_seconds:median --> | 2.1<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@reverse_create_seconds:median --> |
| reverse resync | 17.35<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@reverse_resync_seconds:median --> | 18.4<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@reverse_resync_seconds:median --> | 20.4<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@reverse_resync_seconds:median --> | 18.4<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@reverse_resync_seconds:median --> | 24.5<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@reverse_resync_seconds:median --> | 18.4<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@reverse_resync_seconds:median --> |
| reverse update | 16.35<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@reverse_update_seconds:median --> | 16.8<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@reverse_update_seconds:median --> | 21.95<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@reverse_update_seconds:median --> | 15.8<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@reverse_update_seconds:median --> | 25.0<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@reverse_update_seconds:median --> | 16.3<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@reverse_update_seconds:median --> |
| reverse break | 8.8<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@reverse_break_seconds:median --> | 8.9<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@reverse_break_seconds:median --> | 9.55<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@reverse_break_seconds:median --> | 10.4<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@reverse_break_seconds:median --> | 8.8<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@reverse_break_seconds:median --> | 9.65<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@reverse_break_seconds:median --> |
| forward resync | 4.2<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@forward_resync_seconds:median --> | 6.2<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@forward_resync_seconds:median --> | 4.2<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@forward_resync_seconds:median --> | 6.2<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@forward_resync_seconds:median --> | 4.2<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@forward_resync_seconds:median --> | 4.2<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@forward_resync_seconds:median --> |
| break until the FSx API returns the destination as RW | 893.65<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@fsx_volume_type_sync_seconds:median --> | no value | 1103.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@fsx_volume_type_sync_seconds:median --> | no value | 1366.8<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@fsx_volume_type_sync_seconds:median --> | no value |

#### Separate file system as the destination

The table below collects initialization to a destination on a separate file system. The destination file system's own throughput and load were not controlled, so every row is a hypothesis and is not compared with the same-SVM and two-SVM groups. Do not use these rows as input to a recovery time or recovery point objective either. The 8 first-run runs (4 each at 1 GiB and 10 GiB) had no values published until now; the aggregate now holds them as a separate group, so they are given here with the same note.

| Run | Data size | Succeeded | Min (s) | Median (s) | Max (s) |
|---|---|---|---|---|---|
| First | 1 GiB | 4<!-- p5:m5-cross-fs-1gib-large-file-rest-patch:n --> | 28.5<!-- p5:m5-cross-fs-1gib-large-file-rest-patch:min --> | 44.65<!-- p5:m5-cross-fs-1gib-large-file-rest-patch:median --> | 44.8<!-- p5:m5-cross-fs-1gib-large-file-rest-patch:max --> |
| First | 10 GiB | 4<!-- p5:m5-cross-fs-10gib-large-file-rest-patch:n --> | 47.4<!-- p5:m5-cross-fs-10gib-large-file-rest-patch:min --> | 52.1<!-- p5:m5-cross-fs-10gib-large-file-rest-patch:median --> | 53.3<!-- p5:m5-cross-fs-10gib-large-file-rest-patch:max --> |
| Second | 1 GiB | 5<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2:n --> | 16.4<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2:min --> | 22.5<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2:median --> | 26.6<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2:max --> |
| Second | 10 GiB | 4<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2:n --> | 49.2<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2:min --> | 50.45<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2:median --> | 51.7<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2:max --> |
| Second | 100 GiB | 4<!-- p5:m5-cross-fs-100gib-large-file-rest-patch-run2:n --> | 444.5<!-- p5:m5-cross-fs-100gib-large-file-rest-patch-run2:min --> | 445.95<!-- p5:m5-cross-fs-100gib-large-file-rest-patch-run2:median --> | 446.4<!-- p5:m5-cross-fs-100gib-large-file-rest-patch-run2:max --> |

#### Restore to a Snapshot older than the reference Snapshot (`-force`)

On a throwaway same-SVM relationship, one attempt restored a volume to a Snapshot older than the SnapMirror reference Snapshot. Without `-force`, ONTAP refused with error 1638480 (newer Snapshots are in use as a SnapMirror reference). With `-force`, the restore succeeded and removed the SnapMirror reference Snapshot. The next update transfer failed and the relationship showed `healthy=false`. A resync then succeeded (4.2 s) and the relationship returned to `snapmirrored`. This is one observation, not reproduced. The record of this run did not pass the record schema at write time (a rule meant for data-restore checks), so it is not in the aggregate.

### M6: Reading the age of recovery points

M6 reads the state at one point in time, once. It is not a distribution, so it is not in an aggregate group, and the values read are written directly. The table below shows the age of recovery points (seconds from when the newest recovery point was created to the read). One read per row.

| Date and place of the read | Target | Item read | Value |
|---|---|---|---|
| 2026-11-23, maintainer terminal | Verification file system | Age of the newest FSx for ONTAP backup | 2287226 s (about 26.5 days) |
| 2026-11-23, maintainer terminal | Verification file system | AWS Backup recovery points | 0 |
| 2026-11-23, maintainer terminal | Gate file system (a second file system created for backup tests) | Age of the newest FSx for ONTAP backup | 5963 s |
| 2026-11-23, maintainer terminal | Gate file system | AWS Backup recovery points | 24 (12 in the standard vault, 12 in the logically air-gapped vault) |
| 2026-12-05 12:02 UTC, a host inside the VPC | Verification file system | Age of the newest ONTAP Snapshot | 130.8 s (269 Snapshots; 2 FlexCache volumes skipped) |
| 2026-12-05 12:02 UTC, a host inside the VPC | Verification file system | Largest SnapMirror lag | 5206252 s (about 60 days), the largest of 2 relationships that existed before and apart from these measurements |
| 2026-12-05 12:02 UTC, a host inside the VPC | Verification file system | Age of the newest FSx for ONTAP backup | 383295 s (about 4.4 days) |
| 2026-12-05 12:02 UTC, a host inside the VPC | Verification file system | AWS Backup recovery points | Fetch failed (the read was refused to that host's role; recorded separately from freshness) |

The 2026-12-05 12:02 UTC readings are of the verification file system (the target was confirmed).

For the 2 FlexCache volumes, ONTAP 9.19.1P4 returned 400 (code 9437613) for the Snapshot list, so they were skipped and not counted. A read of AWS Backup records a fetch failure and a count of 0 recovery points as different results. The 0 for the verification file system on 11-23 is the result of a successful fetch.

During the 24-hour lag collection of M5, `list-metrics` was read once and the names returned in the `AWS/FSx` namespace were checked. None of the returned names represented SnapMirror lag. It was confirmed that the list was read to its last page.

From the CloudWatch Logs log of AWS Backup events (retention 7 days), 179 events were exported. The counts of failure events matched the metric-filter values and the `AWS/Backup` metrics (1 backup failure and 3 copy failures).

## Variation and how to read differences

To claim a difference, first look at the variation when the same configuration is repeated. The table below shows the groups that repeated the same configuration as a baseline. The range of each group is a reference for the smallest size that can be called a "difference" in the comparisons that follow.

| Group | Condition | Succeeded | Min (s) | Median (s) | Max (s) |
|---|---|---|---|---|---|
| M1 restore 1 GiB (first run) | Large files, 1-second clock | 4<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:n --> | 1.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:min --> | 2.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:median --> | 2.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:max --> |
| M2 restore 1 GiB | Large files, error about 12 s | 4<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:n --> | 344.0<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:min --> | 352.75<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:median --> | 353.5<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:max --> |
| M4 reattach 10 GiB | Large files, error about 8 s | 4<!-- p5:m4-reattach-10gib-large-file-cloudformation:n --> | 198.1<!-- p5:m4-reattach-10gib-large-file-cloudformation:min --> | 198.3<!-- p5:m4-reattach-10gib-large-file-cloudformation:median --> | 198.4<!-- p5:m4-reattach-10gib-large-file-cloudformation:max --> |
| M5 same-SVM 1 GiB initialization | Large files, error about 2 s | 4<!-- p5:m5-same-svm-1gib-large-file-rest-patch:n --> | 20.4<!-- p5:m5-same-svm-1gib-large-file-rest-patch:min --> | 49.85<!-- p5:m5-same-svm-1gib-large-file-rest-patch:median --> | 73.3<!-- p5:m5-same-svm-1gib-large-file-rest-patch:max --> |
| M5 same-SVM 10 GiB initialization | Large files, error about 2 s | 4<!-- p5:m5-same-svm-10gib-large-file-rest-patch:n --> | 65.6<!-- p5:m5-same-svm-10gib-large-file-rest-patch:min --> | 69.65<!-- p5:m5-same-svm-10gib-large-file-rest-patch:median --> | 73.7<!-- p5:m5-same-svm-10gib-large-file-rest-patch:max --> |

Even with the same configuration repeated, the M5 same-SVM 1 GiB initialization spread from a minimum of 20.4<!-- p5:m5-same-svm-1gib-large-file-rest-patch:min --> s to a maximum of 73.3<!-- p5:m5-same-svm-1gib-large-file-rest-patch:max --> s. The M4 reattach at 10 GiB stayed between 198.1<!-- p5:m4-reattach-10gib-large-file-cloudformation:min --> s and 198.4<!-- p5:m4-reattach-10gib-large-file-cloudformation:max --> s. The width of the variation differs by operation, and the width of one group is not applied to another operation.

The comparisons below are the ones where a difference is claimed and the ones where it is not.

| Comparison | Judgment | Reason |
|---|---|---|
| M1 first and second run (different ONTAP version) | No difference claimed | The ranges overlap. The 10 GiB small-file restore does not overlap, but the difference is the size of the clock error |
| M1 10 GiB small files and large files | Difference | The ranges do not overlap (first-run minimum 168.0<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:min --> s, large-file maximum 3.0<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:max --> s) |
| M1 50 GiB and 10 GiB (large-file restore) | Difference | The ranges do not overlap. 1 GiB and 10 GiB overlap |
| M2 backup creation at 50 GiB and the other three groups | Difference | The ranges do not overlap |
| M2 restore of 1 GiB and 10 GiB large files | No difference claimed | The gap between the ranges is smaller than the error (about 12 s) |
| M2 restore of 10 GiB small files and large files | Difference | The ranges do not overlap, and the gap is well above the error of about 12 s |
| M3 restore job at 50 GiB and 10 GiB | Difference | The ranges do not overlap (the 10 GiB group is a hypothesis) |
| M4 reattach at the three data sizes | No difference claimed | The ranges overlap or touch |
| M4 bump-and-reattach and reattach | No difference claimed | The ranges overlap |
| M5 same-SVM and two-SVM (initialization) | No difference claimed | The ranges overlap |
| M5 same-SVM and two-SVM (1 GiB update) | Indication only | The ranges do not overlap, but the two-SVM group has three runs |
| M5 second run, same-SVM and two-SVM (initialization, 1 GiB and 10 GiB) | No difference claimed | The ranges overlap |
| M5 second run, same-SVM and two-SVM (1 GiB update) | No difference claimed | The ranges overlap. The first run's indication did not appear in the second run |
| M5 first and second run (same-SVM initialization, 1 GiB and 10 GiB) | No difference claimed | The ranges overlap |
| M5 first and second run (two-SVM initialization, 10 GiB) | No difference claimed | The ranges overlap |
| M5 first and second run (two-SVM initialization, 1 GiB) | Indication only | The ranges do not overlap (first-run minimum 46.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch:min --> s, second-run maximum 26.6<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2:max --> s), but the first run has three runs |
| M5 first and second run (separate-file-system initialization, 1 GiB and 10 GiB) | No difference claimed | The gap between the 1 GiB ranges (1.9 s) is smaller than the error (about 2 s). The 10 GiB ranges overlap. Both are hypothesis groups |

The cause of none of these differences was checked. Only the observed values and ranges are written.

## Production estimates (extrapolation, hypothesis)

The values in this section are extrapolations beyond the measured points. They are hypotheses and not measured values. The inputs are the medians from the sections above, and the formula and assumptions are in each row. The estimates presume one file system, the same configuration (first generation, SINGLE_AZ_1, 128 MBps, Tokyo Region) and the same data shape. Variation is not estimated.

| Estimate | Formula | Input | Assumption | Result (rounded to 10 s; the rebuild row to 1 s) |
|---|---|---|---|---|
| Backup restore, large files, 200 GiB | median at 50 GiB + (median at 50 GiB − median at 10 GiB) ÷ 40 × 150 | 551.7<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:median --> s, 368.35<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:median --> s | The slope from 10 GiB to 50 GiB continues beyond 50 GiB. Same file system, same data shape | 1240 s (about 21 min) |
| Backup restore, small files, 100 GiB (819200 files) | median at 1 GiB + (median at 10 GiB small files − median at 1 GiB) ÷ 81920 × 819200 | 352.75<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:median --> s, 1022.9<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:median --> s | The fixed part is the 1 GiB value, and the excess grows with the file count. There is only one small-file point, so the basis is weak | 7050 s (about 2.0 h) |
| Clean rebuild, large files, 500 GiB | median at 50 GiB | 199.35<!-- p5:m4-reattach-50gib-large-file-cloudformation:median --> s | Independent of the data size (the ranges at 1, 10 and 50 GiB overlapped). The quick check at a higher file count and the full check are not included | 199 s |
| Restore testing job, large files, 200 GiB | median at 50 GiB + (median at 50 GiB − median at 10 GiB) ÷ 40 × 150 | 977.25<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:median --> s, 496.1<!-- p5:m3-restore-testing-10gib-large-file-aws-backup:median --> s | The slope from 10 GiB to 50 GiB continues (the medians at 1 GiB and 10 GiB were equal, so the slope rests on two points). The start wait and the time to automatic deletion are not included | 2780 s (about 46 min) |

Do not use the values in this section as a basis for an RTO. The extrapolations for backup restore and restore testing use the slope of a line through two points, while another section of these results does not claim a difference between the 1 GiB and 10 GiB restores. The result column is a central value of a hypothesis and has no range. Measure the 200 GiB restore time in your own environment.

Of the four, the rebuild rests on three measured points whose ranges overlap, and the assumption that it does not depend on data size is consistent with what was observed within the measured range. The backup restore and restore testing estimates reach into a region above 50 GiB that was not measured, so they are more speculative.

## What was not measured

The items below are outside the measurements in this document. Each item starts with its reason: scope of the approval, environment, cost, or out of scope.

| Item | Reason and status |
|---|---|
| Conditions that involve expanding SSD capacity | Changing the capacity of the verification file system was not included in the approved scope. M1 to M4 did not measure data sizes above 50 GiB. The 100 GiB (M5, second run) and 120 GiB (logically air-gapped vault path) values hold only for the conditions of their own sections |
| Multi-Admin Verification | An attempt to enable it with `fsxadmin` was refused (ONTAP 9.18.1P6, one observation) [E-025]. It was not measured as an approval flow for recovery |
| SnapLock and locked Snapshots | A locked Snapshot is kept until its expiry, which conflicts with the premise that everything can be torn down after measuring. Creating a SnapLock volume was left out of scope |
| Creating a FlexClone and copying back on a volume with locking enabled | Not measured, for the same reason as the row above. In a configuration that uses locked snapshots `volume snapshot restore` can fail, so this path becomes the primary path, but its duration is unknown. Measuring it once on a throwaway file system needs a cost approval |
| Multi-AZ failover | The verification file system is SINGLE_AZ_1, measuring it needs another file system, and it falls in a higher cost class. Only the Hub's one record is cited |
| Second-generation file systems | None was prepared for verification. That the second generation can be read during a restore rests only on AWS documentation [8] and was not measured |
| Cross-Region SnapMirror and backup copy | Approval was limited to the same Region. Cross-Region is cited from earlier records only |
| SMB auditing on an SVM joined to Active Directory | It needs an SVM joined to Active Directory, which was not part of this measurement environment |
| Configurations with more than one HA pair | Environment: the verification file system has one HA pair, and no configuration with more was built |
| Data that needs a consistent recovery point, such as databases | Out of scope: the measurement data is a set of files, and no configuration that needs a consistent recovery point was included |
| Running several restores at the same time | Out of scope: restores ran one at a time, and overlapping restores were not in the plan. The time when they overlap was not measured |
| Application acceptance (T6) and cutover (T7) | Out of scope: measurement ends at T5, and for M4 at the application's response. Acceptance by the service provider was not measured |
| Effect of the ONTAP version difference | Environment: the version is not user-selectable, and the first and second runs are on different versions. Except for a 2-second difference in the 10 GiB small-file restore, the ranges overlapped. No statement is made on whether there is an effect |
| A second 24-hour lag window for M5 on a separate file system | The second run took a same-SVM window only. The separate-file-system window was taken once, in the first run |
| SnapMirror between file systems with a controlled destination load and throughput | The destination file system's own throughput and load were not controlled. Values are given as hypothesis groups |
| Repetition 1 of the copy of an AWS managed key backup, and the content check of restores 1 to 3 from the vault | The record of repetition 1 is not in the aggregate. Restores 1 to 3 checked only the file count and size; the full-file check ran once, in restore 4 |
| Verification of build provenance attestation (M4) | Out of scope: the measurements in this document are recovery durations, and build provenance attestation is not part of them |
| Comparing the content of restored volumes at M3 1 GiB and 10 GiB | Out of scope: these two groups did not have the comparison in the plan, so it was not run. The basis of these two groups is a hypothesis |
| The distribution of M1's capability check and M6's single-point reads | Out of scope: not entered into the aggregate as a distribution of durations, so the aggregate treats them as not measured. M6 gives the values read directly |

## References

The numbers correspond to `[n]` in the text. `[E-nnn]` is the number of a claim of the "cannot do" kind registered in [evidence-ledger.json](../agent/evidence-ledger.json). The publication date is the date shown on each page, and the reference date is the day the content of the URL was checked. For measurement records inside repositories, the reference date is the day the default branch was read.

| No. | Title | Publisher | Published or version | URL | Reference date | Basis type |
|---|---|---|---|---|---|---|
| 8 | Protecting your data with backups (Amazon FSx for NetApp ONTAP User Guide) | AWS | No date shown | [docs.aws.amazon.com](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/using-backups.html) | 2026-11-19 | documented |
| 12 | Restore testing inferred metadata (AWS Backup Developer Guide) | AWS | No date shown | [docs.aws.amazon.com](https://docs.aws.amazon.com/aws-backup/latest/devguide/restore-testing-inferred-metadata.html) | 2026-11-19 | documented |
| 13 | Backup-copy measurement (Hub note `backup-copies-across-regions-and-accounts.md`) | Hub (FSx-for-ONTAP-Adoption-Playbook) | Measured 2026-08-28 to 29 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/domains/data-protection/notes/backup-copies-across-regions-and-accounts.md) | 2026-11-18 | Measurement record (one run) |
| 14 | `shared-backup-vault-lab` verification record V1 to V7 | S3 Access Points serverless patterns | Measured 2026-10-12 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns) | 2026-11-18 | Measurement record (one run each) |
| 15 | FlexClone verification results (`verification-results.en.md`) | S3 Access Points serverless patterns | Measured 2026-08-15 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns) | 2026-11-18 | Measurement record (one run) |
| 16 | `atx-containerization-fsxn-storage-verification.md` | Container Datastore | Measured 2026-11-10 | [github.com](<https://github.com/Yoshiki0705/FSx-for-ONTAP-Container-Datastore-Patterns/blob/main/docs/en/atx-containerization-fsxn-storage-verification.md>) | 2026-11-18 | Measurement record (one run each) |
| 17 | `verification-results-cloudwatch-monitoring.md` | Observability | Measured 2026-10-08 | [github.com](<https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/verification-results-cloudwatch-monitoring.md#terraform-custom-metrics-module-run-on-2026-10-08>) | 2026-11-18 | Measurement record (one run) |
| 18 | `aws-verification-report.md` (`automation/fsxn-ops`) | RAG | Measured 2026-05-01 | [github.com](<https://github.com/Yoshiki0705/FSx-for-ONTAP-Agentic-Access-Aware-RAG/blob/main/automation/fsxn-ops/docs/aws-verification-report.md>) | 2026-11-18 | Measurement record (one run each) |
| 19 | `integrations/snapmirror-flexcache-multicloud/docs/en/research.md` | lakehouse | Measured 2026-07 | [github.com](<https://github.com/Yoshiki0705/FSx-for-ONTAP-Lakehouse-Integrations/blob/main/integrations/snapmirror-flexcache-multicloud/docs/en/research.md>) | 2026-11-18 | Measurement record |
| 20 | Aggregate JSON files (`benchmarks/recovery/results/`) and the measurement scripts' README | This repository | Measurement dates in the text | [README](../../benchmarks/recovery/README.md) | Measurement dates in the text | Measurement record |
| 21 | Block-storage note (`paths-are-the-failover-mechanism.md`) | Hub (FSx-for-ONTAP-Adoption-Playbook) | Measured 2026-09-05 | [github.com](<https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/en/domains/block-storage/notes/paths-are-the-failover-mechanism.md>) | 2026-11-18 | Measurement record (one run) |

Numbers 8 and 12 are the same sources as in the [guide's references](recovery-objectives-guide.md#references). For numbers 13 to 19 and 21, only the title and date of each record are cited; check the content of each record in its repository.
