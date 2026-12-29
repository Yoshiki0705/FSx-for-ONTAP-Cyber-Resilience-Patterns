# Recovery time and recovery point objectives are values the service owner sets from measurements in its own environment

> **Summary**: This repository has three pillars (first: supply chain; second: recovery objectives; third: forensics; see the [overall policy](cyber-resilience-programme.md#the-three-pillars)). This guide covers adopting the second pillar, RTO/RPO and SLA/SLO/SLI. It defines the start and end of an RTO, describes each recovery layer and how to choose among them, gives the steps for setting SLIs and SLOs, explains how to handle infrequent events and restore drills, and specifies the format of the recovery point record handed to the third pillar. Every numeric example is only an example; none is a commitment to end users. Measured values go to the [measurement results](recovery-measurement-results.md). This guide quotes only finished measurements, with their environment and count, and says so where a measurement is not finished.

## Definitions: the service owner's values and the vendor SLA kept apart

RTO (recovery time objective), RPO (recovery point objective), SLA, SLO and SLI are values that the service owner, the party that provides a service to end users, sets for those end users. They are separate from the vendor SLA that AWS or NetApp publishes for its own services. A vendor SLA is one input to the service owner's SLO and does not replace it. This guide writes no vendor SLA figure. When you use one, quote it from the vendor's published SLA page and add the reference date. A format example is "FSx for ONTAP SLA (URL, reference date YYYY-MM-DD)"; no figure is written here.

This project does not decide the values. It provides the definitions needed to decide them, the measured values to use as input, the steps for setting them, and reference configurations. The values and examples in this guide are references for the service owner to replace with its own, and none is a commitment to end users. This guide is governance guidance, not a legal, contractual or regulatory judgment. Whether to commit to an SLA with your end users is the service owner's own decision.

The table below separates who decides what and who provides what.

| Category | Content | Source |
|---|---|---|
| Values the service owner decides | RTO, RPO, the target values and measurement window of each SLO, and what to do when the error budget is used up | The service owner's judgment |
| Terms this project defines | The RTO time points and intervals, how to measure each SLI, and the format of the recovery point record | The sections of this guide from "Definition of the RTO time points and intervals" onward |
| Measured values this project provides | Restore and rebuild durations on one verification file system in the Tokyo Region | [Measurement results](recovery-measurement-results.md) |
| Steps and scripts this project provides | How to measure the intervals in your own environment, dry-run, and safety guards | [README of the measurement scripts](../../benchmarks/recovery/README.md) |

This pillar maps to REL13-BP01, REL13-BP02 and OPS09-BP01 of the AWS Well-Architected Framework [2], [3], [4]. The mapping table is in the framework mapping under [Mapping to best practice IDs](cyber-resilience-framework-mapping.md#best-practice-ids) and is not copied here. In the Resilience lifecycle framework of AWS Prescriptive Guidance [1], this pillar corresponds to Set objectives and Evaluate and test. The mapping to PDCA is in the programme document under [Resilience lifecycle stages](cyber-resilience-programme.md#resilience-lifecycle-stages) and is not copied here.

## Definition of the RTO time points and intervals

An RTO is not a value until its start and end are fixed. The table below divides a recovery into eight time points.

| Time point | Definition | Source | Treatment in this project |
|---|---|---|---|
| T0 | Impact begins (the first effect of the compromise or failure) | Operational records (estimate) | Not measured |
| T1 | Detection | Time the alarm fired | Existing records quoted (see the paragraph that begins "For S_detect and S_declare" below) |
| T2 | Recovery declared (the moment the service owner declares that recovery starts) | `declared_at` of the restore record | Start of the reference RTO |
| T3 | Recovery point decided | `decided_at` of the decision record | A field of the record |
| T4 | Restore operation starts | Start time of the operation (ONTAP job, `StartRestoreJob`, stack creation) | Measured |
| T5 | Data available (the time the quick check matched the manifest) | Client clock. `restore.data_available_at` of the restore record | Measured |
| T6 | Acceptance check complete (the application responds as expected and the service owner's check is done) | Application response, operational records. `restore.accepted_at` of the restore record | Measured up to the application response. The service owner's acceptance is not measured |
| T7 | Cutover complete (users start using the recovered environment) | Operational records | Not measured |

The span between two adjacent time points is an interval. An interval is computed only from two times taken on the same clock. An interval that crosses two clocks carries the offset between the clocks as its error.

| Interval | Formula | Treatment in this project |
|---|---|---|
| S_detect | T1 − T0 | Not measured |
| S_declare | T2 − T1 | Existing records quoted (see the paragraph that begins "For S_detect and S_declare" below) |
| S_decide | T3 − T2 (`decided_at` − `declared_at`) | Computed from the two recovery point records the service owner's operations produce |
| S_prepare | T4 − T3 | Not measured; the service owner's operational records supply it |
| S_restore | T5 − T4 | Measured (Snapshot restore, FSx backup restore, AWS Backup restore testing, SnapMirror) |
| S_rebuild | In a clean rebuild, from recreating the compute and reattaching the same volume until the data can be read | Measured (per-interval values are in [M4: Clean rebuild](recovery-measurement-results.md#m4-clean-rebuild) of the measurement results) |
| S_accept | T6 − T5 | Within the rebuild measurement, up to the application response |
| S_cutover | T7 − T6 | Not measured |

T5 is the time at which the size of every file and the SHA-256 of the first and last 4 MiB matched the manifest. The match of the SHA-256 of every file in full is a separate time, `full_check_done_at`, and is used as the condition for a measurement record to count as successful.

Wherever an RTO value is written, name its start and end in parentheses, for example "RTO (T2→T6)". An RTO with no start or end, such as "RTO 4 hours", is not used in this guide or in its examples. "RTO (T2→T6)" is neither the length of the outage that end users experience (T0 to T7) nor the vendor's indicative duration of an operation (the range from T4 to T5). It is a different quantity.

| RTO definition | Start and end | When to use |
|---|---|---|
| Reference definition | RTO (T2→T6). Includes S_decide | You want the time to decide the recovery point inside the objective |
| Definition without S_decide | RTO (T3→T6) | The decision on the recovery point is managed under a separate objective (an investigation objective) |

The reference definition runs from the recovery declaration (T2) to the completion of the acceptance check (T6), and shows S_decide in a separate row of the table. The service owner replaces this definition with its own start and end. Whether S_decide belongs in the RTO is the service owner's decision. The value that includes it (T2 to T6) and the value that excludes it (T3 to T6) can both be computed from the two recovery point records (section "Hand-over format to the third pillar"). This definition is the answer to the question the programme document left to the second pillar, whether the time to decide the recovery point counts in the RTO ([Order of work](cyber-resilience-programme.md#order-of-work)).

For S_detect and S_declare, use the existing measurements of detection to notification and do not re-measure them in this project. They are the Cyber [alert path verification](alert-path-verification.md) (2026-11-13, ap-northeast-1, one run each) and the Observability E2E measurement (about 30 seconds to an EMS notification).

The AWS reference approach runs the investigation, the validation of candidates and the infrastructure rebuild in parallel, and restores data only after validation has passed [6]. An RTO (T2→T6) built by adding the intervals in series can therefore be longer than the actual value when work that can run in parallel does run in parallel. The examples in this guide add the intervals in series.

### Differences in reading during a restore by generation

When you restore from an FSx backup on a first-generation file system, reads of the volume start after all metadata and data are loaded. On second- and third-generation file systems the volume can be read during the restore once it reports `CREATED` (documented, [8]). T5 is the time the quick check matched, regardless of generation. The time of `CREATED` and T5 do not always coincide, so a measurement records them separately. In this project's measurement (first generation SINGLE_AZ_1, 1 GiB of large files, ONTAP 9.19.1P4, 2026-11-29, 4 runs), in all 4 runs the first NFS read succeeded before the 5-second poll saw `CREATED`, and the full-file check right after it matched ([M2 of the recovery measurement results](recovery-measurement-results.md#m2-creating-and-restoring-fsx-for-ontap-backups)). I did not check whether this observation agrees with the AWS documentation cited above [8].

## Features of each recovery layer and where the measurements are

The prerequisites, constraints, treatment of cost, failure domain, and RPO and RTO guidelines of each layer are in the documents below. This guide does not copy their columns and links to them. In the lists below, Hub is the FSx for ONTAP Adoption Playbook repository, Cyber is this repository, and Observability is the FSx for ONTAP Observability Integrations repository. The first list covers the layers and the second covers the surrounding measurements. Each record has its own environment, date and run count; this guide does not copy their values.

- Hub: [comparison of data protection methods](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/reference/comparison/data-protection-methods.md) (Japanese only)
- Hub: [Can Snapshots alone recover?](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/domains/data-protection/notes/snapshots-are-not-a-recovery-plan.md) (Japanese only)
- Hub: [Can backup copies alone recover?](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/domains/data-protection/notes/backup-copies-across-regions-and-accounts.md) (Japanese only)
- Cyber: [guide to the logically air-gapped vault](../data-protection/aws-backup-logically-air-gapped-vault.md)

- Observability: [capability map](<https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/cyber-resilience-capability-map.md>) (the restore testing row says an end-to-end restore rehearsal needs assembly) and the [verified recovery point guide](<https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/verified-recovery-point-guide.md>) (screening a recovery point with FlexClone, ONTAP 9.17.1P7D1, ap-northeast-1, July 2026)
- Hub: [Paths are the failover mechanism](<https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/en/domains/block-storage/notes/paths-are-the-failover-mechanism.md>) is the only Multi-AZ failover measurement I found. Conditions: 2026-09-05, ap-northeast-1, second generation, one HA pair, ONTAP 9.18.1P5, one run. A throughput capacity change from 384 to 768 MBps triggered it. The ANA state flipped about 66 seconds after the request, and NVMe/TCP I/O stopped for 423.8 seconds on the default kernel. This project does not measure Multi-AZ failover, because its verification file system is first generation SINGLE_AZ_1.
- Hub: [limits](<https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/reference/limits/README.md>) (Japanese only) records the SVM upper limit of 6 at 128 MBps of throughput capacity (measured 2026-08-18, ap-northeast-1)
- Observability: the [SLO definition format](<https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/pipeline-slo.md>) that the SLO table below reuses

The table below has three columns per layer: the measured S_restore, which part of the RTO the layer falls in, and the `layer` value of the recovery point record. The last row places configurations that do not depend on ONTAP features in the same columns. No layer is ranked.

| Layer | Measured S_restore and existing records | Which part of the RTO | `layer` value |
|---|---|---|---|
| ONTAP Snapshot (`volume snapshot restore`, `restore-file`, FlexClone) | Volume Snapshot restore was measured four times each at 1 GiB, 10 GiB and 50 GiB of large files and at 10 GiB of small files (81920 files), and the SHA-256 of every file matched (Tokyo Region, first generation SINGLE_AZ_1). On ONTAP 9.18.1P6 (2026-11-18 to 11-19) the medians were 7.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:median --> s at 50 GiB of large files and 168.5<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:median --> s at 10 GiB of small files. The same measurement was repeated once on ONTAP 9.19.1P4 (2026-12-04), and the median at 10 GiB of small files was 165.5<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2:median --> s. FlexClone creation is also measured. The full tables are in [M1: ONTAP Snapshot restore and FlexClone creation](recovery-measurement-results.md#m1-ontap-snapshot-restore-and-flexclone-creation) of the measurement results. ONTAP went from 9.18.1P6 to 9.19.1P4 automatically between the two runs; the version is not user-selectable [E-058], so when you measure in your own environment, read the version before and after the measurement. | S_restore. Verifying a recovery point (screening with FlexClone) is an input to S_decide | `ontap-snapshot` |
| SnapMirror destination | The E2E of create, transfer, break, resync and cleanup within one cluster succeeded on 11 items (`automation/fsxn-ops` of Agentic-Access-Aware-RAG, 2026-05-01, ONTAP 9.17.1P4D3, one run per item). Cross-Region setup and break are recorded in FSx-for-ONTAP-Lakehouse-Integrations (2026-07). In this project's measurement (ONTAP 9.19.1P4, 2026-11-23 to 11-25, 1 GiB of large files), the median break between two SVMs in one cluster was 8.9<!-- p5:m5-two-svm-1gib-large-file-rest-patch@break_seconds:median --> s (three runs). On a 5-minute schedule over 24 hours, the maximum lag was 293.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch@lag_max_seconds:max --> s for a same-SVM relationship and 294.0<!-- p5:m5-lag-24h-cross-fs-1gib-large-file-rest-patch@lag_max_seconds:max --> s for a relationship to another file system in the same Region, one window each. The same-SVM window has no values for about 3.9 of its 24 hours, so 293.0 s is the maximum of the time that was collected and should be read as a lower bound (M5 of the measurement results). Initialization and update to another file system succeeded in all 8 first-run runs; the destination file system's own throughput and load were not controlled, so those values are given as hypotheses in the measurement results only. The second run (2026-12-04 to 12-06) is in the same section. Details are in [M5: SnapMirror initialization, update and lag](recovery-measurement-results.md#m5-snapmirror-initialization-update-and-lag) of the measurement results. | S_restore (break and switch back). The RPO is set by the lag | `snapmirror-destination` |
| FSx backup | The Hub record is a restore of a 1 GiB volume (about 9.4 MiB of data) in 13 minutes 21 seconds, one measurement (2026-08-28, first generation SINGLE_AZ_1). The Hub note itself says this duration is dominated by a fixed part and is not a basis for an RTO. AWS gives general restore rates of 250 MBps for several concurrent restores of mostly large files and 100 MBps for mostly small files [8]. In this project's measurement (ONTAP 9.19.1P4, 2026-11-20 to 11-21, four runs each), the median restore took 352.75<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:median --> s at 1 GiB of large files, 551.7<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:median --> s at 50 GiB of large files and 1022.9<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:median --> s at 10 GiB of small files. The error of the interval is about 12 s. In a separate measurement (1 GiB of large files, 2026-11-29, four runs), the median from the restore request to the first successful NFS read was 316.1<!-- p5:m2-readable-1gib-large-file:median --> s, and in all four runs the first read succeeded before the poll saw the FSx API return `CREATED`. The full tables are in [M2: Creating and restoring FSx for ONTAP backups](recovery-measurement-results.md#m2-creating-and-restoring-fsx-for-ontap-backups) of the measurement results. The `s_restore_seconds` values such as 352.75 s are the sum of the time from the restore call until the FSx API returns `CREATED` and the time from the client mount to T5, whereas 316.1 s is the time from the restore request to the first successful NFS read. The end points differ, so do not mix the two values as inputs to one RTO. The AWS user guide describes backup and restore as background processes that use only the unused throughput capacity of the file system and take from a few minutes to a few hours [8]. This measurement is for a 128 MBps file system with no other workload, and a restore can take longer on a busy file system. How much longer was not measured. The restore rates AWS gives (250 MBps, 100 MBps) are for several concurrent restores, not for a single restore. | S_restore. A restore is a background process that uses the unused part of the throughput capacity [8] | `fsx-backup` |
| AWS Backup vault (including restore testing) | Restore testing covers FSx for ONTAP (documented, Cyber guide). AWS Backup infers only part of the FSx metadata, and the target SVM is given as `storageVirtualMachineId` in `RestoreMetadataOverrides` (documented, [12]). In this project's measurement that actually ran a restore testing plan (ONTAP 9.19.1P4, 2026-11-21 to 12-02, large files), the median restore job took 496.1<!-- p5:m3-restore-testing-1gib-large-file-aws-backup:median --> s at 1 GiB and 977.25<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:median --> s at 50 GiB (50 GiB: four runs, with every file of the restored data compared; 1 GiB: four runs, but the restored data was not compared, so a hypothesis). The median wait from the scheduled time until the job was created was 808.9<!-- p5:m3-restore-testing-1gib-large-file-aws-backup@start_wait_seconds:median --> s at 1 GiB and 1984.65<!-- p5:m3-restore-testing-50gib-large-file-aws-backup@start_wait_seconds:median --> s at 50 GiB. The full tables are in [M3: AWS Backup backup creation and restore testing](recovery-measurement-results.md#m3-aws-backup-backup-creation-and-restore-testing) of the measurement results. | S_restore. The wait for the start window is not included | `aws-backup-vault` |
| AWS Backup logically air-gapped vault | A recovery point in a shared vault was restored into an existing file system in another account, 1 GiB in 1,362 seconds (lab of the S3 Access Points serverless patterns, 2026-10-12, one measurement; the source record states that it does not record this restore for the current portal). It goes through sharing across accounts, so it is not used for comparison with other layers. This project also restored from a logically air-gapped vault to the verification file system (ONTAP 9.19.1P4, 2026-11-28 to 11-29 UTC, four runs each, all succeeded). The median restore job took 1279.65<!-- p5:gate-lag-restore-s01:median --> s at 1 GiB and 1881.85<!-- p5:gate-lag-restore-s50:median --> s at 50 GiB of large files. A hypothesis, because the full-file comparison ran in 1 of the 4 runs only. The tables are in [the logically air-gapped vault path](recovery-measurement-results.md#the-logically-air-gapped-vault-path-backup-copy-restore) of the measurement results. | S_restore (including sharing and restoring in another account) | `aws-backup-lag-vault` |
| Configurations that do not depend on ONTAP features (EBS snapshots with AWS Backup, database replication, S3 versioning) | Not measured by this project | Depends on the configuration | `other` |

The cases each layer suits and its constraints are written below at the same level of detail. The comparisons are in the links above.

- ONTAP Snapshot: suits restoring quickly from an accidental deletion or corruption inside the same volume. The constraints are that the failure domain is the same as the volume, that the number of Snapshots has an upper limit (Hub note), and that `volume snapshot restore` replaces the current writable copy. While a locked Snapshot (Tamperproof Snapshot) remains, ONTAP cannot be reverted to an earlier version [E-057]
- SnapMirror: suits keeping a recovery point on another file system. Two constraints apply. The transfer is asynchronous, so the transfer interval and the lag set the RPO. For a separate file system as the destination, initialization and update were measured four times each at 1 GiB and 10 GiB, and all 8 first-run runs succeeded; the destination's own throughput and load were not controlled, so the measurement results give those values as hypotheses only. The 24-hour lag was measured in one window on a separate file system ([M5](recovery-measurement-results.md#m5-snapmirror-initialization-update-and-lag) of the measurement results). FSx for ONTAP supports only volume-level SnapMirror, and does not support synchronous SnapMirror (including StrictSync) or SVM DR [E-059]. This project did not measure synchronous SnapMirror. In a design, do not rely on synchronous SnapMirror or `snapmirror failover start`, and use asynchronous transfer in the procedure
- FSx backup: suits long retention and copying to another Region per volume. The constraints are that on first generation the read starts after the restore completes [8], that the restored volume has the same style as the original [8], and that creating a Snapshot, cloning, SnapMirror and backup on a volume being restored are done after the restore completes [8]
- AWS Backup vault: suits putting backup planning, retention and audit in AWS Backup. The constraints are that an FSx for ONTAP backup is not under full AWS Backup management and that its restore procedure differs from the FSx one. Restore testing does not cover temporary recovery points [E-017]
- Logically air-gapped vault: suits protecting backups from deletion and restoring from another account. The constraint is that when the file system is encrypted with an AWS managed key, its backups cannot be copied to the vault [E-009]. A recovery point in the vault becomes usable only after the backup and the copy have finished, so the vault-side RPO is not shorter than the backup interval plus the durations of the backup job and the copy job. Those two durations were measured on a separate gate file system, not the one used for the restore ([the logically air-gapped vault path](recovery-measurement-results.md#the-logically-air-gapped-vault-path-backup-copy-restore) of the measurement results)
- Configurations that do not depend on ONTAP features: suit workloads that do not use, or cannot use, ONTAP features. The constraint is that the way to keep a recovery point differs per configuration, so this project's measurements and steps do not apply

The table below shows, per layer, what can be lost at the same time. When you choose a layer, compare it with how far the compromise you defend against can reach.

| Layer | What can be lost at the same time | Source |
|---|---|---|
| ONTAP Snapshot | The same volume. A locked Snapshot is not deleted until its expiry | The layer features above, [Tamperproof Snapshot](../ontap-native/tamperproof-snapshot.md) |
| SnapMirror destination | Even when the destination is another file system, it can be inside the same AWS account and the same ONTAP management boundary | Introduction of Option D in the [ransomware recovery runbook](../runbooks/ransomware-recovery.md) |
| FSx backup | The same AWS account. Copying to another account or Region is a separate setting | [8] |
| Logically air-gapped vault | The vault can be shared with an account other than its owner | [8] |
| Loss of a whole Region | Not measured for any layer | [Not measured](recovery-measurement-results.md#what-was-not-measured) in the measurement results |

The REST form for restoring a Snapshot is `restore_to.*` on `PATCH /api/storage/volumes/{uuid}` in the NetApp REST reference. The form `POST .../snapshots/{uuid}/restore` that the Observability ToolJet workflow uses is not in the `show-rest` list of ONTAP 9.18.1P6, so this project's steps do not use it.

## How to choose a layer

Answering the questions in order narrows the candidate layers. This is not a ranking. It is a flow for matching each layer's suitable cases and constraints to your own conditions.

| Question | Layer the answer points to | Note |
|---|---|---|
| How much data loss (RPO) is acceptable, in minutes? | Scheduled transfer (SnapMirror) or frequent Snapshots for minutes. Backups for hours to days | The RPO of SnapMirror is set by the lag. Over 24 hours on a 5-minute schedule, the maximum lag was 293.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch@lag_max_seconds:max --> s in one same-SVM window (ONTAP 9.19.1P4, 2026-11-23 to 11-25, one measurement). About 3.9 hours of that 24-hour window have no values, so 293.0 s is a lower bound, and whether the lag exceeded 300 s in the missing time is unknown (M5 of the measurement results). The distribution is in the [M5 section](recovery-measurement-results.md#m5-snapmirror-initialization-update-and-lag) |
| How far must the failure you defend against reach? | Volume Snapshots for operator error. SnapMirror or backups for a file system failure. A logically air-gapped vault for account compromise | If you assume a compromise, choose on the assumption that the recovery inputs are not to be used until checked (section "Distinguishing cyber recovery from DR") |
| Is the restore granularity a file or a volume? | `restore-file` or a copy from `.snapshot` for a file. A Snapshot restore or a backup for a volume | `restore-file` cannot take a directory (documented) |
| How much data is there? | The larger it is, the longer a backup restore is expected to take. A Snapshot restore is an operation inside the volume, and in the measurements it stayed in seconds against data size | Do not extrapolate in proportion to data size. For sizes you did not measure, keep the figure in a separate row labelled "not measured" and measure it before you rely on it |
| Can you depend on ONTAP features? | If yes, Snapshot, FlexClone and SnapMirror. If not, EBS snapshots with AWS Backup, database replication, or S3 versioning | For other configurations this project's measurements do not apply. Measure again in your environment |
| Do you need to prevent a recovery point from being altered? | A locked Snapshot or a logically air-gapped vault | A lock comes with operations that cannot be undone and with periods that cannot be released. Estimate the cost and the period in advance |

> **Cost note**: Cost per layer is given as an amount only where the unit price and its assumptions can be written. This guide gives no amounts. Unit prices change by Region and over time, so check the Pricing API on the day. What to estimate (no amounts given): for Snapshots, the volume's SSD capacity; for SnapMirror, the destination file system (SSD capacity and throughput capacity) and the transfer; for FSx backups, the backup storage; for AWS Backup, the storage and the temporary volumes that restore testing creates; for a logically air-gapped vault, the storage in the vault and the copies. Quote prices with the Region and the date.

## Parameters to decide

The table below lists the values your organization decides before you bring this to production. "Value in this repository" is the value in this repository's documents, not your organization's value. A row with no value means this repository holds none. Measured values are shown as links to the measurement results sections rather than copied.

| Parameter | Value in this repository | How to decide | Where to set it | Check before production |
|---|---|---|---|---|
| Start and end of the RTO | The reference definition is RTO (T2→T6), with S_decide shown alongside (this guide, "Definition of the RTO time points and intervals") | The service owner decides whether the time to choose the recovery point is part of the objective | The SLO table | Both T2→T6 and T3→T6 can be calculated from the decision record and the restore record |
| RTO target | No value. The examples 2,715 s and 915 s are arbitrary assumptions ("Example numbers built by arithmetic") | Decide first from business impact: set the upper bound of the RTO to t = (loss the service owner accepts) ÷ (loss per hour of outage). If a contract or regulation sets a deadline for an outage, use the shorter of t and the deadline. Then check that the sum of the intervals from T2 to T6 can fit inside it. This guide does not cover business impact analysis | The SLO table | Measure S_restore at least three times in your environment. The check passes when the longest of the runs is no longer than the target |
| RPO target | No value. Freshness within 60 minutes for 99% is an example | Decide from the data loss you accept. The RPO cannot be smaller than the largest interval between recovery points plus the time a transfer or creation takes | The SLO table | The age of the latest recovery point can be read ([M6](recovery-measurement-results.md#m6-reading-the-age-of-recovery-points) of the measurement results), and a failed retrieval is told apart from worse freshness |
| Recovery layers | No value. Measurements per layer are in the table "Features of each recovery layer and where the measurements are" | Choose from the range you want to protect (operator error, file system failure, account compromise) ("How to choose a layer") | The decision flow of the [ransomware recovery runbook](../runbooks/ransomware-recovery.md) | Run a restore once on real hardware for each chosen layer and compare every file. The FlexClone path from a locked snapshot was not measured |
| Snapshot creation interval | Example: Hourly, Daily and Weekly ("Snapshot policy example" in [Tamperproof Snapshot](../ontap-native/tamperproof-snapshot.md); no measured basis) | Set the creation interval to at most (RPO − the time one creation takes). If several layers carry the RPO, apply the same formula to each layer and use the shortest result | The ONTAP snapshot policy and its application to the volume | Read the creation time of the latest Snapshot and confirm that its age stays within the RPO between two schedule runs |
| Snapshot lock period | Example: 72 hours (Hourly), 30 days (Daily), 90 days (Weekly); no measured basis | Set the lock period longer than the sum of (the longest time from compromise to detection) and (the time to investigate). Read the longest time from your own incident records; with no records, use a provisional value and review it when records exist | The ONTAP snapshot policy and its application to the volume | On a throwaway volume, confirm the expiry and that the Snapshot cannot be deleted. While a lock remains, ONTAP cannot be reverted to an earlier version [E-057] |
| Snapshot count | Example: at least 72 (Hourly; 72 hours ÷ 1 hour), at least 30 (Daily; 30 days ÷ 1 day), at least 13 (Weekly; 90 days ÷ 7 days). The keep counts in the example of [Tamperproof Snapshot](../ontap-native/tamperproof-snapshot.md) (24, 14, 4) show that the lock period takes precedence over the count; they do not meet the lower bound of this formula (no measured basis) | The lock period, not the count, decides how many Snapshots remain: remaining count = lock period ÷ creation interval. Set the count at or above that number, because a locked Snapshot is not deleted even when the count is exceeded | The ONTAP snapshot policy | Check the used capacity and the distance to the snapshot-count limit after one full lock period |
| Use together with tiering | On FSx for ONTAP, Tamperproof Snapshot works on volumes that tier; the same-volume restriction is for on-premises ONTAP FabricPool [E-016]. On FSx for ONTAP, a volume with `AUTO` tiering accepted the lock flag and a locked snapshot, and its tiering policy could be changed between `NONE` and `AUTO` while the lock held (ONTAP 9.19.1P4, 2026-12-10 and 12-11, once each). Whether the blocks of a locked snapshot move to the capacity pool was not checked | Decide the tiering policy of volumes that use locks | The volume's tiering policy | On a throwaway volume, check that the lock flag and a locked snapshot are accepted with the tiering policy you will use |
| Restore procedure from locked snapshots | `volume snapshot restore` fails while newer unexpired snapshots exist [E-065]. The primary path is a FlexClone (Option B of the runbook). The path from clone creation through its second half was not measured | Decide together with the lock policy | Option B of the runbook | Measure the duration of copying back from the FlexClone, or of the switch-over |
| SnapMirror update interval and change per interval | The measurement condition is a 5-minute schedule ([M5](recovery-measurement-results.md#m5-snapmirror-initialization-update-and-lag) of the measurement results). The 24-hour lag is one window | Decide from the RPO. The maximum lag must not exceed the update interval. Measure your own change volume (MiB per interval) first | The ONTAP SnapMirror policy and schedule | Write as much data to the source volume as your own change volume and read the maximum lag over 24 hours. Match the load on the destination file system |
| FSx backup frequency and retention | No value | Frequency: the backup interval plus the time a creation takes must not exceed the RPO; measure the creation time in your environment (M2 and M3 of the measurement results). Retention: longer than the sum of (the longest time from compromise to detection) and (the time to investigate) | The FSx backup settings, or an AWS Backup plan | The creation time of the latest backup can be read with `describe-backups`, and its age stays within the RPO |
| AWS Backup plan (frequency, start window, retention, copy destination) | No value. Restore testing measured the wait from the scheduled time until the job was created (table "Features of each recovery layer and where the measurements are") | Frequency: the backup interval plus the time a creation takes must not exceed the RPO; measure the creation time in your environment (M2 and M3). Retention: longer than the sum of (the longest time from compromise to detection) and (the time to investigate). Whether the start window sets the wait before a job starts is not checked against the AWS Backup API reference | The AWS Backup plan (`AWS::Backup::BackupPlan` and so on) | Measure the wait between the scheduled time and the job creation, and add it to the RPO calculation |
| Vault type and retention period | A logically air-gapped vault is assumed ([guide to the logically air-gapped vault](../data-protection/aws-backup-logically-air-gapped-vault.md)) | Retention period > the time from compromise to detection (REL09-BP05). Check the point at which the lock can no longer be undone | The AWS Backup vault settings | A shared vault can be listed from the recovery account |
| Copy destination Region and account | Measured within one Region only. Sharing to another account was checked once in another repository | Decide from the range you want to protect (account compromise, loss of a Region) | The AWS Backup copy settings | This project did not measure cross-Region copy and restore. An Adoption Playbook [note](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/domains/data-protection/notes/backup-copies-across-regions-and-accounts.md) (Japanese) records one measurement of copying an FSx for ONTAP backup from Tokyo to Osaka and restoring it in Osaka (2026-08-28 to 29, ONTAP 9.17.1P7D1). Measure them in your environment |
| Encryption key type of the file system | With an AWS managed key, backups cannot be copied to the vault [E-009] | Choose a customer managed key when you create the file system | File system creation | Check the key type of existing file systems. Before a drill, confirm that the copy job succeeds |
| Delay of copying to the vault | The durations of the backup and the copy are in "the logically air-gapped vault path" of the measurement results (one separate gate file system) | Add them to the backup interval as the lower bound of the vault-side RPO | The RPO calculation | Measure the total of the backup and the copy with your capacity |
| Frequency and scope of restore drills | Example: four per quarter (SLO example; arbitrary assumption) | Decide whether one failure misses the objective or the window is lengthened ("Handling infrequent events") | The restore testing plan, the operations plan | Restore testing does not cover temporary recovery points [E-017]. Decide whether a comparison of every file is part of the success condition |
| Credential rotation after recovery | Phase 4 of the runbook has a table of what to rotate | List the credentials that were active in the incident window | The runbook | Rotate the credentials in a drill and include the time in the RTO |
| Recovery account and restore target | "Prepare in advance" in Option D of the runbook | Keep the restore target on standby when the time to create it (measured in a drill) plus S_restore exceeds the RTO; create it after an incident when the sum fits inside the RTO and the standby cost is not acceptable | The recovery account | Run a restore end to end once in the recovery account |
| Where the recovery point record is stored | The service owner decides ("Hand-over format to the third pillar") | Append-only storage, or copying the hash to a separate system | The record store | The record cannot be rewritten, and the RTO can be calculated from the two records |
| Forensic client | Phase 0 and Phase 3 of the runbook | Decide in advance which host reads the FlexClone after containment | The ONTAP export policy | After containment only that host can read the FlexClone |

## Steps for setting SLIs and SLOs

There are eight steps. The service owner decides the values; this project provides inputs and formats.

1. Classify the service and its data. Decide the priority classes for recovery. The input for each class is the table below, and its values are blank. Decide the RTO and RPO from the values in this table. This guide does not decide the values.

   | Data class | Acceptable length of outage | Acceptable data loss | Role that decides |
   |---|---|---|---|
   |  |  |  |  |

2. Choose the start and end of the RTO. The reference definition is RTO (T2→T6), with S_decide shown alongside.
3. Choose the recovery layers. Use the flow in the previous section and the Hub and Cyber comparisons.
4. Measure the intervals in your own environment. Follow the next subsection.
5. Decide the RTO and RPO values. Use the measured range as input; the size of the margin is the service owner's decision.
6. Build the SLI and SLO tables. Use the table of six SLIs below and the four-column format.
7. Plan restore drills and restore tests (section "Running restore drills and restore tests").
8. Review in the PDCA cycle (section "When to revisit the objectives in the PDCA cycle").

The SLO table reuses the Observability [SLO definition format](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/management-console/README.md) (four columns: SLI, SLO target, measurement, error budget over 30 days). The description that uses burn-rate windows is in the Observability [pipeline SLO](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/pipeline-slo.md). It is for high-frequency events and does not apply to restore tests.

The candidate SLIs are the six below.

| SLI | How to measure | Data source | Frequency | Minimum sample count | Known pitfalls |
|---|---|---|---|---|---|
| Recovery point freshness (i) | Time elapsed since the creation of the latest recovery point (one that exists) | Creation time of the ONTAP Snapshot, `describe-backups`, AWS Backup recovery points | 5 minutes to 1 hour | Continuous value, no sample-count constraint | The time basis can differ per source. Tell a failed fetch from a worsening freshness |
| Recovery point freshness (ii) | Time elapsed since the latest verified recovery point | The Observability ledger (the latest `started_at` with `verdict: clean`). Write "not obtained" when there is no ledger | At each verification | Same as above | Verification is a pre-filter and not a forensic finding. `clean` is not a sufficient condition for recovery |
| SnapMirror lag | Lag and state per relationship | `lag_time` of the ONTAP REST API (an ISO 8601 duration), the Observability `FSxONTAP/SnapMirror` metric | 5 minutes | Continuous value | One observation returned `healthy: true` for an `uninitialized` relationship (Observability, 2026-10-08, ONTAP 9.18.1P6). Do not use `healthy` alone as an SLI; use state and lag together. For the CloudWatch `AWS/FSx` namespace, one read of `list-metrics` to its last page (Tokyo Region, 2026-11-23 to 11-25) returned no name that represents SnapMirror lag ([M6](recovery-measurement-results.md#m6-reading-the-age-of-recovery-points)). This is one read, not a confirmation from AWS documentation |
| Recovery success rate | Share of restore tests that succeed. Successes ÷ (successes + failures) | `aws backup list-restore-jobs --by-restore-testing-plan-arn`. The states are PENDING, RUNNING, COMPLETED, ABORTED and FAILED; no value corresponds to `COMPLETED_WITH_ISSUES` [10] | Per test | State the number of tests N in the window and the tolerated failures floor(N × (1 − SLO)) | Temporary recovery points are outside restore testing [E-017]. The CloudWatch `NumberOfRestoreJobsCompleted` and `NumberOfRestoreJobsFailed` also count restores done in operations, so use them only for trends [11]. Decide whether to include data-consistency checks in success |
| Restore duration | S_restore | Creation and completion times of the restore job | Per test | Write p50 only with 5 or more samples and p95 only with 20 or more. Otherwise write the maximum and the count | Depends on data size and file shape. Do not include the wait for the start window |
| Backup job success rate | Successes ÷ (successes + failures + completed with issues) | Counts by state from `aws backup list-backup-jobs`. Success is `State=COMPLETED` with `MessageCategory=SUCCESS`, failure is `State=FAILED`, and completed with issues is the count of `State=COMPLETED` minus the success count [9] | Daily | Number of jobs in the window | `Completed with issues` is a state of the AWS Backup console only and cannot be tracked in CloudWatch [11]. With an AWS managed key it arises when copying to a logically air-gapped vault [E-009]. The API returns only the last 30 days [9]. For a window longer than 30 days, store and count the `Backup Job State Change` events of EventBridge. Whether the CloudWatch `NumberOfBackupJobsCompleted` includes jobs completed with issues is not stated in the documentation. In this project's measurement, the count of failure events taken from 179 AWS Backup events in the log matched the values of the metric filter and the `AWS/Backup` metrics (1 backup failure and 3 copy failures; [M6](recovery-measurement-results.md#m6-reading-the-age-of-recovery-points)). The real-environment behaviour of `BackupCompletedWithIssues` in the template and a cross-check of counts from `list-backup-jobs` were not measured |

Whether to count `EXPIRED`, `ABORTED` and `PARTIAL` in the denominator is the service owner's decision. When you use only the `AWS/Backup` metrics of CloudWatch, write "share of completed jobs" and do not write success rate. The Observability `FsxOntap/Backup` holds only the count of failures and has no denominator.

The AWS Resilience Hub list of supported resources does not name FSx for ONTAP, and a resource not on the list is described as not fully supported [E-051]. RTO and RPO are therefore evaluated in a separate measurement system: the scripts in this guide and AWS Backup restore testing. When you quote an AWS whitepaper or a Resilience Hub default, add its URL and say it is a general example and not a norm.

Define the error budget as the complement of the SLO for events that have 20 or more samples in the evaluation window (backup jobs, lag and so on). What to do when the budget is used up (for example, stopping new changes to work on reliability) is the service owner's decision.

### Measuring the intervals in your own environment

Measured values differ from the service owner's data size, file count, file size, throughput capacity and generation. The steps for measuring again in your environment are below.

1. Follow the working rules in the [README of the measurement scripts](../../benchmarks/recovery/README.md). Show the operations to execute in a dry-run first, and execute only the operations that were shown.
2. Create only resources that carry the name prefix and the tags. Run destructive operations only on resources whose identifiers match the list of resources to tear down.
3. Before measuring, check the free SSD capacity, the background load and the expected cost. Get the cost from the Pricing API.
4. Measure the same configuration in series at least three times and write the minimum, median and maximum. To compare two configurations, measure at least four runs each, alternately.
5. Export what teardown destroys first, and after teardown confirm twice that the resources are not found.

Measure the intervals other than S_restore, and the RPO, as follows.

- S_decide is the difference between `decided_at` of the decision record and `declared_at` of the restore record. Take it from the records of the restore drill.
- S_accept is the difference between `restore.accepted_at` and `restore.data_available_at` of the restore record. Put the check of the application's response into the drill steps and record the time of the check.
- For the RPO, first measure your own change volume (MiB and interval), write the same volume, and read the maximum lag over 24 hours (SnapMirror) or the maximum age of the latest recovery point. This repository's lag measurement has one condition only, a 5-minute schedule.

### Where freshness comes from and which clock it uses

The time basis of recovery point freshness can differ per source. Write the source in the SLI definition.

| Recovery layer | Source | Time basis |
|---|---|---|
| ONTAP Snapshot | `create_time` in ONTAP | ONTAP cluster time |
| SnapMirror | `lag_time` (an ISO 8601 duration) | Elapsed since the start of the transfer. It forms a sawtooth |
| FSx backup | Creation time in `describe-backups` | FSx service time |
| AWS Backup | Creation time of the recovery point | AWS Backup service time |

### Handling infrequent events

For an SLI whose events number fewer than 20 in the evaluation window, such as restore tests and drills, do not use p95 or an error budget. With four samples, p95 equals the maximum. When `N × (1 − SLO)` is below 1, one failure uses up the window's budget, and the action for a used-up budget fires every time. Write infrequent events in two ways.

1. Pass or fail per event. Write per run whether the value met the target (for example, S_restore at or below the target).
2. Count within the window. Write failures ÷ the number of tests N. When `N × (1 − SLO) < 1`, write "one failure misses the SLO", and let the service owner decide whether to lengthen the window (for example to a quarter) or to raise the test frequency.

Write p50 only with 5 or more samples and p95 only with 20 or more. With fewer, write the maximum and the count (do not call it p95).

## Example numbers built by arithmetic

> **About the examples**: Every number in this section is only an example; none is a commitment to end users, and none is a recommended value. A value built from a measurement by arithmetic carries its formula, and intervals that were not measured are written as arbitrary assumptions in separate cells.

The table below builds examples of RTO (T2→T6) and RTO (T3→T6) from a sum of intervals. The S_restore value is a measurement and the rest are arbitrary assumptions.

| Interval or RTO | Example value (seconds) | Source |
|---|---|---|
| S_decide | 1,800 | Arbitrary assumption |
| S_prepare | 300 | Arbitrary assumption |
| S_restore | 15 | Measured: Snapshot restore of 50 GiB of large files; maximum over four runs 15.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:max --> s (Tokyo Region, first generation SINGLE_AZ_1, ONTAP 9.18.1P6, 2026-11-18 to 11-19). The maximum of the second run on ONTAP 9.19.1P4 was 8.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch-r2:max --> s. ONTAP timestamps have 1-second resolution, and the error of the interval is about 2 seconds. Three of the four runs took 7.0 s and one took 15.0 s, so the maximum gives a larger value than the median would. |
| S_accept | 600 | Arbitrary assumption |
| RTO (T2→T6) | 2,715 | Formula: 1,800 + 300 + 15 + 600 |
| RTO (T3→T6) | 915 | Formula: 300 + 15 + 600 |

The S_restore in this table is the value for restoring an ONTAP Snapshot with `volume snapshot restore`. In a configuration that uses locked snapshots, this operation fails while newer unexpired snapshots exist [E-065], so the 15-second value does not describe that configuration. The primary path for that configuration is a FlexClone, and the path from clone creation through copying back or switching over was not measured.

The table below applies the same formula to each layer. S_decide, S_prepare and S_accept are the same arbitrary assumptions as above, and only S_restore is a measured value per layer. The statistic differs by layer (maximum for Snapshot, median for the others), so do not use the table to rank the layers.

| Item | ONTAP Snapshot restore | FSx backup restore | Logically air-gapped vault restore |
|---|---|---|---|
| S_restore (seconds, 50 GiB of large files) | 15.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:max --> (maximum) | 551.7<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:median --> (median) | 1881.85<!-- p5:gate-lag-restore-s50:median --> (median) |
| RTO (T2→T6) (seconds) | 2,715 | 3,251.7 | 4,581.85 |
| Formula | 1,800 + 300 + 15 + 600 | 1,800 + 300 + 551.7 + 600 | 1,800 + 300 + 1,881.85 + 600 |
| Note | A path that cannot be used under a lock policy | On first generation, reads start after the restore completes | This value is a restore into the verification file system in the same account. Restoring from a shared vault into another account is a separate measurement (1 GiB, 1,362 seconds, once) and is not included. Add the backup and copy durations on the RPO side |

The measured part is under 1% of the RTO in the Snapshot column and 17% to 41% in the other two. The rest is arbitrary assumptions; replace them with your own values.

The table below gives example SLOs. The four-column format is Observability's.

| SLI | SLO target (example) | How to measure | Error budget (30 days) |
|---|---|---|---|
| Recovery point freshness (i) | 99% of the time the age of the latest recovery point is 60 minutes or less (arbitrary assumption) | Computed every 5 minutes from the creation time of the Snapshot | 43,200 minutes × 1% = 432 minutes |
| Backup job success rate | 95% (arbitrary assumption) | One daily job over 30 days, 30 in all. Successes ÷ (successes + failures + completed with issues) | 30 jobs × 5% = 1.5 jobs. Up to 1 failure or issue |
| Recovery success rate | 0 failures in 4 restore tests per quarter (arbitrary assumption) | Restore jobs of the restore tests | 4 × (1 − SLO) is below 1, so no budget is used and one failure misses the target |
| Restore duration (S_restore) | 600 seconds or less per run (arbitrary assumption. The measured maximum of 15 seconds is for a Snapshot restore and is not a value for other layers. The FSx backup at 10 GiB of small files (median 1022.9<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:median --> s) and the logically air-gapped vault (medians 1279.65<!-- p5:gate-lag-restore-s01:median --> s and 1881.85<!-- p5:gate-lag-restore-s50:median --> s) exceed this target. Set the target per layer) | Creation and completion times of the restore job per test | Pass or fail per run. Fewer than 5 samples, so write the maximum and the count |

## Running restore drills and restore tests

The purpose of a restore drill is not to show that a backup exists. It is to confirm that the restored data is usable and falls within the RTO and RPO. REL09-BP04 of the AWS Well-Architected Framework asks you to query the restored data to confirm it is usable, not to assume a restore works because a backup exists, and to use a runbook or an automated procedure [5].

Confirm the following in each drill.

1. The restored data reads without corruption or loss. Write it as two stages: a quick check that hashes parts of the files, and a check of every file.
2. The acceptance conditions (for example the application response) are met. This is up to T6.
3. S_restore and the time from T2 to T6 fall within the service owner's objectives.
4. The data loss falls within the RPO.

An example of frequency and owner is the DR test plan of the Cyber [ransomware recovery runbook](../runbooks/ransomware-recovery.md). The service owner decides the frequency, the objective to meet and who decides when a drill fails. AWS Backup restore testing creates a plan, restores and validates automatically, and deletes the restored volume after the validation window. The specification of restore testing for FSx for ONTAP is in the Cyber [guide to the logically air-gapped vault](../data-protection/aws-backup-logically-air-gapped-vault.md), and this project's own measurement is in [M3: AWS Backup backup creation and restore testing](recovery-measurement-results.md#m3-aws-backup-backup-creation-and-restore-testing) of the measurement results. A practitioner resource on restore drills is [7].

## Distinguishing cyber recovery from DR

Cyber recovery is recovery to a known-good state when the recovery inputs themselves, such as backups, credentials and infrastructure, may have been compromised [6]. DR broadly means recovering from a failure. What this distinction looks at is not using the recovery inputs and the recovery environment until they have been checked. The AWS reference approach lists these points [6].

- The recovery environment does not share a trust boundary (accounts, keys and network paths) with the environment being recovered. Recovery work is not done in the production account that is suspected of compromise
- The recovery point is not the latest one but the newest one that predates the boundary of the event and passed validation. If validation fails, step back to the previous candidate
- Validation separates having restored (the data reads) from being safe to use. It combines a malware scan, workload-specific checks such as database consistency, and a log review
- Infrastructure is rebuilt from code, data is restored from backup, and credentials are issued anew and not restored
- Investigation, validation and the infrastructure rebuild run in parallel, and only validated data is restored
- Preparing for the loss of an entire Region is a separate concern from protection against deletion. Replication alone does not protect against corruption or destruction of data; a way to return to a point in time is needed [3]

The AWS reference approach [6] asks you to confirm that a recovery point is safe before restoring from it when the recovery inputs may be compromised. That check takes time, so I expect S_decide (the time to decide the recovery point) to be longer in cyber recovery. This project did not measure it. Keep the decision record on the recovery point in the format of the next section.

## Hand-over format to the third pillar

The third pillar (forensics) decides the recovery point, records the decision and hands it to the second pillar. The second pillar writes a restore record that refers to it. The direction follows the programme document. The second pillar, which starts first, defines the format, and the machine-readable schema is [`docs/agent/recovery-point-record.schema.json`](../agent/recovery-point-record.schema.json). The schema is the authority on the list of fields, and the table below summarizes them by who fills them. A service owner that has no third-pillar procedure and writes the decision by hand still writes it as a decision record.

| Group | Fields | Filled by | Content |
|---|---|---|---|
| Common | `schema_version`, `record_id`, `service`, `incident_ref`, `authored_by`, `clock_source`, `integrity` | Both | The same `service` and `incident_ref` tie the two records. `incident_ref` is an identifier the service owner assigns and holds no support case number |
| Times of the decision record (`authored_by: pillar3`) | `decision_started_at`, `decided_at` (T3), `decided_by_role` | Third pillar | The time the decision took. Write a role name and no personal name |
| Content of the decision record | `candidates`, `chosen`, `suspected_compromise_window`, `evidence_refs`, `preservation` | Third pillar | The candidates, the choice and its rationale, the data loss accepted, the suspected compromise period, references to evidence, and preservation for investigation |
| Declaration in the restore record (`authored_by: pillar2`) | `declared_at` (T2), `decision_ref` | Second pillar | The recovery declaration and the reference to the decision record |
| Content of the restore record | `restore.started_at` (T4), `restore.data_available_at` (T5), `restore.accepted_at` (T6), `restore.completed_at`, `restore.job_id`, `restore.cutover_at` (T7, optional) | Second pillar | The method and target of the restore and the times of the operation. `completed_at` is the end of the restore operation and differs from T5 |
| Candidate layer and verdict | `candidates[].layer`, `candidates[].integrity_checks[].result` | Third pillar | `layer` is the recovery layer and not an evidence tier. `result` is `clean`, `suspicious` or `error` (the verdict words of the Observability ledger). A FlexClone verdict is a pre-filter, and `clean` is not a sufficient condition for recovery |

The recovery point list of the file portal (S3 Access Points serverless patterns) shows creation time, state, resource type, size, encryption, vault name and the logically air-gapped vault indicator. These columns are one source of the fields in the recovery point record. The portal handles presenting recovery points and restoring with approval, and writing a recovery point record would be a future addition that is that repository's decision ([recovery point and restore design](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns/blob/main/solutions/amplify-portal/docs/data-protection-recovery-design.md)).

How to handle the records is as follows.

- A record, once written, is not rewritten. A correction is a new record whose `integrity.supersedes` names the record it replaces. One record can be replaced by only one record
- Write times in ISO 8601 in UTC and put the time source in `clock_source`. The values and steps for matching the times of ONTAP audit logs, EMS, CloudTrail and Snapshots are in [Matching timestamps across sources](forensics-evidence-guide.md#matching-timestamps-across-sources) of the third pillar, and the schema only provides the field that records the time source
- `integrity.record_sha256` is the SHA-256 of the record without `integrity`, serialised as JSON with keys sorted, no extra whitespace, and UTF-8. It shows the internal consistency of the record and not the authenticity of its writer. There is one chain per pair of `service` and `incident_ref`, and every record except the first sets `prev_record_sha256` to the hash of the record before it
- Where the records are stored (append-only storage, or copying the hash to a separate system) is the service owner's decision. Signing is not covered in the third pillar either (not examined)
- When `chosen.rationale_codes` includes `before-compromise-window`, `suspected_compromise_window` is required

### Calculations from the two records

Tying the two records with `decision_ref` lets you compute the two RTO values and S_decide.

1. S_decide = `decided_at` of the decision record − `declared_at` of the restore record. `decision_started_at` is used to split S_decide into the wait from the declaration to the start and the deliberation from the start to the decision, and is not used in the definition
2. RTO (T2→T6) = `restore.accepted_at` − `declared_at`
3. RTO (T3→T6) = `restore.accepted_at` − `decided_at`
4. S_restore = `restore.data_available_at` − `restore.started_at`. When the interval crosses clocks, write the error following the rule of the measurement record

### Record example

The example below has the same values as the arithmetic example in the previous section. Every value is arbitrary and refers to no real resource, account or person. The two complete records are `valid-decision.json` and `valid-restore.json` in `tests/fixtures/recovery/recovery_point_record/`.

```json
{
  "record_id": "rpr-20261201-decision",
  "service": "example-file-service",
  "incident_ref": "inc-example-0001",
  "authored_by": "pillar3",
  "decision_started_at": "2026-12-01T02:10:00Z",
  "decided_at": "2026-12-01T02:30:00Z",
  "chosen": {
    "recovery_point_id": "<snapshot-2100>",
    "rationale_codes": ["latest-clean", "before-compromise-window"],
    "accepted_data_loss_seconds": 18000
  }
}
```

```json
{
  "record_id": "rpr-20261201-restore",
  "service": "example-file-service",
  "incident_ref": "inc-example-0001",
  "authored_by": "pillar2",
  "declared_at": "2026-12-01T02:00:00Z",
  "decision_ref": "rpr-20261201-decision",
  "restore": {
    "started_at": "2026-12-01T02:35:00Z",
    "data_available_at": "2026-12-01T02:35:15Z",
    "accepted_at": "2026-12-01T02:45:15Z"
  }
}
```

In this example S_decide is 1,800 seconds (02:30:00 − 02:00:00), RTO (T2→T6) is 2,715 seconds and RTO (T3→T6) is 915 seconds. The two excerpts above omit some required fields and so do not pass schema validation. The complete records that pass are in the files named above.

## When to revisit the objectives in the PDCA cycle

The mapping between the four PDCA stages and the Resilience lifecycle is in the programme document under [The PDCA cycle](cyber-resilience-programme.md#the-pdca-cycle). The column of the second pillar is filled with links to this guide. The table below gives examples of triggers that start a review.

| Trigger | What to review | Reference to the steps |
|---|---|---|
| The ONTAP version changed, or the throughput capacity or SSD capacity changed | The measured S_restore and the SLO targets | Run "Measuring the intervals in your own environment" again |
| The data size or the file shape changed substantially | S_restore and the numbers in the RTO example | Same as above. Treat estimates for data sizes that were not measured as provisional |
| A restore drill missed the objective | The RTO and RPO values, the choice of layers, the runbook | Return to "How to choose a layer" |
| There was a period in which the SLO was not met | The target values, how to measure, how the error budget is handled | Steps 5 and 6 |
| The configuration of recovery layers changed (for example a vault was added) | The candidate layers, the `layer` values, the sources | Steps 3 and 4 |

The way of thinking about the metrics that review results is in OPS09-BP01 [4].

## References

Numbers correspond to `[n]` in the text. `[E-nnn]` is the number of a "cannot" claim registered in [evidence-ledger.json](../agent/evidence-ledger.json). For dates, the publication date is the one shown on the page and the reference date is the day the content of the URL was checked. Titles are the original titles given by the publisher.

| No. | Title | Publisher | Publication date or version | URL | Reference date | Evidence tier |
|---|---|---|---|---|---|---|
| 1 | Resilience lifecycle framework: A continuous approach to resilience improvement | AWS Prescriptive Guidance | 2023-10-06 (first edition) | [docs.aws.amazon.com](https://docs.aws.amazon.com/prescriptive-guidance/latest/resilience-lifecycle-framework/introduction.html) | 2026-11-12 | documented |
| 2 | REL13-BP01 Define recovery objectives for downtime and data loss | AWS Well-Architected Framework | Current framework page | [docs.aws.amazon.com](https://docs.aws.amazon.com/wellarchitected/latest/framework/rel13-bp01.html) | 2026-12-08 | documented |
| 3 | REL13-BP02 Use defined recovery strategies to meet the recovery objectives | AWS Well-Architected Framework | Current framework page | [docs.aws.amazon.com](https://docs.aws.amazon.com/wellarchitected/latest/framework/rel13-bp02.html) | 2026-12-08 | documented |
| 4 | OPS09-BP01 Measure operations goals and KPIs with metrics | AWS Well-Architected Framework | Versioned path 2025-02-25 (earlier version; the nearest item in the current framework is OPS02-BP01 Develop key performance indicators, which was not checked as a renumbering of the same item) | [docs.aws.amazon.com](https://docs.aws.amazon.com/wellarchitected/2025-02-25/framework/ops_operations_health_measure_ops_goals_kpis.html) | 2026-11-13 | documented |
| 5 | REL09-BP04 Perform periodic recovery of the data to verify backup integrity and processes | AWS Well-Architected Framework | Current framework page | [docs.aws.amazon.com](https://docs.aws.amazon.com/wellarchitected/latest/framework/rel09-bp04.html) | 2026-12-08 | documented |
| 6 | Cyber recovery on AWS: A reference approach for recovering from ransomware and destructive events | AWS Architecture Blog | Published 2026-05-20, updated 2026-10-22 | [aws.amazon.com](https://aws.amazon.com/blogs/architecture/cyber-resilience-on-aws-a-reference-approach-for-recovery-from-ransomware-and-destructive-events/) | 2026-11-19 | documented |
| 7 | Planning a NIST-aligned ransomware recovery strategy on AWS, Building isolated, immutable backups for ransomware recovery on AWS, Test backups and restore critical workloads after ransomware on AWS | AWS (AWS re:Post, a three-part series by AWS Support) | 2026-10-15 | [Part 1](https://repost.aws/articles/ARatcO81HOTyCDYQbX5h30pg/planning-a-nist-aligned-ransomware-recovery-strategy-on-aws), [Part 2](https://repost.aws/articles/AR9O5kMiZdRL2CBrdXqUI38g/building-isolated-immutable-backups-for-ransomware-recovery-on-aws), [Part 3](https://repost.aws/articles/ARU6N19cQrQi66Oj-RiasMPQ/test-backups-and-restore-critical-workloads-after-ransomware-on-aws) | 2026-11-12 | documented (the same as reference 27 of the programme document. This guide points to it as a general resource and quotes no individual statement) |
| 8 | Protecting your data with backups (Amazon FSx for NetApp ONTAP User Guide) | AWS | No date shown | [docs.aws.amazon.com](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/using-backups.html) | 2026-11-19 | documented |
| 9 | ListBackupJobs (AWS Backup API Reference) | AWS | No date shown | [docs.aws.amazon.com](https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_ListBackupJobs.html) | 2026-11-19 | documented (the last 30 days, and the existence of `ByMessageCategory`). The formula for the count completed with issues from combinations of states is this project's reading of the AWS Backup documentation, and has not been cross-checked in a real environment |
| 10 | ListRestoreJobs (AWS Backup API Reference) | AWS | No date shown | [docs.aws.amazon.com](https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_ListRestoreJobs.html) | 2026-11-19 | documented |
| 11 | Monitoring AWS Backup with Amazon CloudWatch (AWS Backup Developer Guide) | AWS | No date shown | [docs.aws.amazon.com](https://docs.aws.amazon.com/aws-backup/latest/devguide/cloudwatch.html) | 2026-11-19 | documented |
| 12 | Restore testing inferred metadata (AWS Backup Developer Guide) | AWS | No date shown | [docs.aws.amazon.com](https://docs.aws.amazon.com/aws-backup/latest/devguide/restore-testing-inferred-metadata.html) | 2026-11-19 | documented |

The source of [E-051] is the AWS Resilience Hub [list of supported resources](https://docs.aws.amazon.com/resilience-hub/latest/userguide/supported-resources.html) (2026-11-13, documented). This guide writes no vendor SLA figure.
