# On one test file system, the evidence left by S3 Access Points and NFS operations depended on the path and the operation, and the time differences between sources depended on the pair of sources (a sample run)

> **Summary**: This document reports, for five measurements of Amazon FSx for NetApp ONTAP (the S3 Access Points path, NFS file-access auditing, management-plane auditing and EMS, time correlation, and data-side evidence preservation), which source records which operation, how far apart their timestamps are, and how long preservation takes. It was measured on one verification file system in the Tokyo Region. Every value is a sample run in one specific environment, not a production estimate. The document gives no legal, compliance or regulatory judgement. Recovery-time measurements are in the [recovery measurement results](recovery-measurement-results.md).

## Conclusions (what was measured and what was not)

Five measurements were made. On one file system (first generation, SINGLE_AZ_1, 128 MBps throughput capacity, ONTAP 9.19.1P4), each configuration was run in series, four times each (exceptions are in the run counts of each table).

- FM1: how operations through S3 Access Points are recorded in CloudTrail data events and in the ONTAP file-access audit log
- FM2: whether NFSv3 and NFSv4.1 operations are recorded in the ONTAP file-access audit log, and whether the requester's UID and client IP appear
- FM3: which sources keep management-plane operations and AWS control-plane operations; management logins and EMS
- FM4: the time resolution of each source, and the time difference between two sources that record the same operation
- FM5: the duration of an end-to-end evidence-preservation flow, tamper detection, refusal to delete a Snapshot that has a clone, and pinning the hash of the chain-of-custody log outside the log

The main observations follow. Environments and counts are in the tables of the later sections.

- All 10 S3 Access Points operations tested were recorded in CloudTrail in both configurations (UNIX and NTFS), in all 4<!-- p6:fm1-ap-probe-put-unix-s3-access-point:n --> runs (8<!-- p6:fm1-ap-probe-delete-unix-s3-access-point:n --> for DeleteObject, which the plan includes twice). The ONTAP audit log recorded writes, reads, listings and deletes. For HeadObject, GetObject on a key that has no object, and GetObject refused by IAM, the ONTAP audit log had no record in any of the 4<!-- p6:fm1-ap-probe-head-unix-s3-access-point:n --> runs.
- The time from a CloudTrail eventTime to the creation of the log file in S3 ranged from 136.0<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:min --> seconds to 294.0<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point@cloudtrail_delivery_seconds:max --> seconds (minimum and maximum over 20 groups).
- With both NFSv3 and NFSv4.1, create, write, read, rename and delete were recorded in the ONTAP audit log, and the records carried the UID and client IP. `chmod`, `chown` and `stat` had no record in any of 4<!-- p6:fm2-nfs-audit-v3-chmod-nfs:n --> runs. A read refused for an unprivileged UID left a failure record in 4<!-- p6:fm2-nfs-audit-v41-denied-read-nfs:n --> of 4 runs with NFSv4.1 and no record, and no failure record, in 4<!-- p6:fm2-nfs-audit-v3-denied-read-nfs:n --> of 4 runs with NFSv3.
- On the management plane, REST changes (`PATCH`, Snapshot creation) and the CLI pass-through `show` were each recorded in the management audit log 4 times out of 4, and the REST `GET` had no record in all 4<!-- p6:fm3-mgmt-audit-read-get-rest:n --> runs. An AWS control-plane tag change was recorded in the CloudTrail management events in 4<!-- p6:fm3-fsx-api-change-tag-fsx-api:n --> of 4 runs. For a test management account, successful logins were in the management audit log in 0 of 8<!-- p6:fm3-login-probe-good-rest:n --> runs, and failed logins in 3<!-- p6:fm3-login-probe-bad-rest:n --> of 3 runs (after the lock threshold of 5 was read).
- The size of the time differences depended on the pair of sources. For NFS writes, the difference between the ONTAP audit-log time and the middle of the call interval was -0.0139<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-evening:min --> to 0.0013<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-morning:max --> seconds. The management audit and Snapshot creation times have 1-second resolution, and the same difference was -2.02<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-evening:min --> to -1.00<!-- p6:fm4-clock-pair-snapshot-snapshot-morning:max --> seconds. A CloudTrail eventTime for an FSx tag change differed from the middle of the call by -0.33<!-- p6:fm4-clock-pair-fsx-tag-cloudtrail-morning:min --> to 0.69<!-- p6:fm4-clock-pair-fsx-tag-cloudtrail-morning:max --> seconds in the morning run, with call times saved at 1-second resolution. These are single runs of 20 operations, not reproduced.
- The end-to-end preservation flow (Snapshot, clone, SHA-256 of every file, storing, verification) had a median of 83.28<!-- p6:fm5-evidence-flow-1gib-large-file:median --> seconds at 1 GiB, 139.59<!-- p6:fm5-evidence-flow-10gib-large-file:median --> seconds at 10 GiB and 767.31<!-- p6:fm5-evidence-flow-100gib-large-file:median --> seconds at 100 GiB. Changing one byte of a file, deleting or adding a file, and rewriting or deleting a middle line of the chain-of-custody log were each detected in one check.

What was not measured is listed with reasons in the section [What was not measured](#what-was-not-measured). It includes SMB auditing on an SVM joined to Active Directory, the I/O impact of enabling audit, other ONTAP versions, SnapLock and Snapshot locking, and CloudTrail Lake.

## Measurement environment

This section gives the conditions common to all measurements: the environment, the time and sign conventions, and how the basis column is worded.

### Common environment

The table below is the environment common to FM1 to FM5. Differences per measurement are written just before each table.

| Item | Value |
|---|---|
| Region | ap-northeast-1 (Tokyo) |
| File system | One verification file system of Amazon FSx for NetApp ONTAP (FSx for ONTAP from here on). First generation, SINGLE_AZ_1, 1 HA pair, 1024 GiB SSD capacity, 128 MBps throughput capacity |
| ONTAP version | 9.19.1P4 (all FM1 to FM5 records and the management-audit-log forwarding measurement). Prior records used 9.18.1P3D1 and 9.18.1P6, stated in each section |
| Client | c7gn.large (network baseline 6.25 Gbps). Issues the NFS operations and the S3 Access Points probe operations. The absolute clock correction (chrony) was at most 0.007 ms in the FM1 records |
| CloudTrail | One existing trail was read (records S3 Access Points data events, log file validation on). No trail was created for the measurement. Whether the trail's destination was separated from production administrators was not recorded |
| Audit configuration (FM1, FM2, FM5) | XML format, 10 GiB destination volume, rotation at 100 MB, no deletion by rotation count (`-rotate-limit 0`). `-audit-guarantee` was not changed |
| Background load | The maximum disk-throughput and network utilization before each run was below 4% in every measurement |
| Measurement dates (UTC) | FM1 2026-11-25, FM2 2026-11-26, FM3 2026-11-26 and 11-28 (login re-measurement), FM4 evening 2026-11-26 and morning 2026-11-28 and 11-29, FM5 2026-11-30, management-audit-log forwarding 2026-12-04, the FM3 comparison of Snapshot creation paths 2026-12-07. Reading the existing logs and validating the log files 2026-11-28 |

Evening is 17:00 to 18:00 Japan time, and morning is 06:00 to 07:00 Japan time. Other verifications also ran on the same file system, in other time slots. The background-load condition reduces their influence; it does not make it zero. ONTAP changed from 9.18.1P6 to 9.19.1P4 in the early hours of 2026-11-20 (Japan time), and every measurement in this document was made after that.

### Time and sign conventions

Times are written in UTC. The management audit log, EMS and Compliance Clock (the SnapLock clock) times returned by the ONTAP REST API carried `+09:00` (Japan time), and were converted to UTC before comparing. Every time-difference value is in seconds, as "source time minus the middle of the call interval (from sending to response)", and is signed. A negative value means the source time is earlier than the middle of the call. A CloudTrail eventTime has 1-second resolution, and the difference mixes the request duration with truncation to the second, so this value is not called a "clock offset". The log delivery delay is "the time the log file was created in S3 minus the eventTime", in seconds.

### How the basis column is worded

The "Basis" column uses the wording below. "No record" is written only when an operation that should be recorded (the control) succeeded in the same run.

| Wording | Meaning |
|---|---|
| Same in all n runs (confirmed under the stated conditions) | The same configuration was measured three or more times, the control held, and every run made the same observation. A confirmation within the stated environment and counts, not a general property |
| Measured n time(s) only; not reproduced | Fewer than three measurements |
| Hypothesis (reason) | Measured, but the results differed between runs, or part of the confirmation was not done. The reason is in parentheses |
| Not measured | Not measured. The reason is in "What was not measured" |

## Relation to prior records

This document does not re-measure conditions that prior records already showed, and adds only conditions they did not show. Prior records carry reference numbers. The ONTAP version of each prior record is stated.

| Measurement | Prior record (where, date, environment, count) | What the prior record showed | Condition added here |
|---|---|---|---|
| FM1 S3 Access Points | The Hub's authorization and audit measurement [5] (2026-08-26, ONTAP 9.18.1P3D1, UNIX-type and WINDOWS-type, once each) and the Observability verification record [7] | Operations through an access point are recorded in the ONTAP audit log, and the requester's identity is not in the record [E-018]. FPolicy does not receive operations through access points [E-015] | The content of the CloudTrail records, record presence in each of the two sources for 10 operations, delivery delay, re-confirmation on 9.19.1P4 |
| FM2 NFS audit | The Observability NFSv4.1 audit measurement [8] (2026-10-12, 16 records: Open, Close, Write, Unlink). The same record says that 3 refused reads by an unprivileged UID left no failure record | NFSv4.1 operations are recorded through an audit ACE. Files that existed before the ACE do not inherit it | NFSv3, UID and client IP, rename, `chmod`, `chown`, `stat`, 4 refused reads, time until the file is readable |
| FM3 Management plane and EMS | The Hub's lockout record [6] (`fsxadmin` role, ONTAP 9.18.1P3D1, 2026-09-02; locked after 5 failures). The observation that Multi-Admin Verification could not be enabled with `fsxadmin` [E-025] | The lock threshold, the range of `fsxadmin` permissions | Audit records of management operations, how reads are handled, CloudTrail for FSx API changes, logins, EMS, forwarding of the management audit log |
| FM4 Time | Time notation of the ONTAP audit log (Observability sample of 2026-08-30, XML is UTC with 9 fractional digits; Hub record of 2026-09-01, EVTX has 6 fractional digits) | The notation format | The resolution of each source and the distribution of differences between two sources for the same operation |
| FM5 Evidence preservation | This repository's runbooks ([ransomware recovery](../runbooks/ransomware-recovery.md), [data exfiltration response](../runbooks/data-exfiltration-response.md)). Steps only, with no duration and no check of detection | The preservation steps | Duration of the flow, tamper detection, refusal to delete a Snapshot that has a clone, pinning the hash outside the log |
| Conditions not re-measured | The Hub's SMB file-access audit and the access stop when the audit-log destination fills [6] (2026-09-01, ONTAP 9.18.1P3D1, twice), and SMB logon auditing | SMB records, behaviour when the destination is exhausted | Cited only |

## FM1 (S3 Access Points)

Operations through FSx for ONTAP S3 Access Points were read in both CloudTrail data events and the ONTAP file-access audit log. There are two configurations. `UNIX` is a UNIX-style volume, an NFSv4 audit ACE and a UNIX-type access point (on the existing verification SVM). `NTFS` is an NTFS-style volume, a SACL and a WINDOWS-type access point (on a workgroup SVM added for this measurement). On 2026-11-25 (UTC), each operation ran four times with a unique key. The unique key is a way to measure time differences, not a production correlation method. If a file with the same name is later read over another protocol, matching by file name links them wrongly.

### Re-reading the CloudTrail side

The CloudTrail side was matched again after the measurement. During the runs, matching used only the event name, the key prefix and the time. When probes of one round fell in the same second on the same key, a refused GET could take the event of an allowed GET. The log files saved in the trail's bucket were therefore fetched read-only and matched again by exact key, by the role that made the call, and, between allowed GETs, by HTTP status (200, 206, 404). Of the 99 records, 15 changed in the fields observed. The delivery delays are also the values from this re-reading. Whether the ONTAP audit log has a record, as stated in the table below, comes from the re-reading of the exported audit files described under FM2. The first 11 records of the NTFS configuration did not hold: the control operation was refused (CloudTrail recorded a 403 AccessDenied), so that round was run again and replaced. The cause was not examined. The counts in the tables leave out the replaced attempts.

### Record presence per operation

The table below shows the records of the two sources when each operation ran four times in each of the two configurations. Unit is events; the run count is the number of runs in which the control held. ONTAP version 9.19.1P4, date 2026-11-25 (UTC). The "restricted role" is a role for which ListObjectsV2 succeeded and GetObject returned AccessDenied in this measurement.

| Operation | Configuration | CloudTrail data event (HTTP status, errorCode field) | ONTAP audit log event | Runs | Basis |
|---|---|---|---|---|---|
| PutObject | UNIX | 200, no errorCode field | Create Object | 4<!-- p6:fm1-ap-probe-put-unix-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-put-unix-s3-access-point:n --> runs (confirmed under the stated conditions) |
| PutObject | NTFS | 200, no errorCode field | Create Object | 4<!-- p6:fm1-ap-probe-put-ntfs-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-put-ntfs-s3-access-point:n --> runs (confirmed under the stated conditions) |
| Multipart PutObject | UNIX | 200, no errorCode field, 5 events for one operation | Create Object | 4<!-- p6:fm1-ap-probe-multipart-unix-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-multipart-unix-s3-access-point:n --> runs (confirmed under the stated conditions) |
| Multipart PutObject | NTFS | 200, no errorCode field, 5 events for one operation | Create Object | 4<!-- p6:fm1-ap-probe-multipart-ntfs-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-multipart-ntfs-s3-access-point:n --> runs (confirmed under the stated conditions) |
| GetObject | UNIX | 200, no errorCode field | Read Object | 4<!-- p6:fm1-ap-probe-get-unix-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-get-unix-s3-access-point:n --> runs (confirmed under the stated conditions) |
| GetObject | NTFS | 200, no errorCode field | Read Object | 4<!-- p6:fm1-ap-probe-get-ntfs-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-get-ntfs-s3-access-point:n --> runs (confirmed under the stated conditions) |
| Ranged GetObject | UNIX | 206, no errorCode field | Read Object | 4<!-- p6:fm1-ap-probe-range-get-unix-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-range-get-unix-s3-access-point:n --> runs (confirmed under the stated conditions) |
| Ranged GetObject | NTFS | 206, no errorCode field | Read Object | 4<!-- p6:fm1-ap-probe-range-get-ntfs-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-range-get-ntfs-s3-access-point:n --> runs (confirmed under the stated conditions) |
| HeadObject | UNIX | 200, no errorCode field | No record | 4<!-- p6:fm1-ap-probe-head-unix-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-head-unix-s3-access-point:n --> runs (confirmed under the stated conditions) |
| HeadObject | NTFS | 200, no errorCode field | No record | 4<!-- p6:fm1-ap-probe-head-ntfs-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-head-ntfs-s3-access-point:n --> runs (confirmed under the stated conditions) |
| ListObjectsV2 | UNIX | 200, no errorCode field | S3A List Object | 4<!-- p6:fm1-ap-probe-list-unix-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-list-unix-s3-access-point:n --> runs (confirmed under the stated conditions) |
| ListObjectsV2 | NTFS | 200, no errorCode field | S3A List Object | 4<!-- p6:fm1-ap-probe-list-ntfs-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-list-ntfs-s3-access-point:n --> runs (confirmed under the stated conditions) |
| GetObject on a key that has no object | UNIX | 404, errorCode: NoSuchKey | No record | 4<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point:n --> runs (confirmed under the stated conditions) |
| GetObject on a key that has no object | NTFS | 404, errorCode: NoSuchKey | No record | 4<!-- p6:fm1-ap-probe-get-404-ntfs-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-get-404-ntfs-s3-access-point:n --> runs (confirmed under the stated conditions) |
| ListObjectsV2 by the restricted role | UNIX | 200, no errorCode field | S3A List Object | 4<!-- p6:fm1-ap-probe-denied-list-unix-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-denied-list-unix-s3-access-point:n --> runs (confirmed under the stated conditions) |
| ListObjectsV2 by the restricted role | NTFS | 200, no errorCode field | S3A List Object | 4<!-- p6:fm1-ap-probe-denied-list-ntfs-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-denied-list-ntfs-s3-access-point:n --> runs (confirmed under the stated conditions) |
| GetObject by the restricted role | UNIX | 403, errorCode: AccessDenied | No record | 4<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point:n --> runs (confirmed under the stated conditions) |
| GetObject by the restricted role | NTFS | 403, errorCode: AccessDenied | No record | 4<!-- p6:fm1-ap-probe-denied-get-ntfs-s3-access-point:n --> | Same in all 4<!-- p6:fm1-ap-probe-denied-get-ntfs-s3-access-point:n --> runs (confirmed under the stated conditions) |
| DeleteObject | UNIX | 204, no errorCode field | Unlink Object | 8<!-- p6:fm1-ap-probe-delete-unix-s3-access-point:n --> | Same in all 8<!-- p6:fm1-ap-probe-delete-unix-s3-access-point:n --> runs (confirmed under the stated conditions) |
| DeleteObject | NTFS | 204, no errorCode field | Unlink Object | 8<!-- p6:fm1-ap-probe-delete-ntfs-s3-access-point:n --> | Same in all 8<!-- p6:fm1-ap-probe-delete-ntfs-s3-access-point:n --> runs (confirmed under the stated conditions) |

Every CloudTrail event had `eventTime`, `eventName`, `eventSource`, `readOnly`, `userIdentity` (type, ARN, session context), `sourceIPAddress`, `resources`, and `startTime` and `endTime` in `additionalEventData`. `key` in `requestParameters` was present for every operation except ListObjectsV2. `errorCode` and `errorMessage` were present only for the 404 and for GetObject by the restricted role. The requester field of the ONTAP audit log held the user bound to the access point, and the IAM role identity in the CloudTrail `userIdentity` was not in the ONTAP audit log [E-018]. That HeadObject had no record in the ONTAP audit log matches the prior record [5] (9.18.1P3D1). A GetObject refused by IAM left a record only in CloudTrail. The AWS documentation says that from 2026-12-21, S3 authentication-failure events can appear in a trail that records S3 data events [2]. This measurement was made before that date (2026-11-25), so the check of 403 records covers only CloudTrail records from before it.

### Log delivery delay

The table below shows the seconds from the CloudTrail eventTime to the creation in S3 of the log file that contains the event (the object's LastModified). Four runs per configuration and operation (8 for DeleteObject). Date 2026-11-25 (UTC). Unit is seconds.

| Operation | Configuration | Runs | Minimum (s) | Median (s) | Maximum (s) |
|---|---|---|---|---|---|
| PutObject | UNIX | 4<!-- p6:fm1-ap-probe-put-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 233.0<!-- p6:fm1-ap-probe-put-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 262.0<!-- p6:fm1-ap-probe-put-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-put-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| PutObject | NTFS | 4<!-- p6:fm1-ap-probe-put-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 255.0<!-- p6:fm1-ap-probe-put-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 261.0<!-- p6:fm1-ap-probe-put-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 280.0<!-- p6:fm1-ap-probe-put-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| Multipart PutObject | UNIX | 4<!-- p6:fm1-ap-probe-multipart-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 232.0<!-- p6:fm1-ap-probe-multipart-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 261.0<!-- p6:fm1-ap-probe-multipart-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 289.0<!-- p6:fm1-ap-probe-multipart-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| Multipart PutObject | NTFS | 4<!-- p6:fm1-ap-probe-multipart-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 254.0<!-- p6:fm1-ap-probe-multipart-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 260.0<!-- p6:fm1-ap-probe-multipart-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 279.0<!-- p6:fm1-ap-probe-multipart-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| GetObject | UNIX | 4<!-- p6:fm1-ap-probe-get-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 231.0<!-- p6:fm1-ap-probe-get-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 262.0<!-- p6:fm1-ap-probe-get-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 294.0<!-- p6:fm1-ap-probe-get-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| GetObject | NTFS | 4<!-- p6:fm1-ap-probe-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 253.0<!-- p6:fm1-ap-probe-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 259.0<!-- p6:fm1-ap-probe-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| Ranged GetObject | UNIX | 4<!-- p6:fm1-ap-probe-range-get-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 231.0<!-- p6:fm1-ap-probe-range-get-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 262.0<!-- p6:fm1-ap-probe-range-get-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 294.0<!-- p6:fm1-ap-probe-range-get-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| Ranged GetObject | NTFS | 4<!-- p6:fm1-ap-probe-range-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 253.0<!-- p6:fm1-ap-probe-range-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 259.0<!-- p6:fm1-ap-probe-range-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-range-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| HeadObject | UNIX | 4<!-- p6:fm1-ap-probe-head-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 231.0<!-- p6:fm1-ap-probe-head-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 262.0<!-- p6:fm1-ap-probe-head-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 294.0<!-- p6:fm1-ap-probe-head-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| HeadObject | NTFS | 4<!-- p6:fm1-ap-probe-head-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 253.0<!-- p6:fm1-ap-probe-head-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 259.0<!-- p6:fm1-ap-probe-head-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-head-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| ListObjectsV2 | UNIX | 4<!-- p6:fm1-ap-probe-list-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 231.0<!-- p6:fm1-ap-probe-list-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 262.0<!-- p6:fm1-ap-probe-list-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 294.0<!-- p6:fm1-ap-probe-list-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| ListObjectsV2 | NTFS | 4<!-- p6:fm1-ap-probe-list-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 253.0<!-- p6:fm1-ap-probe-list-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 259.0<!-- p6:fm1-ap-probe-list-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-list-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| GetObject on a key that has no object | UNIX | 4<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 231.0<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 268.0<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 294.0<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| GetObject on a key that has no object | NTFS | 4<!-- p6:fm1-ap-probe-get-404-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 253.0<!-- p6:fm1-ap-probe-get-404-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 259.0<!-- p6:fm1-ap-probe-get-404-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-get-404-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| ListObjectsV2 by the restricted role | UNIX | 4<!-- p6:fm1-ap-probe-denied-list-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 136.0<!-- p6:fm1-ap-probe-denied-list-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 239.5<!-- p6:fm1-ap-probe-denied-list-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 288.0<!-- p6:fm1-ap-probe-denied-list-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| ListObjectsV2 by the restricted role | NTFS | 4<!-- p6:fm1-ap-probe-denied-list-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 253.0<!-- p6:fm1-ap-probe-denied-list-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 258.5<!-- p6:fm1-ap-probe-denied-list-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-denied-list-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| GetObject by the restricted role | UNIX | 4<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 136.0<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 239.5<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 288.0<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| GetObject by the restricted role | NTFS | 4<!-- p6:fm1-ap-probe-denied-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 253.0<!-- p6:fm1-ap-probe-denied-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 258.0<!-- p6:fm1-ap-probe-denied-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-denied-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| DeleteObject | UNIX | 8<!-- p6:fm1-ap-probe-delete-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 231.0<!-- p6:fm1-ap-probe-delete-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 262.0<!-- p6:fm1-ap-probe-delete-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 294.0<!-- p6:fm1-ap-probe-delete-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| DeleteObject | NTFS | 8<!-- p6:fm1-ap-probe-delete-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 253.0<!-- p6:fm1-ap-probe-delete-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 258.0<!-- p6:fm1-ap-probe-delete-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-delete-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |

In some groups the delay varied by more than 100 seconds across the 4 runs of the same configuration (GetObject by the restricted role in the UNIX configuration ranged from 136.0<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:min --> to 288.0<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:max --> seconds). This is one day of observation, not reproduced.

### Reading the existing trail and validating the log files

The logs of the existing trail were fetched read-only and counted. The table below shows two ranges. Units are events and seconds. Region ap-northeast-1, one trail. "File-name time minus eventTime" reads up to about 60 seconds small, because the file-name time is the delivery time rounded down to the minute [3]. It is a different measure from the delivery delay above (which uses LastModified), and the two are not mixed.

| Range read (UTC) | Log files | S3 Access Points events | Event-name kinds | File-name time minus eventTime: minimum, median, maximum (s) | Basis |
|---|---|---|---|---|---|
| One day, 2026-11-17 | 514 | 504 | 8 | 5, 115, 473 | One day, not reproduced |
| 2026-11-25, 11:00 to 17:30 | 173 | 1969 | 8 | 1, 201, 579 | One reading, not reproduced |

In both ranges the events had 8 names (CreateMultipartUpload, UploadPart, CompleteMultipartUpload, PutObject, GetObject, HeadObject, ListObjects, DeleteObject); ListObjectsV2 was recorded as `ListObjects` with a `list-type` value. The `resources` of every event held three resource types: `AWS::FSx::Volume`, `AWS::S3::AccessPoint` and `AWS::S3::Object`. Every `userIdentity` was AssumedRole with a session context. The access point was identified by an alias in all 504 events of 2026-11-17, and in 2026-11-25 by an alias in 1808 events and by the access-point name and account ID fields in 161. `startTime` and `endTime` in `additionalEventData` are fields that the CloudTrail documentation does not list [3]; they were only observed and may disappear in a later change.

For the 2026-11-25 window of the measurement (11:00 to 17:30 UTC), `validate-logs` was run from the maintainer's terminal on 2026-11-28. 8 of 8 digest files and 193 of 193 log files were valid, and 0 were invalid [4]. It ran more than an hour after the measurement ended, once the next digest had been delivered. One run, not reproduced.

## FM2 (file-access audit)

NFS operations were made to leave records in the ONTAP file-access audit log, and the saved logs were read again. The volume was UNIX style with an NFSv4 audit ACE (success and failure). With NFSv3 and with NFSv4.1, each operation ran four times with a unique file name. The client user's UID is one test value. ONTAP 9.19.1P4, date 2026-11-26 (UTC).

The ONTAP side was read again from the exported audit files after the runs: exact file, operation kind, time window, and one event per operation. The reader used during the runs had three faults: attribute values were dropped, so the UID looked absent; matching used only ObjectName, so rename and unlink paths were missed; and FM2 compared the client IP with an empty value. The table below and the FM1 ONTAP-side statements are the re-read results, and they match the aggregate JSON. In every FM2 group, all 4 runs agreed.

### Records for NFSv3 and NFSv4.1

"Record present" in the table below means that one event for that operation was found in the ONTAP audit log, on exactly that file, in the order the operations were sent. Unit is events; the run count is per version.

| Operation | ONTAP audit log, NFSv3 | ONTAP audit log, NFSv4.1 | UID and client IP | Runs (NFSv3, NFSv4.1) |
|---|---|---|---|---|
| Create | Record present (Create Object) | Record present (Open Object) | In both | 4<!-- p6:fm2-nfs-audit-v3-create-nfs:n -->, 4<!-- p6:fm2-nfs-audit-v41-create-nfs:n --> |
| Write | Record present (Write Object) | Record present (Write Object) | In both | 4<!-- p6:fm2-nfs-audit-v3-write-nfs:n -->, 4<!-- p6:fm2-nfs-audit-v41-write-nfs:n --> |
| Read | Record present (Read Object) | Record present (Open Object) | In both | 4<!-- p6:fm2-nfs-audit-v3-read-nfs:n -->, 4<!-- p6:fm2-nfs-audit-v41-read-nfs:n --> |
| Rename | Record present (Rename Object) | Record present (Rename Object) | In both | 4<!-- p6:fm2-nfs-audit-v3-rename-nfs:n -->, 4<!-- p6:fm2-nfs-audit-v41-rename-nfs:n --> |
| Delete | Record present (Unlink Object) | Record present (Unlink Object) | In both | 4<!-- p6:fm2-nfs-audit-v3-delete-nfs:n -->, 4<!-- p6:fm2-nfs-audit-v41-delete-nfs:n --> |
| `chmod` | No record | No record | None (no record) | 4<!-- p6:fm2-nfs-audit-v3-chmod-nfs:n -->, 4<!-- p6:fm2-nfs-audit-v41-chmod-nfs:n --> |
| `chown` | No record | No record | None (no record) | 4<!-- p6:fm2-nfs-audit-v3-chown-nfs:n -->, 4<!-- p6:fm2-nfs-audit-v41-chown-nfs:n --> |
| `stat` | No record | No record | None (no record) | 4<!-- p6:fm2-nfs-audit-v3-stat-nfs:n -->, 4<!-- p6:fm2-nfs-audit-v41-stat-nfs:n --> |
| Read by an unprivileged UID (refused) | No record, and no failure record | Record present (Open Object, failure record) | In the NFSv4.1 record | 4<!-- p6:fm2-nfs-audit-v3-denied-read-nfs:n -->, 4<!-- p6:fm2-nfs-audit-v41-denied-read-nfs:n --> |

The prior record [8] says that 3 refused reads by an unprivileged UID left no failure record. In this measurement, NFSv4.1 had a failure record in 4 of 4 runs. Differences in conditions between the two measurements, such as the failure flag of the ACE, were not compared.

### Time until the audit log is readable

The table below shows the time until a record is readable as a file in the destination after `vserver audit rotate-log` (the difference between the record time and the time the file became readable). Unit is seconds, date 2026-11-26 (UTC). Of the 4 runs, the number of runs that yielded a value is given as n.

| NFS version | n | Minimum (s) | Median (s) | Maximum (s) |
|---|---|---|---|---|
| NFSv3 | 2<!-- p6:fm2-nfs-audit-v3-create-nfs@audit_readable_seconds:n --> | 0.68<!-- p6:fm2-nfs-audit-v3-create-nfs@audit_readable_seconds:min --> | 3.17<!-- p6:fm2-nfs-audit-v3-create-nfs@audit_readable_seconds:median --> | 5.65<!-- p6:fm2-nfs-audit-v3-create-nfs@audit_readable_seconds:max --> |
| NFSv4.1 | 3<!-- p6:fm2-nfs-audit-v41-create-nfs@audit_readable_seconds:n --> | 0.20<!-- p6:fm2-nfs-audit-v41-create-nfs@audit_readable_seconds:min --> | 0.24<!-- p6:fm2-nfs-audit-v41-create-nfs@audit_readable_seconds:median --> | 0.76<!-- p6:fm2-nfs-audit-v41-create-nfs@audit_readable_seconds:max --> |

A record in staging (the records ONTAP holds before writing them to the destination) does not appear in the destination until rotation. It was read before and after rotation as the control. n is below 4 because in the other runs no readable time could be recorded.

## FM3 (management plane and EMS)

This measurement asks which source keeps ONTAP management operations and AWS control-plane operations, and under which identity. Management operations ran as `fsxadmin` over REST (`PATCH`, `POST`, `GET`) and the CLI pass-through (`show`), and the management audit log (the REST equivalent of `security audit log`) was read. ONTAP 9.19.1P4, date 2026-11-26 (UTC).

### Management audit log and EMS

The table below shows record presence in the management audit log per kind of operation. Unit is events; the run count is the number of runs in which the control held. The record fields were `application`, `index`, `input`, `location`, `node`, `role`, `scope`, `state`, `timestamp` and `user`.

| Operation | Management audit log | Runs | Basis |
|---|---|---|---|
| REST `PATCH` (changing `comment`) | Record present | 4<!-- p6:fm3-mgmt-audit-change-patch-rest:n --> | Same in all 4<!-- p6:fm3-mgmt-audit-change-patch-rest:n --> runs (confirmed under the stated conditions) |
| REST `POST` (creating a Snapshot) | Record present | 4<!-- p6:fm3-mgmt-audit-change-snapshot-rest:n --> | Same in all 4<!-- p6:fm3-mgmt-audit-change-snapshot-rest:n --> runs (confirmed under the stated conditions) |
| CLI pass-through `show` | Record present | 4<!-- p6:fm3-mgmt-audit-read-clishow-rest:n --> | Same in all 4<!-- p6:fm3-mgmt-audit-read-clishow-rest:n --> runs (confirmed under the stated conditions) |
| REST `GET` | No record | 4<!-- p6:fm3-mgmt-audit-read-get-rest:n --> | Same in all 4<!-- p6:fm3-mgmt-audit-read-get-rest:n --> runs (confirmed under the stated conditions) |

The EMS event log was read before and after each round of 4 operations. Events increased in all 4<!-- p6:fm3-ems-diff-round-rest:n --> rounds. The events that appeared numbered 4 to 11 kinds per round, with the names `Nblade.graceBegin`, `Nblade.graceEnd`, `Nblade.recoveryBegin`, `Nblade.nfsCredCacheFlushed`, `asyncDelete.message.start`, `asyncDelete.message.success`, `secd.nfsAuth.noNameMap`, `secd.strong.auth.required`, `wafl.vvol.offline`, `arw.vserver.state` and `vserver.peering.relDeleted`. Which operation produced which event was not taken in this measurement.

### Tag changes through the AWS control plane (FSx API)

Tag changes by `aws fsx tag-resource` were read in the CloudTrail management events with `lookup-events`. The table below shows the 4 runs of 2026-11-26 (UTC).

| Method of judging | Result | Runs | Basis |
|---|---|---|---|
| Looked up again by `EventName` and `resourceARN` in `requestParameters` | Record present in 4 of 4 runs (`eventTime`, `requestParameters`, `sourceIPAddress`, `userAgent`, `userIdentity`) | 4<!-- p6:fm3-fsx-api-change-tag-fsx-api:n --> | Same in all 4<!-- p6:fm3-fsx-api-change-tag-fsx-api:n --> runs (confirmed under the stated conditions) |

The events were looked up again by event name and resource ARN after the runs. The run had searched by resource name, which did not match these events, and so had found no record. The call times were saved at 1-second resolution, so each difference carries up to 1 second of extra error. Whether a Snapshot created over ONTAP REST appears in the CloudTrail management events of FSx was measured in the next subsection.

### Comparing the Snapshot creation paths through the FSx API and ONTAP REST

One Snapshot without a lock was created through the FSx API `CreateSnapshot` and one through ONTAP REST `POST` (one run each, n=1, 2026-12-07, ONTAP 9.19.1P4, disposable 1 GiB volume). The FSx API call was recorded as 1 event in CloudTrail and also appeared in the ONTAP audit log under an FSx service user. The REST call was recorded in the ONTAP audit log as `fsxadmin`, but did not appear in the CloudTrail events of FSx up to about 23 minutes later [E-063] (the FSx API call being recorded in the same window was the control). The table of 2 paths × 2 record locations, the CloudTrail delivery delay (40 to 196 seconds), the later appearance of the REST Snapshot in the FSx list, and the relation to the audit settings are in the [forensics evidence guide](forensics-evidence-guide.md#results-of-comparing-snapshot-creation-through-the-fsx-api-and-ontap-rest).

### Records of management logins

With a test management account (not `fsxadmin`), successful and failed logins were made, and the management audit log and EMS were read. Failed logins were limited to 3, after reading the lock threshold (5). Dates are 2026-11-26 and 11-28 (UTC); 11-28 is a re-measurement after reading the threshold.

| Kind | Runs | Record present in the management audit log | Runs where EMS events increased | Basis |
|---|---|---|---|---|
| Successful login | 8<!-- p6:fm3-login-probe-good-rest:n --> | 0 of 8 | 5 | Hypothesis (the runs split on whether a new EMS event appeared) |
| Failed login | 3<!-- p6:fm3-login-probe-bad-rest:n --> | 3 of 3 | 2 | Hypothesis (the runs split on whether a new EMS event appeared) |

The logins were read again by the test account's own messages in the management audit log. A successful login of the test account had no message in any of the 8 runs, and each failed login had one (3 of 3, after the lock threshold of 5 was read). During the runs, only the first successful login appeared to be recorded. That record was a message of another user: the matcher used during the runs counted the administrator's POST that created the test account as a login record. For logins, EMS was recorded only as whether events increased, and the names were not recorded. Whether the events that appeared came from the login was not determined.

### Capability checks and reads

With `fsxadmin`, six reads were tried 3 times (once on 2026-11-26 and twice on 2026-12-05, UTC, ONTAP 9.19.1P4), and a `PATCH` with the same value that had just been read was tried once. The `PATCH` is an operation that can rewrite the settings, so it was not repeated.

| Item | Result | Runs | Basis |
|---|---|---|---|
| Reading the management audit log (messages) | Accepted | 3<!-- p6:fm3-capability-probe-audit-messages-rest-patch:n --> | Accepted in all 3<!-- p6:fm3-capability-probe-audit-messages-rest-patch:n --> runs |
| Reading the audit destinations | Accepted | 3<!-- p6:fm3-capability-probe-audit-destinations-rest-patch:n --> | Accepted in all 3<!-- p6:fm3-capability-probe-audit-destinations-rest-patch:n --> runs |
| Reading the audit configuration (`/api/security/audit`) | Accepted | 3<!-- p6:fm3-capability-probe-security-audit-rest-patch:n --> | Accepted in all 3<!-- p6:fm3-capability-probe-security-audit-rest-patch:n --> runs |
| Reading the EMS destinations | Accepted | 3<!-- p6:fm3-capability-probe-ems-destinations-rest-patch:n --> | Accepted in all 3<!-- p6:fm3-capability-probe-ems-destinations-rest-patch:n --> runs |
| Reading the EMS events | Accepted | 3<!-- p6:fm3-capability-probe-ems-events-rest-patch:n --> | Accepted in all 3<!-- p6:fm3-capability-probe-ems-events-rest-patch:n --> runs |
| Reading the cluster (control) | Accepted | 3<!-- p6:fm3-capability-probe-control-cluster-rest-patch:n --> | Accepted in all 3<!-- p6:fm3-capability-probe-control-cluster-rest-patch:n --> runs |
| `PATCH /api/security/audit` (same value as read) | Refused (HTTP 403); the setting did not change | 1<!-- p6:fm3-capability-noop-patch-security-audit-rest-patch:n --> | Measured 1<!-- p6:fm3-capability-noop-patch-security-audit-rest-patch:n --> time only; not reproduced |

On 2026-11-28 (UTC), reads only were added. The NTP source was one entry, the link-local address of a time-synchronization service that AWS documents. The EMS notification destinations numbered 0. Reading the notification history needs a destination to be specified, and there are 0 destinations, so its content was not read. Reading the SnapLock Compliance Clock returned a time on both nodes (no initialization was done). Each is a single read.

### Forwarding the management audit log

A configuration that forwards the management audit log to the managed syslog ingestion of CloudWatch Logs was tried twice on 2026-12-04 (UTC). The destination is a VPC endpoint. Because this is a cluster-wide setting, the time between creation and deletion was kept short. The destination and surrounding configuration were removed after the measurement.

| Attempt | Condition | Result |
|---|---|---|
| First (creation 1) | Destination given as the endpoint's DNS name, TCP encrypted, port 6514 | HTTP 400; the cluster could not resolve the private DNS name and refused it (error 9240604) |
| First (creation 2) | Destination given as the endpoint's IP address, unencrypted TCP, port 1514 | HTTP 400; the connectivity check was refused (error 9240603). The check can be skipped with `-force` |
| Second | Destination given as the endpoint's IP address, with `-force`, TCP encrypted, port 6514, no server verification | HTTP 201; confirmed in the destination list |
| Management operations of the second attempt | 20 creations and deletions of a disposable export policy | 20 of 20 arrived in the log group. From the return of the call to arrival: minimum 3.0 seconds, median 3.4 seconds, maximum 8.1 seconds |

The forwarded lines contained the time, the node, the client, the user, the method and URL, the request body and the state. One run of 20, not reproduced.

> **Security note**: The destination of the second attempt was created with encrypted TCP and no server verification. The traffic is encrypted, but it was not checked that the destination is the intended endpoint. A configuration with server verification enabled needs to be measured separately before production use.

## FM4 (time)

For two sources that record the same operation, the time of each source was compared with the call interval, and the resolution of each source was examined. For each pair, 20 operations ran in series once in the evening and once in the morning.

### Time differences by source

The table below shows the minimum, median and maximum of the differences in one run (20 operations). Unit is seconds. The sign is "source time minus the middle of the call interval"; a negative value means the source time is earlier than the middle of the call. Dates (UTC): evening 2026-11-26; morning 2026-11-28 for NFS writes and 2026-11-29 for the others. ONTAP 9.19.1P4. Not reproduced.

| Pair of sources | Period | Operations | Minimum (s) | Median (s) | Maximum (s) | Basis |
|---|---|---|---|---|---|---|
| NFS write × ONTAP file-access audit log | Evening | 20<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-evening:n --> | -0.0139<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-evening:min --> | -0.0052<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-evening:median --> | -0.0010<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-evening:max --> | One run (20 operations), not reproduced |
| NFS write × ONTAP file-access audit log | Morning | 20<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-morning:n --> | -0.0087<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-morning:min --> | -0.0032<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-morning:median --> | 0.0013<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-morning:max --> | One run (20 operations), not reproduced |
| NFS write × file mtime | Evening | 20<!-- p6:fm4-clock-pair-nfs-write-file-mtime-evening:n --> | -0.0090<!-- p6:fm4-clock-pair-nfs-write-file-mtime-evening:min --> | -0.0045<!-- p6:fm4-clock-pair-nfs-write-file-mtime-evening:median --> | 0.0005<!-- p6:fm4-clock-pair-nfs-write-file-mtime-evening:max --> | One run (20 operations), not reproduced |
| NFS write × file mtime | Morning | 20<!-- p6:fm4-clock-pair-nfs-write-file-mtime-morning:n --> | -0.0070<!-- p6:fm4-clock-pair-nfs-write-file-mtime-morning:min --> | -0.0027<!-- p6:fm4-clock-pair-nfs-write-file-mtime-morning:median --> | 0.0025<!-- p6:fm4-clock-pair-nfs-write-file-mtime-morning:max --> | One run (20 operations), not reproduced |
| Management `PATCH` × management audit log | Evening | 20<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-evening:n --> | -2.02<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-evening:min --> | -1.46<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-evening:median --> | -1.08<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-evening:max --> | One run (20 operations), not reproduced |
| Management `PATCH` × management audit log | Morning | 20<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-morning:n --> | -2.02<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-morning:min --> | -1.50<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-morning:median --> | -1.04<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-morning:max --> | One run (20 operations), not reproduced |
| Snapshot creation × Snapshot creation time | Evening | 20<!-- p6:fm4-clock-pair-snapshot-snapshot-evening:n --> | -1.97<!-- p6:fm4-clock-pair-snapshot-snapshot-evening:min --> | -1.51<!-- p6:fm4-clock-pair-snapshot-snapshot-evening:median --> | -1.01<!-- p6:fm4-clock-pair-snapshot-snapshot-evening:max --> | One run (20 operations), not reproduced |
| Snapshot creation × Snapshot creation time | Morning | 20<!-- p6:fm4-clock-pair-snapshot-snapshot-morning:n --> | -1.92<!-- p6:fm4-clock-pair-snapshot-snapshot-morning:min --> | -1.46<!-- p6:fm4-clock-pair-snapshot-snapshot-morning:median --> | -1.00<!-- p6:fm4-clock-pair-snapshot-snapshot-morning:max --> | One run (20 operations), not reproduced |
| FSx tag change × CloudTrail eventTime | Morning | 20<!-- p6:fm4-clock-pair-fsx-tag-cloudtrail-morning:n --> | -0.33<!-- p6:fm4-clock-pair-fsx-tag-cloudtrail-morning:min --> | 0.65<!-- p6:fm4-clock-pair-fsx-tag-cloudtrail-morning:median --> | 0.69<!-- p6:fm4-clock-pair-fsx-tag-cloudtrail-morning:max --> | One run (20 operations), not reproduced; call times at 1-second resolution |
| FSx tag change × CloudTrail eventTime | Evening | 20 | -0.34 | 0.66 | 0.685 | One run (20 operations), not reproduced; call times at 1-second resolution |

Both FSx tag-change rows are values re-matched from the saved call times and the CloudTrail eventTime by `EventName` and `resourceARN` (20 of 20 operations had a record in each). Only the values after the matching error was corrected are given. The call times were saved at 1-second resolution, so each difference carries up to 1 second of extra error. The two periods agree within 0.01 seconds at the minimum, median and maximum.

For NFS writes, both the ONTAP audit log and the file mtime differed from the middle of the call interval by milliseconds. The management audit log and the Snapshot creation time have 1-second resolution, and their differences fell between negative 1 and 2 seconds. This difference includes truncation to the second and the call duration, and it is not a clock offset.

At the start of the measurement, the clock of the maintainer's terminal was compared with the ONTAP time once. The ONTAP time (`cluster date show`) has 1-second resolution, so the result is a reference value below the resolution.

| Item | Value | Runs | Basis |
|---|---|---|---|
| ONTAP time minus the middle of the round trip (milliseconds) | -54.6<!-- p6:fm4-clock-offset-ontap-client-cli@operator_vs_ontap_ms:median --> (round trip 61.0 milliseconds, date 2026-11-26) | 1<!-- p6:fm4-clock-offset-ontap-client-cli@operator_vs_ontap_ms:n --> | Measured 1 time only; not reproduced |
| Client clock correction, chrony (milliseconds) | 0.0<!-- p6:fm4-clock-offset-ontap-client-cli@client_chrony_ms:median --> (within the 50-millisecond limit) | 1<!-- p6:fm4-clock-offset-ontap-client-cli@client_chrony_ms:n --> | Measured 1 time only; not reproduced |

### Resolution and time notation by source

The table below shows the time notation and resolution of the sources read in this measurement. Dates 2026-11-26 to 11-29 (UTC); runs are the FM1 to FM4 records.

| Source | Time notation | Resolution | Range observed |
|---|---|---|---|
| CloudTrail eventTime | UTC | 1 second | All FM1 and FM4 records |
| ONTAP file-access audit log | UTC (the XML of prior record [8] has 9 fractional digits) | Difference from the middle of the call interval was in milliseconds | FM2, FM4 |
| File mtime (NFS) | The same client clock as the call times | 1 millisecond | FM4 |
| Management audit log | With `+09:00` | 1 second | FM3, FM4 |
| Snapshot creation time | 1-second steps | 1 second | FM4 |
| EMS events | With `+09:00` | 1 second (0 of 40 events had a fractional part; read on 2026-11-28) | FM3, FM4 |

### Correlation window

The correlation window was defined as "the maximum absolute difference measured in this environment plus the sum of the resolutions of the two sources". A value is given for pairs with 20 or more observations. For pairs with fewer than 20, only the formula is given. For the pairs with one recording source (FSx tag change, management `PATCH`, Snapshot creation), B is the middle of the call interval and the difference is "source time − middle of the call interval". For `PATCH` and Snapshot creation, the differences of each observation were not saved; the minimum, median and maximum of each run were. The maximum absolute difference is the larger absolute value of the saved minimum and maximum. Unit is seconds, dates 2026-11-25 to 11-29 (UTC).

| Pair of sources | n | Maximum absolute difference (s) | Sum of resolutions (s) | Window (s) | Note |
|---|---|---|---|---|---|
| S3 Access Points operation: CloudTrail and the ONTAP file-access audit log | 64 | 1.66 | 1.00 | 2.66 | From the FM1 records. n and the maximum are values from this environment, not an upper bound |
| NFS write: ONTAP file-access audit log and file mtime | 40 | 0.0097 | 0.0010 | 0.0107 | Evening and morning combined. Not an upper bound |
| FSx tag change: middle of the call interval and CloudTrail eventTime | 40 | 0.69 | 2.000 | 2.69 | Evening and morning combined. Call times at 1-second resolution. Not an upper bound |
| FSx tag change (4 runs of FM3) | 4 | 0.5 | 2.0 | Formula only | n is below 20, so no value is given |
| Management `PATCH`: middle of the call interval and the management audit log | 40 | 2.025 | 1.001 | 3.026 | Evening and morning combined. The maximum is the absolute value of the evening minimum (-2.0246); the morning minimum is -2.0170. Not an upper bound |
| Snapshot creation: middle of the call interval and the Snapshot creation time | 40 | 1.965 | 1.001 | 2.966 | Evening and morning combined. The maximum is the absolute value of the evening minimum (-1.9650); the morning minimum is -1.9215. Not an upper bound |

For management `PATCH` and Snapshot creation, in each row all 40 differences (20 in the evening and 20 in the morning) were negative, ranging from -2.02<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-evening:min --> to -1.00<!-- p6:fm4-clock-pair-snapshot-snapshot-morning:max --> seconds. The sum of resolutions, 1.001, is the 1 second of the audit log and the creation time plus the 1 millisecond of the call time (a constant of the measurement code). In the formula, `PATCH` gives 2.0246 + 1.001 = 3.026 and Snapshot creation gives 1.9650 + 1.001 = 2.966 (3.018 and 2.922 from the morning alone). The evening and morning minimum, median and maximum differ by 0.008, 0.042 and 0.036 seconds for `PATCH` and by 0.044, 0.050 and 0.011 seconds for Snapshot creation, which is below the 1-second resolution. This measurement showed no difference by time of day.

The range of the differences fits the call duration and truncation. The median call duration in the step records is 2.09 seconds for `PATCH` and 2.07 seconds for Snapshot creation (20 calls each in the evening and in the morning), and half of it is 1.05 and 1.04 seconds. If the source stamps its time just after the call starts and truncates to 1 second, the difference lies between "-(half the duration) - 1 second" and "-(half the duration)". That is -2.05 to -1.05 for `PATCH` and -2.04 to -1.04 for Snapshot creation, which nearly overlaps the observed -2.02 to -1.04 and -1.97 to -1.00. Where in the call the time is stamped (how many seconds after the start) was not recorded. I expect these two rows to depend on the call duration (not measured with a different duration), and they are not the size of a clock offset.

The window is a measured value for this environment (one verification file system, one client). In other environments, measure it again by the same procedure. When several candidates remain inside the window, do not choose one; list the candidates.

## FM5 (evidence preservation)

Synthetic data (random, 1, 10 and 100 files of 1 GiB) was written to a verification volume, and the evidence-preservation steps were run end to end. Unlocked Snapshots were used, and SnapLock and Snapshot locking were not. ONTAP 9.19.1P4, date 2026-11-30 (UTC). The flow has eight steps:

1. S1: create Snapshots of the data volume and of the audit-log destination volume.
2. S2: run `vserver audit rotate-log` and copy the closed audit log.
3. S3: create a FlexClone from the Snapshot (read-only export policy).
4. S4: build a list of the SHA-256 of every file on the clone.
5. S5: store the list, the text for `sha256sum` and the audit-log copy, and append to the chain-of-custody log (a JSON log in which each line carries the hash of the line before it).
6. S6: check the clone against the list.
7. S7: try to delete the Snapshot that is the clone's parent.
8. S8: run a last rotation.

### Duration of the flow

The table below shows the seconds of the whole flow. 4 runs each at 1 GiB and 10 GiB, and 2 runs at 100 GiB. The 100 GiB runs are one point for how the flow grows with data size, and are not a basis for a production estimate. Unit is seconds, one client, throughput capacity of the file system 128 MBps.

| Data size | Runs | Minimum (s) | Median (s) | Maximum (s) | Basis |
|---|---|---|---|---|---|
| 1 GiB (1 file) | 4<!-- p6:fm5-evidence-flow-1gib-large-file:n --> | 82.78<!-- p6:fm5-evidence-flow-1gib-large-file:min --> | 83.28<!-- p6:fm5-evidence-flow-1gib-large-file:median --> | 99.60<!-- p6:fm5-evidence-flow-1gib-large-file:max --> | Measured 4<!-- p6:fm5-evidence-flow-1gib-large-file:n --> times; confirmed under the stated conditions |
| 10 GiB (10 files) | 4<!-- p6:fm5-evidence-flow-10gib-large-file:n --> | 139.08<!-- p6:fm5-evidence-flow-10gib-large-file:min --> | 139.59<!-- p6:fm5-evidence-flow-10gib-large-file:median --> | 148.66<!-- p6:fm5-evidence-flow-10gib-large-file:max --> | Measured 4<!-- p6:fm5-evidence-flow-10gib-large-file:n --> times; confirmed under the stated conditions |
| 100 GiB (100 files) | 2<!-- p6:fm5-evidence-flow-100gib-large-file:n --> | 766.93<!-- p6:fm5-evidence-flow-100gib-large-file:min --> | 767.31<!-- p6:fm5-evidence-flow-100gib-large-file:median --> | 767.70<!-- p6:fm5-evidence-flow-100gib-large-file:max --> | Measured 2<!-- p6:fm5-evidence-flow-100gib-large-file:n --> times only; not reproduced |

The table below shows the median of each step. Unit is seconds.

| Data size | S1 Snapshot | S2 Rotation | S3 Clone | S4 List creation | S5 Storing | S6 Verification |
|---|---|---|---|---|---|---|
| 1 GiB | 4.15<!-- p6:fm5-evidence-flow-1gib-large-file@s1_snapshot_seconds:median --> | 0.48<!-- p6:fm5-evidence-flow-1gib-large-file@s2_rotate_seconds:median --> | 9.63<!-- p6:fm5-evidence-flow-1gib-large-file@s3_clone_seconds:median --> | 1.46<!-- p6:fm5-evidence-flow-1gib-large-file@s4_manifest_seconds:median --> | 21.60<!-- p6:fm5-evidence-flow-1gib-large-file@s5_copy_seconds:median --> | 10.75<!-- p6:fm5-evidence-flow-1gib-large-file@s6_verify_seconds:median --> |
| 10 GiB | 4.15<!-- p6:fm5-evidence-flow-10gib-large-file@s1_snapshot_seconds:median --> | 0.76<!-- p6:fm5-evidence-flow-10gib-large-file@s2_rotate_seconds:median --> | 9.65<!-- p6:fm5-evidence-flow-10gib-large-file@s3_clone_seconds:median --> | 30.89<!-- p6:fm5-evidence-flow-10gib-large-file@s4_manifest_seconds:median --> | 21.58<!-- p6:fm5-evidence-flow-10gib-large-file@s5_copy_seconds:median --> | 38.98<!-- p6:fm5-evidence-flow-10gib-large-file@s6_verify_seconds:median --> |
| 100 GiB | 4.16<!-- p6:fm5-evidence-flow-100gib-large-file@s1_snapshot_seconds:median --> | 2.99<!-- p6:fm5-evidence-flow-100gib-large-file@s2_rotate_seconds:median --> | 9.67<!-- p6:fm5-evidence-flow-100gib-large-file@s3_clone_seconds:median --> | 342.58<!-- p6:fm5-evidence-flow-100gib-large-file@s4_manifest_seconds:median --> | 21.74<!-- p6:fm5-evidence-flow-100gib-large-file@s5_copy_seconds:median --> | 351.54<!-- p6:fm5-evidence-flow-100gib-large-file@s6_verify_seconds:median --> |

Creating the SHA-256 of every file (S4) and verifying it (S6) grew with data size. The medians of S1, S3 and S5 hardly changed as the data grew from 1 GiB to 100 GiB. S2 grew from 0.48<!-- p6:fm5-evidence-flow-1gib-large-file@s2_rotate_seconds:median --> to 2.99<!-- p6:fm5-evidence-flow-100gib-large-file@s2_rotate_seconds:median --> seconds, both under 3 seconds (the table above). The difference between the flow median and the sum of the S1 to S6 medians (about 35 seconds at 1 GiB) is the time of S7 and S8, which are not in this table.

### Tamper detection and refusal to delete

Tamper detection was checked by changing a working copy of 5 preserved files and the in-memory chain-of-custody log, with the unchanged copy as the control. Nothing was changed on the clone or on the evidence volume.

| Check | Result | Runs | Basis |
|---|---|---|---|
| Changing 1 byte of a file | Detected | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> | Measured 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> time only; not reproduced |
| Deleting a file | Detected | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> | Measured 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> time only; not reproduced |
| Adding a file | Detected | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> | Measured 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> time only; not reproduced |
| Deleting a middle line of the chain-of-custody log | Detected | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> | Measured 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> time only; not reproduced |
| Rewriting the chain-of-custody log | Detected | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> | Measured 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> time only; not reproduced |
| Deleting the last line of the chain-of-custody log (last-line hash not pinned outside) | Not detected | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> | Measured 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> time only; not reproduced |
| Deleting the last line of the chain-of-custody log (last-line hash pinned outside) | Detected | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> | Measured 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> time only; not reproduced |

While a FlexClone remained, ONTAP refused to delete the clone's parent Snapshot in all 10 attempts of the flows (error code 1638555, 0 deletions). The REST call was `DELETE /api/storage/volumes/{volume.uuid}/snapshots/{uuid}`, with the Snapshot UUID. The job failed (HTTP 500, 10.16 to 10.17 seconds), and the message was `Snapshot "…" of volume "…" in SVM "…" has not expired or is locked.` followed by a pointer to `snapshot show -fields owners, expiry-time, snaplock-expiry-time` (names omitted). Deleting another Snapshot with no clone succeeded 10 of 10 times (the control, HTTP 200, 2.07 to 2.08 seconds). The message does not mention the clone, and the Snapshots in this measurement had no lock and no retention period. I did not read `snapshot show -fields owners`, so that the clone is the reason for the refusal is read from the difference from the control. The date is 2026-11-30 (UTC) and ONTAP is 9.19.1P4. This group is the 10 attempts summarized in 1<!-- p6:fm5-clone-snapshot-hold-parent-rest:n --> record, not reproduced. Deleting the clone first and then the Snapshot was not tried. This refusal is an observation of behaviour while the clone exists, and it was not measured as a defence against deletion by a principal with administrator permissions. Locked Snapshots are outside this document. The ONTAP documentation I read is listed in the [guide](forensics-evidence-guide.md#order-of-steps-and-differences-from-the-runbooks).

### Pinning the hash outside the log

The hash of the latest line of the chain-of-custody log was written into a tag value of the verification volume (`aws fsx tag-resource`), and it was checked whether CloudTrail keeps that value. One result of 2026-11-30 (UTC).

| Check | Result |
|---|---|
| CloudTrail `TagResource` event | Recorded at the call time (1 second after sending) |
| `requestParameters` of the event | `resourceARN` only; the tag key and value were not there |
| Tag value on the volume | Matched the pinned hash on read-back about 17 minutes later |
| Log file validation (`validate-logs`, run on 2026-12-01) | 2 of 2 digest files and 32 of 32 log files valid. The tagging event was in a validated log file |

The call and its time went into a record in which tampering can be detected. The hash value did not enter the CloudTrail log; it exists only in the volume's tag, a place where the volume's administrator can change or delete it. One observation, not reproduced.

> **Security note**: Pinning the hash in a tag does not put the value itself into the CloudTrail log (the observation of this section). Whether a change to the tag value can be confirmed from the logs was not measured. The value to pin should be placed where a principal other than the volume's administrator writes it, and that configuration needs separate consideration.

## What was not measured

The items below are not included in the measurements of this document, or have fewer than three runs. Each item starts with its reason category (scope of approval, environment, cost, irreversibility, or out of scope). An item without a category is a measurement with fewer than three runs, not reproduced.

| Item | Reason and status |
|---|---|
| SMB audit on an SVM joined to Active Directory | A test account would have to be created in a shared Active Directory, which was not within the approval for this environment. SMB records are cited from prior record [6] only |
| I/O impact of enabling audit (throughput, latency) | Out of scope: not measured. Measuring it needs a comparison of the same load with and without audit |
| Other ONTAP versions | Environment: 9.19.1P4 only. Prior records use 9.18.1P3D1 and 9.18.1P6. No difference between versions is claimed |
| Multi-AZ | Environment: the verification file system is SINGLE_AZ_1. Measuring it needs another file system |
| Second-generation file systems | Environment: not provisioned for verification |
| Configurations with several HA pairs | Environment: the verification file system has one HA pair, and no configuration with more was built |
| A SnapLock audit-log volume, a SnapLock Compliance volume, initializing the Compliance Clock | Irreversible operations that create a period during which nothing can be deleted; not approved. The Compliance Clock was only read, and both nodes returned a time |
| Snapshot locking (locked Snapshots) | An irreversible operation that prevents deleting the volume until the expiry; not approved. The flow was measured with unlocked Snapshots |
| S3 Object Lock, AWS Backup Vault Lock | Not run, because nothing can be deleted during the retention period |
| CloudTrail Lake | Not created. Only unit prices were read from the AWS Price List API (AWSCloudTrail, ap-northeast-1, 2026-11-28). Data events 0.000001 USD per event; ingestion in 3 tiers of 2.5, 1 and 0.5 USD/GB; ingestion with 1-year retention (CloudTrail logs) 0.75 USD/GB; query scan 0.005 USD/GB; extended retention 0.023 USD/GB-month. Not a cost estimate |
| Enabling audit of management reads | One `PATCH /api/security/audit` with the value just read was refused with HTTP 403 (hypothesis, 1 run). Routes through other roles or AWS Support were not measured |
| Collecting more than 5,000 CloudTrail data events per run | Out of scope: the plan of this measurement set 5,000 events per run as its limit, and a plan above the limit was not run |
| Preservation data sizes above 100 GiB, and SSD expansion | 100 GiB was measured twice only. SSD expansion was not within the approval |
| Creating EMS notification destinations, and the notification history | There were 0 destinations, and reading the history needs a destination to be specified, so its content was not read. Creating a destination was not within the approval |
| The FM3 `PATCH` with the value just read | One run only, not reproduced (hypothesis). Not repeated because it can rewrite the settings |
| EMS events at logins in FM3 | Both login groups split on whether a new EMS event appeared (hypothesis). Which events came from the login was not determined |
| Time differences per pair of sources in FM4 | Every pair is one run (20 operations), not reproduced. The call times of the FSx tag-change rows were saved at 1-second resolution |
| Tamper detection in FM5 and refusal to delete the clone's parent Snapshot | One record each (not reproduced). Deleting the clone first, and whether an investigator's access to the preserved copy is recorded in the audit log, are not among the groups of this document |
| How ONTAP REST changes other than Snapshot creation appear in the CloudTrail management events of FSx | Only Snapshot creation was measured, once (next subsection). Other changes were not measured |
| CloudTrail S3 authentication-failure events from 2026-12-21 | The measurement date is earlier, so they were not added to the checks for the 403 record |
| Recording of operations that change the audit configuration (`vserver audit modify`, `disable`) | Whether a refused `PATCH /api/security/audit` remains in the management audit log, and how `audit-policy-change` (an ONTAP default event) records it in the file-access audit, was not looked at. It can be checked once with the same procedure |
| How long ONTAP keeps the management audit log and EMS | Only the range that the read returned was seen. The retention length was not measured |
| The difference between CloudTrail `eventTime` and the management audit log `timestamp` | The difference between the two sources themselves was not measured. For the management-plane pairs only the difference from the middle of the call interval was taken |
| S4 and S6 duration with reads held down, and reads after an interval | Out of scope: measured with no read limit. The data was read right after it was written, and the effect of cache was not checked |
| Separation of the trail destination (another account, retention, object lock) | One existing trail was read. The destination settings were not read, and changing them was outside the approved scope |
| FM6 (KEV `forensicTriage`) | Not a measurement but a documentation task. It is not a subject of measurement |

## References

Numbers correspond to `[n]` in the text. `[E-nnn]` is the number of a claim registered in [evidence-ledger.json](../agent/evidence-ledger.json). For dates, the publication date is the date shown on each page, and the retrieval date is the day the content of that URL was checked. For measurement records inside repositories, the retrieval date is the day the default branch of each repository was read. The AWS documentation URLs were not re-checked for reachability after their retrieval dates.

| No. | Title | Publisher | Published or version | URL | Retrieved | Basis |
|---|---|---|---|---|---|---|
| 1 | Logging requests and events for access points (Amazon S3 User Guide) | AWS | No date shown | [docs.aws.amazon.com](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-monitoring-logging.html) | 2026-11-18 | documented |
| 2 | Logging data events (AWS CloudTrail User Guide) | AWS | No date shown | [docs.aws.amazon.com](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html) | 2026-11-19 | documented |
| 3 | CloudTrail record contents for management, data, and network activity events (AWS CloudTrail User Guide) | AWS | No date shown | [docs.aws.amazon.com](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) | 2026-11-19 | documented |
| 4 | Validating CloudTrail log file integrity (AWS CloudTrail User Guide) | AWS | No date shown | [docs.aws.amazon.com](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html) | 2026-11-19 | documented |
| 5 | Authorization layers of an access point (Hub note `access-point-authorization-layers.md`) | Hub (FSx-for-ONTAP-Adoption-Playbook) | Measured 2026-08-26 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/en/domains/security-governance/notes/access-point-authorization-layers.md) | 2026-10-08 | Measurement record (once each) |
| 6 | Audit-log destination and SMB access, and management-account lockout (Hub notes `audit-log-space-and-client-access.md`, `admin-account-lockout-and-recovery.md`) | Hub (FSx-for-ONTAP-Adoption-Playbook) | Measured 2026-09-01 and 2026-09-02 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook) | 2026-11-19 | Measurement record |
| 7 | `verification-results-fpolicy-s3ap-and-session.md` | Observability | Measured 2026-08-26 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/verification-results-fpolicy-s3ap-and-session.md) | 2026-10-08 | Measurement record |
| 8 | NFSv4.1 file-access audit measurement | Observability | Measured 2026-10-12 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations) | 2026-11-18 | Measurement record (once) |
| 9 | Aggregate JSON of the measurements (`benchmarks/forensics/results/`) and the README of the measurement scripts | This repository | Dates of the measurements in the text | [README](../../benchmarks/forensics/README.md) | Dates of the measurements in the text | Measurement record |
| 10 | AWS Price List API (service `AWSCloudTrail`, ap-northeast-1) | AWS | API response | No URL | 2026-11-28 | documented |
| 11 | Recovery measurement results | This repository | Dates of the measurements in the text | [recovery-measurement-results.md](recovery-measurement-results.md) | Dates of the measurements in the text | Measurement record |

Numbers 5 to 8 cite only the name and date of the record in each repository; check the content of the record in that repository.
