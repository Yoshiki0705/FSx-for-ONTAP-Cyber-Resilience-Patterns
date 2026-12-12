# After a compromise, the evidence that answers who, what and when is kept by different sources on each access path, and the preservation time and the correlation window are values you set from measurements in your own environment

> **Summary**: This is the adoption guide for the third pillar, forensics. It covers: (1) which evidence source keeps what on each access path, and what it leaves out; (2) how to enable each source, and its side effects; (3) how to correlate the timestamps of several sources; (4) how to preserve evidence on the data side, and how long that takes; (5) how to handle records and personal data; (6) how to write a decision record for a recovery point; (7) how to use the KEV `forensicTriage` field; (8) how to choose among ways of collecting evidence. Every number comes from measurements on one verification file system in the Tokyo Region; the [measurement results](forensics-measurement-results.md) give the environment and the counts. This document does not copy those tables. What was not measured is stated as not measured.

## Parameters to decide

This table collects the values you set in your own organisation before production use. "Value in this repository" gives the value in this repository's documents and code, with the environment for measured values. A row with no value is yours to decide.

| Parameter | Value in this repository | How to decide | Where to set it | Check before production |
|---|---|---|---|---|
| Paths to audit (NFS, SMB, S3 Access Points, management plane) | The path table (main text). S3 Access Points use both the ONTAP audit and CloudTrail | Against the requirements you need to keep, read the "What has no record" column per path, and cover missing paths with another source | ONTAP audit, trail, management-plane forwarding | Run one test operation on each path and check that records appear and which operations leave none (HeadObject, `chmod`) |
| `-events` of `vserver audit` | Not stated. The ONTAP defaults are `file-ops`, `cifs-logon-logoff` and `audit-policy-change` ([vserver audit create](https://docs.netapp.com/us-en/ontap-cli/vserver-audit-create.html)) | Choose from the operations you want to investigate (read, write, delete, ACL change, SMB logon) | `vserver audit create`, `modify` | Check with `vserver audit show -instance` |
| `-format` | The runbook example uses `evtx` (the ONTAP default). This measurement used XML (environment table of the [measurement results](forensics-measurement-results.md)). The EVTX time notation comes only from the SMB prior record | A form your analysis tools can read | `vserver audit create` | Record one NFS read in the chosen format and check the time notation and fields. The record fields for NFS and S3 Access Points were not measured in EVTX |
| NFSv4 audit ACE and NTFS SACL | The NFSv4 audit ACE used in the measurement is `nfs4_setfacl -a U:fdSF:EVERYONE@:rwaDdxtT <path>` (`benchmarks/forensics/ops_forensics.py`). No NTFS SACL value is stated | For an exfiltration investigation, apply read-type access rights for both success and failure, with inheritance. Choose the paths from your data classification | The file side (NFSv4 ACL, NTFS SACL), with the ONTAP CLI or REST and an NFS client | Files before the entry is applied are not recorded, so note the date you enabled it. Check inheritance |
| Rotation (`-rotate-size`, `-rotate-schedule-*`) | `-rotate-size 100MB` (runbook and measurement). Time-based rotation requires `-rotate-schedule-minute` (NetApp documentation) | Choose the largest size for which the wait before records reach the destination (rotation size ÷ the rate at which the audit log grows) stays within the delay you can accept in starting an investigation. If you use rotation to watch for a surge of reads, combine it with time-based rotation (the time interval then caps the wait) | `vserver audit create` | Measure how long 100 MB takes to fill at your production read volume. The automatic interval was not measured |
| Retention (`-rotate-limit` or `-retention-duration`) | The runbook example and the measurement use `-rotate-limit 0`. The two are mutually exclusive, and 0 (`0s`) deletes nothing | 0 on an SVM in scope for preservation. If finite, copy the files out before every rotation | `vserver audit create` | Client access stops when the volume fills (Hub record). Apply the runbook's [capacity rule](../runbooks/data-exfiltration-response.md#容量の規則--capacity-rule) |
| Audit log destination (volume size, location, access limits) | `vol_audit_prod`, default 1024 MiB (`ProductionAuditVolumeSize`). The measurement used 10 GiB | Remaining days = free capacity ÷ daily growth (the runbook's capacity rule). Free capacity is the volume size minus the used space | CloudFormation (volume), ONTAP CLI, export policy and share ACL, CloudWatch alarm | Set the alarm to fire when the remaining days fall below the days you need to finish copying the logs out, plus a margin you choose. The I/O impact of enabling audit was not measured |
| What the management audit covers | Changes and CLI `show` are recorded, REST `GET` is not. Enabling audit of reads returned HTTP 403 with `fsxadmin` (1 run) | If you need a record of reads, decide whether to add another means (such as source records in a SIEM) | The ONTAP management plane | Check that you can live with reads not being recorded |
| Forwarding the management audit log | 1 run, no server verification. Arrival was 3.0 to 8.1 seconds after the call returned (20 calls, 1 run) | Retention, search permissions and cost at the destination (the ingestion unit price was not retrieved) | `cluster log-forwarding` (cluster-wide) | Measure a configuration with server verification separately. Other sessions' management operations are forwarded too |
| Kind and scope of the CloudTrail trail | One existing trail recorded S3 Access Points data events. The selector content was not recorded. The `resources.type` for FSx data events is `AWS::FSx::Volume` (AWS documentation) | Decide which access points to record and whether to record management events | CloudTrail advanced event selectors | Read the selectors with `aws cloudtrail get-event-selectors`, then `GetObject` one test object and check `resources` |
| CloudTrail destination separation and retention | Not stated. Whether the measured trail's destination was separated from the production administrators was not recorded. Event history holds only 90 days of management events (AWS documentation) | Decide whether the destination bucket sits in an account other than the production administrators', and whether lifecycle and object lock are needed (S3 Object Lock was not measured) | S3, trail settings | Check that the destination bucket policy denies writes from production administrators |
| Log file integrity validation (`validate-logs`) | Enabled. 8 of 8 digest files and 193 of 193 log files were valid (2026-11-28, 1 run). Digests are hourly (AWS documentation) | Run it at the delivery location, before copying, after the digest that covers the period has arrived | Trail settings, AWS CLI | `validate-logs` applies only at the delivery location, so add a SHA-256 list of the logs and digests for the copy |
| Inputs of the window formula (resolution, maximum difference, wait) | The formula is in the main text. the windows are 2.66 s (n=64) for S3 Access Points operations (CloudTrail and the ONTAP audit, two sources), 0.0107 s (n=40) for NFS writes (audit log and file mtime), 2.69 s (n=40) for FSx tag changes (middle of the call interval and CloudTrail), 3.026 s (n=40) for management `PATCH` (middle of the call interval and the management audit log) and 2.966 s (n=40) for Snapshot creation (middle of the call interval and the creation time). The wait is in the table of the main text | In your environment, record the same operation in two sources and take 20 or more differences. The maximum is not an upper bound | An operating procedure | Until you have measured, use a wider window and do not raise `basis_tier` |
| Reference clock and offset record | The service owner decides the reference. The client was required to have a chrony correction within 50 milliseconds. The ONTAP NTP reference was one entry (1 read) | Record the clocks of ONTAP, the client and your terminal once at the start of preservation | An operating procedure (Phase 2 step 0 of the runbook) | Add the correction to the window. Convert the display time zone to UTC |
| Lock on the preservation Snapshot | No lock in the measurement. A lock cannot be undone and was not run | The decision table "Deciding whether to use a locked snapshot" in the main text | ONTAP (`volume snapshot create`), Amazon FSx API `CreateSnapshot` | If you lock, get approval for the expiry and the side effect (no revert to an earlier version [E-057]) |
| Preservation FlexClone and its export policy | Read-only export policy, `ro,nosuid,nodev,noexec` | Allow reads from the investigation terminal's IP only | ONTAP (export policy), investigation terminal | Check that a write mount from another host is refused |
| Read limit and time of day (S4 and S6) | The formula uses 64 MiB/s. The measurement had no limit and read at 299 MiB/s or more | A value at which the peak normal throughput utilization of the file system under investigation (CloudWatch `FileServerDiskThroughputUtilization` and `NetworkThroughputUtilization`), plus the investigation's reads, does not exceed 50%. The formula in the measurement uses 64 MiB/s (50% of the 128 MBps throughput capacity) | The tool that builds the list, the client | The duration with reads held down was not measured. Measure 10 GiB in your environment |
| Where the handling record is kept and where the last-line hash is pinned | Two places: a separate volume and outside the file system. A volume tag is unsuitable because administrators can change it | Choose a place a principal other than the volume administrator can write to | An operating procedure | Reproduce detection of a deleted last line in your environment |
| Retention period and read permission for personal data | Not stated. The service owner decides with their legal contact | Decide with your legal contact (this document does not) | An operating procedure | Write the deletion procedure for after the retention period in the handling record |
| Using KEV `forensicTriage` as a preservation trigger | `Yes` marks the start of S1 to S3. `No` and a missing field are not read as "not needed" | Decide by whether BOD 26-04 applies to you or by your own policy | An operating procedure | The catalogue was retrieved once, with no history. Following changes in the value is unconfirmed |

## Scope of the third pillar and the legal boundary

The third pillar covers five things: which evidence remains on each access path; how to preserve evidence on the data side after a compromise; how to correlate the timestamps of that evidence; how to write the decision record for a recovery point; and how to use the KEV `forensicTriage` field. Collecting evidence from compute (memory, processes, OS logs) is out of scope, and this document gives no procedure for it.

This document is governance guidance. It is not a legal, compliance or regulatory judgement. It does not state whether evidence is admissible, what statutory retention periods apply, or whether authorities or other parties must be notified; the service owner decides those with their own legal contact. Where this document says "evidence preservation", it means the name of a procedure this project provides (copying data and recording SHA-256 values), and following the procedure does not guarantee that the result is admissible as evidence. If AI output is used in an investigation, it is an assistive signal, not the final decision.

The table below separates what this pillar decides from what it does not.

| Category | Content | Who decides |
|---|---|---|
| This document sorts out | The evidence source for each path, how to enable it and its side effects, how to correlate timestamps, the data-side preservation procedure and its duration, how to write a decision record | This project (within what was measured) |
| The service owner decides | Which paths to audit, how long and where to keep evidence, which clock is the reference, which workloads are in scope for preservation, who may touch the evidence | The service owner |
| Decided with a legal contact | Admissibility, statutory retention periods, whether to notify | The service owner and their legal contact. This document does not state them |
| Out of scope | Collecting evidence from compute | A separate procedure of the service owner |

The table below separates, for each record, who can obtain it and how this document treats it. For how to approach a compute investigation, see the [AWS Security Incident Response Guide](https://docs.aws.amazon.com/whitepapers/latest/aws-security-incident-response-guide/welcome.html).

| Record | Who can obtain it | Treatment in this document |
|---|---|---|
| CloudTrail Amazon FSx API calls | AWS records them and you preserve them | The path table and the preservation procedure |
| ONTAP file-access audit, management audit log | You enable and preserve them | The enabling and preservation procedures |
| AWS-internal data movement | An AWS record that you do not hold | Not covered |
| Compute memory, processes, disk | You | Out of scope |

The pillar is mapped to SEC10-BP03 (Prepare forensic capabilities) of the AWS Well-Architected Framework. The mapping table is in the [best-practice IDs](cyber-resilience-framework-mapping.md#best-practice-ids) section of the framework mapping and is not copied here. The threat types considered are in the "Threat Types Considered" section of that document.

The first pillar only displays the KEV `forensicTriage` value in an Issue, and the second pillar restores from a recovery-point decision record. The third pillar writes the decision record and hands it to the second pillar. The direction follows the [programme document](cyber-resilience-programme.md#the-three-pillars) and is not changed here.

## Evidence by access path

One table sets out, for each path, what each evidence source records and what it leaves out. Unless stated otherwise, dates and environment are 2026-11-25 to 11-30 (UTC), ONTAP 9.19.1P4, one first-generation SINGLE_AZ_1 file system. The basis column is worded as in [how the basis column is worded](forensics-measurement-results.md#how-the-basis-column-is-worded) in the measurement results. "Prior records" means measurement records published by the Hub and Observability repositories. An index that points to where NFS and SMB records live is the Hub's [locator of confirmed results](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/11c405bc88386ab89353722187e5b6a9fc9f0fbf/docs/ja/reference/verification-evidence-locator.md) (Japanese only).

The figure below puts where each path's record lands and the correlation window for each pair of sources on one page. Its content is in the next table, "Table of evidence by path", and in the table in [correlation window](#correlation-window). A dash means no measured value is given for that pair.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/forensics/forensics-record-landing-en-dark%402x.png">
  <img src="../images/forensics/forensics-record-landing-en%402x.png" alt="Where four paths (NFS, S3 Access Points, the ONTAP management plane and the AWS control plane) are recorded among the ONTAP file-access audit, AWS CloudTrail and the ONTAP management audit log, and the correlation window for each pair of sources. The content is in the table below and in the correlation-window table." width="920">
</picture>


### Evidence by path

| Path | Evidence source | What is recorded | What has no record | Time notation and resolution | Basis |
|---|---|---|---|---|---|
| NFS | ONTAP file-access audit | Create, write, read, rename, delete. The UID and client IP were present. With NFSv4.1, a read refused for an unprivileged UID left a failure record | `chmod`, `chown` and `stat` had no record with NFSv3 or NFSv4.1. A refused read over NFSv3 left no record of the operation or the failure. Files that existed before the audit ACE was applied were not inherited in the prior record | UTC. The difference from the middle of the call is in milliseconds | Same in all 4 runs (confirmed under the stated conditions, 2026-11-26). The NFSv4.1 refusal differs from the prior record's 3 runs, and the difference in conditions was not reconciled. Whether the audit ACE carried a failure flag in this measurement and in the prior record was not compared either. If you need records of refused reads, apply a failure flag in your environment and check |
| NFS and SMB | FPolicy | Notification of NFS and SMB operations | Operations through S3 Access Points do not reach it [E-015]<!-- spoke-checked: e-015 --><!-- spoke-checked: protocol --> | None | Quoted from a prior record. Not measured again |
| SMB | ONTAP file-access audit | Operation, user name, client IP | Everything except the first read and first write per object [E-019]<!-- spoke-checked: e-019 --> | EVTX has `+00:00` and 6 fractional digits (prior record) | Quoted from prior records (2026-08-26 and 09-01, ONTAP 9.18.1P3D1). SMB on an SVM joined to Active Directory was not measured here |
| S3 Access Points | ONTAP file-access audit | File name, operation, offset, byte count, `Source`. Writes, reads, listings, deletes | The requester's identity [E-018]<!-- spoke-checked: e-018 -->. HeadObject, GetObject on a missing key and GetObject refused by IAM have no record | UTC | Same in all 4<!-- p6:fm1-ap-probe-head-unix-s3-access-point:n --> runs (confirmed under the stated conditions, UNIX and NTFS configurations, 2026-11-25) |
| S3 Access Points | CloudTrail data events | IAM principal (type of `userIdentity`, session context), source IP, key, `resources` including the access point, outcome (HTTP status, `errorCode` for 404 and 403), `startTime` and `endTime` in `additionalEventData`. HeadObject, 404 and 403 were also recorded | The final user when a service role makes the call. The file offset was not among the observed fields | `eventTime` has 1-second resolution. `startTime` and `endTime` are in milliseconds (a field absent from the AWS documentation; observed only). From `eventTime` to the creation of the log file: 136.0<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:min --> to 294.0<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point@cloudtrail_delivery_seconds:max --> seconds (minimum and maximum over 20 groups) | Same in all 4 runs (confirmed under the stated conditions). Reading the existing logs over 2 ranges showed the same 8 event types |
| S3 Access Points | ARP | Detection of write-type activity | Exfiltration that only reads [E-012]<!-- spoke-checked: e-012 --> | None | The documented detection conditions of ARP are write-side behaviours, and no documented condition fires on reads alone. A read-only NFS workload raised no detection (once); reads through S3 Access Points were not tested |
| ONTAP management plane | Management audit log (the REST counterpart of `security audit log`) | REST changes (`PATCH`, Snapshot creation) and the CLI pass-through `show`. Fields include `user`, `location`, `state`, `application` | A REST `GET` has no record (4<!-- p6:fm3-mgmt-audit-read-get-rest:n --> runs). Successful logins of the test management account: 0 of 8 | With `+09:00`, 1 second | Changes, `show` and `GET`: same in all 4 runs (confirmed under the stated conditions, 2026-11-26). Logins: hypothesis (whether EMS grew differed between runs) |
| ONTAP management plane | EMS | The event log. Events grew in all 4 rounds, from 4 to 11 types per round | Which operation produced which event was not measured | With `+09:00`, 1 second | 4 rounds measured. The correspondence was not measured |
| ONTAP management plane | Forwarding the management audit log to CloudWatch Logs | Time, node, source, user, method and URL, request body, status. 20 of 20 arrived (3.0 to 8.1 seconds from the call's return to arrival) | Not measured | Seconds to arrival are in the left column | Hypothesis (one run, a configuration without server verification; not reproduced). The Observability record states that this path is under verification |
| AWS control plane | CloudTrail management events | FSx API calls (tag changes). `eventTime`, `requestParameters`, `sourceIPAddress`, `userAgent`, `userIdentity` | A Snapshot created through the ONTAP REST did not appear here [E-063] (one run, ONTAP 9.19.1P4, ap-northeast-1, 2026-12-07; results in "Results of comparing Snapshot creation through the FSx API and ONTAP REST"). REST changes other than Snapshot creation were not measured | `eventTime` has 1-second resolution. Difference from the middle of the call: -0.33 to 0.69 seconds | Same in all 4 runs (confirmed under the stated conditions). The time difference is from one run of 20 operations |

### Which source answers "who"

- NFS: the ONTAP file-access audit answers with the UID and client IP. Mapping a UID to a person is decided in the service owner's identity system.
- SMB: the ONTAP file-access audit answers with the user name and source. It covers only the first read and first write per object [E-019].
- S3 Access Points: the ONTAP audit does not record the requester [E-018]. CloudTrail data events answer with the IAM principal. Whether the principal is the end user or a service role depends on how the caller is built. In the S3AccessPoints-Serverless portal, CloudTrail records the access point's IAM role as the caller, and that role is the same for every user. You can tell that a file was read, but who asked is found in a separate record (an audit table that holds the Cognito user) ([comment in backend.ts](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns/blob/main/solutions/amplify-portal/amplify/backend.ts), read on 2026-12-05).
- ONTAP management plane: the `user` field of the management audit log answers.
- AWS control plane: `userIdentity` and `sourceIPAddress` in CloudTrail management events answer.
- Callers that run with AWS IAM agent and workload identity (preview, announced 2026-12; the announcement lists Amazon EKS, Amazon Bedrock AgentCore Runtime and Amazon Bedrock AgentCore Gateway): the AWS documentation says CloudTrail events for the calls such a workload makes carry `userIdentity.onBehalfOf` with `subject`, `issuer` and `workloadIdentityTemplateArn`, so several workloads that share one IAM role can be told apart ([logging and monitoring](https://docs.aws.amazon.com/IAM/latest/UserGuide/workload-identity-logging-monitoring.html), [announcement](https://aws.amazon.com/about-aws/whats-new/2026/12/aws-iam-agent-workload-identity/)). The same page says CloudTrail Event history has no filter for `onBehalfOf`. As alternatives, start from the `AssumeRole` event and follow its access key ID, or query a trail in CloudWatch Logs Insights; neither was tried here. This item rests on the AWS documentation and the announcement only. Not measured here: this repository did not use these identities, and whether CloudTrail data events for FSx for ONTAP S3 Access Points carry the field is not measured.

### What to look at when investigating the management plane

The table below sets out, per kind of operation, which source to look at. Sending `PATCH /api/security/audit` once with the value just read, as `fsxadmin`, was refused with HTTP 403 (ONTAP 9.19.1P4, 2026-11-26, 1 run, hypothesis). The role table (9.18.1P6, retrieved 2026-11-04) lists `security audit` as `readonly` for `fsxadmin`. For that reason, the request to enable audit of reads was refused on this file system, and read operations may stay unrecorded by default. Other ways to enable it were not measured.

| Kind of operation | Source to look at | Requester identity that remains | What does not remain |
|---|---|---|---|
| ONTAP REST change (`PATCH`, Snapshot creation) | Management audit log | The `user` field. The source field is `location` | Values before and after the change were not measured |
| CLI pass-through `show` | Management audit log | The `user` field | Recorded in 4 of 4 runs. Other commands were not measured |
| ONTAP REST `GET` | No record in the management audit log (4 runs) | None | The record of the read itself |
| Management login | Management audit log (failures: 3 of 3), EMS | The `user` of a failed login | Successful logins: 0 of 8. The match with EMS is a hypothesis |
| FSx API change (tag) | CloudTrail management events | `userIdentity`, `sourceIPAddress` | An ONTAP REST Snapshot creation did not appear [E-063] (one run; next subsection) |

### Results of comparing Snapshot creation through the FSx API and ONTAP REST

One Snapshot without a lock was created through the Amazon FSx API (`CreateSnapshot`) and one through ONTAP REST (`POST /api/storage/volumes/{volume.uuid}/snapshots`), and then CloudTrail management events and the ONTAP management audit log were read. One run per path (n=1); not reproduced. Conditions:

- ONTAP 9.19.1P4, ap-northeast-1, 2026-12-07 (UTC), one SINGLE_AZ_1 verification file system.
- Two Snapshots with no lock and no expiry were created on a disposable 1 GiB volume, and the volume was deleted after the measurement.
- The REST call was made as `fsxadmin` (through an SSM port forward). The FSx API call was made with an IAM Identity Center (SSO) role.
- CloudTrail was queried with `lookup-events` by event name, by resource name, and by the `fsx.amazonaws.com` event source over a window from about 6 minutes before the first call to about 23 minutes after the second. The audit log was read with `GET /api/security/audit/messages` over a time range.

| Call path | CloudTrail management event | ONTAP management audit log |
|---|---|---|
| FSx API `CreateSnapshot` (16:21:16Z) | Recorded. `eventName` was `CreateSnapshot`, `eventSource` was `fsx.amazonaws.com`, `userIdentity.type` was `AssumedRole`, `sourceIPAddress` was a public IP address, `managementEvent` was true and `readOnly` was false. `requestParameters` held only `clientRequestToken` and `volumeId`; the Snapshot name was not in it. The Snapshot ID is in `responseElements` | Recorded. The FSx service called ONTAP REST: `application` was `http`, `user` was `FSx-resource-management`, `role` was `fsxadmin`, `location` was a public IP address. `input` was `POST /api/storage/volumes/<uuid>/snapshots` with a body whose `comment` is the FSx Snapshot ID, followed by a `PATCH` of `comment`. `state` appeared as two rows, `pending` and `success` |
| ONTAP REST `POST` (16:21:29Z, HTTP 202) | Not recorded [E-063]. In the `fsx.amazonaws.com` events up to about 23 minutes after the call, the only Snapshot creation was the FSx API one. Lookups by resource name (volume ID, Snapshot name) also returned 0 events | Recorded. `application` was `http`, `user` was `fsxadmin`, `role` was `fsxadmin`, `location` was a private address (the bastion at the end of the port forward). `input` was `POST /api/storage/volumes/<uuid>/snapshots : {"name":"u1e-rest-..."}`. `state` appeared as two rows, `pending` and `success` |

- CloudTrail showed 0 events about 40 seconds after the FSx API call, and 1 event at the next check about 3 minutes 15 seconds after it. The checks were about 2.5 minutes apart, so the delay is only known to lie between 40 and 196 seconds.
- `GET /api/security/audit` returned `false` for `cli`, `http` and `ontapi`. The REST `POST` was recorded anyway. In this observation the setting controls recording of reads (`GET`), not of changes.
- The Snapshot created through the FSx API was listed by ONTAP REST. The one created through REST was not in `aws fsx describe-snapshots` within 1 minute of the call; at a check about 24 minutes later it was listed as `AVAILABLE` with an FSx Snapshot ID and its name. The time it appeared was not measured. After it was deleted through ONTAP REST, it stayed in the FSx list for about 2 minutes, and `aws fsx delete-snapshot` removed it.
- Who created a Snapshot through ONTAP REST cannot be traced in CloudTrail [E-063]; use `user` and `location` in the management audit log. For an FSx API creation, CloudTrail `userIdentity` answers which IAM principal called, and `FSx-resource-management` in the audit log answers who executed it on the ONTAP side. Match the two records by `eventTime` (1 second) and the audit log `timestamp` (`+09:00`, 1 second).
- Not measured: repeat runs, Snapshots with a lock, roles other than `fsxadmin`, CloudTrail delivery times finer than the 2.5-minute checks, and trail logs in S3.

### Gaps that do not fit the path table

- SMB audits only the first read and first write per object [E-019]. The number of successive reads cannot be counted from the audit log.
- When the volume that holds the audit log becomes full, client access stops (Hub record, ONTAP 9.18.1P3D1, 2 runs). This is a side effect of enabling audit and is in the next section.
- Access before audit was enabled leaves no record. Enabling audit after a KEV notification does not bring back the earlier access.

## Enabling each evidence source and its side effects

The table below sets out, per evidence source, whether a procedure to enable it exists and its side effects. The procedure for the ONTAP file-access audit is in the Cyber [data-exfiltration runbook](../runbooks/data-exfiltration-response.md), in the section "Enabling auditing on svm-prod", and is not copied here.

### Enabling and side effects by source

| Evidence source | How to enable | Side effects and cost | Basis |
|---|---|---|---|
| ONTAP file-access audit (NFS, SMB, S3 Access Points) | `vserver audit create` (XML, destination volume, rotation) and `enable`. In addition, apply a SACL on NTFS-style volumes or an NFSv4 audit ACE on UNIX-style volumes. It is configured with the ONTAP CLI or REST, and the CloudFormation SVM and volume resources have no property that creates an audit configuration [E-022]<!-- spoke-checked: e-022 --> | Capacity of the destination volume. Client access stops when it is full (Hub record). This measurement ran with XML, 100 MB rotation and no deletion (`-rotate-limit 0`). `-rotate-limit 0` deletes no old file, so you need to monitor the destination's utilisation and copy files out before it fills (the runbook's [capacity rule](../runbooks/data-exfiltration-response.md#容量の規則--capacity-rule)). The ONTAP default of `-format` is EVTX. Rotation follows `-rotate-size` or time-based `-rotate-schedule-*` (`-rotate-schedule-minute` is required), and records do not reach the destination until the next rotation. The I/O impact of enabling audit was not measured | Records checked in 4 runs (FM1, FM2). Exhaustion of the destination is quoted from a prior record |
| CloudTrail data events | Record S3 Access Points data events through the trail's advanced event selectors. This measurement read 1 existing trail and did not create one. The selector content of the trail it read was not recorded. AWS documentation gives `AWS::FSx::Volume` as the `resources.type` for FSx data events. The `resources` of the measured events held `AWS::FSx::Volume`, `AWS::S3::AccessPoint` and `AWS::S3::Object`. To check whether your trail records them, `GetObject` one test object and read `resources` | Data events cost 0.000001 USD each (AWS Price List API, service AWSCloudTrail, ap-northeast-1, 2026-11-28). Unit prices change by Region and over time, so check the Price List on the day. The monthly amount is the monthly number of data events × 0.000001 USD (when delivering to S3; the S3 storage charge is separate). Delivery to CloudWatch Logs is charged separately. Take the count from your own measurement. Delivery takes minutes after `eventTime` | The unit price is an AWS API response. The delivery delay is from 4 runs |
| Management audit log | Changes were recorded by default. `security audit modify`, which would enable auditing of reads, is not in the list of commands `fsxadmin` can run (9.18.1P6, retrieved 2026-11-04) | Reads may leave no record (section above). Routes through other roles or AWS Support were not measured | The list retrieval, and 1 refused `PATCH` |
| EMS | Events are produced by default. There are 0 notification destinations, and creating one was outside the approved scope | Creating a destination was not measured. Reading the notification history needs a destination to be named, and there are 0 destinations, so its content was not read | 1 read |
| Forwarding the management audit log to CloudWatch Logs | Create a `cluster log-forwarding` entry. It is a cluster-wide setting, and records of other sessions' management operations also flow to the destination. The first attempt was refused both with a DNS-name destination (the cluster could not resolve the private DNS name) and with an IP-address destination over unencrypted TCP (the connection check was refused). The second attempt, with the destination given as an IP address, `-force`, and encrypted TCP without server verification, was created | The unit price was not retrieved. The destination and surrounding configuration were deleted after the measurement | Hypothesis (one run). The Observability [configuration record](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/architecture-evolution-syslog-vpce.md) states that it was under verification on 2026-06-28 |

> **Security note**: The destination was created with encrypted TCP and no server verification. The traffic is encrypted, but it was not checked that the destination is the intended endpoint. Before using this in production, measure a configuration with server verification enabled.

### Order of enabling and preparation

- Enable audit before you suspect a compromise. Enabling it after a notification leaves no record of earlier access.
- Before rotating, check the usage of the destination volume. For a finite retention count, keep (rotation size × number retained + the space Snapshots hold) below the volume size. The runbook gives the estimate.
- On an SVM in scope for preservation, set `-rotate-limit 0` if you want to avoid deletion by rotation count. `-rotate-limit 0` keeps growing until the volume is full, so you need a utilisation alarm and an estimate of the remaining days from the growth (the runbook's capacity rule). The service owner decides the threshold and the retention length.
- How long ONTAP keeps the management audit log and EMS was not measured. When you suspect a compromise, move them out before containment (Phase 2 step 5 of the runbook).
- Retrieve the ONTAP file-access audit through the REST file API, and compare the retrieved byte count with the file size on the ONTAP side before counting records. When you read it over NFS, remount just before or use `noac`.
- Run CloudTrail log file validation (`validate-logs`) after the next digest has arrived. In the measurement, 8 of 8 digest files and 193 of 193 log files were valid (2026-11-28, one run, not reproduced). That validation read the delivery bucket and does not apply to a copy. The AWS CLI validates files at the location where they were delivered, so run it at the source before copying and record the result in the handling record; after copying, show integrity with a SHA-256 list of the logs and digests.

> **Cost note**: Cost is written as an amount only where a unit price and its assumptions can be stated. The only amount in this document is the unit price of CloudTrail data events. Check the unit prices for CloudTrail Lake, CloudWatch Logs ingestion and added SSD in the Pricing API on the day.

## Matching timestamps across sources

To put records of several sources in time order, you need to know each source's time notation, resolution and clock origin, and to measure the difference between two sources that record the same operation. The values are in the [time section](forensics-measurement-results.md#fm4-time) of the measurement results; this section explains how to read and use them.

### Time notation and clock origin by source

| Source | Notation | Resolution | Clock origin |
|---|---|---|---|
| ONTAP cluster time (`cluster date show`) | A string with a time zone | 1 second | The cluster's NTP. The NTP reference was 1 entry, the link-local address of the time-sync service that AWS documents (1 read). The `fsxadmin` list has no create or modify for NTP servers (9.18.1P6, retrieved 2026-11-04) |
| ONTAP file-access audit log | UTC. In the prior records, XML has 9 fractional digits and EVTX has `+00:00` and 6 digits. The digits are notation granularity; accuracy is separate | The difference from the middle of the call is in milliseconds | Same as above |
| Management audit log, EMS | With `+09:00` | 1 second (0 of 40 EMS events had a fractional part) | Same as above |
| Snapshot creation time | 1-second steps | 1 second | Same as above |
| CloudTrail `eventTime` | UTC | 1 second | The time the request completed, derived from the clock of the host serving the API endpoint. AWS services generally set their clocks with NTP (stated in AWS documentation, 2026-11-19). The documentation gives no accuracy figure |
| CloudTrail `startTime` and `endTime` | Epoch milliseconds | 1 millisecond | Same as above. A field absent from the AWS documentation; observed only |
| Client clock | chrony (Amazon Time Sync Service) | Milliseconds | AWS. Before each test the absolute correction had to be within 50 milliseconds. These 50 milliseconds are not included in the window values below. In production, add the `chronyc tracking` correction to the window |
| Maintainer's terminal | macOS time sync | Milliseconds | The terminal. The difference from ONTAP time was measured once: -54.6 milliseconds (round trip 61.0 milliseconds), a reference value below the resolution. Not used in the production correlation procedure |

The `fsxadmin` list has no command that changes the ONTAP cluster time reference. When the clock origin is set on the AWS side, the service owner chooses the reference clock. The `+09:00` of the management audit log and EMS is the value on this verification file system (ap-northeast-1). In another environment, check the display time zone with `cluster date show` and convert to UTC before correlating. Who decides the cluster time zone (your setting or an AWS default) was not checked. The clocks of an AD domain controller and a Windows client are outside this measurement, because SMB on an AD-joined SVM was not measured.

### Correlation window

The window is set by the following formula.

`window = max(|time of source A − time of source B|) + (resolution of A + resolution of B)`

The maximum is the maximum of the n observations measured in this environment, and it is not an upper bound. For a pair with fewer than 20 observations, and for a pair that was not measured, write the formula only and no value. For the pairs with one recording source (FSx tag change, management `PATCH`, Snapshot creation), B is the middle of the call interval and the difference is "source time − middle of the call interval". The table below gives the values from the measurement results. Unit: seconds. Dates: 2026-11-25 to 11-29 (UTC). The values are for one verification file system and one client.

| Pair of sources | n | Maximum absolute difference (s) | Sum of resolutions (s) | Window (s) |
|---|---|---|---|---|
| S3 Access Points operations: CloudTrail and the ONTAP file-access audit log | 64 | 1.66 | 1.00 | 2.66 |
| NFS write: ONTAP file-access audit log and the file mtime | 40 | 0.0097 | 0.0010 | 0.0107 |
| FSx tag change: middle of the call interval and CloudTrail `eventTime` | 40 | 0.69 | 2.000 | 2.69 |
| FSx tag change (4 runs in the management-plane measurement) | 4 | 0.5 | 2.0 | Formula only (n is below 20) |
| Management `PATCH`: middle of the call interval and the management audit log (20 operations in the evening and 20 in the morning) | 40 | 2.025 | 1.001 | 3.026 |
| Snapshot creation: middle of the call interval and the Snapshot creation time (20 operations in the evening and 20 in the morning) | 40 | 1.965 | 1.001 | 2.966 |
| Pairs not listed above (CloudTrail `eventTime` and the management audit log `timestamp`, and others) | n/a | n/a | Includes a source with 1-second steps | Formula only. The difference between the two sources themselves was not measured |

The management `PATCH` and Snapshot creation rows come from 20 operations in the evening and 20 in the morning. In each of the two rows, all 40 differences were negative (the source time was earlier than the middle of the call interval), ranging from -2.02<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-evening:min --> to -1.00<!-- p6:fm4-clock-pair-snapshot-snapshot-morning:max --> seconds. The evening and morning minimum, median and maximum each differed by 0.05 seconds or less. The centre of the differences fits half the call duration plus truncation to 1-second steps (median call duration: 2.09 seconds for `PATCH` and 2.07 seconds for Snapshot creation, 20 calls each; the calculation is in the [window section of the measurement results](forensics-measurement-results.md#correlation-window)). These two rows are not the size of a clock offset. The centre of the differences depends on the call duration, so I expect the values to change where calls take a different time (I did not measure with a different duration). Because the source time was earlier than the middle in all 40 cases of each row, you may narrow the search to the range before the middle. In production, search on both sides of the middle and narrow it only after measuring in your own environment.

These values were measured in this environment. In another environment, measure again with the same procedure: record the same operation in two sources and take 20 or more differences. A pair whose call times were saved at 1-second resolution carries an extra error of up to 1 second.

### Wait before records are readable

The wait before records are readable delays the time at which an investigation can start. It is not in the window formula, so add it separately.

| Source | Wait before the record is readable | Basis |
|---|---|---|
| CloudTrail log files | From `eventTime` to the log file appearing in S3: 136.0<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:min --> to 294.0<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point@cloudtrail_delivery_seconds:max --> seconds (minimum and maximum of 20 groups, 2026-11-25) | One day of observation, not an upper bound. Not reproduced |
| CloudTrail digest files | Hourly. Run `validate-logs` after the digest that covers the period has arrived | AWS documentation ([log file integrity validation](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)) |
| ONTAP file-access audit | Not at the destination until the next rotation. After a manual `rotate-log`: 0.20 to 5.65 seconds (the range of the 5 values obtained from 4 attempts each with NFSv3 and NFSv4.1) | [Time until the audit log is readable](forensics-measurement-results.md#time-until-the-audit-log-is-readable) in the measurement results. The automatic interval was not measured |
| Forwarding of the management audit log | 3.0 to 8.1 seconds after the call returned (20 calls) | One run, a configuration without server verification |

### Narrowing in production and when sources seem to disagree

The measurement joined two sources with a unique key per test operation. That join is a way to measure offsets and is not used in production. If a different protocol later reads a file of the same name, matching by file name joins unrelated records. In production, narrow by the window, the path, the kind of operation and a principal mapping table (ONTAP identity to IAM principal). When several candidates remain inside the window, do not pick one; list them all.

At the start of preservation, record the clocks of ONTAP, the client and your terminal once each (Phase 2 step 0 of the runbook). When the sources seem to disagree (the difference exceeds the measured maximum), proceed in this order.

1. Check the client clock's correction and the NTP state (`chronyc tracking`).
2. Read the ONTAP cluster time with `cluster date show` and record the difference from the client clock.
3. Decide whether to use CloudTrail `eventTime` as the reference. The reference clock is the service owner's decision. Write the chosen reference and each source's offset in `clock_source` of the decision record.

## Data-side evidence preservation procedure

This is the procedure for preserving evidence on the data side of FSx for ONTAP after you suspect a compromise. It takes the volatile evidence first. The procedure itself is in the Cyber runbooks (the "evidence preservation" part of [ransomware recovery](../runbooks/ransomware-recovery.md) and Phase 2 of the [data-exfiltration response](../runbooks/data-exfiltration-response.md)). This section gives only the differences from the runbooks, the durations measured, and tamper detection.

### Order of steps and differences from the runbooks

S1 to S8 in the table below are the stages of the measured end-to-end flow. S1 to S3 are the minimum part needed before patching.

| Stage | Operation | Relation to patching | Difference from the runbooks | Phase 2 of the data exfiltration runbook |
|---|---|---|---|---|
| S1 | Take a Snapshot without a retention period of both the data volume and the volume that holds the audit log | Before | The runbook takes a Snapshot with a retention period, only on volumes where snapshot locking is enabled. The measurement used no lock. With locking, ONTAP cannot be reverted to an earlier version while the locked Snapshots remain [E-057]<!-- spoke-checked: e-057 --> | Step 2 |
| S2 | Run `vserver audit rotate-log` and copy the closed audit log | Before | Same. Copy after rotating | Steps 1 and 3 (the runbook rotates first) |
| S3 | Create a FlexClone from the Snapshot, set a read-only export policy, and mount it read-only | Before | Mount with the options `ro,nosuid,nodev,noexec` | Stage S3, which step 3 points to |
| S4 | Build a list of the path, size and SHA-256 of every file in the clone | After | Not in the runbooks. The list format is in the section below | Stage S4, which step 3 points to |
| S5 | Store the list, the text for `sha256sum` and the audit-log copy on a separate volume and outside the file system, and append to the handling record | After | The runbook's chain of custody becomes a chain of one-line JSON records | Step 3 |
| S6 | Compare the clone with the list | After | Not in the runbooks | Stage S6, which step 3 points to |
| S7 | Try to delete the clone's parent Snapshot | Check only | A check in the measurement, not a production step | None |
| S8 | Rotate once more at the end | After | Copy the audit log from after S1 to the end | The end of step 3 (rotate once more at the end of the investigation and copy) |

While a clone existed, ONTAP refused to delete the source Snapshot in 10 of 10 attempts (ONTAP 9.19.1P4, 2026-11-30, REST `DELETE`; 4 at 1 GiB, 4 at 10 GiB and 2 at 100 GiB). The job failed with HTTP 500 and error code 1638555, and the message was `Snapshot "…" of volume "…" in SVM "…" has not expired or is locked.` (names omitted). Deleting a different Snapshot that had no clone succeeded 10 of 10 times (the control). The Snapshots in this measurement had no lock and no retention period. The message does not mention the clone, and I did not read `snapshot show -fields owners`. That the clone is the reason for the refusal is read from the difference from the control, not confirmed from an owner listing. Whether a principal with administrator rights can delete the clone first and then the Snapshot was not tried.

Of the ONTAP documentation, these three pages address the point (I read each in full on 2026-12-08).

- The System Manager classic procedure (ONTAP 9.7 and earlier) says ONTAP refuses to delete the base Snapshot of a clone while the clone uses it ([Delete Snapshot copies with System Manager](https://docs.netapp.com/us-en/ontap-system-manager-classic/online-help-96-97/task_deleting_snapshot_copies.html)). It does not describe the CLI and REST of 9.19.1P4.
- The `volume snapshot delete` documentation says that, unless you give `-ignore-owners` (advanced privilege), the command checks the owner tags before deleting ([volume snapshot delete](https://docs.netapp.com/us-en/ontap-cli/volume-snapshot-delete.html)). This measurement did not try `-ignore-owners`.
- The page that says a Snapshot is not deleted until its expiry is about a locked Snapshot ([Lock an ONTAP snapshot for protection against ransomware attacks](https://docs.netapp.com/us-en/ontap/snaplock/snapshot-lock-concept.html)). This measurement did not run a locked Snapshot.

None of these three pages describes whether an unlocked Snapshot and its FlexClone withstand deletion by a principal with administrator rights. The FlexClone create and split pages and the `volume snapshot show` page (each read in full) did not describe it either. I did not read other pages. The parts the runbooks describe but this measurement did not run (a locked Snapshot, a copy to SnapLock) are statements in ONTAP documentation, not records of execution in this environment.

- A Snapshot without a lock can be deleted when the Snapshot policy rotates generations. This was not tested on a preserved Snapshot. Give it a name outside the policy, and create the clone in step S3. While a clone existed, ONTAP refused to delete the Snapshot in 10 of 10 attempts (error code 1638555; the control, deleting a Snapshot with no clone, succeeded; not reproduced).
- A preservation Snapshot can also be taken through the Amazon FSx API (`CreateSnapshot`). The AWS CLI example is in [Creating a snapshot](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/creating-snapshots.html). In the comparison in the previous subsection (1 run each), the FSx API `CreateSnapshot` was recorded in both CloudTrail management events and the management audit log, and creating one through ONTAP REST was recorded only in the management audit log [E-063]. The two paths also differ in credentials: the FSx API call is authorized by IAM, and the ONTAP REST call needs ONTAP credentials and reachability to the management endpoint. The lock option is described in [Tamperproof Snapshot Configuration](../ontap-native/tamperproof-snapshot.md).
- Whether an investigator's access (an NFS read of the preserved copy) is recorded in the audit log is a step the runbook describes, but it is not among this measurement's groups. Not measured.
- The code that builds the list treats names an attacker can choose (file names, audit-log paths) as hostile input. It does not follow symbolic links, records the kind and the link target string, and keeps names that are not valid UTF-8 in a separate base64 field. The text compatible with `sha256sum` follows the escaping rule for names that contain `\` or a newline, so that `sha256sum -c` can verify it.
- This measurement took the Snapshot (S1) first and rotated (S2) afterwards. The runbook rotates first. Staged records do not reach the destination until rotation (measured), so a Snapshot taken first does not contain them, and the final rotation (S8) covers them.
- Allow reads on the clone's export policy from the investigation terminal's IP only. As checks, record in the handling record that a write mount from another host is refused and that the clone's parent Snapshot has not changed (the creation time in the Snapshot list). This measurement tried deleting the clone's parent Snapshot (S7) but did not test refusal of a write mount.

### Deciding whether to use a locked snapshot

A lock cannot be undone, and ONTAP cannot be reverted to an earlier version while the locked Snapshots remain [E-057]. Such a Snapshot cannot be deleted during the lock period, so the capacity it holds is not released either. How much capacity that adds was not measured. The table puts the inputs to the decision in one place. A role that your organisation defines decides; this document names no person.

| Situation | Lock decision | Reason | Who decides |
|---|---|---|---|
| A management-plane compromise (stolen `fsxadmin` credentials or IAM) is suspected | Use it | A mechanism that protects an unlocked Snapshot from deletion by a principal with administrator rights is not confirmed (previous section) | The role your organisation defines for preservation decisions |
| The management plane is intact and an ONTAP version update is near | Decide after checking that the lock expiry and the update plan do not conflict | The version cannot be reverted while the lock remains [E-057] | Same |
| You cannot decide the lock expiry | Do not use it. Use an unlocked Snapshot and a FlexClone, and write in the handling record that protection from deletion is not confirmed | A lock cannot be undone | Same |

### Duration of the part needed before patching

The table below gives the median of each of S1 to S3. Unit: seconds. Date: 2026-11-30 (UTC). One file system (throughput capacity 128 MBps), one client, synthetic data (random large files). S1 is the Snapshots of two volumes; S3 includes creating the clone, setting the export policy and mounting. The right-hand column adds the three medians; it is not the median of the total.

| Data size | Runs | S1 Snapshot (s) | S2 rotation (s) | S3 clone (s) | Sum of the 3 medians (s) |
|---|---|---|---|---|---|
| 1 GiB | 4<!-- p6:fm5-evidence-flow-1gib-large-file:n --> | 4.15<!-- p6:fm5-evidence-flow-1gib-large-file@s1_snapshot_seconds:median --> | 0.48<!-- p6:fm5-evidence-flow-1gib-large-file@s2_rotate_seconds:median --> | 9.63<!-- p6:fm5-evidence-flow-1gib-large-file@s3_clone_seconds:median --> | 14.26 |
| 10 GiB | 4<!-- p6:fm5-evidence-flow-10gib-large-file:n --> | 4.15<!-- p6:fm5-evidence-flow-10gib-large-file@s1_snapshot_seconds:median --> | 0.76<!-- p6:fm5-evidence-flow-10gib-large-file@s2_rotate_seconds:median --> | 9.65<!-- p6:fm5-evidence-flow-10gib-large-file@s3_clone_seconds:median --> | 14.56 |
| 100 GiB | 2<!-- p6:fm5-evidence-flow-100gib-large-file:n --> | 4.16<!-- p6:fm5-evidence-flow-100gib-large-file@s1_snapshot_seconds:median --> | 2.99<!-- p6:fm5-evidence-flow-100gib-large-file@s2_rotate_seconds:median --> | 9.67<!-- p6:fm5-evidence-flow-100gib-large-file@s3_clone_seconds:median --> | 16.82 |

As the data grew from 1 GiB to 100 GiB, the medians of S1 and S3 hardly changed and the sum of the three steps stayed between 14.26 and 16.82 seconds. S2, the rotation, grew from 0.48<!-- p6:fm5-evidence-flow-1gib-large-file@s2_rotate_seconds:median --> to 2.99<!-- p6:fm5-evidence-flow-100gib-large-file@s2_rotate_seconds:median --> seconds. The 100 GiB value is from 2 runs only and was not reproduced. These seconds are for an unlocked Snapshot; the duration of a locked procedure was not measured.

### Duration of the part that can follow patching, and the formula

S4 to S6 read the whole data set and can follow patching. From the data size V (GiB) and a read speed held to 50% of the throughput capacity, the duration is estimated with the formula below. On a 128 MBps file system, reading at 64 MiB/s (50% of 128 MBps is 64 MB/s, about 61 MiB/s; the formula approximates 1 GiB as 1,024 MiB) gives

`duration (seconds) = V × 1,024 ÷ 64`

The table below sets the formula's value beside the measured medians as a check. S4 and S6 each read the whole data set once.

| Data size | Runs | Formula value (s, one read pass) | S4 list build (s) | S5 store (s) | S6 verify (s) | Sum of the 3 medians (s) | S4 read speed (MiB/s, V × 1,024 ÷ S4) |
|---|---|---|---|---|---|---|---|
| 1 GiB | 4<!-- p6:fm5-evidence-flow-1gib-large-file:n --> | 16 | 1.46<!-- p6:fm5-evidence-flow-1gib-large-file@s4_manifest_seconds:median --> | 21.60<!-- p6:fm5-evidence-flow-1gib-large-file@s5_copy_seconds:median --> | 10.75<!-- p6:fm5-evidence-flow-1gib-large-file@s6_verify_seconds:median --> | 33.82 | 701 |
| 10 GiB | 4<!-- p6:fm5-evidence-flow-10gib-large-file:n --> | 160 | 30.89<!-- p6:fm5-evidence-flow-10gib-large-file@s4_manifest_seconds:median --> | 21.58<!-- p6:fm5-evidence-flow-10gib-large-file@s5_copy_seconds:median --> | 38.98<!-- p6:fm5-evidence-flow-10gib-large-file@s6_verify_seconds:median --> | 91.46 | 332 |
| 100 GiB | 2<!-- p6:fm5-evidence-flow-100gib-large-file:n --> | 1,600 | 342.58<!-- p6:fm5-evidence-flow-100gib-large-file@s4_manifest_seconds:median --> | 21.74<!-- p6:fm5-evidence-flow-100gib-large-file@s5_copy_seconds:median --> | 351.54<!-- p6:fm5-evidence-flow-100gib-large-file@s6_verify_seconds:median --> | 715.86 | 299 |

The check gives the following. Sums were computed from the unrounded values.

- S4 and S6 grew with the data size (S4: 1.46 s at 1 GiB, 30.89 s at 10 GiB, 342.58 s at 100 GiB). The growth was not proportional, and the S4 read speed fell from 701 to 332 to 299 MiB/s. S5 copies the list and the audit log, and took about 21.6 seconds regardless of data size.
- The formula's value is larger than the measured S4 at 10 GiB and 100 GiB, and smaller than the sum of the three steps at 1 GiB. At 1 GiB, S5, which does not depend on data size, accounts for most of the sum.
- The measured S4 read speed (299 to 701 MiB/s) is higher than both the 64 MiB/s the formula assumes and the file system's 128 MBps throughput capacity. This measurement held the writes that generate the data to 64 MiB/s, but put no speed limit on the SHA-256 reads (checked in the source of the client code). The reason the speed exceeded the capacity was not checked. The data was read right after it was written, so the reads may have come from cache (inference, unconfirmed). Reads after an interval, and S4 and S6 with reads held to 50%, were not measured.
- The formula estimates reads held to 64 MiB/s, which is not the condition of this measurement. Treat its value as a planning figure for a held read speed, not as a prediction of the measured values.

### Extrapolation to production scale

The following values are arithmetic from the formula, not measurements (hypothesis). Reading once at 64 MiB/s, 1 TiB takes 16,384 seconds (about 4.6 hours) and 10 TiB takes 163,840 seconds (about 45.5 hours). Because S4 and S6 each read the whole data set, two passes take about 9.1 hours and about 91 hours. In an environment with throughput capacity T MBps, read the formula as `V × 1,024 ÷ (T × 0.5)`. Even a read held to 50% can affect other workloads; that impact was not measured. When you use this at a scale close to production, the service owner decides the read limit and the time of day.

### Handling record and tamper detection

Preservation produces two artifacts. One is a list that holds the path, size and SHA-256 of every file, with a hash of the whole list (`root_sha256`). The other is the handling record: each preservation operation (create, copy, verify, access) is appended as one JSON line, and each line holds the hash of the previous line. Both hashes are the SHA-256 of the object without the hash field itself, written as JSON with keys sorted, no extra whitespace, in UTF-8. This is the same rule as `record_sha256` in the second pillar's recovery-point record. Published examples replace real identifiers with placeholders.

```json
{"seq": 4, "at": "2026-11-20T02:10:40.120Z", "actor_ref": "<actor>", "role": "investigator", "action": "verify", "target": "<manifest>", "target_sha256": "<64 hex>", "prev_sha256": "<64 hex>", "entry_sha256": "<64 hex>"}
```

`actor_ref` is an identifier that the service owner's identity system can resolve, not a personal name. In published material it is replaced with `<actor>`. The record format keeps `actor_ref` because a role name alone cannot show later who touched the evidence. Use the `action` values `create`, `copy`, `verify`, `access`, `transfer` and `release`. The fields for the storage location (`location`), the party it was handed to (`custody_to`, written as an `actor_ref`) and the clock origin (`clock_ref`) are optional; when you add them, include them in the entry's own hash. The tools in this repository emit only the fields in the example above.

The hash shows the internal consistency of the record. It does not show who wrote it, and it does not show that the record sits in append-only storage. Where the record is kept (append-only storage, or copying the hash to a separate system) is the service owner's decision. Signing is not covered (not examined). As a way to pin the hash of the latest line outside the log, one attempt wrote it into a volume tag. The CloudTrail `TagResource` event carried only the resource identifier and not the tag value. The value exists only in the volume's tag, a place a volume administrator can change or delete (one observation, not reproduced).

The table below gives the tamper-detection checks. Changes were made to a working copy of the 5 preserved files and to the in-memory handling record, with an unchanged copy as the control. Each was done once and not reproduced.

| Check | Result |
|---|---|
| Change one byte of a file | Detected |
| Delete a file, add a file | Both detected |
| Delete or rewrite a middle line of the handling record | Both detected |
| Delete the last line of the handling record (last-line hash not pinned outside) | Not detected |
| Delete the last line of the handling record (last-line hash pinned outside) | Detected |

Deleting the last line cannot be detected unless the hash of the last line is pinned elsewhere. The place to pin it, a place a principal other than the volume administrator can write to, needs separate consideration.

## Handling records and personal data

Evidence contains personal information. What to collect and how long to keep it is decided by the service owner with their legal contact.

### Personal information by evidence source

| Evidence source | Personal information it contains | What decides the collection scope |
|---|---|---|
| ONTAP file-access audit (NFS) | UID, client IP, path (file name) | Which volumes get an audit ACE |
| ONTAP file-access audit (SMB) | User name, SID, client IP, path | Which volumes get a SACL, and whether logon audit is included |
| ONTAP file-access audit (S3 Access Points) | Path (file name). The requester is not included | Same as above |
| CloudTrail data events | IAM principal identifier, session name, source IP, key (file name), `userAgent` | Which access points are recorded |
| Management audit log | `user`, `location` (source), the content of the operation (input) | What is sent to a forwarding destination |
| CloudTrail management events | `userIdentity`, `sourceIPAddress`, `userAgent` | The trail's scope |
| Handling record | `actor_ref`, `role`, identifier of the target | Retention period and who may read it |
| List of preserved files | File paths (a file name can contain a user name) | Which volumes are in scope for preservation |

### What to decide and who decides

The table below lists, for each decision, the deciding role and where to record it. Your organisation fills in the roles and places.

| What to decide | Deciding role | Where to record it |
|---|---|---|
| The scope in which to enable audit | The data owner | A location your organisation chooses |
| Retention period and who may read | The legal contact and records management | A location your organisation chooses |
| Running the preservation | Operations | Handling record |
| Checking the preserved evidence | A role other than the one that ran it | Handling record |
| Choice of recovery point | `decided_by_role` in the decision record | Decision record |

### Access to evidence and handling of published material

- Limit access to evidence to investigators. Record the access in the handling record.
- Keep the investigation copy in a place separate from the original volume. Store the preservation artifacts in two places: a separate volume and outside the file system.
- When preservation is triggered by an outside notification such as a KEV entry, the notification asks for a collection record (items collected, source system, date and time, collector's name). The handling record is designed so that names are not typed by hand, so the collector's name has to be looked up from `actor_ref` in the identity system. The service owner decides the retention period and the read permission of the handling record as personal-data handling.
- Do not put raw records (audit logs, copies of CloudTrail log files) in a public repository. Published examples show field names and value types, and replace values with placeholders such as `<principal>`, `<access-point>` and `<ip>`.

> **Security note**: Evidence contains the identifiers of the people who accessed the data, so the evidence itself needs the same confidentiality as the subject of the investigation. Record reads of the preserved copy in the handling record too.

## Writing the decision record

The third pillar records which recovery point to return to and hands the record to the second pillar. The second pillar defines the format, and the machine-readable schema is [`recovery-point-record.schema.json`](../agent/recovery-point-record.schema.json). The schema is the authority for the list of fields, and this section does not copy it. The direction of the hand-over and the calculations from the two records are in the [recovery objectives guide](recovery-objectives-guide.md#hand-over-format-to-the-third-pillar). A decision record is a record with `authored_by: pillar3`.

### How to fill the fields

| Field | How the third pillar fills it |
|---|---|
| `candidates[]` | Build it from the preserved Snapshot and the list of existing Snapshots. `created_at` is the Snapshot creation time (1-second steps). The result of FlexClone pre-screening (`clean`, `suspicious`, `error`) goes in `integrity_checks`, but it is not a forensic finding, and `clean` is not a sufficient condition for recovery. The pre-screening procedure is in the Observability [recovery-point verification guide](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/verified-recovery-point-guide.md). Do not write the result of comparing the preserved-file list in `integrity_checks`: it shows that the evidence copy is unchanged, not what the recovery point contains |
| `chosen`, `decided_at`, `decided_by_role` | The chosen recovery point, the rationale codes (`rationale_codes`) and the data loss accepted. `decided_by_role` is a role name, never a personal name |
| `suspected_compromise_window` | Derive it with the steps in the next section. Required when `before-compromise-window` is a rationale |
| `evidence_refs[]` | References to preservation artifacts: kind (`kind`), reference (`ref`), SHA-256. Write the preserved-file list as `other` with the hash of the whole list. The current `kind` values in the schema have no value that separates the management audit log from CloudTrail data events. Use `other` for the management audit log and write the kind of source in `ref` |
| `preservation` | The truth values of `flexclone_for_forensics` and `snapshot_locked_for_investigation`. With preservation that uses no lock, the latter is false |
| `clock_source` | The reference clock and each source's offset, as decided by the steps in the time section |
| `integrity` | The hash of the record and the hash of the previous record. It shows the internal consistency of the record and does not show who wrote it. Where the record is kept (append-only storage, or copying the hash to a separate system) is the service owner's decision. Signing is not covered (not examined) |

### Deriving the suspected compromise window

Derive `suspected_compromise_window` from the first anomalous record in several sources.

1. For each source, find the time of the first anomalous record (NFS audit log, CloudTrail data events, management audit log, CloudTrail management events).
2. Take the earliest time as the candidate start of the window.
3. Move the start earlier by the correlation window measured in the time section, and move the end later by the same amount. When you use a pair of sources whose window was not measured, take a wider margin.
4. When a source has a gap (a period when audit was disabled), the start of the window is uncertain. Take a wider margin and say so in `chosen.rationale_text` (hypothesis).
5. In `basis_tier`, choose how well the window is supported from the four values in the schema (`documented`, `verified`, `hypothesis`, `open`). Do not choose a strong value when you used a pair whose window was not measured, or a source with a gap.

```json
{
  "suspected_compromise_window": {"start": "2026-12-01T01:00:00Z", "end": "2026-12-01T02:00:00Z", "basis_tier": "hypothesis"},
  "evidence_refs": [{"kind": "other", "ref": "<evidence-manifest>", "sha256": "<64 hex>"}],
  "preservation": {"flexclone_for_forensics": true, "snapshot_locked_for_investigation": false}
}
```

The block above is an excerpt, and every value is arbitrary. Some required fields are left out, so it does not pass schema validation.

### When to write a decision record and when not to

Write a decision record only when a recovery decision is needed. When there is no recovery point to choose, as in preventive preservation after a KEV notification, the handling record and the preserved-file list are the preservation record. Whether to add a form for preservation-only records to the schema is for the second pillar to decide. When several records exist, the `decision_ref` in the second pillar's restore record points to only one: the record that holds the recovery decision.

### Examples of exclusion reasons

A recovery point excluded from the candidates has `excluded` set to true and a reason in `exclusion_reason`. Examples of reasons based on preserved evidence:

- A Snapshot created at or after the start of `suspected_compromise_window`, because it was created inside or after the window and can contain the effects of the compromise.
- A Snapshot that FlexClone pre-screening marked `suspicious`. This result is a pre-filter, not a forensic finding, so when you use it as the basis for exclusion, write the limit of the result in the reason.
- A Snapshot that pre-screening marked `error`. Write in the reason that no result could be obtained.

## Using the KEV forensicTriage field

Each entry in CISA's Known Exploited Vulnerabilities (KEV) catalog has a `forensicTriage` field. The first pillar only displays this value in an Issue and does not use it for any decision. The third pillar decides how to use the value as a marker for starting the preservation procedure.

### Meaning of the field and the facts retrieved

The catalog schema (`cisagov/kev-data`, `develop`) defines the field as `Yes` when forensic triage is required under BOD 26-04 and `No` when it is not, and it does not list the field as required. The text of BOD 26-04 explains "& forensic triage" in the table as carrying out forensic triage of the asset in addition to remediation or mitigation within 3 days. The directive binds federal civilian executive branch agencies, and does not bind contractors unless a contract says so.

The table below summarises the catalog retrieved on 2026-11-20. It is from one retrieval and was not reproduced.

| Aspect | Value |
|---|---|
| Catalog version and count | `catalogVersion` 2026.11.18, 1,786 entries. The field is present in all entries, with 2 values: `Yes` for 108 and `No` for 1,678 |
| First `Yes` | `dateAdded` is 2026-06-25 (15 days after BOD publication on 2026-06-10). All 1,627 entries before that date are `No` |
| Due date for `Yes` | All 108 are 3 days after `dateAdded` |
| Due date for `No` | Of the 61 entries since 2026-06-10, 38 are 14 days and 23 are 3 days. A 3-day due date is not a sufficient condition for `Yes` |
| `requiredAction` | All 108 `Yes` entries have the same sentence, which refers to forensic triage. The 61 `No` entries since 2026-06-10 have the same sentence, so this sentence cannot tell `Yes` from `No` |
| `notes` | 107 of the `Yes` entries carry the URLs of BOD 26-04 and the implementation guidance. The remaining 1 has only a vendor URL |
| Earlier observation | On 2026-11-15 (`catalogVersion` 2026.11.13), 105 of 1,781 entries were `Yes` (from the programme document, one retrieval) |

### Decision table for use

| Input | How to use it | Basis |
|---|---|---|
| `forensicTriage` is `Yes` | Use it as a marker to start the minimum data-side preservation steps (S1 Snapshot, S2 audit-log rotation and copy, S3 FlexClone). An organisation that BOD 26-04 does not cover decides by its own policy whether to use this value as a marker. S4 and later may follow patching. First read the entry's `requiredAction` and `notes`, and if the entry has its own steps, follow those first | The field definition, the implementation guidance (follow entry-specific steps), and the duration tables above |
| `forensicTriage` is `No` or the field is absent | Do not read it as preservation being unnecessary. Decide by whether the asset is exposed and by the service owner's policy | All 1,627 entries before 2026-06-25 are `No` and show no sign of having been assessed retroactively. No document gives the reason (hypothesis) |
| Decisions, Issue creation, whether to patch | Do not make `forensicTriage` a condition. The first pillar's rule, display only and not used for decisions, is unchanged | The programme document and the first pillar's rule |
| Whether the workload mounts an FSx for ONTAP volume | Data-side preservation applies only when the vulnerable software runs on compute that mounts the volume. If it does not mount it, it is out of scope. The service owner decides from the SBOM and configuration records | The definition of scope |
| Time | Show the times in CISA's guidance for reference and do not make them requirements. The 3 days for `Yes` is the deadline for patching or mitigation, not for preservation | The implementation guidance |
| Compute evidence (memory, processes, OS logs) | Out of scope | The definition of scope |

A secondary source (a technical blog) reported that some `No` entries conflict with CISA's own assessment. This has not been checked against primary sources (unconfirmed). What could be confirmed inside this catalog is 61 `No` entries whose `requiredAction` and `notes` carry the forensic-triage sentence, the same fixed text.

### Times in the CISA guidance

The table below gives the times, counted from the addition to KEV, in CISA's implementation guidance (the BOD 26-04 Implementation Guidance, page updated 2026-08-25, read in full on 2026-11-19). The guidance calls the times recommended best practice and says the directive requires an adequate triage, not a specific timeline.

| Stage | Time (from KEV addition) | What the guidance says (summary) |
|---|---|---|
| Scoping | Within 2 hours | Identify the affected boundaries, systems and services. Set up a communication channel that does not rely on infrastructure that may be compromised |
| Preserve and collect evidence | 2 to 24 hours | Acquire volatile data such as memory first. Where possible, do not alter or remediate systems before collecting evidence. Keep a log of items collected, source system, date and time, and the collector's name |
| Critical patching and stabilization | 2 to 24 hours | Apply patches after the needed evidence is collected. Patching can destroy the availability of artifacts |
| Contain and control | 6 to 24 hours | Contain and control the affected systems |
| Triage analysis | 24 to 48 hours | Analyze the collected evidence |
| Escalation decision | 48 to 72 hours | Decide whether to widen the response |

In this environment's measurement, the minimum data-side preservation steps for FSx for ONTAP (S1 to S3) took 14.26 to 16.82 seconds as the sum of per-step medians (table above, unlocked Snapshot). The guidance's 2 to 24 hours is a time for the whole of preserving and collecting evidence, including volatile data such as memory, and is not a value over the same scope. These seconds are not an input to deciding whether the guidance is met. The guidance binds federal civilian agencies. The value is from one verification file system and excludes the time to collect evidence on compute. Treating data-side preservation as the guidance's collection of persistent data is this project's reading (hypothesis).

### Scope and limits of data-side preservation

- Data-side preservation applies only when the vulnerable software runs on compute that mounts an FSx for ONTAP volume. The Issue's table has no field for the mapping from a workload to a volume. The service owner keeps a mapping table like the one below.

| Workload | SVM | Volume | Audit log destination |
|---|---|---|---|
| `<workload>` | `<svm>` | `<volume>` | `<audit-volume>` |

- Data-side preservation is not the whole of the BOD's forensic triage (hypothesis). The implementation guidance asks first for volatile data such as memory. This document puts compute evidence out of scope, so keep the compute-side steps separately.
- When you receive a `Yes` and there is no sign of compromise, the work is preventive preservation. The records to write are the handling record and the preserved-file list, not a decision record (previous section).
- Whether any entry changed from `No` to `Yes`, and whether an Issue's display follows a change of value, were not checked. The retrieval was one, and no history is kept.

## How to choose

Choose how to collect evidence by whether it fits your conditions, not by rank. No option is better than another, and the constraints of the configurations this repository measured are written at the same level of detail as the rest.

### A flow from questions

| Question | Source or storage the answer points to | Note |
|---|---|---|
| Which paths need evidence? | NFS and SMB: the ONTAP file-access audit. S3 Access Points: the ONTAP audit and CloudTrail data events. Management operations: the management audit log and CloudTrail management events | Read the "What has no record" column of the path table first |
| Is the requester's identity needed? | For S3 Access Points, CloudTrail data events. If the role is the same for every user, the caller's own records are also needed | The ONTAP audit does not record the S3 Access Points requester [E-018] |
| How long to keep it? | The audit log is bounded by the capacity of the destination volume. CloudTrail is bounded by the trail's storage. Also decide whether the destination bucket sits in an account other than the production administrators', whether to use retention (lifecycle, object lock) and whether to enable log file validation. Event history returns only the past 90 days of management events | The service owner decides period and scope with their legal contact |
| Is resistance to tampering needed? | A locked Snapshot, a copy to another account or another system, pinning the hash outside | Locking involves operations that cannot be undone and a period that cannot be released. This measurement did not run it |
| How much operational load is acceptable? | Narrow what you enable. Decide how to retrieve and correlate logs | The I/O impact of enabling audit was not measured |
| How much cost is acceptable? | Give an amount only where a unit price and assumptions can be stated | Check the Pricing API on the day |

### Fit and constraints of each option

| Option | When it fits | Constraints and trade-offs |
|---|---|---|
| ONTAP file-access audit (a configuration this repository measured) | When you want file operations over NFS, SMB and S3 Access Points recorded on the storage side | Enable it beforehand and apply a SACL or an audit ACE. Access stops when the destination fills. The S3 Access Points requester is not included [E-018]. SMB covers only the first read and first write [E-019] |
| CloudTrail data events (a configuration this repository measured) | When you need the IAM principal for S3 Access Points | Data events are charged. Delivery takes minutes. If the role is the same for every user, the final user is not known |
| Data-side preservation: Snapshot, FlexClone, list, handling record (a configuration this repository measured) | When you want to fix evidence after a KEV notification or a suspected compromise | Without a lock, protection from deletion by a principal with administrator rights is not confirmed. Reading every file takes time and can affect production load |
| Forwarding to CloudWatch Logs | When you want to search and keep the management audit log on the AWS side | A cluster-wide setting. This measurement was one run in a configuration without server verification. The ingestion unit price was not retrieved |
| Forwarding to a SIEM | When you want to search several sources together in one place | The design and cost of forwarding are the service owner's decision. This measurement did not run forwarding to a SIEM |
| Observability dashboards | When you want an entry point for investigation in an operations screen | A screen is not a substitute for evidence. Check the content in [the repository](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations) |
| CloudTrail Lake | When you want to query CloudTrail events with SQL over a long period | Not created. Only the unit prices were read from the AWS Price List API (2026-11-28), and this is not a cost estimate |
| Third-party file-audit and data-protection products | When a product's features fit your existing operations or requirements | Not covered by this measurement. Check licence and operating conditions per product |

## References

Numbers match `[n]` in the text. `[E-nnn]` is the number of a claim of the "cannot do" kind registered in [evidence-ledger.json](../agent/evidence-ledger.json). The publication date is the date shown on each page; the reference date is the day the content of that URL was checked. For measurement records inside a repository, the reference date is the day its default branch was read.

| No. | Title | Publisher | Date or version | URL | Reference date | Type of basis |
|---|---|---|---|---|---|---|
| 1 | BOD 26-04: Prioritizing Security Updates Based on Risk | CISA | 2026-06-10 | [cisa.gov](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk) | 2026-11-19 | documented (read in full) |
| 2 | BOD 26-04: Implementation Guidance for Prioritizing Security Updates Based on Risk | CISA | 2026-06-10 (page updated 2026-08-25) | [cisa.gov](https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk) | 2026-11-19 | documented (read in full) |
| 3 | known_exploited_vulnerabilities_schema.json | CISA (cisagov/kev-data) | `develop` | [raw.githubusercontent.com](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities_schema.json) | 2026-11-20 | documented |
| 4 | known_exploited_vulnerabilities.json | CISA (cisagov/kev-data) | `catalogVersion` 2026.11.18 | [raw.githubusercontent.com](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json) | 2026-11-20 | Measurement record (one retrieval) |
| 5 | CloudTrail record contents for management, data, and network activity events (AWS CloudTrail User Guide) | AWS | No date shown | [docs.aws.amazon.com](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) | 2026-11-19 | documented |
| 6 | Validating CloudTrail log file integrity (AWS CloudTrail User Guide) | AWS | No date shown | [docs.aws.amazon.com](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html) | 2026-11-19 | documented |
| 7 | AWS Price List API (service `AWSCloudTrail`, ap-northeast-1) | AWS | API response | No URL | 2026-11-28 | documented |
| 8 | Audit-log destination and SMB access, management-account lockout, SMB logon audit (Hub notes) | Hub (FSx-for-ONTAP-Adoption-Playbook) | Measurements of 2026-08-26 to 2026-09-02 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/domains/security-governance/notes/audit-log-space-and-client-access.md) (Japanese only) | 2026-11-19 | Measurement record |
| 9 | NFSv4.1 file-access audit measurement, configuration record (under verification), recovery-point verification guide | Observability | Measured 2026-10-12; 2026-06-28 (stated as under verification) | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations) | 2026-11-18 | Measurement record (one run) |
| 10 | Comment in the portal's `backend.ts` (attribution of the CloudTrail caller) | S3AccessPoints-Serverless | `main` as of 2026-12-05 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns/blob/main/solutions/amplify-portal/amplify/backend.ts) | 2026-12-05 | Design statement (comment in code) |
| 11 | Forensics measurement results | This repository | Measurement dates in the text | [forensics-measurement-results.md](forensics-measurement-results.md) | Measurement dates in the text | Measurement record |
| 12 | Recovery objectives guide | This repository | Measurement dates in the text | [recovery-objectives-guide.md](recovery-objectives-guide.md) | Measurement dates in the text | Second-pillar document |

Numbers 8 and 9 cite only the name and date of each repository's record. Check the content in each repository.
