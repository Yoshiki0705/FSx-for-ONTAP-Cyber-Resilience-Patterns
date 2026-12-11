# Cyber Resilience Framework Mapping

> **Executive summary**: This project mainly covers NIST CSF 2.0 Protect (WORM, snapshot locking, inline scanning) and Respond (approval-based quarantine), contributes to parts of Detect and Identify, and leaves Govern to the organisation. Three main constraints apply. This project does not run behavioural ML; a SIEM must do that. SMB name-mapping blocks do not take effect on NTFS volumes [E-002]; and ARP's documented detection conditions are write-side, with no documented condition that fires on reads alone [E-012]; a read-only NFS workload (45,000 reads) raised no detection in 46 minutes while an encrypted control was detected in about 10 minutes (ONTAP 9.19.1P4, once); reads through S3 Access Points were not tested (see the exfiltration scenario and the [exfiltration runbook](../runbooks/data-exfiltration-response.md)).

This repository uses [NIST Cybersecurity Framework (CSF) 2.0](https://www.nist.gov/cyberframework) as its main design reference. It maps the places where the project's components cover the same topic as [NIST SP 800-61r3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (Incident Handling) and [NIST IR 8374r1](https://csrc.nist.gov/pubs/ir/8374/r1/final) (Ransomware Risk Management). The mapping is an interpretation, not NIST certification and not a conformance judgment (see [What this mapping is](#what-this-mapping-is)).

## Threat Types Considered (as of 2026-10)

Incidents in which personal data is taken from public web systems continue to be disclosed across industries and organisation sizes. They are not limited to e-commerce sites and extend to membership services, booking, line-of-business systems and customer support. Entry points fall into known vulnerabilities in shared software, weak authentication on admin consoles or stolen credentials, and design and access-control flaws in individual applications and APIs. Bulk retrieval through legitimate functions looks like normal responses, so monitoring that only watches for rising error rates can miss it. Alongside leaks, malicious programs may be planted, unauthorised accounts created, and data altered or deleted. When the cause is not disclosed, whether an investigation can look back depends on whether logs were preserved. When a cloud platform's management plane or virtualisation layer is compromised, snapshots and backups inside the same management boundary can be lost as well. This document organises these into the eight threat types below and maps them to CSF 2.0 categories and to the sections of this document.

| Type | Description | Main CSF 2.0 categories | Section |
|---|---|---|---|
| A | Exploitation of known vulnerabilities in shared software such as frameworks, CMSs and plug-ins | ID.RA, PR.PS, DE.CM | Storage-Layer Scope and Boundary (not a storage-layer control) |
| B | Weak authentication on admin consoles, stolen credentials | PR.AA, DE.CM, GV.RR | Management-Plane Compromise (tamperproof snapshots against ONTAP admin compromise; MAV where it can be enabled; refused to fsxadmin on ONTAP 9.18.1P6, one observation [E-025]) |
| C | Design and access-control flaws in individual applications and APIs (excessive data in responses, features usable anonymously, keys embedded in distributed apps) | PR.AA, PR.DS, PR.PS | Storage-Layer Scope and Boundary; Exfiltration (S3 Access Points policy and file system user when used as a file store) |
| D | Bulk retrieval through legitimate functions; it looks like normal responses, so monitoring that only watches error rates can miss it | DE.CM, DE.AE, RS.AN | Exfiltration |
| E | Tampering, planting malicious programs, deleting data | PR.DS, DE.CM, RC.RP | Encryption and destruction |
| F | Compromise of a cloud platform's management plane or virtualisation layer; snapshots and backups in the same boundary can be lost too | PR.DS, PR.IR, RC.RP, GV.RM | Management-Plane Compromise |
| G | Cause cannot be determined (insufficient logs); whether logs were preserved decides the first response | DE.AE, RS.AN, PR.PS | Both scenarios |
| H | Chains of dependency on contractors and cloud platforms | GV.SC | Organisational decision (governance guidance, not legal judgement) |

As neutral references, the threats for organisations in IPA's "[Information Security 10 Major Threats 2026](https://www.ipa.go.jp/security/10threats/10threats2026.html)" (Japanese) that overlap with this list are, by name only: ransomware damage, attacks targeting the supply chain and contractors, attacks exploiting system vulnerabilities, and information leaks through insider misconduct. MITRE ATT&CK technique IDs are in the "MITRE ATT&CK Mapping" section.

This section reflects the picture as of 2026-10 and is reviewed quarterly (January, April, July, October). The next review is 2027-01.

## NIST CSF 2.0 Function Coverage

| CSF 2.0 Function | Main categories | Scope this repository contributes to | This Repo | Companion Repo ([observability](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations)) | Gap / Organizational Responsibility |
|-------------------|-----------------|:------:|-----------|---------------------|-----|
| **Govern (GV)** | GV.RM, GV.RR, GV.OC | ⚠️ | CloudFormation-as-code audit trail, cfn-guard compliance rules. Pre-migration data protection planning and cost modeling ([vault guide](../data-protection/aws-backup-logically-air-gapped-vault.md)). Approval of destructive operations (AWS Backup MPA; ONTAP MAV where available; enabling it with `fsxadmin` was refused on FSx for ONTAP running ONTAP 9.18.1P6 (one observation) [E-025]) | CloudWatch Logs + SNS notification trails | Risk strategy, roles, board oversight remain organizational decisions; tooling provides evidence artifacts only |
| **Identify (ID)** | ID.AM, ID.RA | ⚠️ | CloudFormation tags (`Project` / `Layer` / `Component`, and volume `DataClassification` = internal / confidential, `templates/storage.yaml`) | Content-level PII scanner (Amazon Comprehend), schema-level field classification | Text/structured-data covered; Office/PDF extraction is outside the companion repository's current scope |
| **Protect (PR)** | PR.AA, PR.DS, PR.PS, PR.IR | ✅ | SnapLock (WORM), MAV (multi-admin verification; documented for ONTAP, enabling it with `fsxadmin` was refused (one observation) [E-025]), TrendAI inline scan, Deep Instinct AI prevention, export-policy/name-mapping hardening, KMS encryption, logically air-gapped vault (documentation only, not verified in this repository) | ONTAP Snapshot, export-policy, Tamperproof Snapshot | Protects the availability and integrity of files and recovery points; does not stop exfiltration through authorised reads (see the exfiltration scenario) |
| **Detect (DE)** | DE.CM, DE.AE | ✅ | ARP/AI configuration (the procedures in `docs/ontap-native/`; **also detects writes through an S3 access point**, measured 2026-08-26), FPolicy event capture (**NFS / SMB only**), CloudWatch alarms (`templates/observability.yaml`) | EMS webhook pipeline (~30s), CloudWatch Log Alarm (~90s), FPolicy external server | Behavioral ML baseline delegated to SIEM (Datadog/Elastic/Splunk ML). ARP's documented detection conditions are write-side, and no documented condition fires on reads alone [E-012]; a read-only NFS workload (45,000 reads) raised no detection in 46 minutes while an encrypted control was detected in about 10 minutes (ONTAP 9.19.1P4, once); reads through S3 Access Points were not tested. Use audit logs and a SIEM for read-only exfiltration |
| **Respond (RS)** | RS.MA, RS.AN, RS.MI, RS.CO | ✅ | Step Functions orchestration (quarantine, approval workflows) | Lambda direct blocking (the Lambda execution took 1.8 seconds, measured in the companion's verification environment; the run count and date are in the companion's records; +10-15 seconds including a cold start): name-mapping deny + export-policy deny + NACL deny + session disconnect + protective Snapshot, forensic dashboards (4 SIEMs) | Can be triggered from any detection source through SNS. Note: SMB name-mapping deny is ineffective on NTFS security-style volumes |
| **Recover (RC)** | RC.RP, RC.CO | ⚠️ | DR replication patterns, AWS Backup / logically air-gapped vault (FSx for ONTAP is covered by restore testing, documented) | Verified-clean recovery point (FlexClone + extension scan + verdict), TTL auto-unblock, SnapMirror lag monitoring (Terraform module; setup in the [deployment guide](deployment-guide.md#snapmirror-lag-monitoring)) | Full restore rehearsal recommended via AWS Backup restore testing; RC.CO (stakeholder communication) is minimal |

The symbols in this table mean the following. ✅ means the listed components contribute to part of the function's subcategories, and some of them were confirmed by measurement or documentation. ⚠ means they contribute, but the confirmed range is limited. No function is claimed to be satisfied. "Main categories" lists only the main ones; the other tables (threat types, PDCA) use further categories. Within the Respond ✅, the block within 2 minutes of ARP detection rests on the measurement of the companion repository's Lambda direct block (ONTAP 9.17.1P7D1). This repository's approval-based quarantine with Step Functions was run on FSx for ONTAP on 2026-12-08 (ONTAP 9.19.1P4, one test volume; see the [ransomware recovery runbook](../runbooks/ransomware-recovery.md)).

### Mapping PDCA and accountability to CSF 2.0

This section maps the four PDCA stages (Plan, Do, Check, Act) and the accountability viewpoint to categories and subcategories of [CSF 2.0 (NIST CSWP 29, 2024-02-26)](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf). Reference date: 2026-11-13. Accountability here means keeping records of protection settings and logs in normal operation, of the decisions made when a compromise is detected, and of everything up to recovery.

CSF 2.0 says the Functions should be addressed concurrently, and that the order of Functions, Categories and Subcategories in the Core does not imply the sequence of achieving them (CSWP 29, section 2). The table therefore does not map the four PDCA stages one-to-one to the six Functions. It maps them to the categories that describe repeated improvement (GV.OV and ID.IM) and to outcomes in each Function. CSWP 29 does not use the term PDCA, so this table is not a mapping published by NIST and is not a NIST endorsement. It is this project's reading of which outcomes address the same topic, and its evidence type is `hypothesis`. The subcategory IDs and their text were checked in Appendix A of CSWP 29 (documented).

| Stage or viewpoint | CSF 2.0 categories and subcategories | Why they correspond | Evidence type |
|---|---|---|---|
| Plan | GV.OC-04, GV.OC-05, GV.RM-02, GV.RR-02, GV.PO-01, GV.SC-05, ID.AM-05 | Understand the services that external stakeholders expect and that the organization depends on (GV.OC-04, 05, GV.SC-05), set risk tolerance (GV.RM-02), establish roles and policy (GV.RR-02, GV.PO-01), and prioritize assets (ID.AM-05). This is where the response target and RTO/RPO are set | hypothesis |
| Do | PR.DS-11, PR.PS-01, PR.PS-02, PR.PS-06, PR.IR-03, ID.AM-02, ID.RA-01, ID.RA-08, ID.RA-09 | Implementation: creating and protecting backups (PR.DS-11), configuration and software management and secure development practices (PR.PS-01, 02, 06), mechanisms that meet resilience requirements (PR.IR-03), the software inventory (ID.AM-02), identifying vulnerabilities and handling disclosures, and assessing authenticity and integrity before use (ID.RA-01, 08, 09) | hypothesis |
| Check | GV.OV-03, ID.IM-01, ID.IM-02, ID.IM-03, PR.DS-11 | Evaluating performance (GV.OV-03) and identifying improvements from evaluations, tests and exercises, and the execution of operational processes (ID.IM-01, 02, 03). Restore exercises correspond to testing backups (PR.DS-11) and ID.IM-02; measuring results against the response target corresponds to GV.OV-03 and ID.IM-03 | hypothesis |
| Act | GV.OV-01, GV.OV-02, GV.PO-02, ID.IM-04, RC.RP-04 | Reviewing and adjusting strategy (GV.OV-01, 02), updating policy (GV.PO-02), maintaining and improving incident response and other plans (ID.IM-04), and setting post-incident operational norms (RC.RP-04). After a post-incident review, the response target and the waiting period are revisited here | hypothesis |
| Accountability | GV.RR-01, GV.RR-02, GV.OC-02, GV.OC-03, PR.PS-04, RS.AN-03, RS.AN-06, RS.AN-07, RS.CO-02, RS.CO-03, RC.RP-06, RC.CO-03, RC.CO-04 | Responsibility and authority (GV.RR-01, 02), stakeholder expectations and legal and contractual requirements (GV.OC-02, 03), generating and providing logs (PR.PS-04), establishing what happened and the root cause (RS.AN-03), recording the investigation and preserving the integrity and provenance of incident data (RS.AN-06, 07), notifying and sharing with stakeholders (RS.CO-02, 03), declaring the end of recovery and completing documentation (RC.RP-06), and communicating recovery progress (RC.CO-03, 04). It spans four Functions: GV, PR, RS and RC | hypothesis |

Carrying out RS and RC (investigation in the third pillar, recovery in the second) is not a PDCA stage. It happens when an incident occurs, and its records feed ID.IM-03 in Check and the inputs to Act. This table is kept in this section only; other documents link here and do not copy it.

## Scenarios: Encryption and Destruction vs Exfiltration

The same intrusion can lead to files being encrypted or deleted, or to data being read out. Different controls apply, so the two scenarios are described separately in tables of the same shape. Evidence types are given in parentheses inside the cells.

### Encryption and destruction (ransomware)

Read analysis over audit logs and SIEM is for finding exfiltration; it does not stop encryption or deletion in progress.

| Function | Main controls for encryption and destruction | Limits |
|---|---|---|
| GV | Approval of destructive operations (AWS Backup MPA; ONTAP MAV where available; enabling it with `fsxadmin` was refused (one observation) [E-025]), retention policy, pre-migration protection planning and cost modeling (vault guide) | Governance guidance, not legal judgement |
| ID | Inventory of protected volumes, `DataClassification` tags (`templates/storage.yaml`) | Classification automation is on the companion repository side |
| PR | SnapLock, tamperproof snapshots, MAV (enabling it with `fsxadmin` was refused (one observation) [E-025]), Vscan (TrendAI) / Deep Instinct, logically air-gapped vault (documentation only, documented) | Mechanisms inside the same management boundary do not prepare for a compromise of the whole AWS account (a design-level reading, not a statement in AWS documentation; see Management-Plane Compromise) |
| DE | ARP / ARP/AI (write path; also detects writes through S3 Access Points, measured 2026-08-26, ONTAP 9.18.1P3D1), FPolicy (NFS / SMB only [E-015]), scan verdicts | Lag in `attack_probability` updates (from the companion Observability repository's verification records); learning-period conditions of older ARP are in the [ARP configuration guide](../ontap-native/arp-configuration.md) |
| RS | Approval-based quarantine with Step Functions (this repository; duration not measured). The companion repository's Lambda direct block (within 2 minutes from ARP detection, measured on ONTAP 9.17.1P7D1) | Blast radius of SVM-wide operations |
| RC | Restore from snapshots, SnapMirror or the logically air-gapped vault; check with FlexClone and a scan through S3 Access Points | Outside Malware Protection for AWS Backup [E-008]; temporary recovery points are outside restore testing [E-017] |

### Exfiltration (including double extortion)

SnapLock, tamperproof snapshots and the logically air-gapped vault protect the availability and integrity of recovery points; the confidentiality of data already read out is outside what they protect. ARP's documented detection conditions are write-side, and no documented condition fires on reads alone [E-012]. A read-only NFS workload (3,000 files, 45,000 reads at the server, about 186 MB) raised no ARP detection in 46 minutes of observation, while a control volume whose files were encrypted at the same time was detected in about 10 minutes (ONTAP 9.19.1P4, ARP/AI, 2026-12-10, once). Reads through S3 Access Points were not tested.

| Function | Main controls for exfiltration | Limits |
|---|---|---|
| GV | Minimising the data kept, audit log retention policy, who decides on notification (legal and privacy owners) | Governance guidance, not legal judgement |
| ID | `DataClassification` tags, the companion PII scanner, inventory of volumes published through S3 Access Points | Office / PDF extraction is outside the companion's scope |
| PR | S3 Access Points (two layers: IAM access point policy plus file system user; network origin can be limited to a VPC; Block Public Access on by default; documented), export-policy / SMB ACL, SVM separation, KMS (protects the media; does not stop authorised reads) | SnapLock and the logically air-gapped vault do not protect confidentiality |
| DE | File access auditing (requires SACLs; SMB records the first read per object [E-019], documented), S3 Access Points via `Source=S3` / `Source=HTTP` (requester not recorded [E-018], measured), FPolicy (NFS / SMB only [E-015]), SIEM behavioural analysis | No documented ARP condition fires on reads alone [E-012]. Read-only exfiltration is watched through audit logs and a SIEM, so ARP detection is not used as the basis for automatic blocking (a design decision) |
| RS | Evidence preservation, containment per path, handoff ([Data Exfiltration Response Runbook](../runbooks/data-exfiltration-response.md)) | Where the requester is not recorded, identification needs IAM-side records |
| RC | Restoring access settings, RC.CO communication | Recovering data already taken is outside this table |

## Management-Plane Compromise and Recovery Points Outside the Boundary

When an AWS account or an ONTAP administrator credential is compromised, snapshots and backups inside the same management boundary are within reach. The defence is considered in three tiers.

| Tier | Compromise considered | Controls | Evidence type |
|---|---|---|---|
| AWS account | Compromise of an IAM principal, misuse of management APIs | Limit operations with IAM / SCP. CloudTrail records Amazon FSx API calls. GuardDuty detects anomalous behaviour using CloudTrail management events, VPC Flow Logs and Route 53 Resolver DNS query logs as foundational data sources | documented ([logging-using-cloudtrail-win.html](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/logging-using-cloudtrail-win.html), [guardduty_data-sources.html](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_data-sources.html)) |
| ONTAP administrator | Compromise of an ONTAP administrator credential such as fsxadmin | Tamperproof snapshots, SnapLock, fsxadmin credential kept in Secrets Manager. MAV (multiple approvals for destructive operations) where it can be enabled; enabling it with `fsxadmin` was refused (one observation) [E-025] | documented (snapshot locking; MAV for ONTAP in general); Secrets Manager is this repository's configuration |
| Outside the boundary | Compromise or closure of the whole AWS account | Logically air-gapped vault, SnapMirror / SnapVault to another account | documented (vault); the degree of isolation of another account has not been confirmed in documentation |

The differences between options and how to choose are in the vault guide's [How to Choose an Isolation Option](../data-protection/aws-backup-logically-air-gapped-vault.md#隔離方式の選び方--how-to-choose-an-isolation-option). If you run auto-remediation that revokes external sharing, exclude events raised while copying into the logically air-gapped vault (`userIdentity.invokedBy = backup.amazonaws.com`) (documented).

## Storage-Layer Scope and Boundary

FSx for ONTAP controls act on access to files, objects and blocks (SMB / NFS / S3 Access Points / iSCSI / NVMe/TCP) and on management operations. Whether a query or API call accepted by an application or database is legitimate is decided in the application layer and is not observable from the storage layer [E-013]. When a database sits on an iSCSI or NVMe LUN, ONTAP sees blocks. The content of a query inside the LUN cannot be read from ONTAP. What the storage layer can provide is threefold: access control and auditing as a file store, recovery points against tampering, deletion and encryption, and isolated copies against a management-plane compromise. As references outside this scope, see [AWS WAF](https://docs.aws.amazon.com/waf/latest/developerguide/) and [Amazon Inspector](https://docs.aws.amazon.com/inspector/latest/user/what-is-inspector.html).

### Relation to AWS Continuum for threats (gated preview)

AWS announced AWS Continuum for threats in gated preview in 2026-12 ([announcement](https://aws.amazon.com/about-aws/whats-new/2026/12/aws-continuum-for-threats-gated-preview/)). The announcement says it correlates Amazon GuardDuty, AWS CloudTrail and AWS Config signals with customer-provided enrichments, investigates the short-listed threats and reports a recommended response. Each response type starts in learn mode, where a person approves each action, and individual types can move to enforce mode. The announcement lists two response actions for the gated preview: quarantining IAM credentials and isolating Amazon EC2 instances. It is available in US East (N. Virginia), US West (Oregon) and Europe (Frankfurt). This repository has not used or measured it.

| Item | Event-driven response layer (this repository) | AWS Continuum for threats (gated preview) |
|---|---|---|
| Signals | FPolicy events (NFS / SMB), ARP detection | GuardDuty, CloudTrail, AWS Config, customer-provided enrichments |
| Listed response actions | Deny SMB name-mapping, NFS export-policy deny, NACL deny; approval workflow in Step Functions | Quarantining IAM credentials, isolating EC2 instances |
| Approval model | Approval step in the Step Functions workflow | Learn mode with approval per action; enforce mode per response type |
| Constraints | NFS / SMB only for FPolicy; blocks are SVM-wide | Gated preview with an access request; three Regions |

The two overlap on RS.AN (analysis) and RS.MI (mitigation) for events on the AWS side, such as a stolen IAM credential. They differ in where the response acts: the announcement lists actions on IAM credentials and EC2 instances, and the storage-side actions of this repository (stopping an SVM's protocol access, taking a Snapshot) are performed by the response layer described above. How to choose: use the event-driven response layer when the signal comes from FPolicy or ARP and the action is on an SVM. Use Continuum for threats, when access is granted, for AWS-side signals (such as GuardDuty) whose response is on IAM credentials or EC2 instances. If you run both, approve the IAM-side and storage-side responses each in its own mechanism.

## NIST SP 800-61r3 Incident Handling Lifecycle

The project maps to SP 800-61's incident handling phases as follows:

```
┌────────────────────────────────────────────────────────────────────────────┐
│                        NIST SP 800-61r3 Lifecycle                           │
├──────────────┬──────────────┬──────────────────────┬──────────────────────┤
│  Preparation │  Detection & │  Containment,        │  Post-Incident       │
│              │  Analysis    │  Eradication &       │  Activity            │
│              │              │  Recovery            │                      │
├──────────────┼──────────────┼──────────────────────┼──────────────────────┤
│ • SnapLock   │ • ARP/AI     │ • SMB user block     │ • Forensics          │
│ • MAV        │ • FPolicy    │   (name-mapping deny)│   dashboards         │
│ • TrendAI    │ • EMS        │ • NFS IP block       │ • Compliance         │
│   inline     │   webhook    │   (export-policy     │   evidence pack      │
│   scan       │ • CloudWatch │   + NACL deny)       │ • Verified-clean     │
│ • Deep       │   Log Alarm  │ • Session disconnect │   recovery point     │
│   Instinct   │ • SIEM ML    │ • Protective         │ • Audit log          │
│ • Export-    │   (delegated)│   Snapshot           │   retention          │
│   policy     │              │ • Step Functions     │ • Lessons learned    │
│   hardening  │              │   quarantine         │   (manual)           │
│ • KMS        │              │ • TTL auto-unblock   │                      │
│   encryption │              │                      │                      │
└──────────────┴──────────────┴──────────────────────┴──────────────────────┘
```

**CSF 2.0 vs SP 800-61 relationship**: CSF 2.0 is the organization-wide risk-management wheel that Govern sits above; SP 800-61 is the tactical incident-handling lifecycle that CSF's Detect/Respond/Recover functions delegate to during an actual event. The diagram above shows only the four SP 800-61 phases. It does not map them to CSF 2.0 functions.

## Correspondence to NIST IR 8374r1 (six ransomware-response items)

[NIST IR 8374r1](https://csrc.nist.gov/pubs/ir/8374/r1/final) is a CSF 2.0 Community Profile that expresses ransomware risk management through CSF 2.0 subcategories. The six items in the table below are this project's own grouping, not item names from the text of IR 8374r1. This document has not checked how they correspond to the subcategory IDs in IR 8374r1.

| Item as grouped by this project | Implementation |
|-------------------|---------------|
| **Detect ransomware file manipulation** | ARP/AI entropy and extension-change detection (ONTAP native; ARP/AI has no learning period on FlexVol from 9.16.1 and on FlexGroup from 9.18.1) |
| **Limit propagation** | Approval-based SMB/NFS access quarantine with Step Functions (this repository; duration not measured). The companion repository's Lambda direct block lands within 2 minutes of ARP detection (measured on ONTAP 9.17.1P7D1) |
| **Maintain immutable backups** | SnapLock WORM volumes, Tamperproof Snapshots (deletion refused until retention expires, including for administrators), logically air-gapped vault (documentation only; [vault guide](../data-protection/aws-backup-logically-air-gapped-vault.md)) |
| **Verify backup integrity before restore** | FlexClone + isolated S3 AP scan for ransomware-associated extensions. Malware Protection for AWS Backup does not scan FSx for ONTAP recovery points [E-008] |
| **Rapid recovery** | FlexClone for isolated verification of a candidate Snapshot (space-efficient, copy-on-write); actual restore via `volume snapshot restore` or FlexClone promotion is a separate operation |
| **Evidence preservation** | Protective Snapshot at incident time + CloudWatch Logs audit trail (note: the state before the action is not captured, which is a chain-of-custody gap) |

## MITRE ATT&CK Mapping

| ATT&CK Technique | ID | Project Response |
|------------------|----|--------------------|
| Data Encrypted for Impact | T1486 | ARP/AI detection → automated blocking (name-mapping deny + export-policy deny + NACL deny) |
| Inhibit System Recovery | T1490 | SnapLock (undeletable) + Tamperproof Snapshot (locked until expiry, including for administrators) + logically air-gapped vault (recovery points outside the management boundary, documentation only) |
| Data Destruction | T1485 | FPolicy real-time file operation detection → EventBridge → Step Functions quarantine. **Coverage is NFS / SMB only: writes arriving through an S3 access point do not reach FPolicy** (measured 2026-08-26, ONTAP 9.18.1P3D1). ARP covers that path |
| Account Manipulation | T1098 | Multi-Admin Verification (MAV). Critical admin operations require multi-admin approval where MAV can be enabled; enabling it with `fsxadmin` was refused (one observation) [E-025] |
| Valid Accounts | T1078 | Audit log pipeline (full access traceability) + CloudWatch Log Alarm. A detection and visibility control, not prevention |
| Data from Cloud Storage | T1530 | Reads through S3 Access Points. Narrow them with the access point policy and IAM. The ONTAP audit log records the operation with `Source=HTTP` / `Source=S3` (requester not recorded [E-018]) |
| Exfiltration Over Web Service | T1567 | Detection is not a storage-layer role; SIEM and network-side monitoring (exfiltration scenario) |
| Exploit Public-Facing Application | T1190 | Outside the storage layer (Storage-Layer Scope and Boundary) |
| Server Software Component: Web Shell | T1505.003 | If the web server's files sit on a file store scanned by TrendAI / Deep Instinct, they are expected to be inspected on write; this mapping has not been tested |
| Create Account | T1136 | CloudTrail (IAM operations). Creating an ONTAP administrator account (`security login create`) can be protected by a MAV rule in ONTAP in general (documented); on FSx for ONTAP 9.18.1P6 it was refused to fsxadmin in one observation [E-025] |

## AWS Well-Architected Alignment

| Well-Architected Pillar | Relevant Components |
|------------------------|-------------------|
| **Security** | IAM least-privilege (per-Lambda roles), encryption at rest (KMS), encryption in transit (TLS to ONTAP REST API), VPC isolation |
| **Reliability** | Multi-AZ FSx for ONTAP, SnapMirror cross-region replication, DLQ for failed response actions, CloudWatch alarms on pipeline health, AWS Backup logically air-gapped vault (documentation only) |
| **Cost Optimization** | `templates/cost-scheduler.yaml` (dev/staging auto stop/start), response module cost about $0.51 per month (an estimate with no recorded Region, pricing date or configuration) |
| **Operational Excellence** | CloudFormation IaC, CI/CD pipeline (run `make test` for the current result), cfn-guard security policies |

### Best-practice IDs
This section maps components of this project to best-practice IDs in the AWS Well-Architected Framework. Reference date: 2026-12-08. In its framework update of 2026-11-16 ([release notes](https://docs.aws.amazon.com/wellarchitected/latest/framework/release-notes.html)), AWS merged the six pillar whitepapers into one framework document and revised the content and some of the IDs of the best practices. The per-pillar whitepaper pages (`latest/security-pillar/` and so on) now say "historical reference only", and the current pages are at `latest/framework/<ID>.html`. Of the IDs checked earlier (the `2025-02-25` path and the per-pillar whitepapers under `latest`), the Security pillar IDs were renumbered, and for SEC10-BP03 "Prepare forensic capabilities" and the Operational Excellence IDs OPS09 and OPS11 no ID with the same title could be confirmed in the current framework. The table shows the IDs re-checked on the current pages and, where the number changed, the earlier ID. If the content of the current framework changes, re-check every ID.

"Pillar" means one of the three pillars described in [the overall plan for the three pillars](cyber-resilience-programme.md): the first is software supply chain visibility and response, the second is RTO/RPO and SLA/SLO/SLI, and the third is forensics. "PDCA stage" is the stage of the Plan, Do, Check, Act cycle for which the ID is the main basis.

| Pillar or PDCA stage | Best-practice ID (link to the page) | Mapping in this project | Evidence type |
|---|---|---|---|
| First pillar | [SEC11-BP03 Automate testing throughout the development and release lifecycle](https://docs.aws.amazon.com/wellarchitected/latest/framework/sec11-bp03.html) (SEC11-BP02 in the earlier version) | SBOM generation in CI/CD and tracking findings as Issues (implemented: `.github/workflows/sbom.yml` calls the Hub's reusable workflow to generate the SBOM, and the Hub aggregation job opens the Issues; for the operating state see [Status in the adoption guide](supply-chain-adoption-guide.md#status)). The desired outcome on the current page includes automated security tests at several stages of the pipeline and tracking findings through to remediation | documented (current page, 2026-12-08) |
| First pillar | [SEC11-BP06 Centralize services for packages and dependencies](https://docs.aws.amazon.com/wellarchitected/latest/framework/sec11-bp06.html) (SEC11-BP05 in the earlier version) | A cross-repository inventory of dependencies, used to find the impact of newly discovered issues (implemented: the Hub aggregation job builds it from the SBOMs of the target repositories). A central package repository such as AWS CodeArtifact, which the page gives as an example, is not set up. That avoids running and paying for a repository, but upstream is then not restricted to approved sources, so the project relies on pinned versions and a waiting period that avoids freshly published versions (Cooldown). Adding a new dependency still depends on PR review | documented (current page, 2026-12-08) |
| First pillar | [SEC11-BP07 Deploy software programmatically](https://docs.aws.amazon.com/wellarchitected/latest/framework/sec11-bp07.html) (SEC11-BP06 in the earlier version) | Build provenance attestation, and a reference setup for Lambda canary deployment and rollback (the canary is implemented as `DeploymentPreference` with `Canary10Percent10Minutes` in `templates/event-driven.yaml`; build provenance attestation is planned). The desired outcome on the page is that the version tested is the version deployed, with cryptographic signing of packages | documented (current page, 2026-12-08) |
| First pillar | [SEC11-BP08 Regularly assess security properties of the pipelines](https://docs.aws.amazon.com/wellarchitected/latest/framework/sec11-bp08.html) (SEC11-BP07 in the earlier version) | Reusable-workflow references pinned by SHA, with least-privilege permissions (implemented: `.github/workflows/sbom.yml` references the Hub's reusable workflow by full commit SHA and grants only `contents: read`). The page covers separation of permissions, temporary credentials, and tests that the teams using the pipeline cannot edit | documented (current page, 2026-12-08) |
| Second pillar | [REL13-BP01 Define recovery objectives for downtime and data loss](https://docs.aws.amazon.com/wellarchitected/latest/framework/rel13-bp01.html) | Policy only. The workload owner sets RTO and RPO per workload; any value this project publishes is a reference to be replaced. The page lists values with no basis, zero, and over-strict values as anti-patterns | documented (current page, 2026-12-08) |
| Second pillar | [REL13-BP02 Use defined recovery strategies to meet the recovery objectives](https://docs.aws.amazon.com/wellarchitected/latest/framework/rel13-bp02.html) | Policy only. The desired outcome on the page includes both service failover and protection of data against corruption. For FSx for ONTAP, Snapshot, SnapMirror and the AWS Backup logically air-gapped vault are listed as options, and their constraints are compared in the same columns (prerequisites, constraints, how cost is handled) | documented (current page, 2026-12-08) |
| Second pillar | [REL09-BP04 Perform periodic recovery of the data to verify backup integrity and processes](https://docs.aws.amazon.com/wellarchitected/latest/framework/rel09-bp04.html) | The recovery measurements and restore drills correspond to it: restore a backup for real, compare the restored data (some groups compared every file and some did not), and measure the restore time against the RTO ([recovery measurement results](recovery-measurement-results.md) and the [recovery objectives guide](recovery-objectives-guide.md)). The page lists not validating the restored data, and assuming restore time falls within the RTO without measuring it, as anti-patterns. The measurements in this project are a sample run on one verification file system, not a validation of a production workload | documented (current page, 2026-12-08) |
| Second pillar | [REL09-BP05 Implement cyber resilience for backup data](https://docs.aws.amazon.com/wellarchitected/latest/framework/rel09-bp05.html) | The logically air-gapped vault, Tamperproof Snapshot, retention longer than the time from compromise to detection, and credential rotation after recovery correspond to it (the [recovery objectives guide](recovery-objectives-guide.md) and the [ransomware recovery runbook](../runbooks/ransomware-recovery.md)). The page lists restoring the most recent backup without checking the event timeline, and confirming only that a restore works and not that the data is safe, as anti-patterns. This project puts a content check of the candidate recovery point into the recovery procedure (the runbook's validation of candidates) | documented (current page, 2026-12-08) |
| Third pillar | SEC10-BP03 Prepare forensic capabilities in the earlier version ([historical-reference page](https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/sec_incident_response_prepare_forensic.html)). An ID with the same title could not be confirmed in the current framework. The current [SEC10](https://docs.aws.amazon.com/wellarchitected/latest/framework/sec10.html) describes forensic environments as one of the foundations that incident response relies on | Policy only. The earlier page listed four phases (collection, examination, analysis, reporting), an account structure with a security OU and a forensics OU, and capturing snapshots and backups (checked 2026-11-13). When copying resources to another account or Region, check data-sovereignty requirements | documented (earlier page; current ID not confirmed) |
| PDCA Check | OPS09-BP01 Measure operations goals and KPIs with metrics in the earlier version ([historical-reference page](https://docs.aws.amazon.com/wellarchitected/latest/operational-excellence-pillar/ops_operations_health_measure_ops_goals_kpis.html)). On the current framework, [OPS02-BP01 Develop key performance indicators](https://docs.aws.amazon.com/wellarchitected/latest/framework/ops02-bp01.html) is the nearest. Whether it is a renumbering of the same item was not checked | Actual results against the vulnerability response target (count of overdue items, time from detection to ticket and to fix) are the Check metrics. The current page's desired outcome gives each KPI an owner, a target and a threshold that triggers investigation, and asks for regular review | documented (current page: nearest item checked) |
| PDCA Check and Act | OPS09-BP03 Review operations metrics and prioritize improvement in the earlier version ([historical-reference page](https://docs.aws.amazon.com/wellarchitected/latest/operational-excellence-pillar/ops_operations_health_review_ops_metrics_prioritize_improvement.html)). On the current framework, [OPS02-BP03 Regularly analyze workload metrics](https://docs.aws.amazon.com/wellarchitected/latest/framework/ops02-bp03.html) is the nearest. Whether it is a renumbering of the same item was not checked | Review the Check metrics on a schedule, reaffirm or change the goals, and prioritize improvements. The current page's desired outcome includes review on a defined cadence and turning insights into changes. This is the step where Check hands over to Act | documented (current page: nearest item checked) |
| PDCA Act | [OPS07-BP01 Perform post-incident analysis](https://docs.aws.amazon.com/wellarchitected/latest/framework/ops07-bp01.html) (same title as OPS11-BP02 in the earlier version) | Post-incident analysis identifies contributing factors and corrective actions, and asks whether time to detection, diagnosis and mitigation could be shortened. It is the basis for revisiting the response target and the waiting period | documented (current page, 2026-12-08) |
| Whole-system pattern | [REL05-BP06 Make systems stateless where possible](https://docs.aws.amazon.com/wellarchitected/latest/framework/rel05-bp06.html) | When state moves out of the compute, servers can be replaced without an availability impact. The page's example is session data. Applying it to a configuration that keeps the data on FSx for ONTAP is this project's reading, to be checked by the second pillar's "clean rebuild" measurement | documented (current page, 2026-12-08) |
| Whole-system pattern | [REL08-BP04 Deploy using immutable infrastructure](https://docs.aws.amazon.com/wellarchitected/latest/framework/rel08-bp04.html) | Do not update a running environment in place. Build a new one and switch. This project reads the first pillar's pinned versions and build provenance as the input to a rebuild. The page does not mention FSx for ONTAP | documented (current page, 2026-12-08) |
| Whole-system pattern | [REL09-BP02 Secure and encrypt backups](https://docs.aws.amazon.com/wellarchitected/latest/framework/rel09-bp02.html) | Do not give the backup and restore automation the same access as the production data. The page lists granting the same access, and sharing one set of credentials between production and backup, as anti-patterns. This corresponds to the comparison of isolation in the logically air-gapped vault and Tamperproof Snapshot | documented (current page, 2026-12-08) |
| Whole-system pattern | [SEC08-BP03 Automate data at rest protection](https://docs.aws.amazon.com/wellarchitected/latest/framework/sec08-bp03.html) | The desired outcome includes keeping immutable copies outside the original environment. This corresponds to the place of the logically air-gapped vault and copies to another account | documented (current page, 2026-12-08) |

The evidence type `documented` means that the ID, the title, and the statements on the page that the "Mapping in this project" column cites were checked on the page on the date shown. The mapping column itself is this project's reading, not a mapping published by AWS. Items marked "planned" were not implemented when this table was written (the table was updated in 2026-12 after reading `.github/workflows/sbom.yml` and `templates/event-driven.yaml`). The rows for REL09-BP04 and REL09-BP05, which the second-pillar guide cites, are in the table above. REL11-BP07 and REL13-BP03 are not listed because the guide does not cite them. The role of the four "Whole-system pattern" items is described in the [programme document](cyber-resilience-programme.md#why-fsx-for-ontap-appears-in-a-whole-system-implementation-pattern).

### What this mapping is

The mapping to best-practice IDs is neither the result of a Well-Architected review nor an endorsement by AWS. It records which components of this project address the same topic as each best-practice page, as read by the project. A workload owner can review their own workload with the [AWS Well-Architected Tool](https://aws.amazon.com/well-architected-tool/) (see the [framework introduction](https://docs.aws.amazon.com/wellarchitected/2025-02-25/framework/welcome.html)). The framework describes that review as a constructive conversation about architectural decisions, not an audit mechanism. The [mapping to CSF 2.0](#mapping-pdca-and-accountability-to-csf-20) is likewise not a NIST endorsement. Both mappings are governance guidance, not legal, compliance or regulatory judgment.

### Correspondence to NIST SSDF

This document refers to NIST SP 800-218 "Secure Software Development Framework (SSDF) Version 1.1" (February 2022, final) and NIST SP 800-218 Rev. 1 (Draft, SSDF Version 1.2, published 2025-12-17). As of 2026-11-15, Rev. 1 is a draft, and no final version appears on the NIST page (reference date 2026-11-15). No sentence in this document relies on the content of the draft.
The body of the Version 1.1 PDF was read on 2026-11-15, and the wording of the IDs of the four groups below was checked. The Rev. 1 PDF was also read, and the wording of PS.3.2, PW.4.4 and RV.2.2 is the same as in the final version. The draft rewords RV.1.2 and adds examples; this document does not rely on RV.1.2. In the final version, PS.3.2 covers provenance data, and PS.2.1, which makes integrity verification information available to acquirers, sits in another group. The parts used to verify signatures and provenance belong to PS.2, not PS.3. The table does not list PS.2.
The left column is the wording of the SSDF body, and the right column is this project's reading of which part of the first pillar addresses the same topic. The right column is interpretation and is labeled `hypothesis`.

| SSDF group and wording of the body (final Version 1.1) | Part of the first pillar mapped to it | Evidence type |
|---|---|---|
| RV.1: identify and confirm vulnerabilities on an ongoing basis. RV.1.1 gathers information on potential vulnerabilities from acquirers, users and public sources and investigates all credible reports | Continuous detection of vulnerabilities by the aggregation job | hypothesis |
| RV.2: assess, prioritize and remediate vulnerabilities. RV.2.1 analyzes the risk of each vulnerability, and RV.2.2 plans and implements risk responses | Prioritization and fixing by the opening condition, VEX and the response-time target | hypothesis |
| PS.3: archive and protect each software release. PS.3.1 securely archives the files and supporting data for each release, and PS.3.2 collects, safeguards, maintains and shares provenance data (an SBOM is the example) | Storage of SBOMs and provenance attestations | hypothesis |
| PW.4: reuse existing, well-secured software. PW.4.1 acquires and maintains third-party components, and PW.4.4 verifies that acquired components meet the organization's requirements throughout their life cycles | Pinned dependencies and the Cooldown | hypothesis |

This correspondence is neither a certification by NIST nor a judgment that a procurement requirement is met. If you are asked for an explanation along SSDF, read the body for your own software and confirm the correspondence.

## CIS Controls v8 Mapping

Implementation Groups (IG1 to IG3) are for you to choose from your organisation's size and risk. This project does not assign an IG. Check safeguard numbers against CIS's official list before you use them.

| CIS Control | Implementation in This Project |
|-------------|-------------------------------|
| **Control 3**: Data Protection | KMS encryption, SnapLock WORM, Tamperproof Snapshot. Confidentiality comes from encryption and access control; WORM protects integrity |
| **Control 8**: Audit Log Management | S3 AP audit pipeline (365-day retention), CloudWatch Logs |
| **Control 11**: Data Recovery | Snapshot + SnapMirror + verified recovery point, logically air-gapped vault and restore testing |
| **Control 13**: Network Monitoring | FPolicy (NFS / SMB only) + CloudWatch + VPC Flow Logs. FPolicy reports file-operation events and is not network monitoring; this row is this project's interpretation |
| **Control 17**: Incident Response Management | Automated blocking + Step Functions orchestration + DLQ alarm |

## Governance Reporting Guidance

When positioning this project's capabilities to a risk committee, compliance officer, or board:

### Appropriate framing

The following is an example wording, not an assurance or a statement of conformance. The content and the audience of a report are decided by the person who owns risk management in your organisation.

> "The approval-based quarantine in the Respond phase (Step Functions) was run end to end on one test volume of a real file system (2026-12-08); it has not been measured at production scale or load. The Recover phase is partial: isolated verification of a candidate Snapshot is in the companion repository's setup, and a restore rehearsal has not been done. The companion observability repository's Lambda direct block took under 2 minutes from ARP detection to the storage-layer block (measured in the companion's verification environment on ONTAP 9.17.1P7D1; the number of runs is in the companion repository's records). Govern-phase maturity and the behavioral ML side of Detect are tracked separately"

### Inappropriate framing

> "Ransomware protection is complete." This project mainly covers Respond and contributes to parts of the other four functions; Govern remains an organizational responsibility

> "Isolated backups mean we are also prepared for a leak." Isolated backups (the logically air-gapped vault, SnapLock, tamperproof snapshots) address the availability and integrity of recovery points; the confidentiality of data already read out is handled by other controls (access control, encryption, auditing). Decisions such as whether to notify belong to legal owners, and this guidance is not legal judgement

### Available evidence artifacts

- CloudFormation deployment records (who deployed what and when)
- CloudWatch Logs (trigger source, action taken, API response)
- DynamoDB verdict records (recovery verification pass/fail)
- SNS notification trails (who was notified, what, when)

The period these records cover, and whether they resist deletion or tampering, depend on the settings of where they are stored (the CloudWatch Logs retention, and whether the place that stores the records uses Object Lock and in which retention mode). Decide and record them per deployment. Whether the records show a control operating over a period or only a point-in-time configuration export also depends on how often they are collected.

### Audit-trail limitations

- The response pipeline logs post-action state but does not currently capture pre-action state (name-mapping/export-policy configuration before the block was applied)
- The SNS trigger message itself is not hashed
- These gaps need addressing if protective Snapshots are intended to serve as formal investigation evidence (chain of custody)

### AWS-Side Evidence Collection Options (AWS Assurance)
AWS Assurance collects evidence from AWS resource configuration and scores readiness per control of a managed framework ([availability announcement](https://aws.amazon.com/about-aws/whats-new/2026/12/aws-assurance-ga/), [frameworks](https://docs.aws.amazon.com/assurance/latest/userguide/frameworks.html)). It is one option for the AWS-side evidence behind this mapping, alongside the artifacts listed above. Its managed NIST CSF 2.0 framework has 106 controls (61 document, 38 hybrid, 7 automated-scan).

| Item | AWS Assurance | This mapping and its ONTAP-side evidence |
|------|---------------|------------------------------------------|
| Evidence source | AWS resource configuration and API activity; uploaded documents for document and hybrid controls | ONTAP settings (ARP, FPolicy, Tamperproof Snapshots), audit logs, the deployment records above |
| Suited for | A per-control readiness view of general AWS resources (S3, IAM, logging, backup settings) across a framework | Showing how ONTAP-internal protections map to CSF 2.0 outcomes |
| Trade-off | In the observation below, FSx for ONTAP resource types were not discovered, so ONTAP-internal controls would rely on uploaded evidence | Does not score AWS-wide resource readiness; evidence is collected by this repository's tooling and by people |

Observation: on 2026-12-07 in ap-northeast-1, one account with the managed NIST CSF 2.0 framework enabled discovered about 1,770 resources of 121 types after about 35 minutes. No resource type with the `fsx:` prefix appeared, although the same account had FSx for ONTAP file systems, SVMs, volumes and backups; the only FSx-related type was the DataSync location type `datasync:locationfsxontap` [E-064]. This is a single observation in one environment on one day. The documentation read (service overview, frameworks, getting started, FAQ) does not list supported resource types, so it does not establish which types Assurance supports.

Controls that rest on ONTAP-internal settings are not AWS Config resources. Per the documentation, document and hybrid controls accept uploaded evidence, and custom frameworks can be defined; neither was tried here, so how uploaded ONTAP evidence would be assessed is not known.

> **Note on status markers**: ✅ indicates that the listed components contribute to part of a CSF 2.0 function (not that the function as a whole is satisfied). The environment and the number of runs are in each row and in the measurement documents. It does not represent compliance certification against any specific regulatory program (FedRAMP, ISMAP, HIPAA, PCI DSS, SOC 2, etc.). Treat these markers as one input when mapping your control requirements to available technical capabilities. Items marked documentation-only are not part of the basis for ✅.

## Operational Considerations

Key caveats:

- **RTO/RPO**: This project does not define fixed RTO/RPO numbers. Those are environment-specific and must be established by each deployment based on business requirements. The measured E2E timing of the companion repository's response module (Lambda) (under 2 min detect-to-block, under 3 min worst-case) is one input for estimating how much more data can be encrypted after detection. It is not a guaranteed SLA. The duration of this repository's Step Functions quarantine has not been measured.
- **False-positive handling**: Automated blocking carries inherent false-positive risk. The TTL auto-unblock companion stack limits lockout duration. Always test with non-production users first, and tune the upstream detection rules before you connect them to the response pipeline.
- **Blast radius**: Both SMB name-mapping deny and NFS export-policy deny are **SVM-wide**: they affect all volumes and shares within the target SVM. Factor this into multi-tenant SVM designs.
- **Same-subnet NACL limitation**: NACL deny rules only apply to traffic crossing subnet boundaries. If attacker client and FSx for ONTAP ENIs are in the same subnet, only the export-policy deny is effective.
- **Data exfiltration gap**: ARP/AI's documented detection conditions are write-side, such as file encryption (entropy + extension change), and no documented condition fires on reads alone [E-012]. A read-only NFS workload (3,000 files, 45,000 reads at the server, about 186 MB) raised no ARP detection in 46 minutes of observation, while a control volume whose files were encrypted at the same time was detected in about 10 minutes (ONTAP 9.19.1P4, ARP/AI, 2026-12-10, once). Reads through S3 Access Points were not tested. FPolicy covers NFS / SMB only [E-015]. Reads through S3 Access Points appear in the ONTAP native audit log with `Source=HTTP` / `Source=S3`, but the requester is not recorded [E-018]. Use audit logs and SIEM behavioural analytics; the procedure is the [exfiltration runbook](../runbooks/data-exfiltration-response.md).
- **Domain Admin bypass**: Users in `FileSystemAdministratorsGroup` (normally Domain Admins) bypass name-mapping deny rules entirely. Always test with non-admin users.
- **Privacy in response logs**: Response logs contain personal data (username, domain, client IP). Apply appropriate access controls and retention policies per your data protection requirements.
- **Evidence retention and deletion permissions**: Set a retention period on the CloudWatch Logs log groups and restrict who can delete them with IAM. Whether the trail resists tampering depends on the storage mechanism behind it (see the audit log destination item in the [exfiltration runbook](../runbooks/data-exfiltration-response.md)).
- **Auto-remediation and AWS Backup**: Auto-remediation that revokes external sharing (EventBridge + Lambda) can make copies into the logically air-gapped vault fail. Exclude events with `userIdentity.invokedBy = backup.amazonaws.com` (documented, [vault guide](../data-protection/aws-backup-logically-air-gapped-vault.md)).
- **NFS client-side caching**: Export-policy deny takes effect immediately server-side, but Linux NFS clients cache access decisions for up to 60 seconds (`actimeo`). NACL deny (cross-subnet) provides immediate packet-level blocking that bypasses client caching.
- **Rollback/undo path**: False-positive blocks can be reversed via CLI (`unblock-smb` or `unblock-nfs`). The TTL auto-unblock stack also removes blocks after a configurable duration.
- **NTFS volume alternatives**: For NTFS security-style volumes, use AD account disable, NTFS ACL removal, or NACL deny instead of name-mapping.
- **Zero Trust alignment**: Of the three Zero Trust principles, deny-by-default is covered by the export-policy deny rules, and assume-breach by recovery points outside the management boundary. Verify-explicitly is not covered, and file-level microsegmentation is not implemented.
- **AWS-specific**: Orchestration uses AWS-native services (Lambda, Step Functions, CloudFormation). ONTAP REST API patterns are portable; the automation layer is not.
- **Relation to Japanese rules**: This repository does not show conformance with the Act on the Protection of Personal Information, the FISC security guidelines or other rules. Under the Act on the Protection of Personal Information, usernames and IP addresses in response logs can be personal data; decide how to handle them with your own legal owner. For the FISC security guidelines, the companion repository's [security addendum](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/automated-response-security-addendum.md) has a FISC guidelines section; see it for procedural requirements such as pre-approval of automated response policies and annual review.
- **Single-point-of-failure awareness**: The response pipeline (SNS → Lambda → ONTAP REST API) depends on IAM role integrity and network reachability. If the Lambda's execution role is compromised or VPC connectivity to ONTAP is lost, the entire automated response is disabled. DLQ alarms detect failed executions, but cannot detect a completely silenced invocation (e.g., SNS subscription removed).
- **Data residency**: Response logs and audit trails remain in the AWS Region where the stack is deployed. For multi-region requirements, deploy per-region stacks independently. See the companion repo's [data-residency guide](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/data-residency.md) for additional guidance.

## References

- [NIST Cybersecurity Framework (CSF) 2.0](https://www.nist.gov/cyberframework)
- [NIST SP 800-61r3 — Incident Handling Guide](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [NIST IR 8374r1 — Ransomware Risk Management: A CSF 2.0 Community Profile](https://csrc.nist.gov/pubs/ir/8374/r1/final)
- [AWS — Ransomware Risk Management on AWS Using the NIST CSF](https://docs.aws.amazon.com/whitepapers/latest/ransomware-risk-management-on-aws-using-nist-csf/technical-capabilities.html)
- [AWS Backup — Restore testing](https://docs.aws.amazon.com/aws-backup/latest/devguide/restore-testing.html)
- [Elastio — Mapping Ransomware Recovery to NIST CSF 2.0](https://elastio.com/blog/mapping-ransomware-recovery-to-nist-csf-20) (a vendor explanation, for reference; not a primary source)
- [NetApp — Fortify your cybersecurity defenses with NIST framework](https://www.netapp.com/it/blog/fortify-cybersecurity-nist-framework/) (a vendor explanation, for reference; not a primary source)
- [NIST CSWP 29: The NIST Cybersecurity Framework (CSF) 2.0](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf)
- [NIST SP 800-218: Secure Software Development Framework (SSDF) Version 1.1 (final)](https://csrc.nist.gov/pubs/sp/800/218/final)
- [NIST SP 800-218 Rev. 1 (Draft): SSDF Version 1.2 (draft, published 2025-12-17)](https://csrc.nist.gov/pubs/sp/800/218/r1/ipd)
- [IPA: Information Security 10 Major Threats 2026 (Japanese)](https://www.ipa.go.jp/security/10threats/10threats2026.html)
- [MITRE ATT&CK: Enterprise Techniques](https://attack.mitre.org/techniques/enterprise/)
- [AWS What's New: AWS Backup adds logically air-gapped vault support for Amazon FSx for NetApp ONTAP](https://aws.amazon.com/about-aws/whats-new/2026/09/aws-backup-air-gapped-vault-fsx-ontap/)
- [AWS Storage Blog: Planning data protection before migration](https://aws.amazon.com/blogs/storage/planning-data-protection-before-migration-how-aws-storage-assessments-model-backup-and-disaster-recovery-costs/)
- [AWS Backup: Logically air-gapped vault](https://docs.aws.amazon.com/aws-backup/latest/devguide/logicallyairgappedvault.html)

## Related Documents

- [companion-repos-integration.md](companion-repos-integration.md): Layer mapping with the observability repo
- [related-articles.md](related-articles.md): Related articles index
- [AWS Backup Logically Air-Gapped Vault](../data-protection/aws-backup-logically-air-gapped-vault.md): how to choose an isolation option
- [Data Exfiltration Response Runbook](../runbooks/data-exfiltration-response.md): steps when exfiltration is suspected
- [Operational Considerations](operational-considerations.md)
- [Cyber Resilience Capability Map (companion repo)](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/cyber-resilience-capability-map.md): Full 6-function mapping with alternative implementation paths and vendor-neutral comparison
