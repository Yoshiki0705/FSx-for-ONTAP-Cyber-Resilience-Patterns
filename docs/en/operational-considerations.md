# Operational Considerations

Key caveats for production deployments of FSx for ONTAP Cyber Resilience Patterns.

## Response Timing & SLA

- **RTO/RPO**: This project does not define fixed RTO/RPO numbers — those are environment-specific and must be established by each deployment based on business requirements. The measured E2E timing of the companion repository's response module (Lambda) (under 2 min detect-to-block, under 3 min worst-case) provides a data point for your RPO calculation, not a guaranteed SLA.

## False Positives & Auto-Unblock

- **False-positive handling**: Automated blocking carries inherent false-positive risk. The TTL auto-unblock companion stack (`automated-response-ttl.yaml`) limits lockout duration. Always test with non-production users first, and tune upstream detection rules before connecting them to the response pipeline.
- **Rollback/undo path**: To undo this repository's quarantine workflow, approve the request in the approval queue: the workflow moves the volume back to the export policy name it recorded before the quarantine (`quarantine.originalExportPolicy`). If the recorded name is missing, that policy no longer exists, or the volume uses a policy other than the quarantine policy or the recorded one, the restore changes nothing and reports a failure. If a run finds the volume already quarantined (`already_quarantined`), it records no original; restore from the approval of the execution that first quarantined it. For the companion response module, unblock via CLI (`automated-response-cli.sh unblock-smb --domain <CORP> --user <user>` or `unblock-nfs --ip <ip>`); its TTL auto-unblock stack (`automated-response-ttl.yaml`) also removes blocks after a configurable duration.

## Blast Radius & Scope

- **Scope of the quarantine workflow in this repository**: The Step Functions quarantine workflow (`solutions/event-driven-response/`) changes one volume. It points that volume at a deny-all NFS export policy named `fsxn-quarantine-deny-all` and does not edit any existing export policy, so other volumes of the SVM keep their access. There is one such policy per SVM, shared by the volumes under quarantine, and the workflow refuses to use it if it contains a rule that allows access. It restricts NFS only; SMB and S3 Access Points stay open and are closed separately (see [Ransomware Recovery Runbook](../runbooks/ransomware-recovery.md), "Quarantine Approval Procedure").
- **SVM-wide blocking in the companion response module**: The SMB name-mapping deny described in the [companion repository integration](companion-repos-integration.md) applies to the whole SVM, not to one volume, and so does the NFS export-policy deny of that module, as that module was described when this page was written (this repository's own workflow no longer works that way; the companion module's current behavior was not re-checked). Factor this into multi-tenant SVM designs.
- **Same-subnet NACL limitation**: NACL deny rules only apply to traffic crossing subnet boundaries. If the attacker's client and FSx for ONTAP ENIs are in the same subnet, the NACL has no effect — the export-policy deny (ONTAP-layer) is the only blocking mechanism in that scenario.
- **NFS client-side caching**: Export-policy deny takes effect immediately on the ONTAP server, but Linux NFS clients cache access decisions for up to 60 seconds (`actimeo` default). During this window, an already-mounted client may still perform I/O. The NACL deny rule (for cross-subnet scenarios) provides immediate packet-level blocking that bypasses client caching entirely.

## Detection Gaps

- **Data exfiltration gap**: ARP/AI's documented detection conditions are write-side, such as file encryption (entropy + extension changes), and no documented condition fires on reads alone [E-012]. A read-only NFS workload (3,000 files, 45,000 reads at the server, about 186 MB) raised no ARP detection in 46 minutes of observation, while a control volume whose files were encrypted at the same time was detected in about 10 minutes (ONTAP 9.19.1P4, ARP/AI, 2026-12-10, once). Reads through S3 Access Points were not tested. FPolicy receives NFS / SMB operations only [E-015]. Reads through S3 Access Points appear in the ONTAP audit log with `Source=S3` / `Source=HTTP`, but the requester is not recorded [E-018] (measured 2026-08-26, ONTAP 9.18.1P3D1). Use audit logs and SIEM behavioural analytics; the procedure is the [Data Exfiltration Response Runbook](../runbooks/data-exfiltration-response.md).
- **Domain Admin bypass**: Users who are members of `FileSystemAdministratorsGroup` (typically Domain Admins) bypass name-mapping deny rules entirely. Always test blocking with non-admin users.

## Volume Security Style

- **NTFS volume alternatives**: For volumes using NTFS security style (where name-mapping deny is ineffective), consider: (1) disabling the user's AD account directly, (2) removing the user from NTFS share/file permissions, or (3) using NACL deny rules for network-layer blocking.

## Privacy & Audit

- **Privacy in response logs**: Automated response logs (CloudWatch Logs, SNS messages) contain personal data (username, domain, client IP). Apply appropriate access controls and retention policies.
- **Evidence retention and deletion permissions**: Set a retention period on the CloudWatch Logs log groups and restrict who can delete them with IAM. Whether the trail resists tampering depends on the storage mechanism behind it (see the audit log destination item in the [Data Exfiltration Response Runbook](../runbooks/data-exfiltration-response.md)).

## Architecture Scope

- **Zero Trust alignment**: This architecture implements several Zero Trust principles — deny-by-default (export-policy/name-mapping), verify explicitly (per-request ACL evaluation), assume breach (automated containment + evidence preservation). It does not implement microsegmentation at the file level.
- **AWS-specific implementation**: This project uses AWS-native services (Lambda, Step Functions, CloudFormation, CloudWatch, SNS, EventBridge). It is not directly portable to other cloud providers. The ONTAP REST API patterns are portable across any ONTAP deployment, but the orchestration and automation layer is AWS-specific.

## Data Protection & Isolated Copies

- **File system encryption key**: To copy backups to an AWS Backup logically air-gapped vault, the source file system must be encrypted with a customer managed key [E-009]. This is a different key from the vault's own encryption key (an AWS owned key by default). For a file system on an AWS managed key, the backup job does not fail; it ends "Completed with issues" and the backup stays only in the standard vault (documented, [lag-vault-primary-backup.html](https://docs.aws.amazon.com/aws-backup/latest/devguide/lag-vault-primary-backup.html)). Check that the copy exists in the vault, not only the job status.
- **Backup scope**: FSx for ONTAP volume backups cover RW volumes; DP, LSM, FlexCache and SnapMirror destination volumes and SnapLock FlexGroup volumes are not backed up [E-010].
- **Interaction with auto-remediation**: Auto-remediation that revokes external sharing (EventBridge + Lambda) can make copies into the logically air-gapped vault fail. Exclude events with `userIdentity.invokedBy = backup.amazonaws.com` (documented). See the [vault guide](../data-protection/aws-backup-logically-air-gapped-vault.md).
