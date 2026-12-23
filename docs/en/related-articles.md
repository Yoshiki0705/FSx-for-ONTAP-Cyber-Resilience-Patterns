# Related Articles Index

Published articles covering the detection and automated response capabilities that integrate with this repository's cyber-resilience architecture.

## Automated Access Blocking (Respond Layer)

These articles describe the automated response module (`ontap_response.py`) from the companion [FSx-for-ONTAP-Observability-integrations](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations) repository. The module implements storage-layer access blocking triggered by any detection source via SNS — the same Respond-phase mechanism that connects to this repo's event-driven response layer.

| Article | Language | Platform | Published |
|---------|----------|----------|-----------|
| [Automated Access Blocking for FSx for ONTAP — From Ransomware Detection to Storage-Layer Deny](https://dev.to/aws-builders/automated-access-blocking-for-fsx-for-ontap-from-ransomware-detection-to-storage-layer-deny-4l2g) | EN | dev.to (AWS Builders) | 2026-07 |
| [Amazon FSx for NetApp ONTAP の自動アクセス遮断 — ランサムウェア検知からストレージ層ブロックまで](https://hakobiya.hatenablog.com/entry/fsxn-automated-incident-response) | JA | hatena blog | 2026-07 |

### Topics Covered

- End-to-end flow: ARP/AI detection → EMS event → observability monitor → SNS → Lambda → ONTAP REST API blocking. The end-to-end time is an observation from the time of publication (under 2 minutes) with no record kept; the recorded figure is the 1.8 s response Lambda (one run)
- SMB user blocking via name-mapping deny + session disconnect
- NFS IP blocking via export-policy deny + NACL deny (network-layer immediate cutoff)
- Snapshot storm prevention (cooldown-based deduplication)
- Verified-clean recovery point workflow (FlexClone + isolated S3 AP scan)
- NIST CSF 2.0 positioning (Respond function — RS.MI + RS.AN)
- Comparison with NetApp Data Infrastructure Insights (DII) Storage Workload Security (same ONTAP mechanisms, different detection source). DII here is the NetApp product, not Deep Instinct
- Unit tests (breakdown in "Unit test breakdown" in the Observability repository's automated response guide), CLI helper, multi-SVM fan-out

### Mapping to This Repo's Layers

| Article Section | This Repo's Layer | Relevant Path |
|-----------------|-------------------|---------------|
| Architecture (SNS → Lambda → ONTAP REST API) | Event-driven response | `solutions/event-driven-response/` |
| ARP/AI detection flow | Storage-native (ARP) | `docs/ontap-native/` |
| NACL deny for NFS | Network layer | `templates/network.yaml` |
| SnapMirror lag monitoring | Data protection | [`deployment-guide.md`](deployment-guide.md#snapmirror-lag-monitoring) |
| NIST CSF 2.0 capability map | Framework mapping | [`cyber-resilience-framework-mapping.md`](cyber-resilience-framework-mapping.md) |
| DII Storage Workload Security comparison | Event-driven response (companion repo) | [Automated response guide FAQ](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/automated-response-guide.md#faq) |

## Series Context

The articles above are Part 18 (EN) / Part 6 (JA) of the "Serverless Observability for FSx for ONTAP" series. Earlier parts in the series that are directly relevant to this repo:

| Part (EN) | Part (JA) | Topic | Relevance to This Repo |
|-----------|-----------|-------|------------------------|
| Part 3 | Part 2 | ARP + FPolicy event-driven detection | `docs/ontap-native/` — ARP configuration patterns |
| Part 17 | Part 5 | CloudWatch Log Alarm (no Metric Filter) | `templates/observability.yaml` — alarm patterns |
| Part 18 | Part 6 | Automated access blocking | `solutions/event-driven-response/` — response orchestration |

The other Japanese parts of the same series are not in the table above because they map only loosely to this repository's patterns. The English part numbers were not checked.

- Part 1 (JA): [FSx for ONTAP 監査ログをサーバーレスで配信 — Lambda + S3 Access Points アーキテクチャ解説](https://hakobiya.hatenablog.com/entry/fsxn-serverless-observability-architecture)
- Part 3 (JA): [9つのObservabilityベンダー比較 — OTel CollectorでFSx for ONTAPログのベンダーロックインを回避](https://hakobiya.hatenablog.com/entry/fsxn-9vendors-otel-lockin)
- Part 4 (JA): [FSx for ONTAP GUI管理 — System Managerの実力とセルフホスト管理コンソール構築ガイド](https://hakobiya.hatenablog.com/entry/fsxn-system-manager-management-console)

## GitHub Source References

The implementation code referenced in the articles lives in the observability repo:

- **Response module**: [`shared/python/ontap_response.py`](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/shared/python/ontap_response.py)
- **CloudFormation template**: [`shared/templates/automated-response.yaml`](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/shared/templates/automated-response.yaml)
- **TTL auto-unblock**: [`shared/templates/automated-response-ttl.yaml`](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/shared/templates/automated-response-ttl.yaml)
- **Recovery verification**: [`shared/templates/restore-verification.yaml`](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/shared/templates/restore-verification.yaml)
- **CLI helper**: [`shared/scripts/automated-response-cli.sh`](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/shared/scripts/automated-response-cli.sh)
- **Detailed guide**: [`docs/en/automated-response-guide.md`](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/automated-response-guide.md)
- **NIST CSF 2.0 map**: [`docs/en/cyber-resilience-capability-map.md`](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/cyber-resilience-capability-map.md)
- **Security addendum**: [`docs/en/automated-response-security-addendum.md`](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/automated-response-security-addendum.md)

## How to Use This Information

If you are deploying this repo's cyber-resilience stack and want the automated blocking capability:

1. Deploy this repo's infrastructure first (network, storage, events)
2. Deploy the observability repo's `automated-response.yaml` stack
3. Wire your detection monitors (CloudWatch Alarm, Datadog, Elastic) to the SNS trigger topic
4. Test with `automated-response-cli.sh test` (dry-run, no actual block)
5. Run a full drill with a test user on a test SVM

## Backup Copies and Shared Vaults (Recovery Records)

These articles report measurements that the [recovery measurement results](recovery-measurement-results.md#relation-to-earlier-records) build on. They are cited as sources; their values are not copied here.

| Article | Language | Platform | Published |
|---------|----------|----------|-----------|
| [AWS Backup now copies FSx for ONTAP backups across Regions and accounts — a new option, measured Tokyo to Osaka](https://dev.to/aws-builders/aws-backup-now-copies-fsx-for-ontap-backups-across-regions-and-accounts-a-new-option-measured-3f60) | EN | dev.to (AWS Builders) | 2026-08 |
| [FSx for ONTAP のバックアップを AWS Backup で別リージョン・別アカウントへコピーする — 東京から大阪で実測](https://hakobiya.hatenablog.com/entry/FSx-for-ONTAP-cross-region-backup-copy) | JA | hatena blog | 2026-08 |
| [Seeing and restoring a RAM-shared logically air-gapped vault from another account and Region — measured](https://dev.to/aws-builders/seeing-and-restoring-a-ram-shared-logically-air-gapped-vault-from-another-account-and-region--2jbe) | EN | dev.to (AWS Builders) | 2026-10 |
| [RAM 共有した AWS Backup 論理エアギャップボールトを別アカウント・別リージョンから見て復元する（FSx for ONTAP 実機検証）](https://hakobiya.hatenablog.com/entry/FSx-for-ONTAP-shared-backup-vault-visibility) | JA | hatena blog | 2026-10 |

## File Archive and Ingest (Copies That Remain, Audit Logs)

These articles report the design and measurements of [archive-verify-delete](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns/blob/main/solutions/data-lifecycle/archive-verify-delete/README.en.md) in S3AccessPoints-Serverless-Patterns. They overlap with this repository on two points: removed files remaining in Snapshot copies and SnapMirror destinations ([Deletion Requests and the Copies That Remain](../data-protection/deletion-requests-and-retained-copies.md)), and whether operations through S3 Access Points are recorded in the ONTAP audit log or in CloudTrail ([forensics evidence guide](forensics-evidence-guide.md)). They are cited as sources; their values are not copied here.

| Article | Language | Platform | Published |
|---------|----------|----------|-----------|
| [Archiveless: Archive and Ingest Between FSx for ONTAP and S3 With Checks and Approval, as Reusable Serverless Code](https://dev.to/aws-builders/archiveless-archive-and-ingest-between-fsx-for-ontap-and-s3-with-checks-and-approval-as-reusable-3n2i) | EN | dev.to (AWS Builders) | 2026-12 |
| [アーカイブレス：FSx for ONTAP と S3 の間で、アーカイブと取り込みを確認と承認つきで自動にする、再利用できるサーバーレスのコード](https://hakobiya.hatenablog.com/entry/fsxn-s3ap-archive-verify-delete) | JA | hatena blog | 2026-12 |
| [Free Up FSx for ONTAP Capacity Without Tracking Archived Files: Reusable Code to Archive to S3 Glacier With Approval](https://dev.to/aws-builders/free-up-fsx-for-ontap-capacity-without-tracking-archived-files-reusable-code-to-archive-to-s3-3j2m) | EN | dev.to (AWS Builders) | 2026-12 |
| [FSx for ONTAP のボリュームの容量を、アーカイブ先を追わずに空ける：整合性チェックと承認つきで S3 Glacier へコピーして元を取り除く、再利用できるコード](https://hakobiya.hatenablog.com/entry/fsxn-s3ap-archive-verify-delete-measured) | JA | hatena blog | 2026-12 |
| [Use S3 Data as Files Under Access Permissions and Audit Logs on FSx for ONTAP: Reusable Serverless Ingest Code](https://dev.to/aws-builders/use-s3-data-as-files-under-access-permissions-and-audit-logs-on-fsx-for-ontap-reusable-serverless-5aoo) | EN | dev.to (AWS Builders) | 2026-12 |
| [S3 のデータを FSx for ONTAP のファイルとして取り込み、アクセス権限と監査ログの下で使う：再利用できるサーバーレスのコード](https://hakobiya.hatenablog.com/entry/fsxn-s3ap-ingest-file-governance) | JA | hatena blog | 2026-12 |

See [companion-repos-integration.md](companion-repos-integration.md) for the complete deployment sequence and layer mapping.
