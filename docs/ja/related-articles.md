# 関連記事インデックス

本リポジトリのサイバーレジリエンスアーキテクチャと連携する、検知および自動応答機能に関する公開記事の一覧です。

## 自動アクセス遮断（Respond レイヤー）

以下の記事は、コンパニオンリポジトリ [FSx-for-ONTAP-Observability-integrations](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations) の自動応答モジュール（`ontap_response.py`）を解説しています。任意の検知ソースから SNS 経由でトリガーされるストレージ層アクセス遮断を実装しており、本リポジトリのイベント駆動型レスポンスレイヤーに接続される Respond フェーズのメカニズムです。

| 記事 | 言語 | プラットフォーム | 公開時期 |
|------|------|----------------|---------|
| [Automated Access Blocking for FSx for ONTAP — From Ransomware Detection to Storage-Layer Deny](https://dev.to/aws-builders/automated-access-blocking-for-fsx-for-ontap-from-ransomware-detection-to-storage-layer-deny-4l2g) | EN | dev.to (AWS Builders) | 2026-07 |
| [Amazon FSx for NetApp ONTAP の自動アクセス遮断 — ランサムウェア検知からストレージ層ブロックまで](https://hakobiya.hatenablog.com/entry/fsxn-automated-incident-response) | JA | hatena blog | 2026-07 |

### カバーするトピック

- E2E フロー: ARP/AI 検知 → EMS イベント → Observability モニター → SNS → Lambda → ONTAP REST API ブロック。通しの時間は、公開時の観察（2 分以内）で、記録は残っていません。記録があるのは応答 Lambda の 1.8 秒（1 回）です
- SMB ユーザーブロック: name-mapping deny + セッション切断
- NFS IP ブロック: export-policy deny + NACL deny（ネットワーク層での即時遮断）
- Snapshot ストーム防止（クールダウンベースの重複排除）
- 検証済みクリーン復旧ポイントワークフロー（FlexClone + 隔離 S3 AP スキャン）
- NIST CSF 2.0 における位置づけ（Respond 機能 — RS.MI + RS.AN）
- NetApp Data Infrastructure Insights（DII）Storage Workload Security との比較（同じ ONTAP メカニズム、異なる検知ソース）。ここでの DII は NetApp の製品で、Deep Instinct ではない
- ユニットテスト（内訳は Observability リポジトリの自動応答ガイド「ユニットテストの内訳」）、CLI ヘルパー、マルチ SVM ファンアウト

### 本リポジトリのレイヤーとのマッピング

| 記事のセクション | 本リポジトリのレイヤー | 該当パス |
|-----------------|---------------------|---------|
| アーキテクチャ（SNS → Lambda → ONTAP REST API） | イベント駆動型レスポンス | `solutions/event-driven-response/` |
| ARP/AI 検知フロー | ストレージネイティブ（ARP） | `docs/ontap-native/` |
| NFS 用 NACL deny | ネットワークレイヤー | `templates/network.yaml` |
| SnapMirror ラグ監視 | データ保護 | [`deployment-guide.md`](deployment-guide.md) の「SnapMirror ラグ監視」 |
| NIST CSF 2.0 機能マップ | フレームワークマッピング | [`cyber-resilience-framework-mapping.md`](cyber-resilience-framework-mapping.md) |
| DII Storage Workload Security との比較 | イベント駆動型レスポンス（コンパニオンリポジトリ） | [自動応答ガイドの FAQ](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/ja/automated-response-guide.md#faq) |

## シリーズの文脈

上記の記事は「FSx for ONTAP サーバーレス Observability」シリーズの Part 18（EN）/ Part 6（JA）です。本リポジトリに直接関連するシリーズの他のパート:

| Part (EN) | Part (JA) | トピック | 本リポジトリとの関連 |
|-----------|-----------|---------|-------------------|
| Part 3 | Part 2 | ARP + FPolicy イベント駆動型検知 | `docs/ontap-native/` — ARP 設定パターン |
| Part 17 | Part 5 | CloudWatch Log Alarm（Metric Filter 不要） | `templates/observability.yaml` — アラームパターン |
| Part 18 | Part 6 | 自動アクセス遮断 | `solutions/event-driven-response/` — 応答オーケストレーション |

同じシリーズの日本語版の他の回は、本リポジトリのパターンとの直接の対応が薄いため上の表に入れていません。EN の通し番号は確認していません。

- 第 1 回: [FSx for ONTAP 監査ログをサーバーレスで配信 — Lambda + S3 Access Points アーキテクチャ解説](https://hakobiya.hatenablog.com/entry/fsxn-serverless-observability-architecture)
- 第 3 回: [9つのObservabilityベンダー比較 — OTel CollectorでFSx for ONTAPログのベンダーロックインを回避](https://hakobiya.hatenablog.com/entry/fsxn-9vendors-otel-lockin)
- 第 4 回: [FSx for ONTAP GUI管理 — System Managerの実力とセルフホスト管理コンソール構築ガイド](https://hakobiya.hatenablog.com/entry/fsxn-system-manager-management-console)

## GitHub ソース参照

記事で参照されている実装コードは Observability リポジトリにあります:

- **応答モジュール**: [`shared/python/ontap_response.py`](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/shared/python/ontap_response.py)
- **CloudFormation テンプレート**: [`shared/templates/automated-response.yaml`](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/shared/templates/automated-response.yaml)
- **TTL 自動ブロック解除**: [`shared/templates/automated-response-ttl.yaml`](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/shared/templates/automated-response-ttl.yaml)
- **復旧検証**: [`shared/templates/restore-verification.yaml`](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/shared/templates/restore-verification.yaml)
- **CLI ヘルパー**: [`shared/scripts/automated-response-cli.sh`](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/shared/scripts/automated-response-cli.sh)
- **詳細ガイド**: [`docs/en/automated-response-guide.md`](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/automated-response-guide.md)
- **NIST CSF 2.0 マップ**: [`docs/en/cyber-resilience-capability-map.md`](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/cyber-resilience-capability-map.md)
- **セキュリティ補遺**: [`docs/en/automated-response-security-addendum.md`](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/automated-response-security-addendum.md)

## 使い方

本リポジトリのサイバーレジリエンススタックをデプロイし、自動ブロック機能も利用する場合:

1. 本リポジトリのインフラを先にデプロイ（network、storage、events）
2. Observability リポジトリの `automated-response.yaml` スタックをデプロイ
3. 検知モニター（CloudWatch Alarm、Datadog、Elastic）を SNS トリガートピックに接続
4. `automated-response-cli.sh test`（ドライラン、実際のブロックなし）でテスト
5. テスト SVM のテストユーザーでフルドリルを実行

## バックアップのコピーと共有ボールト（復旧の記録）

以下の記事は、[復旧の測定結果](recovery-measurement-results.md#先行記録との関係)が土台にしている測定を報告しています。出典として挙げるだけで、数値は複製しません。

| 記事 | 言語 | プラットフォーム | 公開時期 |
|------|------|----------------|---------|
| [AWS Backup now copies FSx for ONTAP backups across Regions and accounts — a new option, measured Tokyo to Osaka](https://dev.to/aws-builders/aws-backup-now-copies-fsx-for-ontap-backups-across-regions-and-accounts-a-new-option-measured-3f60) | EN | dev.to (AWS Builders) | 2026-08 |
| [FSx for ONTAP のバックアップを AWS Backup で別リージョン・別アカウントへコピーする — 東京から大阪で実測](https://hakobiya.hatenablog.com/entry/FSx-for-ONTAP-cross-region-backup-copy) | JA | hatena blog | 2026-08 |
| [Seeing and restoring a RAM-shared logically air-gapped vault from another account and Region — measured](https://dev.to/aws-builders/seeing-and-restoring-a-ram-shared-logically-air-gapped-vault-from-another-account-and-region--2jbe) | EN | dev.to (AWS Builders) | 2026-10 |
| [RAM 共有した AWS Backup 論理エアギャップボールトを別アカウント・別リージョンから見て復元する（FSx for ONTAP 実機検証）](https://hakobiya.hatenablog.com/entry/FSx-for-ONTAP-shared-backup-vault-visibility) | JA | hatena blog | 2026-10 |

## ファイルのアーカイブと取り込み（削除後に残るコピー、監査ログ）

以下の記事は、S3AccessPoints-Serverless-Patterns の [archive-verify-delete](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns/tree/main/solutions/data-lifecycle/archive-verify-delete) の設計と実測を報告しています。このリポジトリとは、取り除いたファイルが Snapshot と SnapMirror の宛先に残ること（[削除の依頼と、削除後も残るコピー](../data-protection/deletion-requests-and-retained-copies.md)）と、S3 Access Points 経由の操作が ONTAP の監査ログと CloudTrail のどちらに残るか（[フォレンジック証跡のガイド](forensics-evidence-guide.md)）で重なります。出典として挙げるだけで、数値は複製しません。

| 記事 | 言語 | プラットフォーム | 公開時期 |
|------|------|----------------|---------|
| [Archiveless: Archive and Ingest Between FSx for ONTAP and S3 With Checks and Approval, as Reusable Serverless Code](https://dev.to/aws-builders/archiveless-archive-and-ingest-between-fsx-for-ontap-and-s3-with-checks-and-approval-as-reusable-3n2i) | EN | dev.to (AWS Builders) | 2026-12 |
| [アーカイブレス：FSx for ONTAP と S3 の間で、アーカイブと取り込みを確認と承認つきで自動にする、再利用できるサーバーレスのコード](https://hakobiya.hatenablog.com/entry/fsxn-s3ap-archive-verify-delete) | JA | hatena blog | 2026-12 |
| [Free Up FSx for ONTAP Capacity Without Tracking Archived Files: Reusable Code to Archive to S3 Glacier With Approval](https://dev.to/aws-builders/free-up-fsx-for-ontap-capacity-without-tracking-archived-files-reusable-code-to-archive-to-s3-3j2m) | EN | dev.to (AWS Builders) | 2026-12 |
| [FSx for ONTAP のボリュームの容量を、アーカイブ先を追わずに空ける：整合性チェックと承認つきで S3 Glacier へコピーして元を取り除く、再利用できるコード](https://hakobiya.hatenablog.com/entry/fsxn-s3ap-archive-verify-delete-measured) | JA | hatena blog | 2026-12 |
| [Use S3 Data as Files Under Access Permissions and Audit Logs on FSx for ONTAP: Reusable Serverless Ingest Code](https://dev.to/aws-builders/use-s3-data-as-files-under-access-permissions-and-audit-logs-on-fsx-for-ontap-reusable-serverless-5aoo) | EN | dev.to (AWS Builders) | 2026-12 |
| [S3 のデータを FSx for ONTAP のファイルとして取り込み、アクセス権限と監査ログの下で使う：再利用できるサーバーレスのコード](https://hakobiya.hatenablog.com/entry/fsxn-s3ap-ingest-file-governance) | JA | hatena blog | 2026-12 |

完全なデプロイ順序とレイヤーマッピングは [companion-repos-integration.md](companion-repos-integration.md) を参照してください。
