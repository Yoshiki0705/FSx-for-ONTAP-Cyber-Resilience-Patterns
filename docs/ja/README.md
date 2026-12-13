# FSx for ONTAP Cyber Resilience Patterns

[![CI](https://github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns/actions/workflows/ci.yml/badge.svg)](https://github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns/badge)](https://scorecard.dev/viewer/?uri=github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE)

🌐 **Language**: [English](../../README.md) | 日本語

> NAS 上のファイルがランサムウェアで暗号化され始めたら？ コンパニオンの Observability リポジトリ（関連リポジトリ。一覧は下の「関連プロジェクト・記事」）の Lambda は、ARP の検知から 2 分未満でストレージ層でアクセスを遮断した（実測、ONTAP 9.17.1P7D1。実行回数はコンパニオンリポジトリの記録にあり、ここには書いていない）。本リポジトリは Step Functions による承認つきの隔離を加える。承認つきの隔離のワークフローは、2026-12-08 に FSx for ONTAP（東京リージョン、ONTAP 9.19.1P4、検証用のボリューム 1 つ）で通した。隔離、承認による復旧、拒否から FlexClone を作る経路、失敗時の経路を確かめ、[ランサムウェア復旧の runbook](../runbooks/ransomware-recovery.md) に記録した。export policy の変更は、ウォームな状態で 1 回あたり中央値 830 ms（8 回）だった。ワークフロー全体は人の承認を待つので、所要時間は決まった値にならない。ほかの挙動は、FSx、Secrets Manager、ONTAP REST の模擬に対する単体テストで確かめた。どちらでも分からない点は下の制約の表にある。ARP が検知するまでの時間は、負荷とモデルの世代によって変わる。CloudFormation のテンプレートで、ネットワーク、Event-Driven、Storage の各スタックをデプロイできる。ネットワークと Event-Driven のスタックは、上の通しでデプロイした。

Amazon FSx for NetApp ONTAP 向けの多層サイバーレジリエンスパターン — ストレージネイティブセキュリティ、AI 脅威防御、イベント駆動型自動応答を組み合わせたリファレンスアーキテクチャです。

システム全体を安全に実装するパターンに FSx for ONTAP が現れる理由と、3 本の柱（サプライチェーン、RTO/RPO と SLA/SLO/SLI、フォレンジック）の関係は、[サイバーレジリエンス プログラム](cyber-resilience-programme.md#fsx-for-ontap-を全体システムの実装パターンに置く理由)を参照してください。

## はじめ方 / Get Started

| やりたいこと | ガイド | 読む時間・実行する時間 |
|-------------|--------|---------|
| アーキテクチャを理解する | [Architecture Overview](../architecture/overview.md) | 10 min |
| 新規環境にデプロイする | [クイックスタート](../quickstart-deployment.md) | 45 min |
| スタックごとのデプロイガイドを読む | [デプロイガイド](deployment-guide.md) | 未測定 |
| Event-Driven スタックのパラメーターを決める | [クイックスタート: 決めるパラメーター](../quickstart-deployment.md#決めるパラメーター) | 未測定 |
| 自環境のパラメーターを 3 本の柱をまたいで決める | [サイバーレジリエンス プログラム: 決めるパラメーター](cyber-resilience-programme.md#決めるパラメーター) | 未測定 |
| デプロイ後に通知経路を確認する | [通知経路の確認](alert-path-verification.md) | 未測定 |
| 既存 FSx for ONTAP に追加する | [既存環境ガイド](../deployment-guide-existing-fsxn.md) | 30 min |
| ARP アラートに対応する | [ARP Alert Triage Runbook](../runbooks/arp-alert-triage.md) | 5 min |
| ランサムウェア復旧を実行する | [Recovery Runbook](../runbooks/ransomware-recovery.md) | 15 min |
| セキュリティ層を比較する | [Security Layer Comparison](../comparison-security-layers.md) | 10 min |
| どの管理面で操作できるか調べる | [Management Planes for Cyber Resilience](../management-planes-cyber-resilience.md) | 10 min |
| NIST CSF 2.0 で全体像と限界を把握する | [フレームワークマッピング](cyber-resilience-framework-mapping.md) | 15 min |
| ソフトウェアサプライチェーンの可視化と対応を導入する | [サプライチェーン導入ガイド](supply-chain-adoption-guide.md)（3 本の柱の位置づけは [3 本の柱の全体方針](cyber-resilience-programme.md)） | 未測定 |
| 復旧時間と復旧点の目標（RTO/RPO、SLO）を実測から決める | [復旧時間と復旧点の目標のガイド](recovery-objectives-guide.md)（測定は[復旧の測定結果](recovery-measurement-results.md)） | 未測定 |
| 侵害の調査で残る証跡と、データ側の証拠保全を確認する | [証跡と証拠保全のガイド](forensics-evidence-guide.md)（測定は[フォレンジックの測定結果](forensics-measurement-results.md)） | 未測定 |
| セルフマネージドの ONTAP をセキュリティアドバイザリに合わせてバージョンアップする | [ONTAP のバージョンアップ手順](../ontap-native/ontap-upgrade-for-security-advisories.md) | 未測定 |
| 情報漏洩（持ち出し）を疑ったときに対応する | [Data Exfiltration Response Runbook](../runbooks/data-exfiltration-response.md) | 10 min |
| 管理面の侵害に備えて隔離バックアップを設計する | [Logically Air-Gapped Vault Guide](../data-protection/aws-backup-logically-air-gapped-vault.md) | 15 min |
| S3、EBS、EFS、EKS などのレジリエンス更新に FSx for ONTAP を重ねる案を見る | [7 つの案](resilience-ideas-with-fsx-for-ontap.md)（FIS 用テンプレート付き） | 未測定 |
| 直近の AWS レジリエンス更新を FSx for ONTAP で使う（SnapMirror とクローンを CloudFormation で作る） | [AWS レジリエンス更新と活用](aws-resilience-updates-and-fit.md)、[手順書](../runbooks/native-replication-drill.md) | 未測定 |

各時間は、1 回読む、または 1 回実行する時間の作者の見積りで、時計で測っていない。「未測定」は、手順を通しで時計を見て測っていない、という意味である。

## 役割別の読む順序

| 役割 | 読む順序 |
|------|---------|
| 意思決定者 | [フレームワークマッピング](cyber-resilience-framework-mapping.md)（要約、ガバナンス報告ガイダンス）→ [層比較の選び方](../comparison-security-layers.md#選び方--how-to-choose) → [Adoption Playbook のデータ保護モジュール](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/domains/data-protection/README.md) |
| 設計者 | [Architecture Overview](../architecture/overview.md) → [フレームワークマッピング](cyber-resilience-framework-mapping.md) → [論理エアギャップボールト](../data-protection/aws-backup-logically-air-gapped-vault.md) → `docs/ontap-native/`（[SnapLock](../ontap-native/snaplock-configuration.md)、[Tamperproof Snapshot](../ontap-native/tamperproof-snapshot.md)、[MAV](../ontap-native/mav-configuration.md)） |
| 運用者 | [ARP Alert Triage](../runbooks/arp-alert-triage.md) → [管理面マップ](../management-planes-cyber-resilience.md) → [Ransomware Recovery](../runbooks/ransomware-recovery.md) → [Data Exfiltration Response](../runbooks/data-exfiltration-response.md) → [運用上の注意事項](operational-considerations.md) |
| AI エージェント | [`llms.txt`](../../llms.txt) → [`AGENTS.md`](../../AGENTS.md)（Start here）→ [フレームワークマッピング](cyber-resilience-framework-mapping.md) → [`docs/agent/evidence-ledger.json`](../agent/evidence-ledger.json) → [`docs/agent/supply-chain-policy.json`](../agent/supply-chain-policy.json) |

## アーキテクチャ

```mermaid
flowchart TB
    subgraph 検知
        ARP[ARP/AI 検知]
        FP[FPolicy イベント]
    end

    subgraph スキャン
        TM[TrendAI File Security]
        DI[Deep Instinct]
    end

    subgraph 応答
        EB[EventBridge]
        SF[Step Functions]
        LM[Lambda — 遮断 & Snapshot]
    end

    subgraph 保護
        SL[SnapLock WORM]
        TS[Tamperproof Snapshot]
        MAV[Multi-Admin Verification]
    end

    subgraph 復旧
        FC[FlexClone + S3 AP Scan]
        SM[SnapMirror DR]
    end

    ARP --> EB
    FP --> EB
    TM --> EB
    DI --> EB
    EB --> SF --> LM
    LM --> 保護
    保護 --> 復旧
```

| レイヤー | テクノロジー | 役割 |
|---------|-------------|------|
| ストレージネイティブ | ARP, FPolicy, SnapLock, Tamperproof Snapshot, MAV（FSx for ONTAP 9.18.1P6 では `fsxadmin` からの有効化が拒否された（1 回の観測）[E-025]） | 検知 & 不変性 |
| ファイルスキャン | TrendAI Vision One File Security | リアルタイムマルウェア検知 (Vscan/ICAP) |
| AI 脅威防御 | Deep Instinct for NetApp ONTAP | ゼロデイ脅威防御 |
| イベント駆動 | FPolicy → EventBridge → Step Functions | 自動隔離 & 応答 |
| データ保護 | Snapshot, SnapMirror, FlexClone, AWS Backup logically air-gapped vault（文書のみ。テンプレートは作らない） | 復旧 & 証拠保全 |

<details>
<summary>📂 全パターン一覧</summary>

| ソリューション | ディレクトリ | 説明 |
|--------------|------------|------|
| ONTAP ネイティブセキュリティ | `docs/ontap-native/` | ARP, FPolicy, SnapLock, MAV の構成ガイド（文書のみ。テンプレートもコードもない。MAV は ONTAP 一般の手順。[E-025](../agent/evidence-ledger.json) を参照） |
| TrendAI File Security | `solutions/trendai-file-security/` | Vision One Vscan/ICAP + S3 AP 統合のメモ（README のみ。ハンドラのコードはない。`docs/trendai-file-security/` を参照） |
| Deep Instinct | `solutions/deep-instinct/` | AI ファイルスキャンのメモ（README のみ。ハンドラのコードはない。`docs/deep-instinct/` を参照） |
| イベント駆動応答 | `solutions/event-driven-response/` | FPolicy → EventBridge → Step Functions |
| 可観測性 | `solutions/observability/` | セキュリティメトリクス & CloudWatch ダッシュボード |
| ONTAP カタログのスナップショット | `solutions/ontap-catalog-snapshot/` | ONTAP の版ごとに、管理者が使える CLI コマンドと REST API を記録し、差分を残す Lambda（[エージェント向けプロンプト](../agent-prompts/ontap-catalog-snapshot.md)）|
| 共有ライブラリ | `solutions/shared/` | ONTAP REST API クライアント |

</details>

<details>
<summary>⚠️ 制約・注意事項</summary>

| 制約 | 影響 | 緩和策 |
|-----|------|--------|
| SMB 遮断は SVM 全体に影響 | 対象ボリュームだけでなく全共有が影響 | 高リスクワークロードを専用 SVM に分離 |
| NFS の隔離は 1 つのボリュームを拒否専用の export policy へ移す | `restrict_export_policy` は、ボリュームを export policy `fsxn-quarantine-deny-all`（SVM になければ作る）に付け替え、ボリュームが使っていた policy の名前を返す。ワークフローはその名前を実行の状態に持つ。既存の policy のルールは変更しないので、同じ SVM の他のボリュームのアクセスは変わらない。`restore_export_policy` は、記録した policy へ付け替える。名前が渡されない、その policy がもうない、ボリュームが第三の policy を使っている、のいずれかなら、何も変更せずに通知する。対象は NFS だけで、SMB と S3 Access Points は閉じない（コードを読み、FSx API、Secrets Manager、ONTAP REST の模擬に対する単体テストで確かめた。実機では実行していない） | テストの前に、ボリュームが使う policy を読んでおく（`volume show -fields policy`）。承認には `approvedBy` と `reason` が要る。SMB と S3 Access Points は別に閉じる（[復旧のランブック](../runbooks/ransomware-recovery.md)） |
| 隔離の Lambda は管理エンドポイントを FSx API から探す | Lambda は、FSx のボリュームと SVM の ID を ONTAP の UUID に変え、ファイルシステムの管理エンドポイントを `fsx:DescribeVolumes`、`fsx:DescribeStorageVirtualMachines`、`fsx:DescribeFileSystems` で読む。Lambda は VPC の中にある。`templates/network.yaml` は `EnableNatGateway` が `true` のときだけ NAT ゲートウェイを作り、FSx のインターフェイスエンドポイントは作らない。どちらもないと、この呼び出しは接続タイムアウトで失敗し、ワークフローは通知に進む（テンプレートを読んだ結果。実機では実行していない） | Lambda のサブネットから FSx API への経路（NAT ゲートウェイか、FSx のインターフェイス VPC エンドポイント）を用意する。`FsxManagementEndpoint` は管理エンドポイントを固定するが、UUID の解決は残る |
| NTFS スタイルのボリュームでは、SMB の name-mapping による遮断が適用されない | AD アカウントの無効化か NACL が必要 | [運用上の注意事項](operational-considerations.md) 参照 |
| Domain Admins は遮断を回避できる | `FileSystemAdministratorsGroup` のメンバーは遮断の影響を受けない | 非管理者ユーザーでテスト |
| クライアントと FSx for ONTAP が同じサブネットにあると、NACL による遮断が適用されない | export-policy の拒否だけが有効 | クライアントと FSx for ONTAP の ENI を別サブネットに配置 |
| NFS クライアントが、アクセス判定を最大 60 秒キャッシュする（`actimeo` の設定による） | マウント済みのクライアントが短時間 I/O を続けうる | サブネットをまたぐ即時遮断には NACL を使う |
| 読み取りだけの持ち出しを ARP の検知に頼らない | ARP の入力として文書にあるのは書き込み系の挙動で、読み取りだけで発火する条件は文書にない [E-012]。NFS の読み取りだけの負荷（45,000 回）では 46 分間反応せず、暗号化した対照は約 10 分で検知された（ONTAP 9.19.1P4、1 回）。S3 Access Points 経由は試していない | ファイルアクセス監査と SIEM で見る。[持ち出し対応の runbook](../runbooks/data-exfiltration-response.md) |

詳細: [運用上の注意事項](operational-considerations.md) | [フレームワークマッピング](cyber-resilience-framework-mapping.md)

</details>

<details>
<summary>📚 関連プロジェクト・記事</summary>

### コンパニオンリポジトリ

| リポジトリ | 関係 |
|-----------|------|
| [FSx for ONTAP Adoption Playbook](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook) | このリポジトリのパターンの設計判断（どの制御を選ぶか、何が不可逆か、承認をどう取るか）を持つ。手順は本リポジトリ、可否と理由は Playbook にある |
| [FSx for ONTAP Observability Integrations](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations) | 検知 & 応答プリミティブ（自動遮断、EMS パイプライン、検証済み復旧） |
| [FSx for ONTAP S3 Access Points Serverless Patterns](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns) | 監査 & 復旧ワークフローで使用する S3 Access Points のライフサイクルパターン。[archive-verify-delete](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns/tree/main/solutions/data-lifecycle/archive-verify-delete) は、アクセス頻度の低いファイルを S3 Glacier 系へコピーし、チェックサムの一致と承認の後にだけボリュームから取り除く実装で、承認の記録に署名する。取り除いた後も残るコピーは[こちら](../data-protection/deletion-requests-and-retained-copies.md) |
| [FSx for ONTAP Agentic Access-Aware RAG](https://github.com/Yoshiki0705/FSx-for-ONTAP-Agentic-Access-Aware-RAG) | 本リポジトリが保護する同じデータ上でのパーミッション認識 AI/RAG |

統合ガイド: [JA](companion-repos-integration.md) | [EN](../en/companion-repos-integration.md)

### 記事

- [Amazon FSx for NetApp ONTAP の自動アクセス遮断](https://hakobiya.hatenablog.com/entry/fsxn-automated-incident-response) (JA)
- [Automated Access Blocking — From Ransomware Detection to Storage-Layer Deny](https://dev.to/aws-builders/automated-access-blocking-for-fsx-for-ontap-from-ransomware-detection-to-storage-layer-deny-4l2g) (EN)

全記事一覧: [JA](related-articles.md) | [EN](../en/related-articles.md)

</details>

<details>
<summary>🔧 開発者向け</summary>

### 前提条件

- AWS CLI v2, Python 3.12+, make
- リント・テストには AWS クレデンシャル不要

### コマンド

```bash
make setup && source .venv/bin/activate   # セットアップ
make lint                                  # CloudFormation lint
make test                                  # テスト実行
./scripts/validate-all.sh                  # プッシュ前検証
```

### デプロイ

詳細は [クイックスタート](../quickstart-deployment.md) を参照。

### セキュリティ

- GitHub Actions は SHA ピン固定
- gitleaks によるシークレット検出
- zizmor によるワークフローセキュリティ lint
- OpenSSF Scorecard 監視
- Renovate による依存関係自動更新

### コントリビュート

[CONTRIBUTING.md](../../CONTRIBUTING.md) を参照。

</details>

## License

[MIT](../../LICENSE)

## Author & Disclosure

**Yoshiki Fujiwara** — NetApp Cloud Solutions Architect, AWS Community Builder (Storage)

> 本プロジェクトは個人のコミュニティ貢献であり、NetApp・AWS の公式ドキュメントではありません。セキュリティ層の比較はベンダー中立で対称的なトレードオフ記述を使用しています。フィードバックは [Issues](https://github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns/issues) まで。

---

🌐 **Language**: [English](../../README.md) | 日本語
