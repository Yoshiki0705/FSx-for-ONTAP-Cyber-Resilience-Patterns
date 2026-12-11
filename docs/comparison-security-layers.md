# Security Layer Comparison: ONTAP ARP, TrendAI File Security and Deep Instinct

## Table of Contents / 目次

- [テクノロジー概要 / Technology Overview](#テクノロジー概要--technology-overview)
- [特性比較 / Feature Comparison](#特性比較--feature-comparison)
- [強みとトレードオフ / Strengths and Trade-offs](#強みとトレードオフ--strengths-and-trade-offs)
- [検知カバレッジの補完関係 / Complementary Detection Coverage](#検知カバレッジの補完関係--complementary-detection-coverage)
- [導入パターン / Deployment Patterns](#導入パターン--deployment-patterns)
- [選び方 / How to Choose](#選び方--how-to-choose)
- [パフォーマンスへの影響 / Performance Impact](#パフォーマンスへの影響--performance-impact-considerations)
- [コスト構造 / Cost Structure](#コスト構造--cost-structure)
- [推奨アプローチ / Recommended Approach](#推奨アプローチ--recommended-approach)
- [免責事項 / Disclaimer](#免責事項--disclaimer)

---

## セキュリティレイヤー比較 / Security Layer Comparison

このドキュメントでは、FSx for ONTAP 環境で利用可能な3つのセキュリティテクノロジーを中立的に比較する。
これらは相互に排他的な選択肢ではなく、多層防御における補完的レイヤーである。

This document provides a neutral comparison of three security technologies available for FSx for ONTAP environments.
These are not mutually exclusive alternatives but complementary layers in a defense-in-depth strategy.

---

## テクノロジー概要 / Technology Overview

### ONTAP Autonomous Ransomware Protection (ARP)

ストレージコントローラ内蔵の行動分析エンジン。ファイル操作パターンの異常（大量リネーム、エントロピー変化、拡張子変更）を検知し、自動で保護 Snapshot を作成する。

Built-in behavioral analysis engine within the storage controller. Detects anomalies in file operation patterns (mass renames, entropy changes, extension modifications) and automatically creates protective snapshots.

### TrendAI Vision One — File Security

TrendAI（トレンドマイクロ法人向けブランド）が提供するファイルストレージ向けセキュリティソリューション。シグネチャベース + ヒューリスティック分析により、既知マルウェアをファイル書き込み時にリアルタイム検知・ブロックする。ONTAP Vscan (ICAP プロトコル) 統合で動作。

File storage security solution from TrendAI (Trend Micro's enterprise brand). Uses signature-based + heuristic analysis to detect and block known malware in real-time during file writes. Operates via ONTAP Vscan (ICAP protocol) integration.

### Deep Instinct for NetApp ONTAP

Deep Learning（深層学習）による推論ベースの予防型セキュリティ。従来のシグネチャやヒューリスティックに依存せず、ファイルの構造そのものを AI が分析して悪意の有無を判定する。未知脅威・ゼロデイに対する事前防御を目的とする。

Deep learning inference-based preventive security. Analyzes file structure itself using AI without relying on traditional signatures or heuristics. Designed for pre-emptive defense against unknown threats and zero-day attacks.

---

## 特性比較 / Feature Comparison

| 観点 / Aspect | ONTAP ARP | TrendAI File Security | Deep Instinct |
|--------------|-----------|----------------------|---------------|
| **検知アプローチ** | 行動分析（操作パターン） | シグネチャ + ヒューリスティック | Deep Learning 推論 |
| **検知対象** | ランサムウェア的挙動 | 既知マルウェア全般 | 未知脅威・ゼロデイ |
| **動作レイヤー** | ストレージコントローラ内 | 外部スキャンサーバー (EC2) | 外部エージェント (EC2) |
| **追加インフラ** | 不要（ONTAP 内蔵） | Vscan サーバー EC2 必要 | Agent サーバー EC2 必要 |
| **ブロック能力** | 直接ブロックなし（検知＋Snapshot） | 書き込みブロック可能（FPolicy 連携、**NFS / SMB のみ**） | 書き込みブロック可能（FPolicy 連携、**NFS / SMB のみ**） |
| **レスポンスタイム** | 分単位。suspect の一覧は先に立つが `attack_probability` は書き込みから 10 分以上遅れる（実測） | ミリ秒（インラインスキャン） | ミリ秒（推論完了時） |
| **偽陽性リスク** | 中（旧世代 ARP は学習期間に依存。ARP/AI は事前学習モデル） | 環境依存（測っていない） | 環境依存（測っていない） |
| **シグネチャ更新** | 不要（行動ベース） | 必要（自動更新） | 不要（モデルベース） |
| **ONTAP 統合** | ネイティブ（設定のみ） | Vscan/ICAP 標準統合 | FPolicy / API 統合 |
| **ライセンス** | FSx for ONTAP 利用料に含まれる（追加課金なし） | 別途商用ライセンス | 別途商用ライセンス |
| **運用負荷** | 低（設定後は自動） | 中（サーバー運用、更新管理） | 中（サーバー運用、モデル管理） |

---

## 強みとトレードオフ / Strengths and Trade-offs

### ONTAP ARP

| 強み / Strengths | トレードオフ / Trade-offs |
|-----------------|-------------------------|
| 追加コスト・インフラ不要 | 個別ファイルのマルウェア判定はできない |
| ストレージレイヤーで完結（低レイテンシ） | 学習期間はモデル世代で異なる。**ARP/AI（ONTAP 9.16.1 以降。検証クラスタでは `version` が `5.0`）は学習期間を必要とせず、有効化直後から検知した**（実測 2026-08-26 / ONTAP 9.18.1P3D1）。旧世代 ARP（9.10.1〜9.15.1、9.17.1 までの FlexGroup）は NAS FlexVol で 30 日 |
| 自動 Snapshot による即時復旧ポイント確保 | 低速な暗号化攻撃は検知困難 |
| NFS / SMB / S3 AP の各経路で動作。**S3 AP 経由の書き込み検知は実測済み**（2026-08-26 / ONTAP 9.18.1P3D1、ARP/AI。検知理由は高エントロピー） | 既知マルウェアのシグネチャ判定はできない [E-003]。**検知を遮断の根拠に使えない**（遮断は未測定 → [測定計画](ontap-native/arp-active-mode-measurement-plan.md)） |
| FSx for ONTAP 9.15.1+ で AI 強化版利用可能。バージョンは `security anti-ransomware` の `version` で確認する | 検知精度は ONTAP バージョンに依存 |
| 学習モード→アクティブモードの段階的有効化（ARP/AI では不要。`dry_run` の要求は無言で `enabled` になる） | `attack_probability` は書き込みから 10 分以上遅れて変わる。**この値だけを短時間見ると偽陰性になる**ため suspect の一覧を確認する（実測） |

### TrendAI Vision One — File Security

| 強み / Strengths | トレードオフ / Trade-offs |
|-----------------|-------------------------|
| シグネチャとヒューリスティックによる既知マルウェアの検知（検知率は未測定。ベンダーの記述による） | シグネチャ未対応の未知脅威は検知困難 |
| ONTAP の Vscan（ICAP）の標準の仕組みに接続する | EC2 上の Vscan サーバー運用が必要 |
| Vision One プラットフォームとの統合分析 | スキャンサーバー障害時のフォールバック設計が必要 |
| AWS Marketplace ソリューションとして利用可能 | ファイル書き込み時のレイテンシ増加 |
|  | 商用ライセンスコスト |
|  | 大量同時書き込み時のスキャンサーバースケーリング |
|  | 偽陽性率は環境依存（本リポジトリでは測っていない） |

### Deep Instinct for NetApp ONTAP

| 強み / Strengths | トレードオフ / Trade-offs |
|-----------------|-------------------------|
| 未知脅威・ゼロデイの事前防御 | AI モデルの判定理由の説明性（Explainability）が限定的 |
| シグネチャ更新不要（モデルベース） | 正規ファイルの誤検知（False Positive）への運用対応が必要 |
| 高速推論（ミリ秒オーダー） | EC2 上の Agent 運用が必要 |
| Prevention モードで書き込み前ブロック可能 | 商用ライセンスコスト |
| オフライン環境でも動作可能（ベンダーの記述による。本リポジトリでは確認していない） | モデル更新サイクルの管理 |
| 既知マルウェアも検知可能 | 特定ファイル形式への対応範囲はモデル依存 |

---

## 検知カバレッジの補完関係 / Complementary Detection Coverage

```mermaid
graph LR
    subgraph "Threat Spectrum"
        KNOWN["既知マルウェア<br/>Known Malware"]
        VARIANT["既知の亜種<br/>Known Variants"]
        ZERO["ゼロデイ<br/>Zero-Day"]
        RANSOM["ランサムウェア挙動<br/>Ransomware Behavior"]
        INSIDER["内部不正（破壊）<br/>Insider Threat (destructive)"]
    end

    subgraph "Coverage"
        T_COV["TrendAI: ●●●◐○"]
        D_COV["Deep Instinct: ●●●●○"]
        A_COV["ONTAP ARP: ○○◐●●"]
    end

    KNOWN --- T_COV
    VARIANT --- D_COV
    RANSOM --- A_COV
```

| 脅威タイプ / Threat Type | ONTAP ARP | TrendAI | Deep Instinct |
|-------------------------|-----------|---------|---------------|
| 既知マルウェア（シグネチャあり） | — | ◎ 適する | ○ 検知可能 |
| 既知マルウェアの亜種 | — | ○ ヒューリスティック | ◎ 推論で検知 |
| ゼロデイ（完全未知） | △ 行動で間接検知 | △ ヒューリスティック依存 | ◎ 推論で検知 |
| ランサムウェア（暗号化行動） | ◎ 行動分析で検知 | ○ ファイル単体で検知 | ○ ファイル単体で検知 |
| 低速ランサムウェア（少量ずつ暗号化） | △ パターン蓄積に時間 | ○ 個別ファイルスキャン | ○ 個別ファイルスキャン |
| ファイルレス攻撃 | ◎ 操作行動で検知 | — 対象外 | — 対象外 |
| 内部不正（正当アカウントでの大量コピー、持ち出しのみ） | — 対象外（読み取りだけを条件にした検知は文書にない [E-012]。NFS の読み取りだけの負荷（45,000 回）では 46 分間反応せず、暗号化した対照は約 10 分で検知された（ONTAP 9.19.1P4、1 回）。S3 Access Points 経由は試していない） | — 対象外 | — 対象外 |
| 内部不正（正当アカウントでの大量削除・上書き） | ○ 履歴に対する急増で検知 [E-005] | — 対象外（ファイル単体の判定で、操作の量は入力にない。推論） | — 対象外（ファイル単体の判定で、操作の量は入力にない。推論） |

凡例: ◎ = 主な対象として設計されている、○ = 検知可能、△ = 一定条件下で検知、— = 対象外

持ち出しの検知は監査ログと SIEM で行う（[framework mapping](ja/cyber-resilience-framework-mapping.md) の持ち出し型の節）。
Exfiltration is detected with audit logs and a SIEM (see the exfiltration scenario in the [framework mapping](en/cyber-resilience-framework-mapping.md)).

> **ARP の操作ベース検知には基準が必要**: 改名・削除・作成のレートは検知入力に入っているが、
> 判定は「過去に観測された値」に対するサージ率で行われる（[attack-detection-parameters](https://docs.netapp.com/us-en/ontap-cli-9171/security-anti-ransomware-volume-attack-detection-parameters-show.html)、
> 全文 2026-09-07 取得）。**履歴のないボリュームでは、この列の ◎ / ○ が成立しない可能性がある。**
> 新規ボリュームで 1,000 件の一括改名・一括削除を行い 30 分以内に判定されなかった観測が 1 件ある
> （2026-09-07、ONTAP 9.18.1P3D1 / ARP/AI、**NFSv3 経路**。1 回、再現なし）。原因が履歴の不在かどうかは未確認。
> 詳細と追試の設計は [ARP アクティブモードの挙動 — 測定計画](ontap-native/arp-active-mode-measurement-plan.md) にある。

---

## 導入パターン / Deployment Patterns

### Pattern A: 最小構成（ONTAP ARP のみ）

追加コスト・インフラなしで基本的なランサムウェア防御を実現。

```mermaid
graph LR
    CLIENT[Clients] --> FSX[FSx for ONTAP]
    FSX --> ARP_INT[ARP - Built-in]
    ARP_INT --> SNAP[Auto Snapshot]
    ARP_INT --> ALERT[Alert]
```

| 適している環境 / Suited for | 考慮事項 / Considerations |
|---|---|
| 追加予算が限定的 | 個別ファイルのマルウェア判定はできない |
| まず最小限の防御を即座に有効化したい | 検知は行動パターンに限定される |
| PoC / 評価フェーズ | |

---

### Pattern B: シグネチャベース防御（ARP + TrendAI）

既知脅威のリアルタイムブロック + ランサムウェア行動検知。

```mermaid
graph LR
    CLIENT[Clients] --> FSX[FSx for ONTAP]
    FSX --> FP[FPolicy]
    FP --> VSCAN[TrendAI Vscan]
    FSX --> ARP_INT[ARP]
    VSCAN --> VERDICT{Verdict}
    VERDICT -->|CLEAN| ALLOW[Allow]
    VERDICT -->|INFECTED| BLOCK[Block + Alert]
    ARP_INT --> SNAP[Auto Snapshot]
```

| 適している環境 / Suited for | 考慮事項 / Considerations |
|---|---|
| 既知マルウェアのブロックが最優先 | シグネチャ未対応の新種は通過する可能性 |
| ONTAP の Vscan（ICAP）の標準の仕組みでスキャンしたい環境 | Vscan サーバーの運用管理が必要 |
| TrendAI Vision One を既に他の用途で利用中 | |

---

### Pattern C: AI 予防型防御（ARP + Deep Instinct）

未知脅威の事前防御 + ランサムウェア行動検知。

```mermaid
graph LR
    CLIENT[Clients] --> FSX[FSx for ONTAP]
    FSX --> FP[FPolicy]
    FP --> DI[Deep Instinct Agent]
    FSX --> ARP_INT[ARP]
    DI --> VERDICT{Verdict}
    VERDICT -->|BENIGN| ALLOW[Allow]
    VERDICT -->|MALICIOUS| BLOCK[Block + Alert]
    VERDICT -->|SUSPICIOUS| QUARANTINE[Quarantine + Review]
    ARP_INT --> SNAP[Auto Snapshot]
```

| 適している環境 / Suited for | 考慮事項 / Considerations |
|---|---|
| ゼロデイ・未知脅威が主要リスク | 偽陽性の運用対応プロセスが必要 |
| シグネチャ更新の運用負荷を避けたい | 既知マルウェアの検知は、シグネチャを使う構成のほうが適する場合がある（本リポジトリでは検知精度を測っていない） |
| AI ベースの防御に投資する方針 | |

---

### Pattern D: 多層防御フル構成（ARP + TrendAI + Deep Instinct）

ARP、TrendAI（Vscan）、Deep Instinct の 3 つの検知レイヤーをすべて組み合わせる構成。検知の経路が増える一方で、運用対象（スキャンサーバー、エージェント、ライセンス）とコストも 3 製品分になる。

```mermaid
graph LR
    CLIENT[Clients] --> FSX[FSx for ONTAP]
    FSX --> FP[FPolicy]
    FP --> VSCAN[TrendAI Vscan]
    FP --> DI[Deep Instinct]
    FSX --> ARP_INT[ARP]

    VSCAN --> V1{TrendAI<br/>Verdict}
    DI --> V2{Deep Instinct<br/>Verdict}

    V1 -->|CLEAN| CHECK2{DI Check}
    V1 -->|INFECTED| BLOCK[Block]
    CHECK2 -->|BENIGN| ALLOW[Allow]
    CHECK2 -->|MALICIOUS| BLOCK
    ARP_INT --> SNAP[Auto Snapshot]
```

| 適している環境 / Suited for | 考慮事項 / Considerations |
|---|---|
| 金融、医療、政府機関など高セキュリティ要件の環境 | 運用コスト（ライセンス + インフラ + 人員）が最大 |
| ゼロトラストアーキテクチャの一部として多層防御を実装する環境 | 書き込みレイテンシへの影響が累積する |
| 規制要件で多層スキャンが求められる環境 | 二重スキャンによるリソース消費、偽陽性の相関分析が複雑 |

> **Important note**: Pattern D は重ねる層が最も多く、運用負荷とコストも最も大きい。規制要件がなければ、B または C で足りる環境がある。
> Pattern B または C で、既知マルウェアと未知脅威の双方に対する検知レイヤーを確保できる（カバー率の定量値は未測定）。
> 規制要件で多層スキャンが求められる場合は D、求められない場合は B または C から始める進め方もある。選び方は上の表（適している環境 / 考慮事項）による。

---

## 選び方 / How to Choose

### 意思決定フローチャート / Decision Flowchart

```mermaid
flowchart TD
    START[開始] --> Q1{追加予算・インフラを<br/>投入できるか?}
    Q1 -->|No| PA["Pattern A<br/>(ARP のみ)"]
    Q1 -->|Yes| Q2{主要脅威は?}

    Q2 -->|既知マルウェア中心| Q3{TrendAI Vision One を<br/>既に利用中か?}
    Q2 -->|未知脅威・ゼロデイ中心| PC["Pattern C<br/>(ARP + Deep Instinct)"]
    Q2 -->|両方 / 高セキュリティ要件| PD["Pattern D<br/>(フル構成)"]

    Q3 -->|Yes| PB["Pattern B<br/>(ARP + TrendAI)"]
    Q3 -->|No| Q4{検知の方式の要件は?}

    Q4 -->|シグネチャ照合が要件| PB
    Q4 -->|シグネチャに依らない方式を選ぶ| PC
```

### 選定基準マトリクス / Selection Criteria Matrix

| 判断基準 / Criteria | Pattern A | Pattern B | Pattern C | Pattern D |
|--------------------|-----------|-----------|-----------|-----------|
| 初期コスト | ◎ 最低 | ○ 中 | ○ 中 | △ 高 |
| 運用コスト | ◎ 最低 | ○ 中 | ○ 中 | △ 高 |
| 既知マルウェア防御 | △ | ◎ | ○ | ◎ |
| 未知脅威防御 | △ | △ | ◎ | ◎ |
| ランサムウェア防御 | ○ | ◎ | ◎ | ◎ |
| 運用複雑度 | ◎ 最低 | ○ 中 | ○ 中 | △ 高 |
| レイテンシ影響 | ◎ 最小 | ○ 中 | ○ 中 | △ 大 |
| 導入速度 | ◎ 即時 | ○ 数日 | ○ 数日 | △ 数週間 |

---

## パフォーマンスへの影響 / Performance Impact Considerations

| Technology | 書き込みレイテンシ増加 | スループット影響 | 緩和策 |
|-----------|---------------------|----------------|--------|
| ONTAP ARP | < 1ms（ストレージ内処理） | 無視できる | — |
| TrendAI (Vscan) | 5-30ms (ファイルサイズ依存) | スキャンサーバースケールで緩和 | FPolicy フィルタで対象限定、passthrough-read-open |
| Deep Instinct | 5-20ms (推論時間) | Agent スケールで緩和 | FPolicy フィルタで対象限定、Prevention/Detection モード選択 |
| 全レイヤー併用 | 10-50ms (累積) | 設計上の最大値 | 並列スキャン検討、フィルタリング最適化 |

> **Note**: 上記は概算であり、実環境のファイルサイズ、ネットワーク構成、サーバースペックにより変動する。
> 本番導入前に PoC 環境でのベンチマーク実施を推奨する。

---

## コスト構造 / Cost Structure

| Component | コスト要素 / Cost Elements |
|-----------|--------------------------|
| ONTAP ARP | FSx for ONTAP 利用料に含まれる（追加コストなし） |
| TrendAI File Security | ライセンス費 + EC2 (Vscan サーバー) + ネットワーク転送 |
| Deep Instinct | ライセンス費 + EC2 (Agent) + ネットワーク転送 |
| Event-Driven Response | SQS + EventBridge + Step Functions + Lambda (従量課金) |
| Data Protection | Snapshot ストレージ + SnapMirror 転送（FSx for ONTAP 料金体系内） |

> **Tip**: コスト最適化のためには、FPolicy フィルタリングでスキャン対象を制御することが重要。
> 全ファイルを無条件にスキャンせず、リスクベースで対象を選定する。

---

## サイジングガイド（目安） / Sizing Guide

以下は参考値であり、実環境のワークロードプロファイルに基づく PoC 検証を推奨する。

### FSx for ONTAP スループットキャパシティ目安

| 環境規模 | ユーザー数 | データ量 | 推奨スループット | 推奨 SSD 容量 |
|---------|-----------|---------|----------------|--------------|
| PoC/検証 | ~10 | ~1 TB | 128 MB/s | 1,024 GiB |
| 中小規模 | ~100 | ~10 TB | 256-512 MB/s | 2,048-5,120 GiB |
| 大規模 | ~1,000 | ~100 TB | 1,024-2,048 MB/s | 10,240+ GiB |

### Vscan / Deep Instinct サーバーの目安

| 同時書き込み ops/sec | Vscan EC2 台数 | DI Agent EC2 台数 | インスタンスタイプ |
|---------------------|---------------|-------------------|------------------|
| ~100 | 1 | 1 | c6i.xlarge |
| ~500 | 2 | 2 | c6i.2xlarge |
| ~1,000+ | 3+ (ALB) | 3+ | c6i.2xlarge+ |

> **Note**: サーバー台数はスキャン対象のファイルサイズ分布に強く依存する。
> 大容量ファイル（>100MB）が多い場合は上記より多くのリソースが必要。
> 本番導入前にワークロードプロファイリングと PoC ベンチマークを必須とする。

---

## 推奨アプローチ / Recommended Approach

### PoC クイックスタート（3日間検証セット） / PoC Quick Start (3-Day Validation)

Partner/SI が利用者の環境で最小限の PoC を実施するための手順。

PoC コストの概算（3 日間、ap-northeast-1、2026 年 6 月時点の料金に基づく参考値）:

| コンポーネント | 概算コスト |
|---|---|
| FSx for ONTAP Single-AZ 128 MB/s, 1024 GiB | ~$15/day |
| c6i.xlarge (Vscan or DI Agent) | ~$5/day |
| Lambda, SQS, EventBridge | < $1/day (minimal usage) |
| 合計 / Total | 3 日間の PoC で約 $60-70 |

| Day | Activity | 成果物 / Deliverable |
|-----|----------|---------------------|
| Day 1 | FSx for ONTAP (Single-AZ) デプロイ + ARP 有効化 + FPolicy async 設定 | 基盤稼働確認 |
| Day 2 | テストファイル書き込み + ARP 検知確認（suspect の一覧）+ FPolicy イベント確認 (CloudWatch Logs) | イベントフロー確認 |
| Day 3 | EICAR テストファイルでスキャン検証（TrendAI or DI）+ 隔離動作確認 | End-to-end 検証完了 |

> **Note**: ONTAP 9.16.1 以降（ARP/AI）は学習期間がないため、**3 日の PoC で検知まで観測できる**。
> 9.15.1 以下のクラスタでは 30 日の学習が入るので、PoC では有効化の確認までとする。
> `attack_probability` は 10 分以上遅れて動くので、Day 2 の確認は suspect の一覧で行う。
> フルスキャン検証には Day 2 で Vscan サーバーまたは DI Agent の追加デプロイが必要。
> ARP の遮断挙動は未測定（[測定計画](ontap-native/arp-active-mode-measurement-plan.md)）。

### 段階的導入 / Phased Adoption

ほとんどの環境では、段階的に防御レイヤーを追加することを推奨する。

| Phase | Action | 期間目安 |
|-------|--------|---------|
| Phase 1 | ARP 有効化 + Tamperproof Snapshot | 1日 |
| Phase 2 | FPolicy 設定 + EventBridge 連携 | 1-2週間 |
| Phase 3 | TrendAI または Deep Instinct 導入（要件に応じて選択） | 2-4週間 |
| Phase 4 | フル構成 + 自動レスポンス + 監視ダッシュボード | 4-8週間 |

### 選択の判断基準 / Selection Guidance

| 優先する選択肢 | 適した状況 |
|---|---|
| TrendAI File Security | コンプライアンス要件でシグネチャベーススキャンが必須; 既に TrendAI Vision One エコシステムを利用中; AWS Marketplace ソリューションとしてワンストップで調達したい |
| Deep Instinct | 未知脅威・ゼロデイが主要な懸念事項; シグネチャ更新の運用負荷を避けたい; AI ベースセキュリティへの投資方針がある; オフライン/エアギャップ環境での利用がある |
| 両方を導入 | 金融、医療、政府機関などの高セキュリティ環境; ゼロトラストアーキテクチャの全面採用; 規制要件で多層スキャンが求められる |

---

## 免責事項 / Disclaimer

- 本ドキュメントはリファレンスアーキテクチャとしての技術比較であり、特定製品の推奨・非推奨を意味しない
- 検知精度、パフォーマンス数値は公開情報に基づく概算であり、実環境では異なる場合がある
- 製品固有の機能、価格、サポートについては各ベンダーの最新ドキュメントを参照すること
- 本比較は 2026年6月時点の情報に基づく。各製品は継続的に機能強化されている
- 著者は NetApp 所属の Cloud Solutions Architect です。ベンダー中立な記述を心がけていますが、読者は著者の所属を考慮の上でご判断ください

---

## AWS-Native Alternatives / AWS ネイティブ代替手段

本ドキュメントは FSx for ONTAP の NAS ワークロード保護に特化しているが、AWS エコシステムにはファイル/データ保護に関連する以下のサービスが存在する。ユースケースに応じて検討すべき選択肢として記載する。

| AWS Service | 対象 | 強み | FSx for ONTAP との関係 |
|------------|------|------|----------------------|
| **Amazon GuardDuty Malware Protection** | EBS, S3, ECS/EKS。Malware Protection for AWS Backup は EBS スナップショット、EC2 AMI、S3 リカバリポイント | エージェントレスマルウェアスキャン | NFS/SMB ファイルアクセスには非対応。FSx for ONTAP + Vscan が補完。FSx for ONTAP の復旧ポイントは Malware Protection for AWS Backup の対象外 [E-008]。復旧点の確認は FlexClone + S3 Access Points 経由のスキャン |
| **AWS Backup（標準ボールト）+ Vault Lock** | 全 AWS バックアップ対象 | イミュータブルバックアップ | AWS Backup のボールトで復旧ポイントの削除を防ぐ。SnapLock / Tamperproof Snapshot はボリューム内のファイル・Snapshot を守り、保護する境界が違う。FSx for ONTAP は AWS Backup も利用可能 |
| **AWS Backup 論理エアギャップボールト** | FSx for ONTAP ほか（機能表の対象） | サービス所有アカウントに保存、コンプライアンスモードのロックが常に有効 | 元のファイルシステムが CMK で暗号化されていること [E-009]。対象は RW ボリューム [E-010]。ボールト自身の暗号化キーは AWS 所有キーが既定。選び方は[ボールト文書](data-protection/aws-backup-logically-air-gapped-vault.md) |
| **Amazon Macie** | S3 | 機密データ分類・検出 | 分析対象は S3 汎用バケットのうち対応ストレージクラスのオブジェクト。FSx for ONTAP S3 Access Points 経由のオブジェクトは FSX_ONTAP ストレージクラスで、対象に入らない [E-011]。機密データの検出はコンパニオンリポジトリの PII スキャナー |
| **AWS Security Hub** | 全 AWS リソース | セキュリティスコアリング | EventBridge 連携で本アーキテクチャのアラートを集約可能 |

> **使い分けの考え方**: GuardDuty と Macie は S3・EBS などの AWS リソースを対象にするので、NFS/SMB でアクセスするファイルサーバーの保護には、ストレージレイヤーの FPolicy + Vscan/DI + ARP を組み合わせる。S3 や EBS 中心のワークロードには GuardDuty Malware Protection が適している。
> GuardDuty and Macie target AWS resources such as S3 and EBS, so file servers accessed over NFS/SMB are protected by combining FPolicy, Vscan/DI and ARP at the storage layer; GuardDuty Malware Protection suits S3- and EBS-centred workloads.

---

## References

- [Amazon FSx for NetApp ONTAP — Documentation](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/)
- [NetApp ONTAP — Autonomous Ransomware Protection](https://docs.netapp.com/us-en/ontap/anti-ransomware/)
- [NetApp ONTAP — FPolicy](https://docs.netapp.com/us-en/ontap/nas-audit/fpolicy-config-types-concept.html)
- [TrendAI Vision One — File Security](https://www.trendmicro.com/en_us/business/products/network-security/file-storage-security.html)
- [Deep Instinct for NetApp ONTAP](https://www.deepinstinct.com/partners/netapp)


---

## 原則の移植可能性 / Portable Principles

本プロジェクトは Amazon FSx for NetApp ONTAP をデモンストレーションプラットフォームとして使用しているが、防御多層化の原則とイベント駆動型応答パターンは汎用的に適用可能である。

This project uses FSx for ONTAP because it provides storage-native security features (ARP, FPolicy, SnapLock, Tamperproof Snapshots; Multi-Admin Verification is documented for ONTAP, and on FSx for ONTAP 9.18.1P6 it was refused to fsxadmin in one observation [E-025]) that this project builds on. However, the defense-in-depth principles and event-driven response patterns are broadly applicable.

| 本プロジェクトのデモ内容 | 適用可能な一般原則 |
|------------------------|-------------------|
| ONTAP ARP (行動検知) | データ層でのあらゆる異常検知 |
| FPolicy → EventBridge | あらゆるイベント駆動型セキュリティオートメーション |
| Vscan/ICAP 統合 | あらゆるインラインファイルスキャンアーキテクチャ |
| SnapLock (WORM) | あらゆる不変ストレージによる証拠保全 |
| Step Functions 隔離 | あらゆる自動インシデントレスポンスワークフロー |

| This project demonstrates | Principle applies to |
|---------------------------|---------------------|
| ONTAP ARP (behavioral detection) | Any anomaly detection at the data layer |
| FPolicy → EventBridge | Any event-driven security automation |
| Vscan/ICAP integration | Any inline file scanning architecture |
| SnapLock (WORM) | Any immutable storage for evidence preservation |
| Step Functions quarantine | Any automated incident response workflow |
