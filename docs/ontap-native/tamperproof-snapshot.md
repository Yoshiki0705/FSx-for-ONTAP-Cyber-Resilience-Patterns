# Tamperproof Snapshot Configuration

## 概要 / Overview

Tamperproof Snapshot（スナップショットロック）は、指定した Snapshot を保持期間中は
管理者を含む誰も削除できないようにする機能。ランサムウェアが管理者権限を奪取しても
復旧ポイントを保護する。

Tamperproof Snapshots (Snapshot Locking) prevent anyone — including administrators — from
deleting snapshots until the retention period expires. This protects recovery points even if
an attacker gains admin credentials.

## 前提条件

- ONTAP 9.12.1 以降（CLI で設定する場合、クラスタの全ノード）
  ONTAP 9.12.1 or later on all nodes in the cluster when you configure it with the CLI.
- SnapLock ライセンス（ONTAP One に含まれる）がインストールされ、コンプライアンスクロックが初期化されていること（documented、[snapshot-lock-concept.html](https://docs.netapp.com/us-en/ontap/snaplock/snapshot-lock-concept.html)）。FSx for ONTAP でのライセンスの手続きと課金の扱いは確認できていない
  The SnapLock license (included in ONTAP One) must be installed and the compliance clock initialized (documented, snapshot-lock-concept.html); how FSx for ONTAP handles the license and its billing is not established.
- ボリュームレベルで設定
  Configured per volume.
- Tamperproof Snapshot と FabricPool は同じボリュームで併用できない [E-016]。FSx for ONTAP の容量プールへの階層化を使うボリュームにも同じ制約がかかるかは確認できていない（推論）
  Tamperproof snapshots and FabricPool cannot be enabled on the same volume [E-016]; whether the same applies to volumes that tier to the FSx for ONTAP capacity pool is an inference and unverified.
- 手動で作成する Snapshot の保持期間（`-snaplock-expiry-time`）が効くのは、ボリュームで `snapshot-locking-enabled` が true のとき（documented、[volume-snapshot-create.html](https://docs.netapp.com/us-en/ontap-cli/volume-snapshot-create.html)）
  A retention period set on a manually created snapshot takes effect when `snapshot-locking-enabled` is true on the volume (documented, volume-snapshot-create.html).

## 設定手順

### Step 1: ボリュームでの snapshot locking の有効化

保持期間はボリュームで snapshot locking を有効にしてから効くので、先にボリュームを設定する。
Retention takes effect once snapshot locking is enabled on the volume, so configure the volume first.

```bash
ssh fsxadmin@<management-ip>

# Enable snapshot locking on the volume
volume modify -vserver svm-prod-dev \
  -volume vol_prod_dev \
  -snapshot-locking-enabled true
```

### Step 2: 保持期間付き Snapshot ポリシーの作成と適用

```bash
# Create a snapshot policy with a retention (lock) period
volume snapshot policy create -vserver svm-prod-dev \
  -policy tamperproof-hourly \
  -enabled true \
  -schedule1 hourly \
  -count1 24 \
  -snapmirror-label1 hourly \
  -retention-period1 "72 hours"

# Apply the tamperproof snapshot policy to the volume
volume modify -vserver svm-prod-dev \
  -volume vol_prod_dev \
  -snapshot-policy tamperproof-hourly
```

### Step 3: 確認

```bash
# Verify snapshot locking is enabled on the volume
volume show -vserver svm-prod-dev -volume vol_prod_dev -fields snapshot-locking-enabled

# Show the lock expiry of each snapshot
volume snapshot show -vserver svm-prod-dev -volume vol_prod_dev -fields snaplock-expiry-time
```

## REST API での設定

```bash
# Enable snapshot locking on volume
curl -X PATCH "https://<management-ip>/api/storage/volumes/{volume-uuid}" \
  -H "Content-Type: application/json" \
  -d '{
    "snapshot_locking_enabled": true
  }'

# Create a locked snapshot manually
curl -X POST "https://<management-ip>/api/storage/volumes/{volume-uuid}/snapshots" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "tamperproof-manual-2026-06-25",
    "snaplock_expiry_time": "2026-09-25T00:00:00Z"
  }'
```

Snapshot の `expiry_time` は通常の有効期限で、ロックの期限は `snaplock_expiry_time` で指定する（documented、ONTAP REST API の `POST /storage/volumes/{volume.uuid}/snapshots`）。
On a snapshot, `expiry_time` is the ordinary expiry; the lock expiry is set with `snaplock_expiry_time` (documented, ONTAP REST API `POST /storage/volumes/{volume.uuid}/snapshots`).

## Amazon FSx API と CloudFormation での作成 / Creating through the Amazon FSx API and CloudFormation

ロック付き Snapshot を作る経路は、ONTAP の CLI と REST のほかに、Amazon FSx API がある。2026-11 の発表で、Snapshot、ボリュームのクローン、SnapMirror のレプリケーションを Amazon FSx コンソール、Amazon FSx API、AWS CloudFormation から管理できるようになった（[What's New](https://aws.amazon.com/about-aws/whats-new/2026/11/amazon-fsx-for-netapp-ontap-additional-resources/)）。
Besides the ONTAP CLI and REST API, the Amazon FSx API is a second path for creating a locked snapshot. A 2026-11 announcement added management of snapshots, volume clones and SnapMirror replication from the Amazon FSx console, the Amazon FSx API and AWS CloudFormation ([What's New](https://aws.amazon.com/about-aws/whats-new/2026/11/amazon-fsx-for-netapp-ontap-additional-resources/)).

### Amazon FSx API の `CreateSnapshot`

`CreateSnapshot` のリクエストは、`OntapConfiguration` に `ExpiryTime`、`SnaplockExpiryTime`、`SnapmirrorLabel` を取る。応答の Snapshot の `OntapConfiguration` には `SnaplockExpiryTime`、`UUID`、`SizeInMegabytes` がある。作成直後の Lifecycle は `CREATING` で、状態は `DescribeSnapshots` で読む（documented、[CreateSnapshot](https://docs.aws.amazon.com/fsx/latest/APIReference/API_CreateSnapshot.html)）。
The `CreateSnapshot` request takes `ExpiryTime`, `SnaplockExpiryTime` and `SnapmirrorLabel` in `OntapConfiguration`. The `OntapConfiguration` of the returned Snapshot has `SnaplockExpiryTime`, `UUID` and `SizeInMegabytes`. The initial lifecycle state is `CREATING`, and you read the state with `DescribeSnapshots` (documented, [CreateSnapshot](https://docs.aws.amazon.com/fsx/latest/APIReference/API_CreateSnapshot.html)).

`ExpiryTime` と `SnaplockExpiryTime` は別の項目である。ユーザーガイドが `ExpiryTime` について書くのは、期限までスナップショットが保持され、期限は後から更新で延長・短縮・解除できる、という点である（[Creating a snapshot](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/creating-snapshots.html)）。ロックの期限は `SnaplockExpiryTime` で指定する。ONTAP の REST で `expiry_time` ではなく `snaplock_expiry_time` を使うのと同じ区別で、期限の項目を取り違えない。
`ExpiryTime` and `SnaplockExpiryTime` are different fields. For `ExpiryTime`, the user guide says that the snapshot is retained until that time and that you can extend, shorten or clear it later by updating the snapshot ([Creating a snapshot](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/creating-snapshots.html)). Set the lock expiry with `SnaplockExpiryTime`. This is the same distinction as `expiry_time` versus `snaplock_expiry_time` in the ONTAP REST API; do not swap the two fields.

```bash
# Lock expiry through the Amazon FSx API (placeholders; not run in this repository)
aws fsx create-snapshot \
  --volume-id fsvol-0123456789abcdef0 \
  --name tamperproof-manual \
  --ontap-configuration SnaplockExpiryTime=2026-09-25T00:00:00Z
```

この API の経路は、このリポジトリでは実行していない（測っていない）。コマンドは、リクエストの項目名を示す例である。
This repository has not run the Amazon FSx API path (not measured). The command only shows the request field names.

### CloudFormation の `AWS::FSx::Snapshot`

リソースの文書に載るプロパティは `Name`（必須）、`VolumeId`（必須、変更すると置き換え）、`Tags` である。`OntapConfiguration`、`ExpiryTime`、`SnaplockExpiryTime` はプロパティの一覧にない（[AWS::FSx::Snapshot](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-fsx-snapshot.html)、読んだ時点）。このため、この文書は CloudFormation でロック付き Snapshot を作る例を載せない。SnapMirror 関係のリソースは `AWS::FSx::SnapmirrorRelationship` である（[リソースの文書](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-fsx-snapmirrorrelationship.html)）。
The properties listed in the resource documentation are `Name` (required), `VolumeId` (required; a change replaces the resource) and `Tags`. `OntapConfiguration`, `ExpiryTime` and `SnaplockExpiryTime` are not in the property list ([AWS::FSx::Snapshot](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-fsx-snapshot.html), as read). For that reason this document shows no CloudFormation example of a locked snapshot. The SnapMirror relationship resource is `AWS::FSx::SnapmirrorRelationship` ([resource documentation](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-fsx-snapmirrorrelationship.html)).

### 経路の比較と選び方 / Comparing the paths and how to choose

| 観点 / Aspect | ONTAP の CLI・REST / ONTAP CLI and REST | Amazon FSx API | CloudFormation（`AWS::FSx::Snapshot`） |
|---|---|---|---|
| 認証 / Authentication | ONTAP の認証情報（`fsxadmin` など）と管理エンドポイントへの到達性 / ONTAP credentials (such as `fsxadmin`) and reachability to the management endpoint | IAM | IAM（スタックを操作するプリンシパル）/ IAM (the principal operating the stack) |
| 記録 / Record | ONTAP の管理の監査ログ（[フォレンジック証跡ガイド](../ja/forensics-evidence-guide.md)）/ ONTAP management audit log ([forensics evidence guide](../en/forensics-evidence-guide.md)) | CloudTrail のイベント（AWS の文書に記述あり）/ CloudTrail events (stated in AWS documentation) | CloudTrail のイベント（AWS の文書に記述あり）/ CloudTrail events (stated in AWS documentation) |
| ロック期限の項目 / Lock expiry field | `snaplock_expiry_time`、`-snaplock-expiry-time` | `OntapConfiguration.SnaplockExpiryTime` | プロパティの一覧に項目なし / no field in the property list |
| このリポジトリでの実行 / Run in this repository | 上に手順を記載。この追記のために実行してはいない / steps documented above; not run for this addition | 測っていない / not measured | 測っていない / not measured |

選び方は次のとおり。
How to choose:

- ONTAP の認証情報で運用し、ボリュームごとのポリシーも ONTAP 側で管理しているなら、CLI か REST が既存の手順に合う。管理エンドポイントへ到達できる場所から実行する。
  If you operate with ONTAP credentials and manage per-volume policy on the ONTAP side, the CLI or REST fits the existing procedure. Run it from a place that can reach the management endpoint.
- 呼び出し元を IAM で認可し、CloudTrail に残したいなら、Amazon FSx API が合う。自動化のロールのように、IAM の権限だけで動く実行主体にも向く。
  If you want to authorize the caller with IAM and leave a CloudTrail record, the Amazon FSx API fits. It also suits an executor that works with IAM permissions alone, such as an automation role.
- Snapshot をスタックの資源として宣言したいなら、CloudFormation が合う。ロック期限は、上のとおりプロパティの一覧にないので、ロックが要る場合は別の経路を併用する。
  If you want to declare snapshots as stack resources, CloudFormation fits. The lock expiry is not in the property list, so use another path when you need the lock.
- どの経路でも、ロックは期限の前に外せない。経路を選ぶ前に、[不可逆な決定の確認先](#不可逆な決定の確認先--where-the-irreversible-decisions-are-discussed)を読む。
  On every path, a lock cannot be removed before its expiry. Read [where the irreversible decisions are discussed](#不可逆な決定の確認先--where-the-irreversible-decisions-are-discussed) before choosing.
- 一方の経路で付けたロックが、もう一方の経路から同じ値で見えるかは、測っていない。経路を混ぜる前に、1 回の確認をする。
  Whether a lock set through one path shows the same value through the other path is not measured. Check once before you mix paths.

## 推奨 Snapshot ポリシー（Cyber Resilience）

| Schedule | Count | Retention (Lock) | Purpose |
|----------|-------|------------------|---------|
| Hourly | 24 | 72 hours | 短期復旧（ランサムウェア検知後の immediate recovery） |
| Daily | 14 | 30 days | 中期復旧 |
| Weekly | 4 | 90 days | 長期復旧 + コンプライアンス |

CLI の `volume snapshot restore` で戻せるのは、最新のロック済み Snapshot（documented、snapshot-lock-concept.html）。
With the CLI, `volume snapshot restore` restores the most recent locked snapshot (documented, snapshot-lock-concept.html).

## ARP Snapshot との関係

- ARP が自動作成する Snapshot も Tamperproof 化可能（推論。未確認）
  Snapshots that ARP creates can also be locked (inference, unverified).
- ARP Snapshot 名: `anti_ransomware_backup.*`
- ARP 検知 → 自動 Snapshot 作成 → ロック付与 の自動化を検討

## fsxadmin 権限での制約

- Snapshot locking の有効化/無効化: 可能
- ロック済み Snapshot の削除: **不可**（保持期間満了まで）
- ロック済み Snapshot の保持期間延長: 可能
- ロック済み Snapshot の保持期間短縮: **不可**

## 不可逆な決定の確認先 / Where the irreversible decisions are discussed

Snapshot locking の有効化は、ロック済み Snapshot の保持期間が満了するまで戻せない。承認の
取り方と影響範囲（どのボリューム・どの SVM・どのファイルシステムがいつまで削除できなくなるか）は
FSx for ONTAP Adoption Playbook のモジュールハブにある。本リポジトリは実装手順を持ち、
Playbook が設計判断を持つ。同じ内容を両方に置かない。

Enabling snapshot locking cannot be undone until the locked snapshots' retention expires. How to
gate it, and which resources become undeletable for how long, is covered in the Adoption Playbook
module hubs. This repository holds the implementation steps; the Playbook holds the design
guidance. The material is not duplicated.

| モジュール / Module | 扱う範囲 / Scope |
|---|---|
| [データ保護 / Data Protection](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/domains/data-protection/README.md) （[EN](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/en/domains/data-protection/README.md)） | Snapshot、SnapMirror、SnapLock、バックアップ、ランサムウェア対策の設計判断 |
| [セキュリティ・ガバナンス / Security & Governance](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/domains/security-governance/README.md) （[EN](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/en/domains/security-governance/README.md)） | 不可逆操作の承認、監査ログ、アクセス認可の層 |

## 参照 / References

- [NetApp ONTAP — Tamper-proof Snapshots](https://docs.netapp.com/us-en/ontap/snaplock/snapshot-lock-concept.html)
- [SnapLock Configuration](snaplock-configuration.md)
