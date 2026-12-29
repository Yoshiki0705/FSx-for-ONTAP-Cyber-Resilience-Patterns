# Tamperproof Snapshot Configuration

## 概要 / Overview

Tamperproof Snapshot（Snapshot locking）は、指定した Snapshot を保持期間中は
管理者を含む誰も削除できないようにする機能。ランサムウェアが管理者権限を奪取しても
復旧ポイントを保護する。

Tamperproof Snapshots (Snapshot Locking) prevent anyone — including administrators — from
deleting snapshots until the retention period expires. This protects recovery points even if
an attacker gains admin credentials.

## 前提条件

- ONTAP 9.12.1 以降（CLI で設定する場合、クラスタの全ノード）
  ONTAP 9.12.1 or later on all nodes in the cluster when you configure it with the CLI.

- SnapLock ライセンス（ONTAP One に含まれる）がインストールされ、コンプライアンスクロックが初期化されていること（documented、[snapshot-lock-concept.html](https://docs.netapp.com/us-en/ontap/snaplock/snapshot-lock-concept.html)）。FSx for ONTAP では、AWS が 2025-03-05 に SnapLock のライセンス料を廃止した（[What's New](https://aws.amazon.com/about-aws/whats-new/2025/03/amazon-fsx-netapp-ontap-no-charges-snaplock-licensing/)）。告知の対象は SnapLock ボリュームのデータで、Tamperproof Snapshot は名指ししていない。2026-12-09 に東京リージョンの FSx for ONTAP（ONTAP 9.19.1P4）で確かめたところ、2 つのノードのコンプライアンスクロックは初期化済みで、ライセンスの手続きをせずにロック付き Snapshot を作れた（1 回）
  The SnapLock license (included in ONTAP One) must be installed and the compliance clock initialized (documented, snapshot-lock-concept.html); on FSx for ONTAP, AWS removed SnapLock licensing fees on 2025-03-05 (What's New); the announcement covers data in SnapLock volumes and does not name Tamperproof Snapshot. On 2026-12-09, on FSx for ONTAP in the Tokyo Region (ONTAP 9.19.1P4), the compliance clocks of both nodes were already initialized, and a locked snapshot was created without any licence step (once).

- ボリュームレベルで設定
  Configured per volume.

- FSx for ONTAP では、Tamperproof Snapshot を階層化するボリュームで使える [E-016]。NetApp の KB は、FSx for ONTAP の ONTAP とオブジェクトストアは完全にマネージドで利用者が触れられないため、SnapLock Compliance と Tamperproof Snapshot に対応できると書いている（[KB](https://kb.netapp.com/on-prem/ontap/DP/SnapLock/SnapLock-KBs/Why_is_TPS_supported_on_fabricpool_volumes_in_FSx_but_not_on-prem_ONTAP)）。AWS のユーザーガイドは、すべての種別の SnapLock ボリュームで容量プールへの階層化に対応すると書いている（[How SnapLock works](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/how-snaplock-works.html)）。オンプレミスの ONTAP では、Tamperproof Snapshot と FabricPool は同じボリュームで併用できない（階層化ポリシー `none` で、階層化したブロックがないときだけ使える）。2026-12-10 に、`TieringPolicy: AUTO` のボリュームで snapshot locking を有効にでき、ジョブは成功した（ONTAP 9.19.1P4、1 回）。2026-12-11 に、別の `AUTO` のボリュームで、ワークフローがロック付き Snapshot を作れた（期限 1 時間）。ロック付き Snapshot がある間に、FSx の `UpdateVolume` で階層化ポリシーを `NONE` に変え、`AUTO` に戻せた。どちらも FSx と ONTAP の両方で変更後の値を読み、ロックの有効化と Snapshot の期限は変わらなかった（1 回）。ロック付き Snapshot のブロックが実際に容量プールへ移るかは確かめていない（データを書かず、冷却期間も待っていない）。`ALL` と `SNAPSHOT_ONLY` は試していない
  On FSx for ONTAP, tamperproof snapshots work on volumes that tier [E-016]. A NetApp KB says FSx for ONTAP supports SnapLock Compliance and tamperproof snapshots because its ONTAP instance and object store are fully managed and not accessible ([KB](https://kb.netapp.com/on-prem/ontap/DP/SnapLock/SnapLock-KBs/Why_is_TPS_supported_on_fabricpool_volumes_in_FSx_but_not_on-prem_ONTAP)), and the AWS user guide says every SnapLock type can tier to the capacity pool ([How SnapLock works](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/how-snaplock-works.html)). On on-premises ONTAP, tamperproof snapshots and FabricPool cannot share a volume (only with tiering policy `none` and no tiered blocks). On 2026-12-10, snapshot locking was enabled on a volume with `TieringPolicy: AUTO` and the job succeeded (ONTAP 9.19.1P4, once). On 2026-12-11, the workflow created a locked snapshot (1-hour expiry) on another `AUTO` volume. While that locked snapshot existed, FSx `UpdateVolume` changed the tiering policy to `NONE` and back to `AUTO`; both FSx and ONTAP read back the new value each time, and the locking flag and the snapshot expiry did not change (once). Whether the blocks of a locked snapshot actually move to the capacity pool was not checked (no data was written and the cooling period was not waited out). `ALL` and `SNAPSHOT_ONLY` were not tried.

- 手動で作成する Snapshot の保持期間（`-snaplock-expiry-time`）が適用されるのは、ボリュームで `snapshot-locking-enabled` が true のとき（documented、[volume-snapshot-create.html](https://docs.netapp.com/us-en/ontap-cli/volume-snapshot-create.html)）
  A retention period set on a manually created snapshot takes effect when `snapshot-locking-enabled` is true on the volume (documented, volume-snapshot-create.html).

## 設定手順

### Step 1: ボリュームでの snapshot locking の有効化

保持期間はボリュームで snapshot locking を有効にしてから適用されるので、先にボリュームを設定する。
Retention takes effect once snapshot locking is enabled on the volume, so configure the volume first.

```bash
ssh fsxadmin@<management-ip>

# Enable snapshot locking on the volume
volume modify -vserver svm-prod-dev \
  -volume vol_prod_dev \
  -snapshot-locking-enabled true
```

### Step 2: 保持期間付き Snapshot ポリシーの作成と適用

次の例は、下の「Snapshot ポリシーの例」の表の 3 つのスケジュールを 1 つのポリシーに入れる形である（`-schedule2`、`-count2`、`-retention-period2` などは [`volume snapshot policy create`](https://docs.netapp.com/us-en/ontap-cli/volume-snapshot-policy-create.html) の項目）。数値は例で、決め方は表の後にある。
The example puts the three schedules of the "Snapshot policy example" table below into one policy (`-schedule2`, `-count2`, `-retention-period2` and so on are parameters of [`volume snapshot policy create`](https://docs.netapp.com/us-en/ontap-cli/volume-snapshot-policy-create.html)). The numbers are examples; how to choose them follows the table.

```bash
# Create a snapshot policy with a retention (lock) period per schedule
volume snapshot policy create -vserver svm-prod-dev \
  -policy tamperproof-policy \
  -enabled true \
  -schedule1 hourly -count1 24 -snapmirror-label1 hourly -retention-period1 "3 days" \
  -schedule2 daily  -count2 14 -snapmirror-label2 daily  -retention-period2 "30 days" \
  -schedule3 weekly -count3 4  -snapmirror-label3 weekly -retention-period3 "90 days"

# Apply the tamperproof snapshot policy to the volume
volume modify -vserver svm-prod-dev \
  -volume vol_prod_dev \
  -snapshot-policy tamperproof-policy
```

保持期間の書式は、NetApp の文書の例が `"1 days"` で、System Manager の説明は時間の単位の範囲を 0 から 24 としている（documented、[snapshot-lock-concept.html](https://docs.netapp.com/us-en/ontap/snaplock/snapshot-lock-concept.html)）。72 時間は `"3 days"` と書く。`"72 hours"` が受理されるかは、確かめていない。
The documentation example uses `"1 days"`, and the System Manager description gives the hours range as 0 to 24 (documented, snapshot-lock-concept.html). Write 72 hours as `"3 days"`; whether `"72 hours"` is accepted has not been checked.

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

リソースの文書に載るプロパティは `Name`（必須）、`VolumeId`（必須、変更すると置き換え）、`Tags` である。`OntapConfiguration`、`ExpiryTime`、`SnaplockExpiryTime` はプロパティの一覧にない（[AWS::FSx::Snapshot](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-fsx-snapshot.html)、2026-12-08 に確認）。このため、この文書は CloudFormation でロック付き Snapshot を作る例を載せない。SnapMirror 関係のリソースは `AWS::FSx::SnapmirrorRelationship` である（[リソースの文書](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-fsx-snapmirrorrelationship.html)）。
The properties listed in the resource documentation are `Name` (required), `VolumeId` (required; a change replaces the resource) and `Tags`. `OntapConfiguration`, `ExpiryTime` and `SnaplockExpiryTime` are not in the property list ([AWS::FSx::Snapshot](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-fsx-snapshot.html), checked 2026-12-08). For that reason this document shows no CloudFormation example of a locked snapshot. The SnapMirror relationship resource is `AWS::FSx::SnapmirrorRelationship` ([resource documentation](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-fsx-snapmirrorrelationship.html)).

### 経路の比較と選び方 / Comparing the paths and how to choose

| 観点 / Aspect | ONTAP の CLI・REST / ONTAP CLI and REST | Amazon FSx API | CloudFormation（`AWS::FSx::Snapshot`） |
|---|---|---|---|
| 認証 / Authentication | ONTAP の認証情報（`fsxadmin` など）と管理エンドポイントへの到達性 / ONTAP credentials (such as `fsxadmin`) and reachability to the management endpoint | IAM | IAM（スタックを操作するプリンシパル）/ IAM (the principal operating the stack) |
| 記録 / Record | ONTAP の管理の監査ログ（[フォレンジック証跡ガイド](../ja/forensics-evidence-guide.md)）/ ONTAP management audit log ([forensics evidence guide](../en/forensics-evidence-guide.md)) | CloudTrail のイベント（AWS の文書に記述あり）/ CloudTrail events (stated in AWS documentation) | CloudTrail のイベント（AWS の文書に記述あり）/ CloudTrail events (stated in AWS documentation) |
| ロック期限の項目 / Lock expiry field | `snaplock_expiry_time`、`-snaplock-expiry-time` | `OntapConfiguration.SnaplockExpiryTime` | プロパティの一覧に項目なし / no field in the property list |
| このリポジトリでの実行 / Run in this repository | 上に手順を記載。この文書を書くときに実行していない / steps documented above; not run when this document was written | 測っていない / not measured | 測っていない / not measured |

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

## Snapshot ポリシーの例（Cyber Resilience）

次の表は例である。値を導いた、侵害から検知までの時間、容量、費用の入力は、このリポジトリにない。自組織の値は、表の後の「決め方」で決める。
The table below is an example. This repository has no input (time from compromise to detection, capacity, cost) from which the values were derived. Set your own values with "How to choose" after the table.

| スケジュール / Schedule | 個数 / Count | 保持期間（ロック）/ Retention (Lock) | 目的 / Purpose |
|----------|-------|------------------|---------|
| Hourly | 24 | 72 hours | 短期復旧（ランサムウェアの検知後にすぐ戻す） |
| Daily | 14 | 30 days | 中期復旧 |
| Weekly | 4 | 90 days | 長期復旧（保持期間は自組織の要件から決める。法定の保存期間を満たすかは、この文書は示さない） |

### 決め方 / How to choose

- ロックの保持期間は、想定する侵害から検知までの最長の時間と、復旧点を選ぶ調査の時間を足した値より長くする。AWS Well-Architected Framework の REL09-BP05 は、保持期間を侵害から検知までの時間より長くすることを求める。
  Make the lock period longer than the longest time you expect between a compromise and its detection plus the time to investigate and choose a recovery point. REL09-BP05 of the AWS Well-Architected Framework asks for a retention period longer than the time from compromise to detection.

- ロックの保持期間は、Snapshot の保持数（count）より優先される。期限が切れていない間は、count を超えても Snapshot は消えない（documented、snapshot-lock-concept.html）。したがって、残る Snapshot の数は、おおよそ「ロックの保持期間 ÷ 作成の間隔」になる。この表の Hourly は、count が 24 でもロックが 72 時間なので、最大で約 72 個が残る。Daily は、count が 14 でもロックが 30 日なので、約 30 個が残る。Weekly は、count が 4 でもロックが 90 日なので、約 13 個が残る。
  The lock period takes precedence over the keep count: an unexpired snapshot is not removed even when the count is exceeded (documented). The number of snapshots that remain is therefore about the lock period divided by the creation interval. With Hourly in this table the count is 24 but the lock is 72 hours, so up to about 72 snapshots remain; Daily has a count of 14 but a 30-day lock, so about 30 remain; Weekly has a count of 4 but a 90-day lock, so about 13 remain.

- 容量は、ボリュームの 1 日あたりの変更量（GiB）に、ロックの保持日数を掛けて見積もる。決める前に、ボリュームあたりの Snapshot の数の上限（Hub のノートが引く）までの距離と、Snapshot の使用容量を確かめる。この見積りの式は、このリポジトリでは測っていない。
  Estimate capacity as the volume's daily change volume (GiB) multiplied by the lock period in days. Before you decide, check the distance to the per-volume snapshot limit (cited in the Hub note) and the capacity the snapshots use. This repository has not measured this formula.

- ロックは期限まで戻せない。使い捨てのボリュームで、短い期限（数分から数時間）の動作を 1 回確かめてから、本番の期限を決める。
  A lock cannot be undone before its expiry. Check the behavior once on a throwaway volume with a short expiry (minutes to hours) before you set the production expiry.

### 復元の経路: ロック付きの Snapshot からの復元 / Restoring from locked snapshots

NetApp の文書は、CLI の `volume snapshot restore` でロックした Snapshot を戻せるのは、それが最新の場合だけで、より新しい期限内の Snapshot が 1 つでもあれば失敗する、と書く（documented、snapshot-lock-concept.html）[E-065]。上の例のポリシーでは、Hourly の Snapshot が毎時作られ、72 時間は消えない。したがって、攻撃前のロック付き Snapshot へ `volume snapshot restore` で戻す操作は、より新しい期限内の Snapshot が残る間、失敗する。ロックのない Snapshot へ戻す場合も、より新しいロック付き Snapshot が残るなら、同じ理由で失敗する見込みである（推論。この条件は文書に明記されておらず、測っていない）。
The documentation says that with the CLI, `volume snapshot restore` restores a locked snapshot only if it is the most recent one, and fails when any later unexpired snapshot exists (documented, snapshot-lock-concept.html) [E-065]. With the example policy an Hourly snapshot is created every hour and kept for 72 hours, so restoring a pre-attack locked snapshot with `volume snapshot restore` fails while later unexpired snapshots exist. Restoring to an unlocked snapshot is expected to fail for the same reason when later locked snapshots remain (inference; the documentation does not state this condition and it was not measured).

ロック付きの Snapshot から volume clone を作れることは、同じ文書にある（documented）。ロック方針のもとでの復旧の基本の経路は FlexClone（`volume clone create -parent-snapshot`）で、クローンへのクライアントの切り替え、またはクローンから元のボリュームへのデータのコピーが続く。この経路の、クローン作成から後半までの通しは、このリポジトリでは測っていない。手順は[ランサムウェア復旧の runbook](../runbooks/ransomware-recovery.md)の Option B にある。
The same documentation says volume clones can be created from a locked snapshot (documented). Under a lock policy, the primary recovery path is a FlexClone (`volume clone create -parent-snapshot`), followed by pointing clients at the clone or copying data from the clone back to the original volume. This repository has not measured that path from clone creation through its second half. The steps are in Option B of the [ransomware recovery runbook](../runbooks/ransomware-recovery.md).

## ARP Snapshot との関係

- ONTAP の文書（[Recover data after a ransomware attack with ONTAP ARP/AI](https://docs.netapp.com/us-en/ontap/anti-ransomware/recover-arpai.html)）は、最新の ARP Snapshot にロックがあり、`volume snapshot restore` で前の Snapshot へ戻すときは、そのロックを先に外すと書く。この文書の `-snaplock-expiry-time` で、ARP が作った Snapshot に期限つきのロックをかけられるかは、測っていない。
  The ONTAP documentation ([Recover data after a ransomware attack with ONTAP ARP/AI](https://docs.netapp.com/us-en/ontap/anti-ransomware/recover-arpai.html)) says the most recent ARP snapshot has a lock, and that the lock is released first when you restore an earlier snapshot with `volume snapshot restore`. Whether a snapshot that ARP created can take a time-limited lock with `-snaplock-expiry-time` as in this document was not measured.

- ARP Snapshot 名: ONTAP 9.16.1 以前は `Anti_ransomware_backup.*`。9.17.1 以降は `Anti_ransomware_periodic_backup.*`（4 時間間隔）と `Anti_ransomware_attack_backup.*`（異常への応答）（documented、同じページ）
- ARP の検知から、Snapshot の作成、ロックの付与までを自動にする前に、ARP の Snapshot がロックできるかを確かめる。ロックは期限まで戻せず、ロックした Snapshot は期限まで容量を使い続ける。試すときは、使い捨てのボリュームで短い期限にする。
  Before you automate ARP detection, snapshot creation and locking, check whether ARP snapshots can be locked. A lock cannot be undone before its expiry, and a locked snapshot keeps using capacity until then. Try it on a throwaway volume with a short expiry.

## fsxadmin 権限での制約 / Constraints with fsxadmin

- Snapshot locking の有効化: `fsxadmin` で行える（[fsxadmin-limitations.md](fsxadmin-limitations.md) の表）。
  Enabling snapshot locking: possible with `fsxadmin` (table in fsxadmin-limitations.md).

- Snapshot locking の無効化: すべてのロック済み Snapshot が期限を過ぎて削除されるまで、行えない（documented、snapshot-lock-concept.html）。期限内のロック済み Snapshot があるボリュームは削除できず、ONTAP を以前の版へ戻すこともできない [E-057]。`fsxadmin` が無効化の操作そのものを許されるかは、測っていない。
  Disabling snapshot locking: not possible until every locked snapshot is past its expiry and deleted (documented). A volume with unexpired locked snapshots cannot be deleted, and ONTAP cannot be reverted to an earlier version [E-057]. Whether `fsxadmin` is allowed the disable operation itself has not been measured.

- ロック済み Snapshot の削除: 保持期間の満了まで、行えない（documented）。
  Deleting a locked snapshot: not possible until the retention period expires (documented).
  - 満了の直後の削除: 2026-12-11 に、期限（壁時計の時刻）の 49 秒後に FSx の `DeleteSnapshot` を呼ぶと、Snapshot は `DELETING` から理由なしに `AVAILABLE` へ戻った。約 1 時間後の再実行では削除できた。そのとき 2 ノードのコンプライアンスクロックは、実時間より 54〜57 秒遅れていた（1 回）。満了の判定がコンプライアンスクロックで行われるなら、この遅れで説明できるが、確かめていない。削除の自動化は、期限から数分待つか、ONTAP の `expired` が `true` になったことを読んでから削除する。
    Deleting right after expiry: on 2026-12-11, FSx `DeleteSnapshot` called 49 seconds after the expiry (wall-clock time) returned the snapshot from `DELETING` to `AVAILABLE` with no reason; a retry about an hour later deleted it. At that time the compliance clocks of both nodes were 54 to 57 seconds behind real time (once). This would be explained if expiry is judged by the compliance clock, which was not confirmed. Automation that deletes after expiry should wait a few minutes past the expiry, or read ONTAP's `expired` as `true` before deleting.

- ロック済み Snapshot の保持期間の変更: 変更のコマンドは `volume snapshot modify-snaplock-expiry-time` である（documented、snapshot-lock-concept.html）。期限を延長できるか、短縮が拒否されるかは、出典を読んでおらず、測っていない。
  Changing the retention period of a locked snapshot: the command is `volume snapshot modify-snaplock-expiry-time` (documented). Whether extending is allowed and whether shortening is refused is not sourced, and I did not measure it.

## 不可逆な決定の確認先 / Where the irreversible decisions are discussed

Snapshot locking の有効化は、ロック済み Snapshot の保持期間が満了するまで戻せない。承認の
取り方と影響範囲（どのボリューム・どの SVM・どのファイルシステムがいつまで削除できなくなるか）は
FSx-for-ONTAP-Adoption-Playbook（以下 Hub）のモジュールハブにある。本リポジトリは実装手順を持ち、
Hub が設計判断を持つ。同じ内容を両方に置かない。

Enabling snapshot locking cannot be undone until the locked snapshots' retention expires. How to
gate it, and which resources become undeletable for how long, is covered in the module hubs of the
FSx-for-ONTAP-Adoption-Playbook repository (the Hub). This repository holds the implementation steps; the Hub holds the design
guidance. The material is not duplicated.

| モジュール / Module | 扱う範囲 / Scope |
|---|---|
| [データ保護 / Data Protection](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/domains/data-protection/README.md) （[EN](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/en/domains/data-protection/README.md)） | Snapshot、SnapMirror、SnapLock、バックアップ、ランサムウェア対策の設計判断 |
| [セキュリティ・ガバナンス / Security & Governance](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/domains/security-governance/README.md) （[EN](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/en/domains/security-governance/README.md)） | 不可逆操作の承認、監査ログ、アクセス認可の層 |

## 参照 / References

- [NetApp ONTAP — Tamper-proof Snapshots](https://docs.netapp.com/us-en/ontap/snaplock/snapshot-lock-concept.html)
- [SnapLock Configuration](snaplock-configuration.md)
