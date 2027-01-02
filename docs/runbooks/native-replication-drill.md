# Native replication and recovery drill with CloudFormation / CloudFormation による複製と復旧演習
> **Status / 状態**: Both templates and the break and resync steps were run on a verification environment between 2026-11-30 and 2026-12-13; the results and the template changes they caused are in "Results on a verification environment". Each result is n=1 to n=5 on one pair of file systems. / 2 つのテンプレートと、解除と再同期の手順を、2026-11-30 から 2026-12-13 に検証環境で実行しました。結果と、それで直したテンプレートの箇所は「検証環境での実行結果」にあります。どの結果も、1 組のファイルシステムでの 1 回から 5 回です。
## 日本語
手順は A から D の順に進めます。
### 目的と範囲
2026-11 の更新（[背景と位置づけ](../ja/aws-resilience-updates-and-fit.md)）で、スナップショット、クローン、SnapMirror 複製を CloudFormation で作れるようになりました。この手順書は、その 2 つのテンプレートで検証環境を作り、状態を確認し、後片付けするまでを示します。
| テンプレート | 作るもの | スタックを削除したとき |
|---|---|---|
| `templates/native-replication.yaml` | 転送先の DP ボリューム、SnapMirror の関係。任意でクラスターピア、SVM ピア、SnapMirror ポリシー | 関係とピア類は消える。DP ボリュームは残る（`DeletionPolicy: Retain`） |
| `templates/recovery-drill-clone.yaml` | スナップショットと、そこからのクローン | クローンは消える。スナップショットは残る（`DeletionPolicy: Retain`。理由は実行結果の節） |
このテンプレートは AWS Backup や FSx バックアップの代わりではありません。守る範囲の違いは[背景と位置づけ](../ja/aws-resilience-updates-and-fit.md#選び方)の表にあります。
### 事前条件
1. 転送元と転送先に FSx for ONTAP のファイルシステムが 1 つずつあり、転送先に複製を受ける SVM があること。同じリージョンとアカウントで始めるのが最も単純です。
2. 転送元ボリュームの使用量が分かっていること。DP ボリュームの大きさ（`DestinationVolumeSizeMiB`）は、転送元の使用量以上にします。
3. ピアリングを自分で作る場合（`PeeringMode=CreateDestinationSide`）は、クラスターピアのパスフレーズを入れた Secrets Manager のシークレットが要ります。カスタマーマネージドキーで暗号化し、キーポリシーで Amazon FSx に `kms:Decrypt` を許可し、シークレットのリソースポリシーで `fsx.amazonaws.com` に `secretsmanager:GetSecretValue` を許可します。作り方は [FSx for ONTAP ユーザーガイドの複製の章](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/scheduled-replication.html)にあります。
4. 転送元側のクラスターピア。転送先側はこのテンプレートが作ります。転送元側は同じ章の手順（`aws fsx create-cluster-peer`）で作ります。前の試行で作った転送元側のピアを残したまま転送先側だけを作り直すと、転送先側が `unavailable` のまま 25 分以上進みませんでした（1 回観測）。作り直すときは両側を作り直します。
5. 課金の見積り。転送先に 2 つ目のファイルシステムの料金がかかります。[検証環境の費用](../verification-environment-cost.md)の方法で見積もってから始めます。
### 手順 A: 複製の作成
値は例です。`fs-` や `svm-` などの ID は、自分の環境のものに置き換えます。
1. 転送元ファイルシステムのインタークラスター IP を読む（転送先側のピアに `SourceInterclusterAddresses` として渡す）。
   ```
   aws fsx describe-file-systems --file-system-ids fs-0123456789abcdef0 --query 'FileSystems[0].OntapConfiguration.Endpoints.Intercluster.IpAddresses'
   ```
2. 既存のピアがあるとき（`PeeringMode=Existing`）。
   ```
   aws cloudformation deploy --template-file templates/native-replication.yaml --stack-name fsxn-cr-replication-dev --parameter-overrides DestinationFileSystemId=fs-0123456789abcdef0 DestinationSvmId=svm-0123456789abcdef0 DestinationVolumeName=vol_data_dr DestinationVolumeSizeMiB=10240 SourceSvmName=svm_prod SourceVolumeName=vol_data TransferSchedule=hourly
   ```
3. ピアも作るときは 2 段階にします。SVM ピアをクラスターピアが `available` になる前に作ると、`Job failed: no access` で失敗しました（2 回観測）。まず `PeeringMode=ClusterPeerOnly` でクラスターピアだけを作り、`describe-cluster-peers` の `Status` が `available` になってから、同じスタックを `PeeringMode=CreateDestinationSide` で更新します。`SourceInterclusterAddresses` はカンマ区切りで渡します。
   ```
   aws cloudformation deploy --template-file templates/native-replication.yaml --stack-name fsxn-cr-replication-dev --parameter-overrides PeeringMode=ClusterPeerOnly PeerClusterName=source-cluster SourceInterclusterAddresses=10.0.x.x,10.0.y.y PassphraseSecretArn=<secret-arn> DestinationFileSystemId=fs-0123456789abcdef0 DestinationSvmId=svm-0123456789abcdef0 DestinationVolumeName=vol_data_dr DestinationVolumeSizeMiB=10240 SourceSvmName=svm_prod SourceVolumeName=vol_data
   aws cloudformation deploy --template-file templates/native-replication.yaml --stack-name fsxn-cr-replication-dev --parameter-overrides PeeringMode=CreateDestinationSide PeerClusterName=source-cluster SourceInterclusterAddresses=10.0.x.x,10.0.y.y PassphraseSecretArn=<secret-arn> DestinationFileSystemId=fs-0123456789abcdef0 DestinationSvmId=svm-0123456789abcdef0 DestinationVolumeName=vol_data_dr DestinationVolumeSizeMiB=10240 SourceSvmName=svm_prod SourceVolumeName=vol_data
   ```
   転送元と転送先の SVM 名が同じときは、`PeerSvmAlias` に別名を渡します（そうしないと SVM ピアが拒否されると、ユーザーガイドにあります）。
4. 状態を読む。`State` が `SNAPMIRRORED` になれば、初回の転送が終わっています。
   ```
   aws fsx describe-snapmirror-relationships --filters Name=destination-volume-id,Values=fsvol-0123456789abcdef0 --query 'SnapmirrorRelationships[0].[Lifecycle,State,Healthy,LagTimeInMinutes]'
   ```
5. 判定。`Lifecycle=CREATED`、`State=SNAPMIRRORED`、`Healthy=true` の 3 つがそろえば成功です。`Lifecycle=FAILED` のときはスタックのイベントとリレーションシップの詳細を読みます。
### 手順 B: 復旧演習のクローンの作成
1. 演習の対象ボリュームを決める。本番のボリュームを直接クローンせず、まず転送先のコピーか、検証用のボリュームで試します。
2. スタックを作る。
   ```
   aws cloudformation deploy --template-file templates/recovery-drill-clone.yaml --stack-name fsxn-cr-drill-dev --parameter-overrides ParentVolumeId=fsvol-0123456789abcdef0 StorageVirtualMachineId=svm-0123456789abcdef0 CloneVolumeName=vol_drill_clone CloneJunctionPath=/drill_clone
   ```
   既存のスナップショットから作るときは `ExistingSnapshotId` に ID を渡します。
3. クローンをマウントし、[復旧目標ガイドの演習の確認項目](../ja/recovery-objectives-guide.md#リストア訓練とリストア試験の実施)（読み取り、受け入れ条件、時間、データ損失）を記録する。マウントの方法は[ランサムウェア復旧の手順書](ransomware-recovery.md)にあります。
4. 時間を測るとき。1 回の値で効果を主張せず、同じ構成の繰り返しのばらつきを先に測ります（[復旧目標ガイド](../ja/recovery-objectives-guide.md)）。
### 手順 C: 転送先を書き込み可能にする切り替えの演習
SnapMirror の関係の解除（break）と再同期は、FSx の API の `UpdateSnapmirrorRelationship` で行えます（[API リファレンス](https://docs.aws.amazon.com/fsx/latest/APIReference/API_UpdateSnapmirrorRelationship.html)。検証環境で実行済み）。この API を持つ AWS CLI が要ります（この Mac の 2.38.3 にはなく、boto3 1.44.14 にはあります）。
1. `describe-snapmirror-relationships` で `State` が `SNAPMIRRORED` で、転送が動いていないことを確認する。
2. 解除する。
   ```
   aws fsx update-snapmirror-relationship --snapmirror-relationship-id snapmirror-0123456789abcdef0 --state BROKEN_OFF
   ```
3. 解除が反映されたことを `describe-snapmirror-relationships` の `State` が `BROKEN_OFF` になったことで確かめる。呼び出しが成功を返しても、1 回目は 10 分たっても `SNAPMIRRORED` のままでした（1 回観測）。もう一度呼ぶと 20 秒で `BROKEN_OFF` になりました。
4. DP ボリュームにはジャンクションパスがないので、`aws fsx update-volume --volume-id <dp-volume-id> --ontap-configuration JunctionPath=/<name>` を付けてからマウントする。解除の前に付けようとすると、呼び出しは成功を返しても反映されませんでした（1 回観測）。
5. 切り戻し。`--state SNAPMIRRORED` は、解除された関係を再同期します。再同期は転送先に書いたデータを破棄します（API リファレンス）。ユーザーが作ったスナップショットは複製されず、スナップショットポリシーが止まることがあります（[AWS re:Post のナレッジ記事](https://repost.aws/knowledge-center/fsx-ontap-snapmirror-resync)）。
6. CloudFormation の `AWS::FSx::SnapmirrorRelationship` には `State` のプロパティがないので、解除はスタックの外の操作になります。演習の後は、手順 D で関係を削除してから作り直します。ONTAP CLI の `snapmirror quiesce` と `snapmirror break` でも同じことができます（[AWS Storage Blog](https://aws.amazon.com/blogs/storage/migrating-on-premises-file-shares-to-amazon-fsx-for-netapp-ontap/)）。
### 手順 D: 後片付け
1. クローンのスタックを削除する。クローンは消え、スナップショットは残る。
   ```
   aws cloudformation delete-stack --stack-name fsxn-cr-drill-dev
   ```
   スタックを削除した直後は、残ったスナップショットも親ボリュームも消せません。`delete-snapshot` は ONTAP が `has not expired or is locked`（コード 1638555）で拒否し（2 回観測）、`delete-volume` は `Failed to delete volume because it has one or more clones` で取り消され、ボリュームは `CREATED` に戻りました（1 回観測）。スタックが削除したクローンは、ONTAP のボリューム回復キューに残っていました（ONTAP REST の `GET /api/private/cli/volume/recovery-queue` で確認）。回復キューの該当する項目を名前で指定して消す（`volume recovery-queue purge`）と、スナップショットとボリュームを削除できました。回復キューを使わない場合は、時間をおいて `delete-snapshot` と `delete-volume` を再実行し、`describe-snapshots` と `describe-volumes --volume-ids` で消えたことを読み戻します。`delete-volume` が成功を返しても、それだけでは消えた証拠になりません。

   > 出典と手順: Hub の[クローンを消しても親を消せない期間](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/432cbd5382c5418e7cf18a1ad27b0716b77518c8/docs/ja/domains/data-protection/notes/flexclone-creation-routes-and-workloads.md#クローンを消しても親を消せない期間)に、AWS と NetApp のドキュメントの該当箇所（回復キューに 12 時間以上残ること、`volume recovery-queue purge`）と、FSx for ONTAP での確認と解消の手順があります。
2. 複製のスタックを削除する。関係とピア類が消え、DP ボリュームは残る。
   ```
   aws cloudformation delete-stack --stack-name fsxn-cr-replication-dev
   ```
3. 残った DP ボリュームを消す前に、中身が不要か確認し、`SkipFinalBackup` を明示して削除する。最終バックアップを残すと、バックアップの保管料金がかかります。
4. 件数を確認する。`describe-volumes` と `describe-snapmirror-relationships` で、作ったものが残っていないことを読み戻す。
### 検証環境での実行結果
環境は、ap-northeast-1 の第 1 世代 Single-AZ（スループットキャパシティ 128 MBps）のファイルシステム 2 つです。クライアントは Amazon Linux 2023 の EC2 で、NFS v4.1（`hard,timeo=600`）でマウントしました。実行日は 2026-11-30、12-01、12-13（UTC）です。ONTAP のバージョンは、2026-12-13 に読んだ値が 9.19.1P4D3 です。データは 501 ファイル、約 203 MiB です。どの値も、この 1 つの構成での回数分の観測で、一般化した値ではありません。

| 項目 | 結果 | 回数 |
|---|---|---|
| 復旧演習テンプレートのスタック作成 | 69.1 から 131.4 秒 | 5 |
| クローンの内容 | 全ファイルの SHA-256 をまとめた値がソースと一致 | 3 |
| スナップショットもスタックで削除する設定でのスタック削除 | クローンは消え、スナップショットの削除で `DELETE_FAILED`（`snapshotLifeCycle should be DELETING, but get: AVAILABLE`） | 3 |
| スナップショットを残す設定（現在のテンプレート）でのスタック削除 | 313.2 から 313.3 秒で完了 | 2 |
| 残ったスナップショットの `delete-snapshot` | 直後は ONTAP がコード 1638555 で拒否。親ボリュームを削除した 90 秒後も一覧に残った | 2 |
| 複製テンプレートの 1 段目（`ClusterPeerOnly`） | 26.8 秒 | 1 |
| 複製テンプレートの 2 段目（`CreateDestinationSide` への更新） | 87.9 秒 | 1 |
| 初回転送 | スケジュール `5min` の最初の転送で `SNAPMIRRORED`、`Healthy=true`、転送状態 `success` | 1 |
| API による解除（`BROKEN_OFF`） | 1 回目の呼び出しは 10 分たっても反映されず、2 回目で 20 秒 | 1 |
| 解除後の転送先 | ジャンクションパスを付けてマウントでき、内容がソースと一致し、書き込めた | 1 |
| API による再同期（`SNAPMIRRORED`） | 224.9 秒で `Healthy=true`。転送先は読み取り専用に戻り、解除後に書いたファイルは消えた | 1 |
| 複製スタックの削除（同じファイルシステムの SVM 間の複製） | 40.9 秒。関係とポリシーは消え、DP ボリュームは `DELETE_SKIPPED` で残った | 1 |

実行の結果から、テンプレートは次の設定にしてあります。
1. DP ボリュームには `StorageEfficiencyEnabled` を付けない。FSx は `JunctionPath, StorageEfficiency, SnapshotPolicy and SecurityStyle cannot be specified for a DP Volume` で拒否する（HTTP 400）[E-076]。
2. `TransferSchedule` は ONTAP にあるスケジュール名（`5min`、`hourly`、`daily`、`weekly`）から選ぶ。ない名前を渡すと、関係は `Schedule "<名前>" not found` で `FAILED` になる。
3. ピアの作成は 2 段階にする（`PeeringMode` の `ClusterPeerOnly` から `CreateDestinationSide` へ）。同じファイルシステムの SVM 間で複製するときは、クラスターピアは要らず、SVM ピアだけで関係を作れた（1 回観測）。
4. 出力に真偽値の属性（`Healthy`）を置かない。置くと、すべてのリソースが成功した後に `Every Value member must be a string` でロールバックする。`Healthy` は `describe-snapmirror-relationships` で読む。
5. 復旧演習のスナップショット名はスタック名から作る。固定の名前では、同じボリュームに 2 つ目のスタックを作れない。
6. 復旧演習のスナップショットは `DeletionPolicy: Retain` にして、スタックの外で消す（手順 D）。

範囲は同じリージョンとアカウントです。リージョン間とアカウント間の複製は、この手順書では扱いません。

### 選び方
| 場面 | 向く手段 | 制約 |
|---|---|---|
| スタックの履歴と差分レビューを残したい | このテンプレート | break と再同期は FSx の API で、`State` は CloudFormation にない。固定した cfn-lint にスキーマがなく、テストでプロパティを確かめている |
| 既存の複製を ONTAP CLI で運用している | そのまま ONTAP CLI | 認証情報が要る。スタックの履歴に残らない |
| 一度きりの複製をすばやく始めたい | FSx コンソールの Replicate volume | 同じアカウントとリージョンの内に限る（ユーザーガイド）。IaC には残らない |
## English
The steps run from A to D.
### Purpose and scope
The November 2026 update ([background](../en/aws-resilience-updates-and-fit.md)) lets you create snapshots, clones and SnapMirror replication with CloudFormation. This runbook uses the two templates to build a verification environment, read its state and clean it up.
| Template | Creates | When the stack is deleted |
|---|---|---|
| `templates/native-replication.yaml` | The destination DP volume and the SnapMirror relationship. Optionally the cluster peer, the SVM peer and a SnapMirror policy | The relationship and the peers are removed. The DP volume stays (`DeletionPolicy: Retain`) |
| `templates/recovery-drill-clone.yaml` | A snapshot and a clone made from it | The clone is removed. The snapshot stays (`DeletionPolicy: Retain`; see the results section for why) |
These templates do not replace AWS Backup or FSx backups. The difference in what each protects is in the table of [how to choose](../en/aws-resilience-updates-and-fit.md#how-to-choose).
### Prerequisites
1. One FSx for ONTAP file system as the source and one as the destination, with an SVM on the destination to receive the replica. Starting in the same Region and account is the simplest.
2. You know the used capacity of the source volume. Set the DP volume size (`DestinationVolumeSizeMiB`) at or above it.
3. When you create the peering yourself (`PeeringMode=CreateDestinationSide`), you need a Secrets Manager secret that holds the cluster peer passphrase. Encrypt it with a customer managed key, let Amazon FSx call `kms:Decrypt` in the key policy, and let `fsx.amazonaws.com` call `secretsmanager:GetSecretValue` in the secret's resource policy. The steps are in the [replication chapter of the FSx for ONTAP User Guide](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/scheduled-replication.html).
4. The source-side cluster peer. This template creates the destination side. Create the source side with the steps of the same chapter (`aws fsx create-cluster-peer`). When only the destination side was recreated and a source-side peer from an earlier attempt was kept, the destination side stayed `unavailable` for more than 25 minutes (observed once). When you recreate, recreate both sides.
5. Estimate the cost. The destination adds the charge of a second file system. Estimate it with the method in [verification environment cost](../verification-environment-cost.md) before you start.
### Step A: create the replication
The values are examples. Replace IDs such as `fs-` and `svm-` with those of your environment.
1. Read the intercluster addresses of the source file system (you pass them as `SourceInterclusterAddresses` for the destination-side peer).
   ```
   aws fsx describe-file-systems --file-system-ids fs-0123456789abcdef0 --query 'FileSystems[0].OntapConfiguration.Endpoints.Intercluster.IpAddresses'
   ```
2. When the peers already exist (`PeeringMode=Existing`).
   ```
   aws cloudformation deploy --template-file templates/native-replication.yaml --stack-name fsxn-cr-replication-dev --parameter-overrides DestinationFileSystemId=fs-0123456789abcdef0 DestinationSvmId=svm-0123456789abcdef0 DestinationVolumeName=vol_data_dr DestinationVolumeSizeMiB=10240 SourceSvmName=svm_prod SourceVolumeName=vol_data TransferSchedule=hourly
   ```
3. When the stack creates the peers too, do it in two stages. Creating the SVM peer before the cluster peer is `available` failed with `Job failed: no access` (observed twice). First create only the cluster peer with `PeeringMode=ClusterPeerOnly`, wait until `Status` in `describe-cluster-peers` is `available`, then update the same stack with `PeeringMode=CreateDestinationSide`. Pass `SourceInterclusterAddresses` comma-separated.
   ```
   aws cloudformation deploy --template-file templates/native-replication.yaml --stack-name fsxn-cr-replication-dev --parameter-overrides PeeringMode=ClusterPeerOnly PeerClusterName=source-cluster SourceInterclusterAddresses=10.0.x.x,10.0.y.y PassphraseSecretArn=<secret-arn> DestinationFileSystemId=fs-0123456789abcdef0 DestinationSvmId=svm-0123456789abcdef0 DestinationVolumeName=vol_data_dr DestinationVolumeSizeMiB=10240 SourceSvmName=svm_prod SourceVolumeName=vol_data
   aws cloudformation deploy --template-file templates/native-replication.yaml --stack-name fsxn-cr-replication-dev --parameter-overrides PeeringMode=CreateDestinationSide PeerClusterName=source-cluster SourceInterclusterAddresses=10.0.x.x,10.0.y.y PassphraseSecretArn=<secret-arn> DestinationFileSystemId=fs-0123456789abcdef0 DestinationSvmId=svm-0123456789abcdef0 DestinationVolumeName=vol_data_dr DestinationVolumeSizeMiB=10240 SourceSvmName=svm_prod SourceVolumeName=vol_data
   ```
   When the source and destination SVM names are equal, pass a different name in `PeerSvmAlias` (the User Guide says the SVM peer is rejected otherwise).
4. Read the state. When `State` is `SNAPMIRRORED`, the initial transfer has finished.
   ```
   aws fsx describe-snapmirror-relationships --filters Name=destination-volume-id,Values=fsvol-0123456789abcdef0 --query 'SnapmirrorRelationships[0].[Lifecycle,State,Healthy,LagTimeInMinutes]'
   ```
5. Decide. It succeeded when `Lifecycle=CREATED`, `State=SNAPMIRRORED` and `Healthy=true` all hold. For `Lifecycle=FAILED`, read the stack events and the relationship detail.
### Step B: create the recovery drill clone
1. Choose the volume for the drill. Do not clone a production volume first; try the destination copy or a test volume.
2. Create the stack.
   ```
   aws cloudformation deploy --template-file templates/recovery-drill-clone.yaml --stack-name fsxn-cr-drill-dev --parameter-overrides ParentVolumeId=fsvol-0123456789abcdef0 StorageVirtualMachineId=svm-0123456789abcdef0 CloneVolumeName=vol_drill_clone CloneJunctionPath=/drill_clone
   ```
   To clone from an existing snapshot, pass its ID in `ExistingSnapshotId`.
3. Mount the clone and record the checks of the [recovery objectives guide](../en/recovery-objectives-guide.md#running-restore-drills-and-restore-tests) (the data reads, the acceptance conditions, the time, the data loss). Mounting is described in the [ransomware recovery runbook](ransomware-recovery.md).
4. When you measure time, do not claim an effect from one value. Measure the run-to-run spread of an unchanged configuration first ([recovery objectives guide](../en/recovery-objectives-guide.md)).
### Step C: drill the switch that makes the destination writable
Breaking and resyncing a SnapMirror relationship can be done with the FSx API `UpdateSnapmirrorRelationship` ([API reference](https://docs.aws.amazon.com/fsx/latest/APIReference/API_UpdateSnapmirrorRelationship.html); run on a verification environment). You need an AWS CLI that has this API (2.38.3 on this Mac does not; boto3 1.44.14 does).
1. With `describe-snapmirror-relationships`, confirm `State` is `SNAPMIRRORED` and no transfer is running.
2. Break the relationship.
   ```
   aws fsx update-snapmirror-relationship --snapmirror-relationship-id snapmirror-0123456789abcdef0 --state BROKEN_OFF
   ```
3. Confirm the break by `State` becoming `BROKEN_OFF` in `describe-snapmirror-relationships`. Once, the call returned success and the state was still `SNAPMIRRORED` after 10 minutes; a second call changed it to `BROKEN_OFF` in 20 seconds (observed once).
4. A DP volume has no junction path. Set one with `aws fsx update-volume --volume-id <dp-volume-id> --ontap-configuration JunctionPath=/<name>` and then mount it. Setting it before the break returned success and did not take effect (observed once).
5. To fail back, `--state SNAPMIRRORED` resyncs a broken relationship. A resync discards data written to the destination (API reference). Snapshots that users created are not replicated, and the snapshot policy can stop ([AWS re:Post knowledge article](https://repost.aws/knowledge-center/fsx-ontap-snapmirror-resync)).
6. CloudFormation's `AWS::FSx::SnapmirrorRelationship` has no `State` property, so the break is an operation outside the stack. After the drill, delete the relationship in step D and create it again. The ONTAP CLI `snapmirror quiesce` and `snapmirror break` do the same ([AWS Storage Blog](https://aws.amazon.com/blogs/storage/migrating-on-premises-file-shares-to-amazon-fsx-for-netapp-ontap/)).
### Step D: clean up
1. Delete the clone stack. The clone is removed and the snapshot stays.
   ```
   aws cloudformation delete-stack --stack-name fsxn-cr-drill-dev
   ```
   Right after the stack deletion, neither the remaining snapshot nor the parent volume can be deleted. ONTAP refused `delete-snapshot` with `has not expired or is locked` (code 1638555; observed twice), and `delete-volume` was cancelled with `Failed to delete volume because it has one or more clones`, the volume going back to `CREATED` (observed once). The clone deleted by the stack was still in ONTAP's volume recovery queue (seen with ONTAP REST `GET /api/private/cli/volume/recovery-queue`). Purging that entry by its exact name (`volume recovery-queue purge`) let the snapshot and the volume be deleted. Without using the recovery queue, retry `delete-snapshot` and `delete-volume` later and read back with `describe-snapshots` and `describe-volumes --volume-ids` that they are gone. A success response from `delete-volume` is not by itself evidence that the volume is gone.

   > Sources and steps: the Hub section [The period when deleting a clone does not yet let you delete the parent](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/432cbd5382c5418e7cf18a1ad27b0716b77518c8/docs/en/domains/data-protection/notes/flexclone-creation-routes-and-workloads.md#the-period-when-deleting-a-clone-does-not-yet-let-you-delete-the-parent) has the AWS and NetApp documentation (the recovery queue keeps a deleted volume for at least 12 hours; `volume recovery-queue purge`) and the steps to check and clear it on FSx for ONTAP.
2. Delete the replication stack. The relationship and the peers are removed; the DP volume stays.
   ```
   aws cloudformation delete-stack --stack-name fsxn-cr-replication-dev
   ```
3. Before deleting the remaining DP volume, confirm its contents are not needed, and set `SkipFinalBackup` explicitly. Keeping a final backup adds backup storage charges.
4. Read back the counts. Use `describe-volumes` and `describe-snapmirror-relationships` to confirm nothing you created is left.
### Results on a verification environment
The environment was two first-generation Single-AZ file systems (throughput capacity 128 MBps) in ap-northeast-1. The client was an Amazon Linux 2023 EC2 instance mounting with NFS v4.1 (`hard,timeo=600`). Runs were on 2026-11-30, 12-01 and 12-13 (UTC). The ONTAP version read on 2026-12-13 was 9.19.1P4D3. The data was 501 files, about 203 MiB. Every value is what was observed that many times on this one configuration, not a general figure.

| Item | Result | Runs |
|---|---|---|
| Recovery drill stack creation | 69.1 to 131.4 seconds | 5 |
| Clone contents | The combined SHA-256 of all files matched the source | 3 |
| Stack deletion with the snapshot deleted by the stack | The clone was removed; deleting the snapshot ended in `DELETE_FAILED` (`snapshotLifeCycle should be DELETING, but get: AVAILABLE`) | 3 |
| Stack deletion with the snapshot kept (the current template) | Completed in 313.2 to 313.3 seconds | 2 |
| `delete-snapshot` on the remaining snapshot | Right after, ONTAP refused it with code 1638555; it was still listed 90 seconds after the parent volume was deleted | 2 |
| Replication stage 1 (`ClusterPeerOnly`) | 26.8 seconds | 1 |
| Replication stage 2 (update to `CreateDestinationSide`) | 87.9 seconds | 1 |
| Initial transfer | `SNAPMIRRORED`, `Healthy=true` and transfer state `success` on the first transfer of schedule `5min` | 1 |
| Break through the API (`BROKEN_OFF`) | The first call had not taken effect after 10 minutes; a second call took 20 seconds | 1 |
| Destination after the break | Mountable after setting a junction path; contents matched the source; writable | 1 |
| Resync through the API (`SNAPMIRRORED`) | `Healthy=true` after 224.9 seconds; the destination was read-only again and the file written after the break was gone | 1 |
| Replication stack deletion (SVM-to-SVM replication on one file system) | 40.9 seconds; the relationship and the policy were removed and the DP volume stayed (`DELETE_SKIPPED`) | 1 |

From these runs, the templates are set as follows.
1. The DP volume does not set `StorageEfficiencyEnabled`. FSx refuses it with `JunctionPath, StorageEfficiency, SnapshotPolicy and SecurityStyle cannot be specified for a DP Volume` (HTTP 400) [E-076].
2. Choose `TransferSchedule` from the ONTAP schedule names (`5min`, `hourly`, `daily`, `weekly`). A name that does not exist makes the relationship `FAILED` with `Schedule "<name>" not found`.
3. Create the peering in two stages (`PeeringMode` from `ClusterPeerOnly` to `CreateDestinationSide`). For replication between SVMs on the same file system, no cluster peer was needed; the relationship was created with an SVM peer only (observed once).
4. Do not put a boolean attribute (`Healthy`) in the outputs. It rolls the stack back with `Every Value member must be a string` after every resource has succeeded. Read `Healthy` with `describe-snapmirror-relationships`.
5. The recovery drill snapshot name comes from the stack name. With a fixed name, a second stack cannot be created on the same volume.
6. The recovery drill snapshot has `DeletionPolicy: Retain` and is deleted outside the stack (step D).

The scope is one Region and one account. Replication across Regions and accounts is not covered by this runbook.

### How to choose
| Situation | Suited for | Trade-off |
|---|---|---|
| You want stack history and diff review | These templates | Break and resync are FSx API calls, and `State` is not in CloudFormation. The pinned cfn-lint has no schema, so tests check the properties |
| You already run replication with the ONTAP CLI | Keep the ONTAP CLI | It needs credentials. It leaves no stack history |
| You want one quick replication | Replicate volume in the FSx console | Limited to the same account and Region (User Guide). It leaves nothing as code |
