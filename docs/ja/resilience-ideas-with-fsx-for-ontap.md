# AWS のレジリエンス更新に FSx for ONTAP を重ねる 7 つの案
> **要約**: S3、EBS、EFS、EKS、AWS Backup、Fault Injection Service、Application Recovery Controller の更新が残している隙間を起点に、データをファイルまたはブロックとして Amazon FSx for NetApp ONTAP（以下 FSx for ONTAP）に置いたときに加わる価値を 7 つの案にしました。更新の紹介ではなく、組み合わせの案です。1 つは CloudFormation テンプレート（`templates/fis-fsx-path-disruption.yaml`）にし、もう 1 つは手順にしました。FIS のテンプレート（[結果](#案-5-の実行結果)）と、案 1 のラベルで転送を絞る部分は、検証環境で 1 回ずつ動かしました。残りは AWS 上で動かしていないので `hypothesis` です。
## 位置づけ
[前の文書](aws-resilience-updates-and-fit.md)は、更新を FSx for ONTAP との関係で選別しました。この文書は逆向きです。FSx 以外のサービスの更新を起点に、「その更新が守る範囲の外に何が残るか」を挙げ、そこを FSx for ONTAP の機能で埋める案を書きます。FSx for ONTAP を使うことが前提の案ではなく、データの置き場所として FSx for ONTAP を選んだときに追加で得られるものを書いています。
証拠の区分は[3 本の柱の全体方針](cyber-resilience-programme.md)の 4 語（`documented`、`verified`、`hypothesis`、`open`）です。
## 案の一覧
| # | 起点の更新（FSx 以外） | 更新が残す隙間 | FSx for ONTAP を使った案 | 効く条件と向かない条件 | 区分 |
|---|---|---|---|---|---|
| 1 | AWS Backup の復元テストと、GuardDuty Malware Protection for AWS Backup、復元後の検証層を整理した Architecture Blog [B1] | マルウェア検査の対象は EBS、EC2、S3 の復旧点で [E-072]、ファイルデータは復元してから検査する | スナップショットから FlexClone を作って検査し、合格したスナップショットにだけ SnapMirror ラベルを付け、転送先のポリシーはそのラベルだけを受ける（[案 1 の進め方](#案-1-の進め方)） | 効く: ファイル中心で、全量の復元検証が重いとき。向かない: 検査が捉えない種類の改ざん（暗号化以外）。検証は複数の層で組む | verified（ラベルで転送を絞る部分、1 回）、検査の部分は hypothesis |
| 2 | AWS Backup の復元テスト（復元ジョブの完了時間を RTO と比べる）と、EBS スナップショットの論理エアギャップボールトへのアーカイブ [A6] | ブロックの復旧点の検証は、新しいボリュームへの復元が前提になる | データボリュームを iSCSI の LUN として FSx for ONTAP に置き、スナップショットから LUN クローンを作って別ホストに接続し、ファイルシステムの整合や DB の整合を確かめて、クローンを捨てる | 効く: 容量が大きく復元検証を頻繁に回したいとき。向かない: 復旧点を AWS Backup の 1 か所で管理したいとき（ONTAP のスナップショットは別の運用になる）。LUN の計測はない | hypothesis |
| 3 | AWS Backup の論理エアギャップボールトと複数人承認で、EFS を含む復旧点を本番と別の信頼境界に置く [B1][B2] | バックアップの間隔より短い間隔の復旧点と、本番側で削除から守られた復旧点は、ボールトとは別の役割になる | NFS の共有を FSx for ONTAP に置き、本番側に Tamperproof Snapshot（ロック付きスナップショット）を持ち、SnapMirror で復旧用アカウントへ送る。ボールトとは別の信頼境界での二重化になる | 効く: 分単位の RPO が要るとき。向かない: 保持期間の不可逆性を受け入れられないとき（[Tamperproof Snapshot](../ontap-native/tamperproof-snapshot.md)）。相手側のクラスターピアは手で作る | hypothesis |
| 4 | Architecture Blog の記述: SSE-C の S3 オブジェクト、Glacier Flexible Retrieval と Deep Archive のオブジェクト、ディレクトリバケットは AWS Backup の対象にならず、S3 Object Lock で不変にできるがアカウントの隔離はない [B1][E-074]。S3 と FSx の間のサーバー側コピー [A4] | S3 の不変性とアカウントの隔離が両立しない対象がある | S3 のデータを `CopyObject` で FSx for ONTAP のボリュームに複写し、ONTAP のスナップショットと SnapMirror で別アカウントに隔離する。逆向きに、ボリュームの複写を Object Lock つきのバケットへ送る形もある | 効く: 重要データが少量で、複写の頻度を決められるとき。向かない: 大量で更新が多いデータ（転送と 2 重の保管料金）。S3 Access Points 経由で扱える API の範囲は未確認 | hypothesis |
| 5 | Fault Injection Service と Resilience Hub の推奨テスト [A5][A8]。FIS のアクション一覧に FSx はない [E-071] | FSx for ONTAP に依存するクライアントの耐性を、FIS のアクションで直接は試せない | クライアントのサブネットと他の AZ との間の経路を FIS のネットワークアクションで切り、NFS、SMB、iSCSI のクライアントの再試行、タイムアウト、アラームを確かめる（[成果物](#案-5-の成果物)） | 効く: マルチ AZ の FSx for ONTAP を使うクライアントの検証。向かない: FSx のフェイルオーバー自体の検証（これは経路を切るだけで、ファイルサーバーは落ちない） | verified（1 回） |
| 6 | AWS Backup の EKS 対応。永続ボリュームは EBS、EFS、S3 が対象で、FSx の CSI ドライバー経由は対象外 [E-073]。リストア時のリソース修飾子 [A10] | FSx for ONTAP の永続ボリュームのデータは、EKS のバックアップに入らない | クラスターの状態は AWS Backup の EKS バックアップ、永続ボリュームのデータは ONTAP のスナップショットと SnapMirror、と分けて持つ。復元は、クラスターの状態を戻す前に、複製したボリュームを取り込める状態にしておく順序にする | 効く: ステートフルな EKS を FSx for ONTAP（Trident 等）で動かしているとき。向かない: 永続ボリュームが EBS と EFS だけのとき（EKS バックアップで足りる）。Trident のボリューム取り込みの手順は未検証。このリポジトリと兄弟リポジトリに Trident の記録はない | hypothesis |
| 7 | ARC Region Switch の復旧後ワークフローとカスタムアクションの Lambda 実行ブロック [A11]。自己サービス型のフェイルオーバーの記事 [B8] | 読んだ範囲の Region Switch の実行ブロック（Lambda、RDS、承認、子計画）に、ファイルストレージ用のものは挙がっていない（open） | 計画のカスタムアクション Lambda で、転送先の SnapMirror の関係を quiesce して break し、復旧後ワークフローで逆向きの複製（resync）を組む。Lambda は FSx の `UpdateSnapmirrorRelationship`（`State` に `BROKEN_OFF`、再同期は `SNAPMIRRORED`）を呼ぶ。ONTAP REST と `fsxadmin` の認証情報は要らない | 効く: 複数リージョンのアプリケーションが FSx for ONTAP のデータを使うとき。向かない: Lambda を持ちたくないとき（Region Switch に FSx for ONTAP の実行ブロックが入れば不要になる。機能要望の対象）。実装はまだない | hypothesis |
## 案 1 の進め方
ONTAP のドキュメントで確認できる部品は次の 3 つです。スナップショットごとの SnapMirror ラベルを後から変更できること（`volume snapshot modify -snapmirror-label`）。vault 系のポリシーは、ルールのラベルに一致するスナップショットだけを転送すること。ラベル付きのスナップショットポリシーは、転送元で設定すること。この 3 つを順に使います。
1. 転送元のスナップショットポリシーは、ラベルなしで取る（`AWS::FSx::SnapshotPolicy` の各スケジュールの `SnapmirrorLabel` を空にする）。
2. 検査の対象を決め、スナップショットから FlexClone を作る（[復旧演習のテンプレート](../../templates/recovery-drill-clone.yaml)）。クローン作成は、大きなファイルで 1.0 から 6.0 秒、10 GiB で約 8 万ファイルのとき 175.0 から 202.0 秒でした（[計測結果](recovery-measurement-results.md)。第 1 世代 Single-AZ、ap-northeast-1、ONTAP 9.18.1P6 と 9.19.1P4、各 4 回、2026-11-18 と 11-19 の 1 つのファイルシステム）。
3. クローンを隔離した検査環境にマウントし、検査する（ONTAP Vscan と TrendAI、Deep Instinct、または自作の検査）。クローンに S3 Access Points を付けて Lambda から読めるかは未確認です。
4. 合格したら、そのスナップショットに `validated` のラベルを付ける。
   ```
   aws fsx update-snapshot --snapshot-id fsvolsnap-0123456789abcdef0 --ontap-configuration SnapmirrorLabel=validated
   ```
   ONTAP CLI では `volume snapshot modify -vserver <svm> -volume <volume> -snapshot <snapshot> -snapmirror-label validated` です。FSx の API には、この操作ができる AWS CLI のバージョンが要ります（この Mac の 2.38.3 には `update-snapmirror-relationship` がなく、boto3 1.44.14 にはあります）。
5. 転送先の SnapMirror ポリシーに、`validated` だけを保持するルールを置く（[複製テンプレート](../../templates/native-replication.yaml)の `CustomPolicyRetentionLabel=validated` と `CustomPolicySnapshotCopyMode=NO_CREATE_SNAPSHOT_ON_SOURCE`）。関係を作った直後は `UNINITIALIZED` のままで、スケジュールでは初期化されなかったので、`aws fsx update-snapmirror-relationship --state SNAPMIRRORED` で初期化する。
6. クローンを削除する。
7. 最初の 1 回は、ラベルの付いたスナップショットと付かないスナップショットを 1 つずつ用意し、転送先に前者だけが現れることを確かめてから運用に入れる。
この流れのうち、ラベルで転送を絞る部分を、同じファイルシステムの SVM 間の複製で確かめました（2026-12-13、ONTAP 9.19.1P4D3、1 回）。転送元にラベルなしのスナップショット 2 つと `validated` のスナップショット 1 つを作り、ONTAP の `snapmirror update`（REST の `POST /api/snapmirror/relationships/{uuid}/transfers`）で転送すると、転送先に届いたのは `validated` の 1 つだけでした。同じ時点で、FSx の `describe-snapshots` は転送先の新しいスナップショットをまだ返さず、ONTAP の一覧とずれていました。転送先の確認は ONTAP の一覧で行います。スケジュール `5min` による転送は、初期化の後 17 分の間に 1 回も記録されませんでした（別の関係での 1 回の観測）。転送の時期をスケジュールに任せる前に、転送の記録が増えることを確かめます。
ラベルの変更は FSx の `UpdateSnapshot` の `SnapmirrorLabel` で行えます（ドキュメントで確認）。ロックされたスナップショットのラベルを変えられるかは試していません。試すには取り消せない期限付きのロックを掛ける必要があり、この検証の範囲外としました。検査が通っても、その検査が捉えない改ざんは通ります。検査の層は[復旧目標ガイド](recovery-objectives-guide.md)の検証の考え方と同じく、複数を組み合わせます。
## 案 5 の成果物
`templates/fis-fsx-path-disruption.yaml` は、Fault Injection Service の実験テンプレートと、その実行ロールを作ります。デプロイしただけでは何も起きません。実験は `aws fis start-experiment` で明示的に始めます。
- 対象は、タグ `fis-fsx-path-test` が付いたクライアントのサブネットのうち、指定した AZ にあるものだけです。タグのないサブネットには触れません。
- アクションは `aws:network:disrupt-connectivity`、範囲は `availability-zone` です。対象サブネットと他の AZ のサブネットとの間の VPC 内通信を、ネットワーク ACL の複製で一時的に拒否し、期間が終わると元に戻します [A8]。
- 停止条件に CloudWatch のアラームを渡せます（クライアントのエラー率など）。アラームを渡さないと停止条件なしで作られるため、dev 以外では渡します。
- 実行ロールは、FIS 用のマネージドポリシー `AWSFaultInjectionSimulatorNetworkAccess` と、停止条件のアラームを読む権限だけです。信頼ポリシーは、自分のアカウントの FIS の実験に限っています。
この実験は、ファイルサーバーのフェイルオーバーを起こしません。クライアントがファイルシステムへの経路を失ったときの挙動（NFS の再試行、SMB の再接続、iSCSI のマルチパス、アプリケーションのタイムアウト）を見るためのものです。ファイルサーバー側の障害は、FSx for ONTAP のユーザーガイドにあるフェイルオーバーの試験で試します。スループットキャパシティを変更すると、FSx がファイルサーバーを順に入れ替え、待機側へのフェイルオーバーと自動の切り戻しが起きます（[Testing failover on a file system](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/high-availability-AZ.html#testing-failover)）。同じページによると、フェイルオーバーは通常 60 秒未満で、NFS と SMB のクライアントは同じ IP アドレスのまま再開し、iSCSI と NVMe/TCP ではクライアント側のマルチパス設定で透過性が決まります。この試験を、上の経路の遮断と同時または順に行い、クライアントの記録を取る組み合わせは、まだ試していません。
手順は次のとおりです。
1. 試すクライアントのサブネットに、タグ `fis-fsx-path-test=true` を付ける。
2. スタックを作る（値は例）。
   ```
   aws cloudformation deploy --template-file templates/fis-fsx-path-disruption.yaml --stack-name fsxn-cr-fis-path-dev --capabilities CAPABILITY_IAM --parameter-overrides TargetAvailabilityZone=ap-northeast-1a Duration=PT5M StopConditionAlarmArn=<alarm-arn>
   ```
3. 実験を始め、クライアントのエラー、再試行、復帰までの時間を記録する。
   ```
   aws fis start-experiment --experiment-template-id <template-id>
   ```
4. 1 回の値で効果を主張しない。同じ条件の繰り返しのばらつきを先に測る。
#### 案 5 の実行結果
2026-12-13（UTC）に ap-northeast-1 で 1 回実行しました。ファイルシステムは第 1 世代 Single-AZ（ap-northeast-1a）、クライアントは ap-northeast-1c の新しいサブネットに置いた t3.micro（Amazon Linux 2023、NFS v4.1、`hard,timeo=600`）です。クライアントは 1 秒ごとに小さなファイルを書いて `fsync` し、読み戻して、所要時間を記録しました。実験の期間は `PT3M` です。
- 実験は `completed` で終わり、アクションの実行は 13:53:43 から 13:56:44 の 181 秒でした。実行前のタグの確認で、対象のタグを持つサブネットはこの 1 つだけでした。
- 実験の前 146 回の操作は、中央値 12 ミリ秒、最大 19 ミリ秒で、すべて成功しました。
- 実験中は 1 回の操作が止まり、181.2 秒後に完了しました。止まった区間は、アクションの開始と終了に一致しました。エラーは返りませんでした（`hard` マウントの挙動）。
- 実験後 393 回の操作は、中央値 12 ミリ秒、最大 74 ミリ秒で、すべて成功しました。実験後、サブネットのネットワーク ACL は元の既定のものに戻っていました。
1 回の観測で、`soft` マウント、SMB、iSCSI では試していません。この結果からは、`hard` マウントのクライアントが経路の喪失をエラーとして見ずに待ち続けることが分かります。アプリケーションのタイムアウトと監視の閾値は、この待ち時間を前提に決めます。

## 選び方
| 守りたいものと状況 | 向く案 | 制約 |
|---|---|---|
| ファイルデータの復旧点が汚染されていない確証がほしい | 案 1 | 検査の時間はデータ量に比例する。ラベルの変更は FSx の API でできる |
| ブロックのデータの復元検証を軽くしたい | 案 2 | AWS Backup の外に復旧点が増える。LUN の測定がない |
| 本番側にも削除できない復旧点がほしい | 案 3 | 不可逆。取り消せない保持期間を先に決める |
| S3 のデータに、アカウントの隔離を足したい | 案 4 | 2 重の保管と転送の料金。更新が多いデータには向かない |
| FSx に依存するクライアントの耐性を試したい | 案 5 | ファイルサーバーのフェイルオーバーは試せない |
| EKS で FSx for ONTAP の永続ボリュームを使っている | 案 6 | 復元の順序を自分で設計する |
| リージョンをまたぐフェイルオーバーを自動化したい | 案 7 | 実装がない。resync は転送先のデータを破棄するので、フェイルバックの手順を先に決める |
AWS のサービスだけで足りる場合は、そちらが運用の数を減らします。上の案は、データの置き場所として FSx for ONTAP を選ぶ理由が別にあるときに、追加で得られるものです。
## 制約と確認できていない点
- AWS 上で動かしたのは、案 5 の FIS テンプレートと、案 1 のラベルで転送を絞る部分で、それぞれ 1 回です。案 1 の検査そのもの（クローンの検査と合否の判定）は動かしていません。案 2、3、4、6、7 は AWS 上で動かしていません。
- 案 2 の LUN のクローンは、計測がありません。計測は NFS のボリュームだけです。
- 案 3 の Tamperproof Snapshot は、期間が満了するまで管理者でも削除できません。有効にする前に、保持期間と費用を決めます。
- 案 4 の複写の費用は計算していません。[検証環境の費用](../verification-environment-cost.md)の方法で見積もります。
- 案 6 と案 7 は設計のみです。案 6 では、Trident のボリューム取り込みの手順を試していません。
- SnapMirror の break と再同期は、FSx の API（`UpdateSnapmirrorRelationship`）で行えます（ドキュメントで確認。実行は未実施）。一方、CloudFormation の `AWS::FSx::SnapmirrorRelationship` には `State` を指定するプロパティがなく、`AWS::FSx::Snapshot` には `OntapConfiguration`（SnapMirror ラベルなど）がないため、IaC だけでは書けません（レジストリのスキーマ、2026-11-29）[E-075]。
## 参考文献
- [B1] [Cyber recovery on AWS](https://aws.amazon.com/blogs/architecture/cyber-resilience-on-aws-a-reference-approach-for-recovery-from-ransomware-and-destructive-events/)
- [B2] [Implementing Multi-party approval workflows for AWS Backup logically air-gapped vaults](https://aws.amazon.com/blogs/storage/implementing-multi-party-approval-workflows-for-aws-backup-logically-air-gapped-vaults/)
- [B8] [Self-service regional failover with ARC Region Switch and centralized ingress controls](https://aws.amazon.com/blogs/architecture/self-service-regional-failover-with-amazon-application-recovery-controller-region-switch-and-centralized-ingress-controls/)
- [A4] [You can now copy data server-side between Amazon S3 buckets and Amazon FSx file systems with S3 Access Points](https://aws.amazon.com/about-aws/whats-new/2026/11/s3-access-points-server-side-copy-fsx/)
- [A5] [AWS Resilience Hub now provides recommended resilience tests](https://aws.amazon.com/about-aws/whats-new/2026/08/aws-resilience-hub/)
- [A6] [AWS Backup adds logically air-gapped vault support for Amazon EBS Snapshots Archive](https://aws.amazon.com/about-aws/whats-new/2026/11/aws-backup-lag-vault-ebs-archive/)
- [A8] [AWS FIS Actions reference](https://docs.aws.amazon.com/fis/latest/userguide/fis-actions-reference.html)
- [A10] [AWS Backup now supports resource modifiers for Amazon EKS restores](https://aws.amazon.com/about-aws/whats-new/2026/11/aws-backup-resource-modifiers-eks/)、[Amazon EKS backups](https://docs.aws.amazon.com/aws-backup/latest/devguide/eks-backups.html)
- [A11] [ARC Region switch adds three new capabilities](https://aws.amazon.com/about-aws/whats-new/2026/02/arc-region-switch-post-recovery-rdsblock/)
- NetApp ONTAP: [volume snapshot modify](https://docs.netapp.com/us-en/ontap-cli/volume-snapshot-modify.html)、[Define a rule for a policy](https://docs.netapp.com/us-en/ontap/data-protection/define-rule-policy-task.html)
