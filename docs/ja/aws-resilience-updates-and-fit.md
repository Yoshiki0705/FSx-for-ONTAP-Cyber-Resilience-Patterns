# 直近半年の AWS レジリエンス更新と FSx for ONTAP での活用
> **要約**: 2026-05 から 2026-11 に AWS が公開したレジリエンス関連の更新を調べ、Amazon FSx for NetApp ONTAP（以下 FSx for ONTAP）と組み合わせて使えるものを選びました。最も直接に使えるのは 2026-11 の更新で、スナップショット、クローン、SnapMirror 複製を Amazon FSx コンソール、API、AWS CloudFormation から管理できるようになりました。これを使い、複製（`templates/native-replication.yaml`）と復旧演習（`templates/recovery-drill-clone.yaml`）の CloudFormation テンプレートと手順書を追加しました。どちらも検証環境で実行し、見つかった 6 か所を直しました（[実行結果](../runbooks/native-replication-drill.md#検証環境での実行結果)）。
## 結論
- 直接使える更新は 3 件です。(1) スナップショット、クローン、SnapMirror の CloudFormation 対応、(2) FSx for ONTAP バックアップのリージョン間・アカウント間コピー、(3) 第 3 世代ファイルシステム。(3) は別の変更で扱い済みです（[第 3 世代のデプロイタイプ受け入れ](../../templates/storage.yaml)）。
- 周辺の更新は、AWS Resilience Hub の次世代版、AWS Backup の論理エアギャップボールトの拡張、S3 Access Points の拡張です。FSx for ONTAP のボリュームを直接の対象にするかどうかは、読んだ範囲では確認できていません（open）。
- 対象外の更新があります。AWS Fault Injection Service のアクション一覧に FSx のアクションはなく [E-071]、Amazon GuardDuty Malware Protection for AWS Backup が挙げる対象は EC2、EBS、S3 です [E-072]。FSx for ONTAP のデータには、ARP、FPolicy、ファイルスキャン層（TrendAI、Deep Instinct）が引き続き担当する範囲があります。
- ブログとセキュリティ速報の追加調査（[該当節](#ブログとセキュリティ速報の調査結果)）で、FSx for ONTAP を直接の対象にした新しい更新は見つかりませんでした。最も関係が深いのは、復旧環境の分離と復元後の検証を整理した AWS Architecture Blog の記事で、既存の復旧目標ガイドと同じ方向でした。
- 追加した成果物はテンプレート 2 本、テスト 1 本、手順書 1 本です。テンプレートは検証環境で 1 回から 5 回実行し、区分は `verified`（その回数と構成に限る）です。
証拠の区分は [3 本の柱の全体方針](cyber-resilience-programme.md) の定義に従い、`documented`（出典を読んだ）、`verified`（1 回以上実測した）、`hypothesis`（このプロジェクトの解釈）、`open`（確認できていない）の 4 語を使います。
## 調査の範囲と方法
- 期間: AWS What's New の掲載月で 2026-05 から 2026-11（読んだ日は 2026-11-29）。
- 読んだもの: AWS What's New の発表、AWS ドキュメント（CloudFormation テンプレートリファレンス、FSx for ONTAP ユーザーガイド、FIS アクション一覧）、AWS ブログと re:Post の記事。
- CloudFormation のリソース定義は、リファレンスのページと、CloudFormation レジストリ（`aws cloudformation describe-type`、us-east-1、2026-11-29）のスキーマの両方で突き合わせました。
- 事例は、公開されている AWS の記事に絞りました。顧客名や個別の事案は扱いません。
- 範囲外: 2026-04 以前の更新（例: FSx バックアップの対応リージョン拡大）と、FSx for ONTAP と関係のない更新（例: Amazon Redshift の復元テスト）。
## 更新一覧と FSx for ONTAP との関係
| 掲載月 | 更新 | FSx for ONTAP との関係 | このリポジトリでの扱い | 区分 |
|---|---|---|---|---|
| 2026-11 | FSx for ONTAP がスナップショット、クローン、データ複製（SnapMirror）を Amazon FSx コンソールと CloudFormation で管理可能に [A1] | 直接。従来は ONTAP CLI と REST API だけだった管理を AWS のツールと IaC に載せられる | `templates/native-replication.yaml`、`templates/recovery-drill-clone.yaml`、[手順書](../runbooks/native-replication-drill.md) | documented |
| 2026-08 | FSx for ONTAP バックアップのリージョン間・アカウント間コピー [A2] | 直接。ファイルシステム全体の障害とアカウント侵害への備え | 新規の成果物なし。計測済みの記録は Hub の[リージョン間・アカウント間のバックアップコピー](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/domains/data-protection/notes/backup-copies-across-regions-and-accounts.md)、層の選び方は[復旧目標ガイド](recovery-objectives-guide.md) | documented |
| 2026-11 | 第 3 世代ファイルシステム（1 HA ペアあたり最大 18 GB/s、最大 12 HA ペアで 216 GB/s）[A3] | 直接。復旧時のスループットと複製の転送余力に影響しうる | 第 3 世代のデプロイタイプを `templates/storage.yaml` が受け入れ済み | documented |
| 2026-11 | S3 Access Points の提供リージョン追加、S3 と FSx の間のサーバー側コピー（`CopyObject`、`UploadPartCopy`）[A4] | 周辺。FSx for ONTAP のデータを S3 バケットへ複写する経路になりうる | 追加なし。S3 のバージョニングや Object Lock を持つバケットへの複写が復旧点として使えるかは未検討 | open |
| 2026-05 から 2026-10 | AWS Resilience Hub 次世代版（一般提供、推奨レジリエンステスト、組織間のポリシー共有、依存関係インサイト、AWS DevOps Agent 連携）[A5] | 周辺。RTO/RPO のポリシーとアプリケーション層の検証を担う。FSx for ONTAP のボリュームをサービスの入力として扱えるかは、読んだ範囲では確認できていない | [復旧目標ガイド](recovery-objectives-guide.md)の SLO の置き方と併用する案を記載。テンプレートなし | open |
| 2026-11 | AWS Backup が論理エアギャップボールトへの EBS スナップショットのアーカイブに対応 [A6] | 周辺。FSx for ONTAP を使う計算層（EC2）の復旧点を、同じ隔離ボールトの運用に載せられる | [論理エアギャップボールトのガイド](../data-protection/aws-backup-logically-air-gapped-vault.md)の運用を計算層へ広げる案。テンプレートなし | documented |
| 2026-05 | Amazon GuardDuty Malware Protection for AWS Backup が S3 の継続バックアップに対応 [A7] | 対象外。対象は EC2、EBS、S3 のバックアップで [E-072]、FSx for ONTAP のバックアップは挙がっていない | FSx for ONTAP のデータには ARP とファイルスキャン層を使う。[層の比較](../comparison-security-layers.md) | documented |
| 2026-11 時点の一覧 | AWS Fault Injection Service のアクション一覧 [A8] | 対象外。アクションの節に FSx はない [E-071]。AZ や Region の障害は、FIS が対象にするコンピュートやネットワークのリソース越しに試す | FSx for ONTAP の障害の演習は、[手順書](../runbooks/native-replication-drill.md)の SnapMirror の break と、ユーザーガイドにあるスループットキャパシティ変更によるフェイルオーバーの試験 [A12] で行う | documented |
記事の出典は後ろの「参考文献」にあります。表の A1 から A8 がその番号です。
## FSx for ONTAP で価値が出る 3 つの組み合わせ
上の表の直接と周辺の更新から、このリポジトリの既存の文書と組み合わせられるものを 3 つに整理しました。
### 1 つ目: IaC による複製と復旧演習の再現
2026-11 より前は、SnapMirror の関係もスナップショットのポリシーもクローンも、ONTAP CLI か REST API で作っていました。その手順はファイルシステムの認証情報（`fsxadmin`）を要し、スタックの履歴に残りません。今回の更新で、同じ操作を CloudFormation のリソースにできます（`AWS::FSx::ClusterPeer`、`StorageVirtualMachinePeer`、`SnapmirrorPolicy`、`SnapmirrorRelationship`、`SnapshotPolicy`、`Snapshot`、`Volume` の `CloneConfiguration`）。差分レビュー、スタックの削除による後片付け、検証環境の再作成が、他の AWS リソースと同じ手順になります。
### 2 つ目: 層を分けた復旧の選択肢の整理
このリポジトリの[復旧目標ガイド](recovery-objectives-guide.md)は、ボリュームのスナップショット、SnapMirror、FSx バックアップ、AWS Backup、論理エアギャップボールトを層として並べています。今回の更新で SnapMirror の層が CloudFormation で構築でき、FSx バックアップの層がリージョン間・アカウント間にコピーできます。どの層にも、次節の制約があります。
### 3 つ目: AWS 側での RTO/RPO の目標の管理
AWS Resilience Hub の次世代版は、システム、ユーザージャーニー、サービスの 3 階層でアプリケーションを表し、組織全体で共有できるポリシーに可用性、RTO、RPO の目標を持てます [A5]。公開ドキュメントによると、失敗モードの評価は「評価対象リソース」という部分集合だけを見て、結果は目安であって根拠ではなく、根拠はレジリエンステストで得ると書かれています [A13]。依存関係の検出は Route 53 Resolver の DNS クエリに基づき、IP アドレスで直接つなぐ接続は検出の対象外と書かれています [A14]。FSx for ONTAP のレイヤーが評価対象リソースに入るかは、読んだ範囲に記述がありません（open）。DNS 名で接続する NFS と SMB のエンドポイントは依存先として見える可能性があります（hypothesis）。確認できるまでは、目標値は[復旧目標ガイド](recovery-objectives-guide.md)の手順で置き、Resilience Hub のポリシーとは手で突き合わせる運用を想定します。
## 選び方
| 守りたいもの | 向く手段 | 制約（トレードオフ） |
|---|---|---|
| 運用ミスや誤削除（ボリューム単位、数分から数時間前） | スナップショットとクローン（`recovery-drill-clone.yaml`） | 同じファイルシステムの中にある。ファイルシステムの障害や管理面の侵害では一緒に失われる |
| ファイルシステム全体の障害、リージョンの障害 | SnapMirror（`native-replication.yaml`） | 転送先に 2 つ目のファイルシステムの料金がかかる。転送先は読み取り専用で、切り替えには関係の解除（break）が要る。ピアリングが事前に必要。転送の間隔は 5 分が下限とドキュメントにある [A9] |
| 管理面の侵害を含む削除への備え | FSx バックアップのコピー、または AWS Backup の論理エアギャップボールト | 復旧は新しいボリュームの作成になり、スナップショットや SnapMirror より時間がかかる傾向がある（[復旧目標ガイド](recovery-objectives-guide.md)の計測）。ボールトに入れるにはカスタマーマネージドキーが要る場合がある（[ガイド](../data-protection/aws-backup-logically-air-gapped-vault.md)） |
| 設定の細かい制御、AWS API に出ていない機能（ARP、SnapLock など） | ONTAP CLI と REST API | `fsxadmin` の認証情報が要る。管理エンドポイントは VPC 内からしか届かない。CloudFormation の差分には現れない |
SnapMirror と FSx バックアップのコピーは、どちらか一方を選ぶものではなく、守る範囲が違います。複製だけでは、データの破損や暗号化がそのまま転送先に届くので、時点に戻る手段（スナップショットの保持、バックアップ）を併用します。
## 追加した成果物
| 成果物 | 内容 | 状態 |
|---|---|---|
| `templates/native-replication.yaml` | 転送先ファイルシステムに DP ボリューム、SnapMirror ポリシー（任意）、関係を作る。ピアリング（クラスターピアと SVM ピア）も任意で作る。DP ボリュームはスタックを削除しても残す | 検証環境で実行済み（2 段階の作成、初回転送、API による解除と再同期、スタック削除で DP ボリュームが残ること） |
| `templates/recovery-drill-clone.yaml` | ボリュームのスナップショットを取り、そこからクローンを作る。スタックを削除するとクローンは消え、スナップショットは残る | 検証環境で作成 5 回、削除 5 回（修正前 3 回は失敗） |
| `tests/test_native_replication_templates.py` | プロパティ名と必須項目を、CloudFormation レジストリのスキーマから写した集合と突き合わせる。DP ボリュームの保持、ピアリングの条件、タグを確かめる | `make test` で実行 |
| [手順書](../runbooks/native-replication-drill.md) | 事前条件、デプロイ、状態の確認、break と切り戻し、後片付け | 検証環境で実行し、結果の節を追加 |
## ブログとセキュリティ速報の調査結果
AWS Security Blog、AWS Security Bulletins、AWS for Industries、AWS Machine Learning の各ブログと、あわせて見つかった AWS Architecture Blog と AWS Storage Blog を読みました。ブログの RSS が返すのは直近の投稿の範囲なので、Industries は 2026-11-17 から 11-20 の 10 件、Machine Learning は 11-19 から 11-24 の 20 件、Security は 11-19 から 11-26 の 20 件が見えた範囲です。それより前の月は、月次のまとめ記事（Security Blog の ICYMI）と検索で補いました。ICYMI は 2026-06、07、08、10 月号を読み、09 月号と 11 月号は入手していません。
| 掲載日 | 出典 | 内容 | FSx for ONTAP への当てはめ | 区分 |
|---|---|---|---|---|
| 2026-10 更新 | AWS Architecture Blog「Cyber recovery on AWS」[B1] | 復旧環境を本番と信頼境界で分ける考え方、2 つのデプロイモデル（1 組織、複数人承認つきの 2 組織）、復元後の検証層、「コードから再構築、バックアップから復元、認証情報は再発行」の分け方。復元の対象に Amazon FSx が挙がっている | 既存の[復旧目標ガイド](recovery-objectives-guide.md)のサイバー復旧の節と同じ方向。FSx for ONTAP では、構成は CloudFormation（今回の 2 本を含む）、データは SnapMirror の転送先かバックアップから、`fsxadmin` の認証情報は再発行、と分けて書ける。GuardDuty Malware Protection for AWS Backup の対象は EBS、EC2、S3 で、その検査は復元済みの EBS ボリュームが対象と同記事にあり、FSx for ONTAP のデータには ARP とファイルスキャン層を使う [E-072] | documented |
| 日付は未確認 | AWS re:Post の 3 部構成の第 3 部「Test backups and restore critical workloads after ransomware on AWS」と、AWS Storage Blog の複数人承認の記事 [B2] | 復旧の流れ（事象の宣言、ボールトへのアクセス確立、完全性の確認、階層順の復元、切り替え）と、複数人承認で別アカウントに読み取り専用の復元用ボールトを作る手順 | 論理エアギャップボールトに FSx for ONTAP のバックアップを入れる運用（[ガイド](../data-protection/aws-backup-logically-air-gapped-vault.md)）の後段として読める。SnapMirror の転送先アカウントを復旧用に分ける場合は、相手側のクラスターピアを手で作る必要がある（本リポジトリのテンプレートの対象外） | documented |
| 2026-11-20 | AWS Security Blog「Scope down permissions of existing sessions using AWS STS GetScopedCredentials」[B3] | 既存の一時認証情報の権限を、あとから絞った認証情報を発行できる STS の API。記事の主題は AI エージェント | 復旧演習の操作者のセッションを、演習のスタックが触るリソースだけに絞る使い方が考えられる。本文は冒頭の要約までしか読んでいない | hypothesis |
| 2026-06-18、2026-11-19 | AWS Security Blog の ICYMI 2026 年 6 月号と「How AWS Security Incident Response triages your security findings」[B4] | Kiro CLI による調査手順（GuardDuty の所見の仕分けから封じ込めと証拠の保全まで）と、Security Incident Response が所見を仕分ける仕組み | 第 3 の柱（フォレンジック）の入力として使える。ただし両方とも要約までしか読んでおらず、FSx for ONTAP を対象にした記述は読んだ範囲にない | open |
| 2026-11-25 時点の 30 日分 | AWS Security Bulletins の RSS（32 件）と ICYMI 2026 年 7 月号、10 月号 [B5] | タイトルを読んだ範囲では、FSx、NetApp、ONTAP の語を含む速報は 1 件もない。これは FSx for ONTAP が影響を受けないことの確認ではない。このリポジトリの運用環境に関係しうるものは、Windows Server AMI 上の SSM Agent、AWS API MCP Server、aws-pricing-mcp-server、Kiro CLI、AWS CLI（7 月）、PHP、Ruby、OpenJDK、nginx、Linux カーネルの TCP | 検証用の踏み台（Windows EC2）と、運用で使う CLI と MCP サーバーのバージョン確認が要る。第 1 の柱（サプライチェーン）の台帳 `docs/agent/agent-components.json` と[導入ガイド](supply-chain-adoption-guide.md)の運用で扱う。RSS は 30 日分しか残らないので、7 月と 10 月は月次のまとめ記事で読んだ | documented |
| 2026-11-17 から 11-20 | AWS for Industries ブログの最新 10 件 [B6] | レジリエンス、バックアップ、FSx に関する記事は、題名を読んだ範囲に 1 件もない。金融の運用レジリエンスは、同じ検索で見つかった Well-Architected の金融サービスレンズの「サイバーイベントからの復旧」が最も近い | このリポジトリの[フレームワークマッピング](cyber-resilience-framework-mapping.md)の対象と重なる。ブログの過去の月は読めていない | open |
| 2026-11-19 から 11-24 | AWS Machine Learning ブログの最新 20 件 [B7] | FSx for ONTAP やレジリエンスに関する記事は、題名を読んだ範囲に 1 件もない | 対象外。S3 Access Points を使う RAG の記事は 2026-05 より前の掲載で、期間外 | open |
| 2026-11-10 | AWS Architecture Blog「Self-service regional failover with ARC Region Switch and centralized ingress controls」[B8] | 集中管理された入口のプロキシ群があっても、アプリケーションのチームが Region Switch でリージョン間のフェイルオーバーを実行できる構成 | Region Switch の計画に、カスタムアクションの Lambda 実行ブロックを置けると 2026-02 の発表にある。この中で SnapMirror の break を呼ぶ案は、本リポジトリでは試していない | hypothesis |
| 2026-11-09 | AWS Storage Blog「Configure Linux iSCSI multipath with ALUA for Amazon FSx for NetApp ONTAP」[B9] | iSCSI でコンピュートとストレージの間の経路が 1 本だと単一障害点になる、という前提で、経路を冗長にする構成 | iSCSI を使う FSx for ONTAP のワークロードの可用性に当てはまる。本リポジトリの手順は NAS（NFS、SMB）が中心で、iSCSI の手順は書いていない。本文は冒頭の要約までしか読んでいない | open |
## 制約と確認できていない点
- 2 つのテンプレートの実行は、ap-northeast-1 の第 1 世代 Single-AZ のファイルシステムで、同じリージョンとアカウントの範囲です。リージョン間とアカウント間の複製は、この文書の範囲外です。
- 固定しているバージョン（cfn-lint 1.60.1）の CloudFormation スキーマには、これらの FSx リソース型と `CloneConfiguration` がありません。2 つのテンプレートは、リソースごとに `E3006` と `E3002` だけを無効にし、代わりにテストでプロパティを確かめています。cfn-lint のスキーマが追いついたら、無効化の指定を外せます。
- リージョン間やアカウント間で SnapMirror を使うときの、相手側のクラスターピアの作成は、このテンプレートの対象外です。
- SnapMirror の遅延を CloudWatch のアラームにする部分は作っていません。遅延の値は、関係の `LagTimeInMinutes`（`describe-snapmirror-relationships`）か、ONTAP REST API の `lag_time` で読めます。Observability リポジトリの `FSxONTAP/SnapMirror` メトリクスは[復旧目標ガイド](recovery-objectives-guide.md)が参照しています。
- 料金は計算していません。第 2 のファイルシステム、転送、バックアップコピーの費用は、[検証環境の費用](../verification-environment-cost.md)の方法で見積もります。
- リージョン間の SnapMirror の初回転送、break、逆方向の再同期は、このプロジェクトのどの記録にもありません。
## 参考文献
- [A1] [Amazon FSx for NetApp ONTAP adds AWS CloudFormation and Console support for snapshots, clones, and data replication](https://aws.amazon.com/about-aws/whats-new/2026/11/amazon-fsx-for-netapp-ontap-additional-resources/)
- [A2] [Amazon FSx for NetApp ONTAP now supports copying backups across AWS Regions and accounts](https://aws.amazon.com/about-aws/whats-new/2026/08/fsx-ontap-cross-region-backup-copy/)
- [A3] [Amazon FSx for NetApp ONTAP launches a new generation of file systems with up to 3.6x higher performance](https://aws.amazon.com/about-aws/whats-new/2026/11/amazon-fsx-for-netapp-ontap-third-generation/)
- [A4] [Amazon S3 Access Points for Amazon FSx are now available in additional AWS Regions](https://aws.amazon.com/about-aws/whats-new/2026/11/s3-access-points-fsx-regions/)、[You can now copy data server-side between Amazon S3 buckets and Amazon FSx file systems with S3 Access Points](https://aws.amazon.com/about-aws/whats-new/2026/11/s3-access-points-server-side-copy-fsx/)
- [A12] [Testing failover on a file system](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/high-availability-AZ.html#testing-failover)
- [A13] [How failure mode assessments work](https://docs.aws.amazon.com/resilience-hub/latest/userguide/next-gen-how-assessments-work.html)
- [A14] [Coverage and known limitations](https://docs.aws.amazon.com/resilience-hub/latest/userguide/next-gen-discovery-limitations.html)
- [A5] [AWS announces general availability of the next generation of AWS Resilience Hub](https://aws.amazon.com/about-aws/whats-new/2026/05/aws-announces-next-gen-aws-resilience-hub/)、[AWS Resilience Hub now provides recommended resilience tests](https://aws.amazon.com/about-aws/whats-new/2026/08/aws-resilience-hub/)、[AWS Resilience Hub adds three new capabilities](https://aws.amazon.com/about-aws/whats-new/2026/09/resilience-hub-eks-dependency-policy/)、[Launch AWS DevOps Agent to review findings and test results from AWS Resilience Hub](https://aws.amazon.com/about-aws/whats-new/2026/10/aws-devops-agent-test-results-aws-resilience-hub/)
- [A6] [AWS Backup adds logically air-gapped vault support for Amazon EBS Snapshots Archive](https://aws.amazon.com/about-aws/whats-new/2026/11/aws-backup-lag-vault-ebs-archive/)
- [A7] [Amazon GuardDuty Malware Protection for AWS Backup supports Amazon S3 continuous backups](https://aws.amazon.com/about-aws/whats-new/2026/05/amazon-guardduty-aws-backup-s3-continuous/)、[Amazon GuardDuty Malware Protection for AWS Backup is now available](https://aws.amazon.com/about-aws/whats-new/2025/11/amazon-guardduty-malware-protection-backup/)
- [A8] [AWS FIS Actions reference](https://docs.aws.amazon.com/fis/latest/userguide/fis-actions-reference.html)
- [A9] [Replicating your data using NetApp SnapMirror](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/scheduled-replication.html)
- [Resilience by design: Building an effective ransomware recovery strategy](https://aws.amazon.com/blogs/storage/resilience-by-design-building-an-effective-ransomware-recovery-strategy/)（AWS Storage Blog。保管庫の対象を絞る考え方と、判断までの時間の目標、サイバー復旧の目標時間を扱う）
- [Building isolated, immutable backups for ransomware recovery on AWS](https://repost.aws/articles/AR9O5kMiZdRL2CBrdXqUI38g/building-isolated-immutable-backups-for-ransomware-recovery-on-aws)（re:Post の 3 部構成の第 2 部。専用アカウント、論理エアギャップボールト、複数人の承認を NIST CSF 2.0 の成果に対応づける）
- [B1] [Cyber recovery on AWS: A reference approach for recovering from ransomware and destructive events](https://aws.amazon.com/blogs/architecture/cyber-resilience-on-aws-a-reference-approach-for-recovery-from-ransomware-and-destructive-events/)
- [B2] [Test backups and restore critical workloads after ransomware on AWS](https://repost.aws/articles/ARU6N19cQrQi66Oj-RiasMPQ/test-backups-and-restore-critical-workloads-after-ransomware-on-aws)、[Implementing Multi-party approval workflows for AWS Backup logically air-gapped vaults](https://aws.amazon.com/blogs/storage/implementing-multi-party-approval-workflows-for-aws-backup-logically-air-gapped-vaults/)
- [B3] [Scope down permissions of existing sessions using AWS STS GetScopedCredentials](https://aws.amazon.com/blogs/security/scope-down-permissions-of-existing-sessions-using-aws-sts-getscopedcredentials/)
- [B4] [ICYMI: June 2026 @AWS Security](https://aws.amazon.com/blogs/security/icymi-june-2026-aws-security/)、[How AWS Security Incident Response triages your security findings](https://aws.amazon.com/blogs/security/how-aws-security-incident-response-triages-your-security-findings/)
- [B5] [AWS Security Bulletins](https://aws.amazon.com/security/security-bulletins/)、[ICYMI: July 2026 @AWS Security](https://aws.amazon.com/blogs/security/icymi-july-2026-aws-security/)、[ICYMI: October 2026 @AWS Security](https://aws.amazon.com/blogs/security/icymi-october-2026-aws-security/)
- [B6] [AWS for Industries blog](https://aws.amazon.com/blogs/industries/)、[Cyber event recovery in financial services](https://docs.aws.amazon.com/wellarchitected/latest/financial-services-industry-lens/cyber-event-recovery-in-financial-services.html)
- [B7] [AWS Machine Learning blog](https://aws.amazon.com/blogs/machine-learning/)
- [B8] [Self-service regional failover with Amazon Application Recovery Controller Region Switch and centralized ingress controls](https://aws.amazon.com/blogs/architecture/self-service-regional-failover-with-amazon-application-recovery-controller-region-switch-and-centralized-ingress-controls/)、[ARC Region switch adds three new capabilities](https://aws.amazon.com/about-aws/whats-new/2026/02/arc-region-switch-post-recovery-rdsblock/)
- [B9] [Increase application availability: Configure Linux iSCSI multipath with ALUA for Amazon FSx for NetApp ONTAP](https://aws.amazon.com/blogs/storage/configure-linux-iscsi-multipath-with-alua-for-amazon-fsx-for-netapp-ontap/)
- CloudFormation テンプレートリファレンス: [`AWS::FSx::SnapmirrorRelationship`](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-fsx-snapmirrorrelationship.md)、[`ClusterPeer`](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-fsx-clusterpeer.md)、[`StorageVirtualMachinePeer`](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-fsx-storagevirtualmachinepeer.md)、[`SnapmirrorPolicy`](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-fsx-snapmirrorpolicy.md)、[`SnapshotPolicy`](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-fsx-snapshotpolicy.md)
- 関連（ハブ、1 回の観測）: [AWS Ops Agent（旧称 AWS DevOps Agent）による読み取り専用レビュー](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/domains/observability/notes/devops-agent-reviews-fsx-for-ontap-read-only.md)。バックアップ 0 件やスナップショットポリシー `none` のボリュームの検出と、回答を API の事実と突き合わせる手順
