# クイックスタート: デプロイガイド / Quick Start: Deployment Guide

## 概要 / Overview

このガイドでは、FSx for ONTAP Cyber Resilience Patterns を自身の AWS 環境にデプロイする手順を説明する。
3 つのデプロイ構成（A、B、C）に対応する。

| 構成 | 内容 | 所要時間（作者の見積り） | 月額（見積り） |
|---------|------|---------|---------|
| **A. パイプラインのみ** | Network + Event-Driven + Observability (FSx なし) | 15分 | ~$70 |
| **B. フル新規構築** | 上記 + FSx for ONTAP + Scanners | 30分 | ~$600 |
| **C. 既存環境に追加** | 既存 VPC/FSx に Event-Driven + Observability を追加 | 20分 | ~$50 |

Durations are the author's estimates and were not timed. Monthly amounts have no recorded Region, date or configuration and are not measurements; estimate cost with the AWS Pricing API or the pricing page on the day you deploy.

所要時間は作者の見積りで、時計で測っていない。月額は、リージョン、日付、構成を記録していない見積りで、測定した値ではない。月額は、使う前に当日の AWS Pricing API か料金ページで見積もる。

---

## 前提条件 / Prerequisites

### 必須

```bash
# AWS CLI v2
aws --version  # aws-cli/2.x 以上

# Python 3.12+
python3 --version

# make
make --version

# zip (Lambda パッケージング用)
zip --version
```

### AWS IAM 権限

検証環境でデプロイできる、広い IAM ポリシーの例（最小権限ではない）:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "cloudformation:*",
        "s3:*",
        "ec2:*",
        "lambda:*",
        "states:*",
        "sqs:*",
        "sns:*",
        "events:*",
        "logs:*",
        "cloudwatch:*",
        "iam:*",
        "secretsmanager:*",
        "fsx:*"
      ],
      "Resource": "*"
    }
  ]
}
```

> **本番環境**: 上記は検証用の広い権限で、サービスごとの全操作を全リソースに許す。本番では、デプロイ用のロールに許す操作を、スタックが作るリソースの種類（Lambda、Step Functions、SQS、SNS、EventBridge、IAM ロール、CloudWatch、Secrets Manager、VPC まわり）に絞る。`event-driven.yaml` は名前付きの IAM ロールを 6 つ作る（`RoleName:` の記述数）ので、`--capabilities CAPABILITY_NAMED_IAM` が要り、デプロイ用のロールには `iam:CreateRole` と `iam:PassRole` などが必要になる。CI から本番へデプロイする場合は、長期のキーではなく、GitHub OIDC でロールを引き受ける方式を使う。このリポジトリの CI は AWS 資格情報を持たず、デプロイは手元のスクリプトだけである。

---

## Step 0: リポジトリのセットアップ

```bash
git clone https://github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns.git
cd FSx-for-ONTAP-Cyber-Resilience-Patterns

# Python 仮想環境 + 依存関係インストール
make setup
source .venv/bin/activate

# テスト実行 (AWS 認証不要)
make test

# Git hooks 有効化
git config core.hooksPath .githooks
```

---

## 決めるパラメーター

Event-Driven スタックで、パラメーターとして渡して決める項目を挙げる。パラメーターではなく、テンプレートまたはコードの変更が要る項目は、この表の後の「パラメーターではない項目」にある。3 本の柱全体の入口は[プログラム文書の「決めるパラメーター」](ja/cyber-resilience-programme.md#決めるパラメーター)にある。値の出典は `templates/event-driven.yaml` の `Parameters` と `Resources`、`Makefile`、`scripts/deploy.sh` である。

| パラメーター | このリポジトリでの値 | 決め方 | 設定する場所 | 本番に入れる前の確認 |
|---|---|---|---|---|
| `ProjectName` | `fsxn-cyber-resilience`（`event-driven.yaml`。`deploy.sh` は同じ値を固定） | 同じアカウントに複数セットを置くときだけ変える。Network スタックの Export 名が、この値に依存する | パラメーターの上書き。`deploy.sh` は変えられない | Network スタックの名前が合っている |
| `Environment` | `dev`（許容値は `dev`、`staging`、`production`） | デプロイ先で決める。キューと IAM ロールの名前に入るので、同じ `ProjectName` で同じ値を 2 回使わない | `deploy.sh` の第 1 引数、`Makefile` の `ENVIRONMENT` | `production` のときだけ、SQS キュー（承認キューを含む）、KMS キー、Step Functions のロググループが `Retain` になる（`dev`、`staging` は `Delete`）。スタックを削除する前に承認キューが空であること、ロググループの内容を退避したことを確かめる。削除後も固定名のキューと KMS キーが残るので、同じ `ProjectName` と `Environment` で作り直す前に、残ったものを消す |
| `LambdaArtifactBucket` | 既定値なし（必須） | Step 2 で作ったバケット | `deploy.sh` と `make deploy-existing` は環境変数 `LAMBDA_ARTIFACT_BUCKET` から渡す。未設定なら `make deploy-existing` は AWS を呼ぶ前に止まる | バケットの暗号化、バージョニング、読み取り権限 |
| `EventTransformerS3Key`、`QuarantineActionS3Key` | 既定値なし（必須） | `lambda-packages/manifest.json` の `event-transformer`、`quarantine-action` の値 | `deploy.sh` が `lambda-packages/manifest.json` から渡す。`make deploy-existing` は環境変数 `EVENT_TRANSFORMER_S3_KEY`、`QUARANTINE_ACTION_S3_KEY` から渡し、未設定ならマニフェストから読む | 内容のハッシュがマニフェストと一致している |
| `FsxAdminSecretArn` | 既定値なし（必須） | 守るファイルシステムの `fsxadmin` の認証情報を持つ、既存のシークレットの完全な ARN（末尾の 6 文字を含む）。どのファイルシステムにも同名の `fsxadmin` があるので、シークレットのタグ `FileSystemId` が守るファイルシステムを指すことを確かめてから設定する。ワイルドカードは受け付けない。このスタックはシークレットを作らない | `deploy.sh` と `make deploy-existing` は環境変数 `FSX_ADMIN_SECRET_ARN` から渡す。未設定なら `make deploy-existing` は AWS を呼ぶ前に止まる | 隔離の Lambda のロールが読めるシークレットはこの 1 つだけで、`GetSecretValue` が 1 回成功する |
| `FsxManagementEndpoint` | 空 | 空のとき、隔離の Lambda は FSx API（`fsx:DescribeVolumes`、`fsx:DescribeStorageVirtualMachines`、`fsx:DescribeFileSystems`）で、ボリュームのファイルシステムの管理エンドポイントを読み、FSx のボリュームと SVM の ID を ONTAP の UUID に変える。この読み取りには、Lambda のサブネットから FSx API への経路（NAT ゲートウェイか、FSx のインターフェイス VPC エンドポイント）が要る。`templates/network.yaml` は、`EnableNatGateway` が `true` のときだけ NAT ゲートウェイを作り、FSx のインターフェイスエンドポイントは作らない。守るファイルシステムが 1 つで、管理エンドポイントを固定したいときに設定する（UUID を読む呼び出しは、設定しても残る） | `deploy.sh` と `make deploy-existing` は環境変数 `FSX_MANAGEMENT_ENDPOINT`（任意）から渡す | 隔離を起動するテストイベントで、制限が実際に適用される |
| `NotificationEmail` | 空 | 当番が受ける宛先。1 人の個人のメールだけにしない。本番ではチャット連携や監視ツールの宛先も加える | パラメーターの上書き。`deploy.sh` は渡さない。`make deploy-existing` は渡す | SNS の購読確認のメールを承認した |
| `FallbackNotificationEmail` | 空 | `NotificationEmail` とは別のメールシステムの宛先。主の通知が失敗したときと、承認待ちアラームの通知先になる | パラメーターの上書き | テスト送信が届く |
| `ApprovalWaitingAlarmThresholdSeconds` | 3600（範囲 300〜82800） | 承認待ちが続いたときに当番へ知らせる秒数。承認の当番が通知を受けてから応答するまでに通常かかる最長の時間（自組織の当番の応答の記録から最大値を読む）より長くする。短いと、通常の待ちでもアラームが鳴る。上限はテンプレートの 82800 秒で、承認の期限（24 時間）より短くする | パラメーターの上書き | 承認キューに古いメッセージを置いてアラームを鳴らし、通知が宛先へ着くことを確かめた |
| `ApprovalWebhookEndpoint`、`ApprovalWebhookApiKeyName`、`ApprovalWebhookApiKeyValue`、`ApprovalWebhookKmsKeyArn` | 空、`x-api-key`、空（NoEcho）、空 | SNS 以外の経路が要るときだけ。キーは対称暗号キーで、`EventBridgeApiDestinations=true` のタグが要る。タグがないと、接続は AUTHORIZED と表示されたまま、すべての配信が失敗する | パラメーターの上書き | 配信失敗のテストで、DLQ の長さが 0 のまま |
| `LogGroupKmsKeyArn`、`LambdaEnvKmsKeyArn` | 空、空 | ログと Lambda の環境変数を自管理の KMS キーで暗号化するとき。ログ用のキーのポリシーは、CloudWatch Logs のサービスプリンシパルを許可していること。要件は[デプロイガイドの「任意: 自管理 KMS キーの指定」](ja/deployment-guide.md) | パラメーターの上書き | ロググループが作れる。デプロイするロールに `kms:CreateGrant` と `kms:Encrypt` がある |
| `AutoQuarantineEnabled` | `true`（許容値は `true`、`false`） | 誤検知で業務のボリュームを止めることを受け入れられるかで決める。`false` にすると、隔離を起動するルール `RuleQuarantine` が `DISABLED` になり、export policy は制限されない。通知用のルール `RuleNotification` と各アラームは動き続けるので、検知は通知される。まず `false` で通知だけを運用し、誤検知を数えてから `true` にする | パラメーターの上書き。`deploy.sh` は渡さない（既定値の `true`）。値を変えるときは、`aws cloudformation deploy` の `--parameter-overrides` に足す | 解除手順（承認キュー経由）と承認の当番がある。「本番移行チェックリスト」の 16 |
| `OntapTlsVerify` | `true`（許容値は `true`、`false`） | `true` のとき、隔離の Lambda は ONTAP の管理エンドポイントの TLS 証明書を、zip に入れた Amazon FSx の CA バンドルで検証する。バンドルは `./scripts/package-lambdas.sh --with-ca-bundle --region <FSx のリージョン>` で zip に入る（Step 3）。バンドルなしで作った zip は、`true` のとき ONTAP との接続に失敗し、隔離は失敗して通知する（隔離は適用されない）。`false` は、どの証明書も受け入れると承知して選ぶ。この 2 つの環境変数（`ONTAP_TLS_VERIFY`、`ONTAP_CA_BUNDLE`）は、`solutions/shared/ontap_client.py` が読む版から効く。読まない版（`verify_ssl=False` の版）は、どちらの値でも証明書を検証しない | パラメーターの上書き。zip の作り方は Step 3 | 検証を有効にして、隔離を起動するテストイベントが成功する |
| `ScanResultTopicArns` | 空 | バッチスキャンの結果キュー（`BatchScanResultQueue`）に送ってよい SNS トピックの完全な ARN を、カンマ区切りで並べる。別アカウントのトピックも、完全な ARN を列挙すれば有効（キューポリシーは `aws:SourceArn` だけで送信元を絞る。`aws:SourceAccount` は要求しない）。空のとき、キューポリシーは作られず、どの SNS トピックも送れない。以前のテンプレートは、名前に `scan` を含む同じリージョンのトピックを、どのアカウントのものでも許していた。そのスタックを更新するときは、使っているトピックの ARN を設定する | パラメーターの上書き。トピックからキューへの購読は、このスタックでは作らない。購読は `RawMessageDelivery=true` で作る（変換 Lambda は SNS の封筒も開くが、封筒のぶんメッセージが大きくなる）。別アカウントのトピックは、このアカウント（キューの所有者）から `aws sns subscribe` で購読すると、確認のメッセージなしで配信が始まる（[SNS の文書](https://docs.aws.amazon.com/sns/latest/dg/sns-send-message-to-sqs-cross-account.html)）。トピックのポリシーで、このアカウントに `sns:Subscribe` を許す。別アカウントの経路は、このリポジトリでは実機で通していない | 設定したトピックから 1 件送って、変換 Lambda が受け取る。設定していないトピックから送って、キューに入らない（2026-12-08 に同じアカウントのトピック 2 つで確認。設定していない方は SNS の `NumberOfNotificationsFailed` が 1 で、ワークフローは始まらなかった） |

### パラメーターではない項目（テンプレートまたはコードの変更が要る）
パラメーターで渡せないので、値を決めるには次のファイルを変更する。変更の前に、変更の方針と確認を決める。

| 項目 | 現状 | 変更するファイルと箇所 | 決め方 | 本番に入れる前の確認 |
|---|---|---|---|---|
| 守るボリュームの範囲 | ステートマシンのロールの `fsx:CreateSnapshot` は、このアカウントとリージョンの volume と snapshot の ARN（`volume/*/*`、`snapshot/*/*`）に限る。隔離の Lambda のロールは、FSx の読み取り 3 つ（`DescribeVolumes`、`DescribeStorageVirtualMachines`、`DescribeFileSystems`）だけを `Resource: '*'` と `aws:RequestedRegion` の条件で持つ。この 3 つの操作は、Service Authorization Reference のリソースの種類の欄が空である。CloudWatch Logs の配信の操作（8 つ）と CodeDeploy の `PutLifecycleEventHookExecutionStatus` も、同じ表で種類の欄が空なので `'*'` のまま | `templates/event-driven.yaml` のステートマシンのロール | `fsx:CreateSnapshot` を、守るボリュームの ARN に絞る場合は、`volume/<ファイルシステム ID>/<ボリューム ID>` と `snapshot/<ボリューム ID>/*` を並べる。守る対象を増やすたびに ARN を足す。ONTAP の変更は `fsxadmin` の認証情報で行うので、IAM では絞れない | ロールが対象のボリュームだけにスナップショットを作れる |
| ONTAP の管理エンドポイントと FSx の ID の変換に使う経路 | 隔離の Lambda は VPC の中にあり、FSx API の呼び出しに、NAT ゲートウェイか FSx のインターフェイス VPC エンドポイントが要る。`templates/network.yaml` は FSx のインターフェイスエンドポイントを作らない | `templates/network.yaml` の VPC エンドポイント。または `EnableNatGateway` | FSx のインターフェイス VPC エンドポイントを足すか、NAT ゲートウェイを有効にする。経路がないと、隔離の最初の手順が接続タイムアウトで失敗し、通知に進む | 隔離を起動するテストイベントで、制限が実際に適用される |
| Lambda の予約同時実行数 | 隔離 10、変換 50、PreTraffic 用 2 | `templates/event-driven.yaml` の `ReservedConcurrentExecutions` | 同時に来るイベントの最大数と、アカウントの未予約枠から決める。隔離は、同時に隔離したいボリュームの数以上にする | アカウントの同時実行の上限に収まる |

### network.yaml

次の `### <テンプレート名>.yaml` の表は、そのテンプレートの `Parameters` と同じ項目、同じ既定値でなければならない。`tests/test_quickstart_parameter_reference.py` が一致を確かめる。

| パラメーター | 既定値 | 説明 | 変更するとき |
|-----------|---------|------|--------------|
| `ProjectName` | `fsxn-cyber-resilience` | リソース命名に使用 | プロジェクトごと |
| `Environment` | `dev` | `dev`/`staging`/`production` | 環境ごと |
| `VpcCidr` | `10.0.0.0/16` | VPC の CIDR。6 つのプライベートサブネットはこの範囲の /24 のブロック 1〜6、NAT Gateway の公開サブネットはブロック 254 から導く（変え方は下の「VPC CIDR の変更」） | 既存ネットワークと重複時 |
| `AvailabilityZone1` | — | 第1 AZ。`UseExistingVpc` が `true` でもテンプレートが値を要求する | **リージョンに合わせて必須変更** |
| `AvailabilityZone2` | — | 第2 AZ。同上 | **リージョンに合わせて必須変更** |
| `EnableNatGateway` | `false` | NAT Gateway 有効化 | スキャナー利用時 `true` |
| `ClientCidr` | `10.0.0.0/16` | NFS/SMB クライアント許可 CIDR。`VpcCidr` に追従しない | 本番では制限。`VpcCidr` を変えたときも合わせる |
| `UseExistingVpc` | `false` | 既存 VPC 利用 | 既存環境に追加時 `true` |
| `ExistingVpcId` | `''` | 既存 VPC の ID。`UseExistingVpc` が `true` のとき必須 | 既存環境に追加時 |
| `ExistingSubnetFsx1Id` | `''` | 既存の FSx 用サブネット（AZ1。FSx for ONTAP の優先 ENI） | 既存環境に追加時 |
| `ExistingSubnetFsx2Id` | `''` | 既存の FSx 用サブネット（AZ2。FSx for ONTAP のスタンバイ ENI） | 既存環境に追加時 |
| `ExistingSubnetCompute1Id` | `''` | 既存のコンピュート用（Lambda）サブネット（AZ1） | 既存環境に追加時 |
| `ExistingSubnetCompute2Id` | `''` | 既存のコンピュート用（Lambda）サブネット（AZ2） | 既存環境に追加時 |
| `ExistingSgFsxId` | `''` | FSx for ONTAP の ENI に付ける既存のセキュリティグループ | 既存環境に追加時 |
| `ExistingSgLambdaId` | `''` | Lambda に付ける既存のセキュリティグループ | 既存環境に追加時 |
| `ExistingActiveDirectoryId` | `''` | 既存環境の AWS Managed Microsoft AD または AD Connector のディレクトリ ID。Storage スタックが SVM の AD 参加に使う | SVM を AD に参加させるとき |
| `LogGroupKmsKeyArn` | `''` | VPC Flow Logs のロググループを暗号化する KMS キー ARN。空のときは CloudWatch Logs の既定の暗号化のまま | 自管理キーで暗号化するとき。要件は[デプロイガイド](ja/deployment-guide.md)の「任意: 自管理 KMS キーの指定」 |

### event-driven.yaml
上の「決めるパラメーター」の表は判断の基準で、この表は型と既定値の一覧である。基準は上の表だけに書き、この表の「変更タイミング」には同じ内容を書かない。


| パラメーター | 既定値 | 説明 | 変更するとき |
|-----------|---------|------|--------------|
| `ProjectName` | `fsxn-cyber-resilience` | リソース命名に使用。スタック名、キューや IAM ロールの名前、Export 名に入る | 同じアカウントに複数セットを置くとき |
| `Environment` | `dev` | `dev`/`staging`/`production`。`ProjectName` と同じく名前に入る | 環境ごと |
| `LambdaArtifactBucket` | — | Lambda zip の S3 バケット | **必須: Step 2 で作成したバケット名** |
| `LambdaArtifactPrefix` | `lambda-packages` | S3 キープレフィックス。テンプレートは `<LambdaArtifactPrefix>/<S3Key>` を読む | 通常変更不要。変えるときは `package-lambdas.sh` にも同じ値（環境変数 `LAMBDA_ARTIFACT_PREFIX`）を渡す |
| `EventTransformerS3Key` | — | `manifest.json` の `event-transformer` の値（zip のファイル名。パスではない） | `deploy.sh` が自動設定。`make deploy-existing` は環境変数かマニフェストから渡す |
| `QuarantineActionS3Key` | — | `manifest.json` の `quarantine-action` の値（zip のファイル名。パスではない） | `deploy.sh` が自動設定。`make deploy-existing` は環境変数かマニフェストから渡す |
| `FsxAdminSecretArn` | — | 守るファイルシステムの `fsxadmin` のシークレットの完全な ARN。環境変数 `FSX_SECRET_ARN` と IAM の `Resource` に同じ値を使う | **必須。** 決め方は上の「決めるパラメーター」の表 |
| `FsxManagementEndpoint` | `''` | ONTAP の管理エンドポイント。空なら FSx API から読む | 決め方は上の「決めるパラメーター」の表 |
| `AutoQuarantineEnabled` | `true` | `true`/`false`。`false` で隔離を起動するルールが `DISABLED` になる（通知は続く） | 決め方は上の「決めるパラメーター」の表 |
| `OntapTlsVerify` | `true` | `true`/`false`。ONTAP の管理エンドポイントの TLS 証明書を、zip に入れた CA バンドルで検証するか | 決め方は上の「決めるパラメーター」の表。zip は `--with-ca-bundle` で作る |
| `ScanResultTopicArns` | `''` | バッチスキャンの結果キューに送ってよい SNS トピックの ARN（カンマ区切り）。空なら誰も送れない | 決め方は上の「決めるパラメーター」の表 |
| `NotificationEmail` | `''` | アラートメール送信先 | 本番では設定推奨 |
| `FallbackNotificationEmail` | `''` | 主の通知が失敗したときと、承認待ちアラームの通知先 | 本番では `NotificationEmail` と別の経路で設定推奨 |
| `ApprovalWaitingAlarmThresholdSeconds` | `3600` | 承認待ちアラームを鳴らす、承認キューの最も古いメッセージの経過秒数（300〜82800） | 決め方は上の「決めるパラメーター」の表 |
| `ForensicSnapshotLockHours` | `0` | 隔離のたびに作るフォレンジック用スナップショットに、この時間（1〜8760）の改ざん防止ロックを掛ける。`0` はロックしない。ロックは期限まで外せず、期限内のロック付きスナップショットがあるボリュームは削除できない。ボリュームのスナップショットのロックが無効なとき、またはコンプライアンスクロックが初期化されていないときは、ロックの手順は失敗し、隔離はそのまま進む。2026-12-09 に、捨ててよいボリュームで 1 時間のロックを 1 回通した。期限内のスナップショットとボリュームの削除は、ONTAP と FSx API のどちらでも拒否された [E-069] | 証拠のスナップショットを期限まで消せないようにしたいとき。先に、捨ててよいボリュームで短い値で試す |
| `IngestionQueueAgeAlarmThresholdSeconds` | `300` | セキュリティイベントキューとバッチスキャンの結果キューで、最も古いメッセージの経過秒数がこの値を超えた状態が 5 分続いたときにアラームを鳴らす（60〜86400）。変換 Lambda が読まなくなると、検知が隔離に進まないままキューに残る | 変換 Lambda の再試行やバッチ待ちを見込んで、既定の 300 秒より長く（または短く）したいとき |
| `ApprovalWebhookEndpoint` | `''` | 承認待ちアラームの状態変化を受ける HTTPS の Webhook（空なら作らない） | SNS 以外の経路が要るとき |
| `ApprovalWebhookApiKeyName` | `x-api-key` | API キーを運ぶ HTTP ヘッダー名 | Webhook を使うとき |
| `ApprovalWebhookApiKeyValue` | `''`（NoEcho） | API キー。`ApprovalWebhookEndpoint` を設定したとき必須 | Webhook を使うとき |
| `ApprovalWebhookKmsKeyArn` | `''` | Webhook の接続のシークレットを暗号化する KMS キー。`EventBridgeApiDestinations=true` のタグが要る | 自管理キーで暗号化するとき |
| `LogGroupKmsKeyArn` | `''` | Step Functions のロググループを暗号化する KMS キー ARN。空のときは CloudWatch Logs の既定の暗号化のまま | 自管理キーで暗号化するとき。要件は[デプロイガイド](ja/deployment-guide.md)の「任意: 自管理 KMS キーの指定」 |
| `LambdaEnvKmsKeyArn` | `''` | Lambda 関数（隔離アクション、イベント変換）の環境変数を暗号化する KMS キー ARN。空のときは Lambda の既定のキーのまま | 自管理キーで暗号化するとき。要件は[デプロイガイド](ja/deployment-guide.md)の「任意: 自管理 KMS キーの指定」 |

### SnapMirror ラグ監視（テンプレートなし）

SnapMirror ラグ監視は、このリポジトリのテンプレートではなく、Observability リポジトリの Terraform モジュールで行います。設定と通知先は [デプロイガイド](ja/deployment-guide.md) の「SnapMirror ラグ監視」を参照。

### siem-integration.yaml

| パラメーター | 既定値 | 説明 | 変更するとき |
|-----------|---------|------|--------------|
| `ProjectName` | `fsxn-cyber-resilience` | リソース命名に使用 | プロジェクトごと |
| `Environment` | `dev` | `dev`/`staging`/`production` | 環境ごと |
| `EnableSecurityHub` | `true` | Security Hub 連携を有効にする | 使わないとき `false` |
| `EnableSiemForwarder` | `false` | サードパーティ SIEM への転送（Splunk、QRadar、CEF）を有効にする | SIEM へ転送するとき `true` |
| `EnableComplianceCollector` | `true` | コンプライアンス証跡の日次収集を有効にする | 収集しないとき `false` |
| `SiemFormat` | `splunk` | SIEM の出力形式（`splunk`、`qradar`、`cef`）。`EnableSiemForwarder` が `true` のとき使う | 転送先に合わせる |
| `SiemEndpoint` | `''` | SIEM の配信先 HTTPS エンドポイント URL | SIEM へ転送するとき |
| `SiemSecretArn` | `''` | SIEM の認証情報を入れた Secrets Manager の ARN | SIEM へ転送するとき |
| `SecurityEventBusName` | — | Event-Driven Stack の出力値（EventBridge のバス名） | **必須: スタック作成時に指定** |
| `ManagementEndpoint` | `''` | FSx for ONTAP の管理エンドポイント（コンプライアンス収集用） | 収集するとき |
| `FsxAdminSecretArn` | `''` | fsxadmin の認証情報を入れた Secrets Manager の ARN（コンプライアンス収集用） | 収集するとき |
| `ComplianceReportBucket` | `''` | コンプライアンスレポートの S3 バケット（Object Lock 有効） | 収集するとき |
| `SecurityAlertTopicArn` | — | Event-Driven Stack の出力値。DLQ アラームの通知先 | **必須: スタック作成時に指定** |
| `LambdaArtifactBucket` | `''` | Lambda コードの S3 バケット | パッケージを S3 から読むとき |
| `SecurityHubPublisherReservedConcurrency` | `10` | Security Hub 発行 Lambda の予約同時実行数 (最小 1)。上限は「アカウントの未予約枠 − 100」 | 同時実行枠が小さいアカウント、または同時発生イベントが多い環境 |
| `LambdaEnvKmsKeyArn` | `''` | Lambda 関数の環境変数を暗号化する KMS キー ARN。空のときは Lambda の既定のキーのまま | 自管理キーで暗号化するとき。デプロイするロールに `kms:CreateGrant` と `kms:Encrypt` が要る |

### observability.yaml

| パラメーター | 既定値 | 説明 | 変更するとき |
|-----------|---------|------|--------------|
| `ProjectName` | `fsxn-cyber-resilience` | リソース命名とタグに使用 | プロジェクトごと |
| `Environment` | `dev` | `dev`/`staging`/`production` | 環境ごと |
| `SecurityAlertTopicArn` | — | Event-Driven Stack の出力値 | `deploy.sh` が自動取得 |

---
## Step 1: パラメーターのカスタマイズ
値を決める前に、上の[決めるパラメーター](#決めるパラメーター)の表を読む。


### リージョンの変更

デフォルトは `ap-northeast-1` (東京)。変更する場合:

```bash
export AWS_REGION=us-east-1  # お使いのリージョン
echo "$AWS_REGION"           # 設定した値を確認する。AZ の名前（下の `dev.json`）は同じリージョンのものにする
```

`parameters/dev.json` を編集:

```json
[
  {"ParameterKey": "AvailabilityZone1", "ParameterValue": "us-east-1a"},
  {"ParameterKey": "AvailabilityZone2", "ParameterValue": "us-east-1c"}
]
```

> **重要**: AZ は最低 2 つ指定すること（Multi-AZ 配置のため）。
> 利用可能な AZ は `aws ec2 describe-availability-zones --query 'AvailabilityZones[*].ZoneName'` で確認。

### VPC CIDR の変更

既存ネットワークと重複しない CIDR を選択:

```json
{"ParameterKey": "VpcCidr", "ParameterValue": "172.16.0.0/16"}
```

`templates/network.yaml` のサブネットは、`VpcCidr` の /24 のブロックから導く。6 つのプライベートサブネットはブロック 1〜6、NAT Gateway の公開サブネット（`EnableNatGateway` が `true` のときだけ作る）はブロック 254 である。既定の `10.0.0.0/16` では `10.0.1.0/24`〜`10.0.6.0/24` と `10.0.254.0/24`（変更前と同じ値）になり、`172.16.0.0/16` なら `172.16.1.0/24`〜`172.16.6.0/24` と `172.16.254.0/24` になる。プライベートサブネットには /21 以上の範囲（/24 を 7 つ含む）が、公開サブネットには /16 が要る。範囲が足りないと、`Fn::Cidr` が作成時に失敗する見込みである（テンプレートの記述から確認。実機では未確認）。`ClientCidr` の既定値は `10.0.0.0/16` のままで `VpcCidr` に追従しない。`VpcCidr` を変えるときは、`ClientCidr` も新しい範囲に合わせる。

### NAT Gateway (スキャナー利用時のみ必要)

```json
{"ParameterKey": "EnableNatGateway", "ParameterValue": "true"}
```

> **コスト注意**: NAT Gateway は、月額で約 33 ドルに、データ転送が加わる見積り（リージョンと日付の記録なし）。スキャナー不要なら `false` で十分。

---

## Step 2: Lambda Artifact S3 Bucket の作成

```bash
# バケット名は AWS アカウント ID を含めてグローバルユニークにする
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
BUCKET_NAME="fsxn-cyber-resilience-lambda-artifacts-${ACCOUNT_ID}"

# バケット作成 (リージョンに合わせて LocationConstraint を指定)
aws s3api create-bucket \
  --bucket "$BUCKET_NAME" \
  --region "$AWS_REGION" \
  --create-bucket-configuration LocationConstraint="$AWS_REGION"

# セキュリティ設定 (SSE + Versioning)
aws s3api put-bucket-encryption \
  --bucket "$BUCKET_NAME" \
  --server-side-encryption-configuration \
    '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'

aws s3api put-bucket-versioning \
  --bucket "$BUCKET_NAME" \
  --versioning-configuration Status=Enabled

export LAMBDA_ARTIFACT_BUCKET="$BUCKET_NAME"
echo "Created: $BUCKET_NAME"
```

> **us-east-1 の場合**: `--create-bucket-configuration` は不要（デフォルトリージョン）。

---

## Step 3: Lambda パッケージング & アップロード

```bash
./scripts/package-lambdas.sh --upload --bucket "$LAMBDA_ARTIFACT_BUCKET"
```

成功すると `lambda-packages/manifest.json` が生成される:
```json
{
  "event-transformer": "event-transformer-XXXX.zip",
  "quarantine-action": "quarantine-action-XXXX.zip",
  ...
}
```

**ONTAP の TLS 検証に使う CA バンドル。** `OntapTlsVerify` が `true`（既定）のとき、隔離の Lambda は、zip に入れた Amazon FSx の CA バンドルを `/var/task/fsx-ca-bundle.pem` から読む。バンドルは、FSx for ONTAP のファイルシステムがあるリージョンのものを、AWS の文書が示す URL（`https://fsx-aws-certificates.s3.amazonaws.com/bundle-<リージョン>.pem`。GovCloud と中国のリージョンは別の URL）から取る。

```bash
# バンドルを取って quarantine-action の zip に入れる（このときだけネットワークが要る）
./scripts/package-lambdas.sh --upload --bucket "$LAMBDA_ARTIFACT_BUCKET" --with-ca-bundle --region "$AWS_REGION"

# 自分で取ったバンドルを入れる（ネットワークを使わない）
./scripts/package-lambdas.sh --upload --bucket "$LAMBDA_ARTIFACT_BUCKET" --ca-bundle-file ./bundle.pem
```

- バンドルは PEM の証明書だけでなければならない。HTML や XML のエラーページ、秘密鍵を含むファイル、1 MiB を超えるファイルは、zip を作る前に拒否される。SHA-256 は `manifest.json` の `fsx-ca-bundle-sha256` に残る。
- `--with-ca-bundle` も `--ca-bundle-file` も付けない実行は、ネットワークを使わない。provenance のワークフローはこの形で走る。この形の zip は、バンドルを含まない。`OntapTlsVerify` が `true` のとき、バンドルのない zip の Lambda は ONTAP との接続に失敗し、隔離は失敗して通知する（隔離は適用されない）。バンドルを入れて作り直すか、検証しないと承知して `OntapTlsVerify=false` にする。
- `--region` は S3 へのアップロードにも使われる。Lambda 用のバケットは Lambda と同じリージョンに置くので、FSx のリージョンと同じ値を渡す。

---

## 構成 A: パイプラインのみデプロイ (FSx なし)

最速で動作確認したい場合。FSx for ONTAP 不要。

```bash
# Network Stack
./scripts/deploy.sh dev network

# Event-Driven Stack（FSX_ADMIN_SECRET_ARN が要る。FSx がない確認では、形式だけ正しい仮の ARN でよい。
# 次の「動作確認」では、FSx のスナップショットの作成が先に失敗し、隔離の Lambda は呼ばれない）
export FSX_ADMIN_SECRET_ARN="arn:aws:secretsmanager:${AWS_REGION}:123456789012:secret:placeholder-AbCdEf"
./scripts/deploy.sh dev events

# Observability Stack
./scripts/deploy.sh dev observability
```

### 動作確認 (テストイベント投入)

```bash
# SQS Queue URL を取得
QUEUE_URL=$(aws cloudformation describe-stacks \
  --stack-name fsxn-cyber-resilience-events-dev \
  --query "Stacks[0].Outputs[?OutputKey=='SecurityEventQueueUrl'].OutputValue" \
  --output text)

# マルウェア検知テストイベントを送信
aws sqs send-message --queue-url "$QUEUE_URL" --message-body '{
  "source": "fpolicy",
  "event_type": "file_write",
  "verdict": "MALICIOUS",
  "scanner_name": "trendai",
  "file_path": "/production/data/test-malware.exe",
  "file_system_id": "fs-0123456789abcdef0",
  "volume_id": "fsvol-0123456789abcdef0",
  "svm_id": "svm-0123456789abcdef0",
  "timestamp": "'$(date -u +%Y-%m-%dT%H:%M:%SZ)'"
}'
```

### 結果確認

```bash
# Lambda ログ確認 (イベント変換)
aws logs tail /aws/lambda/fsxn-cyber-resilience-event-transformer-dev --since 5m

# Step Functions 実行確認
SFN_ARN=$(aws cloudformation describe-stacks \
  --stack-name fsxn-cyber-resilience-events-dev \
  --query "Stacks[0].Outputs[?OutputKey=='QuarantineStateMachineArn'].OutputValue" \
  --output text)

aws stepfunctions list-executions \
  --state-machine-arn "$SFN_ARN" \
  --max-results 5 \
  --query 'executions[*].{Status:status,Start:startDate}'
```

**期待される結果**:
- Lambda: `Published: 1, Failed: 0`
- Step Functions: FSx がないため `CreateSnapshot` は失敗し、2 秒の間隔から最大 3 回再試行したあと、Catch → NotifyFailure → SNS 送信へ進む。通知が送れれば実行は `SUCCEEDED` で終わり、通知にも失敗したときは `FAILED` になる見込みである（どの状態で終わると何になるかは、下のトラブルシューティングの「Step Functions のトラブル」の表）

---

## 構成 B: フル新規構築

FSx for ONTAP を含む完全な環境を新規作成。

```bash
# 全スタック一括デプロイ (依存順)
./scripts/deploy.sh dev all
```

> **注意**: Storage Stack (FSx for ONTAP) の作成に 20-30 分かかる。

### 追加設定: fsxadmin 認証情報

FSx for ONTAP が作成されたら、管理認証情報を Secrets Manager に格納する。シークレットの名前は自由で、隔離の Lambda に渡すのは完全な ARN（パラメーター `FsxAdminSecretArn`）である。決め方は上の「決めるパラメーター」の表にある。

```bash
aws secretsmanager create-secret \
  --name "fsxn-cyber-resilience-fsxadmin" \
  --secret-string '{"username":"fsxadmin","password":"YOUR_ACTUAL_PASSWORD"}' \
  --region "$AWS_REGION"
```

ARP と FPolicy はスタックのデプロイ後に [ARP 設定ガイド](ontap-native/arp-configuration.md) と [FPolicy 設定ガイド](ontap-native/fpolicy-configuration.md) の手順で設定する。`svm-prod` のファイルアクセス監査の有効化は [持ち出し対応の runbook](runbooks/data-exfiltration-response.md) にある。

---

## 構成 C: 既存環境に追加

既存の VPC + FSx for ONTAP がある場合。

### 1. 環境変数の設定

```bash
cp env.example .env
# .env を編集して実際のリソース ID を記入
source .env
```

`.env` には、既存のリソース ID のほかに、次の値も書く（`env.example` にそろっている）。`make deploy-existing` は、足りない値があると AWS を呼ぶ前に変数名を挙げて止まる。

| 変数 | 内容 |
|---|---|
| `AVAILABILITY_ZONE_1`、`AVAILABILITY_ZONE_2` | リージョンの AZ 名（既存サブネットの AZ など）。既存 VPC を使うときも、`network.yaml` が値を要求する |
| `LAMBDA_ARTIFACT_BUCKET` | Step 2 で作ったバケット |
| `LAMBDA_ARTIFACT_PREFIX`（任意） | S3 のキープレフィックス。既定は `lambda-packages`。`package-lambdas.sh` が読むのと同じ変数 |
| `EVENT_TRANSFORMER_S3_KEY`、`QUARANTINE_ACTION_S3_KEY`（任意） | zip のファイル名。未設定なら `lambda-packages/manifest.json` から読む |
| `FSX_ADMIN_SECRET_ARN` | 守るファイルシステムの `fsxadmin` のシークレットの完全な ARN（`FsxAdminSecretArn`）。シークレットは `make deploy-existing` の前に作る（[既存環境ガイドの Step 3](deployment-guide-existing-fsxn.md#step-3-fsxadmin-認証情報を-secrets-manager-に格納)）。ワイルドカードと、末尾の 6 文字がない ARN は、AWS を呼ぶ前に止まる |
| `FSX_MANAGEMENT_ENDPOINT`（任意） | ONTAP の管理エンドポイント（`FsxManagementEndpoint`）。空なら隔離の Lambda が FSx API から読む |

### 2. リソース ID の確認方法

```bash
# VPC ID
aws ec2 describe-vpcs --query 'Vpcs[*].[VpcId,Tags[?Key==`Name`].Value|[0]]' --output table

# Subnet IDs (VPC 内のサブネット)
aws ec2 describe-subnets --filters "Name=vpc-id,Values=$EXISTING_VPC_ID" \
  --query 'Subnets[*].[SubnetId,AvailabilityZone,CidrBlock,Tags[?Key==`Name`].Value|[0]]' --output table

# Security Group IDs
aws ec2 describe-security-groups --filters "Name=vpc-id,Values=$EXISTING_VPC_ID" \
  --query 'SecurityGroups[*].[GroupId,GroupName,Description]' --output table

# FSx for ONTAP
aws fsx describe-file-systems \
  --query 'FileSystems[*].[FileSystemId,OntapConfiguration.Endpoints.Management.DNSName]' --output table

# SVM
aws fsx describe-storage-virtual-machines \
  --query 'StorageVirtualMachines[*].[StorageVirtualMachineId,Name,FileSystemId]' --output table

# Volumes
aws fsx describe-volumes \
  --query 'Volumes[*].[VolumeId,Name,OntapConfiguration.JunctionPath]' --output table
```

### 3. デプロイ

Lambda のパッケージをバケットに上げてから、`make deploy-existing` を実行する（Step 2 と Step 3）。

```bash
./scripts/package-lambdas.sh --upload --bucket "$LAMBDA_ARTIFACT_BUCKET"
make deploy-existing
```

`make deploy-existing` は、Network スタック（既存の VPC、サブネット、セキュリティグループの ID をそのまま Export する。新規のネットワークリソースは作らない）と Event-Driven スタックの 2 つを、この順に作る。実行の最初に `check-deploy-existing-inputs` が走り、`AVAILABILITY_ZONE_1`、`LAMBDA_ARTIFACT_BUCKET`、`FSX_ADMIN_SECRET_ARN` などの足りない値を、AWS を呼ぶ前に変数名を挙げて報告する。

Storage スタックは `make deploy-storage-existing` で作る。`USE_EXISTING_FSX=true` のときだけ動く。`FsxAdminPassword` は新規のファイルシステムだけが読む値だが、テンプレートは値を要求するので、このターゲットはパスワードではない固定の文字列 `not-used-for-existing-fsx` を渡す。実際の fsxadmin のパスワードは、Secrets Manager にだけ置く。

#### スタック名の規則と、名前の重なりの避け方

スタック名は `<ProjectName>-<network|storage|events>-<Environment>` の 1 つの規則にそろえる。`make deploy-existing`、`make deploy-storage-existing`、`scripts/deploy.sh` は、この規則で名前を付ける。既定の値では `fsxn-cyber-resilience-events-dev` になる。

テンプレートの中のキュー、トピック、ステートマシン、IAM ロール、Lambda の名前と、CloudFormation の Export 名にも `ProjectName` と `Environment` が入る。そのため、同じアカウントと同じリージョンで、同じ種類のスタックを同じ `ProjectName` と `Environment` で 2 つ作ると、スタック名を変えても名前が重なり、`AlreadyExists` になる見込みである（テンプレートの名前の記述から確認。実機では未確認）。

- 同じ環境のスタックを更新するときは、同じスタック名を使う。別の名前で作り直さない
- 同じアカウントとリージョンに 2 つ目のセットを置くときは、`Environment`（`dev`、`staging`、`production` のどれか）か `ProjectName` を変える。`ProjectName` を変えても、fsxadmin のシークレットは変えなくてよい（`FsxAdminSecretArn` の ARN で指す）
- `scripts/deploy.sh` は `ProjectName` を `fsxn-cyber-resilience` に固定している。`ProjectName` を変えるときは `make` か `aws cloudformation deploy` を使う

> **未確認の点**: 隔離の Lambda の動作（FSx の ID の変換、管理エンドポイントの取得、ボリューム単位の export policy の付け替え、復旧）は、FSx API、Secrets Manager、ONTAP REST の模擬に対する単体テストで確かめた。実機では通していない。承認つきの隔離を本番で頼る前に、実機で 1 回、隔離から承認までを通す。Lambda のサブネットから FSx API への経路（上の `FsxManagementEndpoint` の行）も、実機で確かめる。

---

## トラブルシューティング / Troubleshooting

### デプロイ時に発生しうるエラー

| エラー | 原因 | 対処 |
|--------|------|------|
| `Cannot export empty value` | パラメーターが空文字列のまま Export される | 対象パラメーターに値を設定するか、`Condition` を確認 |
| `Subnet not available in AZ` | 指定した AZ にサブネットを作成できない | `aws ec2 describe-availability-zones` で利用可能な AZ を確認 |
| `Stack is in ROLLBACK_COMPLETE state` | 前回のデプロイが失敗しロールバック済み | `aws cloudformation delete-stack` で削除してから再デプロイ |
| `Lambda ENI deletion timeout` | VPC Lambda の ENI 削除に 10-20 分かかる | 待機するか、ENI を手動 detach |
| `Security group limit exceeded` | アカウントの SG 上限に到達 | Service Quotas で上限引き上げ |

### Lambda パッケージングのトラブル

| エラー | 原因 | 対処 |
|--------|------|------|
| `S3 bucket required for upload` | `LAMBDA_ARTIFACT_BUCKET` 未設定 | `export LAMBDA_ARTIFACT_BUCKET=<bucket-name>` |
| `Handler file not found in zip` | ソースファイルのパス変更 | `scripts/package-lambdas.sh` のパス定義を確認 |
| `The CA bundle was rejected` | `--with-ca-bundle` のダウンロード結果、または `--ca-bundle-file` のファイルが、PEM の証明書だけではない（エラーページ、秘密鍵、1 MiB 超） | ファイルの中身を確かめる。zip は作られていない |

### Step Functions のトラブル

| 状態 | 原因 | 対処 |
|------|------|------|
| `FAILED` (CreateSnapshot) | FSx ボリュームが存在しない | 期待通り (パイプラインのみデプロイ時)。NotifyFailure が正常終了すれば OK |
| `RUNNING` (WaitForApproval) | 24h の人間承認待ち | SQS Approval Queue からタスクトークンを取得して `send-task-success` |
| `TIMED_OUT` | 24h 経過で自動タイムアウト | EscalateTimeout → SNS 通知が送信される |
| `TIMED_OUT`（実行全体） | 実行が 48 時間（ステートマシンの `TimeoutSeconds`）を超えた | `QuarantineExecutionsTimedOutAlarm` が通知する。手順は[ランサムウェア復旧 runbook](runbooks/ransomware-recovery.md)の「アラームと手順の対応」 |

---

## 環境削除 / Cleanup

```bash
# 全スタック削除 (逆順)
aws cloudformation delete-stack --stack-name fsxn-cyber-resilience-observability-dev
aws cloudformation wait stack-delete-complete --stack-name fsxn-cyber-resilience-observability-dev

aws cloudformation delete-stack --stack-name fsxn-cyber-resilience-events-dev
# Lambda ENI 削除に時間がかかる (最大20分)
aws cloudformation wait stack-delete-complete --stack-name fsxn-cyber-resilience-events-dev

aws cloudformation delete-stack --stack-name fsxn-cyber-resilience-network-dev
aws cloudformation wait stack-delete-complete --stack-name fsxn-cyber-resilience-network-dev

# S3 バケット削除 (中身を空にしてから)
aws s3 rm "s3://${LAMBDA_ARTIFACT_BUCKET}" --recursive
aws s3api delete-bucket --bucket "$LAMBDA_ARTIFACT_BUCKET"

echo "All resources deleted."
```

> **重要**: FSx for ONTAP を含む Storage Stack の削除は 20-30 分かかる。
> ARP は CLI / REST で設定するのでスタックの管理外にあり、Stack を削除しても FSx for ONTAP 上に残る。

---

## 本番環境への移行チェックリスト / Production Readiness Checklist

| # | 項目 | dev | production |
|---|------|-----|-----------|
| 1 | Multi-AZ FSx for ONTAP | Single-AZ | Multi-AZ 必須 |
| 2 | NAT Gateway | 不要 (scanners なし) | **必須** (署名更新) |
| 3 | Scanner HA (ASG) | 1 instance | **2+ instances (Multi-AZ)** |
| 4 | ARP mode | dry_run (学習。旧世代 ARP のみ) | **enabled**（旧世代 ARP は 30 日の学習後。ARP/AI（FlexVol は 9.16.1 以降、FlexGroup は 9.18.1 以降）は学習期間がなく、`dry_run` を要求しても `enabled` になる。[ARP 設定ガイド](ontap-native/arp-configuration.md)） |
| 5 | FPolicy is_mandatory | false | 要件に応じて選択。**`true` にしても S3 Access Point 経由の操作は遮断されない**（実測 2026-08-26 / ONTAP 9.18.1P3D1）。AP 経由の経路に強制境界を置くならアクセスポイントポリシーと IAM で表現する |
| 6 | Lambda concurrency | デフォルト | **Reserved 設定済み** |
| 7 | KMS CMK | `storage.yaml` が作る CMK（`FsxKmsKey`、新規ファイルシステムのとき） | 専用 CMK 推奨（ファイルシステムをこのキーで暗号化しておくと、バックアップを論理エアギャップボールトへコピーできる [E-009]） |
| 8 | VPC Flow Logs | ✅ | ✅ |
| 9 | CloudTrail | アカウントデフォルト | **組織レベル有効化** |
| 10 | Notification | なし or テスト | **本番メール/Slack/PagerDuty** |
| 11 | Secrets Manager | テスト値 | **本番 fsxadmin パスワード**（隔離の Lambda に渡すのは `FsxAdminSecretArn` の 1 つだけ。復旧期間なしの即時削除は検証環境だけ） |
| 12 | Cost Scheduler | なし | **dev/staging のみ** |
| 13 | DR (SnapMirror) | なし | **別リージョンへレプリケーション** |
| 14 | MAV | なし | **2-admin 承認**（FSx for ONTAP 9.18.1P6 の `fsxadmin` では有効化が拒否された（1 回の観測）[E-025]。確認できるまでは Step Functions の承認と AWS Backup のマルチパーティ承認で組む） |
| 15 | SIEM Integration | なし | **Security Hub + 既存 SIEM** |
| 16 | 自動隔離（`RuleQuarantine`） | 検証では `AutoQuarantineEnabled=true` | `AutoQuarantineEnabled=false` で `RuleQuarantine` が `DISABLED` になり、通知だけが動く。`true` のままだと、スキャナーの誤検知でも、ボリュームの export policy が制限される。まず通知だけで運用して誤検知率を見てから `true` にする。隔離の解除手順（承認キュー経由）と承認の当番を決めておく。24 時間応答がないと、通知だけを出して制限は残る |
| 17 | 更新とロールバック | CloudFormation の失敗時ロールバック | `EventTransformerLambda` は Canary 10%・10 分でデプロイされ、アラームが鳴ると戻る（`event-driven.yaml` の `DeploymentPreference`）。アラームのしきい値は未測定の初期値なので、自分のイベント流量で見直す。隔離済みのボリュームがあるときは、スタックを更新しない |
| 18 | ロールの `Resource: '*'` | 検証では絞らない | ステートマシンのロールの `fsx:CreateSnapshot` は、このアカウントとリージョンの volume と snapshot の ARN に限られている。守るファイルシステムとボリュームの ARN にさらに絞る。FSx の読み取り 3 つ、CloudWatch Logs の配信、CodeDeploy のフック通知は、リソースの種類がないので `'*'` のまま。守る範囲を決めるパラメーターは現状ない |
| 19 | ONTAP の TLS 検証（`OntapTlsVerify`） | 検証では `false` を選んでもよい（証明書を検証しないと承知している場合） | `true` にして、`--with-ca-bundle` で作った zip を使う。隔離を起動するテストイベントで、制限が適用されることを確かめる |
| 20 | バッチスキャンの送信元（`ScanResultTopicArns`） | 空 | スキャナーが使う SNS トピックの完全な ARN だけを並べる。空のままなら、バッチスキャンの結果は届かない |
