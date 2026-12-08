# デプロイ後の通知経路の確認

🌐 [English](../en/alert-path-verification.md) | **日本語**

この手順は、テスト環境にスタックをデプロイし、アラートが受信側に配信されることを確かめます。対象は、`event-driven.yaml` のアラートトピックの鍵とポリシー、隔離ワークフローのデータの流れとエラー処理、`QuarantineExecutionsFailedAlarm` アラーム、`hub-aggregation.yaml` のハブのアラートトピックです。[デプロイガイド](deployment-guide.md)の「セキュリティアラートトピックの暗号化」にある結果は、単独のリソースで試したものです。この手順では、同じ確認をデプロイしたテンプレートに対して行います。

## 確認する内容

| # | 確認すること | 場所 |
|---|--------------|------|
| 1 | 既存のトピックを AWS マネージドキー `aws/sns` からカスタマーマネージドキーに変える更新で、トピックが置換されずに済むか | 手順 2 |
| 2 | Step Functions のロールが、暗号化したトピックに発行できるか | 手順 5 の C3 |
| 3 | デプロイしたスタックで、アラームと EventBridge ルールがトピックに配信されるか | 手順 5 の C1、C2 |
| 4 | `ExecutionsFailed` アラームが、期間 300 秒で鳴るか | 手順 5 の C4 |
| 5 | ハブのルールがハブのトピックに配信されるか。ハブのバスポリシーが意図どおりか | 手順 6 |
| 6 | 承認待ちのアラームの状態の変化が、API 送信先を通って Webhook に届くか | 手順 5 の C6 |

この手順では、次の 4 つは確認できません。

- `WaitForApproval` 以降の承認フロー。ONTAP が必要なので、FSx for ONTAP を含むデプロイ（クイックスタートのパターン B）が要ります。
- `NotificationFailed` の終了状態。SNS の障害を注入する必要があります。
- `siem-integration.yaml` の `ComplianceCollectorRole` の KMS 権限。そのスタックのデプロイが必要です。
- スポークのアカウントからハブのバスへ転送されたイベント。2 つ目のアカウントが必要です。

## 前提条件

- テスト用の AWS アカウントと、AWS CLI 用の IAM Identity Center のセッション（`aws sso login`）。
- Lambda パッケージ用の S3 バケット。デプロイスクリプトは、バケット名を `LAMBDA_ARTIFACT_BUCKET` から読みます。
- パイプラインのみのスタックのデプロイ時間と費用は、[クイックスタートのパターン A](../quickstart-deployment.md)にあります。手順 1 と手順 3 でこれらのリソースが作られるので、先に費用を判断してください。

## 手順 0: 準備

```
aws sso login
export AWS_REGION=ap-northeast-1
export LAMBDA_ARTIFACT_BUCKET=<自分のバケット名>
git worktree add --detach ../fsxn-cyber-old 7654c64
git worktree add --detach ../fsxn-cyber-new origin/main
```

コミット `7654c64` は、アラートトピックの鍵を変える前の状態です。`fsxn-cyber-new` は現在のテンプレートです。worktree を分けるので、メインのチェックアウトには触れません。

## 手順 1: 旧版のデプロイ

`fsxn-cyber-old` で実行します。クイックスタートの、FSx for ONTAP を含まないパイプラインのみのデプロイです。

```
./scripts/package-lambdas.sh --upload --bucket "$LAMBDA_ARTIFACT_BUCKET"
./scripts/deploy.sh dev network
./scripts/deploy.sh dev events
./scripts/deploy.sh dev observability
```

`./scripts/deploy.sh dev package` は、パッケージを `lambda-packages/` に作り、バケットへのアップロードはしません。`events` のスタックは Lambda のコードをバケットから読むので、`package-lambdas.sh --upload` でアップロードします。バケットは、暗号化を有効にし、パブリックアクセスをブロックしておきます。

これで、手順 3 の更新は、`aws/sns` で暗号化したトピックを持つスタックから始まります。

## 手順 2: 変更セットで更新を事前に確認

`fsxn-cyber-new` で実行します。何も変更しません。

```
aws cloudformation create-change-set --stack-name fsxn-cyber-resilience-events-dev --change-set-name main-check --template-body file://templates/event-driven.yaml --capabilities CAPABILITY_NAMED_IAM --parameters ParameterKey=ProjectName,UsePreviousValue=true ParameterKey=Environment,UsePreviousValue=true ParameterKey=NotificationEmail,UsePreviousValue=true ParameterKey=LambdaArtifactBucket,UsePreviousValue=true ParameterKey=LambdaArtifactPrefix,UsePreviousValue=true ParameterKey=EventTransformerS3Key,UsePreviousValue=true ParameterKey=QuarantineActionS3Key,UsePreviousValue=true ParameterKey=LogGroupKmsKeyArn,UsePreviousValue=true ParameterKey=LambdaEnvKmsKeyArn,UsePreviousValue=true ParameterKey=FsxAdminSecretArn,ParameterValue=<fsxadmin secret ARN>
aws cloudformation wait change-set-create-complete --stack-name fsxn-cyber-resilience-events-dev --change-set-name main-check
aws cloudformation describe-change-set --stack-name fsxn-cyber-resilience-events-dev --change-set-name main-check --query 'Changes[].ResourceChange.[LogicalResourceId,Action,Replacement]' --output table
```

`FsxAdminSecretArn` は、Event-Driven スタックの必須パラメーターである。このパラメーターができる前に作ったスタックには前の値がないので、コマンドのとおり、守るファイルシステムの既存の fsxadmin のシークレットの ARN を渡す。次の更新からは `UsePreviousValue=true` を使う。

| `SecurityAlertTopic` の行 | 判断 |
|---------------------------|------|
| `Modify` と `False` | 手順 3 へ進む |
| `True` または `Conditional` | 中止する。置換されたトピックは ARN が変わり、購読が失われる |

期待する結果は `Modify` と `False` です。同じ表に、`AlertTopicKey`、`AlertTopicKeyAlias`、`SecurityAlertTopicPolicy`、`QuarantineExecutionsFailedAlarm` が `Add` で出ます。`QuarantineStateMachine` と `StepFunctionsExecutionRole` は `Modify` と `False` です。1 回の実行での結果は、「測定結果」にあります。

## 手順 3: 更新の適用

```
aws cloudformation execute-change-set --stack-name fsxn-cyber-resilience-events-dev --change-set-name main-check
aws cloudformation wait stack-update-complete --stack-name fsxn-cyber-resilience-events-dev
./scripts/deploy.sh dev observability
```

更新が失敗した場合、CloudFormation が自動で `UPDATE_ROLLBACK_COMPLETE` まで戻します。

## 手順 4: 受信用のキューの購読

SQS キューを使うと、通知が届いたかを機械的に確かめられます。メールの購読には、確認のクリックが要ります。

```
aws cloudformation describe-stacks --stack-name fsxn-cyber-resilience-events-dev --query "Stacks[0].Outputs[?OutputKey=='SecurityAlertTopicArn'].OutputValue" --output text
aws sqs create-queue --queue-name deploycheck-q
aws sqs get-queue-attributes --queue-url <キューの URL> --attribute-names QueueArn
```

キューのポリシーで、トピックからの `sqs:SendMessage` を許可します。条件の `aws:SourceArn` には、トピックの ARN を指定します。そのあと、キューを購読します。

```
aws sns subscribe --topic-arn <トピック ARN> --protocol sqs --notification-endpoint <キュー ARN>
```

## 手順 5: 確認の実行

結果は、`aws sqs receive-message --queue-url <キューの URL> --wait-time-seconds 20 --max-number-of-messages 10` で読みます。

| # | 操作 | 期待する結果 |
|---|------|--------------|
| C1 | `aws cloudwatch set-alarm-state --alarm-name fsxn-cyber-resilience-dlq-messages-dev --state-value ALARM --state-reason deploy-check` | キューに `ALARM` の通知が入り、アラームの履歴に `Successfully executed action` が出る |
| C2 | `aws events put-events --entries '[{"Source":"fsxn.cyber-resilience.probe","DetailType":"DeployCheck","Detail":"{}","EventBusName":"<出力 SecurityEventBusName>"}]'` | キューにイベントの本文が入る |
| C3 | `aws stepfunctions start-execution --state-machine-arn <出力 QuarantineStateMachineArn> --input '{"detail":{"timestamp":"2026-01-01T00:00:00Z","volumeId":"fsvol-0123456789abcdef0","svmId":"svm-0123456789abcdef0","severity":"HIGH"}}'` | 実行は `SUCCEEDED` で終わり、キューに `ERROR: Quarantine Workflow Failed` が入る。ボリュームがないのでスナップショットが失敗し、`NotifyFailure` がロール経由で発行する |
| C4 | `aws stepfunctions start-execution --state-machine-arn <出力 QuarantineStateMachineArn> --input '{}'` | 実行は `FAILED` で終わる。数分後に `fsxn-cyber-resilience-quarantine-executions-failed-dev` が `ALARM` になり、キューに通知が入る |
| C5 | 手順 4 と同じ方法で、出力 `AlertFallbackTopicArn` のトピックにもキューを購読させる（`aws:SourceArn` にトピックの ARN を加える）。続けて `aws cloudwatch set-alarm-state --alarm-name fsxn-cyber-resilience-approval-waiting-dev --state-value ALARM --state-reason deploy-check` | キューに `ALARM` の通知が 2 通、トピックごとに 1 通入る。予備のトピックの鍵ポリシーとトピックポリシーを確かめる。Step Functions のロールが予備のトピックに発行できるかは、`SendAlert` の失敗が要るので確かめられない |
| C6 | `ApprovalWebhookEndpoint` に、受けたリクエストを読める試験用の受信側を指定してデプロイしたスタックだけで行う。`aws cloudwatch set-alarm-state --alarm-name fsxn-cyber-resilience-approval-waiting-dev --state-value ALARM --state-reason deploy-check` | 受信側に、キーのヘッダー付きで `CloudWatch Alarm State Change` のイベントが届く。ルール `fsxn-cyber-resilience-approval-webhook-dev` に `Invocations` が出て `FailedInvocations` は出ず、出力 `ApprovalWebhookDlqUrl` のキューは空のまま |

C2 のイベントは、隔離ルールに一致しない送信元と種別にしてあるので、ワークフローは起動しません。`receive-message` は、届いているメッセージを 1 回で全部返すとは限りません。何も見えないときは、2〜3 回読み直してください。ルールが配信したかは、`AWS/Events` の `Invocations` と `FailedInvocations` で確かめられます。

失敗の読み方は次のとおりです。

- C1 だけが失敗した場合は、鍵ポリシーを疑います。
- C2 だけが失敗した場合は、トピックポリシーを疑います。
- C3 だけが失敗した場合は、Step Functions のロールの KMS 権限を疑います。
- C5 で通知が 1 通だけの場合は、届かなかった側のトピックのポリシーを疑います。
- C6 でデッドレターキューにメッセージが入った場合は、その属性 `ERROR_CODE` と `ERROR_MESSAGE` を読みます。401、407、409、429 以外の 4xx は、受信側がリクエストを拒否したことを示します（たとえば、キーの誤り）。

## 手順 6: ハブのスタック

組織 ID を指定して、ハブのスタックをデプロイします。

```
aws cloudformation deploy --template-file templates/hub-aggregation.yaml --stack-name fsxn-cyber-resilience-hub-dev --parameter-overrides OrganizationId=<組織 ID>
aws cloudformation describe-stacks --stack-name fsxn-cyber-resilience-hub-dev --query "Stacks[0].Outputs[?OutputKey=='HubAlertTopicArn'].OutputValue" --output text
aws events describe-event-bus --name fsxn-cyber-resilience-hub-dev --query Policy --output text
```

手順 4 と同じ方法でハブのトピックにキューを購読し（キューのポリシーの `aws:SourceArn` に、ハブのトピックの ARN も加えます）、ハブのバスにイベントを送ります。

```
aws events put-events --entries '[{"Source":"fsxn.cyber-resilience.fpolicy","DetailType":"MalwareDetected","Detail":"{}","EventBusName":"fsxn-cyber-resilience-hub-dev"}]'
```

キューにイベントの本文が入れば、ハブのルールがハブのトピックに配信しています。

バスポリシーも確認します。`describe-event-bus` の出力に、`"Principal":"*"` と、自分の組織 ID を持つ `aws:PrincipalOrgID` への `StringEquals` 条件が出ていることを確かめます。`OrganizationId` は必須で、`o-` の後に小文字の英数字 10〜32 文字が続く形式です。以前のテンプレートは空の値を受け付け、条件の `Value` を落としていました。ap-northeast-1 での 1 回のデプロイでは、EventBridge が `condition.value` の null を拒否し、ポリシーのリソースが作成に失敗しました。

## 手順 7: 後片付け

```
aws cloudformation delete-stack --stack-name fsxn-cyber-resilience-hub-dev
aws cloudformation delete-stack --stack-name fsxn-cyber-resilience-observability-dev
aws cloudformation delete-stack --stack-name fsxn-cyber-resilience-events-dev
aws cloudformation delete-stack --stack-name fsxn-cyber-resilience-network-dev
```

各削除は、`aws cloudformation wait stack-delete-complete --stack-name <名前>` で完了を待ってから、次へ進みます。`deploycheck-q` のキューと購読、Lambda パッケージのバケット（中身を空にしてから削除）、2 つの worktree（`git worktree remove`）も削除します。

`AlertTopicKey` と `HubAlertTopicKey` は、スタックと一緒に削除されます。削除までに 30 日の待機期間があり、その間は削除待ちの状態で残ります。この状態のキーの料金は確認していません。

## 失敗したときの対応

- スタックの更新が失敗した場合は、自動で戻ります（手順 3）。再実行の前に、`aws cloudformation describe-stack-events` で原因を調べてください。
- 確認（手順 5）が失敗した場合は、スタックを戻す必要はありません。上の読み方で原因を調べ、確認が通るまで、テンプレートを本番環境に移さないでください。

## 測定結果

2026-11-13（日本時間）に、1 アカウントの `ap-northeast-1` で、この手順を 1 回実行しました。旧版はコミット `7654c64`、新版はコミット `a83a24e` です。

| 確認 | 結果 |
|------|------|
| 手順 1 の旧版のトピックの鍵 | `alias/aws/sns` |
| 手順 2 の `SecurityAlertTopic` | `Modify` と `False`。トピックは置換されず、更新後の鍵は `AlertTopicKey` になった |
| C1 | `ALARM` の通知がキューに届き、履歴に `Successfully executed action` が出た |
| C2 | イベントの本文がキューに届いた。ルールの `Invocations` は 1、`FailedInvocations` は 0 |
| C3 | 実行は `SUCCEEDED`。`CreateForensicSnapshot` から `NotifyFailure` に進み、`ERROR: Quarantine Workflow Failed` がキューに届いた |
| C4 | 実行は `FAILED`（`States.Runtime`）。アラームのアクションは、実行開始の約 49 秒後。通知がキューに届いた |
| 手順 6 のバスポリシー | `"Principal":"*"` と、組織 ID への `aws:PrincipalOrgID` の `StringEquals` 条件 |
| 手順 6 のハブのトピック | イベントの本文がキューに届いた |

C4 の時間は 1 回の観測で、指標の到着時刻に左右されます。再現は確認していません。

C6 は、2026-11-13（日本時間）に、1 アカウントの `ap-northeast-1` で 1 回実行しました。コミット `6e6d430` を、`ApprovalWebhookEndpoint` を指定して別にデプロイしています。受信側は、キーのヘッダーを確かめる Lambda の関数 URL です。キーなしでは 403、キーありでは 200 を返しました。

| 確認 | 結果 |
|------|------|
| C6、受信側が 200 を返す | `ALARM` のイベントが、状態の変化から約 0.3 秒で届いた。約 50 秒後にアラームが `OK` に戻り、そのイベントも変化から約 0.3 秒で届いた。ルールの `Invocations` は 2、`FailedInvocations` は出なかった。デッドレターキューは空のまま |
| C6、受信側が 400 を返す | 各イベント（`ALARM`、続けて `OK`）の試行は 1 回で、リトライはなかった。両方が `ERROR_CODE` `INVALID_PARAMETER` 付きでデッドレターキューに入った。ルールの `FailedInvocations` は 2、`InvocationsSentToDlq` は 2 |
| デッドレターキューのアラーム | 最初のイベントがキューに入ってから約 140 秒で `ALARM`。履歴には両方のトピックについて `Successfully executed action` が出て、予備のトピックに購読させたキューに通知が届いた |

デッドレターキューは SQS マネージドの暗号化を使い（`SqsManagedSseEnabled` の読み戻しは `true`）、EventBridge はそこに送信できました。

## 未測定の項目

- 「確認する内容」に挙げた 4 つ（承認フロー、`NotificationFailed`、`ComplianceCollectorRole`、スポークからの転送）。
- C5。予備のトピックは、「測定結果」の実行の後に追加しました。
- デプロイしたスタックで、受信側が 5xx を返す場合の C6。5xx のリトライは、単独のリソースでだけ測りました（[デプロイガイド](deployment-guide.md#承認待ちの-webhook)）。
- 削除待ちのキーの料金。
