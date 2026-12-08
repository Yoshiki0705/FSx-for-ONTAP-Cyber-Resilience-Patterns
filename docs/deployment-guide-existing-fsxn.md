# Deployment Guide: Existing FSx for ONTAP Environment

## 概要 / Overview

既存の Amazon FSx for NetApp ONTAP ファイルシステムに対してサイバーレジリエンスパターンを適用するガイド。
新規 FSx for ONTAP を作成せず、既存リソースを指定して Event-Driven Response パイプラインを
追加デプロイし、ONTAP セキュリティ設定（ARP、FPolicy）は CLI / REST の手順で入れる。

This guide deploys the event-driven response pipeline onto an existing FSx for ONTAP file
system without creating new storage resources; ARP and FPolicy are set with the ONTAP CLI /
REST steps.

## Prerequisites

- 既存の FSx for ONTAP ファイルシステムが稼働中
- fsxadmin パスワードが判明していること
- AWS CLI v2 + 適切な IAM 権限
- Python 3.12+ (`make test` 用)
- 対象 FSx for ONTAP が配置されている VPC のサブネット ID とセキュリティグループ ID

### Lambda Packaging Prerequisites

Event-Driven Stack のデプロイには Lambda コードパッケージの S3 アップロードが必要:

1. **S3 バケット作成** (初回のみ):
   - Server-Side Encryption (SSE-S3 or SSE-KMS) 有効化
   - Versioning 有効化推奨
   - Bucket Policy: Lambda execution role のみ `s3:GetObject` 許可

2. **環境変数設定**:
   ```bash
   export LAMBDA_ARTIFACT_BUCKET=<your-artifact-bucket-name>
   ```

3. **パッケージング実行**:
   ```bash
   ./scripts/package-lambdas.sh --upload --bucket $LAMBDA_ARTIFACT_BUCKET --with-ca-bundle --region $AWS_REGION
   ```
   `--with-ca-bundle` は、`AWS_REGION` の Amazon FSx の CA バンドルを AWS の文書が示す URL から取り、隔離の Lambda の zip に入れる（このときだけネットワークが要る）。Event-Driven スタックのパラメーター `OntapTlsVerify` が `true`（既定）のとき、Lambda はこのバンドルで ONTAP の管理エンドポイントの TLS 証明書を検証する。バンドルなしで作った zip は、`true` のとき ONTAP との接続に失敗し、隔離は失敗して通知する。バンドルを入れない場合は、検証しないと承知して `OntapTlsVerify=false` を設定する（`make deploy-existing` はこのパラメーターを渡さないので、`false` にするときは Makefile の `--parameter-overrides` に足す）。ネットワークを使わずに自分で取ったバンドルを入れるには `--ca-bundle-file <ファイル>` を使う。詳細は[クイックスタートの Step 3](quickstart-deployment.md)。

### Stack Deployment Order

全スタックのデプロイ順序と依存関係:

```
1. package-lambdas.sh  (Lambda zip → S3)
2. network.yaml        (VPC, Subnets, SGs, VPC Endpoints, Flow Logs)
3. storage.yaml        (FSx for ONTAP, KMS, SVMs, volumes)
4. event-driven.yaml   (SQS, EventBridge, Step Functions, Lambda)
5. scanning.yaml       (EC2 scanners: TrendAI Vscan / Deep Instinct)
6. observability.yaml  (CloudWatch Dashboard, Alarms)
```

自動デプロイ:
```bash
./scripts/deploy.sh dev all
```

## Step 1: 情報収集

既存環境から以下の情報を取得:

```bash
# File System ID
aws fsx describe-file-systems --query 'FileSystems[*].[FileSystemId,DNSName]' --output table

# SVM ID
aws fsx describe-storage-virtual-machines \
  --filters Name=file-system-id,Values=<your-file-system-id> \
  --query 'StorageVirtualMachines[*].[StorageVirtualMachineId,Name]' --output table

# Volume ID
aws fsx describe-volumes \
  --filters Name=file-system-id,Values=<your-file-system-id> \
  --query 'Volumes[*].[VolumeId,Name,OntapConfiguration.JunctionPath]' --output table

# Management Endpoint
aws fsx describe-file-systems --file-system-ids <your-file-system-id> \
  --query 'FileSystems[0].OntapConfiguration.Endpoints.Management.DNSName' --output text

# KMS key of the file system, then its type (AWS = AWS managed key, CUSTOMER = customer managed key)
aws fsx describe-file-systems --file-system-ids <your-file-system-id> \
  --query 'FileSystems[0].KmsKeyId' --output text
aws kms describe-key --key-id <key-arn> --query 'KeyMetadata.KeyManager' --output text
```

KMS キーの種別が `AWS`（AWS マネージドキー）の場合、そのファイルシステムのバックアップは AWS Backup の論理エアギャップボールトへコピーされない [E-009]。バックアップジョブは失敗せず「Completed with issues」で完了し、標準ボールトにだけ残る（documented、[lag-vault-primary-backup.html](https://docs.aws.amazon.com/aws-backup/latest/devguide/lag-vault-primary-backup.html) の "Completed with issues - Unsupported encryption key"、2026-10-08 確認）。ジョブの状態が成功でも、ボールトへのコピーの有無は別に確かめる。詳細は[ボールト文書](data-protection/aws-backup-logically-air-gapped-vault.md)。

## Step 2: パラメータファイル作成

`parameters/existing-fsxn.json` をコピーして環境に合わせて編集:

```bash
cp parameters/existing-fsxn.json parameters/my-environment.json
```

以下を実際の値に置換:

| Parameter | Example Value |
|-----------|--------------|
| `ExistingFileSystemId` | `fs-0abc1234def567890` |
| `ExistingManagementEndpoint` | `management.fs-0abc....fsx.ap-northeast-1.amazonaws.com` |
| `ExistingSvmId` | `svm-0abc1234def567890` |
| `ExistingVolumeId` | `fsvol-0abc1234def567890` |

`FsxAdminPassword` の行は、ファイルの値 `not-used-for-existing-fsx` のまま使い、実際のパスワードに置き換えない。`templates/storage.yaml` はこのパラメーターに既定値を持たず、8〜50 文字の値を必須にしている。一方、値を使うのは新規のファイルシステムを作るリソース（`CreateNewFileSystem` の条件）だけで、`UseExistingFileSystem=true` ではそのリソースが作られない（テンプレートの記述から確認。実機では未確認）。`make deploy-storage-existing` も同じ値を渡し、`USE_EXISTING_FSX=true` 以外では動かない。実際のパスワードはパラメーターファイルにも Git にも書かず、Step 3 の Secrets Manager にだけ置く（[`parameters/README.md`](../parameters/README.md) の注意事項と同じ扱い）。

## Step 3: fsxadmin 認証情報を Secrets Manager に格納

隔離の Lambda が読むシークレットは、Step 5 でパラメーター `FsxAdminSecretArn` に渡す完全な ARN の 1 つだけで、`templates/event-driven.yaml` の IAM ポリシーと環境変数に同じ値が入る。名前は自由で、このスタックはシークレットを作らない。`create-secret` が返す ARN（末尾に 6 文字のサフィックスが付く）を使い、ワイルドカードは使わない。`make deploy-existing` には、この ARN を環境変数 `FSX_ADMIN_SECRET_ARN` で渡す。未設定のとき、またはテンプレートの `AllowedPattern` に合わない値のとき（ワイルドカード、末尾の 6 文字がない ARN）は、AWS を呼ぶ前に止まる。

複数のファイルシステムが同じアカウントにあるときは、どのファイルシステム用のシークレットかを、シークレットのタグか説明に書く。どのファイルシステムでも管理ユーザーは `fsxadmin` で、名前だけでは取り違える。

```bash
aws secretsmanager create-secret \
  --name "${PROJECT_NAME:-fsxn-cyber-resilience}-fsxadmin" \
  --secret-string '{"username":"fsxadmin","password":"<your-password>"}' \
  --tags Key=FileSystemId,Value=<file-system-id> \
  --region ap-northeast-1
```

## Step 4: Network Stack のデプロイ
既存 VPC を使う場合は Option A、新規 VPC を作る場合は Option B を実行する。Option A は Network Stack と Event-Driven Stack の両方を作る。Option B は Network Stack だけを作るので、Event-Driven Stack は Step 5 で作る。

### Option A: 既存 VPC と既存リソースを使う
FSx for ONTAP と同じ VPC に Lambda を置きたいときに選ぶ。`.env` を [`env.example`](../env.example) から作り、既存リソースの ID のほかに、AZ 名（`AVAILABILITY_ZONE_1`、`AVAILABILITY_ZONE_2`）、Lambda のバケット（`LAMBDA_ARTIFACT_BUCKET`）、Step 3 で作ったシークレットの ARN（`FSX_ADMIN_SECRET_ARN`）を書く。Lambda のパッケージは、Prerequisites の手順でバケットに上げておく。

```bash
# .env に既存リソース情報を記入後:
source .env
make deploy-existing
```

`make deploy-existing` は、最初に `check-deploy-existing-inputs` が足りない値を変数名つきで報告し、AWS を呼ぶ前に止まる。値がそろっていれば、1 つ目に Network Stack（既存 VPC/Subnet/SG の ID をそのまま Export。新規のネットワークリソースは作らない）、2 つ目に Event-Driven Stack を作る。Event-Driven Stack の必須パラメーター（`LambdaArtifactBucket`、`EventTransformerS3Key`、`QuarantineActionS3Key`、`FsxAdminSecretArn`）は、`LAMBDA_ARTIFACT_BUCKET`、`lambda-packages/manifest.json` の zip 名（`EVENT_TRANSFORMER_S3_KEY`、`QUARANTINE_ACTION_S3_KEY` で上書きできる）、Step 3 で作ったシークレットの ARN（`FSX_ADMIN_SECRET_ARN`）から渡される。管理エンドポイントを固定するときは、任意の `FSX_MANAGEMENT_ENDPOINT` も設定する。変数の一覧は[クイックスタートの構成 C](quickstart-deployment.md#構成-c-既存環境に追加)にある。

Event-Driven Stack を作ると、SQS、EventBridge、Step Functions、Lambda が新しくできる。既存 VPC 内の Lambda が、既存 FSx for ONTAP の ONTAP REST API へ到達できる状態になる。Option A の読者は、Step 5 を飛ばして Step 6 へ進む。

`make deploy-existing` creates the network stack and the event-driven stack, and stops before any AWS call if a value is missing. Readers of Option A skip Step 5.

### Option B: 新規 VPC を作る
既存の VPC から完全に分離した環境が要るときに選ぶ。

既存 VPC を持たない場合や、完全に分離された環境が必要な場合:

```bash
make deploy ENV=dev
```

## Step 5: Event-Driven Response Stack デプロイ

この手順は Option B の読者だけが実行する。Option A では、Step 4 の `make deploy-existing` が Event-Driven Stack まで作っている（`${PROJECT_NAME}-events-${ENVIRONMENT}` のスタックがあることを確かめて、Step 6 へ進む）。

```bash
export PROJECT_NAME=fsxn-cyber-resilience   # Network Stack と同じ値
export ENVIRONMENT=dev                      # Network Stack と同じ値
aws cloudformation deploy \
  --template-file templates/event-driven.yaml \
  --stack-name "${PROJECT_NAME}-events-${ENVIRONMENT}" \
  --parameter-overrides \
    ProjectName="${PROJECT_NAME}" \
    Environment="${ENVIRONMENT}" \
    NotificationEmail=<alert-email> \
    LambdaArtifactBucket="$LAMBDA_ARTIFACT_BUCKET" \
    LambdaArtifactPrefix="${LAMBDA_ARTIFACT_PREFIX:-lambda-packages}" \
    EventTransformerS3Key=<lambda-packages/manifest.json の event-transformer の値> \
    QuarantineActionS3Key=<lambda-packages/manifest.json の quarantine-action の値> \
    FsxAdminSecretArn=<守るファイルシステムの fsxadmin のシークレットの完全な ARN> \
  --capabilities CAPABILITY_NAMED_IAM \
  --region "$AWS_REGION"
```

`./scripts/deploy.sh dev events` は、マニフェストの 2 つのキーと、環境変数 `FSX_ADMIN_SECRET_ARN` の値（`FsxAdminSecretArn`）を同じスタック名で渡す（`NotificationEmail` は渡さない）。`FsxAdminSecretArn` は、既存のシークレットの ARN で、このスタックはシークレットを作らない。どのファイルシステムにも `fsxadmin` があるので、シークレットのタグ `FileSystemId` が守るファイルシステムを指すことを確かめてから渡す。このスタックのほかのパラメーター（`FallbackNotificationEmail`、承認待ちアラームのしきい値など）は、[クイックスタートの「決めるパラメーター」](quickstart-deployment.md#決めるパラメーター)にある。

> **未確認の点**: 隔離の Lambda は、FSx のボリュームと SVM の ID を ONTAP の UUID に変え、ファイルシステムの管理エンドポイントを FSx API から読む。管理エンドポイントを固定するときは、パラメーター `FsxManagementEndpoint` に渡す（UUID を読む呼び出しは残る）。Lambda は VPC の中にあるので、FSx API への経路（NAT ゲートウェイか、FSx のインターフェイス VPC エンドポイント）が要る。既存 VPC の場合は、その VPC に経路があることを確かめる。この動作は、FSx API、Secrets Manager、ONTAP REST の模擬に対する単体テストで確かめた。実機では通していないので、隔離の動作確認を本番に頼る前に、実機で 1 回、隔離から承認までを通す。

### スタック名の規則と、名前の重なりの避け方

スタック名は `<ProjectName>-<network|storage|events>-<Environment>` の 1 つの規則にそろえる。`make deploy-existing`、`make deploy-storage-existing`、`scripts/deploy.sh` はこの規則で名前を付けるので、この手順も同じ名前（既定の値では `fsxn-cyber-resilience-events-dev`）を使う。Step 6、Step 7、クリーンアップも同じ規則に従う。

`templates/event-driven.yaml` のキュー名、トピック名、IAM ロール名、Lambda 名と、各テンプレートの Export 名は `${ProjectName}-...-${Environment}` で固定されている。同じアカウントとリージョンで、同じ `ProjectName` と `Environment` の Event-Driven Stack を別名で 2 つ作ると、リソース名が重なって `AlreadyExists` になる見込みである（テンプレートの記述から確認。実機では未確認）。

- 同じセットを更新するときは、同じスタック名を使う。`make deploy-existing` で作ったスタックを、Option B の手順で別名のスタックとして作り直さない
- 2 つ目のセットを同じアカウントとリージョンに置くときは、`Environment`（`dev`、`staging`、`production` のどれか）か `ProjectName` を変える。`ProjectName` を変えても、fsxadmin のシークレットは変えなくてよい（`FsxAdminSecretArn` の ARN で指す）
- `scripts/deploy.sh` は `ProjectName` を `fsxn-cyber-resilience` に固定している。`ProjectName` を変えるときは `make` か `aws cloudformation deploy` を使う

Stack names follow `<ProjectName>-<network|storage|events>-<Environment>`. Queue, topic, role and function names and export names inside the templates carry the same two values, so a second stack of the same kind with the same two values collides whatever its stack name is. To keep a second copy in one account and Region, change `Environment` or `ProjectName`; `scripts/deploy.sh` fixes `ProjectName`, so use `make` or `aws cloudformation deploy` for that.

## Step 6: Storage Stack のデプロイと ONTAP セキュリティ設定

Storage Stack をデプロイしてから、ARP と FPolicy を ONTAP CLI / REST で設定する。

### Storage Stack のデプロイ

```bash
aws cloudformation deploy \
  --template-file templates/storage.yaml \
  --stack-name "${PROJECT_NAME}-storage-${ENVIRONMENT}" \
  --parameter-overrides file://parameters/my-environment.json \
  --capabilities CAPABILITY_NAMED_IAM \
  --region "$AWS_REGION"
```

スタック名は、パラメーターファイルの `ProjectName` と `Environment` の値で、Step 5 と同じ規則に従う。`make deploy-storage-existing` は同じ名前のスタックを作るので、どちらか一方だけを使う。

`UseExistingFileSystem=true` により新規 FSx for ONTAP は作成されない。スタックは既存の
ファイルシステム ID、管理エンドポイント、ボリューム ID を出力（`FileSystemId`、
`ManagementEndpoint`、`ExistingVolumeIdOutput`）として後続のスタックに渡す。

### ARP と FPolicy の設定手順

ONTAP CLI（SSH 経由）での例を示す。REST の手順は下の各設定ガイドにある。

```bash
# SSH to management endpoint
ssh fsxadmin@<management-endpoint>

# Enable ARP (learning mode)
security anti-ransomware volume enable -vserver <svm-name> -volume <volume-name> -state dry-run

# Verify
security anti-ransomware volume show
```

ARP の世代ごとの手順は [ARP 設定ガイド](ontap-native/arp-configuration.md)、FPolicy の詳細設定は [FPolicy 設定ガイド](ontap-native/fpolicy-configuration.md) を参照。

### 監査ログの保存先

`ExistingSvmId` を指定すると SVM が新規作成されないので、監査ログの保存先ボリューム（`vol_audit_prod`）も作られない。
ONTAP の監査を使う場合は、監査する既存 SVM の名前空間に保存先のボリュームを作ってから
`vserver audit create` / `enable` を実行する。保存先の規則と手順は
[持ち出し対応の runbook](runbooks/data-exfiltration-response.md#svm-prod-の監査の有効化手順--enabling-auditing-on-svm-prod)
にある（`-vserver` と `-destination` を自分の SVM とパスに置き換える）。

When `ExistingSvmId` is set, no SVM is created, so the audit log destination volume
(`vol_audit_prod`) is not created either. To use ONTAP auditing, create a destination volume in the namespace of the existing SVM
you audit, then run `vserver audit create` / `enable`. The destination rule and the steps are in
the data exfiltration runbook linked above; replace `-vserver` and `-destination` with your SVM
and path.

## Step 7: 動作確認

### EventBridge イベント確認

```bash
# SQS にテストメッセージを送信
aws sqs send-message \
  --queue-url $(aws cloudformation describe-stacks \
    --stack-name "${PROJECT_NAME}-events-${ENVIRONMENT}" \
    --query 'Stacks[0].Outputs[?OutputKey==`SecurityEventQueueUrl`].OutputValue' \
    --output text) \
  --message-body '{
    "source": "fpolicy",
    "event_type": "file_write",
    "file_system_id": "<your-fs-id>",
    "svm_id": "<your-svm-id>",
    "volume_id": "<your-volume-id>",
    "file_path": "/production/test-event.txt",
    "client_ip": "10.0.x.x",
    "user_name": "testuser",
    "timestamp": "2026-06-25T10:00:00Z"
  }'
```

### CloudWatch Logs 確認

```bash
# Event Transformer Lambda ログ
aws logs tail "/aws/lambda/${PROJECT_NAME}-event-transformer-${ENVIRONMENT}" --follow

# Step Functions 実行確認（マルウェア検知テスト）
aws sqs send-message \
  --queue-url <queue-url> \
  --message-body '{
    "source": "scanner",
    "scanner_name": "trendai",
    "verdict": "MALICIOUS",
    "file_path": "/production/eicar-test.exe",
    "volume_id": "<your-volume-id>",
    "svm_id": "<your-svm-id>",
    "file_system_id": "<your-fs-id>",
    "timestamp": "2026-06-25T10:30:00Z"
  }'
```

## Step 8: ARP 学習確認（旧世代 ARP のみ、30 日後）

この手順が要るのは旧世代 ARP（NAS FlexVol で 9.10.1〜9.15.1、FlexGroup で 9.17.1 まで）に限る。
旧世代では ARP 有効化から 30 日経過後にアクティブモードへ移行:

```bash
ssh fsxadmin@<management-endpoint>

# Check learning status
security anti-ransomware volume show -vserver <svm-name> -fields state

# If ready, switch to active
security anti-ransomware volume enable -vserver <svm-name> -volume <volume-name> -state active
```

ARP/AI（FlexVol は 9.16.1 以降、FlexGroup は 9.18.1 以降）は学習期間がなく、有効化直後から
能動的に保護する。この世代では `dry_run` を要求しても、エラーも警告も出さずに `enabled` になるため、この手順は
不要になる。世代の判別と実測の根拠は [ARP 設定ガイド](ontap-native/arp-configuration.md) を参照。

## クリーンアップ / Cleanup

```bash
# Event-Driven Stack 削除
aws cloudformation delete-stack --stack-name "${PROJECT_NAME}-events-${ENVIRONMENT}"

# Storage Stack 削除（既存の FSx for ONTAP には影響しない（Condition により新規リソースを作らない））
aws cloudformation delete-stack --stack-name "${PROJECT_NAME}-storage-${ENVIRONMENT}"

# Secrets Manager シークレット削除（検証環境専用。復旧期間なしで即時に削除する）
aws secretsmanager delete-secret --secret-id "${PROJECT_NAME}-fsxadmin" --force-delete-without-recovery
```

> **Note**: 即時削除は検証環境の後始末の手順である。同じ `ProjectName` のシークレットを本番で使っているときに実行すると、復元できない。本番では `--recovery-window-in-days`（7〜30）を指定する。シークレット名に `Environment` が入らないので、環境ごとに名前を分けるときは `ProjectName` を変える。

> **Note**: ARP は Step 6 の CLI / REST で設定したもので、Stack を削除しても FSx for ONTAP 上に残る。
> 手動で無効化する場合: `security anti-ransomware volume disable -vserver <svm> -volume <vol>`

## トラブルシューティング / Troubleshooting

| Issue | Cause | Resolution |
|-------|-------|------------|
| Lambda が ONTAP API に接続できない | Lambda SG → FSx SG の HTTPS(443) が開いていない | Security Group ルール確認 |
| ARP enable 失敗 | ボリュームが FlexGroup または特殊タイプ | ARP の対象は FlexVol と FlexGroup。世代ごとの版は [ARP 設定ガイド](ontap-native/arp-configuration.md) を参照 |
| FPolicy engine 作成失敗 | scanner サーバーが到達不能 | ネットワーク疎通確認 (telnet <ip> 1344) |
| Secrets Manager アクセスエラー | VPC Endpoint がない | Secrets Manager Interface Endpoint を確認 |
