# Parameters Directory

## 使い方 / Usage

CloudFormation テンプレートのパラメータ値を環境別に管理するディレクトリ。

## ファイル一覧

| File | Purpose | 変更必要箇所 |
|------|---------|------------|
| `dev.json` | 新規 VPC + 検証環境 (東京リージョン) | AZ をリージョンに合わせて変更 |
| `staging.json` | ステージング (NAT Gateway 有効) | AZ + VpcCidr |
| `existing-fsxn.json` | 既存 FSx for ONTAP 環境 (プレースホルダー)。`storage.yaml` 用 | ファイルシステム ID、管理エンドポイント、SVM ID、ボリューム ID の 4 つを実環境に合わせて変更。`FsxAdminPassword` は値 `not-used-for-existing-fsx` のまま使い、実際のパスワードに置き換えない（下の注意事項） |

`scripts/deploy.sh` が `parameters/<ENV>.json` を読むのは Network スタックだけである。Event-Driven と Storage のスタックには読まない。`deploy.sh` が受け付ける `ENV` は `dev`、`staging`、`production` の 3 つで、`parameters/dev.json` と `parameters/staging.json` はこのうち 2 つに対応する。

## リージョン別 AZ の指定

```bash
# 利用可能な AZ を確認
aws ec2 describe-availability-zones \
  --region <your-region> \
  --query 'AvailabilityZones[?State==`available`].ZoneName' \
  --output text
```

| Region | AvailabilityZone1 | AvailabilityZone2 |
|--------|-------------------|-------------------|
| ap-northeast-1 (東京) | `ap-northeast-1a` | `ap-northeast-1c` |
| us-east-1 (バージニア) | `us-east-1a` | `us-east-1b` |
| us-west-2 (オレゴン) | `us-west-2a` | `us-west-2b` |
| eu-west-1 (アイルランド) | `eu-west-1a` | `eu-west-1b` |
| ap-southeast-1 (シンガポール) | `ap-southeast-1a` | `ap-southeast-1b` |

## カスタムパラメータファイルの作成

```bash
# dev.json をベースにコピー
cp parameters/dev.json parameters/my-env.json

# 編集 (AZ, CIDR 等)
vi parameters/my-env.json

# デプロイ時に指定
aws cloudformation deploy --parameter-overrides file://parameters/my-env.json ...
```

`deploy.sh` は `dev`、`staging`、`production` 以外の `ENV` を拒否するので、`my-env` のような名前のファイルを `deploy.sh` に読ませることはできない。独自の名前のファイルは、上のように `aws cloudformation deploy` に直接渡す。

## 注意事項

- `existing-fsxn.json` のプレースホルダー値 (`fs-0123...`) はサンプル。実際の ID に置き換えること
- `FsxAdminPassword` には実際のパスワードを書かない。`templates/storage.yaml` はこのパラメーターに 8〜50 文字の値を必須にしているが、`UseExistingFileSystem=true` ではその値を使うリソースが作られない。`existing-fsxn.json` の値 `not-used-for-existing-fsx` のまま使う（`make deploy-storage-existing` も同じ値を渡す）。値は `NoEcho` なので、コンソールや `describe-stacks` に出ない。実際の fsxadmin のパスワードは Secrets Manager にだけ置く（[既存環境ガイドの Step 3](../docs/deployment-guide-existing-fsxn.md)。シークレットの名前は自由で、Event-Driven Stack には完全な ARN を渡す）。新しいファイルシステムを作るときは、このパラメーターが実際のパスワードになるので、ファイルに書かず、コンソールの入力欄（`NoEcho`）か、`read -rs FSX_ADMIN_PASSWORD` で読んだシェル変数を `--parameter-overrides FsxAdminPassword="$FSX_ADMIN_PASSWORD"` で渡す。コマンドライン引数は同じホストのプロセス一覧に出るので、共有ホストでは後者を使わない
- `ProjectName` を変えると、シークレット名と Network スタックの Export 名も変わる。変えるときは、3 つのスタックとシークレットで同じ値を使う
- スタック名は `<ProjectName>-<network|storage|events>-<Environment>` の規則にそろえる。同じアカウントとリージョンで同じ `ProjectName` と `Environment` のスタックを別名で重ねると、リソース名と Export 名が重なる（[既存環境ガイドの Step 5](../docs/deployment-guide-existing-fsxn.md#step-5-event-driven-response-stack-デプロイ)）
- `.env` ファイルは `.gitignore` 対象。パラメータファイルはリポジトリに含めてよい（機密値を含まない限り）
