# fsxadmin Permissions & Limitations

## 概要 / Overview

FSx for ONTAP は AWS マネージドサービスのため、ONTAP の `cluster admin` ロールは利用不可。
代わりに `fsxadmin` ユーザー（SVM-scoped の vsadmin 相当 + 一部の cluster-level 権限）を使用する。

FSx for ONTAP is a managed service — the cluster admin role is unavailable.
Instead, use the `fsxadmin` user which has vsadmin-equivalent permissions plus select cluster-level access.

## 利用可能な操作 / Available Operations

### ストレージ管理

| Operation | Available | Notes |
|-----------|-----------|-------|
| Volume create/modify/delete | ✅ | via CloudFormation or CLI |
| SVM create/modify/delete | ✅ | via CloudFormation or CLI |
| Aggregate management | ❌ | AWS managed |
| Disk assignment | ❌ | AWS managed |
| Storage capacity increase | ✅ | via AWS Console/API or CLI |
| Throughput capacity change | ✅ | via AWS Console/API |

### セキュリティ機能

| Operation | Available | Notes |
|-----------|-----------|-------|
| ARP enable/disable | ✅ | per volume |
| ARP learning → active | ✅ | |
| FPolicy create/modify/delete | ✅ | per SVM |
| SnapLock volume create | ✅ | via CloudFormation |
| SnapLock retention modify (extend) | ✅ | shorten is not possible |
| Tamperproof Snapshot enable | ✅ | |
| MAV enable/configure | ❌ | Refused (HTTP 403) on FSx for ONTAP 9.18.1P6, one observation [E-025]. The fsxadmin role has no entry for it; recheck on another version with `security login role show-user-capability` |
| Vscan enable/configure | ✅ | |

### ネットワーク

| Operation | Available | Notes |
|-----------|-----------|-------|
| LIF management | ❌ | AWS managed (ENI-based) |
| Route management | Limited | SVM-level routes only |
| DNS/NIS configuration | ✅ | per SVM |
| Export policy create/modify | ✅ | |

### データ保護

| Operation | Available | Notes |
|-----------|-----------|-------|
| Snapshot create/delete | ✅ | |
| Snapshot policy create/modify | ✅ | |
| SnapMirror create/manage | ✅ | |
| FlexClone create | ✅ | |
| Cluster peer create | ✅ (tested here, REST) | `cluster peer create` is run as `fsxadmin` in the ONTAP CLI in the AWS user guide pages [Creating a FlexCache](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/create-flexcache.html) and [Migrating to FSx for ONTAP using NetApp SnapMirror](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/migrating-fsx-ontap-snapmirror.html) (read 2026-11-21). The lakehouse repository records a cluster peer between ap-northeast-1 and us-west-2 reaching `available` on 2026-07-21 ([backlog](https://github.com/Yoshiki0705/FSx-for-ONTAP-Lakehouse-Integrations/blob/main/integrations/snapmirror-flexcache-multicloud/docs/BACKLOG.md), one run, created with `POST /api/cluster/peers` in the [demo guide](https://github.com/Yoshiki0705/FSx-for-ONTAP-Lakehouse-Integrations/blob/main/integrations/snapmirror-flexcache-multicloud/docs/en/demo-guide-02-flexcache-cross-region.md), which reads the user name from a Secrets Manager secret without saying which user it is). An earlier version of this page placed it under "use AWS Console for cross-region" without a source, which the two records above do not match. Between two file systems in one Region, `fsxadmin` created the cluster peer on both clusters with ONTAP REST `POST /api/cluster/peers` (HTTP 200 on each side, three times between 2026-11-23 and 2026-12-04, ap-northeast-1, ONTAP 9.19.1P4, first-generation SINGLE_AZ_1); the peer was deleted the same way at teardown. The SnapMirror results are in [recovery measurement results](../en/recovery-measurement-results.md). Cross-Region creation was not tried here |
| AWS Backup integration | ✅ | Via AWS Console/API. RW volumes only; DP, LSM, FlexCache and SnapMirror destination volumes and SnapLock FlexGroup volumes are not backed up [E-010]. To copy backups to a logically air-gapped vault, the file system must be encrypted with a customer managed key [E-009]. See the [vault guide](../data-protection/aws-backup-logically-air-gapped-vault.md) |

### 監査・監視

| Operation | Available | Notes |
|-----------|-----------|-------|
| Audit log enable | ✅ | per SVM |
| EMS event view | ✅ | |
| Performance monitoring | ✅ | via CLI or REST API |

## 利用不可の操作 / Unavailable Operations

以下は AWS が管理するため、fsxadmin では実行不可:

- Network interface (LIF) create/modify/delete
- Aggregate create/modify
- Node management
- Service processor access
- Firmware updates
- HA failover manual trigger (use AWS Console)
- Cluster-level security certificates management

## AWS サポートリクエストが必要な操作

一部の操作は AWS サポートへの連絡が必要:

- ARP 学習データのリセット
- SnapLock Compliance clock の調整（極めて稀）
- 特定のバグ修正パッチ適用
- cluster-level のパフォーマンスチューニング

## REST API アクセス

```bash
# Management endpoint format
https://<file-system-dns-name>/api/...

# Authentication
# Basic Auth with fsxadmin:<password>
# Certificate-based authentication: not tried on FSx for ONTAP in this repository

# Example: List volumes
curl -X GET "https://management.<fs-id>.fsx.<region>.amazonaws.com/api/storage/volumes" \
  -H "Authorization: Basic $(echo -n fsxadmin:<password> | base64)" \
  -k   # skips certificate verification, as the AWS documentation examples do; to verify, use --cacert with the bundle from item 4 below instead (not tried here)
```

## Custom Resource Lambda での利用

Lambda-backed CloudFormation Custom Resource から ONTAP REST API を呼ぶ場合の注意:

1. **認証情報**: Secrets Manager に格納する。実際の `fsxadmin` のパスワードは、パラメーターファイルや Git に書かない。隔離の Lambda は、パラメーター `FsxAdminSecretArn` に渡した完全な ARN の 1 つのシークレットだけを読む（IAM の `Resource` と環境変数 `FSX_SECRET_ARN` が同じ値）。ファイルシステムごとにシークレットを分け、タグ `FileSystemId` で対象を確かめてから渡す
2. **ネットワーク**: Lambda を VPC 内に配置し、FSx management ENI に到達可能にする
3. **タイムアウト**: Lambda タイムアウトを 300秒に設定（ONTAP API 応答が遅い場合あり）
4. **TLS**: 既定でサーバー証明書を検証する。AWS のドキュメントは、`fsxadmin` で REST API を呼ぶときに、TLS 検証を無効にするか、リージョンごとの AWS の CA バンドルを信頼する、の 2 つを挙げている（[Managing FSx for ONTAP resources using NetApp applications](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/managing-resources-ontap-apps.html)）。このリポジトリのクライアント（`solutions/shared/ontap_client.py`）は、環境変数 `ONTAP_CA_BUNDLE`（バンドルのパス）で検証し、`ONTAP_TLS_VERIFY=false` のときだけ検証を外して WARNING を 1 回出す。バンドルがなく、`false` も指定しないと、既定の信頼ストアには FSx の CA がないので接続は `OntapTlsError` で失敗する。取得方法、既存のデプロイへの影響、テンプレートに残る作業は [デプロイガイド](../deployment-guide-existing-fsxn.md) の「管理エンドポイントの TLS 検証」にある。検証を外すあいだは、接続先が本物の管理エンドポイントかを TLS では確かめられないので、Lambda のセキュリティグループから管理エンドポイントへの経路を限定する
   English: The client verifies the server certificate by default. The AWS documentation offers two options for REST calls with `fsxadmin`: disable TLS validation, or trust the per-Region AWS CA bundle ([Managing FSx for ONTAP resources using NetApp applications](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/managing-resources-ontap-apps.html)). `solutions/shared/ontap_client.py` verifies against the bundle named by `ONTAP_CA_BUNDLE`, and turns verification off only for `ONTAP_TLS_VERIFY=false`, logging one WARNING. With neither, the default trust store has no FSx CA and the connection fails with `OntapTlsError`. How to fetch the bundle, the impact on existing deployments and the remaining template work are in the [deployment guide](../deployment-guide-existing-fsxn.md) ("TLS verification of the management endpoint"). While verification is off, TLS does not confirm the peer, so restrict the path from the Lambda security group to the management endpoint.
5. **権限**: `fsxadmin` は全権限を持つ。隔離の Lambda が必要とする操作は、ボリュームの export policy の参照と付け替え、拒否専用の export policy の作成と参照、Snapshot、FlexClone の 4 種類である。操作を限った専用の管理ロールとユーザーに替えられるかは、このリポジトリでは試していない（未確認）。替えるまでは、シークレットの読み取りを許す IAM を、隔離の Lambda のロールだけに限る
6. **冪等性**: Create/Update ハンドラは冪等に実装（リトライ対応）

```python
# Example: Custom Resource Lambda (conceptual)
import boto3
import requests
import json

def handler(event, context):
    secrets = boto3.client('secretsmanager')
    creds = json.loads(
        secrets.get_secret_value(SecretId='fsxn-cyber-resilience-fsxadmin')['SecretString']
    )
    
    mgmt_ip = event['ResourceProperties']['ManagementEndpoint']
    session = requests.Session()
    session.auth = ('fsxadmin', creds['password'])
    session.verify = False  # verification disabled; see item 4 above
    
    # Perform ONTAP API call based on event type
    if event['RequestType'] == 'Create':
        # Enable ARP, configure FPolicy, etc.
        pass
```

## 参照 / References

- [FSx for ONTAP — Administrative access](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/managing-resources-ontap-apps.html)
- [FSx for ONTAP — ONTAP REST API](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/ontap-rest-api.html)
