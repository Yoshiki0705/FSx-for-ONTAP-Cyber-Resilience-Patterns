# SnapLock Configuration

## 概要 / Overview

SnapLock は ONTAP のネイティブ WORM (Write Once Read Many) 機能。ファイルをコミットすると
保持期間が満了するまで変更・削除が不可能になる。コンプライアンス要件（金融、医療、政府機関）に対応。

SnapLock provides native WORM storage. Once committed, files cannot be modified or deleted
until the retention period expires — meeting compliance requirements for regulated industries.

## SnapLock タイプの選定基準

| Type | Immutability | Admin Override | Use Case |
|------|-------------|----------------|----------|
| **SnapLock Compliance** | 絶対不変（誰も削除不可） | 不可（volume destroy も不可） | 規制要件、法定保持 (FISC, PCI DSS, SEC 17a-4) |
| **SnapLock Enterprise** | 管理者による早期解除が可能 | `snaplock privileged-delete` | 社内ポリシー、PoC 環境、証拠保全 |

> **推奨**: PoC / dev 環境では **Enterprise** を使用し、特権削除は `DISABLED` のままにする（`templates/storage.yaml` の既定）。
> `templates/storage.yaml` は、パラメーター `EnableSnaplockVolume` を `true` にしたときだけこのボリュームを作る（既定は `false`）。
> 本番規制環境では **Compliance** を使用。一度 Compliance で作成すると変更不可。

## 設定手順 (CloudFormation)

本プロジェクトでは `templates/storage.yaml` の `VolumeSnaplock` リソースで定義済み:

```yaml
SnaplockConfiguration:
  SnaplockType: ENTERPRISE    # or COMPLIANCE for production
  AutocommitPeriod:
    Type: DAYS
    Value: 1                   # Auto-commit after 1 day of no modification
  PrivilegedDelete: PERMANENTLY_DISABLED
  RetentionPeriod:
    DefaultRetention:
      Type: DAYS
      Value: 90                # Default: 90 days
    MinimumRetention:
      Type: DAYS
      Value: 1                 # Minimum: 1 day
    MaximumRetention:
      Type: YEARS
      Value: 7                 # Maximum: 7 years
  VolumeAppendModeEnabled: 'true'  # Allow append (for log files)
```

## CLI での設定確認

```bash
ssh fsxadmin@<management-ip>

# Show SnapLock volume configuration
volume snaplock show -vserver svm-audit-dev -volume vol_snaplock_dev

# Show retention settings
volume snaplock show -vserver svm-audit-dev -fields default-retention-period,minimum-retention-period,maximum-retention-period
```

## ファイルの WORM コミット

### NFS 経由（chmod で read-only に設定）

```bash
# File becomes WORM-committed when made read-only
chmod 444 /mnt/compliance/evidence-2026-06-25.log
```

### SMB 経由（Read-Only 属性設定）

ファイルのプロパティで「読み取り専用」にチェック。

### Autocommit

`AutocommitPeriod` を設定すると、指定期間変更がないファイルは自動で WORM コミットされる。

## Privileged Delete

| Setting | Behavior |
|---------|----------|
| `PERMANENTLY_DISABLED` | 特権削除を完全に無効化（推奨） |
| `DISABLED` | 現在無効だが、将来有効化可能 |
| `ENABLED` | 特権管理者が保持期間内でも削除可能（Enterprise のみ） |

> **本プロジェクトの既定**: `DISABLED`（パラメーター `SnaplockPrivilegedDelete`）。`PERMANENTLY_DISABLED` にすると、AWS の文書のとおり元に戻せない [E-070]。
> `ENABLED` はテンプレートで選べない。特権削除を有効にする前に、同じ SVM に SnapLock 監査ログボリュームが要るためである [E-070]。
> 選ぶと、保持期間中の WORM ファイルを管理者が早期に消す手段がなくなるので、規制の要件で必要なときだけ選ぶ。
> The template default is `DISABLED` (parameter `SnaplockPrivilegedDelete`). Choosing `PERMANENTLY_DISABLED` is irreversible [E-070]; choose it only when a regulation requires it. `ENABLED` is not offered, because privileged delete needs a SnapLock audit log volume in the same SVM first [E-070].
>
> 撤去: 保持期間中の WORM データがある Enterprise ボリュームを FSx の API で削除するには `fsx:BypassSnapLockEnterpriseRetention` の権限が要る（[Deleting volumes](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/snaplock-delete-volume.html)）。
> Teardown: deleting an Enterprise volume that still holds WORM data within retention through the FSx API needs `fsx:BypassSnapLockEnterpriseRetention`.

## 容量プランニング

SnapLock ボリュームは以下の特性がある:
- **階層化**: AWS の文書は、FSx for ONTAP がすべての SnapLock ボリュームで容量プールへの階層化をサポートすると書く（[Volume storage capacity](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/volume-storage-capacity.html)、2026-12-09 に確認）。このテンプレートの `TieringPolicy: NONE` は、WORM のデータを SSD に置く選択で、必須ではない
  Tiering: the AWS documentation says FSx for ONTAP supports tiering to the capacity pool on all SnapLock volumes; `TieringPolicy: NONE` in the template is a choice, not a requirement.
- **Snapshot ポリシー**: `none` 推奨（WORM データ自体が不変のため）
- **容量見積もり**: 保持期間 × 日次データ増加量で算出

## fsxadmin 権限での制約

- SnapLock ボリュームの作成: 可能（CloudFormation 経由）
- 保持期間の変更: 短縮不可、延長のみ可能
- SnapLock Compliance ボリュームの削除: 全ファイルの保持期間満了後のみ
- SnapLock タイプの変更: 不可（作成時に決定）

## AWS Backup との関係 / Relationship with AWS Backup

SnapLock ボリュームは FSx for ONTAP のボリュームバックアップ（AWS Backup を含む）でバックアップできる。復元すると、既定・最小・最大の保持期間、WORM の状態、Legal Hold が保たれる。SnapLock ボリュームのバックアップは SnapLock としても非 SnapLock としても復元できる。非 SnapLock ボリュームのバックアップを SnapLock として復元する経路と、SnapLock FlexGroup ボリュームのバックアップは対象外 [E-010]（documented、[using-backups.html](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/using-backups.html)）。管理境界の外に復旧点を置く方法は [AWS Backup 論理エアギャップボールト](../data-protection/aws-backup-logically-air-gapped-vault.md)にある。

SnapLock volumes can be backed up with FSx for ONTAP volume backups, including AWS Backup. A restore keeps the default, minimum and maximum retention, the WORM state and Legal Hold. A SnapLock backup can be restored as SnapLock or non-SnapLock. Restoring a non-SnapLock backup as SnapLock, and backing up SnapLock FlexGroup volumes, are not supported [E-010] (documented, using-backups.html). For recovery points outside the management boundary, see the [AWS Backup logically air-gapped vault guide](../data-protection/aws-backup-logically-air-gapped-vault.md).

## 不可逆な決定の確認先 / Where the irreversible decisions are discussed

SnapLock の有効化、保持モードの選択、privileged delete の永久無効化は**それぞれ別の不可逆な
決定**である。承認の取り方、および「どのリソースがいつまで削除できなくなるか」という影響範囲の
整理は、FSx for ONTAP Adoption Playbook のモジュールハブにある。本リポジトリは実装手順を持ち、
Playbook が設計判断を持つ。同じ内容を両方に置かない。

Enabling SnapLock, choosing the retention mode, and permanently disabling privileged delete are
three separate irreversible decisions. How to gate them, and which resources become undeletable
for how long, is covered in the Adoption Playbook module hubs. This repository holds the
implementation steps; the Playbook holds the design guidance. The material is not duplicated.

| モジュール / Module | 扱う範囲 / Scope |
|---|---|
| [データ保護 / Data Protection](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/domains/data-protection/README.md) （[EN](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/en/domains/data-protection/README.md)） | Snapshot、SnapMirror、SnapLock、バックアップ、ランサムウェア対策の設計判断 |
| [セキュリティ・ガバナンス / Security & Governance](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/domains/security-governance/README.md) （[EN](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/en/domains/security-governance/README.md)） | 不可逆操作の承認、監査ログ、アクセス認可の層 |

## 参照 / References

- [NetApp ONTAP — SnapLock](https://docs.netapp.com/us-en/ontap/snaplock/)
- [FSx for ONTAP — SnapLock](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/snaplock.html)
- [Tamperproof Snapshot Configuration](tamperproof-snapshot.md)
