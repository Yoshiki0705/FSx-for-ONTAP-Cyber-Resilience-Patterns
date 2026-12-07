# Data Exfiltration Response Runbook

ファイルストアから大量に読み出された疑いがあるときの、証拠保全・経路の特定・封じ込め・引き継ぎの手順。
Steps for evidence preservation, path identification, containment and handoff when a file store may have been read out in bulk.

## 概要 / Overview

対象は、Amazon FSx for NetApp ONTAP のボリュームから SMB / NFS / S3 Access Points 経由で大量に読み出された疑いがある場合の初動である。暗号化・削除・上書きの兆候を伴う場合は [Ransomware Recovery Runbook](ransomware-recovery.md) に移る。Web アプリや DB 層の侵害そのものは扱わない（「本 runbook の対象外」の節）。本 runbook はガバナンス指針であり、通知・届出の要否などの法的判断はしない。

This runbook covers the first response when data may have been read out in bulk from Amazon FSx for NetApp ONTAP volumes through SMB, NFS or S3 Access Points. If there are signs of encryption, deletion or overwriting, switch to the [Ransomware Recovery Runbook](ransomware-recovery.md). A compromise of the web application or database layer itself is handled elsewhere (see "Out of Scope"). This runbook is governance guidance; it makes no legal judgement, such as whether a notification or report is required.

## 前提となる記録 / Prerequisite Logging

次の記録は、事前に有効にしておかないと遡れない。持ち出しの調査は、何が記録されているかで範囲が決まる。

These records cannot be reconstructed after the fact unless they were enabled in advance. What was recorded sets the limits of the investigation.

| 記録 / Record | 取れるもの / What it gives | 取れないもの / What it does not give | 根拠 / Evidence |
|---|---|---|---|
| ONTAP のファイルアクセス監査 / ONTAP file access auditing | SMB / NFS の操作、ユーザー、クライアント IP。記録されるのは監査 ACE（SACL）が付いたオブジェクトの操作なので、監査の有効化に加えて SACL の適用が要る / Operations, user and client IP for objects that carry audit ACEs (SACL) | SMB はオブジェクトごとに最初の read と最初の write だけを記録する [E-019]。そのため読み出し量の推定には使いにくい（推論） / SMB records only the first read and first write per object [E-019], so it is a weak basis for estimating volume read | documented（[file-access-auditing.html](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/file-access-auditing.html)）。SACL の要否は実測 2026-08-26、ONTAP 9.18.1P3D1 |
| FPolicy | NFS / SMB の操作の通知 / Notifications for NFS and SMB operations | S3 Access Points 経由の操作は FPolicy に届かない [E-015] / Operations through S3 Access Points do not reach FPolicy [E-015] | 実測 2026-08-26、ONTAP 9.18.1P3D1（[fpolicy-configuration.md](../ontap-native/fpolicy-configuration.md)） |
| S3 Access Points 経由の操作（ONTAP 監査ログ） / Operations through S3 Access Points (ONTAP audit log) | `Source=HTTP`（LIST は `Source=S3`）で、ファイル名・操作・オフセット・バイト数 / File name, operation, offset and bytes, with Source=HTTP (LIST: Source=S3) | 要求者の識別情報は記録されない [E-018] / The requesting principal is not recorded [E-018] | 実測 2026-08-26、ONTAP 9.18.1P3D1（[コンパニオンリポジトリの記録 / companion repository record](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/ja/verification-results-fpolicy-s3ap-and-session.md)） |
| AWS CloudTrail | Amazon FSx API の呼び出し（要求者、送信元 IP、時刻）。S3 Access Points 経由の操作は、データイベントを記録する設定の証跡に、イベント名、時刻、要求者のロールのセッション、送信元 IP、キー（ListObjectsV2 を除く）が記録された。記録の `resources` には `AWS::FSx::Volume` が入る / Amazon FSx API calls with caller, source IP and time. Operations through S3 Access Points appeared in a trail configured to record data events, with event name, time, the requester's role session, source IP and key (except ListObjectsV2), with `AWS::FSx::Volume` in the `resources` section of the entry | 証跡とイベントデータストアは既定ではデータイベントを記録せず、データイベントを有効にする前の期間の読み書きは記録に残らない。データイベントには追加の料金がかかる。データイベントの記録の測定は、証跡 1 本、検証用ファイルシステム 1 台、ONTAP 9.19.1P4、10 種類の操作を各 4 回（DeleteObject は 8 回）で、データイベントを記録する設定の証跡だけを読んだ。ほかの設定の証跡は測っていない。ログファイルが S3 に作られるまでの遅れは [FM1](../ja/forensics-measurement-results.md#fm1s3-access-points) の表にある / Trails and event data stores do not log data events by default, reads and writes from before data events were enabled are not in the record, and data events incur additional charges. The data-event measurement used one trail, one verification file system, ONTAP 9.19.1P4 and 10 operation types, 4 runs each (8 for DeleteObject), and read only a trail configured to record data events. Trails with other settings were not measured. The delay before the log file reaches S3 is in the table of [FM1](../en/forensics-measurement-results.md#fm1-s3-access-points) | documented（[logging-using-cloudtrail-win.html](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/logging-using-cloudtrail-win.html)、[access-points-monitoring-logging.html](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-monitoring-logging.html)、[logging-data-events-with-cloudtrail.html](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)） |
| 監査ログの保存先 / Audit log destination | 下の 4 項目を参照 / See the four items below | 下の 4 項目を参照 / See the four items below | documented / テンプレートの確認 |

監査ログの保存先について、次の 4 点を前提にする。

The audit log destination rests on these four points.

- 保存先は `vserver audit create -destination` で指定するパスで、監査対象の SVM の名前空間に既にあるパスでなければならない（documented、[plan-auditing-config-concept.html](https://docs.netapp.com/us-en/ontap/nas-audit/plan-auditing-config-concept.html)）。テンプレートが作るのは保存先のボリュームまでで、監査の設定と有効化は ONTAP CLI で行う。CloudFormation の SVM とボリュームのリソース型（`AWS::FSx::StorageVirtualMachine` / `AWS::FSx::Volume`）のプロパティには監査の設定がない [E-022]。
  The destination is the path given to `vserver audit create -destination`, and it must already exist in the namespace of the audited SVM (documented). The template creates the destination volume only; auditing is configured and enabled with the ONTAP CLI. The CloudFormation resource types for SVMs and volumes (`AWS::FSx::StorageVirtualMachine` / `AWS::FSx::Volume`) have no auditing property [E-022].
- テンプレートが作る `vol_audit`（`/audit`、SnapLock ではない、Snapshot ポリシー `default`）と `vol_snaplock`（`/compliance`、SnapLock Enterprise）は、どちらも `svm-audit` にある。上の規則により、どちらも `svm-prod` の監査ログの直接の保存先にはならない。`svm-prod` の保存先として、テンプレートは `vol_audit_prod`（`/audit_prod`、SnapLock ではない、Snapshot ポリシー `default`）を `svm-prod` に作る。
  The template's `vol_audit` (`/audit`, not SnapLock, snapshot policy `default`) and `vol_snaplock` (`/compliance`, SnapLock Enterprise) both live in `svm-audit`. By the rule above, neither can be the direct destination for `svm-prod` audit logs. As the destination for `svm-prod`, the template creates `vol_audit_prod` (`/audit_prod`, not SnapLock, snapshot policy `default`) in `svm-prod`.
- 改ざんに耐える保管が要る場合の選択肢は 2 つある。(a) 保存先のボリュームで snapshot locking を有効にし、ロック付き Snapshot を取る（[tamperproof-snapshot.md](../ontap-native/tamperproof-snapshot.md)）。(b) ローテーション済みのファイルをクライアントから `vol_snaplock` へコピーして WORM にする。`vol_snaplock` は SnapLock Enterprise で、テンプレートは privileged delete を `PERMANENTLY_DISABLED` にしているが、Legal Hold は Compliance だけの機能で、Compliance と同じ保証ではない（documented、[how-snaplock-works.html](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/how-snaplock-works.html)）。
  Two options exist when tamper-resistant retention is needed. (a) Enable snapshot locking on the destination volume and take locked snapshots. (b) Copy rotated files from a client to `vol_snaplock` and commit them to WORM; it is SnapLock Enterprise with privileged delete set to `PERMANENTLY_DISABLED` by the template, but Legal Hold is a Compliance-only feature, so the guarantee is not the same as Compliance (documented).
- 他の文書で監査ログの保管に触れる場合も、この区別に従う（保存先は監査対象の SVM の中、改ざん耐性は (a) か (b) で別に作る）。
  Other documents that mention audit log retention follow the same distinction: the destination is inside the audited SVM, and tamper resistance is added separately with (a) or (b).

### svm-prod の監査の有効化手順 / Enabling auditing on svm-prod

Storage Stack の作成後に 1 回実行する。監査の作成と有効化のコマンドと既定値は documented（[vserver-audit-create.html](https://docs.netapp.com/us-en/ontap-cli/vserver-audit-create.html)、[file-access-auditing.html](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/file-access-auditing.html)）。記録されるのは SACL が付いたオブジェクトの操作なので、上の表のとおり、監査したいパスに SACL も適用する。`-rotate-limit` の既定値はプラットフォームで違う（cloud optimized platform で 10、それ以外で 0 = すべて保持）ので明示する。保存先のボリュームには変換後のログを置く空き容量が要る（AWS のユーザーガイド）。ボリュームの Snapshot ポリシーは `default` なので、ローテーションで削除されたログファイルの領域は、そのファイルを含む Snapshot が期限切れになるまで解放されない。サイズは下のコメントの式に、Snapshot が保持する分を足して見積もる（この上乗せ分は未測定）。

`/audit_prod` は監査対象の SVM の名前空間にあるので、制限しなければ同じ NFS / SMB クライアントから届く。NFS ではログを読む端末だけに読み取り専用で許可する export policy を作って `volume modify -vserver svm-prod-dev -volume vol_audit_prod_dev -policy <policy>` で割り当てる（documented、[associate-export-policy-flexvol-task.html](https://docs.netapp.com/us-en/ontap/nfs-config/associate-export-policy-flexvol-task.html)）。SMB では `/audit_prod` に共有を作らないか、共有の ACL をログを読む担当者に限る。

Run this once after the storage stack is created. The commands and defaults for creating and enabling auditing are documented (vserver-audit-create.html, file-access-auditing.html). Only operations on objects that carry a SACL are recorded, so also apply SACLs to the paths to audit, as stated in the table above. The default of `-rotate-limit` differs by platform (10 on cloud optimized platforms, 0 = keep all elsewhere), so set it explicitly. The destination volume needs free space for the converted logs (AWS user guide). The volume's snapshot policy is `default`, so space held by log files deleted at rotation is not freed until the snapshots that contain them expire. Size the volume with the formula in the comment below plus the space those snapshots hold (that extra amount is not measured).

`/audit_prod` is in the namespace of the audited SVM, so the same NFS / SMB clients can reach it unless access is restricted. For NFS, create an export policy that grants read-only access to the hosts that read the logs, and assign it with `volume modify -vserver svm-prod-dev -volume vol_audit_prod_dev -policy <policy>` (documented, associate-export-policy-flexvol-task.html). For SMB, do not create a share on `/audit_prod`, or limit the share ACL to the people who read the logs.

```bash
ssh fsxadmin@<management-ip>

# Destination is the junction path of vol_audit_prod inside svm-prod.
# Keep rotate-size x (rotate-limit + 1), plus the space snapshots hold for
# rotated-out files, below the volume size (ProductionAuditVolumeSize,
# default 1024 MiB).
vserver audit create -vserver svm-prod-dev -destination /audit_prod \
  -format evtx -rotate-size 100MB -rotate-limit 5
vserver audit enable -vserver svm-prod-dev
vserver audit show -vserver svm-prod-dev -instance
```

## 判断フローチャート / Decision Flowchart

```mermaid
flowchart TD
    START[Entry signal: SIEM alert, audit log anomaly, external report] --> ENC{Signs of encryption or deletion?}
    ENC -->|Yes| RW[Switch to ransomware-recovery.md]
    ENC -->|No| PRESERVE[Preserve evidence: rotate audit log, lock snapshot, keep CloudTrail]
    PRESERVE --> PATH{Which access path?}
    PATH -->|SMB| C_SMB[Disable the AD account]
    PATH -->|NFS| C_NFS[Apply a restrictive export policy]
    PATH -->|S3 Access Points| C_S3[Tighten access point policy, IAM Deny, SCP]
    PATH -->|Management plane| C_MGMT[Rotate fsxadmin credential, revoke IAM sessions]
    C_SMB --> HANDOFF[Hand off to legal and privacy owners]
    C_NFS --> HANDOFF
    C_S3 --> HANDOFF
    C_MGMT --> HANDOFF
    HANDOFF --> POST[Post-incident: audit scope, access point inventory, data classification]
```

## Phase 1: 疑いの入口 (Entry Signals)

入口は 3 つある。SIEM 側の行動分析のアラート（行動分析は SIEM に委ねる。コンパニオンリポジトリの範囲）、監査ログで見える読み取りの急増、外部からの連絡（取引先・利用者・第三者）。ARP の検知条件として文書にあるのは書き込み系の挙動で、読み取りだけで発火する条件は文書にない（推論）[E-012]。ARP のアラートを待たない。

There are three entry signals: a behavioural alert from the SIEM (behavioural analysis is delegated to the SIEM, in the companion repository), a surge of reads visible in the audit log, and an external report from a partner, user or third party. ARP's documented detection conditions are write-side, and no documented condition fires on reads alone (inference), so do not wait for an ARP alert [E-012].

## Phase 2: 証拠保全 (Evidence Preservation)

手順は 4 つある。コマンドは手順の後にまとめて示す。

There are four steps; the commands follow the list.

1. 監査ログを保存先へ出し切る。ステージングにある記録を、ローテーションで変換済みのファイルにする。
   Flush the audit log to its destination by rotating it, so that staged records become converted files.
2. 保存先のボリュームで snapshot locking を有効にしている場合に限り、そのボリュームのロック付き Snapshot を取る。有効でないボリュームでは保持期間なしの通常の Snapshot になる（documented、[volume-snapshot-create.html](https://docs.netapp.com/us-en/ontap-cli/volume-snapshot-create.html)）。テンプレートの既定の構成ではどのボリュームも snapshot locking を有効にしていないので、この手順には事前の設定が要る（[tamperproof-snapshot.md](../ontap-native/tamperproof-snapshot.md)）。
   Only if snapshot locking is enabled on the destination volume, take a locked snapshot of it; on other volumes the result is an ordinary snapshot without retention (documented). The template's default configuration enables snapshot locking on no volume, so this step needs prior setup.
3. 証拠ファイルの SHA-256 マニフェストを作り、`vol_snaplock`（`/compliance`）へ置く。手順は [Ransomware Recovery Runbook](ransomware-recovery.md) の Phase 3「証拠保全 (Chain of Custody)」と同じなので、ここには複製しない。
   Create a SHA-256 manifest of the evidence files and place it on `vol_snaplock` (`/compliance`). The procedure is the same as Phase 3 of the Ransomware Recovery Runbook and is not duplicated here.
4. CloudTrail の該当期間を保全する。証跡（trail）の配信先の S3 バケットにあるログを、調査用の場所へコピーする。下の例は Event history で Amazon FSx の API を引く。
   Preserve CloudTrail for the period by copying the trail's log files from its S3 bucket to an investigation location. The example below queries Amazon FSx API calls in Event history.

```bash
ssh fsxadmin@<management-ip>

# Step 1: rotate the audit log so staged records are written to the destination
vserver audit rotate-log -vserver svm-prod-dev
# Confirm the audit configuration and the destination path
vserver audit show -vserver svm-prod-dev -instance

# Step 2: locked snapshot of the audit log destination volume
# (takes effect only when snapshot-locking-enabled is true on that volume)
volume snapshot create -vserver svm-prod-dev -volume vol_audit_prod_dev \
  -snapshot "exfil-evidence-<YYYYMMDD-HHMMSS>" \
  -snaplock-expiry-time "<MM/DD/YYYY HH:MM:SS>"
```

```bash
# Step 4: Amazon FSx API calls in CloudTrail Event history for the period
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=EventSource,AttributeValue=fsx.amazonaws.com \
  --start-time "<YYYY-MM-DDTHH:MM:SSZ>" --end-time "<YYYY-MM-DDTHH:MM:SSZ>" \
  --region ap-northeast-1
```

## Phase 3: 経路の特定 (Path Identification)

経路ごとに、見る記録と要求者の分かり方が違う。S3 Access Points の経路では監査ログに要求者の識別情報が記録されないので [E-018]、IAM 側から許可した主体を洗い出す。

Each path has different records and a different way to identify the requester. On the S3 Access Points path the audit log does not record the requester [E-018], so work from the principals that IAM allows.

| 経路 / Path | 見る記録 / Records to read | 要求者が分かるか / Requester identifiable | 次の手 / Next step |
|---|---|---|---|
| SMB | ONTAP 監査ログ（`Source=CIFS`） / ONTAP audit log | ユーザー名とクライアント IP が監査レコードに入る（実測 2026-08-26） / User name and client IP are in the record (measured 2026-08-26) | AD アカウントの無効化（Phase 4） / Disable the AD account |
| NFS | ONTAP 監査ログ / ONTAP audit log | 作成、書き込み、読み取り、名前変更、削除の記録に、UID とクライアント IP が入った。`chmod`、`chown`、`stat` は記録がなく、権限のない UID の読み取りの拒否は、NFSv4.1 では失敗の記録があり、NFSv3 では記録がなかった。測定は ONTAP 9.19.1P4、検証用ファイルシステム 1 台、NFSv3 と NFSv4.1 各 4 回、UID は試験用の 1 つの値（[FM2](../ja/forensics-measurement-results.md#fm2ファイルアクセス監査)） / Create, write, read, rename and delete records carried the UID and client IP. `chmod`, `chown` and `stat` left no record, and a denied read by a UID without permission left a failure record on NFSv4.1 but none on NFSv3. Measured on ONTAP 9.19.1P4, one verification file system, 4 runs each for NFSv3 and NFSv4.1, with one test UID ([FM2](../en/forensics-measurement-results.md#fm2-file-access-audit)) | export-policy の差し替え（Phase 4） / Replace the export policy |
| S3 Access Points | ONTAP 監査ログ（`Source=HTTP` / `Source=S3`）でファイルと操作。アクセスポイントポリシーと IAM のポリシー / ONTAP audit log for files and operations; access point and IAM policies | 監査ログに要求者の識別情報は記録されない [E-018]。アクセスポイントポリシーで許可した IAM 主体を洗い出す。要求者のロールのセッションと送信元 IP は、データイベントを記録する設定の CloudTrail に記録された（ONTAP 9.19.1P4、検証用ファイルシステム 1 台、各 4 回。[FM1](../ja/forensics-measurement-results.md#fm1s3-access-points)）。HeadObject と IAM で拒否された GetObject は、ONTAP の監査ログになく、CloudTrail にある / The audit log does not record the requester [E-018]; list the IAM principals the access point policy allows. The requester's role session and source IP were recorded in CloudTrail configured for data events (ONTAP 9.19.1P4, one verification file system, 4 runs each; [FM1](../en/forensics-measurement-results.md#fm1-s3-access-points)). HeadObject and a GetObject denied by IAM are absent from the ONTAP audit log and present in CloudTrail | アクセスポイントポリシーを絞る（Phase 4） / Tighten the access point policy |
| 管理面 / Management plane | CloudTrail の Amazon FSx API と IAM の操作、ONTAP の管理操作の監査ログ（`security audit log show`） / CloudTrail for Amazon FSx and IAM calls; ONTAP command audit log | CloudTrail は呼び出し元を記録する（documented） / CloudTrail records the caller (documented) | 認証情報の変更とセッションの失効（Phase 4） / Rotate credentials and revoke sessions |

## Phase 4: 封じ込め (Containment)

経路ごとに封じ込める。SVM の共有や export-policy に効く変更は、同じ SVM の業務すべてに影響する。対象を絞れない場合は、影響範囲を業務の担当と合意してから実行する。

Contain each path separately. Changes that act on an SVM's shares or export policy affect every workload on that SVM; if the change cannot be narrowed, agree the impact with the workload owners first.

- SMB: AD でアカウントを無効化する。NTFS ボリュームでは name-mapping の deny は SMB アクセスを遮断しない [E-002]。
  SMB: disable the account in AD. On NTFS volumes, a name-mapping deny does not block SMB access [E-002].
- NFS: [Ransomware Recovery Runbook](ransomware-recovery.md) Phase 2 の `quarantine_policy`（export-policy の差し替え）を使う。
  NFS: use the `quarantine_policy` export policy from Phase 2 of the Ransomware Recovery Runbook.
- S3 Access Points: アクセスポイントポリシーを絞る。既存のアクセスポイントのポリシーは S3 のコンソール・CLI・API で変更する（documented、[s3-ap-manage-access-fsxn.html](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/s3-ap-manage-access-fsxn.html)）。加えて、該当する IAM 主体に Deny を付けるか、SCP で止める。CLI の例はこの一覧の後にある。
  S3 Access Points: tighten the access point policy, which is changed for an existing access point with the S3 console, CLI or API (documented). Also attach a Deny to the IAM principals involved, or stop them with an SCP. The CLI example follows this list.
- 管理面: fsxadmin のパスワードを変更し、Secrets Manager の値も更新する。パスワードをコマンドラインやシェル履歴に残さない。IAM ロールの一時認証情報を失効させる（[id_roles_use_revoke-sessions.html](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html)）。
  Management plane: change the fsxadmin password and update the Secrets Manager value, without leaving the password on a command line or in shell history. Revoke the IAM role's temporary credentials.

```bash
# S3 Access Points: read the current access point policy
aws s3control get-access-point-policy --account-id 123456789012 --name <access-point-name>

# Replace it with a restrictive policy prepared and reviewed in advance
aws s3control put-access-point-policy --account-id 123456789012 --name <access-point-name> \
  --policy file://restrictive-access-point-policy.json
```

## Phase 5: 引き継ぎと事後対応 (Handoff and Post-Incident)

法務・個人情報の担当へ、期間、経路、対象ボリューム、保全した証拠の場所を渡す。通知の要否・時期・方法の判断は法務の判断で、本 runbook の範囲の外にある（本 runbook はガバナンス指針であり、法的判断ではない）。再発防止として、監査の範囲（SACL を付けるパス）、アクセスポイントの棚卸し、ボリュームの `DataClassification` タグを見直す。

Hand the legal and privacy owners the period, the path, the volumes involved and where the preserved evidence is. Whether, when and how to notify is a legal decision outside this runbook (this runbook is governance guidance, not legal judgement). To prevent a recurrence, review the audit scope (which paths carry SACLs), the access point inventory and the volumes' `DataClassification` tags.

## 本 runbook の対象外 / Out of Scope

SQL インジェクション、API の認可不備、過剰なデータ返却、配布アプリに埋め込まれたキーなど、アプリ・DB 層の問題は、ストレージ層からは観測できない [E-013]。参照先として [AWS WAF](https://docs.aws.amazon.com/waf/latest/developerguide/) と [Amazon Inspector](https://docs.aws.amazon.com/inspector/latest/user/what-is-inspector.html) を置く。

Application and database layer problems, such as SQL injection, broken API authorisation, excessive data in responses and keys embedded in distributed apps, cannot be observed from the storage layer [E-013]. For those, see [AWS WAF](https://docs.aws.amazon.com/waf/latest/developerguide/) and [Amazon Inspector](https://docs.aws.amazon.com/inspector/latest/user/what-is-inspector.html).

## 関連ドキュメント / Related Documents

- [Cyber Resilience Framework Mapping（JA）](../ja/cyber-resilience-framework-mapping.md) / [EN](../en/cyber-resilience-framework-mapping.md): 持ち出し型のシナリオ、ストレージ層の境界 / the exfiltration scenario and the storage-layer boundary
- [Ransomware Recovery Runbook](ransomware-recovery.md)
- [運用上の注意事項 / Operational Considerations](../ja/operational-considerations.md)（[EN](../en/operational-considerations.md)）
- [Security Monitoring Design](../observability/security-monitoring-design.md)
- [AWS Backup Logically Air-Gapped Vault](../data-protection/aws-backup-logically-air-gapped-vault.md)
