# Data Exfiltration Response Runbook

ファイルストアから大量に読み出された疑いがあるときの、証拠保全・経路の特定・封じ込め・引き継ぎの手順。
Steps for evidence preservation, path identification, containment and handoff when a file store may have been read out in bulk.

## 概要 / Overview

対象は、Amazon FSx for NetApp ONTAP のボリュームから SMB / NFS / S3 Access Points 経由で大量に読み出された疑いがある場合の初動である。暗号化・削除・上書きの兆候を伴う場合は [Ransomware Recovery Runbook](ransomware-recovery.md) に移る。Web アプリや DB 層の侵害そのものは扱わない（「このランブックの対象外」の節）。このランブックはガバナンス指針であり、通知・届出の要否などの法的判断はしない。

This runbook covers the first response when data may have been read out in bulk from Amazon FSx for NetApp ONTAP volumes through SMB, NFS or S3 Access Points. If there are signs of encryption, deletion or overwriting, switch to the [Ransomware Recovery Runbook](ransomware-recovery.md). A compromise of the web application or database layer itself is handled elsewhere (see "Out of Scope"). This runbook is governance guidance; it makes no legal judgement, such as whether a notification or report is required.

## 前提となる記録 / Prerequisite Logging

次の記録は、事前に有効にしておかないと遡れない。持ち出しの調査は、何が記録されているかで範囲が決まる。

These records cannot be reconstructed after the fact unless they were enabled in advance. What was recorded sets the limits of the investigation.

| 記録 / Record | 取れるもの / What it gives | 取れないもの / What it does not give | 根拠 / Evidence |
|---|---|---|---|
| ONTAP のファイルアクセス監査 / ONTAP file access auditing | SMB / NFS の操作、ユーザー、クライアント IP。記録されるのは監査 ACE（SACL）が付いたオブジェクトの操作なので、監査の有効化に加えて SACL の適用が要る / Operations, user and client IP for objects that carry audit ACEs (SACL) | SMB はオブジェクトごとに最初の read と最初の write だけを記録する [E-019]。そのため読み出し量の推定には使いにくい（推論） / SMB records only the first read and first write per object [E-019], so it is a weak basis for estimating volume read | documented（[file-access-auditing.html](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/file-access-auditing.html)）。SACL の要否は実測 2026-08-26、ONTAP 9.18.1P3D1 |
| FPolicy | NFS / SMB の操作の通知 / Notifications for NFS and SMB operations | S3 Access Points 経由の操作は FPolicy に届かない [E-015] / Operations through S3 Access Points do not reach FPolicy [E-015] | 実測 2026-08-26、ONTAP 9.18.1P3D1（[fpolicy-configuration.md](../ontap-native/fpolicy-configuration.md)） |
| S3 Access Points 経由の操作（ONTAP 監査ログ） / Operations through S3 Access Points (ONTAP audit log) | `Source=HTTP`（LIST は `Source=S3`）で、ファイル名・操作・オフセット・バイト数 / File name, operation, offset and bytes, with Source=HTTP (LIST: Source=S3) | 要求者の識別情報は記録されない [E-018] / The requesting principal is not recorded [E-018] | 実測 2026-08-26、ONTAP 9.18.1P3D1（[Observability のリポジトリの記録 / Observability repository record](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/ja/verification-results-fpolicy-s3ap-and-session.md)） |
| AWS CloudTrail | Amazon FSx API の呼び出し（要求者、送信元 IP、時刻）。S3 Access Points 経由の操作は、データイベントを記録する設定の証跡に、イベント名、時刻、要求者のロールのセッション、送信元 IP、キー（ListObjectsV2 を除く）が記録された。記録の `resources` には `AWS::FSx::Volume` が入る / Amazon FSx API calls with caller, source IP and time. Operations through S3 Access Points appeared in a trail configured to record data events, with event name, time, the requester's role session, source IP and key (except ListObjectsV2), with `AWS::FSx::Volume` in the `resources` section of the entry | 証跡とイベントデータストアは既定ではデータイベントを記録せず、データイベントを有効にする前の期間の読み書きは記録に残らない。データイベントには追加の料金がかかる。データイベントの記録の測定は、証跡 1 本、検証用ファイルシステム 1 台、ONTAP 9.19.1P4、10 種類の操作を各 4 回（DeleteObject は 8 回）で、データイベントを記録する設定の証跡だけを読んだ。ほかの設定の証跡は測っていない。ログファイルが S3 に作られるまでの遅れは [FM1](../ja/forensics-measurement-results.md#fm1s3-access-points) の表にある / Trails and event data stores do not log data events by default, reads and writes from before data events were enabled are not in the record, and data events incur additional charges. The data-event measurement used one trail, one verification file system, ONTAP 9.19.1P4 and 10 operation types, 4 runs each (8 for DeleteObject), and read only a trail configured to record data events. Trails with other settings were not measured. The delay before the log file reaches S3 is in the table of [FM1](../en/forensics-measurement-results.md#fm1-s3-access-points) | documented（[logging-using-cloudtrail-win.html](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/logging-using-cloudtrail-win.html)、[access-points-monitoring-logging.html](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-monitoring-logging.html)、[logging-data-events-with-cloudtrail.html](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)） |
| 監査ログの保存先 / Audit log destination | 下の 4 項目を参照 / See the four items below | 下の 4 項目を参照 / See the four items below | documented / テンプレートの確認 |

監査ログの保存先について、次の 4 点を前提にする。

The audit log destination rests on these four points.

- 保存先は `vserver audit create -destination` で指定するパスで、監査対象の SVM の名前空間に既にあるパスでなければならない（documented、[plan-auditing-config-concept.html](https://docs.netapp.com/us-en/ontap/nas-audit/plan-auditing-config-concept.html)）。テンプレートが作るのは保存先のボリュームまでで、監査の設定と有効化は ONTAP CLI で行う。CloudFormation の SVM とボリュームのリソース型（`AWS::FSx::StorageVirtualMachine` / `AWS::FSx::Volume`）のプロパティには監査の設定がない [E-022]。
  The destination is the path given to `vserver audit create -destination`, and it must already exist in the namespace of the audited SVM (documented). The template creates the destination volume only; auditing is configured and enabled with the ONTAP CLI. The CloudFormation resource types for SVMs and volumes (`AWS::FSx::StorageVirtualMachine` / `AWS::FSx::Volume`) have no auditing property [E-022].
- テンプレートが作る `vol_audit`（`/audit`、SnapLock ではない、Snapshot ポリシー `default`）と `vol_snaplock`（`/compliance`、SnapLock Enterprise。パラメーター `EnableSnaplockVolume` を `true` にしたときだけ作る）は、どちらも `svm-audit` にある。上の規則により、どちらも `svm-prod` の監査ログの直接の保存先にはならない。`svm-prod` の保存先として、テンプレートは `vol_audit_prod`（`/audit_prod`、SnapLock ではない、Snapshot ポリシー `default`）を `svm-prod` に作る。
  The template's `vol_audit` (`/audit`, not SnapLock, snapshot policy `default`) and `vol_snaplock` (`/compliance`, SnapLock Enterprise; created only with `EnableSnaplockVolume` set to `true`) both live in `svm-audit`. By the rule above, neither can be the direct destination for `svm-prod` audit logs. As the destination for `svm-prod`, the template creates `vol_audit_prod` (`/audit_prod`, not SnapLock, snapshot policy `default`) in `svm-prod`.
- 改ざんに耐える保管が要る場合の選択肢は 2 つある。(a) 保存先のボリュームで snapshot locking を有効にし、ロック付き Snapshot を取る（[tamperproof-snapshot.md](../ontap-native/tamperproof-snapshot.md)）。(b) ローテーション済みのファイルをクライアントから `vol_snaplock` へコピーして WORM にする。`vol_snaplock` は SnapLock Enterprise で、テンプレートは privileged delete を `PERMANENTLY_DISABLED` にしているが、Legal Hold は Compliance だけの機能なので、保証は Compliance と同じでない（documented、[how-snaplock-works.html](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/how-snaplock-works.html)）。
  Two options exist when tamper-resistant retention is needed. (a) Enable snapshot locking on the destination volume and take locked snapshots. (b) Copy rotated files from a client to `vol_snaplock` and commit them to WORM; it is SnapLock Enterprise with privileged delete set to `PERMANENTLY_DISABLED` by the template, but Legal Hold is a Compliance-only feature, so the guarantee is not the same as Compliance (documented).
- 他の文書で監査ログの保管に触れる場合も、この区別に従う（保存先は監査対象の SVM の中、改ざん耐性は (a) か (b) で別に作る）。
  Other documents that mention audit log retention follow the same distinction: the destination is inside the audited SVM, and tamper resistance is added separately with (a) or (b).

### svm-prod の監査の有効化手順 / Enabling auditing on svm-prod

次の手順は、Storage Stack の作成後に 1 回実行する。監査の作成と有効化のコマンドと既定値は documented（[vserver-audit-create.html](https://docs.netapp.com/us-en/ontap-cli/vserver-audit-create.html)、[file-access-auditing.html](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/file-access-auditing.html)）。記録されるのは SACL が付いたオブジェクトの操作なので、上の表のとおり、監査したいパスに SACL も適用する。`-rotate-limit` の既定値はプラットフォームで違う（cloud optimized platform で 10、それ以外で 0 = すべて保持）ので明示する。`-rotate-limit` と `-retention-duration` は択一で、どちらも 0（`0s`）なら古いファイルを消さない（documented、[vserver-audit-create.html](https://docs.netapp.com/us-en/ontap-cli/vserver-audit-create.html)）。保全の対象の SVM は `-rotate-limit 0` にする。有限の値にすると、ローテーションのたびに最古のファイルが消え、持ち出しの調査で読み取りが多いほど早く消える。保存先のボリュームには変換後のログを置く空き容量が要る（AWS のユーザーガイド）。ボリュームの Snapshot ポリシーは `default` なので、削除されたログファイルの領域は、そのファイルを含む Snapshot が期限切れになるまで解放されない（この上乗せ分は未測定）。

`/audit_prod` は監査対象の SVM の名前空間にあるので、制限しなければ同じ NFS / SMB クライアントから到達できる。NFS ではログを読む端末だけに読み取り専用で許可する export policy を作って `volume modify -vserver svm-prod-dev -volume vol_audit_prod_dev -policy <policy>` で割り当てる（documented、[associate-export-policy-flexvol-task.html](https://docs.netapp.com/us-en/ontap/nfs-config/associate-export-policy-flexvol-task.html)）。SMB では `/audit_prod` に共有を作らないか、共有の ACL をログを読む担当者に限る。

Run the following once after the storage stack is created. The commands and defaults for creating and enabling auditing are documented (vserver-audit-create.html, file-access-auditing.html). Only operations on objects that carry a SACL are recorded, so also apply SACLs to the paths to audit, as stated in the table above. The default of `-rotate-limit` differs by platform (10 on cloud optimized platforms, 0 = keep all elsewhere), so set it explicitly. `-rotate-limit` and `-retention-duration` are mutually exclusive, and 0 (`0s`) for either keeps every file (documented, vserver-audit-create.html). Use `-rotate-limit 0` on an SVM that is subject to preservation. With a finite value, every rotation deletes the oldest file, and the more reads an exfiltration investigation produces, the sooner evidence is deleted. The destination volume needs free space for the converted logs (AWS user guide). The volume's snapshot policy is `default`, so space held by deleted log files is not freed until the snapshots that contain them expire (that extra amount is not measured).

`/audit_prod` is in the namespace of the audited SVM, so the same NFS / SMB clients can reach it unless access is restricted. For NFS, create an export policy that grants read-only access to the hosts that read the logs, and assign it with `volume modify -vserver svm-prod-dev -volume vol_audit_prod_dev -policy <policy>` (documented, associate-export-policy-flexvol-task.html). For SMB, do not create a share on `/audit_prod`, or limit the share ACL to the people who read the logs.

```bash
ssh fsxadmin@<management-ip>

# Destination is the junction path of vol_audit_prod inside svm-prod.
# Preservation target: -rotate-limit 0 keeps every file, so the volume grows
# without an upper bound. Monitor it (see "Capacity rule" below) and size the
# volume (ProductionAuditVolumeSize, default 1024 MiB) for the retention you need.
# A finite limit is possible only if each rotated file is copied out before the
# next rotation: keep rotate-size x (rotate-limit + 1), plus the space snapshots
# hold for rotated-out files, below the volume size.
# The measurements in this repository used -format xml; evtx is the ONTAP default.
vserver audit create -vserver svm-prod-dev -destination /audit_prod \
  -format evtx -rotate-size 100MB -rotate-limit 0
vserver audit enable -vserver svm-prod-dev
vserver audit show -vserver svm-prod-dev -instance
```

### 容量の規則 / Capacity rule

`-rotate-limit 0` では保存先ボリュームが満杯になるまで増え続け、満杯になるとクライアントのアクセスが止まる（Hub の記録、ONTAP 9.18.1P3D1、2 回）。次の規則で防ぐ。しきい値と保持の長さは、この文書が決めない（読者の組織が決める）。

1. 監視: 保存先ボリュームの使用率に CloudWatch のアラームを置く。メトリクスは AWS/FSx 名前空間のボリュームの `StorageCapacityUtilization`（単位は %。統計と定義はファイルシステムの世代で違うので、[Volume metrics](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/volume-metrics.html) で確かめる）。しきい値は、下の見積りの残り日数が、複写と削除に要る日数の 2 倍以上になる値にする（2 倍は、余裕として置いた値で、測定した値ではない。自組織の複写の手順の所要時間から決め直す）。
2. 見積り: 増加量は、保存先に出た変換済みファイルのサイズを 1 日ごとに合計して求める（有効にしてから数日の実測を使う）。残り日数 =（ボリュームのサイズ − 使用中の量 − Snapshot が抱える分）÷ 1 日の増加量。読み取りの多い調査中は増加量が上がるので、調査を始めたら取り直す。
3. 空ける: 古いファイルは、別の場所へ複写して SHA-256 を確認し、取り扱い記録に残してから消す。消しても、そのファイルを含む Snapshot が残る間は領域が戻らない。
4. 有限の `-rotate-limit` を選ぶ場合は、Phase 2 の手順 1 のたびに先に複写する。

With `-rotate-limit 0` the destination volume keeps growing until it is full, and a full volume stops client access (Hub record, ONTAP 9.18.1P3D1, 2 runs). Use the rule below. This runbook does not set the threshold or the retention length; the reader's organisation decides them.

1. Monitor: put a CloudWatch alarm on the destination volume's utilisation. The metric is the volume-level `StorageCapacityUtilization` in the AWS/FSx namespace (percent; statistics and definition differ by file system generation, so check [Volume metrics](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/volume-metrics.html)). Set the threshold so that the remaining days from the estimate below are at least twice the days needed to copy out and delete (the factor 2 is a margin chosen here, not a measured value; set it again from how long your own copy procedure takes).
2. Estimate: take the growth from the sum of converted file sizes per day at the destination, measured over a few days after auditing is enabled. Remaining days = (volume size − used − space held by snapshots) ÷ daily growth. Reads raise the growth during an investigation, so measure again when one starts.
3. Free space: copy old files to another location, confirm their SHA-256, record that in the chain of custody, and only then delete them. Deleting does not return space while a snapshot that contains the file remains.
4. If you choose a finite `-rotate-limit`, copy the files out before each rotation in Phase 2 step 1.

### 記録の有無の確認 / Checking which records exist

Phase 2 に入る前に、次の表で記録が有効だったかを確かめる。無効だった期間は、その経路の読み出しの範囲を、記録からは特定できない。何を失ったかは、判断の記録の `rationale_text` に書く（[ガイド](../ja/forensics-evidence-guide.md#判断の記録の書き方)）。

Before Phase 2, check with the table below whether each record was enabled. For a period when it was not, the extent of reads on that path cannot be identified from records. Write what was lost in the decision record's `rationale_text` ([guide](../en/forensics-evidence-guide.md#writing-the-decision-record)).

| 記録 / Record | 確認 / Check | ないときに言えないこと / What you cannot say without it | 次の手 / Next |
|---|---|---|---|
| ONTAP のファイルアクセス監査 / ONTAP file access auditing | `vserver audit show`。有効にした日時と、SACL か監査 ACE を付けた日時 / when auditing was enabled and when SACLs or audit ACEs were applied | 有効にする前のアクセスと、SACL・監査 ACE を付ける前のファイルのアクセスは残らない / Access before enabling, and access to files before SACLs or audit ACEs were applied, was not recorded | Phase 3 の他の記録（CloudTrail、クライアントの記録）と、IAM と共有の許可の範囲から、読めた範囲の上限を示す / Bound the possible reach from the other records in Phase 3 and from the IAM and share permissions |
| CloudTrail のデータイベント / CloudTrail data events | `aws cloudtrail get-event-selectors --trail-name <trail>`。`AWS::FSx::Volume` などのデータイベントのセレクターがあるか / whether a selector for data events such as `AWS::FSx::Volume` exists | 要求者の IAM プリンシパルが分かるのは、データイベントを有効にしたあとの期間だけ。Event history は管理イベントだけを返す / The requester's IAM principal is known only for the period after data events were enabled; Event history returns management events only | アクセスポイントポリシーと IAM が許可していた主体の一覧を、読めた可能性の範囲として併記する / List the principals the access point policy and IAM allowed as the possible range |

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

入口は 3 つある。SIEM 側の行動分析のアラート（行動分析は SIEM が行う。SIEM への転送は Observability のリポジトリ（FSx-for-ONTAP-Observability-integrations）の範囲）、監査ログで見える読み取りの急増、外部からの連絡（取引先・利用者・第三者）。ARP の検知条件として文書にあるのは書き込み系の挙動で、読み取りだけで発火する条件は読んだ文書にない [E-012]。NFS で 3,000 ファイルを読み取るだけの負荷（サーバーへの読み取り 45,000 回、約 186 MB）では、46 分の観測の間 ARP は反応しなかった。同時にファイルを暗号化した対照のボリュームは、約 10 分で検知された（ONTAP 9.19.1P4、ARP/AI、2026-12-10、1 回）。S3 Access Points 経由の読み取りは試していない。ARP のアラートを待たない。

There are three entry signals: a behavioural alert from the SIEM (the SIEM does the behavioural analysis; forwarding to a SIEM is in the Observability repository, FSx-for-ONTAP-Observability-integrations), a surge of reads visible in the audit log, and an external report from a partner, user or third party. The documented detection conditions of ARP are write-side, and no documented condition fires on reads alone [E-012]. A read-only NFS workload (3,000 files, 45,000 reads at the server, about 186 MB) raised no ARP detection in 46 minutes of observation, while a control volume whose files were encrypted at the same time was detected in about 10 minutes (ONTAP 9.19.1P4, ARP/AI, 2026-12-10, once). Reads through S3 Access Points were not tested. Do not wait for an ARP alert.

## Phase 2: 証拠保全 (Evidence Preservation)

手順は 6 つある（0 から 5）。コマンドは手順の後にまとめて示す。手順 5 は、Phase 4 で管理面の認証情報を変える前に終える（認証情報の変更は、管理面の監査ログに自分たちの操作を足す）。持ち出しが進行中と判断したときは、手順 0・1・4 の複写の開始までを先に行い、封じ込めを始めてから残りを進めてよい。どちらを先にするかは、証拠の保全とサービスの可用性の比較で、組織が決める。ただし管理面の封じ込めは手順 5 のあとにする。

There are six steps (0 to 5); the commands follow the list. Finish step 5 before Phase 4 changes a management-plane credential, because the change adds your own operations to the management audit log. If you judge that exfiltration is still in progress, you may do only the start of the copies in steps 0, 1 and 4 first, begin containment, and continue the rest afterwards. Which comes first is a trade-off between preserving evidence and keeping the service available, and the organisation decides it. Management-plane containment still waits for step 5.

0. 時計を記録する。`cluster date show`（ONTAP）、`chronyc tracking`（クライアント）、`date -u`（操作する端末）の結果を、取り扱い記録の最初の行に残す。管理面の監査ログと EMS の時刻は、クラスタの表示のタイムゾーン（この検証環境では `+09:00`）で返るので、突き合わせの前に UTC へ直す（[ガイドの時刻の突き合わせ](../ja/forensics-evidence-guide.md#時刻の突き合わせ)）。
   Record the clocks. Write the output of `cluster date show` (ONTAP), `chronyc tracking` (client) and `date -u` (the terminal you operate from) as the first line of the chain of custody. The management audit log and EMS return times in the cluster's display time zone (`+09:00` in the verification environment), so convert them to UTC before correlating ([time correlation in the guide](../en/forensics-evidence-guide.md#matching-timestamps-across-sources)).
1. 監査ログを保存先へ出し切る。ONTAP が保存先へ出す前に保持している記録（ステージングの記録）を、ローテーションで変換済みのファイルにする。ステージングの記録はローテーションまで保存先に出ない（手動の `rotate-log` のあとに読めるまで 0.20〜5.65 秒。NFSv3 と NFSv4.1 を各 4 回試し、値が取れた 5 回の範囲。XML）。自動のローテーションの間隔は `-rotate-size` で決まり、小さなワークロードでは満ちるまで長くかかるので、持ち出しの兆候を見る監視は、その間隔だけ遅れる。有限の `-rotate-limit` を選んでいるときは、このローテーションの前に、保存先のファイルをすべて複写する。
   Flush the audit log to its destination by rotating it, so that records ONTAP still holds in staging become converted files. Staged records do not reach the destination until rotation (0.20 to 5.65 seconds to become readable after a manual `rotate-log`: the range of the 5 values obtained from 4 attempts each with NFSv3 and NFSv4.1, XML). The automatic rotation interval follows `-rotate-size`; on a small workload it takes long to fill, so monitoring for signs of exfiltration lags by that interval. If you chose a finite `-rotate-limit`, copy every file at the destination before this rotation.
2. 監査ログの保存先のボリュームと、持ち出しの疑いの対象のデータボリュームの両方で Snapshot を取る。snapshot locking を有効にしているボリュームに限り、ロック付きの Snapshot になる。有効でないボリュームでは保持期間なしの通常の Snapshot になる（documented、[volume-snapshot-create.html](https://docs.netapp.com/us-en/ontap-cli/volume-snapshot-create.html)）。テンプレートの既定の構成ではどのボリュームも snapshot locking を有効にしていないので、ロックを使うには事前の設定が要る（[tamperproof-snapshot.md](../ontap-native/tamperproof-snapshot.md)）。ロックの要否は、[ガイドの判断の表](../ja/forensics-evidence-guide.md#ロック付き-snapshot-を使うかの判断)で決める。
   Take a snapshot of both the audit log destination volume and the data volume under suspicion. A snapshot is locked only on volumes where snapshot locking is enabled; elsewhere it is an ordinary snapshot without retention (documented). The template's default configuration enables snapshot locking on no volume, so locking needs prior setup. Decide whether to lock with the [decision table in the guide](../en/forensics-evidence-guide.md#deciding-whether-to-use-a-locked-snapshot).
3. 確定した監査ログのファイル（保存先の `/audit_prod`）を、読み取り専用の端末から、保存先のボリュームとファイルシステムの外へ複写し、複写の前後の SHA-256 を取り扱い記録に追記する。SHA-256 のマニフェストは、`vol_snaplock`（`/compliance`）を作った構成ではそこにも置く。調査の最後にもう一度 `vserver audit rotate-log` を実行し、手順 2 のあとの監査ログも複写する。マニフェストと取り扱い記録の手順は [Ransomware Recovery Runbook](ransomware-recovery.md) の Phase 3「証拠保全 (Chain of Custody)」と同じなので、ここには複製しない。データボリュームの Snapshot から FlexClone を作って全ファイルの一覧を作る手順は、ガイドの[段階 S1 から S6](../ja/forensics-evidence-guide.md#手順の順序とランブックとの差分)に従う。
   Copy the finalised audit log files (`/audit_prod` at the destination) from a read-only terminal to a place outside the destination volume and the file system, and append the SHA-256 before and after the copy to the chain of custody. Where `vol_snaplock` (`/compliance`) was created, also place the SHA-256 manifest on it. At the end of the investigation, run `vserver audit rotate-log` once more and copy the audit log written after step 2 as well. The manifest and chain-of-custody procedure is the same as Phase 3 of the Ransomware Recovery Runbook and is not duplicated here. For creating a FlexClone from the data volume snapshot and listing every file, follow [steps S1 to S6 of the guide](../en/forensics-evidence-guide.md#order-of-steps-and-differences-from-the-runbooks).
4. CloudTrail の該当期間を保全する。証跡（trail）の有無で手順が分かれる。
   - (a) 証跡がある場合は、配信先の S3 バケットのログファイルとダイジェストを、別アカウントの調査用バケットへ複写する。次の順に進める。
     1. 待つ。ログファイルは `eventTime` から 136.0〜294.0 秒で S3 に作られた（20 群の最小と最大、1 日の観測、上限ではない）。対象期間の終わりから少なくとも 5 分待ち、対象期間を含むダイジェスト（1 時間ごとに作られる）が届くのを待つ。
     2. 検証する。複写の前に、配信元で `aws cloudtrail validate-logs` を実行し、結果を取り扱い記録に残す（documented、[ログファイルの整合性検証](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)）。AWS CLI の検証は、配信された場所のファイルが対象なので、複写先ではなく配信元で使う。
     3. 複写する。読めない期間が残るなら、あとでもう一度複写する。
     4. 一覧を残す。複写後は、ログとダイジェストの SHA-256 の一覧を作って取り扱い記録に追記する。複写先では、配信元で検証した事実と一覧のハッシュで完全性を示す。
   - (b) Event history の `lookup-events` は、証跡がない期間の補助である。過去 90 日の管理イベントだけを、指定した 1 リージョンから返す（documented、[Event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)）。S3 Access Points のデータイベントは出ない。IAM と STS のイベントは `EventSource` を変えて引く。S3 Access Points の要求者が CloudTrail に残るのは、データイベントを記録する設定の証跡がある期間だけである。
   Preserve CloudTrail for the period. The steps depend on whether a trail exists.
   - (a) If a trail exists, copy the log files and digest files from its S3 bucket to an investigation bucket in another account. Proceed in this order.
     1. Wait. Log files appeared in S3 136.0 to 294.0 seconds after the call's `eventTime` (minimum and maximum over 20 groups; one day of observation; not an upper bound). Wait at least 5 minutes after the end of the period, and until the digest file that covers the period (created hourly) has arrived.
     2. Validate. Before copying, run `aws cloudtrail validate-logs` at the delivery location and record the result in the chain of custody (documented, [log file integrity validation](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)). The AWS CLI validates files at the location where CloudTrail delivered them, so use it at the delivery location, not at the copy.
     3. Copy. If a period is still unreadable, copy again later.
     4. List. After copying, make a SHA-256 list of the logs and digests and append it to the chain of custody. At the copy, show integrity by the validation done at the source and by the list's hashes.
   - (b) `lookup-events` on Event history is a supplement for periods without a trail. It returns management events only, for the past 90 days, from the one Region you specify (documented, [Event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)). Data events for S3 Access Points do not appear in it. Query IAM and STS events by changing `EventSource`. The S3 Access Points requester is recorded in CloudTrail only for periods covered by a trail configured to record data events.
5. 管理面の記録を退避する。管理面の監査ログを REST の `GET /api/security/audit/messages` で時間幅を指定して取得し、EMS のイベントのログを `GET /api/support/ems/events` で取得する。どちらも複写し、SHA-256 を取り扱い記録に追記する（この測定が使った取得の方法。ガイドの[管理面を調べるときに見る記録](../ja/forensics-evidence-guide.md#管理面を調べるときに見る記録)）。これらのログが ONTAP 側でいつまで残るかは測っていないので、手順 1 の直後に取る。
   Move the management-plane records out. Fetch the management audit log with REST `GET /api/security/audit/messages` for a time range and the EMS event log with `GET /api/support/ems/events`. Copy both and append their SHA-256 to the chain of custody (the retrieval method used in the measurements; see [what to look at when investigating the management plane](../en/forensics-evidence-guide.md#what-to-look-at-when-investigating-the-management-plane) in the guide). How long ONTAP keeps these logs is not measured, so take them right after step 1.

```bash
ssh fsxadmin@<management-ip>

# Step 0: record the clocks (also run chronyc tracking on the client and date -u on your terminal)
cluster date show

# Step 1: rotate the audit log so staged records are written to the destination
vserver audit rotate-log -vserver svm-prod-dev
# Confirm the audit configuration and the destination path
vserver audit show -vserver svm-prod-dev -instance

# Step 2: snapshots of the audit log destination volume and of the data volume under suspicion
# (locked only when snapshot locking is enabled on that volume)
volume snapshot create -vserver svm-prod-dev -volume vol_audit_prod_dev \
  -snapshot "exfil-evidence-<YYYYMMDD-HHMMSS>" \
  -snaplock-expiry-time "<MM/DD/YYYY HH:MM:SS>"
```

```bash
# Step 4 (a): validate at the delivery location first, after the covering digest has arrived
aws cloudtrail validate-logs --trail-arn <trail-arn> \
  --start-time "<YYYY-MM-DDTHH:MM:SSZ>" --end-time "<YYYY-MM-DDTHH:MM:SSZ>" \
  --region ap-northeast-1

# Step 4 (a): copy log and digest files to the investigation bucket in another account
aws s3 cp --recursive s3://<trail-bucket>/AWSLogs/<account-id>/ s3://<investigation-bucket>/<case-ref>/AWSLogs/ \
  --exclude "*" --include "*/CloudTrail/<region>/<YYYY>/<MM>/<DD>/*" \
  --include "*/CloudTrail-Digest/<region>/<YYYY>/<MM>/<DD>/*"

# Step 4 (b): Event history, management events only, past 90 days, one Region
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
| 管理面 / Management plane | CloudTrail の Amazon FSx API と IAM の操作、ONTAP の管理操作の監査ログ（`security audit log show`）。Phase 2 手順 5 で退避した複写を読む / CloudTrail for Amazon FSx and IAM calls; ONTAP command audit log (read the copy taken in Phase 2 step 5) | FSx API の呼び出しは CloudTrail の `userIdentity`（documented）。ONTAP の REST と CLI の変更は管理面の監査ログの `user` と `location`。ONTAP の REST で作った Snapshot は CloudTrail に現れなかった [E-063]（1 回）。REST の `GET` はどちらにも記録されない（4 回）/ FSx API calls: `userIdentity` in CloudTrail (documented). ONTAP REST and CLI changes: `user` and `location` in the management audit log. A snapshot created through ONTAP REST did not appear in CloudTrail [E-063] (1 run). REST `GET` is recorded in neither (4 runs) | 認証情報の変更とセッションの失効（Phase 4） / Rotate credentials and revoke sessions |

## Phase 4: 封じ込め (Containment)

Phase 2 の保全（特に手順 4 の CloudTrail の複写と手順 5 の管理面の記録の退避）を終えてから封じ込める。封じ込めの操作自体が、管理面の監査ログと CloudTrail に記録を足す。経路ごとに封じ込める。SVM の共有や export-policy に適用される変更は、同じ SVM の業務すべてに影響する。対象を絞れない場合は、影響範囲を業務の担当と合意してから実行する。

Finish the preservation in Phase 2 first (in particular the CloudTrail copy in step 4 and the management-plane records in step 5), because the containment operations themselves add entries to the management audit log and CloudTrail. Contain each path separately. Changes that act on an SVM's shares or export policy affect every workload on that SVM; if the change cannot be narrowed, agree the impact with the workload owners first.

- SMB: AD でアカウントを無効化し、`vserver cifs session close -vserver <svm>` で既存のセッションを閉じる（`vserver cifs session show -vserver <svm>` で対象のセッションがないことを確かめる）。NTFS ボリュームでは name-mapping の deny は SMB アクセスを遮断しない [E-002]。
  SMB: disable the account in AD and close existing sessions with `vserver cifs session close -vserver <svm>` (confirm with `vserver cifs session show -vserver <svm>` that no session of the account remains). On NTFS volumes, a name-mapping deny does not block SMB access [E-002].
- NFS: [Ransomware Recovery Runbook](ransomware-recovery.md) Phase 2 の `quarantine_policy`（export-policy の差し替え）を使う。
  NFS: use the `quarantine_policy` export policy from Phase 2 of the Ransomware Recovery Runbook.
- S3 Access Points: アクセスポイントポリシーを絞る。既存のアクセスポイントのポリシーは S3 のコンソール・CLI・API で変更する（documented、[s3-ap-manage-access-fsxn.html](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/s3-ap-manage-access-fsxn.html)）。加えて、該当する IAM 主体に Deny を付けるか、SCP で止める。CLI の例はこの一覧の後にある。
  S3 Access Points: tighten the access point policy, which is changed for an existing access point with the S3 console, CLI or API (documented). Also attach a Deny to the IAM principals involved, or stop them with an SCP. The CLI example follows this list.
- 管理面: 次の順に進める。
  1. Phase 2 手順 5 の退避を終える。
  2. そのファイルシステムの管理認証情報を使って認証を繰り返す自動の処理（管理面クライアントなど）を一時停止する。
  3. fsxadmin のパスワードを変更する。
  4. Secrets Manager の値を更新する。
  5. 一時停止した処理を再開する。

  古いパスワードで認証を繰り返すと、管理ユーザーがロックされうる。パスワードをコマンドラインやシェル履歴に残さない。IAM ロールの一時認証情報を失効させる（[id_roles_use_revoke-sessions.html](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html)）。
  Management plane: proceed in this order.
  1. Finish the Phase 2 step 5 export.
  2. Pause automated processes that repeat authentication with this file system's management credential (such as management-plane clients).
  3. Change the fsxadmin password.
  4. Update the Secrets Manager value.
  5. Resume the paused processes.

  Repeated authentication with an old password can lock the management user. Do not leave the password on a command line or in shell history. Revoke the IAM role's temporary credentials.

```bash
# S3 Access Points: read the current access point policy
aws s3control get-access-point-policy --account-id 123456789012 --name <access-point-name>

# Replace it with a restrictive policy prepared and reviewed in advance
aws s3control put-access-point-policy --account-id 123456789012 --name <access-point-name> \
  --policy file://restrictive-access-point-policy.json
```

## Phase 5: 引き継ぎと事後対応 (Handoff and Post-Incident)

法務・個人情報の担当へ、期間、経路、対象ボリューム、保全した証拠の場所を渡す。あわせて、次の表の「答えられること」と「答えられない条件」を事実として渡す。通知の要否・時期・方法の判断は法務の判断で、このランブックの範囲の外にある（このランブックはガバナンス指針であり、法的判断ではない）。再発防止として、監査の範囲（SACL を付けるパス）、アクセスポイントの棚卸し、ボリュームの `DataClassification` タグを見直す。

Hand the legal and privacy owners the period, the path, the volumes involved and where the preserved evidence is. Also hand over the facts in the table below: what the records can answer and under what conditions they cannot. Whether, when and how to notify is a legal decision outside this runbook (this runbook is governance guidance, not legal judgement). To prevent a recurrence, review the audit scope (which paths carry SACLs), the access point inventory and the volumes' `DataClassification` tags.

| 渡す事実 / Fact to hand over | 答えられること / What can be answered | 答えられない条件 / Conditions where it cannot be answered |
|---|---|---|
| 期間 / Period | 監査の有効化の時刻以降と、データイベントの記録を有効にした時刻以降 / From when auditing and data-event logging were enabled | それ以前のアクセス。SACL・監査 ACE を付ける前のファイル / Earlier access, and files before SACLs or audit ACEs were applied |
| 読まれたファイル / Files read | NFS と S3 Access Points は ONTAP の監査ログのファイル名と操作。SMB は、オブジェクトごとの最初の読み取りだけ [E-019] / NFS and S3 Access Points: file names and operations in the ONTAP audit log. SMB: only the first read per object [E-019] | SMB の連続した読み取りの回数。NFSv3 の拒否された読み取り。HeadObject と 404（ONTAP の監査ログになく、CloudTrail にある）/ Repeated SMB reads; denied NFSv3 reads; HeadObject and 404 (absent from the ONTAP audit log, present in CloudTrail) |
| 要求者 / Requester | SMB と NFS は監査ログのユーザー名か UID と接続元 IP。S3 Access Points は CloudTrail のデータイベントの IAM プリンシパル / SMB and NFS: user name or UID and client IP in the audit log. S3 Access Points: the IAM principal in CloudTrail data events | S3 Access Points をサービスのロールが呼ぶ構成の最終的な利用者（別の記録が要る）/ The end user when a service role calls the access point (needs another record) |
| 管理面の操作 / Management-plane operations | 変更は管理面の監査ログと CloudTrail | REST の `GET`（4 回とも記録なし）/ REST `GET` (not recorded in 4 runs) |
| 記録が読めるまでの待ち / Wait before records are readable | CloudTrail のログは `eventTime` から 136.0〜294.0 秒（観測、上限ではない）、ダイジェストは 1 時間ごと。ONTAP の監査ログは次のローテーションまで / CloudTrail logs 136.0 to 294.0 seconds after `eventTime` (observed, not an upper bound), digests hourly; the ONTAP audit log until the next rotation | 待ち時間のあいだは、記録がまだないだけで、アクセスがなかったことを意味しない / During the wait, a missing record does not mean there was no access |

通知の要否と期限は、法務の判断で、この表は期限を示さない。国や法令で期限と内容は異なるので、期限の起算点（認識の時点）の記録は、法務の担当と決めて残す。

Whether and by when to notify is a legal decision, and this table gives no deadline. Deadlines and contents differ by jurisdiction and law, so agree with the legal owner on what to record as the point at which the organisation became aware.

## このランブックの対象外 / Out of Scope

SQL インジェクション、API の認可不備、過剰なデータ返却、配布アプリに埋め込まれたキーなど、アプリ・DB 層の問題は、ストレージ層からは観測できない [E-013]。参照先として [AWS WAF](https://docs.aws.amazon.com/waf/latest/developerguide/) と [Amazon Inspector](https://docs.aws.amazon.com/inspector/latest/user/what-is-inspector.html) を置く。

Application and database layer problems, such as SQL injection, broken API authorisation, excessive data in responses and keys embedded in distributed apps, cannot be observed from the storage layer [E-013]. For those, see [AWS WAF](https://docs.aws.amazon.com/waf/latest/developerguide/) and [Amazon Inspector](https://docs.aws.amazon.com/inspector/latest/user/what-is-inspector.html).

## 関連ドキュメント / Related Documents

- [Cyber Resilience Framework Mapping（JA）](../ja/cyber-resilience-framework-mapping.md) / [EN](../en/cyber-resilience-framework-mapping.md): 持ち出し型のシナリオ、ストレージ層の境界 / the exfiltration scenario and the storage-layer boundary
- [Ransomware Recovery Runbook](ransomware-recovery.md)
- [運用上の注意事項 / Operational Considerations](../ja/operational-considerations.md)（[EN](../en/operational-considerations.md)）
- [Security Monitoring Design](../observability/security-monitoring-design.md)
- [AWS Backup Logically Air-Gapped Vault](../data-protection/aws-backup-logically-air-gapped-vault.md)
