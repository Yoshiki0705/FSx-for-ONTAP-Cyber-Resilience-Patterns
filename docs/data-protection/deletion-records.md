# 削除したことを、あとから示す記録 / Records That Show a Deletion Later

個人データの削除依頼や、保存期間を過ぎたデータの削除では、「いつ、誰が、どのファイルを消したか」を、あとから説明できることが求められます。この文書は、Amazon FSx for NetApp ONTAP（以下 FSx for ONTAP）のボリュームでファイルを削除したときに、どの記録に何が残るかを、初めて読む人向けにまとめます。詳しい測定は [フォレンジックの証跡のガイド](../ja/forensics-evidence-guide.md#アクセスの経路ごとの証跡) にあり、この文書はその入口です。削除したあとにデータが残るコピーの一覧は [削除の依頼と、削除後も残るコピー](deletion-requests-and-retained-copies.md) にあります。法令上、何をどこまで記録すべきかの判断は扱いません。

When you delete personal data on request, or delete data whose retention period has ended, you are often asked to explain later who deleted which file and when. This page is a starting point for first-time readers: it says which record keeps what when you delete a file on a volume of Amazon FSx for NetApp ONTAP (FSx for ONTAP). The detailed measurements are in the [forensics evidence guide](../en/forensics-evidence-guide.md#evidence-by-access-path), and the copies that still hold data after a deletion are listed in [Deletion Requests and the Copies That Remain](deletion-requests-and-retained-copies.md). What the law requires you to record is out of scope.

---

## 日本語 / Japanese

記録の場所、S3 Access Points の経路で残るもの、データイベントを有効にする手順、スナップショットの削除で残るもの、削除を説明するときに残すものの順に書きます。

### 記録を残す場所の全体像

ファイルの削除は、使う経路で記録の場所が変わります。経路は次の 3 つです。

| 経路 | 例 | 記録が残る場所 |
|---|---|---|
| S3 Access Points（ボリュームのデータを S3 API で扱う機能） | `aws s3api delete-object` | AWS CloudTrail のデータイベント、ONTAP のファイルアクセス監査 |
| NFS、SMB（ファイル共有のプロトコル） | Linux の `rm`、Windows のエクスプローラー | ONTAP のファイルアクセス監査 |
| スナップショットの削除（管理の操作） | `aws fsx delete-snapshot`、ONTAP の CLI や REST API | FSx の API なら CloudTrail の管理イベント、ONTAP の操作なら ONTAP の管理面の監査ログ |

用語:

- AWS CloudTrail: AWS の API 呼び出しを記録するサービスです。
- データイベント: CloudTrail が記録する、オブジェクトの読み書きの記録です。既定では記録されないので、trail（ログの配信設定）を作って有効にします。
- 管理イベント: リソースの作成や削除などの記録です。
- ONTAP のファイルアクセス監査: ONTAP が、ボリュームのファイル操作をログに書く機能です。

### S3 Access Points の経路で残るもの

2 つの記録は、残る項目が違います。両方を合わせて使います。

| 記録 | 残るもの | 残らないもの |
|---|---|---|
| CloudTrail のデータイベント | 要求した IAM の利用者やロールの ARN、送信元 IP、キー（ファイルのパス）、結果（成功、`NoSuchKey`、`AccessDenied`） | 呼び出したアプリケーションの先にいる利用者（アプリケーションが 1 つのロールで呼ぶ場合） |
| ONTAP のファイルアクセス監査 | ファイル名、操作の種類 | 要求した利用者 [E-018] |

削除したファイルを、スナップショットの `.snapshot/<スナップショット名>/<パス>` から読もうとした要求も、CloudTrail のデータイベントに `GetObject` として残りました。読めた場合も、拒否された場合も残りました（2027-01-01、ap-northeast-1、1 回。[削除の依頼と、削除後も残るコピー](deletion-requests-and-retained-copies.md#2-回目の測定2027-01-01-second-measurement-2027-01-01)）。削除依頼のあとに、消したはずのファイルを読もうとした要求を見つけるには、キーが `.snapshot/` で始まる `GetObject` を探します。

S3 Access Points 経由の操作は、FPolicy（ONTAP のファイル操作の通知機能）には届きません [E-015]。

### データイベントを有効にする手順

1. CloudTrail の trail を作ります（手順は [Creating a trail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-create-and-update-a-trail.html)）。
2. 高度なイベントセレクターで、`eventCategory` を `Data` にし、`resources.type` を指定します。2027-01-01 の測定では、`AWS::S3::AccessPoint` だけを指定した trail に、アクセスポイント経由の `PutObject`、`GetObject`、`DeleteObject` が記録されました。2026-08-29 の別の測定の記録は、`AWS::S3::Object` を指定する形を書いています。2 つの結果の違いは調べていないので、trail を作ったら、使い捨てのファイルで 1 回読み書きし、記録されることを確かめます。
3. データイベントは、記録したイベントの数に応じて課金されます。[AWS CloudTrail の料金](https://aws.amazon.com/cloudtrail/pricing/)で、1 日に読み書きする回数から見積もります。

### スナップショットの削除で残るもの

削除依頼に応えるには、ファイルだけでなく、そのファイルを含むスナップショットも削除します。

- FSx の API（`aws fsx delete-snapshot` やコンソール）で削除した場合は、CloudTrail の管理イベントに残ります。AWS の文書は、FSx の API の呼び出しはすべて CloudTrail に記録されると書いています（[Monitoring FSx for ONTAP API Calls with AWS CloudTrail](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/logging-using-cloudtrail-win.html)、2027-01-03 に確認）。
- ONTAP の REST API や CLI で操作した場合は、CloudTrail の管理イベントに残りません [E-063]。ONTAP の管理面の監査ログを見ます（[フォレンジックの証跡のガイド](../ja/forensics-evidence-guide.md#管理面を調べるときに見る記録)）。
- スナップショットの削除そのものの記録は、この文書のために測っていません。

### 削除を説明するときに残すもの

次の 4 つを、削除の作業記録として残します。

1. 削除の依頼を受けた日時と、対象のファイルのパス
2. ファイルを削除した日時と、CloudTrail のデータイベントの `DeleteObject`（または ONTAP のファイルアクセス監査の記録）
3. そのファイルを含むスナップショットの名前と、削除した日時（CloudTrail の管理イベント、または ONTAP の管理面の監査ログ）
4. バックアップなど、スナップショット以外のコピーの期限（[削除の依頼と、削除後も残るコピー](deletion-requests-and-retained-copies.md#削除後もデータを持つコピーの一覧--copies-that-hold-data-after-deletion) の表）

---

## English

The sections below cover where records are kept, what the S3 Access Points path keeps, how to turn on data events, what deleting a snapshot keeps, and what to keep when you explain a deletion.

### Where records are kept

Where a deletion is recorded depends on the path you use. There are three paths.

| Path | Example | Where the record is kept |
|---|---|---|
| S3 Access Points (the feature that exposes volume data through the S3 API) | `aws s3api delete-object` | AWS CloudTrail data events, ONTAP file access auditing |
| NFS and SMB (file-sharing protocols) | `rm` on Linux, File Explorer on Windows | ONTAP file access auditing |
| Deleting a snapshot (a management operation) | `aws fsx delete-snapshot`, the ONTAP CLI or REST API | CloudTrail management events for the FSx API; the ONTAP management audit log for ONTAP operations |

Terms:

- AWS CloudTrail: the AWS service that records API calls.
- Data events: CloudTrail records of object reads and writes. They are not recorded by default; you create a trail (a log delivery setting) and turn them on.
- Management events: records of operations such as creating or deleting resources.
- ONTAP file access auditing: the ONTAP feature that writes file operations on a volume to a log.

### What the S3 Access Points path keeps

The two records keep different items. Use them together.

| Record | What it keeps | What it does not keep |
|---|---|---|
| CloudTrail data events | The ARN of the requesting IAM user or role, the source IP, the key (file path), and the result (success, `NoSuchKey`, `AccessDenied`) | The end user behind an application that calls with one role |
| ONTAP file access auditing | The file name and the operation type | The requester [E-018] |

A request that tried to read a deleted file from a snapshot, at `.snapshot/<snapshot name>/<path>`, was also recorded as a `GetObject` data event, both when the read succeeded and when it was denied (2027-01-01, ap-northeast-1, once; see [Deletion Requests and the Copies That Remain](deletion-requests-and-retained-copies.md#2-回目の測定2027-01-01-second-measurement-2027-01-01)). To find a request that tried to read a file after its deletion request was completed, look for `GetObject` events whose key starts with `.snapshot/`.

Operations through S3 Access Points do not reach FPolicy, the ONTAP file-operation notification feature [E-015].

### Turning on data events

1. Create a CloudTrail trail (see [Creating a trail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-create-and-update-a-trail.html)).
2. In an advanced event selector, set `eventCategory` to `Data` and choose a `resources.type`. In the 2027-01-01 measurement, a trail that selected only `AWS::S3::AccessPoint` recorded `PutObject`, `GetObject` and `DeleteObject` through the access point. The record of a separate measurement on 2026-08-29 describes selecting `AWS::S3::Object`. I did not investigate the difference, so after you create the trail, read and write one throwaway file and confirm that it is recorded.
3. Data events are charged by the number of events recorded. Estimate from how many reads and writes you expect per day, using [AWS CloudTrail pricing](https://aws.amazon.com/cloudtrail/pricing/).

### What deleting a snapshot keeps

To satisfy a deletion request, you delete not only the file but also the snapshots that contain it.

- If you delete through the FSx API (`aws fsx delete-snapshot` or the console), the deletion appears in CloudTrail management events. The AWS documentation says all Amazon FSx API calls are logged by CloudTrail ([Monitoring FSx for ONTAP API Calls with AWS CloudTrail](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/logging-using-cloudtrail-win.html), checked on 2027-01-03).
- If you operate through the ONTAP REST API or CLI, the operation does not appear in CloudTrail management events [E-063]. Look at the ONTAP management audit log instead (see the [forensics evidence guide](../en/forensics-evidence-guide.md#what-to-look-at-when-investigating-the-management-plane)).
- I did not measure the record of a snapshot deletion itself for this page.

### What to keep when you explain a deletion

Keep these four items as the work record of the deletion:

1. When the request arrived, and the path of the file
2. When the file was deleted, with the `DeleteObject` data event in CloudTrail (or the ONTAP file access audit record)
3. The names of the snapshots that contained the file, and when they were deleted (CloudTrail management events or the ONTAP management audit log)
4. The expiry of copies other than snapshots, such as backups (the table in [Deletion Requests and the Copies That Remain](deletion-requests-and-retained-copies.md#削除後もデータを持つコピーの一覧--copies-that-hold-data-after-deletion))
