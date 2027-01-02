# 削除したことを、あとから示す記録 / Records That Show a Deletion Later

個人データの削除依頼や、保存期間を過ぎたデータの削除では、「いつ、誰が、どのファイルを消したか」を、あとから説明できることが求められます。この文書は、Amazon FSx for NetApp ONTAP（以下 FSx for ONTAP）のボリュームでファイルを削除したときに、どの記録に何が残るかを、初めて読む人向けにまとめます。詳しい測定は [フォレンジックの証跡のガイド](../ja/forensics-evidence-guide.md#アクセスの経路ごとの証跡) にあり、この文書はその入口です。削除したあとにデータが残るコピーの一覧は [削除の依頼と、削除後も残るコピー](deletion-requests-and-retained-copies.md) にあります。法令上、何をどこまで記録すべきかの判断は扱いません。

When you delete personal data on request, or delete data whose retention period has ended, you are often asked to explain later who deleted which file and when. This page is a starting point for first-time readers: it says which record keeps what when you delete a file on a volume of Amazon FSx for NetApp ONTAP (FSx for ONTAP). The detailed measurements are in the [forensics evidence guide](../en/forensics-evidence-guide.md#evidence-by-access-path), and the copies that still hold data after a deletion are listed in [Deletion Requests and the Copies That Remain](deletion-requests-and-retained-copies.md). What the law requires you to record is out of scope.

---

## 日本語 / Japanese

記録の場所、S3 Access Points の経路で残るもの、データイベントを有効にする手順、スナップショットの削除で残るもの、クローンを廃棄したときに残るもの、暗号化消去と廃棄の証明、削除を説明するときに残すものの順に書きます。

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
- FSx の API の `DeleteSnapshot` は、CloudTrail の管理イベントに残りました（2027-01-02）。ただ、削除が戻った要求も同じ形で残るので、完了は一覧の読み直しで確かめます [E-078]。

### クローンを廃棄したときに残るもの

機微データを、本番のボリュームではなく FlexClone（ボリュームの書き込みできる複製）で使わせた場合は、使い終えたクローンを消すことが廃棄になります。次の表は、2027-01-02（UTC）に ap-northeast-1 の第 1 世代の単一 AZ のファイルシステムで、2 GiB の親ボリュームのクローンを 3 回作って廃棄したときの記録です。

| 順 | 操作 | AWS CloudTrail の管理イベント | ONTAP の管理面の監査ログ | 読み直すもの |
|---|---|---|---|---|
| 1 | クローンのアクセスポイントを消す（`DetachAndDeleteS3AccessPoint`） | 残った | 読んでいない | 消したアクセスポイントへの `GetObject` が `AccessDenied` |
| 2 | クローンを消す（`DeleteVolume`） | 残った | 読んでいない | `aws fsx describe-volumes` にクローンが出ない |
| 3 | ONTAP の回復キューからクローンを purge する | 残らない [E-063] | `POST` が結果（成功か `error`）つきで残った | `GET /api/private/cli/volume/recovery-queue` に名前が出ない |
| 4 | クローンの元にした親のスナップショットを消す（`DeleteSnapshot`） | 残った | 読んでいない | 30 秒以上待ってから `describe-snapshots` が `SnapshotNotFound` |

- 回復キューは、削除したボリュームを一定時間残す ONTAP の仕組みです。NetApp の文書では、既定で 12 時間以上残ります（[Protection against accidental volume deletion](https://docs.netapp.com/us-en/ontap/volumes/protection-accidental-volume-deletion-concept.html)）。FSx の API でクローンを消しても、3 回ともキューに残りました。
- purge は、`POST /api/private/cli/volume/recovery-queue/purge?privilege_level=advanced` で受け付けられ、3.4 秒以内にキューから消えました（2 回）。`privilege_level=advanced` がないと、応答は空の `{}` で、何も消えませんでした [E-077]。
- purge の前に送った親のスナップショットの `DeleteSnapshot` は、応答が `DELETING` のまま、30 秒後に `AVAILABLE` に戻りました（1 回）。CloudTrail の記録は、戻った要求も成功した要求も、どちらもエラーなしで、区別がつきませんでした [E-078]。手順 4 の完了は、CloudTrail ではなく、読み直しの結果で確かめます。
- クローンのアクセスポイントからは、クローンの元にした親のスナップショットが `.snapshot/<名前>/<パス>` で読めました（1 回）[E-079]。クローンの中でマスキングしたデータも、元の内容はこのキーで読めます。

### 暗号化消去と、廃棄の証明

記憶媒体を廃棄するときは、物理的な破壊や上書きを行い、その作業の証明書を残してきました。クラウドでは利用者が媒体に触れないので、暗号化消去（データを暗号化した鍵を消し、データを復元できなくする方法）と、その記録で消去を示します。ここでは、公的な資料の考え方、オンプレミスの ONTAP の仕組みと NetApp の取り組み、FSx for ONTAP での事情の順に書きます。

#### 総務省の補足資料の考え方

総務省の「地方公共団体における情報セキュリティポリシーに関するガイドライン」の、機器の廃棄とデータ消去の補足資料（令和 8 年 3 月）は、クラウドのデータの暗号化消去について、次の点を挙げています（[補足資料](https://www.soumu.go.jp/main_content/001066789.pdf)の 30〜31 頁、2027-01-03 に確認）。

- データを保存する前に、保存先の暗号化を有効にしておく。
- 鍵を消すときは、鍵のバックアップも消す。
- 次の項目を記録に残す: 鍵の ID、鍵の種類、削除の操作日時、削除を実行した主体、削除の完了日時、削除の状態、対象データの識別子、ログの完全性の情報。

同じ資料は、参考として ADEC（データ適正消去実行証明協議会。データ消去の技術基準を作り、消去の実行を第三者として証明する団体）のガイドラインを挙げています。

#### オンプレミスの ONTAP の暗号化消去

オンプレミスの ONTAP には、暗号化消去にあたる仕組みが 2 つあります。

| 仕組み | 消す単位 | 何をするか | 出典 |
|---|---|---|---|
| NetApp Storage Encryption（NSE、自己暗号化ドライブ）の sanitize | ドライブ | `storage encryption disk sanitize` が、ドライブの暗号鍵を新しい乱数に変え、ドライブのデータを読めなくする | [Sanitize a FIPS drive or SED](https://docs.netapp.com/us-en/ontap/encryption-at-rest/sanitize-fips-drive-sed-task.html) |
| NetApp Volume Encryption（NVE、ボリューム単位の暗号化）のセキュアパージ | 削除済みのファイル | 残りのデータを新しい鍵で暗号化し直し、古い鍵を消して、削除済みのファイルのデータを媒体から復元できなくする。ONTAP 9.4 以降、鍵は KMIP サーバー（外部の鍵管理サーバー）で管理する。FlexVol では、既定でスナップショットもすべて削除される | [Secure purge](https://docs.netapp.com/us-en/ontap/encryption-at-rest/secure-purge-data-encrypted-volume-concept.html) |

#### NetApp の消去技術認証と、自治体との実証実験

日本では、ONTAP の消去の仕組みに、第三者の認証と証明書を組み合わせる取り組みが発表されています。

- 2020 年 12 月に、ONTAP は ADEC の「消去技術認証」を取得しました。発表によると、エンタープライズ向けのストレージ関連製品では初めての取得です。2021 年には、ネットアップとワンビが、ONTAP と OneBe Storage LCM を連携させ、ONTAP の消去の実行履歴から ADEC の認証局がデータ消去実行証明書を発行する仕組みを発表しました（[2021 年の発表](https://prtimes.jp/main/html/rd/p/000000027.000047898.html)）。
- 2023 年 3 月には、長野県塩尻市、ネットワンシステムズ、ネットアップ、ワンビ、ADEC が、クラウドのデータを想定した暗号化鍵の消去の実証実験の結果を発表しました（[2023 年の発表](https://www.atpress.ne.jp/news/348193)、[ネットアップの掲載](https://www.netapp.com/ja/newsroom/press-releases/news-rel-20230317-472307/)）。発表の内容は次のとおりです。

| 項目 | 内容 |
|---|---|
| 時期と場所 | 令和 4 年 10〜11 月。ガバメントクラウド先行事業の事業者のデータセンターに、ネットアップの検証用ストレージ（FAS）を置いた |
| 対象 | 仮想の塩尻市、仮想の B 市などのテナントを作り、仮想の住民データを置いた |
| 手順 | (1) ボリューム暗号化を外部の KMIP サーバー（タレスの CipherTrust Manager）と連携する。(2) 暗号化したボリュームと、暗号化しないボリュームを、別の物理ディスクに作る。(3) 両方に仮想の住民データを書く。(4) 暗号化したボリュームの鍵を消す |
| 第三者の確認 | データの復旧と解析を専門とする企業（アイフォレンセ日本データ復旧研究所）が物理 HDD を調べ、鍵を消した側だけが復元できないことを確かめた。ADEC が、この消去が適正だと認証した |
| 発表された結論 | FIPS 140 などで定める鍵の管理と組み合わせて、NIST SP800-88 Rev.1 の暗号化消去の基準に適合することが示された。消去の実行履歴を ADEC の認証局に送り、データ消去実行証明書が発行される |

塩尻市は、前の年度にもデータ消去の実証を行っており、この実証はマルチテナントのデータセンターを想定したものだと述べています。どちらも、オンプレミスの ONTAP（FAS）での実証です。

#### FSx for ONTAP での暗号化消去

FSx for ONTAP では、記憶媒体と暗号鍵の扱いがオンプレミスと違います。

| 観点 | FSx for ONTAP での事情 | 出典 |
|---|---|---|
| 記憶媒体の廃棄 | 媒体は AWS が管理し、使い終えた媒体を NIST 800-88 の手法で廃棄すると AWS が書いている | [AWS のデータセンターの説明](https://aws.amazon.com/trust-center/data-center/data-layer/) |
| 暗号鍵の単位 | ファイルシステムとそのバックアップを 1 つの KMS キー（AWS Key Management Service の暗号鍵）で暗号化する。キーの削除は、ファイルシステム全体とバックアップにかかる | [Data encryption in FSx for ONTAP](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/encryption-at-rest.html) |
| キーの削除 | 削除の前に 7〜30 日の待機期間がある。削除は取り消せない。削除の予約と実際の削除は CloudTrail に残る | [Delete an AWS KMS key](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)（2027-01-03 に確認） |
| キーを消したあとの FSx for ONTAP | FSx のユーザーガイドの暗号化のページに、記述は見つからなかった（2027-01-02） | [Data encryption in FSx for ONTAP](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/encryption-at-rest.html) |
| NVE とセキュアパージ | NVE は FSx for ONTAP でも使え、鍵を SVM ごとに分けられる [E-062]。セキュアパージを FSx for ONTAP で使えるかは、AWS と NetApp の文書に記述が見つからず、確かめていない | [NetApp Community](https://community.netapp.com/community/discussion/461606/encryption-options-for-amazon-fsx-for-netapp-ontap) |

総務省の補足資料が挙げる記録の項目は、FSx for ONTAP では次の場所から取れます。

- 鍵の ID と種類: `aws kms describe-key` の `KeyId` と `KeyManager`（カスタマーマネージドキーなら `CUSTOMER`）。
- 削除の操作日時と実行した主体: CloudTrail の `ScheduleKeyDeletion` の `eventTime` と `userIdentity`。
- 削除の完了日時と状態: CloudTrail の `DeleteKey` の記録と、`describe-key` の `KeyState`（待機中は `PendingDeletion`）。
- 対象データの識別子: キーで暗号化したファイルシステムとバックアップの ID。
- ログの完全性: CloudTrail のログファイルの整合性の検証（[Validating CloudTrail log file integrity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)）。

このため、FSx for ONTAP では、廃棄の単位で手段が分かれます。1 ファイルの削除依頼には、そのファイルを含むスナップショットをすべて消し、上の記録を残します。使い終えたクローンには、この文書の「クローンを廃棄したときに残るもの」の手順を使います。ファイルシステムごと廃棄するときは、ファイルシステムとバックアップを削除し、KMS キーの削除を予約して、それぞれの記録を残します。キーの削除は取り消せないので、同じキーで暗号化した他のリソースがないことを先に確かめます。

### 削除を説明するときに残すもの

次の項目を、削除の作業記録として残します。

1. 削除の依頼を受けた日時と、対象のファイルのパス
2. ファイルを削除した日時と、CloudTrail のデータイベントの `DeleteObject`（または ONTAP のファイルアクセス監査の記録）
3. そのファイルを含むスナップショットの名前と、削除した日時（CloudTrail の管理イベント、または ONTAP の管理面の監査ログ）
4. バックアップなど、スナップショット以外のコピーの期限（[削除の依頼と、削除後も残るコピー](deletion-requests-and-retained-copies.md#削除後もデータを持つコピーの一覧--copies-that-hold-data-after-deletion) の表）
5. クローンで使わせた場合は、クローンの廃棄の各段の記録と、最後に読み直した結果（「クローンを廃棄したときに残るもの」の表）

---

## English

The sections below cover where records are kept, what the S3 Access Points path keeps, how to turn on data events, what deleting a snapshot keeps, what disposing of a clone keeps, crypto-erasure and proof of disposal, and what to keep when you explain a deletion.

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
- A `DeleteSnapshot` through the FSx API was recorded in CloudTrail management events (2027-01-02). But a request whose deletion reverted is recorded in the same form, so confirm completion by reading the list back [E-078].

### What disposing of a clone keeps

If you let people use sensitive data on a FlexClone (a writable copy of a volume) instead of the production volume, disposal means deleting the finished clone. The next table is the record of creating and disposing of a clone of a 2 GiB parent volume 3 times, on 2027-01-02 (UTC), on a first-generation Single-AZ file system in ap-northeast-1.

| Order | Operation | AWS CloudTrail management events | ONTAP management audit log | What to read back |
|---|---|---|---|---|
| 1 | Remove the clone's access point (`DetachAndDeleteS3AccessPoint`) | Recorded | Not read | `GetObject` through the removed access point returns `AccessDenied` |
| 2 | Delete the clone (`DeleteVolume`) | Recorded | Not read | The clone is absent from `aws fsx describe-volumes` |
| 3 | Purge the clone from the ONTAP recovery queue | Not recorded [E-063] | The `POST` was recorded with its result (success or `error`) | The name is absent from `GET /api/private/cli/volume/recovery-queue` |
| 4 | Delete the parent snapshot the clone was made from (`DeleteSnapshot`) | Recorded | Not read | After waiting at least 30 seconds, `describe-snapshots` returns `SnapshotNotFound` |

- The recovery queue is the ONTAP mechanism that keeps deleted volumes for a while. The NetApp documentation says it keeps them for at least 12 hours by default ([Protection against accidental volume deletion](https://docs.netapp.com/us-en/ontap/volumes/protection-accidental-volume-deletion-concept.html)). After I deleted the clone with the FSx API, it stayed in the queue all 3 times.
- `POST /api/private/cli/volume/recovery-queue/purge?privilege_level=advanced` accepted the purge, and the entry left the queue within 3.4 seconds (twice). Without `privilege_level=advanced`, the reply was an empty `{}` and nothing was removed [E-077].
- A `DeleteSnapshot` on the parent snapshot sent before the purge replied `DELETING`, and the snapshot was `AVAILABLE` again 30 seconds later (once). In CloudTrail, the reverted request and the successful one both had no error and could not be told apart [E-078]. Confirm step 4 by reading back the result, not from CloudTrail.
- Through the clone's access point, the parent snapshot the clone was made from was readable at `.snapshot/<name>/<path>` (once) [E-079]. Even if you mask data inside the clone, the original contents are readable at this key.

### Crypto-erasure and proof of disposal

When storage media are retired, people have destroyed or overwritten them and kept a certificate of the work. In the cloud you do not touch the media, so you show erasure with crypto-erasure (deleting the key that encrypted the data, so the data is no longer recoverable) and its records. This section covers a public guideline, the mechanisms of on-premises ONTAP and NetApp's work in Japan, and how FSx for ONTAP differs, in that order.

#### The approach in the Japanese ministry's supplement

The supplement on equipment disposal and data erasure (March 2026) to the "Guidelines for Information Security Policies in Local Governments" of Japan's Ministry of Internal Affairs and Communications lists these points for crypto-erasure of cloud data ([the supplement](https://www.soumu.go.jp/main_content/001066789.pdf), in Japanese, pp. 30–31, checked on 2027-01-03):

- Turn on encryption of the storage before you store the data.
- When you delete a key, also delete its backups.
- Record these items: the key ID, the key type, when the deletion was requested, who ran it, when it completed, the deletion status, the identifiers of the target data, and information on log integrity.

The same supplement refers to the guideline of ADEC (データ適正消去実行証明協議会, a Japanese association that sets technical criteria for data erasure and certifies, as a third party, that an erasure was carried out).

#### Crypto-erasure in on-premises ONTAP

On-premises ONTAP has two mechanisms that correspond to crypto-erasure.

| Mechanism | Unit erased | What it does | Source |
|---|---|---|---|
| Sanitize with NetApp Storage Encryption (NSE, self-encrypting drives) | Drive | `storage encryption disk sanitize` changes the drive's encryption key to a new random value, so the drive's data can no longer be read | [Sanitize a FIPS drive or SED](https://docs.netapp.com/us-en/ontap/encryption-at-rest/sanitize-fips-drive-sed-task.html) |
| Secure purge with NetApp Volume Encryption (NVE, per-volume encryption) | Deleted files | Re-encrypts the remaining data with a new key and deletes the old key, so the data of deleted files is no longer recoverable from the media. ONTAP 9.4 and later; keys are managed by a KMIP server (an external key manager). On FlexVol volumes, all snapshots are deleted by default | [Secure purge](https://docs.netapp.com/us-en/ontap/encryption-at-rest/secure-purge-data-encrypted-volume-concept.html) |

#### NetApp's erasure certification and a demonstration with a Japanese city

In Japan, NetApp and its partners have announced work that combines ONTAP's erasure with third-party certification and certificates.

- In December 2020, ONTAP obtained ADEC's erasure technology certification. According to the announcement, it was the first enterprise storage product to do so. In 2021, NetApp and OneBe announced a combination of ONTAP and OneBe Storage LCM in which ADEC's certification authority issues a data erasure certificate from ONTAP's erasure execution history ([the 2021 announcement](https://prtimes.jp/main/html/rd/p/000000027.000047898.html), in Japanese).
- In March 2023, Shiojiri City (Nagano), Net One Systems, NetApp, OneBe and ADEC announced the results of a demonstration of deleting encryption keys for data assumed to be in the cloud ([the 2023 announcement](https://www.atpress.ne.jp/news/348193), in Japanese; [NetApp's copy](https://www.netapp.com/ja/newsroom/press-releases/news-rel-20230317-472307/)). The announcement describes the following.

| Item | Details |
|---|---|
| When and where | October to November 2022. A NetApp test storage system (FAS) was placed in the data center of a company taking part in Japan's government cloud pilot |
| Target | Tenants for a virtual Shiojiri City, a virtual City B and others, holding virtual resident data |
| Steps | (1) Connect volume encryption to an external KMIP server (Thales CipherTrust Manager). (2) Create an encrypted volume and an unencrypted volume on separate physical disks. (3) Write virtual resident data to both. (4) Delete the key of the encrypted volume |
| Third-party checks | A company that specializes in data recovery and analysis (アイフォレンセ日本データ復旧研究所) examined the physical HDDs and confirmed that only the key-deleted side could not be recovered. ADEC certified that this erasure was appropriate |
| Stated conclusion | Combined with key management as defined in FIPS 140 and similar standards, it was shown to meet the NIST SP800-88 Rev.1 criteria for cryptographic erase. The erasure execution history is sent to ADEC's certification authority, which issues a data erasure certificate |

The city says it had run a data erasure demonstration in the previous fiscal year too, and that this one assumed a multi-tenant data center. Both were on on-premises ONTAP (FAS).

#### Crypto-erasure in FSx for ONTAP

In FSx for ONTAP, media and keys are handled differently from on premises.

| Aspect | How it is in FSx for ONTAP | Source |
|---|---|---|
| Media disposal | AWS manages the media and says it retires them with NIST 800-88 techniques | [AWS data center controls](https://aws.amazon.com/trust-center/data-center/data-layer/) |
| Key scope | One KMS key (an AWS Key Management Service key) encrypts the file system and its backups. Deleting the key affects the whole file system and its backups | [Data encryption in FSx for ONTAP](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/encryption-at-rest.html) |
| Key deletion | A waiting period of 7 to 30 days comes first. Deletion is irreversible. CloudTrail records both the scheduling and the actual deletion | [Delete an AWS KMS key](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html) (checked on 2027-01-03) |
| FSx for ONTAP after the key is deleted | I found no description on the encryption page of the FSx user guide (2027-01-02) | [Data encryption in FSx for ONTAP](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/encryption-at-rest.html) |
| NVE and secure purge | NVE can be used on FSx for ONTAP, with keys separated per SVM [E-062]. I found no statement in AWS or NetApp documentation on whether secure purge can be used on FSx for ONTAP, and I did not check it | [NetApp Community](https://community.netapp.com/community/discussion/461606/encryption-options-for-amazon-fsx-for-netapp-ontap) |

In FSx for ONTAP, the items the supplement asks you to record come from these places:

- Key ID and type: `KeyId` and `KeyManager` (`CUSTOMER` for a customer managed key) in `aws kms describe-key`.
- When the deletion was requested and who ran it: `eventTime` and `userIdentity` of the `ScheduleKeyDeletion` event in CloudTrail.
- When it completed and its status: the `DeleteKey` record in CloudTrail, and `KeyState` in `describe-key` (`PendingDeletion` while waiting).
- Identifiers of the target data: the IDs of the file system and backups encrypted with the key.
- Log integrity: CloudTrail log file integrity validation ([Validating CloudTrail log file integrity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)).

So in FSx for ONTAP, the means depends on what you dispose of. For a deletion request for one file, delete every snapshot that contains the file and keep the records above. For a finished clone, use the steps in "What disposing of a clone keeps" on this page. To dispose of a whole file system, delete the file system and its backups, schedule deletion of the KMS key, and keep the record of each. Because key deletion is irreversible, first confirm that no other resource is encrypted with the same key.

### What to keep when you explain a deletion

Keep these items as the work record of the deletion:

1. When the request arrived, and the path of the file
2. When the file was deleted, with the `DeleteObject` data event in CloudTrail (or the ONTAP file access audit record)
3. The names of the snapshots that contained the file, and when they were deleted (CloudTrail management events or the ONTAP management audit log)
4. The expiry of copies other than snapshots, such as backups (the table in [Deletion Requests and the Copies That Remain](deletion-requests-and-retained-copies.md#削除後もデータを持つコピーの一覧--copies-that-hold-data-after-deletion))
5. If you let people use a clone, the record of each disposal step and the results you read back at the end (the table in "What disposing of a clone keeps")
