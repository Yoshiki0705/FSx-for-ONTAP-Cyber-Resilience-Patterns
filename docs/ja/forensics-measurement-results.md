# S3 Access Points と NFS の操作の証跡は、経路と操作によって記録が残るログソースが分かれ、ログ間の時刻の差もログの組ごとに異なった（1 台の検証用ファイルシステムの sample run）

> **概要**: Amazon FSx for NetApp ONTAP の 5 つの測定（S3 Access Points の経路、NFS のファイルアクセス監査、管理面の監査と EMS、時刻の突き合わせ、データ側の証拠保全）について、どのログソースにどの操作が記録されるか、その時刻の差、保全の所要時間を、東京リージョンの検証用ファイルシステム 1 台で測った結果をまとめる。どの値も特定の環境での sample run で、本番の見積りではない。この文書は、法務、コンプライアンス、規制上の判断を示さない。復旧時間の測定は[復旧の測定結果](recovery-measurement-results.md)にある。

## 結論（測ったことと測らなかったこと）

測ったのは次の 5 つである。1 台のファイルシステム（第 1 世代、SINGLE_AZ_1、スループット容量 128 MBps、ONTAP 9.19.1P4）で、同じ構成を直列に 4 回ずつ測った（例外は各表の試行数に書いた）。

- FM1: S3 Access Points 経由の操作が、CloudTrail のデータイベントと ONTAP のファイルアクセス監査ログに、どう記録されるか
- FM2: NFSv3 と NFSv4.1 の操作が、ONTAP のファイルアクセス監査ログに記録されるか、要求者の UID と接続元 IP が入るか
- FM3: 管理面の操作と、AWS の制御面の操作が、どのログソースに残るか。管理ログインの記録と EMS
- FM4: ログソースごとの時刻の分解能と、同じ操作を記録する 2 つのログの時刻の差
- FM5: 証拠保全の通しの所要時間、改ざんの検出、クローンのある Snapshot の削除の拒否、取り扱い記録のハッシュの外部への固定

主な観測は次のとおりである。環境と回数は後の節の表に書いた。

- 試験した 10 種類の S3 Access Points の操作は、UNIX と NTFS の 2 構成のどちらでも、CloudTrail に 4<!-- p6:fm1-ap-probe-put-unix-s3-access-point:n --> 回とも記録された（DeleteObject は 1 回の計画に 2 度含むため 8<!-- p6:fm1-ap-probe-delete-unix-s3-access-point:n --> 回）。ONTAP の監査ログに記録があったのは、書き込み、読み取り、一覧、削除である。HeadObject、キーのない GetObject、IAM で拒否された GetObject は、ONTAP の監査ログに 4<!-- p6:fm1-ap-probe-head-unix-s3-access-point:n --> 回とも記録がなかった。
- CloudTrail の eventTime から、ログファイルが S3 に作られるまでの時間は、136.0<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:min --> 秒から 294.0<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point@cloudtrail_delivery_seconds:max --> 秒だった（20 群の最小と最大）。
- NFSv3 と NFSv4.1 のどちらでも、作成、書き込み、読み取り、名前変更、削除は ONTAP の監査ログに記録され、記録には UID と接続元 IP が入った。`chmod`、`chown`、`stat` は 4<!-- p6:fm2-nfs-audit-v3-chmod-nfs:n --> 回とも記録がなかった。権限のない UID の読み取りの拒否は、NFSv4.1 では 4<!-- p6:fm2-nfs-audit-v41-denied-read-nfs:n --> 回とも失敗の記録が残り、NFSv3 では 4<!-- p6:fm2-nfs-audit-v3-denied-read-nfs:n --> 回とも、操作も失敗も記録がなかった。
- 管理面では、REST の変更（`PATCH`、Snapshot の作成）と CLI パススルーの `show` が管理面の監査ログに 4 回ずつ記録され、REST の `GET` は 4<!-- p6:fm3-mgmt-audit-read-get-rest:n --> 回とも記録がなかった。AWS の制御面のタグ変更は、CloudTrail の管理イベントに 4<!-- p6:fm3-fsx-api-change-tag-fsx-api:n --> 回とも記録された。テスト用の管理アカウントの成功したログインは、管理面の監査ログに 8<!-- p6:fm3-login-probe-good-rest:n --> 回のうち 0 回、失敗したログインは 3<!-- p6:fm3-login-probe-bad-rest:n --> 回のうち 3 回記録があった（ロックの閾値 5 を読んだあと）。
- 時刻の差は、記録の組によって桁が違った。NFS の書き込みでは、ONTAP の監査ログの時刻と呼び出しの区間の中央との差が -0.0139<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-evening:min --> から 0.0013<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-morning:max --> 秒だった。管理面の監査と Snapshot の作成時刻は 1 秒刻みで、同じ差が -2.02<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-evening:min --> から -1.00<!-- p6:fm4-clock-pair-snapshot-snapshot-morning:max --> 秒だった。FSx のタグ変更の CloudTrail の eventTime は、朝の実行で、呼び出しの中央との差が -0.33<!-- p6:fm4-clock-pair-fsx-tag-cloudtrail-morning:min --> から 0.69<!-- p6:fm4-clock-pair-fsx-tag-cloudtrail-morning:max --> 秒だった（呼び出しの時刻は 1 秒刻みで保存）。これらは 1 回の実行（20 操作）で、再現は未確認である。
- 証拠保全の通し（Snapshot、クローン、全ファイルの SHA-256、保存、検証）は、1 GiB で中央値 83.28<!-- p6:fm5-evidence-flow-1gib-large-file:median --> 秒、10 GiB で 139.59<!-- p6:fm5-evidence-flow-10gib-large-file:median --> 秒、100 GiB で 767.31<!-- p6:fm5-evidence-flow-100gib-large-file:median --> 秒だった。一覧の 1 バイトの変更、ファイルの削除と追加、取り扱い記録の途中の行の書き換えと削除は、1 回の確認で検出された。

測っていないことは、[測っていないこと](#測っていないこと)の節に理由つきで列挙した。AD 参加 SVM の SMB 監査、監査を有効にしたときの I/O への影響、ほかの ONTAP の版、SnapLock と Snapshot のロック、CloudTrail Lake が含まれる。

## 測定の環境

この節は、すべての測定に共通する条件を、環境、時刻と符号の規則、根拠の表記の順に書く。

### 共通の環境

次の表は、FM1 から FM5 に共通する環境である。測定ごとの違いは、各節の表の直前に書いた。

| 項目 | 値 |
|---|---|
| リージョン | ap-northeast-1（東京） |
| ファイルシステム | Amazon FSx for NetApp ONTAP（以降 FSx for ONTAP）の検証用 1 台。第 1 世代、SINGLE_AZ_1、HA ペア 1、SSD 容量 1024 GiB、スループット容量 128 MBps |
| ONTAP の版 | 9.19.1P4（FM1 から FM5 の全記録と、管理面の監査ログの転送の測定）。先行記録の版は 9.18.1P3D1 と 9.18.1P6 で、各節に書いた |
| クライアント | c7gn.large（ネットワークのベースライン 6.25 Gbps）。NFS の操作と S3 Access Points の試験操作を出す。時計の補正値（chrony）の絶対値は、FM1 の記録で最大 0.007 ms |
| CloudTrail | 既存の証跡 1 本を読んだ（S3 Access Points のデータイベントを記録、ログファイルの検証あり）。測定のために証跡は作っていない。証跡の保存先が本番の管理者から分離されていたかは、記録していない |
| 監査の設定（FM1、FM2、FM5） | 形式は XML、保存先ボリュームは 10 GiB、サイズ 100 MB でローテーション、ローテーション数による削除なし（`-rotate-limit 0`）。`-audit-guarantee` は変更していない |
| 背景負荷 | 各回の前の、ディスクスループットとネットワークの使用率の最大は、どの測定でも 4% 未満 |
| 測定の日付（UTC） | FM1 は 2026-11-25、FM2 は 2026-11-26、FM3 は 2026-11-26 と 11-28（ログインの測り直し）、FM4 は夕方が 2026-11-26、朝が 2026-11-28 と 11-29、FM5 は 2026-11-30、管理面の監査ログの転送は 2026-12-04、FM3 の Snapshot 作成の経路の対照は 2026-12-07。既存のログの読み取りとログファイルの検証は 2026-11-28 |

夕方は日本時間の 17 時台、朝は日本時間の 6 時台である。同じファイルシステムでは、他の検証も別の時間帯に動いていた。背景負荷の条件は、その影響を小さくするためで、ゼロにするものではない。ONTAP は 2026-11-20 の未明（日本時間）に 9.18.1P6 から 9.19.1P4 に変わっており、この文書の測定はすべてその後である。

### 時刻と符号の規則

時刻は UTC で書く。ONTAP の REST が返す管理面の監査ログ、EMS、Compliance Clock（SnapLock の時計）の時刻は `+09:00`（日本時間）つきで返ったので、UTC に直して比べた。時刻の差の値は、すべて「記録の時刻 − 呼び出しの区間（送信から応答まで）の中央」の秒で、符号つきである。負の値は、記録の時刻が呼び出しの中央より前にあることを示す。CloudTrail の eventTime は 1 秒刻みで、リクエストの所要時間と秒への切り捨てが混ざるため、この値を「時計のずれ」とは呼ばない。ログの配信の遅れは、「ログファイルが S3 に作られた時刻 − eventTime」の秒である。

### 根拠の表記

表の「根拠」の列は、次の言い方で書く。「記録がなかった」と書くのは、記録されるはずの操作（対照）が同じ回に成立したときだけである。

| 表記 | 意味 |
|---|---|
| n 回とも一致（条件つきで確認） | 同じ構成を 3 回以上測り、対照が成立し、全回で同じ観測だった。記載の環境、回数の範囲での確認で、一般の性質ではない |
| n 回だけ測った、再現は未確認 | 測った回数が 3 回に満たない |
| 仮説（理由） | 測ったが、回により結果が割れた、または確認の一部を行っていない。理由を括弧に書く |
| 測れていない | 測っていない。理由を「測っていないこと」に書く |

## 先行記録との関係

この文書は、先行記録がすでに示した条件を再測定せず、示していない条件だけを足している。先行記録には参考文献の番号を付けた。ONTAP の版は、先行記録の版を書いた。

| 測定 | 先行記録（場所、日付、環境、回数） | 先行記録が示していること | この文書が足した条件 |
|---|---|---|---|
| FM1 S3 Access Points | Hub の認可と監査の実測 [5]（2026-08-26、ONTAP 9.18.1P3D1、UNIX 型と WINDOWS 型、各 1 回）と、Observability の検証記録 [7] | アクセスポイント経由の操作は ONTAP の監査ログに記録され、要求者の識別は入らない [E-018]。FPolicy はアクセスポイント経由の操作を受けない [E-015] | CloudTrail 側の記録の中身、10 操作ごとの 2 つのログの記録の有無、配信の遅れ、9.19.1P4 での再確認 |
| FM2 NFS の監査 | Observability の NFSv4.1 の監査の実測 [8]（2026-10-12、16 件の記録、Open、Close、Write、Unlink）。同じ記録は、権限のない UID の読み取りの拒否 3 回に失敗の記録がなかったと書く | NFSv4.1 の監査 ACE で記録される。ACE より前のファイルは継承しない | NFSv3、UID と接続元 IP、名前変更、`chmod`、`chown`、`stat`、拒否の 4 回、ファイルが読めるまでの時間 |
| FM3 管理面と EMS | Hub のロックアウトの記録 [6]（`fsxadmin` ロール、ONTAP 9.18.1P3D1、2026-09-02。失敗 5 回でロック）。Multi-Admin Verification を `fsxadmin` で有効にできなかった観測 [E-025] | ロックの閾値、`fsxadmin` の権限の範囲 | 管理操作の監査の記録、参照の扱い、FSx API の変更の CloudTrail、ログイン、EMS、管理面の監査ログの転送 |
| FM4 時刻 | ONTAP の監査ログの時刻の表記（Observability の 2026-08-30 のサンプル、XML は UTC で小数 9 桁。Hub の 2026-09-01 の記録、EVTX は小数 6 桁） | 表記の形式 | ログソースごとの分解能と、同じ操作の 2 つのログの差の分布 |
| FM5 証拠保全 | このリポジトリのランブック（[ランサムウェア復旧](../runbooks/ransomware-recovery.md)、[データ持ち出し対応](../runbooks/data-exfiltration-response.md)）。手順だけで所要時間と検出の確認がない | 保全の手順 | 通しの所要時間、改ざんの検出、クローンのある Snapshot の削除の拒否、ハッシュの外部への固定 |
| 再測定しない条件 | Hub の SMB のファイルアクセス監査と、監査ログの保存先が満杯になったときのアクセスの停止 [6]（2026-09-01、ONTAP 9.18.1P3D1、2 回）、SMB のログオン監査 | SMB の記録、保存先の枯渇の挙動 | 引用のみ |

## FM1（S3 Access Points）

FSx for ONTAP の S3 Access Points 経由の操作を、CloudTrail のデータイベントと ONTAP のファイルアクセス監査ログのそれぞれで読んだ。構成は 2 つである。`UNIX` は、UNIX スタイルのボリューム、NFSv4 の監査 ACE、UNIX 型のアクセスポイント（既存の検証用 SVM）。`NTFS` は、NTFS スタイルのボリューム、SACL、WINDOWS 型のアクセスポイント（この測定のために足したワークグループの SVM）である。2026-11-25（UTC）に、操作ごとに一意なキーで 4 回ずつ実行した。この一意なキーは時刻の差を測るための方法で、本番の突き合わせの方法ではない。同じ名前のファイルを後で別のプロトコルが読むと、ファイル名では誤って結びつく。

### CloudTrail の読み直し

CloudTrail 側の判定は、測定のあとに読み直した。測定中の照合は、イベント名、キーの前方一致、時刻だけで行っていた。同じ回の操作が同じ秒に同じキーへ集中すると、拒否された GET が許可された GET のイベントを取りうる状態だった。そこで、証跡のバケットに保存されたログファイルを読み取りだけで取得し、キーの完全一致、呼び出したロール、許可側の GET 同士では HTTP 状態（200、206、404）で照合し直した。99 件の記録のうち 15 件で、観測した欄が変わった。配信の遅れも、この読み直しの値である。次の表の ONTAP の監査ログの記録の有無（記録あり、記録なし）は、FM2 に書いた、書き出した監査ファイルの読み直しによる。NTFS 構成の 1 回目の 11 件は、対照の操作が拒否され（CloudTrail は 403 の AccessDenied を記録した）、成立しなかったため、同じ回を再実行して置き換えた。原因は確かめていない。表の件数は、置き換えた試行を含まない。

### 操作ごとの記録の有無

次の表は、2 構成で各操作を 4 回ずつ実行したときの、2 つのログの記録である。単位は件、試行は対照つきで成立した回数。ONTAP の版は 9.19.1P4、日付は 2026-11-25（UTC）。「拒否側ロール」は、この測定で ListObjectsV2 は成功し、GetObject は AccessDenied になったロールである。

| 操作 | 構成 | CloudTrail のデータイベント（HTTP 状態、errorCode 欄） | ONTAP の監査ログのイベント | 試行 | 根拠 |
|---|---|---|---|---|---|
| PutObject | UNIX | 200、errorCode 欄なし | Create Object | 4<!-- p6:fm1-ap-probe-put-unix-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-put-unix-s3-access-point:n --> 回とも一致（条件つきで確認） |
| PutObject | NTFS | 200、errorCode 欄なし | Create Object | 4<!-- p6:fm1-ap-probe-put-ntfs-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-put-ntfs-s3-access-point:n --> 回とも一致（条件つきで確認） |
| マルチパート PutObject | UNIX | 200、errorCode 欄なし、1 回の操作で 5 件 | Create Object | 4<!-- p6:fm1-ap-probe-multipart-unix-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-multipart-unix-s3-access-point:n --> 回とも一致（条件つきで確認） |
| マルチパート PutObject | NTFS | 200、errorCode 欄なし、1 回の操作で 5 件 | Create Object | 4<!-- p6:fm1-ap-probe-multipart-ntfs-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-multipart-ntfs-s3-access-point:n --> 回とも一致（条件つきで確認） |
| GetObject | UNIX | 200、errorCode 欄なし | Read Object | 4<!-- p6:fm1-ap-probe-get-unix-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-get-unix-s3-access-point:n --> 回とも一致（条件つきで確認） |
| GetObject | NTFS | 200、errorCode 欄なし | Read Object | 4<!-- p6:fm1-ap-probe-get-ntfs-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-get-ntfs-s3-access-point:n --> 回とも一致（条件つきで確認） |
| 範囲つき GetObject | UNIX | 206、errorCode 欄なし | Read Object | 4<!-- p6:fm1-ap-probe-range-get-unix-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-range-get-unix-s3-access-point:n --> 回とも一致（条件つきで確認） |
| 範囲つき GetObject | NTFS | 206、errorCode 欄なし | Read Object | 4<!-- p6:fm1-ap-probe-range-get-ntfs-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-range-get-ntfs-s3-access-point:n --> 回とも一致（条件つきで確認） |
| HeadObject | UNIX | 200、errorCode 欄なし | 記録なし | 4<!-- p6:fm1-ap-probe-head-unix-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-head-unix-s3-access-point:n --> 回とも一致（条件つきで確認） |
| HeadObject | NTFS | 200、errorCode 欄なし | 記録なし | 4<!-- p6:fm1-ap-probe-head-ntfs-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-head-ntfs-s3-access-point:n --> 回とも一致（条件つきで確認） |
| ListObjectsV2 | UNIX | 200、errorCode 欄なし | S3A List Object | 4<!-- p6:fm1-ap-probe-list-unix-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-list-unix-s3-access-point:n --> 回とも一致（条件つきで確認） |
| ListObjectsV2 | NTFS | 200、errorCode 欄なし | S3A List Object | 4<!-- p6:fm1-ap-probe-list-ntfs-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-list-ntfs-s3-access-point:n --> 回とも一致（条件つきで確認） |
| キーのない GetObject | UNIX | 404、errorCode: NoSuchKey | 記録なし | 4<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point:n --> 回とも一致（条件つきで確認） |
| キーのない GetObject | NTFS | 404、errorCode: NoSuchKey | 記録なし | 4<!-- p6:fm1-ap-probe-get-404-ntfs-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-get-404-ntfs-s3-access-point:n --> 回とも一致（条件つきで確認） |
| 拒否側ロールの ListObjectsV2 | UNIX | 200、errorCode 欄なし | S3A List Object | 4<!-- p6:fm1-ap-probe-denied-list-unix-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-denied-list-unix-s3-access-point:n --> 回とも一致（条件つきで確認） |
| 拒否側ロールの ListObjectsV2 | NTFS | 200、errorCode 欄なし | S3A List Object | 4<!-- p6:fm1-ap-probe-denied-list-ntfs-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-denied-list-ntfs-s3-access-point:n --> 回とも一致（条件つきで確認） |
| 拒否側ロールの GetObject | UNIX | 403、errorCode: AccessDenied | 記録なし | 4<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point:n --> 回とも一致（条件つきで確認） |
| 拒否側ロールの GetObject | NTFS | 403、errorCode: AccessDenied | 記録なし | 4<!-- p6:fm1-ap-probe-denied-get-ntfs-s3-access-point:n --> | 4<!-- p6:fm1-ap-probe-denied-get-ntfs-s3-access-point:n --> 回とも一致（条件つきで確認） |
| DeleteObject | UNIX | 204、errorCode 欄なし | Unlink Object | 8<!-- p6:fm1-ap-probe-delete-unix-s3-access-point:n --> | 8<!-- p6:fm1-ap-probe-delete-unix-s3-access-point:n --> 回とも一致（条件つきで確認） |
| DeleteObject | NTFS | 204、errorCode 欄なし | Unlink Object | 8<!-- p6:fm1-ap-probe-delete-ntfs-s3-access-point:n --> | 8<!-- p6:fm1-ap-probe-delete-ntfs-s3-access-point:n --> 回とも一致（条件つきで確認） |

CloudTrail のイベントには、どの操作でも `eventTime`、`eventName`、`eventSource`、`readOnly`、`userIdentity`（種別、ARN、セッションコンテキスト）、`sourceIPAddress`、`resources`、`additionalEventData` の `startTime` と `endTime` があった。`requestParameters` の `key` は、ListObjectsV2 以外の操作にあった。`errorCode` と `errorMessage` があったのは、404 と拒否側ロールの GetObject だけである。ONTAP の監査ログの要求者の欄に入っていたのは、アクセスポイントに結びつけたユーザーで、CloudTrail の `userIdentity` にある IAM ロールの識別は、ONTAP の監査ログになかった [E-018]。HeadObject が ONTAP の監査ログに記録されなかった結果は、先行記録 [5]（9.18.1P3D1）と同じである。IAM で拒否された GetObject は、CloudTrail にだけ記録が残った。AWS の文書は、2026-12-21 から、S3 のデータイベントを記録する証跡に S3 の認証失敗イベントが入りうると書く [2]。この測定はそれより前（2026-11-25）に行ったので、403 の記録の確認は、その日付以前の CloudTrail の記録だけを対象にした。

### ログ配信の遅延

次の表は、CloudTrail の eventTime から、そのイベントを含むログファイルが S3 に作られるまでの秒数である（オブジェクトの LastModified）。構成と操作ごとに 4 回（DeleteObject は 8 回）。日付は 2026-11-25（UTC）。単位は秒。

| 操作 | 構成 | 試行 | 最小（秒） | 中央値（秒） | 最大（秒） |
|---|---|---|---|---|---|
| PutObject | UNIX | 4<!-- p6:fm1-ap-probe-put-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 233.0<!-- p6:fm1-ap-probe-put-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 262.0<!-- p6:fm1-ap-probe-put-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-put-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| PutObject | NTFS | 4<!-- p6:fm1-ap-probe-put-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 255.0<!-- p6:fm1-ap-probe-put-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 261.0<!-- p6:fm1-ap-probe-put-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 280.0<!-- p6:fm1-ap-probe-put-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| マルチパート PutObject | UNIX | 4<!-- p6:fm1-ap-probe-multipart-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 232.0<!-- p6:fm1-ap-probe-multipart-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 261.0<!-- p6:fm1-ap-probe-multipart-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 289.0<!-- p6:fm1-ap-probe-multipart-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| マルチパート PutObject | NTFS | 4<!-- p6:fm1-ap-probe-multipart-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 254.0<!-- p6:fm1-ap-probe-multipart-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 260.0<!-- p6:fm1-ap-probe-multipart-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 279.0<!-- p6:fm1-ap-probe-multipart-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| GetObject | UNIX | 4<!-- p6:fm1-ap-probe-get-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 231.0<!-- p6:fm1-ap-probe-get-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 262.0<!-- p6:fm1-ap-probe-get-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 294.0<!-- p6:fm1-ap-probe-get-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| GetObject | NTFS | 4<!-- p6:fm1-ap-probe-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 253.0<!-- p6:fm1-ap-probe-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 259.0<!-- p6:fm1-ap-probe-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| 範囲つき GetObject | UNIX | 4<!-- p6:fm1-ap-probe-range-get-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 231.0<!-- p6:fm1-ap-probe-range-get-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 262.0<!-- p6:fm1-ap-probe-range-get-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 294.0<!-- p6:fm1-ap-probe-range-get-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| 範囲つき GetObject | NTFS | 4<!-- p6:fm1-ap-probe-range-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 253.0<!-- p6:fm1-ap-probe-range-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 259.0<!-- p6:fm1-ap-probe-range-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-range-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| HeadObject | UNIX | 4<!-- p6:fm1-ap-probe-head-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 231.0<!-- p6:fm1-ap-probe-head-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 262.0<!-- p6:fm1-ap-probe-head-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 294.0<!-- p6:fm1-ap-probe-head-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| HeadObject | NTFS | 4<!-- p6:fm1-ap-probe-head-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 253.0<!-- p6:fm1-ap-probe-head-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 259.0<!-- p6:fm1-ap-probe-head-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-head-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| ListObjectsV2 | UNIX | 4<!-- p6:fm1-ap-probe-list-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 231.0<!-- p6:fm1-ap-probe-list-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 262.0<!-- p6:fm1-ap-probe-list-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 294.0<!-- p6:fm1-ap-probe-list-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| ListObjectsV2 | NTFS | 4<!-- p6:fm1-ap-probe-list-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 253.0<!-- p6:fm1-ap-probe-list-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 259.0<!-- p6:fm1-ap-probe-list-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-list-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| キーのない GetObject | UNIX | 4<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 231.0<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 268.0<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 294.0<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| キーのない GetObject | NTFS | 4<!-- p6:fm1-ap-probe-get-404-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 253.0<!-- p6:fm1-ap-probe-get-404-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 259.0<!-- p6:fm1-ap-probe-get-404-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-get-404-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| 拒否側ロールの ListObjectsV2 | UNIX | 4<!-- p6:fm1-ap-probe-denied-list-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 136.0<!-- p6:fm1-ap-probe-denied-list-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 239.5<!-- p6:fm1-ap-probe-denied-list-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 288.0<!-- p6:fm1-ap-probe-denied-list-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| 拒否側ロールの ListObjectsV2 | NTFS | 4<!-- p6:fm1-ap-probe-denied-list-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 253.0<!-- p6:fm1-ap-probe-denied-list-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 258.5<!-- p6:fm1-ap-probe-denied-list-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-denied-list-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| 拒否側ロールの GetObject | UNIX | 4<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 136.0<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 239.5<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 288.0<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| 拒否側ロールの GetObject | NTFS | 4<!-- p6:fm1-ap-probe-denied-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 253.0<!-- p6:fm1-ap-probe-denied-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 258.0<!-- p6:fm1-ap-probe-denied-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-denied-get-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |
| DeleteObject | UNIX | 8<!-- p6:fm1-ap-probe-delete-unix-s3-access-point@cloudtrail_delivery_seconds:n --> | 231.0<!-- p6:fm1-ap-probe-delete-unix-s3-access-point@cloudtrail_delivery_seconds:min --> | 262.0<!-- p6:fm1-ap-probe-delete-unix-s3-access-point@cloudtrail_delivery_seconds:median --> | 294.0<!-- p6:fm1-ap-probe-delete-unix-s3-access-point@cloudtrail_delivery_seconds:max --> |
| DeleteObject | NTFS | 8<!-- p6:fm1-ap-probe-delete-ntfs-s3-access-point@cloudtrail_delivery_seconds:n --> | 253.0<!-- p6:fm1-ap-probe-delete-ntfs-s3-access-point@cloudtrail_delivery_seconds:min --> | 258.0<!-- p6:fm1-ap-probe-delete-ntfs-s3-access-point@cloudtrail_delivery_seconds:median --> | 278.0<!-- p6:fm1-ap-probe-delete-ntfs-s3-access-point@cloudtrail_delivery_seconds:max --> |

配信の遅れは、同じ構成でも 4 回のあいだで 100 秒以上ばらつく群があった（UNIX の拒否側ロールの GetObject は最小 136.0<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:min --> 秒、最大 288.0<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:max --> 秒）。1 日分の観測で、再現は未確認である。

### 既存の証跡のログの読み取りとログファイルの検証

既存の証跡のログを、読み取りだけで取得して数えた。次の表は、2 つの範囲の結果である。単位は件と秒。リージョンは ap-northeast-1、証跡は 1 本。「ファイル名の時刻 − eventTime」は、ファイル名の時刻が配信の時刻を分に切り捨てた値であるため、最大で約 60 秒小さく出る [3]。上の表の配信の遅れ（LastModified を使う）とは別の指標で、混ぜない。

| 読んだ範囲（UTC） | ログファイル | S3 Access Points のイベント | イベント名の種類 | ファイル名の時刻 − eventTime の最小、中央値、最大（秒） | 根拠 |
|---|---|---|---|---|---|
| 2026-11-17 の 1 日 | 514 | 504 | 8 | 5、115、473 | 1 日分、再現は未確認 |
| 2026-11-25 の 11:00 から 17:30 | 173 | 1969 | 8 | 1、201、579 | 1 回の読み取り、再現は未確認 |

どちらの範囲でも、イベントは 8 種類（CreateMultipartUpload、UploadPart、CompleteMultipartUpload、PutObject、GetObject、HeadObject、ListObjects、DeleteObject）で、ListObjectsV2 は `ListObjects` の名前で `list-type` の値とともに記録された。全イベントの `resources` に、`AWS::FSx::Volume`、`AWS::S3::AccessPoint`、`AWS::S3::Object` の 3 種類のリソースがあった。`userIdentity` はすべて AssumedRole とセッションコンテキストだった。アクセスポイントの指定は、2026-11-17 では 504 件すべてが別名（alias）、2026-11-25 では 1808 件が別名、161 件がアクセスポイントの名前とアカウント ID の欄だった。`additionalEventData` の `startTime` と `endTime` は、CloudTrail の文書にない欄で [3]、観測しただけである。将来の変更で消える可能性がある。

測定の 2026-11-25 の窓（11:00 から 17:30 UTC）について、保守者の端末から `validate-logs` を 2026-11-28 に実行した。ダイジェストファイル 8 件のうち 8 件、ログファイル 193 件のうち 193 件が valid で、無効は 0 件だった [4]。測定の終了から 1 時間以上あけ、次のダイジェストが配信された後に実行した。1 回の実行で、再現は未確認である。

## FM2（ファイルアクセス監査）

NFS の操作を ONTAP のファイルアクセス監査ログに記録させ、保存したログを読み直した。ボリュームは UNIX スタイルで、NFSv4 の監査 ACE（成功と失敗）を付けた。NFSv3 と NFSv4.1 のそれぞれで、操作ごとに一意なファイル名で 4 回ずつ実行した。クライアントのユーザーの UID は、試験用の 1 つの値である。ONTAP は 9.19.1P4、日付は 2026-11-26（UTC）。

ONTAP 側は、測定のあとに、書き出した監査ファイルから読み直した（対象のファイル、操作の種類、時間窓を厳密に合わせ、1 操作に 1 件のイベントを対応させた）。測定中の読み取りには 3 つの誤りがあった。属性の値を捨てていたため UID が「なし」に見えた。ObjectName だけで照合していたため、名前変更と削除のパスを取りこぼした。FM2 は接続元 IP を空の値と比べていた。次の表と FM1 の ONTAP 側の記述は読み直しの結果で、集計 JSON と一致する。FM2 のどの群でも、4 回の結果は一致した。

### NFSv3 と NFSv4.1 の記録

次の表の「記録あり」は、ONTAP の監査ログに、その操作が対象のファイルについて、操作の順に 1 件ずつ見つかったことである。単位は件、試行は各版の回数。

| 操作 | NFSv3 の ONTAP の監査ログ | NFSv4.1 の ONTAP の監査ログ | UID と接続元 IP | 試行（NFSv3、NFSv4.1） |
|---|---|---|---|---|
| 作成 | 記録あり（Create Object） | 記録あり（Open Object） | 両方に入った | 4<!-- p6:fm2-nfs-audit-v3-create-nfs:n -->、4<!-- p6:fm2-nfs-audit-v41-create-nfs:n --> |
| 書き込み | 記録あり（Write Object） | 記録あり（Write Object） | 両方に入った | 4<!-- p6:fm2-nfs-audit-v3-write-nfs:n -->、4<!-- p6:fm2-nfs-audit-v41-write-nfs:n --> |
| 読み取り | 記録あり（Read Object） | 記録あり（Open Object） | 両方に入った | 4<!-- p6:fm2-nfs-audit-v3-read-nfs:n -->、4<!-- p6:fm2-nfs-audit-v41-read-nfs:n --> |
| 名前変更 | 記録あり（Rename Object） | 記録あり（Rename Object） | 両方に入った | 4<!-- p6:fm2-nfs-audit-v3-rename-nfs:n -->、4<!-- p6:fm2-nfs-audit-v41-rename-nfs:n --> |
| 削除 | 記録あり（Unlink Object） | 記録あり（Unlink Object） | 両方に入った | 4<!-- p6:fm2-nfs-audit-v3-delete-nfs:n -->、4<!-- p6:fm2-nfs-audit-v41-delete-nfs:n --> |
| `chmod` | 記録なし | 記録なし | なし（記録がないため） | 4<!-- p6:fm2-nfs-audit-v3-chmod-nfs:n -->、4<!-- p6:fm2-nfs-audit-v41-chmod-nfs:n --> |
| `chown` | 記録なし | 記録なし | なし（記録がないため） | 4<!-- p6:fm2-nfs-audit-v3-chown-nfs:n -->、4<!-- p6:fm2-nfs-audit-v41-chown-nfs:n --> |
| `stat` | 記録なし | 記録なし | なし（記録がないため） | 4<!-- p6:fm2-nfs-audit-v3-stat-nfs:n -->、4<!-- p6:fm2-nfs-audit-v41-stat-nfs:n --> |
| 権限のない UID の読み取り（拒否） | 記録なし（失敗の記録もなし） | 記録あり（Open Object、失敗の記録） | NFSv4.1 の記録に入った | 4<!-- p6:fm2-nfs-audit-v3-denied-read-nfs:n -->、4<!-- p6:fm2-nfs-audit-v41-denied-read-nfs:n --> |

先行記録 [8] は、権限のない UID の読み取りの拒否 3 回で失敗の記録が残らなかったと書く。この測定では、NFSv4.1 で 4 回とも失敗の記録があった。ACE の失敗フラグの有無など、2 つの測定の条件の違いは突き合わせていない。

### 監査ログが読めるまでの時間

次の表は、`vserver audit rotate-log` の後に、保存先のファイルとして記録が読めるまでの時間（記録の時刻と、ファイルが読めた時刻の差）である。単位は秒、日付は 2026-11-26（UTC）。試行 4 回のうち、値が取れた回数を n に書いた。

| NFS の版 | n | 最小（秒） | 中央値（秒） | 最大（秒） |
|---|---|---|---|---|
| NFSv3 | 2<!-- p6:fm2-nfs-audit-v3-create-nfs@audit_readable_seconds:n --> | 0.68<!-- p6:fm2-nfs-audit-v3-create-nfs@audit_readable_seconds:min --> | 3.17<!-- p6:fm2-nfs-audit-v3-create-nfs@audit_readable_seconds:median --> | 5.65<!-- p6:fm2-nfs-audit-v3-create-nfs@audit_readable_seconds:max --> |
| NFSv4.1 | 3<!-- p6:fm2-nfs-audit-v41-create-nfs@audit_readable_seconds:n --> | 0.20<!-- p6:fm2-nfs-audit-v41-create-nfs@audit_readable_seconds:min --> | 0.24<!-- p6:fm2-nfs-audit-v41-create-nfs@audit_readable_seconds:median --> | 0.76<!-- p6:fm2-nfs-audit-v41-create-nfs@audit_readable_seconds:max --> |

ステージング（ONTAP が保存先へ出す前に保持している記録）にある記録は、ローテーションまで保存先に出ない。ローテーションの前後を対照にして読んだ。値が取れた回数が 4 に満たないのは、残りの回で読める時刻を記録できなかったためである。

## FM3（管理面と EMS）

ONTAP の管理操作と、AWS の制御面の操作が、どのログソースに、どの識別で残るかを測った。管理操作は `fsxadmin` で、REST（`PATCH`、`POST`、`GET`）と CLI パススルー（`show`）で実行し、管理面の監査ログ（`security audit log` に当たる REST）を読んだ。ONTAP は 9.19.1P4、日付は 2026-11-26（UTC）。

### 管理面の監査ログと EMS

次の表は、操作の種類ごとの、管理面の監査ログの記録の有無である。単位は件、試行は対照つきで成立した回数。記録の欄は、`application`、`index`、`input`、`location`、`node`、`role`、`scope`、`state`、`timestamp`、`user` だった。

| 操作 | 管理面の監査ログ | 試行 | 根拠 |
|---|---|---|---|
| REST の `PATCH`（`comment` の変更） | 記録あり | 4<!-- p6:fm3-mgmt-audit-change-patch-rest:n --> | 4<!-- p6:fm3-mgmt-audit-change-patch-rest:n --> 回とも一致（条件つきで確認） |
| REST の `POST`（Snapshot の作成） | 記録あり | 4<!-- p6:fm3-mgmt-audit-change-snapshot-rest:n --> | 4<!-- p6:fm3-mgmt-audit-change-snapshot-rest:n --> 回とも一致（条件つきで確認） |
| CLI パススルーの `show` | 記録あり | 4<!-- p6:fm3-mgmt-audit-read-clishow-rest:n --> | 4<!-- p6:fm3-mgmt-audit-read-clishow-rest:n --> 回とも一致（条件つきで確認） |
| REST の `GET` | 記録なし | 4<!-- p6:fm3-mgmt-audit-read-get-rest:n --> | 4<!-- p6:fm3-mgmt-audit-read-get-rest:n --> 回とも一致（条件つきで確認） |

EMS のイベントログは、4 操作を含む 1 ラウンドの前後で読んだ。4<!-- p6:fm3-ems-diff-round-rest:n --> ラウンドのすべてで、イベントが増えた。増えたイベントは、ラウンドにより 4 種から 11 種で、名前は `Nblade.graceBegin`、`Nblade.graceEnd`、`Nblade.recoveryBegin`、`Nblade.nfsCredCacheFlushed`、`asyncDelete.message.start`、`asyncDelete.message.success`、`secd.nfsAuth.noNameMap`、`secd.strong.auth.required`、`wafl.vvol.offline`、`arw.vserver.state`、`vserver.peering.relDeleted` だった。どの操作がどのイベントを出したかの対応は、この測定では取っていない。

### AWS の制御面（FSx API）のタグ変更

`aws fsx tag-resource` によるタグの変更は、CloudTrail の管理イベントを `lookup-events` で読んだ。次の表は、2026-11-26（UTC）の 4 回の結果である。

| 判定の方法 | 結果 | 試行 | 根拠 |
|---|---|---|---|
| `EventName` と `requestParameters` の `resourceARN` で引き直した | 4 回とも記録あり（`eventTime`、`requestParameters`、`sourceIPAddress`、`userAgent`、`userIdentity`） | 4<!-- p6:fm3-fsx-api-change-tag-fsx-api:n --> | 4<!-- p6:fm3-fsx-api-change-tag-fsx-api:n --> 回とも一致（条件つきで確認） |

測定のあとに、イベント名とリソースの ARN でイベントを引き直した。測定中はリソース名で検索していたが、この検索ではこれらのイベントに一致せず、記録を見つけられなかった。呼び出しの時刻は 1 秒刻みで保存したため、差には最大 1 秒の誤差が加わる。ONTAP の REST で行った Snapshot の作成が CloudTrail の FSx の管理イベントに現れるかは、次の小節で測った。

### FSx API と ONTAP の REST による Snapshot 作成の経路の対照

ロックなしの Snapshot を、FSx API の `CreateSnapshot` と ONTAP の REST の `POST` で 1 つずつ作った（各 1 回、n=1、2026-12-07、ONTAP 9.19.1P4、使い捨ての 1 GiB のボリューム）。FSx API の呼び出しは CloudTrail に 1 件記録され、ONTAP の監査ログにも FSx のサービスのユーザーで記録された。REST の呼び出しは、ONTAP の監査ログに `fsxadmin` で記録されたが、約 23 分後までの CloudTrail の FSx のイベントには現れなかった [E-063]（FSx API の呼び出しが同じ時間幅で記録されたことを対照とした）。2 経路 × 2 記録先の表、CloudTrail の配信の遅れ（40 から 196 秒）、FSx 側の一覧に REST の Snapshot が現れたこと、監査ログの設定との関係は、[フォレンジック証跡ガイド](forensics-evidence-guide.md#fsx-api-と-ontap-の-rest-による-snapshot-作成の対照測定の結果)にある。

### 管理ログインの記録

テスト用の管理アカウント（`fsxadmin` ではない）で、成功と失敗のログインを実行し、管理面の監査ログと EMS を読んだ。失敗のログインは、ロックの閾値（5 回）を読んだうえで、3 回に限った。日付は 2026-11-26 と 11-28（UTC）で、11-28 は閾値を読んでの測り直しである。

| 種別 | 試行 | 管理面の監査ログに記録あり | EMS にイベントが増えた回 | 根拠 |
|---|---|---|---|---|
| 成功ログイン | 8<!-- p6:fm3-login-probe-good-rest:n --> | 8 回のうち 0 回 | 5 | 仮説（新しい EMS イベントの有無が回により割れた） |
| 失敗ログイン | 3<!-- p6:fm3-login-probe-bad-rest:n --> | 3 回のうち 3 回 | 2 | 仮説（新しい EMS イベントの有無が回により割れた） |

ログインは、テスト用アカウント自身のメッセージで、管理面の監査ログから読み直した。テスト用アカウントの成功したログインは、8 回とも監査ログにメッセージがなく、失敗したログインは 3 回とも 1 件ずつあった（ロックの閾値 5 を読んだあと）。測定中は、成功ログインのうち最初の 1 件だけが記録されたように見えた。これは、テスト用アカウントを作った管理者の POST を、測定中の照合がログインの記録として数えていたためで、別のユーザーのメッセージだった。EMS は、ログインの試験ではイベントが増えたかどうかだけを記録し、名前を記録していない。増えたイベントがログインによるものかは判別していない。

### 能力の確認と読み取り

`fsxadmin` で、6 つの読み取りを 3 回（2026-11-26 に 1 回、2026-12-05 に 2 回。いずれも UTC、ONTAP 9.19.1P4）、読んだ値と同じ値の `PATCH` を 1 回だけ試した。`PATCH` は設定を書き換えうる操作なので、繰り返していない。

| 項目 | 結果 | 試行 | 根拠 |
|---|---|---|---|
| 管理面の監査ログ（messages）の読み取り | 受理 | 3<!-- p6:fm3-capability-probe-audit-messages-rest-patch:n --> | 3<!-- p6:fm3-capability-probe-audit-messages-rest-patch:n --> 回とも受理 |
| 監査の宛先の読み取り | 受理 | 3<!-- p6:fm3-capability-probe-audit-destinations-rest-patch:n --> | 3<!-- p6:fm3-capability-probe-audit-destinations-rest-patch:n --> 回とも受理 |
| 監査の設定（`/api/security/audit`）の読み取り | 受理 | 3<!-- p6:fm3-capability-probe-security-audit-rest-patch:n --> | 3<!-- p6:fm3-capability-probe-security-audit-rest-patch:n --> 回とも受理 |
| EMS の宛先の読み取り | 受理 | 3<!-- p6:fm3-capability-probe-ems-destinations-rest-patch:n --> | 3<!-- p6:fm3-capability-probe-ems-destinations-rest-patch:n --> 回とも受理 |
| EMS のイベントの読み取り | 受理 | 3<!-- p6:fm3-capability-probe-ems-events-rest-patch:n --> | 3<!-- p6:fm3-capability-probe-ems-events-rest-patch:n --> 回とも受理 |
| クラスタの読み取り（対照） | 受理 | 3<!-- p6:fm3-capability-probe-control-cluster-rest-patch:n --> | 3<!-- p6:fm3-capability-probe-control-cluster-rest-patch:n --> 回とも受理 |
| `PATCH /api/security/audit`（読んだ値と同じ値） | 拒否（HTTP 403）、設定は変わらなかった | 1<!-- p6:fm3-capability-noop-patch-security-audit-rest-patch:n --> | 1<!-- p6:fm3-capability-noop-patch-security-audit-rest-patch:n --> 回だけ測った、再現は未確認 |

2026-11-28（UTC）に、読み取りだけを追加した。NTP の参照先は 1 件で、AWS が文書化している時刻同期サービスのリンクローカルアドレスだった。EMS の通知の宛先は 0 件だった。通知の履歴を読むには宛先の指定が要り、宛先が 0 件なので内容を読めていない。SnapLock の Compliance Clock の読み取りは、2 ノードとも時刻を返した（初期化の操作はしていない）。いずれも 1 回の読み取りである。

### 管理面の監査ログの転送

管理面の監査ログを CloudWatch Logs の管理された syslog の取り込みへ転送する構成を、2026-12-04（UTC）に 2 回試した。転送先は、VPC のエンドポイントである。クラスタ全体の設定なので、転送の作成から削除までの時間を短くした。測定後に、宛先と周辺の構成を削除した。

| 試行 | 条件 | 結果 |
|---|---|---|
| 1 回目（作成 1） | 宛先をエンドポイントの DNS 名で指定、TCP 暗号化、ポート 6514 | HTTP 400、クラスタがプライベート DNS 名を解決できず拒否された（エラー 9240604） |
| 1 回目（作成 2） | 宛先をエンドポイントの IP アドレスで指定、暗号化なしの TCP、ポート 1514 | HTTP 400、接続の確認が拒否された（エラー 9240603）。確認は `-force` で省略できる |
| 2 回目 | 宛先をエンドポイントの IP アドレスで指定、`-force` あり、TCP 暗号化、ポート 6514、サーバー検証なし | HTTP 201、宛先の一覧で確認できた |
| 2 回目の管理操作 | 使い捨ての export policy の作成と削除を 20 回 | 20 回のうち 20 回がロググループに到着。呼び出しの戻りから到着まで、最小 3.0 秒、中央値 3.4 秒、最大 8.1 秒 |

転送された行には、時刻、ノード、接続元、ユーザー、メソッドと URL、要求の本文、状態が含まれていた。20 回の 1 回の実行で、再現は未確認である。

> **セキュリティに関する補足**: 2 回目の宛先は、サーバー検証なしの暗号化 TCP で作った。通信は暗号化されるが、宛先が意図したエンドポイントかどうかは確認していない。本番で使うときは、サーバー検証を有効にした構成を別に測る必要がある。

## FM4（時刻）

同じ操作を記録する 2 つのログについて、ログごとに操作の時刻と呼び出しの区間を比べ、ログの分解能を調べた。1 つの組につき、夕方と朝に 1 回ずつ、20 操作を直列に実行した。

### 記録の組ごとの時刻の差

次の表は、1 回の実行（20 操作）の差の最小、中央値、最大である。単位は秒、符号は「記録の時刻 − 呼び出しの区間の中央」で、負は記録の時刻が呼び出しの中央より前にあることを示す。日付（UTC）は、夕方が 2026-11-26、朝が NFS の書き込み 2026-11-28、その他 2026-11-29。ONTAP は 9.19.1P4。再現は未確認である。

| 記録の組 | 時間帯 | 操作数 | 最小（秒） | 中央値（秒） | 最大（秒） | 根拠 |
|---|---|---|---|---|---|---|
| NFS の書き込み × ONTAP のファイルアクセス監査ログ | 夕方 | 20<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-evening:n --> | -0.0139<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-evening:min --> | -0.0052<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-evening:median --> | -0.0010<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-evening:max --> | 1 回の実行（20 操作）、再現は未確認 |
| NFS の書き込み × ONTAP のファイルアクセス監査ログ | 朝 | 20<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-morning:n --> | -0.0087<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-morning:min --> | -0.0032<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-morning:median --> | 0.0013<!-- p6:fm4-clock-pair-nfs-write-ontap-audit-morning:max --> | 1 回の実行（20 操作）、再現は未確認 |
| NFS の書き込み × ファイルの mtime | 夕方 | 20<!-- p6:fm4-clock-pair-nfs-write-file-mtime-evening:n --> | -0.0090<!-- p6:fm4-clock-pair-nfs-write-file-mtime-evening:min --> | -0.0045<!-- p6:fm4-clock-pair-nfs-write-file-mtime-evening:median --> | 0.0005<!-- p6:fm4-clock-pair-nfs-write-file-mtime-evening:max --> | 1 回の実行（20 操作）、再現は未確認 |
| NFS の書き込み × ファイルの mtime | 朝 | 20<!-- p6:fm4-clock-pair-nfs-write-file-mtime-morning:n --> | -0.0070<!-- p6:fm4-clock-pair-nfs-write-file-mtime-morning:min --> | -0.0027<!-- p6:fm4-clock-pair-nfs-write-file-mtime-morning:median --> | 0.0025<!-- p6:fm4-clock-pair-nfs-write-file-mtime-morning:max --> | 1 回の実行（20 操作）、再現は未確認 |
| 管理面の `PATCH` × 管理面の監査ログ | 夕方 | 20<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-evening:n --> | -2.02<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-evening:min --> | -1.46<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-evening:median --> | -1.08<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-evening:max --> | 1 回の実行（20 操作）、再現は未確認 |
| 管理面の `PATCH` × 管理面の監査ログ | 朝 | 20<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-morning:n --> | -2.02<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-morning:min --> | -1.50<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-morning:median --> | -1.04<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-morning:max --> | 1 回の実行（20 操作）、再現は未確認 |
| Snapshot の作成 × Snapshot の作成時刻 | 夕方 | 20<!-- p6:fm4-clock-pair-snapshot-snapshot-evening:n --> | -1.97<!-- p6:fm4-clock-pair-snapshot-snapshot-evening:min --> | -1.51<!-- p6:fm4-clock-pair-snapshot-snapshot-evening:median --> | -1.01<!-- p6:fm4-clock-pair-snapshot-snapshot-evening:max --> | 1 回の実行（20 操作）、再現は未確認 |
| Snapshot の作成 × Snapshot の作成時刻 | 朝 | 20<!-- p6:fm4-clock-pair-snapshot-snapshot-morning:n --> | -1.92<!-- p6:fm4-clock-pair-snapshot-snapshot-morning:min --> | -1.46<!-- p6:fm4-clock-pair-snapshot-snapshot-morning:median --> | -1.00<!-- p6:fm4-clock-pair-snapshot-snapshot-morning:max --> | 1 回の実行（20 操作）、再現は未確認 |
| FSx のタグ変更 × CloudTrail の eventTime | 朝 | 20<!-- p6:fm4-clock-pair-fsx-tag-cloudtrail-morning:n --> | -0.33<!-- p6:fm4-clock-pair-fsx-tag-cloudtrail-morning:min --> | 0.65<!-- p6:fm4-clock-pair-fsx-tag-cloudtrail-morning:median --> | 0.69<!-- p6:fm4-clock-pair-fsx-tag-cloudtrail-morning:max --> | 1 回の実行（20 操作）、再現は未確認。呼び出しの時刻が 1 秒刻み |
| FSx のタグ変更 × CloudTrail の eventTime | 夕方 | 20 | -0.34 | 0.66 | 0.685 | 1 回の実行（20 操作）、再現は未確認。呼び出しの時刻が 1 秒刻み |

FSx のタグ変更の 2 行は、保存した呼び出しの時刻と CloudTrail の eventTime を、`EventName` と `resourceARN` で引き直した値である（どちらも 20 操作のうち 20 件が記録あり）。照合の誤りを直した値だけを載せる。呼び出しの時刻は 1 秒刻みで保存したため、差には最大 1 秒の誤差が加わる。2 つの時間帯の最小、中央値、最大は 0.01 秒以内で一致した。

NFS の書き込みでは、ONTAP の監査ログもファイルの mtime も、呼び出しの区間の中央との差がミリ秒の桁だった。管理面の監査ログと Snapshot の作成時刻は 1 秒刻みで、差が負の 1 秒から 2 秒の範囲に入った。この差は、秒への切り捨てと呼び出しの所要時間を含み、時計のずれではない。

測定の始めに、保守者の端末の時計と ONTAP の時刻を 1 回比べた。ONTAP の時刻（`cluster date show`）は 1 秒刻みのため、結果は分解能未満の参考値である。

| 項目 | 値 | 試行 | 根拠 |
|---|---|---|---|
| ONTAP の時刻 − 往復の中央（ミリ秒） | -54.6<!-- p6:fm4-clock-offset-ontap-client-cli@operator_vs_ontap_ms:median -->（往復 61.0 ミリ秒、日付 2026-11-26） | 1<!-- p6:fm4-clock-offset-ontap-client-cli@operator_vs_ontap_ms:n --> | 1 回だけ測った、再現は未確認 |
| クライアントの時計の補正値 chrony（ミリ秒） | 0.0<!-- p6:fm4-clock-offset-ontap-client-cli@client_chrony_ms:median -->（上限 50 ミリ秒以内） | 1<!-- p6:fm4-clock-offset-ontap-client-cli@client_chrony_ms:n --> | 1 回だけ測った、再現は未確認 |

### ログソースごとの分解能と時刻の表記

次の表は、この測定で読んだ時刻の表記と分解能である。日付は 2026-11-26 から 11-29（UTC）、試行は FM1 から FM4 の記録。

| ログソース | 時刻の表記 | 分解能 | 観測した範囲 |
|---|---|---|---|
| CloudTrail の eventTime | UTC | 1 秒 | FM1、FM4 の全記録 |
| ONTAP のファイルアクセス監査ログ | UTC（先行記録 [8] の XML は小数 9 桁） | 記録の時刻と呼び出しの中央との差がミリ秒の桁 | FM2、FM4 |
| ファイルの mtime（NFS） | 呼び出しの時刻と同じクライアントの時計 | 1 ミリ秒 | FM4 |
| 管理面の監査ログ | `+09:00` つき | 1 秒 | FM3、FM4 |
| Snapshot の作成時刻 | 1 秒刻み | 1 秒 | FM4 |
| EMS のイベント | `+09:00` つき | 1 秒（40 件のうち小数部のあるものは 0 件。2026-11-28 に読んだ） | FM3、FM4 |

### 突き合わせの時間幅

突き合わせの時間幅は、「この環境で測った差の最大の絶対値 + 2 つの記録の分解能の和」と定義した。20 回以上の観測がある組に値を書く。20 回に満たない組は、式だけを書く。記録元が 1 つの組（FSx のタグ変更、管理面の `PATCH`、Snapshot の作成）は、B に呼び出しの区間の中央を使い、差を「記録元の時刻 − 呼び出しの区間の中央」とした。`PATCH` と Snapshot の作成は、観測ごとの差を保存せず、各回の最小、中央値、最大を保存した。差の絶対値の最大は、保存した最小と最大のうち、絶対値の大きいほうである。単位は秒、日付は 2026-11-25 から 11-29（UTC）。

| 記録の組 | n | 差の絶対値の最大（秒） | 分解能の和（秒） | 時間幅（秒） | 注 |
|---|---|---|---|---|---|
| S3 Access Points の操作: CloudTrail と ONTAP のファイルアクセス監査ログ | 64 | 1.66 | 1.00 | 2.66 | FM1 の記録から。n と最大値は、この環境の値で、上限ではない |
| NFS の書き込み: ONTAP のファイルアクセス監査ログとファイルの mtime | 40 | 0.0097 | 0.0010 | 0.0107 | 夕方と朝の合算。上限ではない |
| FSx のタグ変更: 呼び出しの区間の中央と CloudTrail の eventTime | 40 | 0.69 | 2.000 | 2.69 | 夕方と朝の合算。呼び出しの時刻が 1 秒刻み。上限ではない |
| FSx のタグ変更（FM3 の 4 回） | 4 | 0.5 | 2.0 | 式だけ | n が 20 に満たないため、値は書かない |
| 管理面の `PATCH`: 呼び出しの区間の中央と管理面の監査ログ | 40 | 2.025 | 1.001 | 3.026 | 夕方と朝の合算。最大は夕方の最小の絶対値（-2.0246）で、朝の最小は -2.0170。上限ではない |
| Snapshot の作成: 呼び出しの区間の中央と Snapshot の作成時刻 | 40 | 1.965 | 1.001 | 2.966 | 夕方と朝の合算。最大は夕方の最小の絶対値（-1.9650）で、朝の最小は -1.9215。上限ではない |

管理面の `PATCH` と Snapshot の作成の 2 行は、どちらも差が夕方 20 操作と朝 20 操作の 40 件とも負で、符号つきで -2.02<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-evening:min --> から -1.00<!-- p6:fm4-clock-pair-snapshot-snapshot-morning:max --> 秒だった。分解能の和 1.001 は、監査ログと作成時刻の 1 秒に、呼び出しの時刻の 1 ミリ秒（測定コードの定数）を足した値である。式に入れると、`PATCH` は 2.0246 + 1.001 = 3.026、Snapshot の作成は 1.9650 + 1.001 = 2.966 になる（朝だけなら 3.018 と 2.922）。夕方と朝の最小、中央値、最大の差は、`PATCH` が 0.008、0.042、0.036 秒、Snapshot の作成が 0.044、0.050、0.011 秒で、1 秒刻みの分解能より小さい。時間帯による差は、この測定では見えなかった。

差の範囲は、呼び出しの所要時間と切り捨てに合う。ステップの記録にある所要時間の中央値は、`PATCH` が 2.09 秒、Snapshot の作成が 2.07 秒（どちらも夕方と朝の各 20 回）で、半分は 1.05 秒と 1.04 秒である。記録元の時刻が呼び出しの開始の直後に付き、1 秒に切り捨てられるなら、差は「-(所要時間の半分) - 1 秒」から「-(所要時間の半分)」の間に入る。`PATCH` で -2.05 から -1.05、Snapshot の作成で -2.04 から -1.04 になり、観測の -2.02 から -1.04 と -1.97 から -1.00 とほぼ重なる。時刻が付く位置（呼び出しの開始から何秒後か）は、記録していない。この 2 行は、時計のずれの大きさではなく、呼び出しの所要時間に依存すると考える（所要時間を変えた測定はしていない）。

時間幅は、この環境（1 台の検証用ファイルシステム、1 つのクライアント）の測定値である。ほかの環境では、同じ手順で測り直す。複数の候補が時間幅の中に残るときは、1 つに決めず、候補を併記する。

## FM5（証拠保全）

合成データ（乱数、1 GiB のファイルを 1 個、10 個、100 個）を検証用のボリュームに書き、証拠保全の手順を通しで実行した。ロックなしの Snapshot を使い、SnapLock と Snapshot のロックは使っていない。ONTAP は 9.19.1P4、日付は 2026-11-30（UTC）。通しは 8 段階である。

1. S1: データのボリュームと監査ログの保存先ボリュームの Snapshot を取る。
2. S2: `vserver audit rotate-log` を実行し、確定した監査ログを複写する。
3. S3: Snapshot から FlexClone を作る（読み取り専用の export policy）。
4. S4: クローンの全ファイルの SHA-256 の一覧を作る。
5. S5: 一覧、`sha256sum` 用のテキスト、監査ログの複写を保存し、取り扱い記録（1 行ごとに直前の行のハッシュを持つ JSON の記録）に追記する。
6. S6: クローンと一覧を照合する。
7. S7: クローンの元の Snapshot の削除を試す。
8. S8: 最後にローテーションする。

### 通しの所要時間

次の表は、通し全体の秒数である。1 GiB と 10 GiB は各 4 回、100 GiB は 2 回。100 GiB は、データ量が増えたときの 1 点を見るためで、本番の見積りの根拠にしない。単位は秒、クライアントは 1 つ、ファイルシステムのスループット容量は 128 MBps。

| データ量 | 試行 | 最小（秒） | 中央値（秒） | 最大（秒） | 根拠 |
|---|---|---|---|---|---|
| 1 GiB（1 ファイル） | 4<!-- p6:fm5-evidence-flow-1gib-large-file:n --> | 82.78<!-- p6:fm5-evidence-flow-1gib-large-file:min --> | 83.28<!-- p6:fm5-evidence-flow-1gib-large-file:median --> | 99.60<!-- p6:fm5-evidence-flow-1gib-large-file:max --> | 4<!-- p6:fm5-evidence-flow-1gib-large-file:n --> 回測り、条件つきで確認 |
| 10 GiB（10 ファイル） | 4<!-- p6:fm5-evidence-flow-10gib-large-file:n --> | 139.08<!-- p6:fm5-evidence-flow-10gib-large-file:min --> | 139.59<!-- p6:fm5-evidence-flow-10gib-large-file:median --> | 148.66<!-- p6:fm5-evidence-flow-10gib-large-file:max --> | 4<!-- p6:fm5-evidence-flow-10gib-large-file:n --> 回測り、条件つきで確認 |
| 100 GiB（100 ファイル） | 2<!-- p6:fm5-evidence-flow-100gib-large-file:n --> | 766.93<!-- p6:fm5-evidence-flow-100gib-large-file:min --> | 767.31<!-- p6:fm5-evidence-flow-100gib-large-file:median --> | 767.70<!-- p6:fm5-evidence-flow-100gib-large-file:max --> | 2<!-- p6:fm5-evidence-flow-100gib-large-file:n --> 回だけ測った、再現は未確認 |

次の表は、手順ごとの中央値である。単位は秒。

| データ量 | S1 Snapshot | S2 ローテーション | S3 クローン | S4 一覧の作成 | S5 保存 | S6 検証 |
|---|---|---|---|---|---|---|
| 1 GiB | 4.15<!-- p6:fm5-evidence-flow-1gib-large-file@s1_snapshot_seconds:median --> | 0.48<!-- p6:fm5-evidence-flow-1gib-large-file@s2_rotate_seconds:median --> | 9.63<!-- p6:fm5-evidence-flow-1gib-large-file@s3_clone_seconds:median --> | 1.46<!-- p6:fm5-evidence-flow-1gib-large-file@s4_manifest_seconds:median --> | 21.60<!-- p6:fm5-evidence-flow-1gib-large-file@s5_copy_seconds:median --> | 10.75<!-- p6:fm5-evidence-flow-1gib-large-file@s6_verify_seconds:median --> |
| 10 GiB | 4.15<!-- p6:fm5-evidence-flow-10gib-large-file@s1_snapshot_seconds:median --> | 0.76<!-- p6:fm5-evidence-flow-10gib-large-file@s2_rotate_seconds:median --> | 9.65<!-- p6:fm5-evidence-flow-10gib-large-file@s3_clone_seconds:median --> | 30.89<!-- p6:fm5-evidence-flow-10gib-large-file@s4_manifest_seconds:median --> | 21.58<!-- p6:fm5-evidence-flow-10gib-large-file@s5_copy_seconds:median --> | 38.98<!-- p6:fm5-evidence-flow-10gib-large-file@s6_verify_seconds:median --> |
| 100 GiB | 4.16<!-- p6:fm5-evidence-flow-100gib-large-file@s1_snapshot_seconds:median --> | 2.99<!-- p6:fm5-evidence-flow-100gib-large-file@s2_rotate_seconds:median --> | 9.67<!-- p6:fm5-evidence-flow-100gib-large-file@s3_clone_seconds:median --> | 342.58<!-- p6:fm5-evidence-flow-100gib-large-file@s4_manifest_seconds:median --> | 21.74<!-- p6:fm5-evidence-flow-100gib-large-file@s5_copy_seconds:median --> | 351.54<!-- p6:fm5-evidence-flow-100gib-large-file@s6_verify_seconds:median --> |

全ファイルの SHA-256 の作成（S4）と検証（S6）が、データ量に応じて伸びた。S1、S3、S5 の中央値は、データ量が 1 GiB から 100 GiB に増えてもほぼ変わらなかった。S2 は 0.48<!-- p6:fm5-evidence-flow-1gib-large-file@s2_rotate_seconds:median --> 秒から 2.99<!-- p6:fm5-evidence-flow-100gib-large-file@s2_rotate_seconds:median --> 秒に伸びたが、どちらも 3 秒以下だった（上の表）。通しの中央値と S1〜S6 の中央値の和の差（1 GiB で約 35 秒）は、表にない S7 と S8 の時間である。

### 改ざんの検出と削除の拒否

改ざんの検出は、保全した 5 ファイルの作業用の複写と、メモリ上の取り扱い記録に変更を加え、変更のない複写を対照にして確かめた。クローンや証拠用ボリュームには変更を加えていない。

| 確認 | 結果 | 試行 | 根拠 |
|---|---|---|---|
| ファイルの 1 バイトの変更 | 検出された | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> 回だけ測った、再現は未確認 |
| ファイルの削除 | 検出された | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> 回だけ測った、再現は未確認 |
| ファイルの追加 | 検出された | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> 回だけ測った、再現は未確認 |
| 取り扱い記録の途中の行の削除 | 検出された | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> 回だけ測った、再現は未確認 |
| 取り扱い記録の書き換え | 検出された | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> 回だけ測った、再現は未確認 |
| 取り扱い記録の最後の行の削除（最後の行のハッシュを外部に固定していない） | 検出されなかった | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> 回だけ測った、再現は未確認 |
| 取り扱い記録の最後の行の削除（最後の行のハッシュを外部に固定している） | 検出された | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> | 1<!-- p6:fm5-tamper-check-evidence-nfs:n --> 回だけ測った、再現は未確認 |

FlexClone が残っているあいだ、クローンの元の Snapshot の削除は、通しの 10 回すべてで ONTAP が拒否した（エラーコード 1638555、削除は 0 回）。REST は `DELETE /api/storage/volumes/{volume.uuid}/snapshots/{uuid}` で、Snapshot の UUID を指定した。ジョブは失敗し（HTTP 500、所要 10.16 から 10.17 秒）、メッセージは`Snapshot "…" of volume "…" in SVM "…" has not expired or is locked.`で、続けて `snapshot show -fields owners, expiry-time, snaplock-expiry-time` での確認を促す（名前は省く）。クローンのない別の Snapshot の削除は 10 回とも成功した（対照、HTTP 200、所要 2.07 から 2.08 秒）。メッセージにクローンの語はなく、この測定の Snapshot はロックなしで保持期間もなかった。`snapshot show -fields owners` は読んでいないので、拒否の理由がクローンであることは、対照との差から読んだものである。日付は 2026-11-30（UTC）、ONTAP は 9.19.1P4。この群は記録 1<!-- p6:fm5-clone-snapshot-hold-parent-rest:n --> 件にまとめた 10 回で、再現は未確認である。クローンを先に削除してから Snapshot を削除する操作は試していない。この拒否は、クローンが残っているあいだの挙動の観測で、管理者権限を持つ主体による削除への防御としては測っていない。ロック付き Snapshot は、この文書の範囲外である。ONTAP の文書で読んだ範囲は、[ガイド](forensics-evidence-guide.md#手順の順序とランブックとの差分)にある。

### ハッシュの外部への固定

取り扱い記録の最新の行のハッシュを、検証用ボリュームのタグの値に書き（`aws fsx tag-resource`）、CloudTrail にその値が残るかを確かめた。2026-11-30（UTC）の 1 回の結果である。

| 確認 | 結果 |
|---|---|
| CloudTrail の `TagResource` のイベント | 呼び出しの時刻（送信の 1 秒後）で記録された |
| イベントの `requestParameters` | `resourceARN` だけで、タグのキーと値はなかった |
| ボリュームのタグの値 | 約 17 分後の読み戻しで、固定したハッシュと一致した |
| ログファイルの検証（`validate-logs`、2026-12-01 に実行） | ダイジェストファイル 2 件のうち 2 件、ログファイル 32 件のうち 32 件が valid。タグ付けのイベントは検証済みのログファイルに含まれていた |

呼び出しと時刻は、改ざんを検出できる記録に入った。ハッシュの値は CloudTrail のログに入らず、ボリュームのタグだけにあり、ボリュームの管理者が変更や削除をできる場所である。1 回の観測で、再現は未確認である。

> **セキュリティに関する補足**: ハッシュをタグに固定しても、値そのものは CloudTrail のログに残らない（この節の観測）。タグの値が変えられたかどうかを、ログから確かめる手段は測っていない。外部に固定する値は、ボリュームの管理者とは別の主体が書き込める場所に置く構成を、別に検討する必要がある。

## 測っていないこと

次の項目は、この文書の測定に含めていない、または 3 回に満たない。各項目の先頭に、理由の区分（承認の範囲、環境、費用、不可逆性、範囲外）を示す。区分のない項目は、3 回に満たない測定で、再現は未確認である。

| 項目 | 理由と状態 |
|---|---|
| AD 参加 SVM の SMB 監査 | 共有の AD に試験用のアカウントを作る必要があり、この環境の承認の範囲に含めなかった。SMB の記録は先行記録 [6] の引用のみ |
| 監査を有効にしたときの I/O への影響（スループット、遅延） | 範囲外: 測っていない。測るには、監査の有無で同じ負荷を比べる測定が要る |
| ほかの ONTAP の版 | 環境: 9.19.1P4 だけ。先行記録は 9.18.1P3D1 と 9.18.1P6。版による違いは言えない |
| Multi-AZ | 環境: 検証用ファイルシステムは SINGLE_AZ_1。測るには別のファイルシステムが要る |
| 第 2 世代のファイルシステム | 環境: 検証用に用意していない |
| 複数 HA ペアの構成 | 環境: 検証用ファイルシステムは HA ペア 1 つで、複数 HA ペアの構成は作っていない |
| SnapLock の監査ログボリューム、SnapLock Compliance ボリューム、Compliance Clock の初期化 | 削除が通らなくなる期間が生じる不可逆な操作で、承認を得ていない。Compliance Clock は読み取りだけで、2 ノードが時刻を返した |
| Snapshot のロック（ロック付き Snapshot） | 期限までボリュームを削除できなくなる不可逆な操作で、承認を得ていない。通しはロックなしの Snapshot で測った |
| S3 Object Lock、AWS Backup の Vault Lock | 保持期間のあいだ削除できなくなるため、実行していない |
| CloudTrail Lake | 作っていない。単価だけを AWS Price List API（AWSCloudTrail、ap-northeast-1、2026-11-28）で読んだ。データイベントは 1 件あたり 0.000001 USD、取り込みは 2.5、1、0.5 USD/GB の 3 段階、1 年保持の取り込み（CloudTrail のログ）は 0.75 USD/GB、クエリのスキャンは 0.005 USD/GB、延長保持は 0.023 USD/GB-月。費用の見積りではない |
| 管理面の参照の監査の有効化 | `PATCH /api/security/audit` を読んだ値と同じ値で 1 回送り、HTTP 403 で拒否された（仮説、1 回）。ほかの役割や AWS サポートを通す経路は測っていない |
| 1 回あたり 5,000 件を超える CloudTrail のデータイベントの収集 | 範囲外: この測定の計画が 1 回あたり 5,000 件を上限に置き、上限を超える計画は実行していない |
| 100 GiB を超える保全のデータ量と SSD の増設 | 100 GiB を 2 回測ったのみ。SSD の増設は承認の範囲に含めていない |
| EMS の通知の宛先の作成と、通知の履歴 | 宛先は 0 件で、履歴の読み取りは宛先の指定が要り内容を読めていない。宛先の作成は承認の範囲に含めていない |
| FM3 の読んだ値と同じ値の `PATCH` | 1 回だけで、再現は未確認（仮説）。設定を書き換えうる操作なので繰り返していない |
| FM3 のログイン時の EMS イベント | 2 つのログインの群とも、新しい EMS イベントの有無が割れた（仮説）。どのイベントがログインによるかは判別していない |
| FM4 の記録の組ごとの時刻の差 | どの組も 1 回の実行（20 操作）で、再現は未確認。FSx のタグ変更の行は、呼び出しの時刻が 1 秒刻みで保存されている |
| FM5 の改ざんの検出とクローンの元の Snapshot の削除の拒否 | 各 1 件の記録（再現は未確認）。クローンを先に削除する操作と、保全したコピーの調査担当者のアクセスが監査ログに記録されるかは、この文書の群にない |
| ONTAP の REST で行った Snapshot 作成以外の変更の、CloudTrail の FSx の管理イベントへの現れ方 | Snapshot の作成だけを 1 回測った（次の小節）。ほかの変更は測っていない |
| 2026-12-21 以降の CloudTrail の S3 認証失敗イベント | 測定の日付がそれより前のため、403 の記録の確認項目に足していない |
| 監査の設定を変えた操作（`vserver audit modify`、`disable`）の記録 | 拒否された `PATCH /api/security/audit` が管理面の監査ログに残るか、`audit-policy-change`（ONTAP の既定のイベント）でファイルアクセス監査にどう記録されるかは見ていない。同じ手順で 1 回見ることができる |
| 管理面の監査ログと EMS が ONTAP 側に残る期間 | 読み取りの結果が返る範囲だけを見た。保持の長さは測っていない |
| CloudTrail の `eventTime` と管理面の監査ログの `timestamp` の差 | 2 つのログどうしの差は測っていない。管理面の組は、呼び出しの区間の中央との差だけを取った |
| 読み取りを抑えたときの S4 と S6 の所要時間、時間をおいた読み取り | 範囲外: 読み取りの上限なしで測った。データを書いた直後に読んでおり、キャッシュの影響は確かめていない |
| 証跡の保存先の分離（別アカウント、保持、オブジェクトのロック） | 既存の証跡 1 本を読んだ。保存先の設定は読まず、変更も承認の範囲に含めなかった |
| FM6（KEV の `forensicTriage`。測定ではなく文書の作業） | 測定ではなく、文書の作業。測定の対象にしていない |

## 参考文献

番号は本文の `[n]` に対応する。`[E-nnn]` は、[evidence-ledger.json](../agent/evidence-ledger.json) に登録した主張の番号である。日付は、公開日は各ページに表示された日付で、参照日はその URL の内容を確かめた日である。リポジトリ内の測定記録は、各リポジトリの既定ブランチを読んだ日を参照日とした。AWS の文書の URL は、参照日以降に到達を確かめていない。

| 番号 | 名称 | 発行主体 | 公開日・版 | URL | 参照日 | 根拠の種別 |
|---|---|---|---|---|---|---|
| 1 | Logging requests and events for access points（Amazon S3 ユーザーガイド） | AWS | 日付の表示なし | [docs.aws.amazon.com](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-monitoring-logging.html) | 2026-11-18 | documented |
| 2 | Logging data events（AWS CloudTrail ユーザーガイド） | AWS | 日付の表示なし | [docs.aws.amazon.com](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html) | 2026-11-19 | documented |
| 3 | CloudTrail record contents for management, data, and network activity events（AWS CloudTrail ユーザーガイド） | AWS | 日付の表示なし | [docs.aws.amazon.com](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) | 2026-11-19 | documented |
| 4 | Validating CloudTrail log file integrity（AWS CloudTrail ユーザーガイド） | AWS | 日付の表示なし | [docs.aws.amazon.com](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html) | 2026-11-19 | documented |
| 5 | アクセスポイントの認可の層（Hub のノート `access-point-authorization-layers.md`） | Hub（FSx-for-ONTAP-Adoption-Playbook） | 2026-08-26 の測定 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/en/domains/security-governance/notes/access-point-authorization-layers.md) | 2026-10-08 | 測定記録（各 1 回） |
| 6 | 監査ログの保存先と SMB のアクセス、管理アカウントのロックアウト（Hub のノート `audit-log-space-and-client-access.md`、`admin-account-lockout-and-recovery.md`） | Hub（FSx-for-ONTAP-Adoption-Playbook） | 2026-09-01 と 2026-09-02 の測定 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook) | 2026-11-19 | 測定記録 |
| 7 | `verification-results-fpolicy-s3ap-and-session.md` | Observability | 2026-08-26 の測定 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/verification-results-fpolicy-s3ap-and-session.md) | 2026-10-08 | 測定記録 |
| 8 | NFSv4.1 のファイルアクセス監査の実測 | Observability | 2026-10-12 の測定 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations) | 2026-11-18 | 測定記録（1 回） |
| 9 | 測定の集計 JSON（`benchmarks/forensics/results/`）と測定スクリプトの README | このリポジトリ | 本文の測定日 | [README](../../benchmarks/forensics/README.md) | 本文の測定日 | 測定記録 |
| 10 | AWS Price List API（サービス `AWSCloudTrail`、ap-northeast-1） | AWS | API の応答 | URL なし | 2026-11-28 | documented |
| 11 | 復旧の測定結果 | このリポジトリ | 本文の測定日 | [recovery-measurement-results.md](recovery-measurement-results.md) | 本文の測定日 | 測定記録 |

番号 5 から 8 は、各リポジトリの記録の名称と日付を引くにとどめ、記録の内容は各リポジトリで確認する。
