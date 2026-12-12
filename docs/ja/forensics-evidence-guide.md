# 侵害の調査で「誰が・何を・いつ」を答える証跡は、経路ごとに記録が残るログソースが違い、保全の所要時間と突き合わせの時間幅は自環境の測定で決める値である

> **概要**: 第 3 の柱「フォレンジック」の導入手順をまとめる。アクセスの経路ごとに、どのログソースが何を残し何を残さないか、証跡を有効にする手順と副作用、複数のログの時刻の突き合わせ、データ側で証跡を保全する手順と所要時間、取り扱い記録と個人データ、復旧点の判断の記録の書き方、KEV の `forensicTriage` の使い方、証跡の取り方の選び方を書く。数値はすべて東京リージョンの検証用ファイルシステム 1 台での測定で、[測定結果](forensics-measurement-results.md)に環境と回数がある。測っていないことは「測っていない」と書く。

## 決めるパラメーター

この表は、本番に入れる前に自組織で決める値を集める。「このリポジトリでの値」は、このリポジトリの文書とコードにある値で、測定の値は環境を併記した。値が書かれていない行は、読者が決める。S1〜S8 は、データ側の保全の段階で、[手順の順序とランブックとの差分](#手順の順序とランブックとの差分)で定義する。`basis_tier` は、窓の根拠の強さを示す判断の記録の項目で、[侵害の疑いのある期間の導き方](#侵害の疑いのある期間の導き方)で定義する。

| パラメーター | このリポジトリでの値 | 決め方 | 設定する場所 | 本番に入れる前の確認 |
|---|---|---|---|---|
| 監査する経路（NFS、SMB、S3 Access Points、管理面） | 経路の表（本文）。S3 Access Points は ONTAP の監査と CloudTrail の両方 | 残したい要件に対し、経路ごとの「記録がないもの」の列を読み、足りない経路は別のログソースで補う | ONTAP の監査、証跡、管理面の転送 | 各経路で試験操作を 1 回行い、記録が出ることと、出ない操作（HeadObject、`chmod` など）を確かめる |
| `vserver audit` の `-events` | 書いていない。ONTAP の既定は `file-ops`、`cifs-logon-logoff`、`audit-policy-change`（[vserver audit create](https://docs.netapp.com/us-en/ontap-cli/vserver-audit-create.html)） | 調べたい操作（読み取り、書き込み、削除、ACL の変更、SMB のログオン）から選ぶ | `vserver audit create`、`modify` | `vserver audit show -instance` で確認する |
| `-format` | ランブックの例は `evtx`（ONTAP の既定）。この測定は XML（[測定結果](forensics-measurement-results.md)の環境の表）。EVTX の時刻の表記は SMB の先行記録だけ | 解析の道具が読める形 | `vserver audit create` | 選んだ形式で NFS の読み取りを 1 回記録し、時刻の表記と欄を確かめる。NFS と S3 Access Points の記録の欄は、EVTX で測っていない |
| 監査 ACE（NFSv4）と SACL（NTFS） | 測定で使った NFSv4 の監査 ACE は `nfs4_setfacl -a U:fdSF:EVERYONE@:rwaDdxtT <path>`（`benchmarks/forensics/ops_forensics.py`）。NTFS の SACL の値は書いていない | 持ち出しの調査なら、読み取り系のアクセス権を、成功と失敗の両方、継承つきで付ける。対象のパスはデータの分類から決める | ファイル側（NFSv4 の ACL、NTFS の SACL）。ONTAP の CLI か REST、NFS クライアント | 付ける前のファイルは記録されないので、有効化の日付を記録する。継承を確かめる |
| ローテーション（`-rotate-size`、`-rotate-schedule-*`） | `-rotate-size 100MB`（ランブックと測定）。時刻ベースは `-rotate-schedule-minute` が必須（NetApp の文書） | 記録が保存先に出るまでの待ち（ローテーションのサイズ ÷ 監査ログが増える速度）が、調査を始めたい時刻に許せる遅れを超えない最大のサイズにする。読み取りの急増を見る監視に使うなら、時刻ベースも併用する（時刻ベースの間隔が待ちの上限になる） | `vserver audit create` | 本番の読み取り量で、100 MB が満ちるまでの時間を測る。自動の間隔は測っていない |
| 保持（`-rotate-limit` か `-retention-duration`） | ランブックの例と測定は `-rotate-limit 0`。この 2 つは択一で、0（`0s`）は消さない | 保全の対象の SVM は 0。有限にするなら、ローテーションのたびに先にファイルを複写する | `vserver audit create` | 満杯でクライアントのアクセスが止まる（Hub の記録）。ランブックの[容量の規則](../runbooks/data-exfiltration-response.md#容量の規則--capacity-rule)を適用する |
| 監査ログの保存先（ボリュームのサイズ、場所、アクセス制限） | `vol_audit_prod`、既定 1024 MiB（`ProductionAuditVolumeSize`）。測定は 10 GiB | 残り日数 = 空き容量 ÷ 1 日の増加量（ランブックの容量の規則）。空き容量はボリュームのサイズ − 使用量 | CloudFormation（ボリューム）、ONTAP の CLI、export policy と共有の ACL、CloudWatch のアラーム | アラームは、残り日数が「ログの複写を終えるまでに要る日数 + 自組織が決める余裕」を下回ったときに通知する値に置く。監査を有効にしたときの I/O への影響は測っていない |
| 管理面の監査の対象 | 変更と CLI の `show` は記録され、REST の `GET` は記録なし。参照の監査の有効化は、`fsxadmin` で HTTP 403（1 回） | 参照の記録が要るなら、別の手段（SIEM の接続元の記録など）を足すかを決める | ONTAP の管理面 | 参照が記録されない前提で足りるかを確かめる |
| 管理面の監査ログの転送 | 1 回の実行、サーバー検証なし。到着は呼び出しの戻りから 3.0〜8.1 秒（20 回、1 回の実行） | 転送先の保持、検索の権限、費用（取り込みの単価は取得していない） | `cluster log-forwarding`（クラスタ全体） | サーバー検証を有効にした構成を別に測る。他のセッションの管理操作も流れる |
| CloudTrail の証跡の種類と範囲 | 既存の証跡 1 本が、S3 Access Points のデータイベントを記録していた。セレクターの内容は記録していない。FSx のデータイベントの `resources.type` は `AWS::FSx::Volume`（AWS の文書） | 記録するアクセスポイントの範囲と、管理イベントの有無を決める | CloudTrail の高度なイベントセレクター | `aws cloudtrail get-event-selectors` でセレクターを読み、テスト用の 1 オブジェクトを `GetObject` して、`resources` を確かめる |
| CloudTrail の保存先の分離と保持 | 書いていない。測定に使った証跡の保存先が、本番の管理者から分離されていたかは記録していない。Event history は過去 90 日の管理イベントだけ（AWS の文書） | 保存先のバケットを本番の管理者と別のアカウントに置くか、ライフサイクルとオブジェクトのロックが要るかを決める（S3 Object Lock は測っていない） | S3、証跡の設定 | 保存先のバケットポリシーを、本番の管理者が書き換えられないことを確かめる |
| ログファイルの整合性検証（`validate-logs`） | 有効。ダイジェスト 8 件中 8 件、ログファイル 193 件中 193 件が有効（2026-11-28、1 回）。ダイジェストは 1 時間ごと（AWS の文書） | 対象期間を含むダイジェストが届いてから、複写の前に配信元で実行する | 証跡の設定、AWS CLI | 複写後は `validate-logs` が使えないので、ログとダイジェストの SHA-256 の一覧で補う |
| 窓の式の入力（分解能、差の最大、待ち時間） | 式は本文。時間幅は、S3 Access Points の操作（CloudTrail と ONTAP の監査の 2 つのログ）で 2.66 秒（n=64）、NFS の書き込み（監査ログとファイルの mtime）で 0.0107 秒（n=40）、FSx のタグ変更（呼び出しの区間の中央と CloudTrail）で 2.69 秒（n=40）、管理面の `PATCH`（呼び出しの区間の中央と管理面の監査ログ）で 3.026 秒（n=40）、Snapshot の作成（呼び出しの区間の中央と作成時刻）で 2.966 秒（n=40）。待ち時間は本文の表 | 自環境で同じ操作を 2 つのログに記録させ、20 回以上の差を取る。最大は上限ではない | 運用の手順 | 測る前は、広めの窓を使い、`basis_tier` を強くしない |
| 基準の時計とずれの記録 | 基準はサービス提供者が決める。クライアントは chrony の補正値 50 ミリ秒以内を要求した。ONTAP の NTP の参照先は 1 件（読み取り 1 回） | 保全の開始時に、ONTAP、クライアント、操作端末の時計を 1 回ずつ記録する | 運用の手順（ランブックの Phase 2 手順 0） | 補正値を窓に足す。表示のタイムゾーンを UTC に直す |
| 保全の Snapshot のロック | 測定はロックなし。ロックは元に戻せない操作で、未実行 | 本文の「ロック付き Snapshot を使うかの判断」の表 | ONTAP（`volume snapshot create`）、Amazon FSx API の `CreateSnapshot` | ロックを使うなら、期限と副作用（以前の版へ戻せない [E-057]）の承認を得る |
| 保全用の FlexClone と export policy | 読み取り専用の export policy、`ro,nosuid,nodev,noexec` | 調査端末の IP だけに読み取りを許可する | ONTAP（export policy）、調査端末 | 別のホストから書き込みマウントが拒否されることを確かめる |
| 読み取りの上限と時間帯（S4 と S6） | 式は 64 MiB/s。測定は上限なしで 299 MiB/s 以上 | 調査中のファイルシステムのスループット使用率（CloudWatch の `FileServerDiskThroughputUtilization` と `NetworkThroughputUtilization`）の平常時の最大に、調査の読み取りを足しても 50% を超えない値。測定の式は 64 MiB/s（スループット容量 128 MBps の 50%） | 一覧を作る道具、クライアント | 読み取りを抑えたときの所要時間は測っていない。自環境で 10 GiB を測る |
| 取り扱い記録の保存先と、最終行のハッシュの固定先 | 別ボリュームとファイルシステムの外の 2 か所。ボリュームのタグは、管理者が書き換えられるので不適 | ボリュームの管理者とは別の主体が書き込める場所を決める | 運用の手順 | 最終行の削除を検出できることを、自環境で再現する |
| 個人データの保管の期間と閲覧権限 | 書いていない。サービス提供者が法務の担当と決める | 法務の担当と決める（この文書は決めない） | 運用の手順 | 保管期間の満了後の削除手順を、取り扱い記録に書く |
| KEV の `forensicTriage` を保全の起点にする運用 | `Yes` で S1 から S3 を始める目印にする。`No` と欄なしを「不要」と読まない | BOD 26-04 の対象か、組織の方針かで決める | 運用の手順 | 取得は 1 回で履歴がない。カタログの値の変更への追随は未確認 |

## 第 3 の柱の範囲と法務の境界

第 3 の柱の範囲は、アクセスの経路ごとに残る証跡の整理、侵害のあとにデータ側で証跡を保全する手順、証跡の時刻の突き合わせ、復旧点の判断の記録の書き方、KEV の `forensicTriage` の使い方である。コンピュートの証跡（メモリ、プロセス、OS のログ）の取得は範囲外で、この文書は手順を書かない。

この文書はガバナンス上の指針であり、法務、コンプライアンス、規制上の判断ではない。証跡の法的な証拠能力、保存期間の法定要件、当局や関係者への通知の要否は、この文書が示さない。サービス提供者が自分の法務の担当と決める。この文書で「証拠保全」と書くときは、このプロジェクトが提供する手順の名前（データの複写と SHA-256 の記録）を指し、手順を踏んだことが法的な証拠能力を保証するわけではない。AI の出力を調査に使う場合は、補助の信号であり、最終判断ではない。

次の表は、この柱が決めることと決めないことを分ける。

| 区分 | 内容 | 決める人 |
|---|---|---|
| この文書が整理する | 経路ごとのログソース、有効にする手順と副作用、時刻の突き合わせの方法、データ側の保全の手順と所要時間、判断の記録の書き方 | このプロジェクト（実測の範囲に限る） |
| サービス提供者が決める | どの経路の監査を有効にするか、保管の期間と保管先、基準にする時計、保全の対象のワークロード、誰が証跡に触れるか | サービス提供者 |
| 法務の担当と決める | 証拠能力、法定の保存期間、通知の要否 | サービス提供者と法務の担当。この文書は示さない |
| 範囲外 | コンピュートの証跡の取得 | サービス提供者の別の手順 |

次の表は、記録ごとに、取れる主体とこの文書の扱いを分ける。コンピュートの調査の考え方は、[AWS Security Incident Response Guide](https://docs.aws.amazon.com/whitepapers/latest/aws-security-incident-response-guide/welcome.html) を参照する。

| 記録 | 取れる主体 | この文書の扱い |
|---|---|---|
| CloudTrail の Amazon FSx API の呼び出し | AWS が記録し、読者が保全する | 経路の表と保全の手順 |
| ONTAP のファイルアクセス監査、管理面の監査ログ | 読者が有効にし、保全する | 有効化の手順と保全の手順 |
| AWS の内部のデータの動き | AWS の記録で、読者は取れない | 書かない |
| コンピュートのメモリ、プロセス、ディスク | 読者 | 範囲外 |

この柱は、AWS Well-Architected Framework の SEC10-BP03（Prepare forensic capabilities）に対応づける。対応の表は framework mapping の[ベストプラクティス ID との対応](cyber-resilience-framework-mapping.md#ベストプラクティス-id-との対応)にあり、ここには写さない。想定する脅威の類型は、framework mapping の「想定する脅威の類型」の節にある。

第 1 の柱は KEV の `forensicTriage` の値を Issue に表示するだけで、第 2 の柱は復旧点の判断の記録を受けて復元する。第 3 の柱は判断の記録を書いて第 2 の柱へ渡す。向きは[プログラム文書](cyber-resilience-programme.md#3-本の柱)に従い、この文書は変えない。

## アクセスの経路ごとの証跡

経路ごとに、ログソースが何を記録し、何を記録しないかを 1 つの表にまとめる。日付と環境は、特に書かない限り 2026-11-25 から 11-30（UTC）、ONTAP 9.19.1P4、第 1 世代 SINGLE_AZ_1 の 1 台である。根拠の書き方は、測定結果の[根拠の表記](forensics-measurement-results.md#根拠の表記)と同じである。「先行記録」は、Hub と Observability が公開している測定の記録を指す。NFS と SMB の記録の所在を引く索引は、Hub の[確認済みの所在マップ](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/11c405bc88386ab89353722187e5b6a9fc9f0fbf/docs/ja/reference/verification-evidence-locator.md)（日本語のみ）にある。

次の図は、経路ごとの記録先と、記録の組ごとの突き合わせの時間幅を 1 枚にしたものである。内容は、次の「経路ごとの証跡の表」と、[突き合わせの時間幅](#突き合わせの時間幅)の表にある。「—」は、その組の測定値を載せていないことを示す。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/forensics/forensics-record-landing-dark%402x.png">
  <img src="../images/forensics/forensics-record-landing%402x.png" alt="4 つの経路（NFS、S3 Access Points、ONTAP の管理面、AWS の制御面）が、ONTAP のファイルアクセス監査、AWS CloudTrail、ONTAP の管理面の監査ログのどこに記録されるかと、記録の組ごとの突き合わせの時間幅。内容は直下の表と、時間幅の表にある。" width="920">
</picture>


### 経路ごとの証跡の表

| 経路 | ログソース | 記録されるもの | 記録がないもの | 時刻の表記と分解能 | 根拠 |
|---|---|---|---|---|---|
| NFS | ONTAP のファイルアクセス監査 | 作成、書き込み、読み取り、名前変更、削除。UID と接続元 IP が入った。NFSv4.1 では、権限のない UID の読み取りの拒否が失敗として残った | `chmod`、`chown`、`stat` は NFSv3 と NFSv4.1 のどちらも記録なし。NFSv3 の拒否された読み取りは、操作も失敗も記録なし。監査 ACE を付ける前のファイルは、先行記録で継承しなかった | UTC。記録の時刻と呼び出しの中央の差はミリ秒の桁 | 測定 4 回、全回一致（条件つきで確認、2026-11-26）。NFSv4.1 の拒否は先行記録の 3 回と結果が違い、条件の違いは突き合わせていない。今回の測定と先行記録で、監査 ACE に失敗の指定があったかも突き合わせていない。拒否の記録が要るなら、自環境で失敗の指定を付けて確かめる |
| NFS と SMB | FPolicy | NFS と SMB の操作の通知 | S3 Access Points 経由の操作は受けない [E-015]<!-- spoke-checked: e-015 --><!-- spoke-checked: protocol --> | なし | 先行記録の引用。再測定していない |
| SMB | ONTAP のファイルアクセス監査 | 操作、ユーザー名、クライアント IP | オブジェクトごとに最初の読み取りと書き込み以外 [E-019] | EVTX は `+00:00` つきで小数 6 桁（先行記録） | 先行記録の引用（2026-08-26 と 09-01、ONTAP 9.18.1P3D1）。AD 参加の SVM の SMB は今回測っていない |
| S3 Access Points | ONTAP のファイルアクセス監査 | ファイル名、操作、オフセット、バイト数、`Source`。書き込み、読み取り、一覧、削除 | 要求者の識別 [E-018]。HeadObject、キーのない GetObject、IAM で拒否された GetObject は記録なし | UTC | 測定 4<!-- p6:fm1-ap-probe-head-unix-s3-access-point:n --> 回、全回一致（条件つきで確認、UNIX と NTFS の 2 構成、2026-11-25） |
| S3 Access Points | CloudTrail のデータイベント | IAM プリンシパル（`userIdentity` の種別、セッションコンテキスト）、ソース IP、キー、アクセスポイントを含む `resources`、結果（HTTP 状態、404 と 403 の `errorCode`）、`additionalEventData` の `startTime` と `endTime`。HeadObject、404、403 も記録された | 最終的な利用者（サービスのロールが呼ぶとき）。ファイルのオフセットは、観測したフィールドになかった | `eventTime` は 1 秒。`startTime` と `endTime` はミリ秒（AWS の文書にない欄で、観測のみ）。`eventTime` からログファイルの作成まで 136.0<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:min --> から 294.0<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point@cloudtrail_delivery_seconds:max --> 秒（20 群の最小と最大） | 測定 4 回、全回一致（条件つきで確認）。既存のログ 2 範囲の読み取りでも、同じ 8 種のイベントを確認 |
| S3 Access Points | ARP | 書き込み系の検知 | 読み取りだけの持ち出し [E-012] | なし | ARP の検知条件として文書にあるのは書き込み系の挙動で、読み取りだけで発火する条件は読んだ文書にない。NFS の読み取りだけの負荷では反応しなかった（1 回）。S3 Access Points 経由の読み取りは試していない |
| ONTAP の管理面 | 管理面の監査ログ（`security audit log` に当たる REST） | REST の変更（`PATCH`、Snapshot の作成）と CLI パススルーの `show`。欄は `user`、`location`、`state`、`application` など | REST の `GET` は記録なし（4<!-- p6:fm3-mgmt-audit-read-get-rest:n --> 回）。テスト用の管理アカウントの成功ログインは 8 回のうち 0 回 | `+09:00` つき、1 秒 | 変更と `show` と `GET` は測定 4 回、全回一致（条件つきで確認、2026-11-26）。ログインは仮説（EMS の増減が回により割れた） |
| ONTAP の管理面 | EMS | イベントのログ。4 ラウンドのすべてでイベントが増え、ラウンドにより 4 種から 11 種 | どの操作がどのイベントを出したかの対応は、測っていない | `+09:00` つき、1 秒 | 測定 4 ラウンド。対応は測っていない |
| ONTAP の管理面 | 管理面の監査ログの CloudWatch Logs への転送 | 時刻、ノード、接続元、ユーザー、メソッドと URL、要求の本文、状態。20 回のうち 20 回が到着（呼び出しの戻りから到着まで 3.0〜8.1 秒） | 測っていない | 到着までの秒は左の欄 | 仮説（1 回の実行、サーバー検証なしの構成。再現は未確認）。Observability の記録は検証中と明記している |
| AWS の制御面 | CloudTrail の管理イベント | FSx API の呼び出し（タグの変更）。`eventTime`、`requestParameters`、`sourceIPAddress`、`userAgent`、`userIdentity` | ONTAP の REST で作った Snapshot は現れなかった [E-063]（1 回、ONTAP 9.19.1P4、ap-northeast-1、2026-12-07。結果は「FSx API と ONTAP の REST による Snapshot 作成の対照測定の結果」）。タグ以外の REST の変更は測っていない | `eventTime` は 1 秒。呼び出しの中央との差は −0.33 から 0.69 秒 | 測定 4 回、全回一致（条件つきで確認）。時刻の差は 20 操作の 1 回の実行 |

### 「誰が」を答えるログソースの分担

- NFS: ONTAP のファイルアクセス監査が、UID と接続元 IP を答える。UID から人への対応は、サービス提供者の ID 基盤で決める。
- SMB: ONTAP のファイルアクセス監査が、ユーザー名と接続元を答える。ただし、オブジェクトごとに最初の読み取りと書き込みだけである [E-019]。
- S3 Access Points: ONTAP の監査は要求者を記録しない [E-018]。IAM プリンシパルは CloudTrail のデータイベントが答える。プリンシパルがエンドユーザーかサービスのロールかは、呼び出し側の設計で決まる。S3AccessPoints-Serverless のポータルでは、CloudTrail がアクセスポイントの IAM ロールを呼び出し元として記録し、このロールは全利用者で同じである。ファイルが読まれたことは分かっても、誰が要求したかは別の記録（Cognito のユーザーを持つ監査用の表）で辿る（[backend.ts のコメント](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns/blob/main/solutions/amplify-portal/amplify/backend.ts)、2026-12-05 に読んだ）。
- ONTAP の管理面: 管理面の監査ログの `user` の欄が答える。
- AWS の制御面: CloudTrail の管理イベントの `userIdentity` と `sourceIPAddress` が答える。
- AWS の IAM のエージェントとワークロードの ID（プレビュー、2026-12 発表。発表が挙げる対象は Amazon EKS、Amazon Bedrock AgentCore Runtime、Amazon Bedrock AgentCore Gateway）で動く呼び出し元: AWS の文書によると、そのワークロードが行う呼び出しの CloudTrail イベントに `userIdentity.onBehalfOf`（`subject`、`issuer`、`workloadIdentityTemplateArn`）が付くため、1 つの IAM ロールを共有する複数のワークロードを区別できる（[ログ記録とモニタリング](https://docs.aws.amazon.com/IAM/latest/UserGuide/workload-identity-logging-monitoring.html)、[発表](https://aws.amazon.com/about-aws/whats-new/2026/12/aws-iam-agent-workload-identity/)）。同じページは、CloudTrail の Event history に `onBehalfOf` の絞り込みはないと書いている。代わりの方法として、`AssumeRole` のイベントから始めてアクセスキー ID をたどる、または証跡を CloudWatch Logs Insights で検索する方法が考えられる。どちらもこのリポジトリでは試していない。この ID は使っておらず、FSx for ONTAP S3 Access Points の CloudTrail データイベントにこの欄が付くかも測っていない。

### 管理面を調べるときに見る記録

管理面の侵害を疑うときに、操作の種類ごとにどのログを見るかを、次の表にまとめる。`fsxadmin` で参照の監査を有効にする操作は、読んだ値と同じ値の `PATCH /api/security/audit` を 1 回送ると HTTP 403 で拒否された（ONTAP 9.19.1P4、2026-11-26、1 回、仮説）。ロール表（9.18.1P6、2026-11-04 取得）は `fsxadmin` の `security audit` を `readonly` と書く。このため、このファイルシステムでは参照の監査を有効にする要求が拒否され、参照の操作は既定のまま記録に残らない可能性がある。有効にできる別の経路は測っていない。

| 操作の種類 | 見るログ | 残る要求者の識別 | 残らないもの |
|---|---|---|---|
| ONTAP の REST の変更（`PATCH`、Snapshot の作成） | 管理面の監査ログ | `user` の欄。接続元の欄は `location` | 変更の前後の値は測っていない |
| CLI パススルーの `show` | 管理面の監査ログ | `user` の欄 | 4 回とも記録あり。他のコマンドは測っていない |
| ONTAP の REST の `GET` | 管理面の監査ログに記録なし（4 回） | なし | 参照の記録そのもの |
| 管理ログイン | 管理面の監査ログ（失敗は 3 回のうち 3 回）、EMS | 失敗のログインの `user` | 成功のログインは 8 回のうち 0 回。EMS との対応は仮説 |
| FSx API の変更（タグ） | CloudTrail の管理イベント | `userIdentity`、`sourceIPAddress` | ONTAP の REST の Snapshot 作成は現れなかった [E-063]（1 回。次の小節） |

### FSx API と ONTAP の REST による Snapshot 作成の対照測定の結果

ロックなしの Snapshot を、Amazon FSx API の `CreateSnapshot` と、ONTAP の REST の `POST /api/storage/volumes/{volume.uuid}/snapshots` で 1 つずつ作り、CloudTrail の管理イベントと ONTAP の管理面の監査ログを読んだ。条件は次のとおり。各経路 1 回（n=1）で、再現は未確認。

- ONTAP 9.19.1P4、ap-northeast-1、2026-12-07（UTC）、SINGLE_AZ_1 の検証用ファイルシステム 1 台。
- 使い捨ての 1 GiB のボリュームに、ロックも期限も付けない Snapshot を 2 つ作り、測定のあとにボリュームごと削除した。
- REST の呼び出しは `fsxadmin`（SSM のポートフォワード経由）、FSx API の呼び出しは IAM Identity Center（SSO）のロール。
- CloudTrail は `lookup-events` で、イベント名、リソース名、`fsx.amazonaws.com` の時間幅（呼び出しの約 6 分前から約 23 分後まで）を引いた。監査ログは `GET /api/security/audit/messages` で時間幅を指定して読んだ。

| 呼び出しの経路 | CloudTrail の管理イベント | ONTAP の管理面の監査ログ |
|---|---|---|
| FSx API の `CreateSnapshot`（16:21:16Z） | 記録あり。`eventName` は `CreateSnapshot`、`eventSource` は `fsx.amazonaws.com`、`userIdentity.type` は `AssumedRole`（ロールの引き受け）、`sourceIPAddress` は公開 IP アドレス、`managementEvent` は true、`readOnly` は false。`requestParameters` は `clientRequestToken` と `volumeId` だけで、Snapshot の名前は入らない。Snapshot の ID は `responseElements` にある | 記録あり。FSx のサービスが ONTAP の REST を呼んだ形で、`application` は `http`、`user` は `FSx-resource-management`、`role` は `fsxadmin`、`location` は公開 IP アドレス。`input` は `POST /api/storage/volumes/<uuid>/snapshots` と、`comment` に FSx の Snapshot の ID を持つ本文。続けて `PATCH`（`comment`）も記録された。`state` は `pending` と `success` の 2 行 |
| ONTAP の REST の `POST`（16:21:29Z、HTTP 202） | 記録なし [E-063]。呼び出しの約 23 分後までの `fsx.amazonaws.com` のイベントに、Snapshot の作成は FSx API の 1 件しかなかった。リソース名（ボリューム ID、Snapshot の名前）での検索も 0 件 | 記録あり。`application` は `http`、`user` は `fsxadmin`、`role` は `fsxadmin`、`location` はプライベートアドレス（ポートフォワード先の踏み台）。`input` は `POST /api/storage/volumes/<uuid>/snapshots : {"name":"u1e-rest-..."}`。`state` は `pending` と `success` の 2 行 |

- CloudTrail では、FSx API の呼び出しの約 40 秒後は 0 件で、約 3 分 15 秒後の確認で 1 件になった。確認の間隔が約 2.5 分なので、配信の遅れは 40 秒から 196 秒の間としか言えない。
- 監査ログの設定を読む `GET /api/security/audit` は `cli`、`http`、`ontapi` がいずれも `false` だった。それでも、REST の `POST` は記録された。この設定は参照（`GET`）の記録の切り替えで、変更の記録の条件ではない（この観測の範囲）。
- FSx API で作った Snapshot は、ONTAP の REST で一覧に出た。REST で作った Snapshot は、呼び出しから 1 分以内の `aws fsx describe-snapshots` に出ず、約 24 分後の確認では FSx の Snapshot ID と名前つきで `AVAILABLE` になっていた。現れた時刻は測っていない。ONTAP 側で REST により削除したあとも、FSx 側の一覧には約 2 分残り、`aws fsx delete-snapshot` で消した。
- ONTAP の REST で作った Snapshot の作成者は、CloudTrail では追えず [E-063]、管理面の監査ログの `user` と `location` で追う。FSx API の作成は、CloudTrail の `userIdentity` が呼び出した IAM の側を、監査ログの `FSx-resource-management` が ONTAP 側の実行者を答える。2 つの記録は、`eventTime`（1 秒）と監査ログの `timestamp`（`+09:00`、1 秒）の時刻で突き合わせる。
- 測っていないことは、2 回目以降の再現、ロック付きの Snapshot、`fsxadmin` 以外のロール、2.5 分より細かい CloudTrail の配信時刻、証跡（trail）を経由した S3 上のログ。

### 経路の表に入らない穴

- SMB は、オブジェクトごとに最初の読み取りと書き込みだけを監査する [E-019]。連続した読み取りの回数は、監査ログから数えられない。
- 監査ログの保存先ボリュームが満杯になると、クライアントのアクセスが止まる（Hub の記録、ONTAP 9.18.1P3D1、2 回）。有効にする側の副作用で、次の節に書く。
- 監査を有効にする前のアクセスは、記録に残らない。KEV の通知を受けたあとで有効にしても、過去の分は戻らない。

## 証跡を有効にする手順と副作用

次の表は、ログソースごとに、有効にする手順の有無と副作用をまとめる。ONTAP のファイルアクセス監査の手順は、Cyber の[データ持ち出し対応のランブック](../runbooks/data-exfiltration-response.md)の「svm-prod の監査の有効化手順」にあり、ここには写さない。

### ログソースごとの有効化と副作用

| ログソース | 有効にする手順 | 副作用と費用 | 根拠 |
|---|---|---|---|
| ONTAP のファイルアクセス監査（NFS、SMB、S3 Access Points） | `vserver audit create`（XML、保存先ボリューム、ローテーション）と `enable`。加えて、NTFS スタイルは SACL、UNIX スタイルは NFSv4 の監査 ACE を対象に付ける。ONTAP の CLI か REST で設定し、CloudFormation の SVM とボリュームのリソースに、監査の設定を作るプロパティはない [E-022] | 保存先ボリュームの容量。満杯になるとクライアントのアクセスが止まる（Hub の記録）。この測定は、XML、サイズ 100 MB のローテーション、削除なし（`-rotate-limit 0`）で動かした。`-rotate-limit 0` は古いファイルを消さないので、保存先の使用率の監視と、満杯になる前の複写が要る（ランブックの[容量の規則](../runbooks/data-exfiltration-response.md#容量の規則--capacity-rule)）。`-format` の ONTAP の既定は EVTX。ローテーションは `-rotate-size` か、時刻ベースの `-rotate-schedule-*`（`-rotate-schedule-minute` が必須）で決め、次のローテーションまで記録は保存先に出ない。監査を有効にしたときの I/O への影響は測っていない | 測定 4 回の記録の確認（FM1、FM2）。保存先の枯渇は先行記録の引用 |
| CloudTrail のデータイベント | 証跡の高度なイベントセレクターで、S3 Access Points のデータイベントを記録する。この測定は既存の証跡 1 本を読み、証跡は作っていない。読んだ証跡のセレクターの内容は記録していない。AWS の文書は FSx のデータイベントの `resources.type` を `AWS::FSx::Volume` と書く。測定したイベントの `resources` には `AWS::FSx::Volume`、`AWS::S3::AccessPoint`、`AWS::S3::Object` が入った。自環境の証跡が記録するかは、テスト用の 1 オブジェクトを `GetObject` して `resources` を読んで確かめる | データイベントは 1 件あたり 0.000001 USD（AWS Price List API、サービス AWSCloudTrail、ap-northeast-1、2026-11-28）。単価はリージョンと時期で変わるので、当日の Price List で確認する。月額は、月間のデータイベント数 × 0.000001 USD（S3 へ配信する場合。保存先の S3 の料金は別）。CloudWatch Logs へ配信する場合は別に課金される。件数は、自環境の測定から求める。配信は `eventTime` から数分かかる | 単価は AWS の API の応答。配信の遅れは測定 4 回 |
| 管理面の監査ログ | 変更の操作は既定で記録された。参照の監査を有効にする `security audit modify` は、`fsxadmin` の実行可能なコマンドの一覧（9.18.1P6、2026-11-04 取得）にない | 参照は記録に残らない可能性がある（上の節）。ほかの役割や AWS サポートを通す経路は測っていない | 一覧の取得と、`PATCH` の拒否 1 回 |
| EMS | 既定でイベントが出る。通知の宛先は 0 件で、作成は承認の範囲に含めていない | 宛先の作成は測っていない。通知の履歴を読むには宛先の指定が要り、宛先が 0 件なので内容を読めていない | 読み取り 1 回 |
| 管理面の監査ログの CloudWatch Logs への転送 | `cluster log-forwarding` の作成。クラスタ全体の設定で、他のセッションの管理操作の記録も転送先へ流れる。1 回目は、宛先を DNS 名で指定したとき（クラスタがプライベート DNS 名を解決できなかった）と、IP アドレスで指定して暗号化なしの TCP にしたとき（接続の確認が拒否された）の両方で拒否された。2 回目は、宛先を IP アドレスで指定し、`-force` あり、サーバー検証なしの暗号化 TCP で作成できた | 費用の単価は取得していない。測定後に宛先と周辺の構成を削除した | 仮説（1 回の実行）。Observability の[構成の記録](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/ja/architecture-evolution-syslog-vpce.md)は 2026-06-28 に検証中と明記している |

> **セキュリティに関する補足**: 転送の宛先は、サーバー検証なしの暗号化 TCP で作った。通信は暗号化されるが、宛先が意図したエンドポイントかどうかは確認していない。本番で使うときは、サーバー検証を有効にした構成を別に測る必要がある。

### 有効化の順序と事前の準備

- 監査は、侵害を疑う前に有効にする。受け取りのあとに有効にしても、それ以前のアクセスは残らない。
- ローテーションの前に、保存先ボリュームの使用率を確認する。保持数を有限にする場合は、ローテーションのサイズ × 保持数 + Snapshot が抱える容量を、ボリュームのサイズより小さく保つ。見積りの式はランブックにある。
- ローテーション数による削除を避けたい保全の対象の SVM では、`-rotate-limit 0` にする。`-rotate-limit 0` は満杯になるまで増え続けるので、使用率のアラームと、増加量からの残り日数の見積り（ランブックの容量の規則）が要る。しきい値と保持の長さは、サービス提供者が決める。
- 管理面の監査ログと EMS が ONTAP 側でいつまで残るかは測っていない。侵害を疑ったら、封じ込めの前に退避する（ランブックの Phase 2 手順 5）。
- ONTAP のファイルアクセス監査は、REST のファイル API で取得し、取得したバイト数を ONTAP 側のファイルサイズと突き合わせてから、件数を数える。NFS で読むときは、直前にマウントし直すか `noac` を使う。
- CloudTrail のログファイルの検証（`validate-logs`）は、次のダイジェストが届いてから実行する。測定では、ダイジェスト 8 件のうち 8 件、ログファイル 193 件のうち 193 件が有効だった（2026-11-28、1 回、再現は未確認）。この検証は配信元のバケットを読んだ場合で、複写したログには当てはまらない。AWS CLI は配信された場所のファイルを検証するので、複写の前に配信元で実行して結果を取り扱い記録に残し、複写後はログとダイジェストの SHA-256 の一覧で示す。

> **コストに関する補足**: 費用は、単価と前提が書けるときだけ金額で書く。この文書が書く金額は、CloudTrail のデータイベントの単価だけである。CloudTrail Lake、CloudWatch Logs の取り込み、SSD の追加の単価は、当日の Pricing API で確認する。

## 時刻の突き合わせ

複数のログの記録を時系列に並べるには、ログソースごとの時刻の表記と分解能、時計の出どころを知り、同じ操作を記録する 2 つのログの差を測る必要がある。値は測定結果の[時刻の節](forensics-measurement-results.md#fm4時刻)にあり、この節は読み方と使い方を書く。

### ログソースごとの時刻の表記と出どころ

| ログソース | 表記 | 分解能 | 時計の出どころ |
|---|---|---|---|
| ONTAP のクラスタ時刻（`cluster date show`） | タイムゾーンつきの文字列 | 1 秒 | クラスタの NTP。NTP の参照先は 1 件で、AWS が文書化している時刻同期サービスのリンクローカルアドレスだった（読み取り 1 回）。`fsxadmin` の一覧に NTP サーバーの作成と変更はない（9.18.1P6、2026-11-04 取得） |
| ONTAP のファイルアクセス監査ログ | UTC。先行記録では XML が小数 9 桁、EVTX が `+00:00` つきで小数 6 桁。桁数は表記の細かさで、精度は別 | 呼び出しの中央との差がミリ秒の桁 | 同上 |
| 管理面の監査ログ、EMS | `+09:00` つき | 1 秒（EMS は 40 件のうち小数部のあるものが 0 件） | 同上 |
| Snapshot の作成時刻 | 1 秒刻み | 1 秒 | 同上 |
| CloudTrail の `eventTime` | UTC | 1 秒 | リクエストが完了した時刻で、API エンドポイントを提供するホストの時計に由来する。AWS のサービスは一般に NTP で時計を合わせる（AWS の文書に記述あり、2026-11-19）。精度の数値は文書にない |
| CloudTrail の `startTime` と `endTime` | エポックミリ秒 | 1 ミリ秒 | 同上。AWS の文書にない欄で、観測のみ |
| クライアントの時計 | chrony（Amazon Time Sync Service） | ミリ秒 | AWS。試験の前に補正値の絶対値が 50 ミリ秒以内であることを要求した。この 50 ミリ秒は、下の時間幅の値に含まれない。本番では `chronyc tracking` の補正値を時間幅に足す |
| 保守者の端末 | macOS の時刻同期 | ミリ秒 | 端末。ONTAP の時刻との差は 1 回だけ測り、−54.6 ミリ秒（往復 61.0 ミリ秒）で、分解能未満の参考値。本番の突き合わせの手順では使わない |

ONTAP のクラスタ時刻の参照先を変更する手段は、`fsxadmin` の一覧にない。時計の出どころが AWS 側で決まる場合は、基準の時計をサービス提供者が選ぶ。管理面の監査ログと EMS の `+09:00` は、この検証用ファイルシステム（ap-northeast-1）の値である。他の環境では `cluster date show` で表示のタイムゾーンを確かめ、突き合わせの前に UTC へ直す。クラスタのタイムゾーンを誰が決めるか（読者の設定か AWS の既定か）は確かめていない。AD のドメインコントローラーと Windows クライアントの時計は、AD 参加の SVM の SMB を測っていないので、この測定の対象外である。

### 突き合わせの時間幅

時間幅は、次の式で決める。

`時間幅 = max(|記録 A の時刻 − 記録 B の時刻|) + (A の分解能 + B の分解能)`

最大は、この環境で測った n 回の観測の最大で、上限ではない。n が 20 に満たない組と、測っていない組は、式だけを書き、値を書かない。記録元が 1 つの組（FSx のタグ変更、管理面の `PATCH`、Snapshot の作成）は、B に呼び出しの区間の中央を使い、差を「記録元の時刻 − 呼び出しの区間の中央」とした。次の表は、測定結果の値である。単位は秒、日付は 2026-11-25 から 11-29（UTC）、1 台の検証用ファイルシステムと 1 つのクライアントでの値である。

| 記録の組 | n | 差の絶対値の最大（秒） | 分解能の和（秒） | 時間幅（秒） |
|---|---|---|---|---|
| S3 Access Points の操作: CloudTrail と ONTAP のファイルアクセス監査ログ | 64 | 1.66 | 1.00 | 2.66 |
| NFS の書き込み: ONTAP のファイルアクセス監査ログとファイルの mtime | 40 | 0.0097 | 0.0010 | 0.0107 |
| FSx のタグ変更: 呼び出しの区間の中央と CloudTrail の `eventTime` | 40 | 0.69 | 2.000 | 2.69 |
| FSx のタグ変更（管理面の測定の 4 回） | 4 | 0.5 | 2.0 | 式だけ（n が 20 に満たない） |
| 管理面の `PATCH`: 呼び出しの区間の中央と管理面の監査ログ（夕方と朝に 20 操作ずつ） | 40 | 2.025 | 1.001 | 3.026 |
| Snapshot の作成: 呼び出しの区間の中央と Snapshot の作成時刻（夕方と朝に 20 操作ずつ） | 40 | 1.965 | 1.001 | 2.966 |
| 上記以外の組（CloudTrail の `eventTime` と管理面の監査ログの `timestamp` など） | なし | なし | 1 秒刻みのログを含む | 式だけ。2 つのログどうしの差は測っていない |

管理面の `PATCH` と Snapshot の作成の 2 行は、夕方 20 操作と朝 20 操作の差から求めた。どちらの行も、差は 40 件とも負で（記録元の時刻が呼び出しの区間の中央より前）、符号つきで -2.02<!-- p6:fm4-clock-pair-mgmt-patch-mgmt-audit-evening:min --> から -1.00<!-- p6:fm4-clock-pair-snapshot-snapshot-morning:max --> 秒だった。夕方と朝の最小、中央値、最大の差は、どれも 0.05 秒以内だった。差の中心は、呼び出しの所要時間の半分と、1 秒刻みへの切り捨てに合う（所要時間の中央値は `PATCH` が 2.09 秒、Snapshot の作成が 2.07 秒、各 20 回。計算は[測定結果の時間幅の節](forensics-measurement-results.md#突き合わせの時間幅)）。この 2 行は時計のずれの大きさではない。差の中心は呼び出しの所要時間に依存するので、所要時間が違う環境では値が変わると考える（所要時間を変えた測定はしていない）。記録元の時刻は、どちらの行も 40 件とも中央より前だったので、探す範囲を中央より前だけに狭めることもできる。本番では中央の前後に取り、自分の環境で測ってから狭める。

この値は、この環境の測定値である。ほかの環境では、同じ手順（同じ操作を 2 つのログに記録し、20 回以上の差を取る）で測り直す。呼び出しの時刻を 1 秒刻みで保存した組には、最大 1 秒の誤差が加わる。

### 記録が読めるまでの待ち

記録が読めるまでの待ちは、調査を始められる時刻を遅らせる。窓の式には入らないので、別に足す。

| ログソース | 記録が読めるまでの待ち | 根拠 |
|---|---|---|
| CloudTrail のログファイル | `eventTime` からログファイルが S3 に作られるまで 136.0<!-- p6:fm1-ap-probe-denied-get-unix-s3-access-point@cloudtrail_delivery_seconds:min --> から 294.0<!-- p6:fm1-ap-probe-get-404-unix-s3-access-point@cloudtrail_delivery_seconds:max --> 秒（20 群の最小と最大、2026-11-25） | 1 日の観測で、上限ではない。再現は未確認 |
| CloudTrail のダイジェスト | 1 時間ごと。`validate-logs` は、対象期間を含むダイジェストが届いてから実行する | AWS の文書（[ログファイルの整合性検証](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)） |
| ONTAP のファイルアクセス監査 | 次のローテーションまで保存先に出ない。手動の `rotate-log` のあとは、0.20 から 5.65 秒（NFSv3 と NFSv4.1 を各 4 回試し、値が取れた 5 回の範囲） | 測定結果の[監査ログが読めるまでの時間](forensics-measurement-results.md#監査ログが読めるまでの時間)。自動の間隔は測っていない |
| 管理面の監査ログの転送 | 呼び出しの戻りから 3.0 から 8.1 秒（20 回） | 1 回の実行、サーバー検証なしの構成 |

### 本番での絞り方と不一致が疑われるとき

測定は、試験操作ごとの一意なキーで 2 つのログを結んだ。この結び方はずれを測る方法で、本番では使わない。同じ名前のファイルを後で別のプロトコルが読むと、ファイル名では誤って結びつく。本番では、時間幅、パス、操作の種類、プリンシパルの対応表（ONTAP のアイデンティティと IAM プリンシパルの対応）で絞る。時間幅の中に複数の候補が残るときは、1 つに決めず、候補を併記する。

保全の開始時に、ONTAP、クライアント、操作端末の時計を 1 回ずつ記録する（ランブックの Phase 2 手順 0）。ログ間の時刻の不一致が疑われるとき（差が測定の最大を超えるとき）は、次の順に進む。

1. クライアントの時計の補正値と NTP の状態を確かめる（`chronyc tracking`）。
2. ONTAP のクラスタ時刻を `cluster date show` で読み、クライアントの時計との差を記録する。
3. CloudTrail の `eventTime` を基準にするかを決める。基準の時計は、サービス提供者の決定である。決めた基準と、各ログのずれを、判断の記録の `clock_source` に書く。

## データ側の証拠保全の手順

侵害を疑ったあとに、FSx for ONTAP のデータ側で証跡を保全する手順である。揮発する証跡を先に押さえる順にする。手順の本体は Cyber のランブック（[ランサムウェア復旧](../runbooks/ransomware-recovery.md)の「証拠保全」、[データ持ち出し対応](../runbooks/data-exfiltration-response.md)の Phase 2）にあり、この節はランブックとの差分、測定した所要時間、改ざんの検出だけを書く。

### 手順の順序とランブックとの差分

次の表の S1 から S8 は、測定の通しの段階である。S1 から S3 は、パッチの前に必要な最小の部分である。

| 段階 | 操作 | パッチとの関係 | ランブックとの差分 | データ持ち出し対応の Phase 2 |
|---|---|---|---|---|
| S1 | データボリュームと監査ログの保存先ボリュームの両方に、保持期間なしの Snapshot を取る | 前 | ランブックは、保持期間つきの Snapshot を、snapshot locking が有効なボリュームに限って取る。測定はロックなし。ロックを使うと、ロックしたものが残るあいだ ONTAP を以前の版へ戻せない [E-057] | 手順 2 |
| S2 | `vserver audit rotate-log` を実行し、確定した監査ログを複写する | 前 | 同じ。ローテーションのあとに複写する | 手順 1 と 3（ランブックは先にローテーションする） |
| S3 | Snapshot から FlexClone を作り、読み取り専用の export policy を設定し、読み取り専用でマウントする | 前 | マウントのオプションは `ro,nosuid,nodev,noexec` にする | 手順 3 が指す段階 S3 |
| S4 | クローンの全ファイルのパス、サイズ、SHA-256 の一覧を作る | 後 | ランブックにない。一覧の形式は下の節 | 手順 3 が指す段階 S4 |
| S5 | 一覧、`sha256sum` 用のテキスト、監査ログの複写を、別ボリュームとファイルシステムの外へ保存し、取り扱い記録に追記する | 後 | ランブックの Chain of Custody を、1 行 1 件の JSON の連鎖にした | 手順 3 |
| S6 | クローンと一覧を照合する | 後 | ランブックにない | 手順 3 が指す段階 S6 |
| S7 | クローンの元の Snapshot の削除を試す | 確認のみ | 測定の確認で、本番の手順ではない | なし |
| S8 | 最後にもう一度ローテーションする | 後 | S1 のあとから最後までの監査ログを複写する | 手順 3 の最後（調査の最後にもう一度ローテーションして複写する） |

クローンが残っている間、元の Snapshot の削除は 10 回とも拒否された（ONTAP 9.19.1P4、2026-11-30、REST の `DELETE`、1 GiB が 4 回、10 GiB が 4 回、100 GiB が 2 回）。ジョブは失敗し、HTTP 500、エラーコード 1638555 で、メッセージは`Snapshot "…" of volume "…" in SVM "…" has not expired or is locked.`だった（名前は省く）。クローンのない別の Snapshot の削除は 10 回とも成功した（対照）。この測定の Snapshot はロックなしで、保持期間も付けていない。メッセージにクローンの語はなく、`snapshot show -fields owners` は読んでいない。拒否の理由がクローンであることは、対照との差から読んだもので、所有者の表示では確かめていない。管理者権限を持つ主体がクローンを先に削除してから Snapshot を削除できるかは、試していない。

ONTAP の文書のうち、この点を書いていたのは、次の 3 ページである（どれも 2026-12-08 に全文を読んだ）。

- System Manager classic（ONTAP 9.7 以前）の手順書は、FlexClone の元になった Snapshot の削除は、クローンが使っているあいだ拒否されると書く（[Delete Snapshot copies with System Manager](https://docs.netapp.com/us-en/ontap-system-manager-classic/online-help-96-97/task_deleting_snapshot_copies.html)）。9.19.1P4 の CLI と REST を説明する文書ではない。
- CLI の `volume snapshot delete` の文書は、`-ignore-owners`（advanced 権限）を指定しなければ、所有者のタグを確認してから削除すると書く（[volume snapshot delete](https://docs.netapp.com/us-en/ontap-cli/volume-snapshot-delete.html)）。この測定は、`-ignore-owners` を試していない。
- 期限まで削除されないと書くのは、ロックした Snapshot である（[Lock an ONTAP snapshot for protection against ransomware attacks](https://docs.netapp.com/us-en/ontap/snaplock/snapshot-lock-concept.html)）。この測定は、ロック付きの Snapshot を実行していない。

この 3 ページに、ロックのない Snapshot と FlexClone が管理者権限を持つ主体の削除に耐えるかを書いた記述はない。FlexClone の作成と分割のページ、`volume snapshot show` のページ（どれも全文を読んだ）にも、その記述はなかった。ほかのページは読んでいない。ランブックの未実行の部分（ロック付き Snapshot、SnapLock への複写）は、ONTAP の文書の記述であって、この環境での実行の記録ではない。

- ロックなしの Snapshot は、Snapshot ポリシーが世代を入れ替えるときに削除されうる。保全した Snapshot でこの削除は試していない。ポリシーの対象外の名前にし、段階 S3 でクローンを作る。クローンが残るあいだの Snapshot の削除は、測定で ONTAP が 10 回のうち 10 回拒否した（エラーコード 1638555、対照のクローンのない Snapshot の削除は成功、再現は未確認）。
- 保全用の Snapshot は、Amazon FSx API（`CreateSnapshot`）でも取れる。AWS CLI の例は [Creating a snapshot](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/creating-snapshots.html) にある。前の小節の対照測定（各 1 回）では、FSx API の `CreateSnapshot` は CloudTrail の管理イベントと管理面の監査ログの両方に記録され、ONTAP の REST の作成は管理面の監査ログだけに記録された [E-063]。2 つの経路は認証も違う。FSx API は IAM で認可され、ONTAP の REST は ONTAP の認証情報と管理エンドポイントへの到達性が要る。ロックの指定は [Tamperproof Snapshot Configuration](../ontap-native/tamperproof-snapshot.md) にある。
- 調査担当者のアクセス（保全したコピーの NFS 読み取り）が監査ログに記録されるかは、ランブックが手順を書くが、この測定の群にない。測っていない。
- 一覧を作る処理は、攻撃者が選べる名前（ファイル名、監査ログのパス）を敵対的な入力として扱う。シンボリックリンクをたどらず、種別とリンク先の文字列を記録し、UTF-8 として読めない名前は base64 の別項目に持つ。`sha256sum` 互換のテキストは、名前に `\` や改行を含むときのエスケープ規則を守り、`sha256sum -c` で検証できるようにする。
- この測定は Snapshot（S1）を先に、ローテーション（S2）をあとにした。ランブックは先にローテーションする。ステージングにある記録はローテーションまで保存先に出ない（測定）ので、先に取った Snapshot にその記録は入らず、最後のローテーション（S8）で補う。
- クローンの export policy は、調査端末の IP だけに読み取りを許可する。確認として、別のホストからの書き込みマウントが拒否されることと、クローンの親の Snapshot が変わっていないこと（Snapshot の一覧の作成時刻）を、取り扱い記録に残す。この測定は、クローンの親の Snapshot の削除の試験（S7）をしたが、書き込みマウントの拒否は試験していない。

### ロック付き Snapshot を使うかの判断

ロックは元に戻せない操作で、ロックしたものが残るあいだ ONTAP を以前の版へ戻せない [E-057]。ロック期間のあいだ、その Snapshot は削除できないので、抱える容量も解放されない。増える容量の大きさは測っていない。次の表は、判断の材料を 1 か所に並べる。使うかは、組織が定めた役割が決める。この文書は人を指定しない。

| 状況 | ロックの判断 | 理由 | 決める役割 |
|---|---|---|---|
| 管理面の侵害（`fsxadmin` の認証情報や IAM の奪取）の疑いがある | 使う | 管理者権限を持つ主体の削除から守る仕組みは、ロックのない Snapshot では確認できていない（前の節） | 組織が定めた保全の判断の役割 |
| 管理面は無事で、ONTAP の版の更新が近い | ロックの期限と更新の計画が衝突しないかを確かめてから決める | ロックが残るあいだ、以前の版へ戻せない [E-057] | 同上 |
| ロックの期限を決められない | 使わない。ロックのない Snapshot と FlexClone を使い、削除を防げると確認していないことを取り扱い記録に書く | ロックは元に戻せない | 同上 |

### パッチの前に必要な部分の所要時間

次の表は、S1 から S3 の手順ごとの中央値である。単位は秒、日付は 2026-11-30（UTC）、1 台のファイルシステム（スループット容量 128 MBps）、1 つのクライアント、合成データ（乱数の大きなファイル）。S1 は 2 つのボリュームの Snapshot、S3 はクローンの作成、export policy の設定、マウントを含む。右端の列は、3 つの中央値の足し算で、全体の中央値ではない。

| データ量 | 試行 | S1 Snapshot（秒） | S2 ローテーション（秒） | S3 クローン（秒） | 3 手順の中央値の和（秒） |
|---|---|---|---|---|---|
| 1 GiB | 4<!-- p6:fm5-evidence-flow-1gib-large-file:n --> | 4.15<!-- p6:fm5-evidence-flow-1gib-large-file@s1_snapshot_seconds:median --> | 0.48<!-- p6:fm5-evidence-flow-1gib-large-file@s2_rotate_seconds:median --> | 9.63<!-- p6:fm5-evidence-flow-1gib-large-file@s3_clone_seconds:median --> | 14.26 |
| 10 GiB | 4<!-- p6:fm5-evidence-flow-10gib-large-file:n --> | 4.15<!-- p6:fm5-evidence-flow-10gib-large-file@s1_snapshot_seconds:median --> | 0.76<!-- p6:fm5-evidence-flow-10gib-large-file@s2_rotate_seconds:median --> | 9.65<!-- p6:fm5-evidence-flow-10gib-large-file@s3_clone_seconds:median --> | 14.56 |
| 100 GiB | 2<!-- p6:fm5-evidence-flow-100gib-large-file:n --> | 4.16<!-- p6:fm5-evidence-flow-100gib-large-file@s1_snapshot_seconds:median --> | 2.99<!-- p6:fm5-evidence-flow-100gib-large-file@s2_rotate_seconds:median --> | 9.67<!-- p6:fm5-evidence-flow-100gib-large-file@s3_clone_seconds:median --> | 16.82 |

データ量が 1 GiB から 100 GiB に増えても、S1 と S3 の中央値はほぼ変わらず、3 手順の合計は 14.26 秒から 16.82 秒の範囲だった。S2 のローテーションは 0.48<!-- p6:fm5-evidence-flow-1gib-large-file@s2_rotate_seconds:median --> 秒から 2.99<!-- p6:fm5-evidence-flow-100gib-large-file@s2_rotate_seconds:median --> 秒に伸びた。100 GiB は 2 回だけで、再現は未確認である。この秒数はロックなしの Snapshot の値で、ロック付きの手順の所要時間は測っていない。

### パッチの後に回せる部分の所要時間と式

S4 から S6 は、データ全体を読む手順で、パッチのあとに回せる。データ量 V（GiB）と、スループット容量の 50% に抑えた読み取り速度から、所要時間を次の式で見積もる。128 MBps のファイルシステムでは 64 MiB/s で読むとして（128 MBps の 50% は 64 MB/s で約 61 MiB/s。式は 1 GiB を 1,024 MiB とする近似）、

`所要時間（秒）= V × 1,024 ÷ 64`

である。次の表は、この式の値と、測定した中央値を並べた検算である。S4 と S6 は、それぞれデータ全体を 1 回読む。

| データ量 | 試行 | 式の値（秒、1 回分の読み取り） | S4 一覧の作成（秒） | S5 保存（秒） | S6 検証（秒） | 3 手順の中央値の和（秒） | S4 の読み取り速度（MiB/s、V × 1,024 ÷ S4） |
|---|---|---|---|---|---|---|---|
| 1 GiB | 4<!-- p6:fm5-evidence-flow-1gib-large-file:n --> | 16 | 1.46<!-- p6:fm5-evidence-flow-1gib-large-file@s4_manifest_seconds:median --> | 21.60<!-- p6:fm5-evidence-flow-1gib-large-file@s5_copy_seconds:median --> | 10.75<!-- p6:fm5-evidence-flow-1gib-large-file@s6_verify_seconds:median --> | 33.82 | 701 |
| 10 GiB | 4<!-- p6:fm5-evidence-flow-10gib-large-file:n --> | 160 | 30.89<!-- p6:fm5-evidence-flow-10gib-large-file@s4_manifest_seconds:median --> | 21.58<!-- p6:fm5-evidence-flow-10gib-large-file@s5_copy_seconds:median --> | 38.98<!-- p6:fm5-evidence-flow-10gib-large-file@s6_verify_seconds:median --> | 91.46 | 332 |
| 100 GiB | 2<!-- p6:fm5-evidence-flow-100gib-large-file:n --> | 1,600 | 342.58<!-- p6:fm5-evidence-flow-100gib-large-file@s4_manifest_seconds:median --> | 21.74<!-- p6:fm5-evidence-flow-100gib-large-file@s5_copy_seconds:median --> | 351.54<!-- p6:fm5-evidence-flow-100gib-large-file@s6_verify_seconds:median --> | 715.86 | 299 |

検算の結果は次のとおりである。和は、丸める前の値から求めた。

- S4 と S6 は、データ量が増えると伸びた（S4 は 1 GiB で 1.46 秒、10 GiB で 30.89 秒、100 GiB で 342.58 秒）。伸び方はデータ量に比例せず、S4 の読み取り速度は 701、332、299 MiB/s と下がった。S5 は、一覧と監査ログの複写で、データ量にかかわらず約 21.6 秒だった。
- 式の値は、10 GiB と 100 GiB では測定の S4 より大きく、1 GiB では 3 手順の和より小さい。1 GiB では、データ量に依存しない S5 が和の大半を占めるためである。
- 測定した S4 の読み取り速度（299 から 701 MiB/s）は、式が仮定する 64 MiB/s と、このファイルシステムのスループット容量 128 MBps の、どちらよりも大きい。この測定は、データ生成の書き込みを 64 MiB/s に抑えたが、SHA-256 の読み取り（クライアントの該当処理のソースで確認）には速度の上限をかけていない。速度が上限を超えた理由は確かめていない。データを書いた直後に同じデータを読んでおり、読み取りがキャッシュに載った可能性がある（推測。未確認）。時間をおいた読み取りと、読み取りを 50% に抑えたときの S4 と S6 の所要時間は測っていない。
- 式は、読み取りを 64 MiB/s に抑えたときの見積りで、この測定の条件と同じではない。式の値は、読み取りを 64 MiB/s に抑えた場合の計算値で、計画に使う値である。所要時間の予測ではない。

### 本番規模への外挿

次の値は、式による算術であり、測定値ではない（仮説）。1 回分の読み取りを 64 MiB/s で行ったとして、1 TiB は 16,384 秒（約 4.6 時間）、10 TiB は 163,840 秒（約 45.5 時間）になる。S4 と S6 がそれぞれデータ全体を読むので、2 回分では、約 9.1 時間と約 91 時間になる。スループット容量が T MBps の環境では、式は `V × 1,024 ÷ (T × 0.5)` に読み替える。読み取りを 50% に抑えても、ほかのワークロードの負荷に影響しうる。影響は測っていない。本番に近い規模で使うときは、読み取りの上限と時間帯を、サービス提供者が決める。

### 取り扱い記録と改ざんの検出

保全の成果物は 2 つある。1 つは、全ファイルのパス、サイズ、SHA-256 を持つ一覧で、一覧全体のハッシュ（`root_sha256`）を持つ。もう 1 つは、保全の操作（作成、複写、検証、アクセス）を 1 行 1 件の JSON で追記し、各行が直前の行のハッシュを持つ取り扱い記録である。どちらのハッシュも、自分自身を除いたオブジェクトを、キーを辞書順、余計な空白なし、UTF-8 に並べた JSON から SHA-256 で求める。第 2 の柱の復旧点の記録の `record_sha256` と同じ規則である。公開する例は、実在の識別子を記号に置き換える。

```json
{"seq": 4, "at": "2026-11-20T02:10:40.120Z", "actor_ref": "<actor>", "role": "investigator", "action": "verify", "target": "<manifest>", "target_sha256": "<64 hex>", "prev_sha256": "<64 hex>", "entry_sha256": "<64 hex>"}
```

`actor_ref` は、サービス提供者の ID 基盤で解決できる識別子で、個人名そのものではない。公開物では `<actor>` に置き換える。記録の形式では、役割名だけでは後から誰が触れたかを特定できないので、`actor_ref` を持たせる。`action` の値は `create`、`copy`、`verify`、`access`、`transfer`、`release` を使う。保管場所（`location`）、移管の相手（`custody_to`。`actor_ref` で書く）、時計の出どころ（`clock_ref`）の欄は任意で、足すときは自己のハッシュの対象に含める。このリポジトリの道具が出す欄は、上の例のものだけである。

ハッシュは、記録の内部の一貫性を示し、作成者の真正性を示さない。記録が追記専用の保存先に置かれたことも示さない。保存先（追記専用の保存、またはハッシュを別の系統へ複写する）はサービス提供者が決める。署名は扱わない（未検討）。最新の行のハッシュを外部に固定する方法として、ボリュームのタグの値に書く案を 1 回試した。CloudTrail の `TagResource` のイベントには、リソースの指定だけが入り、タグの値は入らなかった。値はボリュームのタグにだけあり、ボリュームの管理者が変更や削除をできる場所である（1 回の観測、再現は未確認）。

次の表は、改ざんの検出の確認である。保全した 5 ファイルの作業用の複写とメモリ上の取り扱い記録に変更を加え、変更のない複写を対照にした。すべて 1 回で、再現は未確認である。

| 確認 | 結果 |
|---|---|
| ファイルの 1 バイトの変更 | 検出された |
| ファイルの削除、ファイルの追加 | どちらも検出された |
| 取り扱い記録の途中の行の削除、書き換え | どちらも検出された |
| 取り扱い記録の最後の行の削除（最後の行のハッシュを外部に固定していない） | 検出されなかった |
| 取り扱い記録の最後の行の削除（最後の行のハッシュを外部に固定している） | 検出された |

最後の行の削除は、最後の行のハッシュを別の場所に固定していないと検出できない。固定の場所は、ボリュームの管理者とは別の主体が書き込める場所を、別に検討する必要がある。

## 取り扱い記録と個人データ

証跡は、個人に関する情報を含む。何を収集し、どれだけ保管するかは、サービス提供者が法務の担当と決める。

### ログソースごとの個人に関する情報

| ログソース | 含まれる個人に関する情報 | 収集の範囲を決める点 |
|---|---|---|
| ONTAP のファイルアクセス監査（NFS） | UID、接続元 IP、パス（ファイル名） | どのボリュームに監査 ACE を付けるか |
| ONTAP のファイルアクセス監査（SMB） | ユーザー名、SID、接続元 IP、パス | どのボリュームに SACL を付けるか。ログオン監査を含めるか |
| ONTAP のファイルアクセス監査（S3 Access Points） | パス（ファイル名）。要求者は入らない | 同上 |
| CloudTrail のデータイベント | IAM プリンシパルの識別子、セッション名、ソース IP、キー（ファイル名）、`userAgent` | 記録するアクセスポイントの範囲 |
| 管理面の監査ログ | `user`、`location`（接続元）、操作の内容（入力） | 転送先に送る範囲 |
| CloudTrail の管理イベント | `userIdentity`、`sourceIPAddress`、`userAgent` | 証跡の範囲 |
| 取り扱い記録 | `actor_ref`、`role`、対象の識別子 | 保管の期間と閲覧できる人 |
| 証拠ファイルの一覧 | ファイルのパス（ファイル名にユーザー名が入りうる） | 保全の対象のボリュームの範囲 |

### 決めることと決める役割

次の表は、決めることごとに、決める役割の例と記録する場所を並べる。役割名と保存先は、読者の組織が自分の組織のものに置き換える。

| 決めること | 決める役割 | 記録する場所 |
|---|---|---|
| 監査を有効にする範囲 | データの持ち主 | 組織が決める保存先 |
| 保管の期間と閲覧できる人 | 法務の担当と記録管理 | 組織が決める保存先 |
| 保全の実行 | 運用 | 取り扱い記録 |
| 保全した証跡の確認 | 実行者とは別の役割 | 取り扱い記録 |
| 復旧点の判断 | 判断の記録の `decided_by_role` | 判断の記録 |

### 証跡へのアクセスと公開物の扱い

- 証跡へのアクセスは、調査担当者に限る。アクセスは取り扱い記録に残す。
- 調査用のコピーは、元のボリュームとは別の場所に置く。保全の成果物は、別ボリュームと、ファイルシステムの外の 2 か所に保存する。
- KEV の通知のように、保全の起点が外部の通知のとき、通知に従って収集する記録（収集した項目、元のシステム、日時、収集者の名前）がある。取り扱い記録は名前を手で書かない設計で、収集者の名前は `actor_ref` から ID 基盤で引ける運用が前提になる。取り扱い記録の保存期間と閲覧権限は、個人データの扱いとして、サービス提供者が決める。
- 生の記録（監査ログ、CloudTrail のログファイルの写し）は、公開するリポジトリに置かない。公開する記録の例は、フィールドの名前と値の型を示し、値は `<principal>`、`<access-point>`、`<ip>` などの記号に置き換える。

> **セキュリティに関する補足**: 証跡は、アクセスした人の識別子を含むので、証跡そのものが調査の対象と同じ秘匿の扱いを必要とする。保全した複写の閲覧も、取り扱い記録の対象にする。

## 判断の記録の書き方

第 3 の柱は、どの復旧点へ戻すかの判断を記録して、第 2 の柱へ渡す。形式は第 2 の柱が定義し、機械可読のスキーマは [`recovery-point-record.schema.json`](../agent/recovery-point-record.schema.json) にある。項目の一覧はスキーマが正で、この節は複製しない。受け渡しの向きと 2 つの記録からの計算は、[復旧時間と復旧点の目標のガイド](recovery-objectives-guide.md#第-3-の柱への受け渡しの形式)にある。判断の記録は `authored_by: pillar3` の記録である。

### 項目の埋め方

| 項目 | 第 3 の柱での埋め方 |
|---|---|
| `candidates[]` | 保全した Snapshot と、既存の Snapshot の一覧から作る。`created_at` は Snapshot の作成時刻（1 秒刻み）。FlexClone による事前選別の結果（`clean`、`suspicious`、`error`）は `integrity_checks` に書くが、フォレンジックによる確認ではなく、`clean` は復旧の十分条件ではない。事前選別の手順は Observability の[復旧点の検証のガイド](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/ja/verified-recovery-point-guide.md)にある。証拠ファイルの一覧の照合の結果は、`integrity_checks` に書かない。復旧点の中身の検査ではなく、証拠の写しが変わっていないことを示すためである |
| `chosen`、`decided_at`、`decided_by_role` | 選んだ復旧点、根拠の記号（`rationale_codes`）、受け入れるデータ損失。`decided_by_role` は役割名で、個人名を書かない |
| `suspected_compromise_window` | 次の節の手順で導く。`before-compromise-window` を根拠にするときは必須 |
| `evidence_refs[]` | 保全の成果物への参照。種類（`kind`）、参照（`ref`）、SHA-256。証拠ファイルの一覧は `other` と一覧全体のハッシュで書く。スキーマの現行の `kind` に、管理面の監査ログと CloudTrail のデータイベントを区別する値はない。管理面の監査ログは `other` とし、`ref` にログソースの種類を書く |
| `preservation` | `flexclone_for_forensics` と `snapshot_locked_for_investigation` の真偽。ロックなしの保全では、後者は偽 |
| `clock_source` | 基準にした時計と、各ログのずれ。時刻の節の手順で決めたもの |
| `integrity` | 記録のハッシュと、直前の記録のハッシュ。記録の内部の一貫性を示し、作成者の真正性は示さない。保存先（追記専用の保存、またはハッシュを別の系統へ複写する）はサービス提供者が決める。署名は扱わない（未検討） |

### 侵害の疑いのある期間の導き方

`suspected_compromise_window` は、複数のログの最初の異常の記録から導く。

1. ログソースごとに、最初の異常の記録の時刻を探す（NFS の監査ログ、CloudTrail のデータイベント、管理面の監査ログ、CloudTrail の管理イベント）。
2. 最も早い時刻を、窓の始点の候補にする。
3. 始点を、時刻の節で測った時間幅の分だけ早め、終点を同じだけ遅らせる。時間幅を測っていない記録の組を使うときは、広めに取る。
4. ログソースが欠けた期間（監査が無効だった期間）があるときは、窓の始点が不確かになる。広めに取り、その旨を `chosen.rationale_text` に書く（仮説）。
5. `basis_tier` に、窓の根拠の強さを、スキーマの 4 つの値（`documented`、`verified`、`hypothesis`、`open`）から選んで書く。時間幅を測っていない組や、欠けたログソースを使ったときは、強い値を選ばない。

```json
{
  "suspected_compromise_window": {"start": "2026-12-01T01:00:00Z", "end": "2026-12-01T02:00:00Z", "basis_tier": "hypothesis"},
  "evidence_refs": [{"kind": "other", "ref": "<evidence-manifest>", "sha256": "<64 hex>"}],
  "preservation": {"flexclone_for_forensics": true, "snapshot_locked_for_investigation": false}
}
```

上は抜粋で、値はすべて任意である。必須の項目の一部を省いてあるので、スキーマの検証は通らない。

### 判断の記録を書く場合と書かない場合

判断の記録は、復旧の判断が要るときだけ書く。KEV の通知に基づく予防の保全のように、選ぶ復旧点がないときは、取り扱い記録と証拠ファイルの一覧が保全の記録になる。保全だけの記録の形をスキーマに足すかは、第 2 の柱が決める。判断の記録が複数あるときは、第 2 の柱の復元の記録の `decision_ref` が指すのは、復旧の判断を書いた 1 件だけである。

### 除外の理由の例

候補から除外した復旧点は、`excluded` を真にし、`exclusion_reason` に理由を書く。保全した証跡に基づく理由の例は次のとおりである。

- 作成時刻が `suspected_compromise_window` の始点以降の Snapshot。窓の内側または窓の後に作られ、侵害の影響を含みうるため。
- FlexClone による事前選別が `suspicious` だった Snapshot。ただし、この判定は事前の絞り込みで、フォレンジックによる確認ではないので、除外の根拠に使うときは、判定の限界を理由に書く。
- 事前選別が `error` だった Snapshot。判定できなかったことを理由に書く。

## KEV の forensicTriage の使い方

CISA の Known Exploited Vulnerabilities（KEV）のカタログには、エントリごとに `forensicTriage` の欄がある。第 1 の柱は、この値を Issue に表示するだけで、判定には使わない。第 3 の柱が、この値を保全の手順を始める目印として使う方法を決める。

### 欄の意味と取得した事実

カタログのスキーマ（`cisagov/kev-data`、`develop`）は、この欄を、BOD 26-04 に従ってフォレンジックのトリアージを要する場合は `Yes`、要しない場合は `No` と定義し、必須の項目に入れていない。BOD 26-04 の本文は、表の「& forensic triage」を、3 日以内の是正または緩和に加えて、資産のフォレンジックトリアージを行うことと説明する。この指令の拘束は連邦の文民行政機関に及び、契約で定めない限り請負業者には及ばない。

次の表は、2026-11-20 に取得したカタログの集計である。1 回の取得で、再現は未確認である。

| 観点 | 値 |
|---|---|
| カタログの版と件数 | `catalogVersion` 2026.11.18、1,786 件。欄は全件にあり、値は `Yes` が 108 件、`No` が 1,678 件の 2 種 |
| 最初の `Yes` | `dateAdded` は 2026-06-25（BOD の公開 2026-06-10 の 15 日後）。この日より前の 1,627 件はすべて `No` |
| `Yes` の期限 | 108 件すべてが `dateAdded` から 3 日 |
| `No` の期限 | 2026-06-10 以降の 61 件のうち、14 日が 38 件、3 日が 23 件。3 日の期限は `Yes` の十分条件ではない |
| `requiredAction` | `Yes` の 108 件はすべて同じ文で、フォレンジックのトリアージに触れる。2026-06-10 以降の `No` の 61 件も同じ文で、この文では `Yes` と `No` を区別できない |
| `notes` | `Yes` の 107 件に BOD 26-04 と実施のガイダンスの URL がある。残る 1 件はベンダーの URL だけ |
| 過去の観測 | 2026-11-15（`catalogVersion` 2026.11.13）に 1,781 件のうち 105 件が `Yes` だった（プログラム文書の記述、1 回の取得） |

### 使い方の決定表

| 入力 | 使い方 | 根拠 |
|---|---|---|
| `forensicTriage` が `Yes` | データ側の保全の最小の手順（S1 の Snapshot、S2 の監査ログのローテーションと複写、S3 の FlexClone）を始める目印にする。BOD 26-04 の対象でない組織は、この値を目印にするかを自組織の方針で決める。S4 以降はパッチのあとに回してよい。先にそのエントリの `requiredAction` と `notes` を読み、エントリ固有の手順があれば、それを優先する | 欄の定義、実施のガイダンス（エントリ固有の手順に従う）、上の所要時間の表 |
| `forensicTriage` が `No` または欄なし | 保全を不要と読まない。公開の有無とサービス提供者の方針で決める | 2026-06-25 より前の 1,627 件がすべて `No` で、遡って評価した形跡がない。理由は文書にない（仮説） |
| 判定、Issue の起票、パッチの可否 | `forensicTriage` を条件にしない。第 1 の柱の「表示するだけで、判定に使わない」を変えない | プログラム文書と第 1 の柱の規則 |
| ワークロードが FSx for ONTAP のボリュームをマウントするか | 脆弱なソフトウェアがボリュームをマウントするコンピュートで動くときに限り、データ側の保全の対象にする。マウントしないなら対象外。判断は、SBOM と構成の記録から、サービス提供者が行う | 範囲の定義 |
| 時間 | CISA が示す時間は参考として並べ、要件にしない。`Yes` の 3 日はパッチや緩和の期限で、保全の期限ではない | 実施のガイダンス |
| コンピュートの証跡（メモリ、プロセス、OS のログ） | 範囲外 | 範囲の定義 |

二次情報（技術ブログ）が述べた「`No` のエントリに、CISA 自身の評価と欄が食い違うものがある」という報告は、一次情報で確かめていない（未確認）。このカタログの中で確認できたのは、`No` なのに `requiredAction` と `notes` がフォレンジックのトリアージの文を持つ 61 件で、同じ定型文である。

### CISA のガイダンスが示す時間

次の表は、CISA の実施のガイダンス（BOD 26-04 の Implementation Guidance、ページの更新日 2026-08-25、2026-11-19 に全文を読んだ）が示す、KEV への追加からの時間である。ガイダンスは、この時間を推奨の最良慣行とし、指令が要求するのは十分なトリアージの実施で、特定の時間ではないと書く。

| 段階 | 時間（KEV への追加から） | ガイダンスが書く内容（要約） |
|---|---|---|
| 範囲の確定 | 2 時間以内 | 影響を受ける境界、システム、サービスを確定する。侵害されうる基盤に頼らない連絡の経路を用意する |
| 証拠の保全と収集 | 2 から 24 時間 | メモリなどの揮発するデータを先に取る。可能なら、証拠の収集の前にシステムを変更や是正しない。収集した項目、元のシステム、日時、収集者の名前を記録する |
| 重要なパッチと安定化 | 2 から 24 時間 | 必要な証拠を集めてからパッチを当てる。パッチは証拠の可用性を損なうことがある |
| 封じ込め | 6 から 24 時間 | 影響を受けたシステムを封じ込め、制御する |
| トリアージの分析 | 24 から 48 時間 | 収集した証拠を分析する |
| エスカレーションの判断 | 48 から 72 時間 | 対応を拡大するかを決める |

FSx for ONTAP のデータ側の保全の最小の手順（S1 から S3）は、この環境の測定で、手順ごとの中央値の和が 14.26 から 16.82 秒だった（上の表。ロックなしの Snapshot）。ガイダンスの「証拠の保全と収集」の 2 から 24 時間は、メモリなどの揮発するデータを含む全体に対する時間で、同じ範囲の値ではない。この秒数は、ガイダンスを満たすかどうかの判断材料にならない。ガイダンスの拘束は連邦の文民行政機関に及ぶ。この値は 1 台の検証用ファイルシステムの測定で、コンピュート側の収集の時間は含まない。データ側の保全が、ガイダンスの「永続データの収集」に当たるという対応づけは、このプロジェクトの読みである（仮説）。

### データ側の保全の対象と限界

- 保全の対象は、脆弱なソフトウェアが FSx for ONTAP のボリュームをマウントするコンピュートで動くときに限る。Issue の本文の表に、ワークロードからボリュームへの対応の欄はない。サービス提供者が、次のような対応表を持つ。

| ワークロード | SVM | ボリューム | 監査ログの保存先 |
|---|---|---|---|
| `<workload>` | `<svm>` | `<volume>` | `<audit-volume>` |

- データ側の保全は、BOD のフォレンジックトリアージの全部ではない（仮説）。実施のガイダンスは、メモリなどの揮発するデータの収集を先に求める。この文書はコンピュートの証跡を範囲外とするので、コンピュート側の手順は別に持つ。
- `Yes` の通知を受けたとき、侵害の兆候がなければ、予防のための保全になる。この場合に書く記録は、取り扱い記録と証拠ファイルの一覧で、判断の記録ではない（前の節）。
- 欄の値が `No` から `Yes` に変わった事例の有無と、Issue の表示が値の変更に追随するかは、確認していない。取得は 1 回で、履歴を持たない。

## 選び方

証跡の取り方は、順位づけではなく、自分の条件に合うかで選ぶ。選択肢に優劣はなく、このリポジトリが測定した構成の制約も他と同じ粒度で書く。

### 問いから選ぶ流れ

| 問い | 答えが示すログソースや保管先 | 注意 |
|---|---|---|
| どの経路の証跡が要るか | NFS と SMB は ONTAP のファイルアクセス監査。S3 Access Points は ONTAP の監査と CloudTrail のデータイベント。管理操作は管理面の監査ログと CloudTrail の管理イベント | 経路の表の「記録がないもの」の列を先に読む |
| 要求者の識別が要るか | S3 Access Points は CloudTrail のデータイベント。ロールが全利用者で同じなら、呼び出し側の記録も要る | ONTAP の監査は S3 Access Points の要求者を記録しない [E-018] |
| どれだけ保管するか | 監査ログは保存先ボリュームの容量で決まる。CloudTrail は証跡の保存先で決まる。保存先のバケットを本番の管理者と別のアカウントに置くか、保持（ライフサイクル、オブジェクトのロック）を使うか、ログファイルの検証を有効にするかも決める。Event history は過去 90 日の管理イベントだけを返す | 期間と範囲はサービス提供者が法務の担当と決める |
| 改ざんへの耐性が要るか | ロック付きの Snapshot、別のアカウントや別の系統への複写、ハッシュの外部への固定 | ロックには、元に戻せない操作と、解除できない期間が伴う。この測定は実行していない |
| 運用の負荷はどこまで許容するか | 有効にする対象を絞る。ログの取得と突き合わせの手順を決める | 監査を有効にしたときの I/O への影響は、測っていない |
| 費用はどこまで許容するか | 単価と前提が書けるものだけ金額にする | 当日の Pricing API で確認する |

### 選択肢ごとの向く場面と制約

| 選択肢 | 向く場面 | 制約とトレードオフ |
|---|---|---|
| ONTAP のファイルアクセス監査（このリポジトリが測定した構成） | NFS と SMB と S3 Access Points のファイル操作を、ストレージ側で記録したいとき | 事前に有効にし、SACL か監査 ACE を付ける。保存先が満杯になるとアクセスが止まる。S3 Access Points の要求者は入らない [E-018]。SMB は最初の読み取りと書き込みだけ [E-019] |
| CloudTrail のデータイベント（このリポジトリが測定した構成） | S3 Access Points の IAM プリンシパルを知りたいとき | データイベントの課金がある。配信に数分かかる。ロールが全利用者で同じなら、最終的な利用者は分からない |
| データ側の保全（Snapshot、FlexClone、一覧、取り扱い記録）（このリポジトリが測定した構成） | KEV の通知や侵害の疑いのあとに、証跡を固定したいとき | ロックなしでは、管理者権限の主体の削除を防げるとは確認していない。全ファイルの読み取りに時間がかかり、本番の負荷に影響しうる |
| CloudWatch Logs への転送 | 管理面の監査ログを AWS 側で検索、保管したいとき | クラスタ全体の設定。この測定は 1 回で、サーバー検証なしの構成だった。取り込みの単価は取得していない |
| SIEM への転送 | 複数のログソースを 1 か所で横断して検索したいとき | 転送の設計と費用はサービス提供者が決める。この測定は SIEM への転送を実行していない |
| Observability のダッシュボード | 運用の画面で調査の入り口を持ちたいとき | 画面は証跡の代わりではない。内容は[各リポジトリ](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations)で確認する |
| CloudTrail Lake | CloudTrail のイベントを SQL で長期に検索したいとき | 作っていない。単価を AWS Price List API で読んだだけで（2026-11-28）、費用の見積りではない |
| サードパーティのファイル監査・データ保護の製品 | 既存の運用や要件に、製品の機能が合うとき | この測定は対象にしていない。ライセンスと運用の条件は製品ごとに確認する |

## 参考文献

番号は本文の `[n]` に対応する。`[E-nnn]` は、[evidence-ledger.json](../agent/evidence-ledger.json) に登録した「できない」型の主張の番号である。日付は、公開日は各ページに表示された日付で、参照日はその URL の内容を確かめた日である。リポジトリ内の測定記録は、各リポジトリの既定ブランチを読んだ日を参照日とした。

| 番号 | 名称 | 発行主体 | 公開日・版 | URL | 参照日 | 根拠の種別 |
|---|---|---|---|---|---|---|
| 1 | BOD 26-04: Prioritizing Security Updates Based on Risk | CISA | 2026-06-10 | [cisa.gov](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk) | 2026-11-19 | documented（全文を読んだ） |
| 2 | BOD 26-04: Implementation Guidance for Prioritizing Security Updates Based on Risk | CISA | 2026-06-10（ページの更新日 2026-08-25） | [cisa.gov](https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk) | 2026-11-19 | documented（全文を読んだ） |
| 3 | known_exploited_vulnerabilities_schema.json | CISA（cisagov/kev-data） | `develop` | [raw.githubusercontent.com](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities_schema.json) | 2026-11-20 | documented |
| 4 | known_exploited_vulnerabilities.json | CISA（cisagov/kev-data） | `catalogVersion` 2026.11.18 | [raw.githubusercontent.com](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json) | 2026-11-20 | 測定記録（1 回の取得） |
| 5 | CloudTrail record contents for management, data, and network activity events（AWS CloudTrail ユーザーガイド） | AWS | 日付の表示なし | [docs.aws.amazon.com](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) | 2026-11-19 | documented |
| 6 | Validating CloudTrail log file integrity（AWS CloudTrail ユーザーガイド） | AWS | 日付の表示なし | [docs.aws.amazon.com](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html) | 2026-11-19 | documented |
| 7 | AWS Price List API（サービス `AWSCloudTrail`、ap-northeast-1） | AWS | API の応答 | URL なし | 2026-11-28 | documented |
| 8 | 監査ログの保存先と SMB のアクセス、管理アカウントのロックアウト、SMB のログオン監査（Hub のノート） | Hub（FSx-for-ONTAP-Adoption-Playbook） | 2026-08-26 から 2026-09-02 の測定 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/domains/security-governance/notes/audit-log-space-and-client-access.md) | 2026-11-19 | 測定記録 |
| 9 | NFSv4.1 のファイルアクセス監査の実測、構成の記録（検証中）、復旧点の検証のガイド | Observability | 2026-10-12 の測定、2026-06-28（検証中と明記） | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations) | 2026-11-18 | 測定記録（1 回） |
| 10 | portal の `backend.ts` のコメント（CloudTrail の呼び出し元の帰属） | S3AccessPoints-Serverless | `main` の 2026-12-05 時点 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns/blob/main/solutions/amplify-portal/amplify/backend.ts) | 2026-12-05 | 設計の記述（コード内のコメント） |
| 11 | フォレンジックの測定結果 | このリポジトリ | 本文の測定日 | [forensics-measurement-results.md](forensics-measurement-results.md) | 本文の測定日 | 測定記録 |
| 12 | 復旧時間と復旧点の目標のガイド | このリポジトリ | 本文の測定日 | [recovery-objectives-guide.md](recovery-objectives-guide.md) | 本文の測定日 | 第 2 の柱の文書 |

番号 8 と 9 は、各リポジトリの記録の名称と日付を引くにとどめ、内容は各リポジトリで確認する。
