# 復旧の所要時間は、1 台の検証用ファイルシステムでは、データ量よりも経路とファイルの形によって、数秒から千秒を超える値まで変わった

> **概要**: Amazon FSx for NetApp ONTAP の復旧に関わる 6 種の操作（M1 から M6）の所要時間を、東京リージョンの検証用ファイルシステム 1 台で測った結果をまとめる。どの値も、1 台のファイルシステムで同一構成を反復して測った 1 回分の測定（sample run）で、本番の見積りでも、他の構成の値でもない。本番の見積りは外挿の仮説として別の節に分けた。目標値（RTO と RPO）の決め方は[復旧時間と復旧点の目標のガイド](recovery-objectives-guide.md)にあり、この文書は、そのガイドが入力に使う実測値だけを置く。

## 結論（測ったことと測らなかったこと）

測ったのは、次の 6 種である。1 台のファイルシステム（第 1 世代、SINGLE_AZ_1、スループット容量 128 MBps）で、1 GiB、10 GiB、50 GiB のデータについて、1 つの条件を同じ構成で直列に 4 回ずつ測った（例外は各表の試行数に書いた）。M3 の続きとして、論理エアギャップボールトの経路（バックアップ、コピー、復元）も別に測った。

- M1: ONTAP の Snapshot からの復元（ボリューム単位、ファイル単位）と、`.snapshot` からのコピー、FlexClone の作成
- M2: FSx for ONTAP のバックアップの作成と、バックアップからのボリュームの復元
- M3: AWS Backup のバックアップ作成と、リストア試験
- M4: 固定した版からの、計算資源のクリーンな作り直し
- M5: SnapMirror の初期化、更新、break と再同期、lag
- M6: 最新の復旧点の経過時間の読み取り（一時点の状態で、所要時間の分布ではない）

主な観測は次のとおりである。いずれも、環境と回数は後の節の表に書いた。

- ONTAP の Snapshot からボリュームを戻す時間は、大きなファイルでは 1 GiB で中央値 2.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:median --> 秒、10 GiB で 2.5<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:median --> 秒、50 GiB で 7.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:median --> 秒だった。同じ 10 GiB でも、小さなファイル（81920 個）では中央値 168.5<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:median --> 秒だった。
  同じ 10 GiB で比べると、ファイルが小さい形のほうが、復元で約 67 倍（中央値 168.5 秒と 2.5 秒）、クローン作成で約 77 倍（193.0 秒と 2.5 秒）長かった（1 回目の測定。復元は ONTAP 9.18.1P6。クローン作成は、10 GiB の 8 件のうち 4 件が 9.19.1P4 だった可能性がある。各 4 回。値は M1 の表と同じ）。理由は確かめていない。

- FSx for ONTAP のバックアップからの復元は、大きなファイルで 1 GiB が中央値 352.75<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:median --> 秒、10 GiB が 368.35<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:median --> 秒、50 GiB が 551.7<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:median --> 秒だった。10 GiB の小さなファイルは 1022.9<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:median --> 秒だった。
- AWS Backup のリストア試験で、復元ジョブ自体にかかった時間は、1 GiB が中央値 496.1<!-- p5:m3-restore-testing-1gib-large-file-aws-backup:median --> 秒、10 GiB が 496.1<!-- p5:m3-restore-testing-10gib-large-file-aws-backup:median --> 秒、50 GiB が 977.25<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:median --> 秒だった。予定時刻からジョブが作られるまでの待ちは、中央値で 808.9<!-- p5:m3-restore-testing-1gib-large-file-aws-backup@start_wait_seconds:median --> から 1984.65<!-- p5:m3-restore-testing-50gib-large-file-aws-backup@start_wait_seconds:median --> 秒の幅があった。
- 固定した版から計算資源を作り直し、同じボリュームを再接続して読めるまでの時間は、データ量 1 GiB、10 GiB、50 GiB のどれでも中央値 198.1<!-- p5:m4-reattach-1gib-large-file-cloudformation:median --> から 199.35<!-- p5:m4-reattach-50gib-large-file-cloudformation:median --> 秒だった。
- 同じクラスタ内の SnapMirror の初期化は、同一 SVM と 2 つの SVM のあいだで、測った範囲では差を主張しなかった（範囲が重なった）。24 時間の lag は、同一 SVM と別のファイルシステムの 2 本とも 1 回ずつで、最大が 293.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch@lag_max_seconds:max --> 秒と 294.0<!-- p5:m5-lag-24h-cross-fs-1gib-large-file-rest-patch@lag_max_seconds:max --> 秒だった（取得できた時間の最大は更新間隔の 300 秒の内側。同一 SVM の窓は約 3.9 時間の値が欠けている）。2 回目の実行では、同一 SVM の 100 GiB の初期化の中央値が 654.15<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2:median --> 秒、同一 SVM の 24 時間の lag の最大が 247.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch-run2@lag_max_seconds:max --> 秒だった（1 回目とは別の ID で集計）。

次の図は、RTO の区間と、経路ごとの測定値を 1 枚にしたものである。図の内容は、直下の表と、[RTO の時点と区間の定義](recovery-objectives-guide.md#rto-の時点と区間の定義)にある。S_restore の枠だけが測定した区間で、S_decide、S_prepare、S_accept は測定値を載せていない。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/recovery/recovery-rto-intervals-dark%402x.png">
  <img src="../images/recovery/recovery-rto-intervals%402x.png" alt="RTO の 4 つの区間（S_decide、S_prepare、S_restore、S_accept）と、6 つの復旧経路の中央値の表。値は直下の表と同じ。" width="920">
</picture>

| 経路 | 区間 | 1 GiB（秒） | 10 GiB（秒） | 50 GiB（秒） |
|---|---|---|---|---|
| ONTAP の Snapshot の復元（ボリューム） | S_restore | 2.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:median --> | 2.5<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:median --> | 7.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:median --> |
| FSx for ONTAP のバックアップの復元 | S_restore | 352.75<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:median --> | 368.35<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:median --> | 551.7<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:median --> |
| AWS Backup のリストア試験（復元ジョブ） | S_restore | 496.1<!-- p5:m3-restore-testing-1gib-large-file-aws-backup:median --> | 496.1<!-- p5:m3-restore-testing-10gib-large-file-aws-backup:median --> | 977.25<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:median --> |
| 論理エアギャップボールトからの復元 | S_restore | 1279.65<!-- p5:gate-lag-restore-s01:median --> | 1281.75<!-- p5:gate-lag-restore-s10:median --> | 1881.85<!-- p5:gate-lag-restore-s50:median --> |
| コンピュートの作り直し | S_rebuild | 198.1<!-- p5:m4-reattach-1gib-large-file-cloudformation:median --> | 198.3<!-- p5:m4-reattach-10gib-large-file-cloudformation:median --> | 199.35<!-- p5:m4-reattach-50gib-large-file-cloudformation:median --> |
| SnapMirror の break（2 つの SVM、1 GiB、1 回目） | break | 8.9<!-- p5:m5-two-svm-1gib-large-file-rest-patch@break_seconds:median --> | break の後、FSx API が宛先を RW と返すまで 1017.65<!-- p5:m5-two-svm-1gib-large-file-rest-patch@fsx_volume_type_sync_seconds:median --> | |

値は各群の中央値（大きなファイル、各群 4 回。SnapMirror の break は 3 回、FSx API が RW と返すまでは 2 回）。ONTAP は、Snapshot の復元が 9.18.1P6、ほかは 9.19.1P4。環境の全体は[環境](#環境)の表にある。

測っていないことは、[測っていないこと](#測っていないこと)の節に理由つきで列挙した。SSD 容量の拡張、Multi-Admin Verification、SnapLock と Snapshot のロック、Multi-AZ、第 2 世代、クロスリージョン、AD 参加 SVM の SMB 監査が含まれる。ONTAP の版の違い（9.18.1P6 と 9.19.1P4）が所要時間を変えたかどうかは、測った範囲では言えなかった。

## 測定の条件

この節は、すべての測定に共通する条件を、環境、データの形と回数、区間の定義、根拠の表記の順に書く。

### 環境

次の表は、すべての測定に共通する環境である。測定ごとの違いは、各節の表の直前に書いた。

| 項目 | 値 |
|---|---|
| リージョン | ap-northeast-1（東京） |
| ファイルシステム | 検証用の 1 台。第 1 世代、SINGLE_AZ_1、HA ペア 1、SSD 容量 1024 GiB、スループット容量 128 MBps |
| ONTAP の版 | M1 の 1 回目は 9.18.1P6、M1 の 2 回目（`-r2`）と M2 から M6 は 9.19.1P4 |
| クライアント | c7gn.large（ネットワークのベースライン 6.25 Gbps）、NFS で接続 |
| テストボリューム | 容量の自動拡張なし、階層化なし、重複排除と圧縮なし、スケジュールの Snapshot ポリシーなし |
| 背景負荷の条件 | 各回の前 15 分間、他の検証のディスクとネットワークの使用率（`FileServerDiskThroughputUtilization`、`NetworkThroughputUtilization`）の最大がどちらも 10% 未満。自分のクライアントの I/O の区間は判定から除く |
| 測定の期間 | M1 の 1 回目は 2026-11-18 から 11-19、M1 の 2 回目は 12-04、M2 は 11-20 から 11-21、M3 は 11-21 から 12-02、M4 は 11-22 から 11-23 と 12-02、M5 は 11-23 から 11-25（2 回目は 12-04 から 12-06）、M6 は 11-23 と 12-05 |

測定の日付は日単位で、記録の時刻の基準が日本時間と UTC で混在するため、日付は前後 1 日ずれうる。同じファイルシステムでは、他の検証も動いていた。背景負荷の条件は、その影響を小さくするためのもので、ゼロにするものではない。

ONTAP は、2026-11-20 の未明（日本時間）に 9.18.1P6 から 9.19.1P4 に変わった。変わったことは、その日の M1 の撤去で、記録した版と実際の版が食い違ったことで知った。ファイルシステムのメンテナンス窓の時間帯に、フェイルオーバーのイベントが続いていた。更新の経緯は確かめていない。ファイルシステムに設定できるのは週次メンテナンスの開始時刻だけで、版はユーザーが選べない [E-058] ので、測定の途中でも版は変わりうる。この時点より前に測った M1 の記録は 9.18.1P6 である。M1 の 10 GiB の FlexClone 作成 8 件のうち、更新の最中だった 1 件と、更新の後と推定した 3 件は、記録上は 9.18.1P6 のままである（記録は書き換えず、訂正を別に置いた。訂正後の版は推定）。M1 の 2 回目は、1 回目と同じ全群を 9.19.1P4 で測り直した記録で、集計では群の名前の末尾に `-r2` を付けた。

### データの形と回数

| 名前 | ファイル数 | 1 ファイルの大きさ | 合計 |
|---|---|---|---|
| 大きなファイル（1 GiB） | 1 | 1024 MiB | 1 GiB |
| 大きなファイル（10 GiB） | 10 | 1024 MiB | 10 GiB |
| 大きなファイル（50 GiB） | 50 | 1024 MiB | 50 GiB |
| 小さなファイル（10 GiB） | 81920 | 128 KiB | 10 GiB |

データはすべて乱数で、圧縮しても小さくならない。各群は同じ構成を直列に測り、同時に走らせた測定は 1 つだけである。表の「試行」は測った回数、「成功」は記録が成功になった回数である。成功になる条件は測定ごとに違う。復元と作り直しは、全ファイルの SHA-256 がマニフェストと一致すること、バックアップの作成はバックアップが `AVAILABLE` になること、SnapMirror の初期化と更新は転送の成功と関係の状態が `snapmirrored` で正常であること、とした。除いた記録は、各節で件数と理由を書いた。

### 時刻と区間の定義

区間の起点と終点は、ガイドの[RTO の時点と区間の定義](recovery-objectives-guide.md)に従う。この文書で使う区間は次のとおりである。

| 区間 | 起点 | 終点 | 誤差 |
|---|---|---|---|
| M1 の復元と FlexClone の作成 | ONTAP のジョブの開始 | クライアントの簡易確認がマニフェストと一致した時刻（T5） | ONTAP の時刻が 1 秒刻みなので、約 2 秒 |
| M2 の復元 | `create-volume-from-backup` の呼び出し | 同じ呼び出しから、FSx API がボリュームを `CREATED` と返すまでと、クライアントのマウントから T5 までの合計 | 約 12 秒（10 秒間隔のポーリングと 2 秒） |
| M3 の復元ジョブ | AWS Backup が復元ジョブを作成した時刻 | ジョブの完了 | 約 1 秒 |
| M4 の作り直し | `create-stack` の呼び出し | T5 | 約 8 秒（2 つの時計をまたぐ） |
| M5 の初期化と更新 | 転送を開始する POST | ポーリング（2 秒間隔）が成功終了を見た時刻 | 約 2 秒 |

簡易確認（T5）は、全ファイルのサイズと、各ファイルの先頭と末尾 4 MiB の SHA-256 をマニフェストと照らす確認である。全確認は、全ファイルの SHA-256 の確認で、T5 の後に別に行い、区間には入れていない。M2 の復元では、クライアントを復元の待ちのあいだ停止し、`CREATED` の後に起動した。`CREATED` からマウントの開始までの区間（クライアントの起動、約 17 秒）は復元の所要時間に入れていない。復元中にクライアントが待っていた場合の値ではない。

### 根拠の表記

表の「根拠」の列は、次の 3 つの言い方で書く。

| 表記 | 意味 |
|---|---|
| n 回測り、条件つきで確認 | 3 回以上測り、全回で、その測定が定める成功の条件が成り立った。記載の環境、データ、回数の範囲での確認で、一般の性能ではない |
| n 回だけ測った、再現は未確認 | 測った回数が 3 回に満たない |
| 仮説（理由） | 測ったが、確認の一部を行っていない。理由を括弧に書く |

差があると言えるのは、比較する 2 つの群が 4 回以上で、値の範囲（最小から最大）が重ならず、かつ差が時計の誤差より大きいときだけとする。3 回の群の差は、兆候として書き、主張にしない。

## 先行記録との関係

この文書は、先行記録がすでに測った条件を再測定せず、測っていない条件だけを足している。先行記録には参考文献の番号を付けた。リポジトリは、Hub（[FSx-for-ONTAP-Adoption-Playbook](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook)）、S3 Access Points のサーバーレスパターン（[FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns)）、Observability（[FSx-for-ONTAP-Observability-integrations](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations)）、Container Datastore（[FSx-for-ONTAP-Container-Datastore-Patterns](https://github.com/Yoshiki0705/FSx-for-ONTAP-Container-Datastore-Patterns)）、RAG（[FSx-for-ONTAP-Agentic-Access-Aware-RAG](https://github.com/Yoshiki0705/FSx-for-ONTAP-Agentic-Access-Aware-RAG)）、lakehouse（[FSx-for-ONTAP-Lakehouse-Integrations](https://github.com/Yoshiki0705/FSx-for-ONTAP-Lakehouse-Integrations)）である。

| 測定 | 先行記録（場所、日付、環境、回数） | 先行記録が示していること | この文書が足した条件 |
|---|---|---|---|
| M1 Snapshot の復元と FlexClone | S3 Access Points のサーバーレスパターンの FlexClone の検証 [15]（2026-08-15、ONTAP 9.18.1P3D1、20 GiB のクローン）。このリポジトリのランブックは手順だけで所要時間がない | クローンの作成、split、削除が動く。削除したクローンがボリュームの復旧キューに残るあいだ、親ボリュームを消せない | 1、10、50 GiB と大きなファイル、小さなファイルでの所要時間。ONTAP の 2 つの版での 2 回 |
| M2 FSx for ONTAP のバックアップの復元 | Hub のバックアップコピーの実測 [13]（2026-08-28 から 29、第 1 世代 SINGLE_AZ_1、1 GiB のボリュームに実データ約 9.4 MiB、復元 13 分 21 秒、1 回）と、S3 Access Points のサーバーレスパターンの共有ボールトのラボ V7 [14]（2026-10-12、1 GiB、1362 秒、1 回、共有経由で別アカウント） | Hub は、この所要時間は固定の部分が支配的で RTO の根拠にならないと書く。V7 の記録の status 行は、現在のポータルについて V7 を記録していないと書く | 10 GiB、50 GiB、小さなファイル、バックアップの作成時間。V7 の 1362 秒はアカウントをまたぐ共有経由なので、M2 とは比べない |
| M3 AWS Backup のリストア試験 | このリポジトリの[論理エアギャップボールトのガイド](../data-protection/aws-backup-logically-air-gapped-vault.md)の「復元と復元テスト」と AWS の文書 [12]。どちらも文書上の記述で、実測ではない | リストア試験の対象に FSx for ONTAP が含まれ、復元先 SVM の上書き指定が要る | 計画を実際に走らせた結果（復元ジョブの所要時間、予定時刻からの待ち、自動削除まで） |
| M4 クリーンな作り直し | Container Datastore の検証 [16]（2026-11-10、ap-northeast-1、使い捨ての SVM、1 GiB、各 1 回）。ECS on EC2 のタスクとインスタンス、EKS on Fargate の Pod を入れ替えても、書いたデータが一致して読めた | 計算資源を入れ替えても、データが一致して読める | 固定した版からの作り直しの区間別の時間、50 GiB まで、版を 1 つ上げた作り直し、Snapshot への復元との組み合わせ |
| M5 SnapMirror | Observability の同一 SVM の関係 [17]（2026-10-08、ONTAP 9.18.1P6、1 回）。RAG の fsxn-ops の報告 [18]（2026-05-01、ONTAP 9.17.1P4D3、同一クラスタ、create から cleanup まで 11 項目、各 1 回）。lakehouse の SVM ピアとクロスリージョンの成立と break [19]（2026-07） | 関係の成立と各操作が動くこと（合否のみ） | 各操作の所要時間、同一 SVM と 2 つの SVM と別ファイルシステムの比較、5 分スケジュールでの 24 時間の lag |
| M6 鮮度の読み取り | Observability の AWS Backup イベントのテンプレート（実環境の動作記録は見つからなかった）。AWS のメトリクスの文書（読んだ範囲に SnapMirror 専用のメトリクスはない） | 失敗の件数を数えるメトリクスの定義 | 検証用ファイルシステムでの 1 回の読み取りと、メトリクスの一覧の確認 |
| 共有ボールトと論理エアギャップボールト | S3 Access Points のサーバーレスパターンの共有ボールトのラボ V1 から V7 [14]（2026-10-12、2 アカウント、各 1 回） | 共有の可視性、取り消しの反映 | 再測定しない。V6 と V7 は 1 回の行で、記録の status 行は現在のポータルについて記録していないと書く |
| Multi-AZ のフェイルオーバー | Hub のブロックストレージのノート [21]（2026-09-05、第 2 世代 MULTI_AZ_2、ONTAP 9.18.1P5、設定変更で誘発、1 回） | フェイルオーバーの実測が 1 回あること | 引用のみ。検証用ファイルシステムは SINGLE_AZ_1 のため測れない |

S3-Burst-on-ONTAP-Files の[性能テストの手引き](https://github.com/Yoshiki0705/S3-Burst-on-ONTAP-Files/blob/main/docs/ja/reference/performance-testing-guide.md)は、踏んだ項目として、280 GiB のデータ（メモリ上の 256 GB の層を 18% 超える量）でも読み出しの 98.5〜99.9% がディスクに行かなかったことを挙げる。クライアントの再マウントではストレージ側のメモリは空にならないので、M2 の復元直後の読み戻しの時間にはキャッシュの効果が入りうる（推論であり、このプロジェクトでは測っていない）。

## M1 から M6 の結果

各節は、表の直前に条件（データ量、ファイルの形、回数、単位）を 1 行で書く。「根拠」の列の意味は[根拠の表記](#根拠の表記)にある。

### M1: ONTAP の Snapshot の復元と FlexClone の作成

能力の確認（34 件の読み取りと、各操作 1 回ずつの実行）では、`fsxadmin` で、REST の PATCH と CLI パススルーの両方からボリュームの復元が通り、復元後にマウントし直して SHA-256 が一致した。FlexClone の作成と SnapMirror の各操作も受理された。この確認は所要時間の測定ではなく、集計では測れていない扱いである。

次の表は、`volume snapshot restore` を REST の PATCH（`restore_to.snapshot.name`）で行った時間である。各群 4 回。1 回ごとにデータを変更してから Snapshot へ戻し、クライアントは再マウントして確認した。データ量は 1 GiB、10 GiB、50 GiB の大きなファイルと、10 GiB の小さなファイル。単位は秒（`s_restore_seconds`）。ONTAP は「1 回目」が 9.18.1P6、「2 回目」が 9.19.1P4。

| データ量と形 | 回 | 試行 | 成功 | 最小（秒） | 中央値（秒） | 最大（秒） | 根拠 |
|---|---|---|---|---|---|---|---|
| 1 GiB 大きなファイル | 1 回目 | 4 | 4<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:n --> | 1.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:min --> | 2.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:median --> | 2.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:max --> | 4<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:n --> 回測り、条件つきで確認 |
| 1 GiB 大きなファイル | 2 回目 | 4 | 4<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch-r2:n --> | 1.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch-r2:min --> | 1.5<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch-r2:median --> | 2.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch-r2:max --> | 4<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch-r2:n --> 回測り、条件つきで確認 |
| 10 GiB 大きなファイル | 1 回目 | 4 | 4<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:n --> | 2.0<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:min --> | 2.5<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:median --> | 3.0<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:max --> | 4<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:n --> 回測り、条件つきで確認 |
| 10 GiB 大きなファイル | 2 回目 | 4 | 4<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch-r2:n --> | 2.0<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch-r2:min --> | 3.0<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch-r2:median --> | 3.0<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch-r2:max --> | 4<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch-r2:n --> 回測り、条件つきで確認 |
| 10 GiB 小さなファイル | 1 回目 | 4 | 4<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:n --> | 168.0<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:min --> | 168.5<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:median --> | 170.0<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:max --> | 4<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:n --> 回測り、条件つきで確認 |
| 10 GiB 小さなファイル | 2 回目 | 4 | 4<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2:n --> | 163.0<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2:min --> | 165.5<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2:median --> | 166.0<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2:max --> | 4<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2:n --> 回測り、条件つきで確認 |
| 50 GiB 大きなファイル | 1 回目 | 4 | 4<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:n --> | 7.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:min --> | 7.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:median --> | 15.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:max --> | 4<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:n --> 回測り、条件つきで確認 |
| 50 GiB 大きなファイル | 2 回目 | 4 | 4<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch-r2:n --> | 7.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch-r2:min --> | 7.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch-r2:median --> | 8.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch-r2:max --> | 4<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch-r2:n --> 回測り、条件つきで確認 |

1 回目の 50 GiB は、4 回のうち 3 回が 7.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:median --> 秒で、1 回だけ 15.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:max --> 秒だった。大きなファイルの 50 GiB（最小 7.0<!-- p5:m1-volume-snapshot-restore-50gib-large-file-rest-patch:min --> 秒）は、10 GiB（最大 3.0<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:max --> 秒）より長く、範囲が重ならない。ただし 1 GiB と 10 GiB は範囲が重なる。

小さなファイルの 10 GiB は、大きなファイルの 10 GiB より長い（1 回目の中央値は 168.5<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:median --> 秒と 2.5<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:median --> 秒で、範囲も重ならない）。次の表は、同じ 10 GiB の 2 つの形で、区間の内訳を並べたものである。ONTAP への呼び出しの所要は、ONTAP への PATCH の送信からジョブの完了までを 1 つの時計で測った値である。各群 4 回、1 回目と 2 回目を別の行にした。単位は秒。

| データ量と形 | 回 | `s_restore_seconds` の中央値（秒） | ONTAP への呼び出しの所要の中央値（秒） | 全ファイルの確認の中央値（秒） |
|---|---|---|---|---|
| 10 GiB 大きなファイル | 1 回目 | 2.5<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:median --> | 0.63<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch@operator_call_seconds:median --> | 33.4<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch@full_check_seconds:median --> |
| 10 GiB 大きなファイル | 2 回目 | 3.0<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch-r2:median --> | 0.60<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch-r2@operator_call_seconds:median --> | 33.69<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch-r2@full_check_seconds:median --> |
| 10 GiB 小さなファイル | 1 回目 | 168.5<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:median --> | 0.96<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch@operator_call_seconds:median --> | 135.65<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch@full_check_seconds:median --> |
| 10 GiB 小さなファイル | 2 回目 | 165.5<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2:median --> | 1.12<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2@operator_call_seconds:median --> | 141.84<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2@full_check_seconds:median --> |

ONTAP への呼び出しの所要は、どの行も 1 秒前後である。`s_restore_seconds` は ONTAP のジョブの開始からクライアントの簡易確認の一致までなので、呼び出しの所要より長くなる。小さなファイルでこの区間が長くなる原因は確かめていない。

次の表は、1 GiB の大きなファイルで、復元の経路を変えた時間である。ファイル単位の復元は REST の PATCH（`restore_to.path`、`restore_to.restore_path`）、`.snapshot` からのコピーはクライアントが `.snapshot` の中のファイルをコピーした時間で、再マウントしてから測った。各群 4 回、単位は秒。

| 経路 | 回 | 試行 | 成功 | 最小（秒） | 中央値（秒） | 最大（秒） | 根拠 |
|---|---|---|---|---|---|---|---|
| ファイル単位の復元 | 1 回目 | 4 | 4<!-- p5:m1-restore-file-1gib-large-file-rest-patch:n --> | 1.0<!-- p5:m1-restore-file-1gib-large-file-rest-patch:min --> | 1.0<!-- p5:m1-restore-file-1gib-large-file-rest-patch:median --> | 2.0<!-- p5:m1-restore-file-1gib-large-file-rest-patch:max --> | 4<!-- p5:m1-restore-file-1gib-large-file-rest-patch:n --> 回測り、条件つきで確認 |
| ファイル単位の復元 | 2 回目 | 4 | 4<!-- p5:m1-restore-file-1gib-large-file-rest-patch-r2:n --> | 1.0<!-- p5:m1-restore-file-1gib-large-file-rest-patch-r2:min --> | 1.0<!-- p5:m1-restore-file-1gib-large-file-rest-patch-r2:median --> | 2.0<!-- p5:m1-restore-file-1gib-large-file-rest-patch-r2:max --> | 4<!-- p5:m1-restore-file-1gib-large-file-rest-patch-r2:n --> 回測り、条件つきで確認 |
| `.snapshot` からのコピー | 1 回目 | 4 | 4<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch:n --> | 6.86<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch:min --> | 7.3<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch:median --> | 7.46<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch:max --> | 4<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch:n --> 回測り、条件つきで確認 |
| `.snapshot` からのコピー | 2 回目 | 4 | 4<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch-r2:n --> | 6.95<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch-r2:min --> | 7.35<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch-r2:median --> | 7.58<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch-r2:max --> | 4<!-- p5:m1-snapshot-dir-copy-1gib-large-file-rest-patch-r2:n --> 回測り、条件つきで確認 |

次の表は、Snapshot から FlexClone を作る時間である（`clone.is_flexclone: true`）。起点は ONTAP のジョブの開始、終点はクローン上のクライアントの簡易確認の一致である。各群 4 回。クローンは確認の後に split して削除した。単位は秒（`clone_create_seconds`）。

| データ量と形 | 回 | 試行 | 成功 | 最小（秒） | 中央値（秒） | 最大（秒） | 根拠 |
|---|---|---|---|---|---|---|---|
| 1 GiB 大きなファイル | 1 回目 | 4 | 4<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch:n --> | 1.0<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch:min --> | 1.5<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch:median --> | 2.0<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch:max --> | 4<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch:n --> 回測り、条件つきで確認 |
| 1 GiB 大きなファイル | 2 回目 | 4 | 4<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch-r2:n --> | 2.0<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch-r2:min --> | 2.0<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch-r2:median --> | 3.0<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch-r2:max --> | 4<!-- p5:m1-flexclone-create-1gib-large-file-rest-patch-r2:n --> 回測り、条件つきで確認 |
| 10 GiB 大きなファイル | 1 回目 | 4 | 4<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch:n --> | 2.0<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch:min --> | 2.5<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch:median --> | 4.0<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch:max --> | 4<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch:n --> 回測り、条件つきで確認 |
| 10 GiB 大きなファイル | 2 回目 | 4 | 4<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch-r2:n --> | 2.0<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch-r2:min --> | 2.0<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch-r2:median --> | 2.0<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch-r2:max --> | 4<!-- p5:m1-flexclone-create-10gib-large-file-rest-patch-r2:n --> 回測り、条件つきで確認 |
| 10 GiB 小さなファイル | 1 回目 | 4 | 4<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch:n --> | 175.0<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch:min --> | 193.0<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch:median --> | 202.0<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch:max --> | 4<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch:n --> 回測り、条件つきで確認 |
| 10 GiB 小さなファイル | 2 回目 | 4 | 4<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch-r2:n --> | 186.0<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch-r2:min --> | 192.5<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch-r2:median --> | 197.0<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch-r2:max --> | 4<!-- p5:m1-flexclone-create-10gib-small-file-rest-patch-r2:n --> 回測り、条件つきで確認 |
| 50 GiB 大きなファイル | 1 回目 | 4 | 4<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch:n --> | 4.0<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch:min --> | 4.0<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch:median --> | 6.0<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch:max --> | 4<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch:n --> 回測り、条件つきで確認 |
| 50 GiB 大きなファイル | 2 回目 | 4 | 4<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch-r2:n --> | 3.0<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch-r2:min --> | 4.0<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch-r2:median --> | 4.0<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch-r2:max --> | 4<!-- p5:m1-flexclone-create-50gib-large-file-rest-patch-r2:n --> 回測り、条件つきで確認 |

ここまでの表で、1 回目と 2 回目は ONTAP の版が違う。10 GiB の小さなファイルの復元を除いて、2 つの回の範囲は重なり、差を ONTAP の版の効果とは読まない。10 GiB の小さなファイルの復元だけは、範囲が重ならない（1 回目の最小 168.0<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:min --> 秒、2 回目の最大 166.0<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch-r2:max --> 秒）。この差は 2 秒で、1 秒刻みの時計の誤差（約 2 秒）と同じ大きさのため、効果の主張にしない。原因は確かめていない。

### M2: FSx for ONTAP のバックアップの作成と復元

バックアップの作成は、FSx API の `create-backup` の呼び出しから `AVAILABLE` までである。1 回ごとに別のボリュームを作ってバックアップした（増分にならない）。復元は `create-volume-from-backup` で、1 回ずつ直列に行った。データ量は 1 GiB、10 GiB、50 GiB の大きなファイルと、10 GiB の小さなファイル。各群 4 回。単位は秒。ONTAP は 9.19.1P4、測定日は 2026-11-20 から 11-21。誤差は約 12 秒。

AWS のユーザーガイドは、バックアップと復元をバックグラウンド処理とし、ファイルシステムの未使用のスループット容量だけを使って、数分から数時間かかると書く [8]。この測定は、ほかのワークロードがない 128 MBps のファイルシステムで行った。稼働中のファイルシステムでは長くなりうるが、その長さは測っていない。AWS が書く復元速度の目安（複数の同時復元で 250 MBps と 100 MBps）は、この測定の単独の復元の速度とは条件が違う。

次の表は、バックアップの作成時間（`backup_create_seconds`）である。大きなファイル 1 GiB、10 GiB、50 GiB と小さなファイル 10 GiB、各群 4 回、単位は秒。

| データ量と形 | 試行 | 成功 | 最小（秒） | 中央値（秒） | 最大（秒） | 根拠 |
|---|---|---|---|---|---|---|
| 1 GiB 大きなファイル | 4 | 4<!-- p5:m2-backup-create-1gib-large-file-fsx-api:n --> | 161.8<!-- p5:m2-backup-create-1gib-large-file-fsx-api:min --> | 192.0<!-- p5:m2-backup-create-1gib-large-file-fsx-api:median --> | 242.4<!-- p5:m2-backup-create-1gib-large-file-fsx-api:max --> | 4<!-- p5:m2-backup-create-1gib-large-file-fsx-api:n --> 回測り、条件つきで確認 |
| 10 GiB 大きなファイル | 4 | 4<!-- p5:m2-backup-create-10gib-large-file-fsx-api:n --> | 222.2<!-- p5:m2-backup-create-10gib-large-file-fsx-api:min --> | 272.3<!-- p5:m2-backup-create-10gib-large-file-fsx-api:median --> | 312.5<!-- p5:m2-backup-create-10gib-large-file-fsx-api:max --> | 4<!-- p5:m2-backup-create-10gib-large-file-fsx-api:n --> 回測り、条件つきで確認 |
| 10 GiB 小さなファイル | 4 | 4<!-- p5:m2-backup-create-10gib-small-file-fsx-api:n --> | 212.2<!-- p5:m2-backup-create-10gib-small-file-fsx-api:min --> | 247.35<!-- p5:m2-backup-create-10gib-small-file-fsx-api:median --> | 272.2<!-- p5:m2-backup-create-10gib-small-file-fsx-api:max --> | 4<!-- p5:m2-backup-create-10gib-small-file-fsx-api:n --> 回測り、条件つきで確認 |
| 50 GiB 大きなファイル | 4 | 4<!-- p5:m2-backup-create-50gib-large-file-fsx-api:n --> | 352.7<!-- p5:m2-backup-create-50gib-large-file-fsx-api:min --> | 387.85<!-- p5:m2-backup-create-50gib-large-file-fsx-api:median --> | 463.3<!-- p5:m2-backup-create-50gib-large-file-fsx-api:max --> | 4<!-- p5:m2-backup-create-50gib-large-file-fsx-api:n --> 回測り、条件つきで確認 |

50 GiB の最小（352.7<!-- p5:m2-backup-create-50gib-large-file-fsx-api:min --> 秒）は、他の 3 群の最大（312.5<!-- p5:m2-backup-create-10gib-large-file-fsx-api:max --> 秒以下）より長い。1 GiB、10 GiB の大きなファイル、10 GiB の小さなファイルは、範囲が重なる。

次の表は、バックアップからの復元時間（`s_restore_seconds`）である。データ量と形は上の表と同じ、各群 4 回、単位は秒。

| データ量と形 | 試行 | 成功 | 最小（秒） | 中央値（秒） | 最大（秒） | 根拠 |
|---|---|---|---|---|---|---|
| 1 GiB 大きなファイル | 4 | 4<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:n --> | 344.0<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:min --> | 352.75<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:median --> | 353.5<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:max --> | 4<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:n --> 回測り、条件つきで確認 |
| 10 GiB 大きなファイル | 4 | 4<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:n --> | 353.9<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:min --> | 368.35<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:median --> | 373.7<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:max --> | 4<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:n --> 回測り、条件つきで確認 |
| 10 GiB 小さなファイル | 4 | 4<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:n --> | 1004.0<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:min --> | 1022.9<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:median --> | 1056.1<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:max --> | 4<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:n --> 回測り、条件つきで確認 |
| 50 GiB 大きなファイル | 4 | 4<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:n --> | 537.0<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:min --> | 551.7<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:median --> | 576.7<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:max --> | 4<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:n --> 回測り、条件つきで確認 |

次の表は、復元の内訳である。各行は各群 4 回の中央値で、単位は秒。「CREATED まで」は呼び出しから FSx API が `CREATED` を返すまで（10 秒間隔のポーリング）、「マウントから T5 まで」はクライアントのマウントの開始から簡易確認の一致まで、「全確認」は T5 の後の全ファイルの確認で、`s_restore_seconds` に入らない。

| データ量と形 | CREATED まで（秒） | クライアントの起動（秒） | マウントから T5 まで（秒） | 全確認（秒） |
|---|---|---|---|---|
| 1 GiB 大きなファイル | 352.5<!-- p5:m2-backup-restore-1gib-large-file-fsx-api@restore_created_seconds:median --> | 16.9<!-- p5:m2-backup-restore-1gib-large-file-fsx-api@client_start_seconds:median --> | 0.5<!-- p5:m2-backup-restore-1gib-large-file-fsx-api@mount_to_t5_seconds:median --> | 1.19<!-- p5:m2-backup-restore-1gib-large-file-fsx-api@full_check_seconds:median --> |
| 10 GiB 大きなファイル | 367.8<!-- p5:m2-backup-restore-10gib-large-file-fsx-api@restore_created_seconds:median --> | 16.8<!-- p5:m2-backup-restore-10gib-large-file-fsx-api@client_start_seconds:median --> | 1.0<!-- p5:m2-backup-restore-10gib-large-file-fsx-api@mount_to_t5_seconds:median --> | 33.73<!-- p5:m2-backup-restore-10gib-large-file-fsx-api@full_check_seconds:median --> |
| 10 GiB 小さなファイル | 859.9<!-- p5:m2-backup-restore-10gib-small-file-fsx-api@restore_created_seconds:median --> | 16.95<!-- p5:m2-backup-restore-10gib-small-file-fsx-api@client_start_seconds:median --> | 162.0<!-- p5:m2-backup-restore-10gib-small-file-fsx-api@mount_to_t5_seconds:median --> | 131.79<!-- p5:m2-backup-restore-10gib-small-file-fsx-api@full_check_seconds:median --> |
| 50 GiB 大きなファイル | 548.7<!-- p5:m2-backup-restore-50gib-large-file-fsx-api@restore_created_seconds:median --> | 16.9<!-- p5:m2-backup-restore-50gib-large-file-fsx-api@client_start_seconds:median --> | 3.0<!-- p5:m2-backup-restore-50gib-large-file-fsx-api@mount_to_t5_seconds:median --> | 173.06<!-- p5:m2-backup-restore-50gib-large-file-fsx-api@full_check_seconds:median --> |

復元の時間は、どの群でも `CREATED` までが大半を占めた。1 GiB と 10 GiB の大きなファイルは、範囲の隙間（353.5<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:max --> 秒と 353.9<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:min --> 秒）が誤差の約 12 秒より小さいので、差を主張しない。50 GiB は両者より長く、範囲が重ならない。10 GiB の小さなファイルは、同じ 10 GiB の大きなファイルより長く（小さなファイルの最小 1004.0<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:min --> 秒は、大きなファイルの最大 373.7<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:max --> 秒より長い）、さらにマウントから T5 までが 162.0<!-- p5:m2-backup-restore-10gib-small-file-fsx-api@mount_to_t5_seconds:median --> 秒かかった。AWS のユーザーガイドは、読み取れるようになるまでの時間がバックアップ内のファイルのメタデータ量に比例し、小さなファイルが多いデータほどメタデータが多いと書く [8]。この測定の差が、その比例で説明できる大きさかは、確かめていない。

第 1 世代では、バックアップからの復元中はボリュームを読み取れない[8]。ここでの T5 は、`CREATED` を受けてからクライアントを起動し直し、新しくマウントした後の値で、復元の途中でクライアントが待っていた場合の値ではない。

M2 の復元について、ボリュームが NFS で読めるようになる時刻も測った。大きなファイル 1 GiB、4 回、4 回とも成功した。ONTAP は 9.19.1P4、測定日は 2026-11-29、単位は秒。FSx API の状態は 5 秒間隔のポーリングで読んだ。全ファイルの照合は 4 回とも行い、不一致は 0 件だった。上の復元（`s_restore_seconds`）とは起点と終点の取り方が違うので、値を比べない。

| 区間 | 最小（秒） | 中央値（秒） | 最大（秒） |
|---|---|---|---|
| 復元の要求から最初の NFS 読み取りの成功まで（`request_to_first_read_seconds`） | 291.2<!-- p5:m2-readable-1gib-large-file:min --> | 316.1<!-- p5:m2-readable-1gib-large-file:median --> | 341.6<!-- p5:m2-readable-1gib-large-file:max --> |
| 復元の要求から簡易確認の一致まで | 291.3<!-- p5:m2-readable-1gib-large-file@request_to_quick_ok_seconds:min --> | 316.1<!-- p5:m2-readable-1gib-large-file@request_to_quick_ok_seconds:median --> | 341.6<!-- p5:m2-readable-1gib-large-file@request_to_quick_ok_seconds:max --> |
| 復元の要求から、5 秒間隔のポーリングが FSx API の `CREATED` を見るまで | 301.9<!-- p5:m2-readable-1gib-large-file@request_to_created_seen_seconds:min --> | 328.8<!-- p5:m2-readable-1gib-large-file@request_to_created_seen_seconds:median --> | 356.7<!-- p5:m2-readable-1gib-large-file@request_to_created_seen_seconds:max --> |
| `CREATED` を見た時刻から最初の読み取りの成功まで（負は、読み取りのほうが先） | -15.1<!-- p5:m2-readable-1gib-large-file@created_seen_to_first_read_seconds:min --> | -12.9<!-- p5:m2-readable-1gib-large-file@created_seen_to_first_read_seconds:median --> | -10.3<!-- p5:m2-readable-1gib-large-file@created_seen_to_first_read_seconds:max --> |
| 全確認 | 1.10<!-- p5:m2-readable-1gib-large-file@full_check_seconds:min --> | 1.11<!-- p5:m2-readable-1gib-large-file@full_check_seconds:median --> | 1.15<!-- p5:m2-readable-1gib-large-file@full_check_seconds:max --> |

4 回とも、最初の NFS 読み取りは、FSx API が `CREATED` と返したのをポーリングが見るより前に成功した。その差は 10.3 秒から 15.1 秒だった。原因は確かめていない。測った回数は 4<!-- p5:m2-readable-1gib-large-file:n --> 回で、根拠は 4 回測り、条件つきで確認である。

### M3: AWS Backup のバックアップ作成とリストア試験

バックアップの作成は、AWS Backup の `start-backup-job` から完了までである。リストア試験は、計画と選択を作り、予定時刻に AWS Backup が復元ジョブを作る方式で、復元先 SVM を上書き指定した。データは 1 GiB、10 GiB、50 GiB の大きなファイル。単位は秒。ONTAP は 9.19.1P4、測定日は 2026-11-21 から 12-02。リストア試験の「復元ジョブ」は、ジョブの作成から完了まで。「開始待ち」は予定時刻からジョブの作成まで、「自動削除まで」はジョブの完了から、AWS Backup が復元したボリュームを消したことを確認するまで。

次の表は、バックアップの作成時間（`backup_create_seconds`）である。回数は群ごとに違う（1 回、2 回、2 回）。

| データ量と形 | 試行 | 成功 | 最小（秒） | 中央値（秒） | 最大（秒） | 根拠 |
|---|---|---|---|---|---|---|
| 1 GiB 大きなファイル | 1 | 1<!-- p5:m3-backup-create-1gib-large-file-aws-backup:n --> | 241.4<!-- p5:m3-backup-create-1gib-large-file-aws-backup:min --> | 241.4<!-- p5:m3-backup-create-1gib-large-file-aws-backup:median --> | 241.4<!-- p5:m3-backup-create-1gib-large-file-aws-backup:max --> | 1<!-- p5:m3-backup-create-1gib-large-file-aws-backup:n --> 回だけ測った、再現は未確認 |
| 10 GiB 大きなファイル | 2 | 2<!-- p5:m3-backup-create-10gib-large-file-aws-backup:n --> | 481.2<!-- p5:m3-backup-create-10gib-large-file-aws-backup:min --> | 481.2<!-- p5:m3-backup-create-10gib-large-file-aws-backup:median --> | 481.2<!-- p5:m3-backup-create-10gib-large-file-aws-backup:max --> | 2<!-- p5:m3-backup-create-10gib-large-file-aws-backup:n --> 回だけ測った、再現は未確認 |
| 50 GiB 大きなファイル | 2 | 2<!-- p5:m3-backup-create-50gib-large-file-aws-backup:n --> | 481.1<!-- p5:m3-backup-create-50gib-large-file-aws-backup:min --> | 481.5<!-- p5:m3-backup-create-50gib-large-file-aws-backup:median --> | 481.9<!-- p5:m3-backup-create-50gib-large-file-aws-backup:max --> | 2<!-- p5:m3-backup-create-50gib-large-file-aws-backup:n --> 回だけ測った、再現は未確認 |

3 つのデータ量で、241.4<!-- p5:m3-backup-create-1gib-large-file-aws-backup:median --> 秒、481.2<!-- p5:m3-backup-create-10gib-large-file-aws-backup:median --> 秒、481.5<!-- p5:m3-backup-create-50gib-large-file-aws-backup:median --> 秒と、約 240 秒の整数倍に近い値が並んだ。回数が少ないので、データ量との関係は読み取れない。

次の表は、リストア試験の復元ジョブの時間（`restore_job_seconds`）である。大きなファイル 1 GiB、10 GiB、50 GiB、各群 4 回成功した。単位は秒。

| データ量と形 | 試行 | 成功 | 最小（秒） | 中央値（秒） | 最大（秒） | 根拠 |
|---|---|---|---|---|---|---|
| 1 GiB 大きなファイル | 4 | 4<!-- p5:m3-restore-testing-1gib-large-file-aws-backup:n --> | 496.1<!-- p5:m3-restore-testing-1gib-large-file-aws-backup:min --> | 496.1<!-- p5:m3-restore-testing-1gib-large-file-aws-backup:median --> | 497.2<!-- p5:m3-restore-testing-1gib-large-file-aws-backup:max --> | 仮説（復元したボリュームの中身を照合していない） |
| 10 GiB 大きなファイル | 5 | 4<!-- p5:m3-restore-testing-10gib-large-file-aws-backup:n --> | 496.0<!-- p5:m3-restore-testing-10gib-large-file-aws-backup:min --> | 496.1<!-- p5:m3-restore-testing-10gib-large-file-aws-backup:median --> | 497.2<!-- p5:m3-restore-testing-10gib-large-file-aws-backup:max --> | 仮説（復元したボリュームの中身を照合していない） |
| 50 GiB 大きなファイル | 6 | 4<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:n --> | 976.2<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:min --> | 977.25<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:median --> | 977.3<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:max --> | 4<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:n --> 回測り、条件つきで確認 |

次の表は、同じ群の開始待ちと自動削除までの時間で、単位は秒である。

| データ量と形 | 開始待ちの最小（秒） | 開始待ちの中央値（秒） | 開始待ちの最大（秒） | 自動削除までの中央値（秒） |
|---|---|---|---|---|
| 1 GiB 大きなファイル | 594.2<!-- p5:m3-restore-testing-1gib-large-file-aws-backup@start_wait_seconds:min --> | 808.9<!-- p5:m3-restore-testing-1gib-large-file-aws-backup@start_wait_seconds:median --> | 2312.9<!-- p5:m3-restore-testing-1gib-large-file-aws-backup@start_wait_seconds:max --> | 4379.7<!-- p5:m3-restore-testing-1gib-large-file-aws-backup@delete_after_completion_seconds:median --> |
| 10 GiB 大きなファイル | 458.9<!-- p5:m3-restore-testing-10gib-large-file-aws-backup@start_wait_seconds:min --> | 1047.5<!-- p5:m3-restore-testing-10gib-large-file-aws-backup@start_wait_seconds:median --> | 1564.4<!-- p5:m3-restore-testing-10gib-large-file-aws-backup@start_wait_seconds:max --> | 4392.2<!-- p5:m3-restore-testing-10gib-large-file-aws-backup@delete_after_completion_seconds:median --> |
| 50 GiB 大きなファイル | 1324.9<!-- p5:m3-restore-testing-50gib-large-file-aws-backup@start_wait_seconds:min --> | 1984.65<!-- p5:m3-restore-testing-50gib-large-file-aws-backup@start_wait_seconds:median --> | 2094.0<!-- p5:m3-restore-testing-50gib-large-file-aws-backup@start_wait_seconds:max --> | 4503.0<!-- p5:m3-restore-testing-50gib-large-file-aws-backup@delete_after_completion_seconds:median --> |

除いた記録は、10 GiB で 1 件、50 GiB で 2 件ある。10 GiB の 1 件は、予定時刻から 6060 秒以内に復元ジョブが作られず、記録が失敗になった。原因は確かめていない。この回の復旧ポイントは、作成から 24 時間を超えていた。この回は、復旧ポイントを作り直した別の系列で測り直し、10 GiB の 4 件に入れた。50 GiB の 2 件は、復元ジョブは完了したが、復元したボリュームの中身を照合する手順がマニフェストのパスの誤りで動かず、記録が失敗になった。復元したボリュームは AWS Backup が自動で消すため、照合をやり直せなかった。手順を直して 2 回の追加を含む 4 回を測り、照合は 50 GiB の 4 回で行った。

1 GiB と 10 GiB の群は、復元したボリュームの中身をマニフェストと照合していないので、根拠は仮説である。10 GiB の群の 1 回は、別の復元（論理エアギャップボールトからの復元）と時間が重なった。重なった回は捨てず、別集計もしていない。1 GiB と 10 GiB の中央値は同じ値（496.1<!-- p5:m3-restore-testing-1gib-large-file-aws-backup:median --> 秒）で、50 GiB（最小 976.2<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:min --> 秒）は 10 GiB の最大（497.2<!-- p5:m3-restore-testing-10gib-large-file-aws-backup:max --> 秒）より長い。

AWS Backup Audit Manager の統制「Restore time for resources meet target」は、2 つのフレームワーク（目標 10 分と 5 分）で評価を 1 回ずつ行ったが、評価の結果は 0 件で、準拠か非準拠かの値は得られなかった。原因は確かめていない。

### 論理エアギャップボールトの経路（バックアップ、コピー、復元）

この節は、AWS Backup のバックアップ、論理エアギャップボールトへのコピー、ボールトからの復元を測った値である。ボールトの仕組みと設定は[論理エアギャップボールトのガイド](../data-protection/aws-backup-logically-air-gapped-vault.md)にあり、ここには値だけを置く。バックアップとコピーは、この測定のためだけに別に作ったゲート用ファイルシステム（第 1 世代、SINGLE_AZ_1）で測った。復元先は、他の節と同じ検証用ファイルシステムである。バックアップとコピーは 2026-11-21 から 22（UTC）に、復元は 2026-11-28 から 29（UTC）に測った。復元先の検証用ファイルシステムは ONTAP 9.19.1P4 で、ゲート用ファイルシステムの ONTAP の版は記録していない。

次の表は、AWS Backup のバックアップジョブの時間（`backup_job_seconds`、ジョブの `CreationDate` から `CompletionDate` まで）である。大きなファイル 1 GiB、10 GiB、50 GiB、120 GiB、各群 4 回、単位は秒。

| データ量と形 | 試行 | 成功 | 最小（秒） | 中央値（秒） | 最大（秒） | 根拠 |
|---|---|---|---|---|---|---|
| 1 GiB 大きなファイル | 4 | 4<!-- p5:gate-backup-s01:n --> | 241.2<!-- p5:gate-backup-s01:min --> | 241.45<!-- p5:gate-backup-s01:median --> | 481.2<!-- p5:gate-backup-s01:max --> | 4 回測り、条件つきで確認 |
| 10 GiB 大きなファイル | 4 | 4<!-- p5:gate-backup-s10:n --> | 241.3<!-- p5:gate-backup-s10:min --> | 481.55<!-- p5:gate-backup-s10:median --> | 481.6<!-- p5:gate-backup-s10:max --> | 4 回測り、条件つきで確認 |
| 50 GiB 大きなファイル | 4 | 4<!-- p5:gate-backup-s50:n --> | 481.6<!-- p5:gate-backup-s50:min --> | 481.85<!-- p5:gate-backup-s50:median --> | 961.5<!-- p5:gate-backup-s50:max --> | 4 回測り、条件つきで確認 |
| 120 GiB 大きなファイル | 4 | 4<!-- p5:gate-backup-s120:n --> | 961.3<!-- p5:gate-backup-s120:min --> | 961.55<!-- p5:gate-backup-s120:median --> | 961.8<!-- p5:gate-backup-s120:max --> | 4 回測り、条件つきで確認 |

値は、ジョブが記録した時刻の差である。241 秒、481 秒、961 秒のように、約 240 秒刻みに並んだ。刻みの理由は確かめていない。

次の表は、同じジョブの後に行った、論理エアギャップボールトへのコピージョブの時間（`copy_job_seconds`）である。条件は上の表と同じで、各群 4 回、単位は秒。

| データ量と形 | 最小（秒） | 中央値（秒） | 最大（秒） | 回数 |
|---|---|---|---|---|
| 1 GiB 大きなファイル | 810<!-- p5:gate-backup-s01@copy_job_seconds:min --> | 852.15<!-- p5:gate-backup-s01@copy_job_seconds:median --> | 906<!-- p5:gate-backup-s01@copy_job_seconds:max --> | 4<!-- p5:gate-backup-s01@copy_job_seconds:n --> |
| 10 GiB 大きなファイル | 773.9<!-- p5:gate-backup-s10@copy_job_seconds:min --> | 832.45<!-- p5:gate-backup-s10@copy_job_seconds:median --> | 909<!-- p5:gate-backup-s10@copy_job_seconds:max --> | 4<!-- p5:gate-backup-s10@copy_job_seconds:n --> |
| 50 GiB 大きなファイル | 803.3<!-- p5:gate-backup-s50@copy_job_seconds:min --> | 835.45<!-- p5:gate-backup-s50@copy_job_seconds:median --> | 897<!-- p5:gate-backup-s50@copy_job_seconds:max --> | 4<!-- p5:gate-backup-s50@copy_job_seconds:n --> |
| 120 GiB 大きなファイル | 888<!-- p5:gate-backup-s120@copy_job_seconds:min --> | 1435.05<!-- p5:gate-backup-s120@copy_job_seconds:median --> | 1490<!-- p5:gate-backup-s120@copy_job_seconds:max --> | 4<!-- p5:gate-backup-s120@copy_job_seconds:n --> |

120 GiB の群は、最小 888<!-- p5:gate-backup-s120@copy_job_seconds:min --> 秒から最大 1490<!-- p5:gate-backup-s120@copy_job_seconds:max --> 秒まで広がった。他の 3 群は 773.9 秒から 909.0 秒の範囲に入った。広がりの理由は確かめていない。

次の表は、論理エアギャップボールトから検証用ファイルシステムへの復元の時間（`job_seconds`、AWS Backup のジョブ）である。大きなファイル 1 GiB、10 GiB、50 GiB、120 GiB、各群 4 回、4 回とも成功した。保守者の時計で 20 秒間隔のポーリングから求めた時間（`operator_seconds`）の中央値を、右から 2 番目の列に置いた。1 回目から 3 回目はファイル数とサイズだけを確認し、4 回目は全ファイルをマニフェストと照合した（各データ量で 1 回、不一致 0 件）。復元されたボリュームの階層化ポリシーは、復元によって SNAPSHOT_ONLY になった。

| データ量と形 | 試行 | 成功 | 最小（秒） | 中央値（秒） | 最大（秒） | 保守者の時計の中央値（秒） | 根拠 |
|---|---|---|---|---|---|---|---|
| 1 GiB 大きなファイル | 4 | 4<!-- p5:gate-lag-restore-s01:n --> | 1279.6<!-- p5:gate-lag-restore-s01:min --> | 1279.65<!-- p5:gate-lag-restore-s01:median --> | 1283.8<!-- p5:gate-lag-restore-s01:max --> | 1286.15<!-- p5:gate-lag-restore-s01@operator_seconds:median --> | 仮説（全ファイルの照合は 4 回のうち 1 回だけ） |
| 10 GiB 大きなファイル | 4 | 4<!-- p5:gate-lag-restore-s10:n --> | 1279.7<!-- p5:gate-lag-restore-s10:min --> | 1281.75<!-- p5:gate-lag-restore-s10:median --> | 1283.9<!-- p5:gate-lag-restore-s10:max --> | 1284.65<!-- p5:gate-lag-restore-s10@operator_seconds:median --> | 仮説（全ファイルの照合は 4 回のうち 1 回だけ） |
| 50 GiB 大きなファイル | 4 | 4<!-- p5:gate-lag-restore-s50:n --> | 1879.7<!-- p5:gate-lag-restore-s50:min --> | 1881.85<!-- p5:gate-lag-restore-s50:median --> | 1883.9<!-- p5:gate-lag-restore-s50:max --> | 1885.1<!-- p5:gate-lag-restore-s50@operator_seconds:median --> | 仮説（全ファイルの照合は 4 回のうち 1 回だけ） |
| 120 GiB 大きなファイル | 4 | 4<!-- p5:gate-lag-restore-s120:n --> | 1877.7<!-- p5:gate-lag-restore-s120:min --> | 1877.75<!-- p5:gate-lag-restore-s120:median --> | 1892.1<!-- p5:gate-lag-restore-s120:max --> | 1887.05<!-- p5:gate-lag-restore-s120@operator_seconds:median --> | 仮説（全ファイルの照合は 4 回のうち 1 回だけ） |

1 GiB と 10 GiB は範囲が重なり、50 GiB と 120 GiB も重なる。この 2 組のあいだは、約 600 秒離れている。M3 のリストア試験の復元ジョブ（1 GiB と 10 GiB で約 496 秒）とは経路と条件が違うので、値を比べない。

次の表は、復元元のファイルシステムのカスタマー管理キーが削除待ち（PendingDeletion）のときの復元である。大きなファイル、各 1 回、単位は秒。

| 条件 | 成功 | 所要（秒） | 根拠 |
|---|---|---|---|
| 復元元のカスタマー管理キーが削除待ちのときの、ボールトからの復元 | 1<!-- p5:gate-lag-restore-cmk-pending-deletion:n --> | 1279.7<!-- p5:gate-lag-restore-cmk-pending-deletion:median --> | 1<!-- p5:gate-lag-restore-cmk-pending-deletion:n --> 回だけ測った、再現は未確認 |

この復元は COMPLETED で終わった。復旧ポイント自身の鍵の種類は AWS 所有キーだった。復元元のキーが削除待ちでも完了したことを 1 回観測したが、この条件での再現は未確認である。

次の表は、AWS マネージドキーで暗号化したファイルシステムのバックアップを、論理エアギャップボールトへコピーしたときの結果である。

| 条件 | 反復 | 結果 | 根拠 |
|---|---|---|---|
| AWS マネージドキーで暗号化したファイルシステムのバックアップのコピー | 2 回目と 3 回目（集計の n は 2） | 2 回ともコピーが拒否された [E-009] | 2 回だけ測った、再現は未確認 |

1 回目の反復も同じ形だったと記録の注記にあるが、その記録は集計に入っていないので、この表に数えていない。AWS Backup の文書は、完全な管理の対象でないリソースのうち、AWS マネージドキーで暗号化したバックアップは、このボールトへコピーできないと書く [E-009]。この観測は、その記述と合っている。

### M4: クリーンな作り直し

作り直しは、CloudFormation でクライアントのスタックを新規に作り、同じ ONTAP のボリュームを再接続する操作である。AMI、パッケージ、テンプレートの版を固定し、パッケージはハッシュつきのロックから入れた。終了の条件は、アプリが期待する版とマニフェストで応答し、簡易確認が一致することである。区間 `s_rebuild_seconds` は `create-stack` の呼び出しから T5 まで（操作端末とクライアントの 2 つの時計、誤差約 8 秒）。起動ディスクは EBS のままである。変種は 3 つで、「reattach」は固定した版のまま作り直す、「bump-and-reattach」はパッケージ 1 つの版を 1 つ上げて作り直す、「reattach-and-restore」は事前の Snapshot からボリュームを戻してから作り直す。データは大きなファイル。各群 4 回（reattach-and-restore は 2 回の実行で合計 7 回）。単位は秒。ONTAP は 9.19.1P4、測定日は 2026-11-22 から 11-23 と 12-02。

| 変種とデータ量 | 試行 | 成功 | 最小（秒） | 中央値（秒） | 最大（秒） | 根拠 |
|---|---|---|---|---|---|---|
| reattach 1 GiB | 4 | 4<!-- p5:m4-reattach-1gib-large-file-cloudformation:n --> | 193.2<!-- p5:m4-reattach-1gib-large-file-cloudformation:min --> | 198.1<!-- p5:m4-reattach-1gib-large-file-cloudformation:median --> | 198.9<!-- p5:m4-reattach-1gib-large-file-cloudformation:max --> | 4<!-- p5:m4-reattach-1gib-large-file-cloudformation:n --> 回測り、条件つきで確認 |
| reattach 10 GiB | 4 | 4<!-- p5:m4-reattach-10gib-large-file-cloudformation:n --> | 198.1<!-- p5:m4-reattach-10gib-large-file-cloudformation:min --> | 198.3<!-- p5:m4-reattach-10gib-large-file-cloudformation:median --> | 198.4<!-- p5:m4-reattach-10gib-large-file-cloudformation:max --> | 4<!-- p5:m4-reattach-10gib-large-file-cloudformation:n --> 回測り、条件つきで確認 |
| reattach 50 GiB | 4 | 4<!-- p5:m4-reattach-50gib-large-file-cloudformation:n --> | 198.9<!-- p5:m4-reattach-50gib-large-file-cloudformation:min --> | 199.35<!-- p5:m4-reattach-50gib-large-file-cloudformation:median --> | 199.6<!-- p5:m4-reattach-50gib-large-file-cloudformation:max --> | 4<!-- p5:m4-reattach-50gib-large-file-cloudformation:n --> 回測り、条件つきで確認 |
| bump-and-reattach 10 GiB | 4 | 4<!-- p5:m4-bump-and-reattach-10gib-large-file-cloudformation:n --> | 197.6<!-- p5:m4-bump-and-reattach-10gib-large-file-cloudformation:min --> | 198.25<!-- p5:m4-bump-and-reattach-10gib-large-file-cloudformation:median --> | 198.4<!-- p5:m4-bump-and-reattach-10gib-large-file-cloudformation:max --> | 4<!-- p5:m4-bump-and-reattach-10gib-large-file-cloudformation:n --> 回測り、条件つきで確認 |
| reattach-and-restore 10 GiB | 7 | 7<!-- p5:m4-reattach-and-restore-10gib-large-file-cloudformation:n --> | 200.4<!-- p5:m4-reattach-and-restore-10gib-large-file-cloudformation:min --> | 204.8<!-- p5:m4-reattach-and-restore-10gib-large-file-cloudformation:median --> | 205.4<!-- p5:m4-reattach-and-restore-10gib-large-file-cloudformation:max --> | 7<!-- p5:m4-reattach-and-restore-10gib-large-file-cloudformation:n --> 回測り、条件つきで確認 |

データ量 1 GiB、10 GiB、50 GiB の 3 つの reattach は、範囲が重なるか接していて、データ量による差は読み取れなかった。bump-and-reattach は reattach の 10 GiB と範囲が重なり、版を 1 つ上げても差は読み取れなかった。reattach-and-restore は reattach より長く、範囲も重ならない。ただしこの群は日を分けた 2 回の実行を合わせたもので、Snapshot の復元（2.1<!-- p5:m4-reattach-and-restore-10gib-large-file-cloudformation@volume_restore_seconds:median --> 秒）が差を作ったのかは確かめていない。このほかに、1 回は途中で記録を失い、この表に入れていない。

次の表は、reattach の内訳である。各行は各群 4 回の中央値で、単位は秒。「全確認」は `s_rebuild_seconds` に入らない。内訳の中央値の和は、`s_rebuild_seconds` の中央値と一致しない（中央値の和は和の中央値ではなく、内訳に入らない時間もある）。

| 内訳 | 1 GiB（秒） | 10 GiB（秒） | 50 GiB（秒） |
|---|---|---|---|
| スタックの作成（EC2 の起動を含む） | 172.5<!-- p5:m4-reattach-1gib-large-file-cloudformation@stack_create_seconds:median --> | 172.45<!-- p5:m4-reattach-10gib-large-file-cloudformation@stack_create_seconds:median --> | 172.5<!-- p5:m4-reattach-50gib-large-file-cloudformation@stack_create_seconds:median --> |
| OS の準備 | 20.0<!-- p5:m4-reattach-1gib-large-file-cloudformation@os_prepare_seconds:median --> | 19.0<!-- p5:m4-reattach-10gib-large-file-cloudformation@os_prepare_seconds:median --> | 20.5<!-- p5:m4-reattach-50gib-large-file-cloudformation@os_prepare_seconds:median --> |
| SSM で到達できるまで | 0.2<!-- p5:m4-reattach-1gib-large-file-cloudformation@ssm_reachable_seconds:median --> | 0.2<!-- p5:m4-reattach-10gib-large-file-cloudformation@ssm_reachable_seconds:median --> | 0.2<!-- p5:m4-reattach-50gib-large-file-cloudformation@ssm_reachable_seconds:median --> |
| 簡易確認 | 0.5<!-- p5:m4-reattach-1gib-large-file-cloudformation@quick_check_seconds:median --> | 0.5<!-- p5:m4-reattach-10gib-large-file-cloudformation@quick_check_seconds:median --> | 1.5<!-- p5:m4-reattach-50gib-large-file-cloudformation@quick_check_seconds:median --> |
| 全確認（`s_rebuild_seconds` の外） | 0.91<!-- p5:m4-reattach-1gib-large-file-cloudformation@full_check_seconds:median --> | 31.61<!-- p5:m4-reattach-10gib-large-file-cloudformation@full_check_seconds:median --> | 166.78<!-- p5:m4-reattach-50gib-large-file-cloudformation@full_check_seconds:median --> |

作り直しの時間の大半は、スタックの作成（172.45<!-- p5:m4-reattach-10gib-large-file-cloudformation@stack_create_seconds:median --> 秒、`s_rebuild_seconds` の中央値は 198.3<!-- p5:m4-reattach-10gib-large-file-cloudformation:median --> 秒）である。測定の途中で 1 回、クライアントの作成が EC2 の容量不足で失敗してロールバックした。作り直しは、同じ型のインスタンスを同じ AZ で確保できることを前提にしている。ビルドの来歴証明の検証は、この測定に含めていない。

### M5: SnapMirror の初期化、更新、lag

M5 の最初の実行である。同一 SVM（関係を 1 つの SVM の中で作る）を比較の基準とし、同じクラスタの 2 つの SVM のあいだ（SVM ピアあり）と交互に測った（同一 SVM、2 つの SVM、同一 SVM、2 つの SVM の順）。宛先の DP ボリュームは FSx API で作り、初期化は転送の POST で行った。「更新」は、ソースに 100 MiB の乱数を書いてから行った更新である。データは大きなファイルで、1 GiB と 10 GiB。単位は秒。ONTAP は 9.19.1P4、測定日は 2026-11-23 から 11-25。誤差は約 2 秒。2 つの SVM は、1 回目の記録を失ったため 3 回である。

| データ量と関係 | 試行 | 成功 | 最小（秒） | 中央値（秒） | 最大（秒） | 根拠 |
|---|---|---|---|---|---|---|
| 1 GiB 同一 SVM | 4 | 4<!-- p5:m5-same-svm-1gib-large-file-rest-patch:n --> | 20.4<!-- p5:m5-same-svm-1gib-large-file-rest-patch:min --> | 49.85<!-- p5:m5-same-svm-1gib-large-file-rest-patch:median --> | 73.3<!-- p5:m5-same-svm-1gib-large-file-rest-patch:max --> | 4<!-- p5:m5-same-svm-1gib-large-file-rest-patch:n --> 回測り、条件つきで確認 |
| 1 GiB 2 つの SVM | 3 | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch:n --> | 46.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch:min --> | 61.1<!-- p5:m5-two-svm-1gib-large-file-rest-patch:median --> | 67.2<!-- p5:m5-two-svm-1gib-large-file-rest-patch:max --> | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch:n --> 回測り、条件つきで確認 |
| 10 GiB 同一 SVM | 4 | 4<!-- p5:m5-same-svm-10gib-large-file-rest-patch:n --> | 65.6<!-- p5:m5-same-svm-10gib-large-file-rest-patch:min --> | 69.65<!-- p5:m5-same-svm-10gib-large-file-rest-patch:median --> | 73.7<!-- p5:m5-same-svm-10gib-large-file-rest-patch:max --> | 4<!-- p5:m5-same-svm-10gib-large-file-rest-patch:n --> 回測り、条件つきで確認 |
| 10 GiB 2 つの SVM | 3 | 3<!-- p5:m5-two-svm-10gib-large-file-rest-patch:n --> | 69.6<!-- p5:m5-two-svm-10gib-large-file-rest-patch:min --> | 71.8<!-- p5:m5-two-svm-10gib-large-file-rest-patch:median --> | 75.8<!-- p5:m5-two-svm-10gib-large-file-rest-patch:max --> | 3<!-- p5:m5-two-svm-10gib-large-file-rest-patch:n --> 回測り、条件つきで確認 |

上の表は初期化（`initialize_seconds`）である。どちらのデータ量でも、同一 SVM と 2 つの SVM の範囲は重なり、差を主張しない。1 GiB の同一 SVM は、最小 20.4<!-- p5:m5-same-svm-1gib-large-file-rest-patch:min --> 秒から最大 73.3<!-- p5:m5-same-svm-1gib-large-file-rest-patch:max --> 秒と幅が広い。DP ボリュームの作成（FSx API）は初期化に入れず、別に測った（中央値 56.2<!-- p5:m5-same-svm-10gib-large-file-rest-patch@dp_create_seconds:median --> 秒前後）。

次の表は、更新（`update_seconds`、100 MiB の変更の後）である。大きなファイル 1 GiB と 10 GiB、各群 3 回または 4 回（右端の列）、単位は秒。

| データ量と関係 | 最小（秒） | 中央値（秒） | 最大（秒） | 回数 |
|---|---|---|---|---|
| 1 GiB 同一 SVM | 4.7<!-- p5:m5-same-svm-1gib-large-file-rest-patch@update_seconds:min --> | 16.3<!-- p5:m5-same-svm-1gib-large-file-rest-patch@update_seconds:median --> | 16.9<!-- p5:m5-same-svm-1gib-large-file-rest-patch@update_seconds:max --> | 4<!-- p5:m5-same-svm-1gib-large-file-rest-patch@update_seconds:n --> |
| 1 GiB 2 つの SVM | 26.5<!-- p5:m5-two-svm-1gib-large-file-rest-patch@update_seconds:min --> | 27.0<!-- p5:m5-two-svm-1gib-large-file-rest-patch@update_seconds:median --> | 27.0<!-- p5:m5-two-svm-1gib-large-file-rest-patch@update_seconds:max --> | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@update_seconds:n --> |
| 10 GiB 同一 SVM | 14.8<!-- p5:m5-same-svm-10gib-large-file-rest-patch@update_seconds:min --> | 17.6<!-- p5:m5-same-svm-10gib-large-file-rest-patch@update_seconds:median --> | 18.9<!-- p5:m5-same-svm-10gib-large-file-rest-patch@update_seconds:max --> | 4<!-- p5:m5-same-svm-10gib-large-file-rest-patch@update_seconds:n --> |
| 10 GiB 2 つの SVM | 16.9<!-- p5:m5-two-svm-10gib-large-file-rest-patch@update_seconds:min --> | 26.5<!-- p5:m5-two-svm-10gib-large-file-rest-patch@update_seconds:median --> | 27.0<!-- p5:m5-two-svm-10gib-large-file-rest-patch@update_seconds:max --> | 3<!-- p5:m5-two-svm-10gib-large-file-rest-patch@update_seconds:n --> |

1 GiB の更新では、2 つの SVM のほうが長い値が並び、範囲も重ならないが、2 つの SVM は 3 回なので、差の兆候にとどめ、主張にしない。10 GiB は範囲が重なる。

次の表は、2 つの SVM の 1 GiB で行った切り戻しの連鎖である。宛先を書き込み可能にし（break）、宛先に 100 MiB を書き、宛先から元への逆向きの関係を作って再同期、更新、break し、元の向きを再同期する。各行 3 回（FSx API の行だけ 2 回）、単位は秒。

| 手順 | 最小（秒） | 中央値（秒） | 最大（秒） | 回数 |
|---|---|---|---|---|
| break | 8.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch@break_seconds:min --> | 8.9<!-- p5:m5-two-svm-1gib-large-file-rest-patch@break_seconds:median --> | 10.3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@break_seconds:max --> | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@break_seconds:n --> |
| 宛先への 100 MiB の書き込み | 1.0<!-- p5:m5-two-svm-1gib-large-file-rest-patch@dst_write_seconds:min --> | 1.0<!-- p5:m5-two-svm-1gib-large-file-rest-patch@dst_write_seconds:median --> | 1.0<!-- p5:m5-two-svm-1gib-large-file-rest-patch@dst_write_seconds:max --> | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@dst_write_seconds:n --> |
| 逆向きの関係の作成 | 0.6<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_create_seconds:min --> | 0.6<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_create_seconds:median --> | 2.1<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_create_seconds:max --> | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_create_seconds:n --> |
| 逆向きの再同期 | 14.3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_resync_seconds:min --> | 16.3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_resync_seconds:median --> | 18.4<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_resync_seconds:max --> | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_resync_seconds:n --> |
| 逆向きの更新 | 14.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_update_seconds:min --> | 16.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_update_seconds:median --> | 16.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_update_seconds:max --> | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_update_seconds:n --> |
| 逆向きの break | 8.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_break_seconds:min --> | 10.3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_break_seconds:median --> | 10.3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_break_seconds:max --> | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@reverse_break_seconds:n --> |
| 元の向きの再同期 | 4.2<!-- p5:m5-two-svm-1gib-large-file-rest-patch@forward_resync_seconds:min --> | 4.2<!-- p5:m5-two-svm-1gib-large-file-rest-patch@forward_resync_seconds:median --> | 4.2<!-- p5:m5-two-svm-1gib-large-file-rest-patch@forward_resync_seconds:max --> | 3<!-- p5:m5-two-svm-1gib-large-file-rest-patch@forward_resync_seconds:n --> |
| break から FSx API が宛先を RW と返すまで | 420.7<!-- p5:m5-two-svm-1gib-large-file-rest-patch@fsx_volume_type_sync_seconds:min --> | 1017.65<!-- p5:m5-two-svm-1gib-large-file-rest-patch@fsx_volume_type_sync_seconds:median --> | 1614.6<!-- p5:m5-two-svm-1gib-large-file-rest-patch@fsx_volume_type_sync_seconds:max --> | 2<!-- p5:m5-two-svm-1gib-large-file-rest-patch@fsx_volume_type_sync_seconds:n --> |

最後の行は、ONTAP で break した後、FSx API のボリュームの種別が RW に変わるまでの時間である。上限（1800 秒）まで待ち、3 回のうち 1 回は上限までに RW が返らなかった。ONTAP の状態と FSx API の表示のあいだに、数百秒から千秒を超える差があった。

次の表は、24 時間の lag である。5 分のスケジュールで、5 分ごとに 100 MiB を書き、ONTAP から 1 分間隔で lag を読んだ。1 GiB の大きなファイル、各 1 回の窓。単位は秒。「同一 SVM」は同じ SVM の中の関係、「別のファイルシステム」は同じリージョンの別のファイルシステムの関係で、2 本を同じ窓で同時に取った。

| 関係 | 最小（秒） | 中央値（秒） | 95 パーセンタイル（秒） | 最大（秒） | 根拠 |
|---|---|---|---|---|---|
| 同一 SVM | 38.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch@lag_min_seconds:min --> | 172.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch:median --> | 293.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch@lag_p95_seconds:max --> | 293.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch@lag_max_seconds:max --> | 1<!-- p5:m5-lag-24h-1gib-large-file-rest-patch:n --> 回だけ測った、再現は未確認 |
| 別のファイルシステム | 11.0<!-- p5:m5-lag-24h-cross-fs-1gib-large-file-rest-patch@lag_min_seconds:min --> | 173.0<!-- p5:m5-lag-24h-cross-fs-1gib-large-file-rest-patch:median --> | 293.0<!-- p5:m5-lag-24h-cross-fs-1gib-large-file-rest-patch@lag_p95_seconds:max --> | 294.0<!-- p5:m5-lag-24h-cross-fs-1gib-large-file-rest-patch@lag_max_seconds:max --> | 1<!-- p5:m5-lag-24h-cross-fs-1gib-large-file-rest-patch:n --> 回だけ測った、再現は未確認 |
| 同一 SVM（2 回目） | 6.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch-run2@lag_min_seconds:min --> | 127.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch-run2:median --> | 247.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch-run2@lag_p95_seconds:max --> | 247.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch-run2@lag_max_seconds:max --> | 1<!-- p5:m5-lag-24h-1gib-large-file-rest-patch-run2:n --> 回だけ測った、再現は未確認 |

どちらも、取得できた時間の最大は 5 分（300 秒）の更新間隔の内側だった。同一 SVM の窓は、取得中に ONTAP の認証が止まった時間があり、24 時間のうち約 3.9 時間（約 16%）の値が欠けているので、293.0 秒は下限であり、欠けた時間に 300 秒を超えたかは分からない。この窓の「サンプルが 95% 以上」という確認は、試行の数を数えていたため、欠けを検出できなかった（測定スクリプトは、取得できた時間で数えるように直した）。1 回の窓で、時間の経過による変化は見ていない。

別のファイルシステム間の SnapMirror は、1 回目に 1 GiB と 10 GiB を各 4 回測り、8 回とも初期化と更新が成功した。値は、下の「別のファイルシステムの宛先」の表にある。

2 回目の同一 SVM の窓の最大は 247.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch-run2@lag_max_seconds:max --> 秒で、5 分（300 秒）の更新間隔の内側だった。1 回目の同一 SVM の窓（取得できた時間の最大 293.0<!-- p5:m5-lag-24h-1gib-large-file-rest-patch@lag_max_seconds:max --> 秒）と同じく 1 回の窓の値で、時間の経過による変化は見ていない。2 回目に別のファイルシステムの窓は取っていない。

#### 2 回目の実行

2 回目は、1 回目と同じ構成の再測定である。測定日は 2026-12-04 から 12-06（UTC）、ONTAP は 9.19.1P4、検証用ファイルシステムは 1 回目と同じもの（第 1 世代、SINGLE_AZ_1、128 MBps）で、時計の誤差は 1 回目と同じ約 2 秒である。別のファイルシステムの宛先には、この測定のために作った別の第 1 世代 SINGLE_AZ_1 のファイルシステムを使った。100 GiB は 2 回目で加えたデータ量である。切り戻しの連鎖は、どの群（データ量と関係の組み合わせ）でも各反復に 1 回行った。連鎖の途中で止めた組は、別の名前の追加の反復として取り直した。群に入れたのは、最後まで終わった組だけである。各群は 4 回（別のファイルシステムの 1 GiB だけ 5 回）で、1 回目の群とは混ぜず、別の ID で集計した。

次の表は、2 回目の初期化（`initialize_seconds`）である。

| データ量と関係 | 成功 | 最小（秒） | 中央値（秒） | 最大（秒） |
|---|---|---|---|---|
| 1 GiB 同一 SVM | 4<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2:n --> | 18.5<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2:min --> | 21.7<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2:median --> | 30.7<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2:max --> |
| 1 GiB 2 つの SVM | 4<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2:n --> | 20.5<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2:min --> | 24.5<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2:median --> | 26.6<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2:max --> |
| 10 GiB 同一 SVM | 4<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2:n --> | 67.6<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2:min --> | 72.8<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2:median --> | 75.8<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2:max --> |
| 10 GiB 2 つの SVM | 4<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2:n --> | 67.9<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2:min --> | 71.7<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2:median --> | 73.7<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2:max --> |
| 100 GiB 同一 SVM | 4<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2:n --> | 630.8<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2:min --> | 654.15<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2:median --> | 726.5<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2:max --> |

2 回目も、同一 SVM と 2 つの SVM の範囲は、1 GiB と 10 GiB のどちらでも重なり、差を主張しない。100 GiB は同一 SVM だけを測った。

次の表は、2 回目の更新（`update_seconds`、100 MiB の変更の後）である。別のファイルシステムの行は、下の注記のとおり仮説である。

| データ量と関係 | 最小（秒） | 中央値（秒） | 最大（秒） | 回数 |
|---|---|---|---|---|
| 1 GiB 同一 SVM | 6.7<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@update_seconds:min --> | 14.8<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@update_seconds:median --> | 16.3<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@update_seconds:max --> | 4<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@update_seconds:n --> |
| 1 GiB 2 つの SVM | 10.7<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@update_seconds:min --> | 15.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@update_seconds:median --> | 24.9<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@update_seconds:max --> | 4<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@update_seconds:n --> |
| 10 GiB 同一 SVM | 12.8<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@update_seconds:min --> | 14.55<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@update_seconds:median --> | 16.8<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@update_seconds:max --> | 4<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@update_seconds:n --> |
| 10 GiB 2 つの SVM | 10.3<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@update_seconds:min --> | 16.6<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@update_seconds:median --> | 22.9<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@update_seconds:max --> | 4<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@update_seconds:n --> |
| 100 GiB 同一 SVM | 16.4<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2@update_seconds:min --> | 16.6<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2@update_seconds:median --> | 16.9<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2@update_seconds:max --> | 4<!-- p5:m5-same-svm-100gib-large-file-rest-patch-run2@update_seconds:n --> |
| 1 GiB 別のファイルシステム | 14.3<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@update_seconds:min --> | 24.9<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@update_seconds:median --> | 25.0<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@update_seconds:max --> | 5<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@update_seconds:n --> |
| 10 GiB 別のファイルシステム | 14.8<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@update_seconds:min --> | 23.65<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@update_seconds:median --> | 26.5<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@update_seconds:max --> | 4<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@update_seconds:n --> |
| 100 GiB 別のファイルシステム | 12.8<!-- p5:m5-cross-fs-100gib-large-file-rest-patch-run2@update_seconds:min --> | 15.8<!-- p5:m5-cross-fs-100gib-large-file-rest-patch-run2@update_seconds:median --> | 16.8<!-- p5:m5-cross-fs-100gib-large-file-rest-patch-run2@update_seconds:max --> | 4<!-- p5:m5-cross-fs-100gib-large-file-rest-patch-run2@update_seconds:n --> |

次の表は、2 回目の切り戻しの連鎖の各手順の中央値である。1 回目は 2 つの SVM の 1 GiB だけだったが、2 回目は 1 GiB と 10 GiB の 6 つの群で行った。回数は、別のファイルシステムの 1 GiB が 5 回、他は 4 回である。break から FSx API が宛先を RW と返すまでの行だけは回数が少なく、2 つの SVM の 1 GiB と別のファイルシステムの 1 GiB が各 3 回、同一 SVM の 1 GiB が 4 回である。最後の行の「値なし」は、その群の集計にこの値がないことを指す。100 GiB の群には、切り戻しの値が集計にない。最小と最大は集計ファイルにある。

| 手順（中央値、秒） | 1 GiB 同一 SVM | 10 GiB 同一 SVM | 1 GiB 2 つの SVM | 10 GiB 2 つの SVM | 1 GiB 別のファイルシステム | 10 GiB 別のファイルシステム |
|---|---|---|---|---|---|---|
| break | 9.55<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@break_seconds:median --> | 9.6<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@break_seconds:median --> | 8.9<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@break_seconds:median --> | 9.6<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@break_seconds:median --> | 8.8<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@break_seconds:median --> | 8.3<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@break_seconds:median --> |
| 宛先への 100 MiB の書き込み | 1.0<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@dst_write_seconds:median --> | 0.5<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@dst_write_seconds:median --> | 0.5<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@dst_write_seconds:median --> | 1.0<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@dst_write_seconds:median --> | 1.0<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@dst_write_seconds:median --> | 0.0<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@dst_write_seconds:median --> |
| 逆向きの関係の作成 | 1.35<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@reverse_create_seconds:median --> | 0.6<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@reverse_create_seconds:median --> | 0.6<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@reverse_create_seconds:median --> | 1.35<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@reverse_create_seconds:median --> | 2.1<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@reverse_create_seconds:median --> | 2.1<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@reverse_create_seconds:median --> |
| 逆向きの再同期 | 17.35<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@reverse_resync_seconds:median --> | 18.4<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@reverse_resync_seconds:median --> | 20.4<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@reverse_resync_seconds:median --> | 18.4<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@reverse_resync_seconds:median --> | 24.5<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@reverse_resync_seconds:median --> | 18.4<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@reverse_resync_seconds:median --> |
| 逆向きの更新 | 16.35<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@reverse_update_seconds:median --> | 16.8<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@reverse_update_seconds:median --> | 21.95<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@reverse_update_seconds:median --> | 15.8<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@reverse_update_seconds:median --> | 25.0<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@reverse_update_seconds:median --> | 16.3<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@reverse_update_seconds:median --> |
| 逆向きの break | 8.8<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@reverse_break_seconds:median --> | 8.9<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@reverse_break_seconds:median --> | 9.55<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@reverse_break_seconds:median --> | 10.4<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@reverse_break_seconds:median --> | 8.8<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@reverse_break_seconds:median --> | 9.65<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@reverse_break_seconds:median --> |
| 元の向きの再同期 | 4.2<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@forward_resync_seconds:median --> | 6.2<!-- p5:m5-same-svm-10gib-large-file-rest-patch-run2@forward_resync_seconds:median --> | 4.2<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@forward_resync_seconds:median --> | 6.2<!-- p5:m5-two-svm-10gib-large-file-rest-patch-run2@forward_resync_seconds:median --> | 4.2<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@forward_resync_seconds:median --> | 4.2<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2@forward_resync_seconds:median --> |
| break から FSx API が宛先を RW と返すまで | 893.65<!-- p5:m5-same-svm-1gib-large-file-rest-patch-run2@fsx_volume_type_sync_seconds:median --> | 値なし | 1103.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2@fsx_volume_type_sync_seconds:median --> | 値なし | 1366.8<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2@fsx_volume_type_sync_seconds:median --> | 値なし |

#### 別のファイルシステムの宛先

別のファイルシステムの宛先への初期化の値を、次の表にまとめた。宛先のファイルシステムの転送性能と負荷を制御していないため、どの行も仮説で、同一 SVM と 2 つの SVM の群とは比べない。復旧時間や復旧点の目標の入力にも使わない。1 回目の 8 回（1 GiB と 10 GiB を各 4 回）は、これまで値を載せていなかったが、集計に別枠の群として入ったため、同じ注記つきで載せる。

| 実行 | データ量 | 成功 | 最小（秒） | 中央値（秒） | 最大（秒） |
|---|---|---|---|---|---|
| 1 回目 | 1 GiB | 4<!-- p5:m5-cross-fs-1gib-large-file-rest-patch:n --> | 28.5<!-- p5:m5-cross-fs-1gib-large-file-rest-patch:min --> | 44.65<!-- p5:m5-cross-fs-1gib-large-file-rest-patch:median --> | 44.8<!-- p5:m5-cross-fs-1gib-large-file-rest-patch:max --> |
| 1 回目 | 10 GiB | 4<!-- p5:m5-cross-fs-10gib-large-file-rest-patch:n --> | 47.4<!-- p5:m5-cross-fs-10gib-large-file-rest-patch:min --> | 52.1<!-- p5:m5-cross-fs-10gib-large-file-rest-patch:median --> | 53.3<!-- p5:m5-cross-fs-10gib-large-file-rest-patch:max --> |
| 2 回目 | 1 GiB | 5<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2:n --> | 16.4<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2:min --> | 22.5<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2:median --> | 26.6<!-- p5:m5-cross-fs-1gib-large-file-rest-patch-run2:max --> |
| 2 回目 | 10 GiB | 4<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2:n --> | 49.2<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2:min --> | 50.45<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2:median --> | 51.7<!-- p5:m5-cross-fs-10gib-large-file-rest-patch-run2:max --> |
| 2 回目 | 100 GiB | 4<!-- p5:m5-cross-fs-100gib-large-file-rest-patch-run2:n --> | 444.5<!-- p5:m5-cross-fs-100gib-large-file-rest-patch-run2:min --> | 445.95<!-- p5:m5-cross-fs-100gib-large-file-rest-patch-run2:median --> | 446.4<!-- p5:m5-cross-fs-100gib-large-file-rest-patch-run2:max --> |

#### 基準の Snapshot より古い Snapshot への復元（`-force`）

同一 SVM の使い捨ての関係で、SnapMirror の基準の Snapshot より古い Snapshot へのボリュームの復元を 1 回試した。`-force` なしでは ONTAP が拒否し、エラー 1638480（より新しい Snapshot が SnapMirror の基準として使われている）を返した。`-force` ありでは復元が成功し、SnapMirror の基準の Snapshot が消えた。次の更新の転送は失敗し、関係は `healthy=false` になった。再同期（resync）は成功し（4.2 秒）、関係は `snapmirrored` に戻った。1 回の観測で、再現は確認していない。この実行の記録は、書き込み時にデータの復元の確認を想定した記録の規則を通らなかったため、集計に入っていない。

### M6: 復旧点の鮮度の読み取り

M6 は、ある時点の状態を 1 回読む測定で、分布ではないため、集計の群には入れず、読み取った値を直接書く。次の表は、復旧点の経過時間（最新の復旧点が作られてから読み取りまでの秒数）である。1 つの読み取りが 1 行。

| 読み取りの日と場所 | 対象 | 読み取った項目 | 値 |
|---|---|---|---|
| 2026-11-23、保守者の端末 | 検証用ファイルシステム | FSx for ONTAP のバックアップの最新の経過 | 2287226 秒（約 26.5 日） |
| 2026-11-23、保守者の端末 | 検証用ファイルシステム | AWS Backup の復旧ポイント | 0 件 |
| 2026-11-23、保守者の端末 | ゲート用ファイルシステム（バックアップの検証用に別に作った 1 台） | FSx for ONTAP のバックアップの最新の経過 | 5963 秒 |
| 2026-11-23、保守者の端末 | ゲート用ファイルシステム | AWS Backup の復旧ポイント | 24 件（標準ボールト 12、論理エアギャップボールト 12） |
| 2026-12-05 12:02 UTC、VPC 内のホスト | 検証用ファイルシステム | ONTAP の Snapshot の最新の経過 | 130.8 秒（269 個。FlexCache のボリューム 2 本を除く） |
| 2026-12-05 12:02 UTC、VPC 内のホスト | 検証用ファイルシステム | SnapMirror の lag の最大 | 5206252 秒（約 60 日）。測定とは別に前から存在した 2 つの関係の最大 |
| 2026-12-05 12:02 UTC、VPC 内のホスト | 検証用ファイルシステム | FSx for ONTAP のバックアップの最新の経過 | 383295 秒（約 4.4 日） |
| 2026-12-05 12:02 UTC、VPC 内のホスト | 検証用ファイルシステム | AWS Backup の復旧ポイント | 取得失敗（そのホストのロールに読み取りが拒否された。鮮度とは別に記録） |

2026-12-05 12:02 UTC の読み取りは、検証用ファイルシステムのものである（対象を確かめた）。

FlexCache のボリューム 2 本は、ONTAP 9.19.1P4 が Snapshot の一覧に 400（コード 9437613）を返したので、数えずに飛ばした。AWS Backup の読み取りは、取得の失敗と、復旧点が 0 件であることを区別して記録する。11-23 の検証用ファイルシステムの 0 件は、取得に成功した結果である。

メトリクスの一覧は、M5 の 24 時間 lag の取得中に `list-metrics` を 1 回読み、`AWS/FSx` の名前空間に返った名前を確認した。返った名前に、SnapMirror の lag を表すものは含まれなかった。一覧を最後のページまで読んだことは確認した。

CloudWatch Logs に残る AWS Backup のイベントのログ（保持 7 日）から 179 件を書き出した。失敗イベントの件数は、メトリクスフィルターの値と `AWS/Backup` のメトリクスの値に一致した（バックアップの失敗 1 件、コピーの失敗 3 件）。

## ばらつきと差の読み方

差があると言うには、まず、同じ構成を繰り返したときのばらつきを見る。次の表は、比較の基準として同じ構成を繰り返した群である。各群の範囲は、次に書く比較で「差」と呼べる最小の大きさの基準になる。

| 群 | 条件 | 成功 | 最小（秒） | 中央値（秒） | 最大（秒） |
|---|---|---|---|---|---|
| M1 の復元 1 GiB（1 回目） | 大きなファイル、1 秒刻みの時計 | 4<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:n --> | 1.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:min --> | 2.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:median --> | 2.0<!-- p5:m1-volume-snapshot-restore-1gib-large-file-rest-patch:max --> |
| M2 の復元 1 GiB | 大きなファイル、誤差約 12 秒 | 4<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:n --> | 344.0<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:min --> | 352.75<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:median --> | 353.5<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:max --> |
| M4 の reattach 10 GiB | 大きなファイル、誤差約 8 秒 | 4<!-- p5:m4-reattach-10gib-large-file-cloudformation:n --> | 198.1<!-- p5:m4-reattach-10gib-large-file-cloudformation:min --> | 198.3<!-- p5:m4-reattach-10gib-large-file-cloudformation:median --> | 198.4<!-- p5:m4-reattach-10gib-large-file-cloudformation:max --> |
| M5 の同一 SVM 1 GiB の初期化 | 大きなファイル、誤差約 2 秒 | 4<!-- p5:m5-same-svm-1gib-large-file-rest-patch:n --> | 20.4<!-- p5:m5-same-svm-1gib-large-file-rest-patch:min --> | 49.85<!-- p5:m5-same-svm-1gib-large-file-rest-patch:median --> | 73.3<!-- p5:m5-same-svm-1gib-large-file-rest-patch:max --> |
| M5 の同一 SVM 10 GiB の初期化 | 大きなファイル、誤差約 2 秒 | 4<!-- p5:m5-same-svm-10gib-large-file-rest-patch:n --> | 65.6<!-- p5:m5-same-svm-10gib-large-file-rest-patch:min --> | 69.65<!-- p5:m5-same-svm-10gib-large-file-rest-patch:median --> | 73.7<!-- p5:m5-same-svm-10gib-large-file-rest-patch:max --> |

同じ構成の繰り返しでも、M5 の同一 SVM 1 GiB の初期化は最小 20.4<!-- p5:m5-same-svm-1gib-large-file-rest-patch:min --> 秒から最大 73.3<!-- p5:m5-same-svm-1gib-large-file-rest-patch:max --> 秒まで広がった。M4 の reattach 10 GiB は、最小 198.1<!-- p5:m4-reattach-10gib-large-file-cloudformation:min --> 秒から最大 198.4<!-- p5:m4-reattach-10gib-large-file-cloudformation:max --> 秒に収まった。ばらつきの幅は操作ごとに違い、1 つの群の幅を他の操作に当てはめない。

この文書で「差がある」と書いた比較と、書かなかった比較は次のとおりである。

| 比較 | 判定 | 理由 |
|---|---|---|
| M1 の 1 回目と 2 回目（ONTAP の版の違い） | 差を主張しない | 範囲が重なる。10 GiB の小さなファイルの復元は範囲が重ならないが、差は時計の誤差と同じ大きさ |
| M1 の 10 GiB の小さなファイルと大きなファイル | 差がある | 範囲が重ならない（1 回目の最小 168.0<!-- p5:m1-volume-snapshot-restore-10gib-small-file-rest-patch:min --> 秒、大きなファイルの最大 3.0<!-- p5:m1-volume-snapshot-restore-10gib-large-file-rest-patch:max --> 秒） |
| M1 の 50 GiB と 10 GiB（大きなファイルの復元） | 差がある | 範囲が重ならない。1 GiB と 10 GiB は重なる |
| M2 の 50 GiB のバックアップ作成と他の 3 群 | 差がある | 範囲が重ならない |
| M2 の 1 GiB と 10 GiB の大きなファイルの復元 | 差を主張しない | 範囲の隙間が誤差（約 12 秒）より小さい |
| M2 の 10 GiB の小さなファイルと大きなファイルの復元 | 差がある | 範囲が重ならず、誤差の約 12 秒より十分大きい |
| M3 の復元ジョブの 50 GiB と 10 GiB | 差がある | 範囲が重ならない（10 GiB の群は仮説） |
| M4 の reattach の 3 つのデータ量 | 差を主張しない | 範囲が重なるか接している |
| M4 の bump-and-reattach と reattach | 差を主張しない | 範囲が重なる |
| M5 の同一 SVM と 2 つの SVM（初期化） | 差を主張しない | 範囲が重なる |
| M5 の同一 SVM と 2 つの SVM（1 GiB の更新） | 兆候にとどめる | 範囲は重ならないが、2 つの SVM は 3 回 |
| M5 の 2 回目の同一 SVM と 2 つの SVM（初期化、1 GiB と 10 GiB） | 差を主張しない | 範囲が重なる |
| M5 の 2 回目の同一 SVM と 2 つの SVM（1 GiB の更新） | 差を主張しない | 範囲が重なる。1 回目の兆候は 2 回目では見えなかった |
| M5 の 1 回目と 2 回目（同一 SVM の初期化、1 GiB と 10 GiB） | 差を主張しない | 範囲が重なる |
| M5 の 1 回目と 2 回目（2 つの SVM の初期化、10 GiB） | 差を主張しない | 範囲が重なる |
| M5 の 1 回目と 2 回目（2 つの SVM の初期化、1 GiB） | 兆候にとどめる | 範囲は重ならない（1 回目の最小 46.8<!-- p5:m5-two-svm-1gib-large-file-rest-patch:min --> 秒、2 回目の最大 26.6<!-- p5:m5-two-svm-1gib-large-file-rest-patch-run2:max --> 秒）が、1 回目は 3 回 |
| M5 の 1 回目と 2 回目（別のファイルシステムの初期化、1 GiB と 10 GiB） | 差を主張しない | 1 GiB の範囲の隙間（1.9 秒）は誤差（約 2 秒）より小さい。10 GiB は範囲が重なる。どちらも仮説の群 |

これらの差の原因は、どれも確かめていない。観測した値と範囲だけを書いた。

## 本番見積り（外挿、仮説）

この節の値は、測った点の外への外挿で、仮説である。測った値ではない。入力は上の節の中央値で、式と仮定を各行に書いた。見積りは、1 台のファイルシステム、同じ構成（第 1 世代、SINGLE_AZ_1、128 MBps、東京リージョン）、同じ形のデータを前提にする。ばらつきは見積もっていない。

| 見積り | 式 | 入力 | 仮定 | 結果（10 秒単位に丸めた値。再構築の行は 1 秒単位） |
|---|---|---|---|---|
| バックアップからの復元、大きなファイル 200 GiB | 50 GiB の中央値 + （50 GiB の中央値 − 10 GiB の中央値）÷ 40 × 150 | 551.7<!-- p5:m2-backup-restore-50gib-large-file-fsx-api:median --> 秒、368.35<!-- p5:m2-backup-restore-10gib-large-file-fsx-api:median --> 秒 | 10 GiB から 50 GiB の傾きが 50 GiB を超えても続く。同じファイルシステム、同じ形のデータ | 1240 秒（約 21 分） |
| バックアップからの復元、小さなファイル 100 GiB（819200 ファイル） | 1 GiB の中央値 + （10 GiB 小さなファイルの中央値 − 1 GiB の中央値）÷ 81920 × 819200 | 352.75<!-- p5:m2-backup-restore-1gib-large-file-fsx-api:median --> 秒、1022.9<!-- p5:m2-backup-restore-10gib-small-file-fsx-api:median --> 秒 | 固定の部分は 1 GiB の値で、超過分はファイル数に比例する。小さなファイルの点は 1 つだけで、根拠が弱い | 7050 秒（約 2.0 時間） |
| クリーンな作り直し、大きなファイル 500 GiB | 50 GiB の中央値 | 199.35<!-- p5:m4-reattach-50gib-large-file-cloudformation:median --> 秒 | データ量に依存しない（1、10、50 GiB で範囲が重なった）。ファイル数が増えたときの簡易確認と、全確認は含めない | 199 秒 |
| リストア試験の復元ジョブ、大きなファイル 200 GiB | 50 GiB の中央値 + （50 GiB の中央値 − 10 GiB の中央値）÷ 40 × 150 | 977.25<!-- p5:m3-restore-testing-50gib-large-file-aws-backup:median --> 秒、496.1<!-- p5:m3-restore-testing-10gib-large-file-aws-backup:median --> 秒 | 10 GiB から 50 GiB の傾きが続く（1 GiB と 10 GiB は同じ値で、傾きの根拠は 2 点）。開始待ちと自動削除までは含めない | 2780 秒（約 46 分） |

この節の値は、RTO の根拠にしない。バックアップの復元とリストア試験の外挿は、2 点を結ぶ直線の傾きを使うが、測定結果の別の節は、1 GiB と 10 GiB の復元の差を主張していない。結果の欄は仮説の中心の値で、幅を持たない。200 GiB の復元時間は、自分の環境で測る。

4 つのうち、作り直しは、測った 3 点の範囲が重なっており、データ量に依存しないという仮定が、測った範囲の観測と合っている。バックアップの復元とリストア試験の見積りは、50 GiB を超える領域の挙動を測っていないため、仮説の度合いが高い。

## 測っていないこと

次の項目は、この文書の測定に含めていない。各項目の理由は、先頭に「承認の範囲」「環境」「費用」「範囲外」のどれかで示す。

| 項目 | 理由と状態 |
|---|---|
| SSD 容量の拡張を伴う条件 | 検証用ファイルシステムの容量の変更を、測定の承認の範囲に含めなかった。M1 から M4 では 50 GiB を超えるデータ量を測っていない。100 GiB（M5 の 2 回目）と 120 GiB（論理エアギャップボールトの経路）は、それぞれの節の条件だけで成り立つ値である |
| Multi-Admin Verification | `fsxadmin` で有効にしようとして拒否された（ONTAP 9.18.1P6、1 回の観測）[E-025]。復旧の承認フローとしては測っていない |
| SnapLock とロックした Snapshot | ロックした Snapshot は期限まで消せないため、測定後に撤去できる前提と合わない。SnapLock ボリュームの作成は範囲外とした |
| ロックを有効にしたボリュームでの FlexClone の作成とコピーバック | 上の行と同じ理由で測っていない。ロック付き Snapshot を使う構成では `volume snapshot restore` が失敗しうるので、この経路が基本の経路になるが、所要時間は不明である。使い捨てのファイルシステムで 1 回測るには、費用の承認が要る |
| Multi-AZ のフェイルオーバー | 検証用ファイルシステムは SINGLE_AZ_1 で、測るには別のファイルシステムが要り、費用の区分が上がる。Hub の 1 回の記録を引用するのみ |
| 第 2 世代のファイルシステム | 検証用に用意していない。第 2 世代で復元中も読める点は、AWS の文書の記述 [8] だけで、測っていない |
| クロスリージョンの SnapMirror とバックアップのコピー | 同一リージョンに限って承認した。クロスリージョンは先行記録の引用のみ |
| AD 参加 SVM の SMB 監査 | Active Directory に参加した SVM が要り、この測定の環境に含めていない |
| 複数 HA ペアの構成 | 環境: 検証用ファイルシステムは HA ペア 1 つで、複数 HA ペアの構成は作っていない |
| データベースのような整合した復旧点が要るデータ | 範囲外: 測定のデータは、ファイルの集まりで、整合の取れた復旧点を要する構成は含めていない |
| 同時に複数の復元を走らせる条件 | 範囲外: 復元は直列に 1 つずつ行い、並行の条件は計画に入れていない。並行したときの時間は測っていない |
| アプリの受け入れ確認（T6）と切り替え（T7） | 範囲外: 測定は T5 までと、M4 のアプリの応答まで。サービス提供者の受け入れは測っていない |
| ONTAP の版の違いの効果 | 環境: 版はユーザーが選べず、1 回目と 2 回目で版が違った。10 GiB の小さなファイルの復元の 2 秒の差を除き、範囲が重なった。効果の有無は言えない |
| M5 の 24 時間 lag の別のファイルシステムの 2 回目の窓 | 2 回目は同一 SVM の窓だけを取った。別のファイルシステムの窓は 1 回目の 1 回だけ |
| 宛先のファイルシステムの負荷と転送性能を揃えた、別のファイルシステム間の SnapMirror | 宛先のファイルシステム自身の転送性能と負荷を制御していない。値は仮説の群として載せた |
| AWS マネージドキーのバックアップのコピーの 1 回目の反復と、ボールトからの復元の 1 回目から 3 回目の中身の照合 | 1 回目の反復の記録は集計に入っていない。復元の 1 回目から 3 回目は、ファイル数とサイズだけを確認し、全ファイルの照合は 4 回目の 1 回だけ行った |
| ビルドの来歴証明の検証（M4） | 範囲外: この文書の測定は復旧の時間で、ビルドの来歴証明は対象に含めていない |
| M3 の 1 GiB と 10 GiB の復元したボリュームの中身の照合 | 範囲外: この 2 群は照合を計画に入れておらず、照合していない。この 2 群の根拠は仮説である |
| M1 の能力確認と M6 の一時点の読み取りの分布 | 範囲外: 所要時間の分布として集計に入れておらず、集計上は測れていない扱い。M6 は読み取った値を直接書いた |

## 参考文献

番号は本文の `[n]` に対応する。`[E-nnn]` は、[evidence-ledger.json](../agent/evidence-ledger.json) に登録した「できない」型の主張の番号である。日付は、公開日は各ページに表示された日付で、参照日はその URL の内容を確かめた日である。リポジトリ内の測定記録は、各リポジトリの既定ブランチを読んだ日を参照日とした。

| 番号 | 名称 | 発行主体 | 公開日・版 | URL | 参照日 | 根拠の種別 |
|---|---|---|---|---|---|---|
| 8 | Protecting your data with backups（Amazon FSx for NetApp ONTAP ユーザーガイド） | AWS | 日付の表示なし | [docs.aws.amazon.com](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/using-backups.html) | 2026-11-19 | documented |
| 12 | Restore testing inferred metadata（AWS Backup 開発者ガイド） | AWS | 日付の表示なし | [docs.aws.amazon.com](https://docs.aws.amazon.com/aws-backup/latest/devguide/restore-testing-inferred-metadata.html) | 2026-11-19 | documented |
| 13 | バックアップコピーの実測（Hub のノート `backup-copies-across-regions-and-accounts.md`） | Hub（FSx-for-ONTAP-Adoption-Playbook） | 2026-08-28 から 29 の測定 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/domains/data-protection/notes/backup-copies-across-regions-and-accounts.md) | 2026-11-18 | 測定記録（1 回） |
| 14 | `shared-backup-vault-lab` の検証記録 V1 から V7 | S3 Access Points のサーバーレスパターン | 2026-10-12 の測定 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns) | 2026-11-18 | 測定記録（各 1 回） |
| 15 | FlexClone の検証結果（`verification-results.en.md`） | S3 Access Points のサーバーレスパターン | 2026-08-15 の測定 | [github.com](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns) | 2026-11-18 | 測定記録（1 回） |
| 16 | `atx-containerization-fsxn-storage-verification.md` | Container Datastore | 2026-11-10 の測定 | [github.com](<https://github.com/Yoshiki0705/FSx-for-ONTAP-Container-Datastore-Patterns/blob/main/docs/en/atx-containerization-fsxn-storage-verification.md>) | 2026-11-18 | 測定記録（各 1 回） |
| 17 | `verification-results-cloudwatch-monitoring.md` | Observability | 2026-10-08 の測定 | [github.com](<https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations/blob/main/docs/en/verification-results-cloudwatch-monitoring.md#terraform-custom-metrics-module-run-on-2026-10-08>) | 2026-11-18 | 測定記録（1 回） |
| 18 | `aws-verification-report.md`（`automation/fsxn-ops`） | RAG | 2026-05-01 の測定 | [github.com](<https://github.com/Yoshiki0705/FSx-for-ONTAP-Agentic-Access-Aware-RAG/blob/main/automation/fsxn-ops/docs/aws-verification-report.md>) | 2026-11-18 | 測定記録（各 1 回） |
| 19 | `integrations/snapmirror-flexcache-multicloud/docs/en/research.md` | lakehouse | 2026-07 の測定 | [github.com](<https://github.com/Yoshiki0705/FSx-for-ONTAP-Lakehouse-Integrations/blob/main/integrations/snapmirror-flexcache-multicloud/docs/en/research.md>) | 2026-11-18 | 測定記録 |
| 20 | 測定の集計 JSON（`benchmarks/recovery/results/`）と測定スクリプトの README | このリポジトリ | 本文の測定日 | [README](../../benchmarks/recovery/README.md) | 本文の測定日 | 測定記録 |
| 21 | ブロックストレージのノート（`paths-are-the-failover-mechanism.md`） | Hub（FSx-for-ONTAP-Adoption-Playbook） | 2026-09-05 の測定 | [github.com](<https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/en/domains/block-storage/notes/paths-are-the-failover-mechanism.md>) | 2026-11-18 | 測定記録（1 回） |

番号 8 と 12 は、[ガイドの参考文献](recovery-objectives-guide.md#参考文献)と同じ文献である。番号 13 から 19 と 21 は、各リポジトリの記録の名称と日付を引くにとどめ、記録の内容は各リポジトリで確認する。
