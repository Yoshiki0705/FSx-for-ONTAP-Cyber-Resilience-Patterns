# Management Planes for Cyber Resilience: どの経路でどの操作を行うか

## Table of Contents / 目次

- [このドキュメントの位置づけ / Scope](#このドキュメントの位置づけ--scope)
- [5 つの管理面 / The Five Management Planes](#5-つの管理面--the-five-management-planes)
- [サイバーレジリエンシー operation × 管理面 / Operation × Management Plane](#サイバーレジリエンシー-operation--管理面--operation--management-plane)
- [経路ごとのトレードオフ / Trade-offs per Plane](#経路ごとのトレードオフ--trade-offs-per-plane)
- [選び方 / How to Choose](#選び方--how-to-choose)
- [ARP 検知結果の判定を例に / Worked Example: Classifying an ARP Detection](#arp-検知結果の判定を例に--worked-example-classifying-an-arp-detection)
- [今日時点の UI 検証 / Today's UI, Verified](#今日時点の-ui-検証--todays-ui-verified)
- [免責事項 / Disclaimer](#免責事項--disclaimer)

---

## このドキュメントの位置づけ / Scope

FSx for ONTAP のサイバーレジリエンシー機能（Autonomous Ransomware Protection、FPolicy、SnapLock、Tamperproof Snapshot、Snapshot/SnapMirror/FlexClone による復旧。Multi-Admin Verification は ONTAP 一般の機能で、FSx for ONTAP 9.18.1P6 の `fsxadmin` では有効化が拒否された（1 回の観測）[E-025]）は、複数の管理面から操作できる。同じ操作が複数の経路に存在し、経路ごとに前提・制約・課金が異なる。このドキュメントは、サイバーレジリエンシーの各 operation（検知・対応・復旧・監査・設定）を、どの管理面から行えるかを中立に一覧する。特定の経路を推奨・優越として押し出さず、各経路のトレードオフを対称に記す。

FSx for ONTAP's cyber resilience features (Autonomous Ransomware Protection, FPolicy, SnapLock, Tamperproof Snapshot, and recovery via Snapshot/SnapMirror/FlexClone; Multi-Admin Verification is an ONTAP feature whose enabling was refused to fsxadmin on FSx for ONTAP 9.18.1P6 in one observation [E-025]) can be operated from several management planes. The same operation often exists on more than one path, and each path has different prerequisites, constraints, and costs. This document is a neutral map of which plane can perform each cyber resilience operation (detect, respond, recover, audit, configure). It does not push any single path as superior; it states each path's trade-offs symmetrically.

> **Scope note**: このドキュメントは「どの経路でその操作に到達できるか」を扱う。各機能そのものの挙動・不可逆性・設計上の注意は、[ARP 設定ガイド](ontap-native/arp-configuration.md)、[SnapLock 設定](ontap-native/snaplock-configuration.md)、[Tamperproof Snapshot](ontap-native/tamperproof-snapshot.md)、[MAV 設定](ontap-native/mav-configuration.md)、[フレームワークマッピング](en/cyber-resilience-framework-mapping.md) を参照。ここではそれらを重複させない。
>
> This document covers how to reach an operation, not how each feature behaves. For feature behavior, irreversibility, and design caveats, see the per-feature references linked above; they are not duplicated here.
>
> 同じ ONTAP ネイティブ機能を **Google Cloud NetApp Volumes の ONTAP モード**で呼び出す経路と、その経路に固有の制約は [Google Cloud NetApp Volumes の ONTAP モードでの WORM / ランサム対策機能の呼び出し](ontap-native/gcnv-ontap-mode-security-features.md) にある。本書は FSx for ONTAP 側の管理面を扱う。
>
> For reaching the same ONTAP-native features on **Google Cloud NetApp Volumes ONTAP-mode**, and the constraints specific to that path, see [Reaching WORM and ransomware controls on Google Cloud NetApp Volumes ONTAP-mode](ontap-native/gcnv-ontap-mode-security-features.md). This document covers the FSx for ONTAP management planes.

---

## 5 つの管理面 / The Five Management Planes

FSx for ONTAP は、AWS マネジメントコンソール / AWS CLI / AWS API・SDK に加えて、NetApp 製の管理ツールからも操作できる（[AWS 公式: Managing FSx for ONTAP resources using NetApp applications](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/managing-resources-ontap-apps.html)、2026-10-14 全文確認）。サイバーレジリエンシー operation に関係する管理面は次の 5 つ。

In addition to the AWS Management Console, AWS CLI, and AWS API/SDKs, FSx for ONTAP resources can be managed from NetApp tooling ([AWS: Managing FSx for ONTAP resources using NetApp applications](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/managing-resources-ontap-apps.html), read in full 2026-10-14). Five planes are relevant to cyber resilience operations.

| 管理面 / Plane | 何か / What it is | 到達方法 / How to reach it |
|---|---|---|
| **ONTAP CLI** | fsxadmin / vsadmin で SSH 接続する ONTAP のコマンドライン。クラスタ管理者相当（FSx for ONTAP ではサブセット） | 同一 VPC の EC2 から管理エンドポイントへ SSH |
| **ONTAP REST API** | ONTAP の REST インターフェース。CLI と同じ操作をプログラムから | 管理エンドポイントへ HTTPS。TLS 検証無効化か AWS CA バンドルの信頼が必要 |
| **ONTAP System Manager** | ONTAP 内蔵のブラウザ管理 UI。ボリューム単位の Security タブで ARP を操作 | NetApp Console 経由（下記）。FSx for ONTAP 単体ではブラウザ直アクセスの経路に制約がある（検証中） |
| **NetApp Console**（旧 BlueXP） | オンプレ/クラウドを横断する統合コントロールプレーン。System Manager を同じ UI から利用できる | Console agent または AWS Lambda link で FSx for ONTAP ファイルシステムを紐づけ |
| **NetApp Workload Factory** | FSx for ONTAP 向けの GUI。ストレージ構成とデータ保護操作を画面から | link の関連付けが前提 |

> **第 2 世代ファイルシステムの制約 / Second-generation constraint**: NetApp Console と NetApp System Manager は、HA ペアが 2 つ以上の第 2 世代ファイルシステムではサポートされない [E-023]（[AWS 公式](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/managing-resources-ontap-apps.html)、2026-10-14 全文確認）。該当構成では CLI / REST API が経路になる。
>
> NetApp Console and NetApp System Manager are not supported for second-generation file systems with more than one HA pair [E-023]. On such configurations, the CLI/REST API are the available planes.

---

## サイバーレジリエンシー operation × 管理面 / Operation × Management Plane

各セルは「その経路でその操作が行えるか」を示す。◯ = 公式ドキュメントで手順を確認、— = 当該経路の対象外または経路として想定されない、? = 未確認（実機検証で確定予定、下記「今日時点の UI 検証」）。経路の存在であって優劣ではない。

Each cell shows whether the operation is reachable on that plane. ◯ = procedure confirmed in vendor documentation; — = out of scope for that plane; ? = unverified, to be settled by live verification (see "Today's UI, Verified"). This is reachability, not ranking.

> **2026-11 の更新 / Update of 2026-11**: Snapshot、FlexClone、SnapMirror 複製は、Amazon FSx コンソール、FSx API、AWS CloudFormation からも管理できるようになった（[A1](ja/aws-resilience-updates-and-fit.md)）。下の表にはこの経路の列がない。CloudFormation の利用例は [native-replication.yaml](../templates/native-replication.yaml) と[手順書](runbooks/native-replication-drill.md)。
> Snapshots, FlexClone and SnapMirror replication can now also be managed from the Amazon FSx console, the FSx API and AWS CloudFormation ([A1](en/aws-resilience-updates-and-fit.md)). The table below has no column for this path. For CloudFormation, see [native-replication.yaml](../templates/native-replication.yaml) and the [runbook](runbooks/native-replication-drill.md).

| Operation | CLI | REST API | System Manager | NetApp Console | Workload Factory |
|---|---|---|---|---|---|
| **ARP 有効化・無効化** / Enable/disable ARP | ◯ | ◯ | ? | ? | ◯ [V1] |
| **ARP 検知パラメータ設定** / Configure ARP detection params | ◯ | ◯ | ? | ? | ◯ [V2] |
| **ARP 検知結果の確認** / Review ARP detection | ◯ | ◯ | ◯ [1] | ? | ◯* [V3] |
| **誤検知/実攻撃の判定** / Classify false positive / attack | ◯ | ◯ | ◯ [1] | ? | ◯* [V3] |
| **entropy spike / suspect の詳細** / Entropy & suspect details | ◯ | ◯ | ◯ [1] | ? | ◯* [V3] |
| **ARP baseline/surge 統計の表示** / ARP baseline & surge stats | ◯ | ◯ | — [2] | — [2] | ? |
| **FPolicy 設定** / Configure FPolicy | ◯ | ◯ | ? | ? | ? |
| **Snapshot 作成・復元** / Snapshot create/restore | ◯ | ◯ | ? | ? | ◯ [V4] |
| **SnapMirror 複製** / SnapMirror replication | ◯ | ◯ | ? | ? | ◯ [V4] |
| **FlexClone 作成** / FlexClone | ◯ | ◯ | ? | ? | ? |
| **SnapLock / Tamperproof Snapshot（immutable files/snapshots）** [3] | ◯ | ◯ | ? | ? | ◯ [V4] |
| **MAV（多管理者承認）** / Multi-Admin Verification | ? [5] | ✕ [5] | ? | ? | ? |
| **AWS Backup 連携** / AWS Backup | — | — | — | — | — [4] |

脚注 / Footnotes:

- **[1]** ARP/AI の検知結果の確認と判定（false positive / potential ransomware attack の指定）は、System Manager の **Storage > Volumes > 対象ボリューム > Security タブ** で行う手順が公式に記載されている（[NetApp: Respond to abnormal activity detected by ONTAP ARP/AI](https://docs.netapp.com/us-en/ontap/anti-ransomware/respond-arpai.html)、2026-10-14 全文確認）。NAS ボリュームは suspected file types を、NAS/SAN 双方は entropy spike を同タブで確認できる。CLI の等価は `security anti-ransomware volume attack clear-suspect ... -false-positive {true|false}`。実機検証（2026-10-18、ap-northeast-1、第 1 世代・単一 HA ペア、ONTAP 9.18.1P6）では、対象ボリューム（FlexVol、NTFS セキュリティスタイル）の詳細画面に Security タブは一度も表示されず、タブは 概要 / Snapshot / クローン階層 / レプリケーション / ファイルシステム / クォータ 使用状況 の 6 つのみだった。ARP/AI 無効時・有効化直後・ARP/AI が実際に攻撃を検知した後（Attack Probability: Moderate）の 3 状態すべてで同じ結果を確認した。原因（ONTAP バージョン、ライセンス、System Manager 実装上の制約のいずれか）は特定していない。1 検証環境・1 回の観測であり、他環境への一般化はしない。詳細は下記「今日時点の UI 検証」の 2026-10-18 項。<br>A 2026-10-18 live verification (ap-northeast-1, first-generation single HA pair, ONTAP 9.18.1P6) found the Security tab was never shown on the target volume's (FlexVol, NTFS security style) detail screen; only 6 tabs appeared (Overview / Snapshot / Clone hierarchy / Replication / File System / Quota Usage), consistently across three states: ARP/AI disabled, immediately after enabling ARP/AI, and after ARP/AI actually detected an attack (Attack Probability: Moderate). The root cause (ONTAP version, license, or a System Manager implementation constraint) was not identified. This is one observation in one verification environment; it does not generalize to other environments. See the 2026-10-18 entry under "Today's UI, Verified" below for details.
- **[2]** ONTAP 9.18.1 で、System Manager は ARP/AI の workload characteristics（baseline / surge 統計）の**表示を取りやめた**（[NetApp: ARP feature availability by release](https://docs.netapp.com/us-en/ontap/anti-ransomware/release-history-arp.html)、2026-10-14 全文確認）。ARP/AI の検知・動作そのものは不変で、surge 統計は CLI / REST API から引き続き参照できる。質問背景の 9.18.1 系で「ARP 関連の表示が出ない」場合、この表示削除が一因になりうる。Security タブ（検知対応）そのものの削除ではない点に注意。
- **[3]** SnapLock / Tamperproof Snapshot は保持期間が不可逆（期間満了まで管理者でも削除不能）。経路の存在にかかわらず、有効化は明示的な保持判断を要する。詳細と注意は [SnapLock 設定](ontap-native/snaplock-configuration.md) と [Tamperproof Snapshot](ontap-native/tamperproof-snapshot.md)。
- **[4]** AWS Backup は AWS マネジメントコンソール / CLI / API の操作で、ここに挙げた 5 経路の対象外。Malware Protection for AWS Backup は FSx for ONTAP の recovery point を対象外（[E-008]）、AWS マネージドキーのファイルシステムは論理エアギャップボールトへコピーされない（[E-009]）。詳細は [AWS Backup 論理エアギャップボールト](data-protection/aws-backup-logically-air-gapped-vault.md)。
- **[5]** MAV は、FSx for ONTAP 9.18.1P6（Single-AZ、東京リージョン）で `fsxadmin` から有効化と承認グループの作成を試し、REST で HTTP 403 を得た（1 環境、1 回の観測）[E-025]。**REST の列だけを観測した。** ONTAP CLI（SSH）での実行は試していない。ただし `fsxadmin` のロール定義に MAV のエントリはなく、実行可能な CLI コマンドの一覧にも載らないため、CLI でも同じ拒否になる可能性が高い（推測で、観測ではない）。拒否は経路の違いではなく、`fsxadmin` のロールの権限によるものと見ている。System Manager、NetApp Console、NetApp Workload Factory は確認していない。他のロール、他の版は未確認。結果と読み方は [ONTAP コマンドと REST API のスナップショット](ontap-native/ontap-command-api-snapshot.md)。
- **[V1]–[V4]**: 実機検証（2026-10-14、ap-northeast-1、第 1 世代・単一 HA ペアの検証用ファイルシステム、Lambda link 経由）で確認。[V1] ボリューム > Actions > Data protection actions > Manage ARP/AI の有効化トグルを確認。[V2] 同画面の Detection Defaults で高エントロピー・作成/リネーム/削除レート・拡張子・新規拡張子しきい値（既定 20）の各パラメータを GUI から設定できることを確認。[V3] 検知結果の確認・判定への経路（Volumes の「Analyze attacks」）の存在を確認。2026-10-18 の追加検証で、ARP/AI 有効化後のボリュームに高エントロピーデータ（複数の未知拡張子、ransomware-behavior simulation、約 100MB 書き換え）で実際に検知が成立し（ONTAP CLI `security anti-ransomware volume show` → Attack Probability: Moderate、EMS `callhome.arw.activity.seen` ALERT の両方で確認）、Analyze attacks 画面には対象ボリューム名・Storage VM 名・Attack probability・検知時刻と、行ごとに **Real attack** / **False alarm** の 2 ボタンが表示されることを確認した。画面上の説明文（attack events report をダウンロードし、ファイル/フォルダの被害有無を確認してから実攻撃か誤検知かを判定し、表の該当行で指定する。Real attack を指定すると復旧手順が開始される）も確認した。これは ONTAP CLI `security anti-ransomware volume attack clear-suspect -false-positive {true|false}` の GUI 相当。`◯*` は、判定画面への到達と検知成立の両方が本ラウンドで確認済みであることを示す（画面項目の確認であり、実際のボタン押下による判定確定は本検証の範囲に含まない）。[V4] Data protection actions に Manage snapshots / Manage immutable files（SnapLock/Tamperproof 系）があることを確認。詳細は下記「今日時点の UI 検証」。[1] も参照（System Manager 側の Security タブ表示結果）。<br>Verified live (2026-10-14, ap-northeast-1, first-generation single HA pair test file system, via Lambda link). [V1] Confirmed the ARP/AI enable toggle under Volume > Actions > Data protection actions > Manage ARP/AI. [V2] Confirmed the same screen's Detection Defaults lets high entropy, file create/rename/delete rate, extensions, and the new-extension threshold (default 20) be configured through the GUI. [V3] Confirmed the existence of a path to review and classify a detection (the Volumes "Analyze attacks" link). A follow-up live verification on 2026-10-18 produced an actual detection on a volume after enabling ARP/AI, by rewriting high-entropy data (multiple unfamiliar extensions, ransomware-behavior simulation, roughly 100MB), confirmed on both ONTAP CLI (`security anti-ransomware volume show` → Attack Probability: Moderate) and EMS (`callhome.arw.activity.seen` ALERT). The Analyze attacks screen was confirmed to list the target volume name, Storage VM name, attack probability, and detection time, with two buttons per row, **Real attack** and **False alarm**. The on-screen description was also confirmed (download the attack events report, check whether files or folders were compromised, judge whether an attack occurred, and mark true/false in the table; marking "Real attack" starts the recovery procedure) — the GUI equivalent of ONTAP CLI `security anti-ransomware volume attack clear-suspect -false-positive {true|false}`. `◯*` indicates that both reaching the classification screen and a successful detection were confirmed this round; pressing either button to finalize a classification was outside this verification's scope. [V4] Confirmed Data protection actions also includes Manage snapshots / Manage immutable files (SnapLock/Tamperproof). See "Today's UI, Verified" below for details; see also [1] for the System Manager Security tab result.

---

## 経路ごとのトレードオフ / Trade-offs per Plane

各経路の制約を対称に挙げる。推奨経路にも制約があり、それも書く。

Trade-offs are stated symmetrically; the constraints of every path, including the convenient ones, are listed.

### ONTAP CLI

- **向くもの**: スクリプト化、監査証跡（`kern_audit` にコマンドが残る）、第 2 世代の複数 HA ペア構成（GUI 経路が使えない場合の経路）、SAN ボリュームの entropy 統計など CLI でしか出ない情報。
- **トレードオフ**: 同一 VPC の EC2 からの SSH が前提。fsxadmin は FSx for ONTAP のマネージド制約でコマンドのサブセットのみ実行可（[fsxadmin の制約](ontap-native/fsxadmin-limitations.md)）。GUI を求める運用者には学習コストがある。

### ONTAP REST API

- **向くもの**: 自動化・イベント駆動（検知を受けて clear-suspect をラップする等）。既存の [FPolicy → EventBridge → Step Functions](architecture/overview.md) の設計と整合。
- **トレードオフ**: TLS 検証の無効化か AWS CA バンドルの信頼が必要。PATCH の結果が要求どおりに反映されない無言の挙動があるため、書き込み後は read-back が要る（[E-004]）。state 値の読み取りにも版差がある。

### ONTAP System Manager

- **向くもの**: ONTAP 標準の GUI で ARP 検知結果を確認・判定したい運用。Security タブに suspect/entropy の詳細が出る [1]。ONTAP 管理者が既に慣れた UI。
- **トレードオフ**: 第 2 世代の複数 HA ペアでは非対応。FSx for ONTAP 環境では NetApp Console 経由での利用が案内されており、ブラウザ直アクセスの経路・前提は構成に依存する（実機検証で確定）。9.18.1 で baseline/surge 統計の表示が削除された [2]。

### NetApp Console（旧 BlueXP）

- **向くもの**: オンプレと AWS を横断して複数 ONTAP を 1 つのコントロールプレーンから管理したい場合。System Manager を同じ UI から使える。
- **トレードオフ**: FSx for ONTAP ファイルシステムへの link（Console agent または Lambda link）の構築・維持が前提。第 2 世代の複数 HA ペアでは非対応。Console 側の操作が AWS コンソール/CLI に反映されるまで数分の同期ラグがある。link と agent の運用・課金が発生する。

### NetApp Workload Factory

- **向くもの**: FSx for ONTAP のストレージ構成・データ保護を GUI から行いたい場合。
- **トレードオフ**: link の関連付けが前提。利用可能な operation の範囲と今日時点の画面項目は実機検証で確定する（下記）。

---

## 選び方 / How to Choose

次の順で絞ると、経路は自ずと決まる。どれが上位という話ではなく、前提と要件の交差で決まる。

Narrow in this order; the path falls out of prerequisites and requirements, not from ranking.

1. **ファイルシステムの世代と HA ペア数**。第 2 世代で HA ペアが 2 つ以上なら、NetApp Console / System Manager は非対応。CLI / REST API が経路。
2. **自動化したいか、人が画面で判断したいか**。イベント駆動で検知対応を自動化するなら REST API。人が検知結果を見て誤検知/実攻撃を判断するなら System Manager の Security タブ、または NetApp Console / Workload Factory の GUI。
3. **既に慣れた UI があるか**。ONTAP 管理者なら System Manager。複数環境を横断管理しているなら NetApp Console。
4. **link と課金を許容できるか**。NetApp Console / Workload Factory は link の構築・維持と課金が前提。許容できなければ CLI / REST API / System Manager（Console 経由の制約内）。
5. **監査証跡が要るか**。CLI は `kern_audit` にコマンドが残る。GUI 操作の証跡の出方は経路ごとに異なる（実機検証で記録）。

---

## ARP 検知結果の判定を例に / Worked Example: Classifying an ARP Detection

「ONTAP コマンドを叩かずに ARP 検知結果を確認し、誤検知か実攻撃かを指定したい」という要件は、複数の経路で満たせる。経路ごとの手順の所在を示す。

The requirement "review an ARP detection and mark it false positive or attack without using ONTAP commands" can be met on more than one path. The procedure's location per path:

- **System Manager**: Storage > Volumes > 対象ボリューム > Security タブ。NAS は Suspected file types を選んで **Mark as false positive** または **Potential ransomware attack**、続いて **Update and Clear Suspected File Types**。entropy spike（NAS/SAN）は **Mark as ...** → **Save and dismiss**（[respond-arpai](https://docs.netapp.com/us-en/ontap/anti-ransomware/respond-arpai.html)、2026-10-14 全文確認）。
- **NetApp Console / Workload Factory**: Workload Factory では Storage > FSx for ONTAP > 対象ファイルシステム > Volumes > **Analyze attacks** リンクが経路。実機検証（2026-10-18）で、画面は対象ボリューム名・Storage VM 名・Attack probability・検知時刻を一覧表示し、行ごとに **Real attack** / **False alarm** の 2 ボタンを持つことを確認した。画面上の説明文は「attack events report をダウンロードし、ファイル/フォルダが侵害されたか確認してから攻撃の有無を判定し、表で true/false を指定する。Real attack を指定すると復旧手順が開始される」。NetApp Console 側は本ラウンド未検証のまま。<br>In Workload Factory, the path is Storage > FSx for ONTAP > target file system > Volumes > **Analyze attacks**. Live verification (2026-10-18) confirmed the screen lists the target volume name, Storage VM name, attack probability, and detection time, with two buttons per row: **Real attack** and **False alarm**. The on-screen description reads: download the attack events report, check whether files or folders were compromised, judge whether an attack occurred, and mark true/false in the table; marking "Real attack" starts the recovery procedure. NetApp Console was not checked this round.
- **CLI（参考）**: `security anti-ransomware volume attack clear-suspect -vserver <svm> -volume <vol> -false-positive {true|false}`。コマンドを使う経路だが、他経路の等価操作の対応確認用に併記。

> **運用上の補足 / Operational note**: 誤検知/実攻撃を指定すると、ARP/AI がその判定を threat assessment profile に記録し、以降の監視に反映する（[respond-arpai](https://docs.netapp.com/us-en/ontap/anti-ransomware/respond-arpai.html)）。表示上のフラグにとどまらず検知動作が変わるため、業務上正当な処理であることを確認したうえで指定する。トリアージの流れは [ARP アラートトリアージ runbook](runbooks/arp-alert-triage.md)。

---

## 今日時点の UI 検証 / Today's UI, Verified

NetApp Workload Factory の今日時点 UI を、検証用ファイルシステムに Lambda link を関連付けて確認した。NetApp Console（Console agent）と System Manager は、agent 用の EC2 を立てない方針としたため今回は未検証（上表では `?` のまま）。

Verified the current NetApp Workload Factory UI against a verification file system with a Lambda link associated. NetApp Console (Console agent) and System Manager were not checked this round, to avoid standing up an EC2 agent (left as `?` above).

| 項目 / Item | 記録 / Record |
|---|---|
| 検証日 / Date | 2026-10-14 |
| リージョン / Region | ap-northeast-1（東京 / Tokyo） |
| 世代・HA ペア数 / Generation & HA pairs | 第 1 世代・単一 HA ペア（Workload Factory 画面表記: First-generation (single HA pair)） |
| link 方式 / Link method | Lambda link（EC2 常駐なし）。CloudFormation で IAM ロール 1 + Lambda 関数 1（コンテナイメージ型）+ Lambda Permission 4 + カスタムリソース 2 を作成 |
| 検証対象 / Scope | NetApp Workload Factory のみ（Console / System Manager は未検証） |

### Workload Factory で確認した ARP/AI 管理経路 / Verified ARP/AI path in Workload Factory

- **ナビゲーション**: Storage > FSx for ONTAP > 対象ファイルシステム > **Volumes** タブ。各ボリュームの行に「ARP/AI status」列と「Protection」列があり、ファイルシステム単位の ARP/AI サマリ（Protected volumes 数、新規の疑わしい攻撃の有無、「Analyze attacks」リンク）が出る。

  ![Workload Factory の Volumes タブ。ファイルシステム単位の ARP/AI サマリ（Protected volumes 数）とボリューム一覧が表示されている](images/management-planes/workload-factory-volumes-overview.png)

- **ARP/AI の有効化**: ボリューム行の「…」から **Actions** メニューを開き、**Data protection actions > Manage ARP/AI** を選ぶ。メニューは Basic actions / Data protection actions / Advanced actions / Alerts actions に分かれている。

  ![ボリューム行の Actions メニュー。Basic actions / Data protection actions / Advanced actions / Alerts actions に分岐している](images/management-planes/workload-factory-volume-actions-menu.png)

  Manage ARP/AI 画面には有効化トグル、既定スナップショットポリシー（4 時間ごと最大 6 個、各 2〜5 日ロック）の説明、immutable snapshot の保持に関する同意チェックがある。FlexVol は学習モードから即アクティブ、FlexGroup は 7 日後、という挙動が画面に明記されている。

  ![Workload Factory の Manage ARP/AI 画面。有効化トグルと immutable snapshot の保持に関する同意チェックボックス](images/management-planes/workload-factory-manage-arp-ai.png)

  有効化を Apply すると、Volumes タブの ARP/AI サマリの Protected volumes 数が反映される（検証では 0/26 → 1/26 に変化）。

  ![有効化後の Workload Factory Volumes タブ。Protected volumes が 1/26 に変化している](images/management-planes/workload-factory-volumes-protected-1of26.png)

- **検知パラメータの設定**: 同画面の **Detection Defaults** で、高エントロピー（ボリューム単位）・ファイル作成/リネーム/削除レート・よく使う拡張子の除外・新規拡張子しきい値（既定 20 ファイル）を GUI から設定できる。これは ONTAP CLI の `security anti-ransomware volume attack-detection-parameters` に相当する。

  ![Workload Factory の Manage ARP/AI 画面、Detection Defaults。高エントロピー・ファイル作成/リネーム/削除レート・拡張子しきい値の各チェックボックス](images/management-planes/workload-factory-arp-detection-defaults.png)

- **検知結果の確認・判定**: Volumes の「Analyze attacks」が経路。検証環境に検知イベントがなかったため（「No new suspected attacks」）、誤検知/実攻撃の判定操作そのものは未実行。判定操作の公式手順は System Manager 側で確認済み（上表脚注 [1]）。2026-10-18 の追加検証で実際の検知と判定画面の項目を確認した（下記「今日時点の UI 検証」の追加項を参照）。
- **同じ Data protection actions に** Manage snapshots / Manage immutable files（SnapLock/Tamperproof 系）があり、Snapshot と WORM 系も同じ GUI 経路で管理できる。

### link の実機知見（運用上の注意）/ Link setup, learned in practice

- Workload Factory のボリューム単位の操作（ARP/AI 管理を含む）には **link が前提**。link 未関連付けのファイルシステムは、ARP/AI status が `n/a`、ボリューム一覧の各値が取得できず「Partial data is displayed … lack links」と表示される。
- link は 2 段構えで、**(1) link の作成（CloudFormation）** と **(2) ファイルシステムへの関連付け + 認証（authenticate）** が別ステップ。(1) だけでは overview に「Associate link」警告が残り、ARP データは取れない。
- 認証モードは「Workload Factory」（パスワードを直接入力）と「AWS Secrets Manager」（シークレット ARN を指定）の 2 つ。**Secrets Manager モードを使う場合、link の Lambda 実行ロールに対象シークレットの `secretsmanager:GetSecretValue` 権限が必要**。link 作成時に Secrets Manager を無効のままにすると、ロールにこの権限が付かず、authenticate が「not authorized to access secret」で失敗する。
- 認証が通らない原因は 2 種類に切り分けられる。**「not authorized to access secret」= link ロールの IAM 権限不足**（上記）。**「Invalid ONTAP credentials」= シークレットの値が ONTAP の現在のパスワードと不一致**（ロックではない。到達性・TLS・ONTAP の認証処理はいずれも成立しており、資格情報だけが違う状態）。後者はシークレットが古い/別ファイルシステム用のときに起きる。
- 古いパスワードのまま link が認証を繰り返すと ONTAP の管理ユーザーがロックされうる。切り分け中は link の Lambda を予約並列数 0 に絞って再試行を止めると安全（確認後に戻す）。

> **Secrets 運用に関する補足 / Secrets note**: FSx for ONTAP の管理ユーザー認証情報は、ファイルシステムごとに別のシークレットで管理し、どのファイルシステム用かをシークレットのタグ（`FileSystemId` / `FileSystemName`）と説明に明記しておくと、同名ユーザー（fsxadmin）での取り違えによる認証失敗を避けられる。パスワードをリセットしたら、そのシークレットを単一の真実の源として更新し、更新日と検証状態を説明に残す。

### 2026-10-18 追加検証: ARP/AI 検知の成立と System Manager の表示 / Additional Verification, 2026-10-18: a Live Detection and the System Manager Display

2026-10-14 の検証対象ファイルシステムに対して、ARP/AI の実検知と System Manager の Security タブ表示を追加で確認した。

An additional round of verification against the same file system from 2026-10-14 confirmed a live ARP/AI detection and the System Manager Security tab's display.

| 項目 / Item | 記録 / Record |
|---|---|
| 検証日 / Date | 2026-10-18 |
| リージョン / Region | ap-northeast-1（東京 / Tokyo） |
| 世代・HA ペア数 / Generation & HA pairs | 第 1 世代・単一 HA ペア |
| ONTAP バージョン / ONTAP version | 9.18.1P6 |
| link 方式 / Link method | Lambda link（2026-10-14 と同一） |
| 検証対象 / Scope | ONTAP CLI、EMS、System Manager（ボリューム詳細画面のタブ一覧）、NetApp Workload Factory（Analyze attacks 画面） |

**System Manager の Security タブ表示（NTFS セキュリティスタイルの FlexVol）**: ARP/AI 無効時・有効化直後・ARP/AI が実際に攻撃を検知した後（Attack Probability: Moderate）の 3 状態すべてで、対象ボリュームの詳細画面に Security タブは表示されず、タブは 概要 / Snapshot / クローン階層 / レプリケーション / ファイルシステム / クォータ 使用状況 の 6 つのみだった。原因（ONTAP バージョン、ライセンス、System Manager 実装上の制約のいずれか）は特定していない。1 検証環境・1 回の観測であり、他環境への一般化はしない。

**System Manager Security tab display (NTFS-security-style FlexVol)**: Across all three states — ARP/AI disabled, immediately after enabling ARP/AI, and after ARP/AI actually detected an attack (Attack Probability: Moderate) — the target volume's detail screen never showed a Security tab; only 6 tabs appeared (Overview / Snapshot / Clone hierarchy / Replication / File System / Quota Usage). The root cause (ONTAP version, license, or a System Manager implementation constraint) was not identified. This is one observation in one verification environment; it does not generalize to other environments.

![System Manager のボリューム詳細画面。タブ一覧に Security タブが無い](images/management-planes/system-manager-volume-tabs-no-security.png)

**ARP/AI の実検知**: ARP/AI を有効化したボリュームに高エントロピーデータ（複数の未知拡張子、ransomware-behavior simulation）を書き込み、約 100MB 規模の書き換えで検知が成立した。ONTAP CLI（`security anti-ransomware volume show` → Attack Probability: Moderate、Attack Detected By: file_analysis）と EMS（`callhome.arw.activity.seen` ALERT、"POSSIBLE RANSOMWARE ACTIVITY DETECTED"）の両方で確認した。数十 KB × 約 100 ファイル規模の変更では検知せず、約 100MB 規模の変更で初めて検知した。しきい値の正確な値、データ量・拡張子種別数のどちらが決定的かは未確認。

**Live ARP/AI detection**: Writing high-entropy data (multiple unfamiliar extensions, ransomware-behavior simulation) to a volume with ARP/AI enabled triggered detection once the rewrite reached roughly 100MB. Confirmed on both ONTAP CLI (`security anti-ransomware volume show` → Attack Probability: Moderate, Attack Detected By: file_analysis) and EMS (`callhome.arw.activity.seen` ALERT, "POSSIBLE RANSOMWARE ACTIVITY DETECTED"). A smaller change (tens of KB across roughly 100 files) did not trigger detection. The exact threshold value, and whether data volume or extension-type count is the deciding factor, remain unverified.

**Workload Factory の Analyze attacks 画面**: 検知後、Volumes タブに「1 volume with suspected attack」と表示され、Analyze attacks 画面（Storage > FSx for ONTAP > 対象ファイルシステム > Volumes > Analyze attacks リンク）には対象ボリューム名・Storage VM 名・Attack probability・検知時刻が一覧表示され、行ごとに **Real attack** / **False alarm** の 2 ボタンがあった。画面上の説明文は、attack events report をダウンロードしてファイル/フォルダの被害有無を確認し、攻撃の有無を判定して表で true/false を指定する、Real attack を指定すると復旧手順が開始される、という内容。これは ONTAP CLI `security anti-ransomware volume attack clear-suspect -false-positive {true|false}` の GUI 相当。

**Workload Factory's Analyze attacks screen**: After detection, the Volumes tab showed "1 volume with suspected attack". The Analyze attacks screen (Storage > FSx for ONTAP > target file system > Volumes > Analyze attacks link) listed the target volume name, Storage VM name, attack probability, and detection time, with two buttons per row: **Real attack** and **False alarm**. The on-screen description instructs the operator to download the attack event report, check whether files or folders were compromised, judge whether an attack occurred, and mark true/false in the table; marking "Real attack" starts the recovery procedure. This is the GUI equivalent of ONTAP CLI `security anti-ransomware volume attack clear-suspect -false-positive {true|false}`.

![Workload Factory の Analyze attacks 画面。検知したボリュームの行に Real attack / False alarm の 2 ボタンがある](images/management-planes/workload-factory-analyze-attacks.png)

---

## 免責事項 / Disclaimer

- この一覧は 2026-10-14 時点の公式ドキュメント（AWS / NetApp）に基づく。管理面の対応操作・UI は版により変わる。`?` のセルは実機検証で確定するまで未確認であり、未確認を「対応」とも「非対応」とも読まないこと。
- SnapLock / Tamperproof Snapshot の有効化は不可逆な保持判断を伴う。経路の存在は有効化の推奨ではない。
- NetApp Console / Workload Factory の利用には link の構築・維持と課金が伴う。本番適用前に自環境でコストと制約を確認すること。

<!-- allow:unverified: methodology note about this document's own ? cells, not a vendor-absence claim -->
- This map reflects AWS and NetApp documentation as of 2026-10-14. Supported operations and UI change by release. Cells marked `?` are unverified until live verification; do not read an unverified cell as either supported or unsupported.
- Enabling SnapLock / Tamperproof Snapshot involves an irreversible retention decision. The existence of a path is not a recommendation to enable it.
- NetApp Console / Workload Factory require building and maintaining a link, with associated cost. Confirm cost and constraints in your own environment before production use.
