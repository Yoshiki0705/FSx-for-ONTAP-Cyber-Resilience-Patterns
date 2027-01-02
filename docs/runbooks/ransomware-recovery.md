# Ransomware Recovery Runbook

## 概要 / Overview

FSx for ONTAP 環境でランサムウェア攻撃を受けた場合の、検知→封じ込め→復旧→事後対応の全手順。

持ち出しを疑う場合は [Data Exfiltration Response Runbook](data-exfiltration-response.md) を使う。
If exfiltration is suspected, use the [Data Exfiltration Response Runbook](data-exfiltration-response.md).

## 判断フローチャート / Decision Flowchart

```mermaid
flowchart TD
    START[Alert Received] --> ASSESS{Alert Source?}
    
    ASSESS -->|ARP| ARP_CHECK[Review ARP snapshot created]
    ASSESS -->|Scanner| SCAN_CHECK[Review scan verdict details]
    ASSESS -->|Manual report| MANUAL[Gather indicators]
    
    ARP_CHECK --> CONFIRM{Confirmed attack?}
    SCAN_CHECK --> CONFIRM
    MANUAL --> CONFIRM
    
    CONFIRM -->|Yes - Active attack| CONTAIN[CONTAIN: Close every access path<br/>NFS, SMB, S3 Access Points]
    CONFIRM -->|Suspicious - Need investigation| INVESTIGATE[INVESTIGATE: Create FlexClone,<br/>mount it read-only]
    CONFIRM -->|False positive| FP[Mark as FP, restore access]
    
    CONTAIN --> SNAPSHOT[Create tamperproof snapshot]
    SNAPSHOT --> SCOPE[Assess scope: which volumes affected?]
    SCOPE --> MGMT{Management plane compromised?<br/>AWS account or ONTAP admin}
    MGMT -->|No| RECOVERY{Recovery path?}
    MGMT -->|Yes| LOCKED{Locked snapshots or<br/>SnapLock copies intact?}
    LOCKED -->|Yes| RESTORE_LOCKED[FlexClone from a pre-attack locked snapshot<br/>or copy back from SnapLock if production copies were committed there]
    LOCKED -->|No, or whole AWS account compromised| VAULT{Logically air-gapped<br/>vault configured?}
    VAULT -->|Yes| RESTORE_LAG
    VAULT -->|No| ESCALATE[Escalate: no intact recovery point<br/>within this runbook]
    
    RECOVERY -->|ARP Snapshot available| RESTORE_ARP[SnapRestore from ARP snapshot<br/>if no later locked snapshot exists]
    RECOVERY -->|Pre-attack snapshot, no later locked snapshot| RESTORE_SNAP[SnapRestore from clean snapshot]
    RECOVERY -->|Pre-attack snapshot, locking policy in use| RESTORE_LOCKED
    RECOVERY -->|DR copy available| RESTORE_DR[Failover to SnapMirror target]
    RECOVERY -->|Copy outside the management boundary, if a vault is configured| RESTORE_LAG[Restore from logically air-gapped vault]
    
    RESTORE_ARP --> VERIFY[Verify restored data integrity]
    RESTORE_SNAP --> VERIFY
    RESTORE_DR --> VERIFY
    RESTORE_LAG --> VERIFY
    RESTORE_LOCKED --> VERIFY
    
    VERIFY --> ROTATE[Rotate credentials active in the incident window,<br/>confirm the intrusion path is closed]
    ROTATE --> REOPEN[Re-enable access on each closed path]
    REOPEN --> POSTMORTEM[Post-incident review]
    
    INVESTIGATE --> CLONE[Create FlexClone, then expose it<br/>read-only to the forensic host only]
    CLONE --> FORENSIC[Forensic analysis on clone]
    FORENSIC --> CONFIRM
```

### 判断点と判断する役割 / Decision points and who decides

フローチャートの分岐ごとに、判断の材料と、判断する役割を決めておく。役割と時間枠は読者が決める値で、この表には値を書いていない。1 人が複数の役割を兼ねる場合は、判断を記録する人と確認する人を分ける。
For each branch of the flowchart, decide in advance what the decision rests on and which role makes it. The roles and time limits are values you set; this table gives no values. When one person holds several roles, separate the person who records a decision from the person who checks it.

| 判断点 / Decision point | 材料 / Evidence | 判断する役割 / Role | 決める値 / Value you set |
|---|---|---|---|
| 攻撃の確認 / Confirm the attack | ARP の状態（Phase 1 のコマンド）、暗号化の兆候の件数、スキャナーの判定 | セキュリティ運用 | 「攻撃を確認した」と読む条件 |
| 疑いの調査の継続か封じ込めか / Keep investigating or contain | FlexClone の調査の結果 | セキュリティ責任者 | 調査の時間枠。超えたら封じ込める |
| 管理面の侵害 / Management plane compromised | CloudTrail の FSx API、ONTAP の `security audit log`、`fsxadmin` の認証情報の漏えいの疑い | セキュリティ責任者とストレージ管理者 | 疑うときの条件（[持ち出し対応の runbook](data-exfiltration-response.md) Phase 3 の管理面の行） |
| 復旧の宣言（T2）/ Declare recovery | 復旧が必要という判断 | サービスの責任者 | T2 の時刻を記録する（[復旧時間と復旧点の目標のガイド](../ja/recovery-objectives-guide.md)の「RTO の時点と区間の定義」） |
| 復旧点の選択（T3）/ Choose the recovery point | Phase 4 の「復旧点の選択」 | セキュリティ責任者 | 受け入れるデータ損失。T3 の時刻と判断を記録する |
| アクセスの再開 / Re-enable access | Phase 4 の認証情報の回転と侵入経路の確認 | 業務の担当 | 再開してよい条件 |

## Phase 0: 準備の確認 / Readiness check

インシデントの最中に、前提が無いことに気づかないように、平時に次を確かめる。コマンドの SVM 名、ボリューム名、Snapshot 名は例で、自分の環境の値に置き換える。
Check the following in normal operation so that a missing prerequisite is not discovered during an incident. The SVM, volume and snapshot names in the commands are examples; replace them with your own.

| 前提 / Prerequisite | 確認 / Check | ないときの影響 / Impact if missing |
|---|---|---|
| ARP が有効 | `security anti-ransomware volume show -vserver <svm> -fields state` | ARP の検知と ARP Snapshot がない |
| 監査が有効 | [持ち出し対応の runbook](data-exfiltration-response.md) の前提の節 | 遡れる証跡がない |
| ボリュームの Snapshot locking | `volume show -vserver <svm> -volume <vol> -fields snapshot-locking-enabled` | Phase 2 の証拠用 Snapshot が、保持期間なしで作られる |
| ファイルシステムの暗号化キーの種別 | Option D の前提（AWS マネージドキーだとボールトへコピーされない [E-009]） | Option D の経路がない |
| `fsxadmin` のシークレットが対象のファイルシステムのもの | シークレットのタグ `FileSystemId` / `FileSystemName` と説明を読む | 認証が `Invalid ONTAP credentials` で失敗する。どのファイルシステムも管理ユーザーは `fsxadmin` で、名前で取り違えやすい |
| 管理エンドポイントへの経路 | 管理エンドポイントは VPC 内からだけ届く。踏み台か SSM のポートフォワードを決めておく | 当日、ONTAP の CLI と REST に届かない |
| 調査用のクライアント | Phase 3 で FlexClone を読む端末の IP を決めておく | Phase 3 で調査できない |
| 復旧アカウントと復元先 | Option D の「事前に用意するもの」 | Option D が当日に始められない |

## Phase 1: 検知 (Detection)

### ARP アラート受信時

```bash
# Check ARP alert status
ssh fsxadmin@<management-ip>
security anti-ransomware volume show -vserver svm-prod-dev -fields state,attack-detected

# List ARP-created snapshots
volume snapshot show -vserver svm-prod-dev -volume vol_prod_dev -snapshot anti_ransomware_backup*
```

### Scanner アラート受信時

- EventBridge → Step Functions で自動隔離が既に実行されている場合あり。Step Functions コンソールで Quarantine Workflow の実行状態を確認し、実行が始まっていれば、この文書の末尾の「自動隔離が実際に行うこと」を読む
- 自動隔離は NFS の export policy だけを変える。SMB と S3 Access Points は、Phase 2 の表で別に閉じる

### 評価へ渡す最小の情報 / Minimum information to hand to assessment

検知した人は、評価の担当へ次を渡す。形式は組織で決める。
The person who detected the event hands the following to the person assessing it. The format is set by your organization.

| 項目 / Item | 取り方 / How to get it |
|---|---|
| 検知の時刻（UTC）と報告の経路（ARP、スキャナー、人の報告） | アラートの時刻、報告を受けた記録 |
| SVM とボリューム | アラートの内容 |
| ARP の状態と ARP Snapshot 名 | 上の `security anti-ransomware volume show` と `volume snapshot show` の出力 |
| 自動隔離の実行の有無 | Step Functions の実行（実行 ID と状態） |

## Phase 2: 封じ込め (Containment)

### 経路ごとの封じ込め / Containment by access path

次の手順の export policy が止めるのは NFS だけである。SMB と S3 Access Points は export policy の外にあるので、別に閉じる。NFS だけを閉じて「アクセスを遮断した」と読まない。
The export policy in the steps below stops NFS only. SMB and S3 Access Points are outside the export policy and must be closed separately. Do not read an NFS-only change as "access is blocked".

| 経路 / Path | 閉じる手段 / How to close | 閉じたことの確認 / Check | 根拠 / Basis |
|---|---|---|---|
| NFS | 下の `quarantine_policy` をボリュームに割り当てる | `volume show -vserver <svm> -volume <vol> -fields policy`。クライアントの既存のキャッシュは `vserver export-policy cache flush -vserver <svm>` で捨てる | 下の手順 |
| SMB | AD でアカウントを無効化し、`vserver cifs session close -vserver <svm>` で既存のセッションを閉じる | `vserver cifs session show -vserver <svm>` で対象のセッションがないこと | CIFS サーバーが export policy でアクセスを制御するかは、advanced 権限の `-is-exportpolicy-enabled` で決まり、既定は false（documented、[vserver cifs options modify](https://docs.netapp.com/us-en/ontap-cli/vserver-cifs-options-modify.html)）。既定のままなら、NFS の export policy は SMB のアクセスを止めない [E-066]。NTFS ボリュームで name-mapping の deny が効かない点は [E-002] |
| S3 Access Points | アクセスポイントのポリシーを絞り、該当する IAM 主体に Deny を付けるか SCP で止める | ポリシーの変更後に、対象の主体のアクセスが拒否されること | [持ち出し対応の runbook](data-exfiltration-response.md) の Phase 4 |
| 管理面 | `fsxadmin` のパスワードの変更、IAM ロールのセッションの失効 | [持ち出し対応の runbook](data-exfiltration-response.md) の Phase 4 の管理面 | 同左 |

SMB のセッションを閉じる操作と AD のアカウントの無効化は、AD を管理する組織の窓口に依頼する場合がある。窓口と依頼の経路を平時に決めておく。
Closing SMB sessions and disabling AD accounts may need a request to the organization that manages AD. Decide the contact and the request path in normal operation.

### Immediate: Export Policy 制限（NFS のアクセスブロック）

最初に、隔離の前の状態を記録する。隔離をやり直しても、復旧のときに戻す先が分からなくなることを避けるためである。
First record the state before containment, so that the state to return to is known at recovery time.

```bash
# Record the current export policy name and its rules before you change anything
volume show -vserver svm-prod-dev -volume vol_prod_dev -fields policy
vserver export-policy rule show -vserver svm-prod-dev -policyname <current-policy>
```

出力は、取り扱い記録（Phase 3）に保存する。
Save the output in the handling record (Phase 3).

```bash
# Create the export policy first; a rule cannot be added to a policy that does not exist
vserver export-policy create -vserver svm-prod-dev -policyname quarantine_policy

# Create a restrictive export policy (deny all clients)
vserver export-policy rule create -vserver svm-prod-dev \
  -policyname quarantine_policy \
  -ruleindex 1 \
  -protocol any \
  -clientmatch 0.0.0.0/0 \
  -rorule never \
  -rwrule never \
  -superuser none

# Apply quarantine policy to affected volume
volume modify -vserver svm-prod-dev -volume vol_prod_dev -policy quarantine_policy
```

この手順は、ボリューム 1 つに `quarantine_policy` を割り当てる。自動隔離のワークフロー（この文書の末尾の「自動隔離ワークフローの承認操作」）も、ボリューム 1 つを拒否専用の export policy（`fsxn-quarantine-deny-all`）に付け替える点は同じで、元の policy の名前を実行の状態に記録し、承認すると、その名前へ戻す。2 つの方式の違いは、その節にある。
This step assigns `quarantine_policy` to one volume. The automatic quarantine workflow (the "Quarantine Approval Procedure" at the end of this document) also moves one volume to a deny-all export policy (`fsxn-quarantine-deny-all`), records the name of the volume's original policy in the execution state, and moves the volume back to that name when you approve. The differences are in that section.

### Tamperproof Snapshot 作成

ロックは、期限まで元に戻せない。期限を過ぎるまで、その Snapshot は消せず、ロックされた Snapshot が残る間は、ONTAP を以前の版へ戻せない [E-057]。期限は、調査と法務の保存の要件、ONTAP の版の更新計画から、セキュリティ責任者が決める。
A lock cannot be undone before its expiry. The snapshot cannot be deleted until then, and while a locked snapshot remains, ONTAP cannot be reverted to an earlier version [E-057]. The security owner sets the expiry from the investigation and legal retention requirements and from the ONTAP upgrade plan.

```bash
# Create a tamperproof snapshot of current state (evidence preservation)
volume snapshot create -vserver svm-prod-dev -volume vol_prod_dev \
  -snapshot "evidence-$(date +%Y%m%d-%H%M%S)" \
  -snapmirror-label evidence \
  -snaplock-expiry-time "<MM/DD/YYYY HH:MM:SS>"
# Takes effect only when snapshot-locking-enabled is true on the volume;
# otherwise the snapshot is created without retention.
```

作成の直後に、ロックされたことを確かめる。値が空なら、ロックされていない。
Right after creation, check the lock. An empty value means the snapshot is not locked.

```bash
volume snapshot show -vserver svm-prod-dev -volume vol_prod_dev \
  -snapshot <evidence-snapshot-name> -fields snaplock-expiry-time
```

このリポジトリの証拠保全の所要時間の測定（[証跡と証拠保全のガイド](../ja/forensics-evidence-guide.md#データ側の証拠保全の手順)）は、ロックなしの Snapshot で行った。ロック付きの Snapshot の所要時間は測っていないので、この手順の所要時間として引用しない。
The evidence-preservation durations measured in this repository ([forensics evidence guide](../en/forensics-evidence-guide.md#data-side-evidence-preservation-procedure)) were taken with snapshots without a lock. The duration of a locked snapshot was not measured, so do not quote those figures as the duration of this step.

この手順で作る証拠用の Snapshot は、先に作ったロック付きの Snapshot より新しくなる。ボリュームで snapshot locking が有効でなければ、この Snapshot はロックされない。Phase 4 の Option A / B の注意（`volume snapshot restore` が失敗する場合）を先に読む。
This evidence snapshot is newer than the locked snapshots made before it. If snapshot locking is not enabled on the volume, this snapshot is not locked. Read the note in Option A / B of Phase 4 first (when `volume snapshot restore` fails).

## Phase 3: 調査 (Investigation)

### FlexClone による安全な調査環境

このコマンドが作るクローンは、読み書きできる。コマンドに読み取り専用の指定はない。書き込みを許す状態で調査用の端末にマウントすると、証拠の複写が変わる。次の 3 つの手順で、調査用の端末にだけ、読み取り専用で見せる。
The clone this command creates is read-write; the command has no read-only option. Mounting it with write access changes the evidence copy. The three steps below expose it read-only to the forensic host only.

```bash
# 1. Create a read-write clone of the ARP snapshot (the clone is NOT read-only yet)
volume clone create -vserver svm-prod-dev \
  -flexclone forensic_clone_$(date +%Y%m%d) \
  -parent-volume vol_prod_dev \
  -parent-snapshot anti_ransomware_backup.2026-06-25_1030 \
  -junction-path /forensics

# 2. Allow only the forensic host, read-only, and assign the policy to the clone
#    (the quarantine policy of Phase 2 denies every client, including the forensic host)
vserver export-policy create -vserver svm-prod-dev -policyname forensic_ro
vserver export-policy rule create -vserver svm-prod-dev -policyname forensic_ro \
  -ruleindex 1 -protocol nfs -clientmatch <forensic-host-ip> \
  -rorule sys -rwrule never -superuser none
volume modify -vserver svm-prod-dev -volume forensic_clone_$(date +%Y%m%d) -policy forensic_ro

# 3. On the forensic host, mount read-only (replace <svm-nfs-ip>)
mount -o ro,nosuid,nodev,noexec <svm-nfs-ip>:/forensics /mnt/forensics
```

マウントしたあとに、書き込みが拒否されることを 1 回確かめる（`touch /mnt/forensics/.write-test` が失敗すること）。調査用の端末の IP は、Phase 0 で決めた値を使う。
After mounting, check once that a write is refused (`touch /mnt/forensics/.write-test` must fail). Use the forensic host IP decided in Phase 0.

### 証拠保全 (Chain of Custody)

このランブックの手順との差分、測定した所要時間、改ざんの検出は、[証跡と証拠保全のガイドの「データ側の証拠保全の手順」](../ja/forensics-evidence-guide.md#データ側の証拠保全の手順)にある。測定の範囲は、検証用ファイルシステム 1 台で、1 GiB、10 GiB、100 GiB のデータに対する証拠保全の通し（100 GiB は 2 回、それ以外は各 4 回）である。条件と数値は[フォレンジックの測定結果の FM5](../ja/forensics-measurement-results.md#fm5証拠保全)にある。

The differences from this runbook's steps, the measured durations and tamper detection are in [Data-side evidence preservation procedure](../en/forensics-evidence-guide.md#data-side-evidence-preservation-procedure) of the forensics evidence guide. The measured scope is the evidence-preservation flow on 1 GiB, 10 GiB and 100 GiB of data on one verification file system (2 runs at 100 GiB, 4 at each of the others). Conditions and numbers are in [FM5 of the forensics measurement results](../en/forensics-measurement-results.md#fm5-evidence-preservation).

復旧の前に必要なのは、最小の保全（Snapshot、監査ログの確定と複写、FlexClone）である。全ファイルの SHA-256 の一覧は、データ全体を読むので時間がかかり、復旧のあとに回してよい（ガイドの手順 S4 以降。読み取り速度の算術は[同じガイド](../ja/forensics-evidence-guide.md#パッチの後に回せる部分の所要時間と式)にある）。下の手順 2 は、復旧の時間に影響するので、いつ実施するかを、復旧を宣言する役割が決める。
What is needed before recovery is the minimum preservation: the snapshot, finalizing and copying the audit log, and the FlexClone. The full SHA-256 list reads all the data, takes time, and can wait until after recovery (steps S4 and later in the guide; the arithmetic for the read rate is in [the same guide](../en/forensics-evidence-guide.md#duration-of-the-part-that-can-follow-patching-and-the-formula)). Step 2 below affects the recovery time, so the role that declares recovery decides when to run it.

1. FlexClone 作成時刻・元 Snapshot を記録
2. **FlexClone のデータ整合性を検証**:

   ```bash
   # Calculate SHA-256 hash of key evidence files
   find /mnt/forensics -type f -exec sha256sum {} \; > /tmp/forensic-manifest-$(date +%Y%m%d).sha256
   
   # Store manifest in the SnapLock volume (/compliance, SnapLock Enterprise: WORM;
   # the storage stack template of this repository creates vol_snaplock only with EnableSnaplockVolume=true and takes its privileged delete from SnaplockPrivilegedDelete (default DISABLED), but Legal Hold is Compliance-only)
   cp /tmp/forensic-manifest-*.sha256 /mnt/compliance/evidence/
   ```

   ファイル名に改行や `\` が含まれる場合の扱いは、ガイドの手順の注意に従う。マニフェストは、同じファイルシステムの `/compliance` に加えて、ファイルシステムの外の保存先（別アカウントなど。保存先は Phase 0 で決める）にも置く。管理面の侵害を疑うときは、同じファイルシステムだけの保存は、侵害の範囲に入りうる。
   Follow the guide's note on file names that contain newlines or `\`. Place the manifest in `/compliance` of the same file system and also in a location outside the file system (such as another account; decide it in Phase 0). When a management-plane compromise is suspected, a copy held only in the same file system may be inside the scope of the compromise.

3. アクセスログを SnapLock ボリュームにコピー（監査ログは、先に `vserver audit rotate-log` で確定させてから複写する。手順は[持ち出し対応の runbook](data-exfiltration-response.md) の Phase 2）
4. 調査担当者のアクセスを監査ログで記録
5. 調査完了後、FlexClone を保持（削除しない）
6. **取り扱い記録**（Chain of Custody）に以下を記録（改ざんの検出。形式は[証跡と証拠保全のガイドの「取り扱い記録と改ざんの検出」](../ja/forensics-evidence-guide.md#取り扱い記録と改ざんの検出)）:
   - クローンの作成日時、元の Snapshot の名前、作成者
   - SHA-256マニフェストのハッシュ値
   - 関与した調査担当者の識別子（`actor_ref`。ID 基盤で解決できるもの）と役割。個人名は記録に書かない。調査は、共有の `fsxadmin` ではなく、個人に紐づく ID で行う方針にする（`fsxadmin` の権限の範囲は [fsxadmin-limitations.md](../ontap-native/fsxadmin-limitations.md)）

## Phase 4: 復旧 (Recovery)

### 記録する時刻と判断 / What to record

復旧の所要時間と、復旧点を選んだ根拠を、後から計算できるように、次の 3 点を記録する。形式は[復旧時間と復旧点の目標のガイドの「第 3 の柱への受け渡しの形式」](../ja/recovery-objectives-guide.md#第-3-の柱への受け渡しの形式)にある（機械可読のスキーマは `docs/agent/recovery-point-record.schema.json`）。
Record the following three items so that the recovery duration and the reason for the chosen recovery point can be calculated later. The format is in the [hand-over format section of the recovery objectives guide](../en/recovery-objectives-guide.md#hand-over-format-to-the-third-pillar) (machine-readable schema: `docs/agent/recovery-point-record.schema.json`).

1. 復旧を宣言した時刻（T2）
2. 復旧点を決めた時刻（T3）と、判断の記録（選んだ復旧点、受け入れるデータ損失、侵害の疑いのある期間、判断した役割）
3. 復元の開始、データの到達、受け入れ確認の時刻（T4、T5、T6）

### 復旧点の選択 / Choosing the recovery point

選ぶ復旧点は、「最後に確認できたきれいな Snapshot」という言い方だけでは決まらない。次の順で選ぶ。
"The last known clean snapshot" does not decide the recovery point by itself. Choose in this order.

1. 侵害の疑いのある期間の始まりの時刻を推定する（[ガイドの導き方](../ja/forensics-evidence-guide.md#侵害の疑いのある期間の導き方)）。
2. その時刻より前に作られた候補だけを残す。
3. 候補の Snapshot から FlexClone を作り、中身を確かめる（Option D の手順 4 と同じ方法）。復元に成功することと、使って安全なことは、別に確かめる。
4. 確かめを通った候補のうち、最も新しいものを選ぶ。通らなければ 1 つ前の候補へ戻る。
5. 選ぶことで失うデータの範囲（選んだ Snapshot の作成時刻から現在まで）を業務の担当に示し、受け入れの判断を記録する。

ONTAP の文書（[Recover data after a ransomware attack with ONTAP ARP/AI](https://docs.netapp.com/us-en/ontap/anti-ransomware/recover-arpai.html)）は、最新の ARP Snapshot の内容の完全性に確信があるときにそれを使い、確信がないときは、それより前の Snapshot を選ぶ（`volume snapshot restore` では、最新の ARP Snapshot のロックを先に外す）と書く。ARP Snapshot に暗号化の開始後の内容が含まれうるかは、測っていない。ARP の Snapshot も、上の手順 3 の確かめを通してから使う。
The ONTAP documentation ([Recover data after a ransomware attack with ONTAP ARP/AI](https://docs.netapp.com/us-en/ontap/anti-ransomware/recover-arpai.html)) says to use the most recent ARP snapshot when you are confident of its integrity, and otherwise to choose an earlier snapshot (with `volume snapshot restore`, the lock on the most recent ARP snapshot is released first). Whether an ARP snapshot can contain content from after encryption started was not measured. Pass ARP snapshots through step 3 as well before you use them.

Option A から D のどれを選んでも、復旧のあとは、共通の手順（認証情報の回転と侵入経路の確認、アクセス復旧）に進む。

After any of Options A to D, continue to the common steps: rotate credentials and confirm the intrusion path is closed, then restore access.

### Option A: ARP Snapshot からの復旧

> **ロックを使うボリュームの場合 / If the volume uses snapshot locking**: `volume snapshot restore` は、より新しい期限内の Snapshot（Phase 2 の証拠用 Snapshot を含む）が残る間、失敗する [E-065]。Option B の末尾にある FlexClone の手順を使う。詳しくは [Tamperproof Snapshot の復元の経路](../ontap-native/tamperproof-snapshot.md#復元の経路-ロック付きの-snapshot-からの復元--restoring-from-locked-snapshots)。ロックのない Snapshot でも、より新しいロック付き Snapshot が残るなら、同じ理由で失敗する見込みである（推論。測っていない）。
> `volume snapshot restore` fails while newer unexpired snapshots exist (including the evidence snapshot of Phase 2) [E-065]. Use the FlexClone steps at the end of Option B. Details: [restore path for locked snapshots](../ontap-native/tamperproof-snapshot.md). For an unlocked snapshot it is expected to fail for the same reason when newer locked snapshots remain (inference; not measured).

> **戻すと失うもの / What a restore costs**: `volume snapshot restore` は、現在のボリュームを Snapshot の内容で置き換える。その後に書かれたデータは失われる。受け入れるデータ損失の判断は、上の「復旧点の選択」の手順 5 で記録する。SnapMirror の関係があるボリュームでは、復元の後に関係の状態を確認する。
> `volume snapshot restore` replaces the current volume with the snapshot contents; data written afterwards is lost. Record the decision to accept that loss in step 5 of "Choosing the recovery point". For a volume in a SnapMirror relationship, check the relationship state after the restore.

```bash
# Identify clean ARP snapshot
volume snapshot show -vserver svm-prod-dev -volume vol_prod_dev \
  -snapshot anti_ransomware_backup* -fields create-time

# Restore from ARP snapshot
volume snapshot restore -vserver svm-prod-dev -volume vol_prod_dev \
  -snapshot anti_ransomware_backup.2026-06-25_0900
```

### Option B: 通常 Snapshot からの復旧

> **ロックを使うボリュームの場合**: 下の `volume snapshot restore` は、より新しい期限内の Snapshot が残る間、失敗する [E-065]。この節の末尾の FlexClone の手順を基本の経路にする。
> If the volume uses snapshot locking, the `volume snapshot restore` below fails while newer unexpired snapshots exist [E-065]. Use the FlexClone steps at the end of this section as the primary path.

```bash
# List available snapshots (find last known clean)
volume snapshot show -vserver svm-prod-dev -volume vol_prod_dev -fields create-time

# Restore from clean snapshot
volume snapshot restore -vserver svm-prod-dev -volume vol_prod_dev \
  -snapshot hourly.2026-06-25_0800
```

管理面の侵害を疑うときは、ロック付きの Snapshot（`snaplock-expiry-time` が設定されたもの）だけから選ぶ。CLI の `volume snapshot restore` でロック付きの Snapshot を戻せるのは、それが最新の場合だけで、それより新しい期限内の Snapshot が 1 つでもあると失敗する（documented、[snapshot-lock-concept.html](https://docs.netapp.com/us-en/ontap/snaplock/snapshot-lock-concept.html)、[Tamperproof Snapshot](../ontap-native/tamperproof-snapshot.md)）[E-065]。Phase 2 で証拠用のロック付き Snapshot を作っているので、攻撃前のロック付き Snapshot はこの条件に当たる。そのため、攻撃前のロック付き Snapshot からは SnapRestore ではなく FlexClone で戻す。ロック付きの Snapshot から volume clone を作れることは同じページにある（documented）。後の Snapshot は消さずに残る。
When a management-plane compromise is suspected, choose only from locked snapshots (those with `snaplock-expiry-time` set). With the CLI, `volume snapshot restore` restores a locked snapshot only if it is the most recent one, and fails if any unexpired later snapshot exists (documented, [snapshot-lock-concept.html](https://docs.netapp.com/us-en/ontap/snaplock/snapshot-lock-concept.html), [Tamperproof Snapshot](../ontap-native/tamperproof-snapshot.md)) [E-065]. Phase 2 creates a locked evidence snapshot, so any pre-attack locked snapshot falls under this rule. Recover from a pre-attack locked snapshot with a FlexClone instead of SnapRestore; the same page documents that volume clones can be created from a locked snapshot (documented). Later snapshots stay in place.

```bash
# List locked snapshots and pick the last known clean one created before the attack
volume snapshot show -vserver svm-prod-dev -volume vol_prod_dev -fields create-time,snaplock-expiry-time

# Clone the chosen snapshot; later snapshots, including the evidence snapshot, are not deleted
volume clone create -vserver svm-prod-dev \
  -flexclone vol_prod_dev_restore \
  -parent-volume vol_prod_dev \
  -parent-snapshot <pre-attack-locked-snapshot> \
  -junction-path /prod_restore
```

クローンの中身を確かめた後、クライアントをクローンへ切り替えるか、クローンから元のボリュームへデータをコピーする。どちらの手順も本リポジトリでは実施しておらず、所要時間も測っていない（未確認）。ロックを使う構成では、この経路の所要時間が RTO の入力になる。[復旧時間と復旧点の目標のガイド](../ja/recovery-objectives-guide.md)の例にある Snapshot の復元の秒数（`volume snapshot restore` の値）を、この経路の値として使わない。
After checking the clone's contents, point clients at the clone or copy the data from the clone back to the original volume. Neither step has been run in this repository, and their durations were not measured (unverified). In a configuration that uses locks, the duration of this path is the input to the RTO. Do not use the `volume snapshot restore` seconds in the example of the [recovery objectives guide](../en/recovery-objectives-guide.md) as the value for this path.

### Option C: SnapMirror DR からの復旧

SnapMirror は非同期で転送する。攻撃のあとに転送が済んでいれば、宛先にも暗号化後のデータが入っている。break の前に、宛先の Snapshot から、侵害の疑いのある期間より前のものを選ぶ（`volume snapshot show -vserver <dr-svm> -volume <dr-vol>`）。宛先の Snapshot を選ぶ手順は、この文書の Phase 4 の「復旧点の選択」と同じである。宛先に攻撃前の Snapshot がなければ、この経路は使えない。
SnapMirror transfers asynchronously. If a transfer completed after the attack, the destination also holds the encrypted data. Before the break, choose a snapshot on the destination from before the suspected compromise window (`volume snapshot show -vserver <dr-svm> -volume <dr-vol>`); use the same selection steps as "Choosing the recovery point" in Phase 4. If the destination has no pre-attack snapshot, this path does not apply.

ONTAP で break したあと、Amazon FSx API が宛先ボリュームを RW と返すまでには、待ちがある。測定の値は[復旧の測定結果の M5](../ja/recovery-measurement-results.md#m5-snapmirror-の初期化更新lag)にある（上限まで待っても返らなかった回がある）。FSx API で状態を見る手順では、この待ちを RTO に含める。
After the break in ONTAP, there is a wait until the Amazon FSx API reports the destination volume as RW. The measured values are in [M5 of the recovery measurement results](../en/recovery-measurement-results.md#m5-snapmirror-initialization-update-and-lag) (one run did not return before the wait limit). A procedure that reads the state through the FSx API includes this wait in the RTO.

逆向きの再同期（下の `snapmirror resync`）は、本番側の復旧中の変更を上書きする。本番側を戻す準備ができたときに、ストレージ管理者が実行する。
The reverse resync (`snapmirror resync` below) overwrites changes made on the production side during recovery. The storage administrator runs it when the production side is ready to be restored.

```bash
# Break SnapMirror relationship (make destination writable)
snapmirror break -destination-path svm-dr:vol_prod_dr

# Verify data integrity on DR copy
# Mount and validate with business owners

# Reverse resync (when original is ready)
snapmirror resync -source-path svm-dr:vol_prod_dr -destination-path svm-prod-dev:vol_prod_dev
```

### Option D: 論理エアギャップボールトからの復旧

AWS アカウントや ONTAP 管理者が侵害され、同じ管理境界の中の Snapshot や SnapMirror の宛先も改ざん・削除された疑いがある場合の経路。手順は AWS の公開文書に基づく（documented、[ボールト文書](../data-protection/aws-backup-logically-air-gapped-vault.md)）。共有したボールトから別アカウントの既存のファイルシステムへの復元は、S3 Access Points のサーバーレスパターンのリポジトリ（FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns）のラボで 1 回確かめた（ボールト文書の「検証状況と確認日」）。この runbook の手順を通しで実施したことはない。
This path is for when the AWS account or an ONTAP administrator is compromised and snapshots or SnapMirror destinations inside the same boundary may also have been tampered with or deleted. The steps follow AWS public documentation (documented). A restore from a shared vault into another account's existing file system was checked once in the lab of the S3 Access Points serverless patterns repository (FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns) (see Verification Status in the vault guide). This runbook has not been run end to end.

#### 事前に用意するもの / Prepare in advance

Option D は、当日に復旧アカウントの復元先を作ると、その作成の時間が RTO に加わる。次を平時に決める。
When the restore target in the recovery account is created on the day, its creation time is added to the RTO. Decide the following in normal operation.

| 項目 / Item | 決めること / What to decide |
|---|---|
| 復旧アカウント | 復旧作業をするアカウント。侵害を疑う本番のアカウントでは復旧作業をしない |
| 復元先のファイルシステムと SVM | 待機で持つか、事象のあとに作るか。作る場合の所要時間は、このリポジトリでは測っていない。RTO と費用から決める |
| IAM ロール | `start-restore-job` に渡すロール（下の例の `AWSBackupDefaultServiceRole` に当たるもの） |
| マルチパーティ承認（MPA）の承認チーム | ボールトの所有アカウントが使えないときの承認者の役割と、承認を依頼する経路。別の AWS Organizations に置く |
| `--backup-vault-account-id` の値 | ボールトを持つアカウントの ID。共有したボールトの復旧ポイントの一覧に要る |

復元に要する時間の見込みは、[復旧の測定結果](../ja/recovery-measurement-results.md#論理エアギャップボールトの経路バックアップコピー復元)にある（検証用ファイルシステム 1 台、1 GiB と 50 GiB、各 4 回）。自分の環境で測り直す。
The measured restore durations are in the [recovery measurement results](../en/recovery-measurement-results.md) (one verification file system, 1 GiB and 50 GiB, 4 runs each). Measure again in your own environment.

1. 復旧アカウントで、共有された論理エアギャップボールトの復旧ポイントを確認する。RAM で共有されたボールトへの要求には `--backup-vault-account-id` が要る（documented）。
   In the recovery account, list the recovery points in the shared vault; requests against a RAM-shared vault need `--backup-vault-account-id` (documented).

2. 復旧アカウント側に、復元先の FSx for ONTAP ファイルシステムと SVM があることを確認する。ない場合は、事前に用意するもの（上の表）に従って作る。
   Confirm that the recovery account has a target FSx for ONTAP file system and SVM. If it does not, create them as listed in the prerequisites table above.

3. AWS Backup の復元ジョブで、新しいボリュームへ復元する。FSx for ONTAP の復元で指定できるメタデータは `Name` と `OntapConfiguration`（`junctionPath`、`sizeInMegabytes`、`storageEfficiencyEnabled`、`storageVirtualMachineId`、`tieringPolicy`）（documented、[restoring-fsx.html](https://docs.aws.amazon.com/aws-backup/latest/devguide/restoring-fsx.html)）。
   Restore to a new volume with an AWS Backup restore job; the FSx for ONTAP restore metadata is `Name` and `OntapConfiguration` with the listed sub-fields (documented).

4. 復元したボリュームの中身を FlexClone + S3 Access Points 経由のスキャンで確かめる。Malware Protection for AWS Backup は FSx for ONTAP の復旧ポイントを対象にしない [E-008]。
   Check the restored volume with FlexClone and a scan through S3 Access Points; Malware Protection for AWS Backup does not scan FSx for ONTAP recovery points [E-008].

5. ボールト所有アカウントが使えない場合は、マルチパーティ承認（MPA）で復旧アカウントからアクセスする（documented、[multipartyapproval.html](https://docs.aws.amazon.com/aws-backup/latest/devguide/multipartyapproval.html)）。
   If the vault-owning account is unavailable, reach the vault from the recovery account through multi-party approval (MPA) (documented).

```bash
# Step 1: list recovery points in a vault shared through AWS RAM
aws backup list-recovery-points-by-backup-vault \
  --backup-vault-name <logically-air-gapped-vault-name> \
  --backup-vault-account-id 123456789012 \
  --region ap-northeast-1

# Step 3: restore to a new volume (metadata keys per restoring-fsx.html)
aws backup start-restore-job \
  --recovery-point-arn <recovery-point-arn> \
  --metadata file://restore-metadata.json \
  --iam-role-arn arn:aws:iam::123456789012:role/service-role/AWSBackupDefaultServiceRole \
  --region ap-northeast-1
```

`restore-metadata.json` の最小の例（値は置き換える。キーの名前は上の文書にあり、`OntapConfiguration` の中身を JSON 文字列として渡す入れ子の形は、このリポジトリの測定スクリプトのリストア試験の設定に倣った。この runbook の手順では通しで確かめていない）:
A minimal `restore-metadata.json` (replace the values; the key names are in the documentation above, and passing the contents of `OntapConfiguration` as a JSON string follows the restore-testing configuration of this repository's measurement script; not checked end to end in this runbook):

```json
{
  "Name": "<restored-volume-name>",
  "OntapConfiguration": "{\"storageVirtualMachineId\":\"<svm-id>\",\"junctionPath\":\"/<restored-junction>\",\"sizeInMegabytes\":\"<size-in-mb>\"}"
}
```

### どの Option でも行う手順: 認証情報の回転と侵入経路の確認 / Rotate credentials and confirm the intrusion path is closed

アクセスを再開する前に、事象の期間に有効だった認証情報を回転し、侵入経路が閉じたことを確かめる。回転しないまま再開すると、同じ認証情報で再び暗号化されうる。AWS Well-Architected の REL09-BP05 は、事象の期間にあった認証情報を回転してから、本番へ戻すことを求める。
Before access is re-enabled, rotate the credentials that were active during the incident window and confirm that the intrusion path is closed. If you re-enable without rotating, the same credentials can be used to encrypt again. REL09-BP05 of the AWS Well-Architected Framework asks for rotating the credentials that were present in the incident window before the workload returns to production.

| 回転する対象 / Target | 実行する役割 / Role | 確認 / Check |
|---|---|---|
| `fsxadmin` のパスワード（変更の前に、`fsxadmin` で認証を繰り返す自動処理を止める。古い値で認証を繰り返すと管理ユーザーがロックされうる） | ストレージ管理者 | 新しい値で ONTAP の管理エンドポイントへ 1 回認証できること |
| Secrets Manager の、そのファイルシステムのシークレット（タグ `FileSystemId` で対象を確かめる） | ストレージ管理者 | シークレットの値で認証できること |
| SVM の管理ユーザー、AD の連携アカウント | AD を管理する組織の窓口とストレージ管理者 | 古い認証情報で認証できないこと |
| IAM ロールのセッションとアクセスキー | セキュリティ運用 | 古いセッションが失効していること（[持ち出し対応の runbook](data-exfiltration-response.md) Phase 4 の管理面） |
| 感染したコンピュート | セキュリティ運用 | 固定した版から作り直したこと（[復旧の programme 文書](../ja/cyber-resilience-programme.md)の「クリーンな作り直し」） |

AD 自体の侵害が疑われる場合の認証情報の扱いは、この runbook の範囲外である。回転の所要時間は、訓練で測り、RTO に含める。
The handling of credentials when AD itself is suspected to be compromised is outside this runbook. Measure the rotation time in a drill and include it in the RTO.

### どの Option でも行う手順: アクセス復旧

復旧後にアクセスを戻す先は、Phase 2 の冒頭で記録した、隔離前の export policy の名前とルールである。`default_export_policy` という名前は、環境によって存在しない。記録した名前を使う。
The policy to return to is the name and rules recorded at the start of Phase 2 before containment. A policy named `default_export_policy` does not exist in every environment; use the recorded name.

```bash
# Restore the export policy that the volume used before containment (recorded in Phase 2)
volume modify -vserver svm-prod-dev -volume vol_prod_dev -policy <recorded-original-policy>

# Verify client access
showmount -e <svm-management-ip>
```

SMB と S3 Access Points は、Phase 2 の「経路ごとの封じ込め」の表で閉じた手段を、経路ごとに元へ戻す。NFS だけを戻して、他の経路を閉じたままにすることも、その逆もある。どの経路を、どの順で戻すかは、業務の担当と決める。
For SMB and S3 Access Points, undo the means used in the "Containment by access path" table in Phase 2, path by path. Which paths to re-open, and in what order, is decided with the workload owners.

## Phase 5: 事後対応 (Post-Incident)

### 必須アクション

各項目に、担当する役割、期限、成果物の置き場を決める。期限の既定値は、組織の既存の規則に合わせる。
For each item, decide the role, the deadline and where the output is kept. Set the default deadlines according to your organization's existing rules.

- [ ] インシデントレポート作成（タイムライン、影響範囲、復旧時間。時刻は Phase 4 の「記録する時刻と判断」の T2〜T6 から計算する）
- [ ] ARP の学習データが汚染されていないかの確認（確認の方法と、汚染されていたときの手順は、このランブックに書いていない。測っていない）
- [ ] FPolicy フィルタの見直し（攻撃ベクトルを追加）。**S3 Access Points 経由の書き込みは FPolicy フィルタでは閉じられない**（実測 2026-08-26）。その経路は ARP と、S3 側のアクセスポイントポリシー / IAM で塞ぐ
- [ ] スキャンサーバーのシグネチャ/モデル更新確認
- [ ] 影響を受けたユーザーへの通知。通知の要否と方法は法務・個人情報の担当が判断する。本 runbook は法的判断をしない
  Whether and how to notify is decided by the legal and privacy owners; this runbook makes no legal judgement.

- [ ] 再発防止策の検討・実装

### DR テストの計画 / DR test plan

次の表の頻度は例で、根拠のある値ではない。頻度は、RTO と RPO の目標を見直す周期と、構成を変える頻度に合わせて、サービス提供者が決める。目標は、[復旧時間と復旧点の目標のガイド](../ja/recovery-objectives-guide.md)の方法で決める。
The frequencies in the table are examples, not values with a basis. The service owner sets them to match how often the RTO and RPO objectives are reviewed and how often the configuration changes. Set the objectives with the method in the [recovery objectives guide](../en/recovery-objectives-guide.md).

| テスト項目 | 頻度（例） | 担当 | 満たすべき目標 | 失敗したときの判断者 |
|-----------|------|------|------|------|
| ARP Snapshot からの復旧演習 | 四半期 | ストレージ管理者 | 復旧時間（T2→T6）と復旧点の目標 | サービスの責任者 |
| FlexClone フォレンジック演習 | 半年 | セキュリティチーム | 調査の時間枠（判断点の表） | セキュリティ責任者 |
| SnapMirror の break による復旧 | 年次 | インフラチーム | 復旧時間と復旧点の目標 | サービスの責任者 |
| 論理エアギャップボールトからの restore testing / Restore testing from the logically air-gapped vault | 組織で決める / Set by the organisation | ストレージ管理者 | 復旧時間と復旧点の目標 | サービスの責任者 |
| Full ransomware simulation (EICAR) | 年次 | セキュリティチーム + 全関係者 | 判断点の時間枠 | セキュリティ責任者 |

演習が目標を満たさなかったときは、判断者が、目標を見直すか、構成を変えるかを決める。結果は、復旧点の記録と同じ形式で残す。合否は、[ガイド](../ja/recovery-objectives-guide.md)の「リストア訓練とリストア試験の実施」の 4 点（データが読める、受け入れ条件を満たす、時間が目標内、データ損失が目標内）で判定する。
When a drill misses the objective, the decider chooses between revising the objective and changing the configuration. Keep the result in the same format as the recovery point record. Judge pass or fail with the four points in "Running restore drills and restore tests" of the [guide](../en/recovery-objectives-guide.md): the data is readable, the acceptance conditions are met, the time is within the objective, and the data loss is within the objective.

## Contact & Escalation

| Level | Condition | Contact |
|-------|-----------|---------|
| L1 | ARP alert (single volume) | Security Operations |
| L2 | Multiple volumes / active encryption | Security Manager + Storage Admin |
| L3 | Business-critical data affected | CISO + Executive team |
| External | Law enforcement needed | Legal team + External IR firm |

連絡の経路、最初の連絡までの目標、通信手段が侵害されたときの代替の連絡経路は、読者が決める値で、この表には値を書いていない。受け付けの宛先（SNS の購読者）は、現在の担当者であることを平時に確かめる。小さな組織で 1 人が複数の役割を兼ねるときは、上の表の L3（事業の重要データへの影響）の判断を外部の相談先へ回すなど、読み替えを決めておく。AWS のサポートとストレージのベンダーのサポートへ、いつ、何を添えて連絡するかは、自組織のサポートの契約に合わせて決める。
The contact path, the target time to first contact, and a fallback path for when the usual channels are compromised are values you set, and this table gives none. Check in normal operation that the intake destinations (SNS subscribers) are the current owners. When one person holds several roles in a small organization, decide the reading in advance, for example routing the decision for level L3 in the table above (business-critical data affected) to an external adviser. When and with what attachments to contact AWS Support and the storage vendor's support is decided to match your own support agreements.


---

## 自動隔離ワークフローの承認操作 / Quarantine Approval Procedure

### 概要

マルウェア検知時、Step Functions の Quarantine Workflow が自動実行される:

1. Forensic Snapshot 作成（ロックなし。FSx API の `CreateSnapshot`。名前は `forensic-<実行名>` で、実行ごとに異なる。検知時刻は名前に入れない（イベントの時刻の書式に、FSx のスナップショット名で使えない `+` が入りうるため）。失敗は 2 秒の間隔から最大 3 回再試行する）
2. ボリュームの export policy を拒否専用の policy に付け替える（NFS のアクセス遮断）。結果が `quarantined` でなければ、「CRITICAL: Quarantine NOT Applied」を通知して終了する（承認待ちには進まない）
3. SNS アラート送信
4. **承認待ち** (Approval Queue — 24 時間タイムアウト)。承認の入力には `approvedBy` と `reason` が要る

In English:

1. Create a forensic snapshot (not locked) with the FSx API `CreateSnapshot`. The name is `forensic-<execution name>`, so it differs per execution. The detection time is not in the name (the event's time format can contain `+`, which an FSx snapshot name does not allow). A failure is retried up to 3 times, starting at 2 seconds.
2. Move the volume's export policy to a deny-all policy (NFS access block). If the result is not `quarantined`, publish "CRITICAL: Quarantine NOT Applied" and end; no approval request is created.
3. Send the SNS alert.
4. **Wait for approval** (approval queue, 24-hour timeout). The approval input needs `approvedBy` and `reason`.

### アラームと手順の対応 / Alarms and the runbook sections

アラームの通知を受けたら、次の表で最初に読む節を探す。表の節名は、この文書の見出しである。`QuarantineRuleDlqAlarm` と `BatchScanResultDlqAlarm` は、検知がワークフローまで届いていないことを示すので、隔離は適用されていない前提で動く。

| アラーム / Alarm | 意味 / Meaning | 最初にすること / First step | 読む節 / Sections |
|---|---|---|---|
| `QuarantineRuleDlqAlarm` | 検知のイベントを、EventBridge が隔離のワークフローへ渡せず、再試行（1 時間まで）も尽きた。ボリュームは隔離されていない | 配信失敗の DLQ（スタックの出力 `QuarantineRuleDlqUrl`）のメッセージを読む。本文が検知のイベントで、属性 `ERROR_CODE` と `ERROR_MESSAGE` が理由を示す。そのボリュームを手で封じ込める | 「Immediate: Export Policy 制限（NFS のアクセスブロック）」、「経路ごとの封じ込め / Containment by access path」 |
| `BatchScanResultDlqAlarm` | バッチスキャンの結果をイベントに変換できず、3 回返されて DLQ に入った。その検知から隔離は始まっていない | DLQ（スタックの出力 `BatchScanResultDlqUrl`）のメッセージを読み、スキャナーの判定が悪性なら、対象のボリュームを手で調べて封じ込める。ボリュームの ID の形式が不正なものは、送信元を確かめる | 「Scanner アラート受信時」、「Immediate: Export Policy 制限（NFS のアクセスブロック）」 |
| `DlqAlarm` | FPolicy と ARP のイベントのキューの DLQ にメッセージが入った。その検知は EventBridge に届いていない | DLQ のメッセージを読み、ONTAP 側で ARP の状態と対象のボリュームを確かめる | 「Scanner アラート受信時」、「Immediate: Export Policy 制限（NFS のアクセスブロック）」 |
| `QuarantineExecutionsFailedAlarm` | 隔離のワークフローの実行が FAILED で終わった。ボリュームが隔離されたかどうかは、実行履歴で決まる | Step Functions の実行履歴で、最後に成功した状態と失敗した状態を読む。ボリュームの export policy を ONTAP で確かめ、隔離されていなければ手で封じ込める | 「Immediate: Export Policy 制限（NFS のアクセスブロック）」、「承認の判定値が不正なとき」、「手動復旧 (ワークフロー外)」 |
| `QuarantineExecutionsTimedOutAlarm` | 実行が 48 時間（ステートマシンの `TimeoutSeconds`）を超えて止められた。承認待ちの 24 時間の期限とは別の安全弁である | 実行履歴で、止まった状態を読む。ボリュームの export policy を ONTAP で確かめる | 「タイムアウト (24 時間経過)」、「手動復旧 (ワークフロー外)」 |
| `ApprovalWaitingAlarm` | 承認の依頼が、しきい値より長く承認キューにある。ボリュームは隔離されたまま | 承認キューのメッセージを読み、承認か拒否を返す。返したメッセージは削除する | 「承認キューの確認」、「承認キューのメッセージを削除する理由」 |
| `NotificationRuleDlqAlarm` | セキュリティのイベントを、EventBridge が通知のトピックへ届けられなかった。このアラームは予備のトピックへ通知する | 通知のルールの DLQ（スタックの出力 `NotificationRuleDlqUrl`）のメッセージを読む。属性 `ERROR_CODE` と `ERROR_MESSAGE` が理由を示す（トピックのポリシーで拒否されたときは `NO_PERMISSIONS`）。原因を直してから再投入する | 「DLQ のメッセージの扱い / Handling dead-letter queue messages」 |
| `SecurityEventQueueAgeAlarm`、`BatchScanResultQueueAgeAlarm` | 取り込みのキューで、最も古いメッセージがしきい値（既定 300 秒）を 5 分続けて超えた。その検知はイベントになっておらず、隔離は始まっていない | Lambda のイベントソースマッピングが有効か、変換の Lambda が動いているかを確かめる。動き出せば、キューのメッセージは順に処理される | 「DLQ のメッセージの扱い / Handling dead-letter queue messages」、「Scanner アラート受信時」 |

The alarm notification names a row below; the first column names the section to read first. The names in the last column are headings of this document. `QuarantineRuleDlqAlarm` and `BatchScanResultDlqAlarm` mean the detection did not reach the workflow, so act as if the volume is not quarantined.

| Alarm | Meaning | First step | Sections |
|---|---|---|---|
| `QuarantineRuleDlqAlarm` | EventBridge could not hand a detection event to the quarantine workflow, and its retries (up to one hour) ran out. The volume is not quarantined | Read the messages in the delivery dead-letter queue (stack output `QuarantineRuleDlqUrl`). The body is the detection event; the attributes `ERROR_CODE` and `ERROR_MESSAGE` give the reason. Contain that volume by hand | "Immediate: Export Policy 制限（NFS のアクセスブロック）", "経路ごとの封じ込め / Containment by access path" |
| `BatchScanResultDlqAlarm` | A batch scan result could not be turned into an event, was returned three times and landed in the DLQ. No quarantine started for that detection | Read the messages in the DLQ (stack output `BatchScanResultDlqUrl`). If the scanner verdict is malicious, inspect the volume by hand and contain it. For a volume ID of the wrong shape, check the sender | "Scanner アラート受信時", "Immediate: Export Policy 制限（NFS のアクセスブロック）" |
| `DlqAlarm` | A message landed in the DLQ of the FPolicy and ARP event queue. That detection did not reach EventBridge | Read the DLQ messages, then check the ARP state and the volume on ONTAP | "Scanner アラート受信時", "Immediate: Export Policy 制限（NFS のアクセスブロック）" |
| `QuarantineExecutionsFailedAlarm` | A quarantine workflow execution ended in FAILED. Whether the volume was quarantined depends on the execution history | In the Step Functions execution history, read the last state that succeeded and the state that failed. Check the volume's export policy on ONTAP and contain it by hand if it was not quarantined | "Immediate: Export Policy 制限（NFS のアクセスブロック）", "承認の判定値が不正なとき", "手動復旧 (ワークフロー外)" |
| `QuarantineExecutionsTimedOutAlarm` | An execution ran past 48 hours (the state machine's `TimeoutSeconds`) and was stopped. This is a safety net apart from the 24-hour approval deadline | In the execution history, read the state where it stopped. Check the volume's export policy on ONTAP | "タイムアウト (24 時間経過)", "手動復旧 (ワークフロー外)" |
| `ApprovalWaitingAlarm` | An approval request has been in the approval queue longer than the threshold. The volume stays quarantined | Read the approval queue message and answer with approve or reject. Delete the message you answered | "承認キューの確認", "承認キューのメッセージを削除する理由" |
| `NotificationRuleDlqAlarm` | EventBridge could not deliver a security event to the alert topic. This alarm notifies the fallback topic | Read the messages in the notification-rule DLQ (stack output `NotificationRuleDlqUrl`). The attributes `ERROR_CODE` and `ERROR_MESSAGE` give the reason (`NO_PERMISSIONS` when the topic policy refused the publish). Fix the cause, then redrive | "DLQ のメッセージの扱い / Handling dead-letter queue messages" |
| `SecurityEventQueueAgeAlarm`, `BatchScanResultQueueAgeAlarm` | The oldest message in an ingestion queue stayed older than the threshold (default 300 s) for 5 minutes. Those detections have not become events, so no quarantine started | Check that the Lambda event source mapping is enabled and the transformer runs. Once it runs, the queued messages are processed in turn | "DLQ のメッセージの扱い / Handling dead-letter queue messages", "Scanner アラート受信時" |

> アラームの `AlarmDescription` から、この節を指している（`BatchScanResultDlqAlarm`、`QuarantineRuleDlqAlarm`、`NotificationRuleDlqAlarm`、2 つのキューの経過時間のアラーム、`QuarantineExecutionsFailedAlarm`、`QuarantineExecutionsTimedOutAlarm`）。DLQ のメッセージの受信、再投入、破棄は、次の節にある。
> The `AlarmDescription` of these alarms points to this section: `BatchScanResultDlqAlarm`, `QuarantineRuleDlqAlarm`, `NotificationRuleDlqAlarm`, the two queue age alarms, `QuarantineExecutionsFailedAlarm` and `QuarantineExecutionsTimedOutAlarm`. Receiving, redriving and discarding DLQ messages is in the next section.

### DLQ のメッセージの扱い / Handling dead-letter queue messages

DLQ は 2 種類ある。取り込みのキュー（`SecurityEventQueue`、`BatchScanResultQueue`）の DLQ には、変換の Lambda が 3 回返したメッセージが、元の本文のまま入る。EventBridge のルールの DLQ（`QuarantineRuleDlq`、`NotificationRuleDlq`）には、ルールがターゲットへ渡せなかったイベントが、イベントの JSON として入る。再投入の方法が違う。
There are two kinds of DLQ. The DLQs of the ingestion queues (`SecurityEventQueue`, `BatchScanResultQueue`) hold messages the transformer returned three times, with the original body. The DLQs of the EventBridge rules (`QuarantineRuleDlq`, `NotificationRuleDlq`) hold events a rule could not hand to its target, as event JSON. They are redriven differently.

1. 受信して読む。読んだメッセージは、可視性タイムアウトの間、他から見えなくなるだけで、消えない。
   Receive and read. A received message is only hidden for the visibility timeout; it is not removed.

```bash
aws sqs receive-message --queue-url "<dlq-url>" --max-number-of-messages 10 \
  --visibility-timeout 300 --attribute-names All --message-attribute-names All
```

2. 判断する。検知のメッセージ（`verdict` が悪性、`RansomwareDetected` など）は、再投入の前に、対象のボリュームを手で封じ込める（「Immediate: Export Policy 制限（NFS のアクセスブロック）」）。再投入は、原因（権限、設定、Lambda の不具合）を直してから行う。直さずに再投入すると、同じ DLQ に戻る。本文の形が不正なもの（ボリュームの ID の形式が違うなど）は、送信元を直し、本文を証拠として保存してから破棄する。
   Decide. For a detection message (a malicious `verdict`, `RansomwareDetected` and so on), contain the volume by hand before any redrive ("Immediate: Export Policy 制限（NFS のアクセスブロック）"). Redrive only after the cause (a permission, a setting, a Lambda defect) is fixed; otherwise the message returns to the same DLQ. For a malformed body (for example a volume ID of the wrong shape), fix the sender, keep the body as evidence, then discard it.
3. 取り込みのキューの DLQ は、SQS の再投入で元のキューへ戻す。
   Redrive an ingestion-queue DLQ to its source queue with SQS.

```bash
aws sqs start-message-move-task --source-arn "<dlq-arn>" \
  --destination-arn "<source-queue-arn>"
aws sqs list-message-move-tasks --source-arn "<dlq-arn>"
```

4. EventBridge のルールの DLQ は、SQS の再投入の元にできない。再投入の元にできるのは、SQS のキューを元に持つ DLQ だけである [E-068]。本文のイベントから `PutEvents` の入力を作って、同じイベントバスへ送り直し、送れたものを DLQ から削除する。送り直したイベントは、新しい `id` と `time` を持つ。元の時刻は本文の `time` に残る。
   An EventBridge rule DLQ cannot be the source of an SQS redrive: only DLQs whose sources are SQS queues are accepted [E-068]. Build `PutEvents` input from the event in the body, send it to the same event bus, and delete what was sent from the DLQ. The resent event gets a new `id` and `time`; the original time stays in the body's `time`.

```bash
aws sqs receive-message --queue-url "<rule-dlq-url>" --max-number-of-messages 10 \
  --visibility-timeout 120 --output json > dlq.json
python3 - <<'EOF'
import json
msgs = json.load(open("dlq.json")).get("Messages", [])
entries = [{"Source": e["source"], "DetailType": e["detail-type"], "Detail": json.dumps(e["detail"]),
            "EventBusName": "<security-event-bus-name>", "Resources": e.get("resources", [])}
           for e in (json.loads(m["Body"]) for m in msgs)]
json.dump(entries, open("entries.json", "w"))
json.dump([m["ReceiptHandle"] for m in msgs], open("handles.json", "w"))
EOF
aws events put-events --entries file://entries.json   # FailedEntryCount が 0 のときだけ次へ / continue only when FailedEntryCount is 0
python3 -c "import json; [print(h) for h in json.load(open('handles.json'))]" | while read -r h; do
  aws sqs delete-message --queue-url "<rule-dlq-url>" --receipt-handle "$h"; done
```

5. 破棄する（`aws sqs delete-message`）前に、本文と属性を証拠の保管先へ写す（「証拠保全 (Chain of Custody)」）。
   Before discarding (`aws sqs delete-message`), copy the body and the attributes to the evidence store ("証拠保全 (Chain of Custody)").

2026-12-08 に、東京リージョンで、通知のトピックのポリシーから EventBridge を外してイベントを 1 件送った。イベントは 17 秒後に通知のルールの DLQ に入り（再試行なし、`ERROR_CODE` は `NO_PERMISSIONS`）、`NotificationRuleDlqAlarm` は約 3 分半後に ALARM になって予備のトピックへ通知した。ポリシーを戻してから手順 4 で送り直すと、イベントは通知のトピックへ届き、DLQ は空になった（各 1 回）。手順 3 は、本文の形が不正なメッセージで確かめた（下の注）。
On 2026-12-08 in the Tokyo Region, EventBridge was removed from the alert topic policy and one event was sent. The event reached the notification-rule DLQ 17 seconds later (no retry, `ERROR_CODE` `NO_PERMISSIONS`), and `NotificationRuleDlqAlarm` went to ALARM about three and a half minutes later and notified the fallback topic. After the policy was restored, step 4 resent the event, it reached the alert topic, and the DLQ was empty (once each). Step 3 was checked with a malformed message (note below).
### 自動隔離が実際に行うこと / What the automatic quarantine actually does

この自動隔離は、Phase 2 の手順とは別の方式で、影響範囲と復旧の結果が違う。承認する前に、次を読む。
The automatic quarantine uses a different method from Phase 2, with a different scope and a different recovery result. Read the following before you approve.

| 項目 / Item | Phase 2 の手動の手順 | 自動隔離のワークフロー |
|---|---|---|
| 変更する対象 / What changes | 1 つのボリュームに、新しい `quarantine_policy` を割り当てる | 1 つのボリュームを、export policy `fsxn-quarantine-deny-all` に付け替える。この policy は SVM に 1 つで、隔離中のボリュームが共有する（なければ作る） |
| 隔離のときの操作 / Containment | 拒否のルール 1 本を持つ policy を作り、ボリュームに割り当てる | 同じ。既存の policy のルールは変更しない。`fsxn-quarantine-deny-all` が許可のルールを持っているときは、使わずに失敗する |
| 元の状態の保存 / Original state | Phase 2 の冒頭で記録する（人が記録する） | ボリュームが使っていた policy の名前を、実行の状態（`quarantine.originalExportPolicy`）に記録する。ルールは変更しないので、記録しない |
| 復旧（承認）のときの操作 / Restore | 記録した元の policy へ戻す | 記録した名前の policy へ戻す。名前がない、その policy がもうない、ボリュームが隔離用でも記録した名前でもない policy を使っている、のいずれかなら、何も変更せずに失敗して通知する |
| 復旧後の状態 / After restore | 元の policy | 元の policy。ルールは隔離の前と同じ |

> **注意 / Note**: 同じボリュームに対する 2 回目以降の実行（スキャナーが同じボリュームを複数回検知したときなど）は、ボリュームがすでに隔離用の policy を使っているので、何も変更せず、元の policy も記録しない（結果は `already_quarantined`。「CRITICAL: Quarantine NOT Applied」を通知して終了する）。復旧は、最初に隔離した実行の承認で行う。その実行は、Step Functions の実行履歴で、`RestrictExportPolicy` の出力の `status` が `quarantined` のものである。
> From the second execution on the same volume (for example when the scanner detects the same volume several times), the volume already uses the quarantine policy, so the run changes nothing and records no original policy (result `already_quarantined`; it publishes "CRITICAL: Quarantine NOT Applied" and ends). Restore from the approval of the execution that first quarantined the volume. In the Step Functions history, that is the execution whose `RestrictExportPolicy` output has `status` `quarantined`.
>
> この動作は、2026-12-08 に、東京リージョンの FSx for ONTAP（ONTAP 9.19.1P4、SINGLE_AZ_1）の検証用のボリューム 1 つで確かめた。隔離（`fsxn-quarantine-deny-all` の作成と付け替え、元の policy `default` の記録）、承認による復旧、2 回目の実行の `already_quarantined`、拒否によるクローンの作成を、各 1 回以上通した。SNS の公開からワークフローの開始までは 42 秒（取り込みのキューのバッチの待ち時間 30 秒を含む）、`PutEvents` から承認キューのメッセージまでは 4 秒だった（各 1 回）。
> This behavior was checked on 2026-12-08 with one test volume on FSx for ONTAP in the Tokyo Region (ONTAP 9.19.1P4, SINGLE_AZ_1): quarantine (creating and assigning `fsxn-quarantine-deny-all`, recording the original policy `default`), restore by approval, `already_quarantined` on a second execution, and clone creation on rejection, each at least once. From the SNS publish to the workflow start took 42 seconds (including the 30-second batching window of the ingestion queue), and from `PutEvents` to the approval queue message 4 seconds (once each).

隔離が行われなかったとき（`warning`、`already_quarantined`）は、ワークフローが「CRITICAL: Quarantine NOT Applied - Manual Action Required」を通知して終了し、承認の依頼は作らない。通知の本文に、ボリュームの識別子と理由がある。`warning` は、ONTAP の応答にボリュームの export policy が見つからなかったこと（NFS 用ではないボリュームなど）を示すので、Phase 2 の手動の手順で封じ込める。
When quarantine did not happen (`warning`, `already_quarantined`), the workflow publishes "CRITICAL: Quarantine NOT Applied - Manual Action Required", ends, and creates no approval request. The message names the volume and the reason. `warning` means the ONTAP response had no export policy for the volume (for example a volume that is not exported over NFS), so contain it by hand with the Phase 2 procedure.

SMB と S3 Access Points は、この自動隔離では閉じない（NFS の export policy だけを変える）。Phase 2 の「経路ごとの封じ込め」の表で、別に閉じる。
This automatic quarantine does not close SMB or S3 Access Points (it changes the NFS export policy only). Close them separately with the "Containment by access path" table in Phase 2.

フォレンジック用のスナップショット（FSx API の `CreateSnapshot`、名前は `forensic-<実行名>`）を作れなかったときも、ワークフローは隔離へ進む。通知は「CRITICAL: Quarantine Executed - Forensic Snapshot FAILED」になり、本文にエラーの名前と原因がある。データを変える前に、手でスナップショットを作る。2026-12-08 に、FSx のスナップショット名に使えない文字（`+`）を含む実行名で 1 回確かめた。`FSx.BadRequestException` の後に隔離が掛かり、拒否するとクローンを作らずに終わった。EventBridge が付ける実行名（`<UUID>_<UUID>`）では起きない。手で `start-execution` するときは、英数字と `_ : . -` だけの名前にする。
When the forensic snapshot step (FSx API `CreateSnapshot`, named `forensic-<execution name>`) fails, the workflow still goes on to quarantine. The notification is "CRITICAL: Quarantine Executed - Forensic Snapshot FAILED" and the message carries the error name and cause; create a snapshot by hand before you change any data. Checked once on 2026-12-08 with an execution name containing a character FSx snapshot names do not accept (`+`): after `FSx.BadRequestException` the quarantine was applied, and a rejection ended without a clone. Execution names that EventBridge generates (`<UUID>_<UUID>`) do not cause this; when you call `start-execution` by hand, use only letters, digits and `_ : . -` in the name.

パラメーター `ForensicSnapshotLockHours` を 1 以上にすると、隔離を掛けた後、フォレンジック用のスナップショットに、その時間の改ざん防止ロックを掛ける（既定の `0` は掛けない）。ロックは期限まで外せず、期限内のロック付きスナップショットがあるボリュームは削除できない（「Tamperproof Snapshot 作成」の節）[E-057]。ロックに失敗しても、隔離と通知は進み、実行の状態の `lockError` に理由が残る。2026-12-09 に、東京リージョンの FSx for ONTAP（ONTAP 9.19.1P4）で、捨ててよいボリュームに 1 時間のロックを掛けて 1 回通した。ロックの手順は 1.0 秒で終わり、ONTAP から読み戻した期限は Lambda の出力と一致した。期限が過ぎた後、スナップショットとボリュームは削除できた。同じ日に別のボリュームで、期限内の削除も 1 回ずつ試した。ONTAP REST でのスナップショットの削除は、ジョブがコード 524481 で失敗した。FSx API の `DeleteSnapshot` は `DELETING` を返したが、約 50 秒以内に `AVAILABLE` に戻った（理由は返らない）。FSx API の `DeleteVolume` は、約 45 秒で `CREATED` に戻り、ロック付きのスナップショットがあるので期限が過ぎてから再試行するように、という理由を返した。対照として、同じボリュームのロックのないスナップショットは削除できた [E-069]。使う前に、同じように捨ててよいボリュームで短い値（1 時間）で試す。
With `ForensicSnapshotLockHours` set to 1 or more, the workflow locks the forensic snapshot for that many hours after the quarantine is applied (the default `0` puts no lock). A lock cannot be removed before it expires, and a volume that holds an unexpired locked snapshot cannot be deleted (see "Tamperproof Snapshot 作成") [E-057]. If the lock fails, the quarantine and the alert still go ahead, and `lockError` in the execution state holds the reason. It was run once on 2026-12-09 against FSx for ONTAP in the Tokyo Region (ONTAP 9.19.1P4) with a 1-hour lock on a throwaway volume: the lock step took 1.0 s, the expiry read back from ONTAP matched the Lambda output, and after the expiry the snapshot and the volume were deleted. On the same day, on another volume, deletes inside the lock period were tried once each: an ONTAP REST snapshot delete failed its job with code 524481; the FSx API `DeleteSnapshot` returned `DELETING` and the snapshot was `AVAILABLE` again within about 50 seconds (no reason given); the FSx API `DeleteVolume` went back to `CREATED` within about 45 seconds with a reason saying the volume holds a locked snapshot and to retry after its retention expires. As a control, an unlocked snapshot of the same volume was deleted [E-069]. Try it the same way, on a throwaway volume with a short value (1 hour), first.

### 承認キューの確認

```bash
# Approval Queue のメッセージ確認
QUEUE_URL=$(aws cloudformation describe-stacks \
  --stack-name fsxn-cyber-resilience-events-dev \
  --query 'Stacks[0].Outputs[?OutputKey==`ApprovalQueueUrl`].OutputValue' \
  --output text --region ap-northeast-1)

aws sqs receive-message --queue-url "$QUEUE_URL" --max-number-of-messages 1
```

メッセージ本文の `taskToken` と、応答の `ReceiptHandle` を控える。本文の `event.alertError` があれば、主の SNS 通知は送れていません。`event.fallbackError` もあれば、予備のトピック（`AlertFallbackTopic`）への通知も送れていません。

承認キューに 1 時間（既定値。パラメータ `ApprovalWaitingAlarmThresholdSeconds`）以上メッセージが残ると、`ApprovalWaitingAlarm` が予備のトピックと主のトピックの両方に通知する。

### 承認 (Approve — アクセス復旧)

承認すると、上の表のとおりの復旧が行われる。承認する前に、次を確かめる。承認の役割は、Phase 0 の判断点の表で決めた役割（アクセスの再開を判断する、業務の担当）である。スタック名 `fsxn-cyber-resilience-events-dev` とシークレット名は、この runbook の既定の名前で、自分の環境の名前（`<stack-name>`）に読み替える。
Approving performs the recovery described in the table above. Before you approve, check the following. The role that approves is the role decided in the decision-points table (the workload owner who decides to re-enable access). The stack name `fsxn-cyber-resilience-events-dev` and the secret name are this runbook's default names; read them as your own (`<stack-name>`).

- 業務の担当が、アクセスの再開に同意している
- 侵入経路が閉じたこと（Phase 4 の「認証情報の回転と侵入経路の確認」）
- 復旧先の policy（承認キューのメッセージの `event.quarantine.originalExportPolicy`）が SVM に残っていること。ない場合、復旧は何も変更せずに失敗する
- The policy to return to (`event.quarantine.originalExportPolicy` in the approval-queue message) still exists in the SVM. If it does not, the restore fails and changes nothing.

承認は、承認キューのメッセージにあるタスクトークンを知る主体が、`states:SendTaskSuccess` を呼ぶことで成立する。承認の入力には、`approved` に加えて、`approvedBy`（承認した主体の識別子。`aws sts get-caller-identity` の `Arn`）と `reason`（承認の根拠）が要る。どちらかがない、文字列でない、空であるときは、ワークフローは何も変更せずに「ERROR: Quarantine Workflow Failed」を通知して終了する。`approvedBy` は呼び出す側が書く値で、Step Functions が `SendTaskSuccess` を呼んだ主体と照合した値ではない。呼んだ主体は CloudTrail の `SendTaskSuccess` で確かめる。承認の記録（識別子、時刻、根拠）は、取り扱い記録にも追記する。承認キューを読める主体と `states:SendTaskSuccess` を持つ主体は、承認の権限を持つので、承認キューの読み取りと `states:SendTaskSuccess` の権限を、承認用のロールだけに与える。
An approval is made by whoever knows the task token in the approval-queue message and calls `states:SendTaskSuccess`. Besides `approved`, the input needs `approvedBy` (the identifier of the approving principal: the `Arn` from `aws sts get-caller-identity`) and `reason` (the grounds). If either is missing, not a string, or empty, the workflow changes nothing and ends with the "ERROR: Quarantine Workflow Failed" notification. `approvedBy` is a value the caller writes; Step Functions does not check it against the principal that called `SendTaskSuccess`. Confirm the calling principal in CloudTrail (`SendTaskSuccess`). Append the approval record (identifier, time, reason) to the handling record as well. Principals that can read the approval queue and hold `states:SendTaskSuccess` can approve, so limit those IAM permissions to an approval role.

調査の結果、誤検知（False Positive）と判断した場合:

```bash
# Step Functions タスクトークンを使用してアクセス復旧を承認する。approvedBy は自分の ARN、reason は根拠（二重引用符を含めない）
APPROVER_ARN=$(aws sts get-caller-identity --query Arn --output text)
aws stepfunctions send-task-success \
  --task-token "<taskToken from approval message>" \
  --task-output "{\"approved\": true, \"approvedBy\": \"${APPROVER_ARN}\", \"reason\": \"<reason for restoring access>\"}"

# 応答したメッセージを承認キューから削除する
aws sqs delete-message --queue-url "$QUEUE_URL" \
  --receipt-handle "<ReceiptHandle from receive-message>"
```

これにより:

- ボリュームの export policy が、記録した元の policy（承認キューのメッセージの `event.quarantine.originalExportPolicy`）へ戻る。ルールは変更されない
- そのボリュームへの NFS のアクセスが、隔離の前の範囲で再開される。同じ SVM の、他の隔離中のボリュームは隔離のまま
- The volume's export policy returns to the recorded original policy (`event.quarantine.originalExportPolicy` in the approval-queue message). No rule is changed.
- NFS access to that volume resumes with its range from before the quarantine. Other quarantined volumes of the SVM stay quarantined.

### 拒否 (Reject — フォレンジック継続)

攻撃が確認された場合:

```bash
# 拒否 → FlexClone 作成 (フォレンジック用)。approvedBy と reason は承認と同じく必須
APPROVER_ARN=$(aws sts get-caller-identity --query Arn --output text)
aws stepfunctions send-task-success \
  --task-token "<taskToken from approval message>" \
  --task-output "{\"approved\": false, \"approvedBy\": \"${APPROVER_ARN}\", \"reason\": \"<reason for keeping the quarantine>\"}"

# 応答したメッセージを承認キューから削除する
aws sqs delete-message --queue-url "$QUEUE_URL" \
  --receipt-handle "<ReceiptHandle from receive-message>"
```

これにより:

- ボリュームは隔離状態を維持
- FlexClone が作成され、フォレンジック環境として提供される。クローンの名前は `forensic_clone_<epoch>_<8 桁の 16 進数>`、UUID は実行の出力の `cloneUuid` にある。クローンは、親のボリュームの export policy（隔離中なので `fsxn-quarantine-deny-all`）を引き継ぎ、ジャンクションパスを持たない。調査のホストから読むには、Phase 3 の「FlexClone による安全な調査環境」の手順 2 と 3 を行う
- 隔離のときにフォレンジック用のスナップショットを作れなかった実行では、クローンを作らず、「Quarantine kept - no forensic clone」を通知して終わる

The volume stays quarantined and a FlexClone is created for forensics. Its name is `forensic_clone_<epoch>_<8 hex digits>` and its UUID is `cloneUuid` in the execution output. The clone inherits the parent's export policy (`fsxn-quarantine-deny-all` while the parent is quarantined) and has no junction path; to read it from the forensic host, do steps 2 and 3 of "FlexClone による安全な調査環境" in Phase 3. When the execution could not create the forensic snapshot, it creates no clone and publishes "Quarantine kept - no forensic clone".

#### 調査の後のクローンとスナップショットの削除 / Deleting the clone and the snapshot after the investigation

クローンの親のスナップショットは、クローンがある間は削除できない [E-067]。FSx API の `DeleteSnapshot` は `DELETING` を返すが、約 30 秒で `AVAILABLE` に戻り、理由は返らない。ONTAP でクローンを削除しても、クローンはボリュームのリカバリーキューに残り、スナップショットの `owners` は `volume_clone` のままで、削除は同じく戻る。次の順で行う。証拠を写し終え、調査を閉じてから行う。リカバリーキューから消したクローンは戻せない。
The clone's parent snapshot cannot be deleted while the clone exists [E-067]. The FSx API `DeleteSnapshot` returns `DELETING`, the snapshot is back to `AVAILABLE` about 30 seconds later, and no reason is given. Deleting the clone in ONTAP leaves it in the volume recovery queue, the snapshot's `owners` still holds `volume_clone`, and the delete is undone in the same way. Use the order below, only after the evidence is copied and the investigation is closed: a clone purged from the recovery queue cannot be brought back.

```bash
# 1. クローンを削除する（202 とジョブが返る）/ delete the clone (returns 202 and a job)
curl --cacert bundle-<aws-region>.pem --netrc-file "$NETRC_TMP" \
  -X DELETE "https://<management-dns-name>/api/storage/volumes/<cloneUuid>"
# 2. リカバリーキューに残ったクローンの名前（<clone-name>_<数字>）を読み、その 1 件だけを消す
#    read the queued clone name (<clone-name>_<digits>) and purge that entry only
curl --cacert bundle-<aws-region>.pem --netrc-file "$NETRC_TMP" \
  "https://<management-dns-name>/api/private/cli/volume/recovery-queue?vserver=<svm-name>"
curl --cacert bundle-<aws-region>.pem --netrc-file "$NETRC_TMP" \
  -X POST "https://<management-dns-name>/api/private/cli/volume/recovery-queue/purge" \
  -H "Content-Type: application/json" -d '{"vserver":"<svm-name>","volume":"<clone-name>_<digits>"}'
# 3. 親のスナップショットの owners が空になったことを読む / confirm owners of the parent snapshot is empty
curl --cacert bundle-<aws-region>.pem --netrc-file "$NETRC_TMP" \
  "https://<management-dns-name>/api/storage/volumes/<volume-uuid>/snapshots?fields=name,owners"
# 4. スナップショットを削除し、数十秒後に一覧から消えたことを読む / delete the snapshot and confirm it is gone
aws fsx delete-snapshot --snapshot-id <fsvolsnap-id>
aws fsx describe-snapshots --snapshot-ids <fsvolsnap-id>   # SnapshotNotFound になれば削除済み
```

2026-12-08 に、東京リージョンの FSx for ONTAP（ONTAP 9.19.1P4）で、この順を 1 回確かめた。クローンがある間とリカバリーキューにある間の `DeleteSnapshot` は、どちらも `AVAILABLE` に戻った。キューから消すと `owners` が空になり、`DeleteSnapshot` の 46 秒後に `SnapshotNotFound` になった。対照として、クローンのないスナップショットは 1 回目の `DeleteSnapshot` で消えた。
Checked once on 2026-12-08 against FSx for ONTAP in the Tokyo Region (ONTAP 9.19.1P4). `DeleteSnapshot` went back to `AVAILABLE` both while the clone existed and while it sat in the recovery queue. After the purge, `owners` was empty and the snapshot was `SnapshotNotFound` 46 seconds after `DeleteSnapshot`. As a control, a snapshot without a clone was deleted by the first `DeleteSnapshot`.

> Sources and steps: the Hub section [The period when deleting a clone does not yet let you delete the parent](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/432cbd5382c5418e7cf18a1ad27b0716b77518c8/docs/en/domains/data-protection/notes/flexclone-creation-routes-and-workloads.md#the-period-when-deleting-a-clone-does-not-yet-let-you-delete-the-parent) has the AWS and NetApp documentation (the recovery queue keeps a deleted volume for at least 12 hours; `volume recovery-queue purge`) and the steps to check and clear it on FSx for ONTAP.

### タイムアウト (24 時間経過)

承認・拒否がない場合、24 時間後に自動エスカレーション:

- SNS で「ESCALATION: Approval Timeout」通知
- ボリュームは隔離状態のまま
- 承認キューのメッセージは残る（保持期間 4 日）。タスクトークンは使えなくなっているので、`delete-message` で削除する

### 承認キューのメッセージを削除する理由

`ApprovalWaitingAlarm` は、承認キューで最も古いメッセージの経過時間（`ApproximateAgeOfOldestMessage`）を見ます。この値は、メッセージを `receive-message` で読んでも下がりません。削除して初めて下がります。2026-11-13 に、ap-northeast-1 で、メッセージが 1 件だけのキューを 1 回試しました。1 回読んだときも 3 回読んだときも、削除するまで値は増え続けました。削除の約 3 分後に、アラームは OK に戻りました。応答したメッセージを削除しないと、アラームは承認の後も鳴り続けます。

### 承認の判定値が不正なとき

`--task-output` に `approved` がない、`true` / `false` 以外の値を渡した、`approvedBy` か `reason` がない（文字列でない、空である場合を含む）、のいずれかのとき、ワークフローは「ERROR: Quarantine Workflow Failed」を SNS で通知して終了します。ボリュームは隔離状態のままです。タスクトークンは使用済みなので、同じ実行では承認をやり直せません。次の「手動復旧」で戻します。渡した値は、元のイベントを残したまま `approval` に保存されます。復旧や FlexClone の作成が失敗したときも、同じ通知が出ます。復旧の失敗には、記録した policy がない、その policy がもうない、ボリュームが隔離用でも記録した名前でもない policy を使っている、が含まれ、どれも export policy を変更しません。
The workflow publishes "ERROR: Quarantine Workflow Failed" through SNS and ends when `--task-output` has no `approved`, a value other than `true` or `false`, or no `approvedBy` or `reason` (including a value that is not a string or is empty). The volume stays quarantined. The task token is spent, so the same execution cannot take the approval again; restore with "Manual recovery" below. The value you sent is kept in `approval`, next to the original event. A failed restore or FlexClone creation gives the same notification. A restore fails when no policy was recorded, the recorded policy no longer exists, or the volume uses a policy that is neither the quarantine policy nor the recorded name, and none of these changes the export policy.

### 手動復旧 (ワークフロー外)

Step Functions を経由せず直接復旧する場合:

```bash
# 1. Secrets Manager から認証情報を取得
CREDS=$(aws secretsmanager get-secret-value \
  --secret-id fsxn-cyber-resilience-fsxadmin \
  --query 'SecretString' --output text)
FSX_USER=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['username'])")
FSX_PASS=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['password'])")

# 2. 認証情報をコマンドラインに渡さず、権限 600 の一時ファイルに置く
umask 077
NETRC_TMP=$(mktemp)
printf 'machine <management-ip> login %s password %s\n' "$FSX_USER" "$FSX_PASS" > "$NETRC_TMP"

# 3. 隔離前の policy の名前と、ボリュームの UUID を確かめる
#    名前は、承認キューのメッセージの event.quarantine.originalExportPolicy か、Step Functions の実行履歴の RestrictExportPolicy の出力にある
#    ボリュームの UUID は、同じ出力の volumeUuid。いまの policy は、次の GET の nas.export_policy.name で読む（隔離中なら fsxn-quarantine-deny-all）
curl -k --netrc-file "$NETRC_TMP" \
  "https://<management-ip>/api/storage/volumes/<volume-uuid>?fields=name,nas.export_policy"
# 4. ボリュームを記録した policy へ付け替える。fsxn-quarantine-deny-all のルールは変更しない（他の隔離中のボリュームが使う）
#    -k は証明書を検証しない。<management-ip> の代わりに管理エンドポイントの DNS 名へ接続し、-k の代わりに --cacert bundle-<aws-region>.pem を使うと検証できる
#    （2026-12-08 に curl で確認。名前の合わない接続は、同じバンドルでも証明書の検査で失敗した）
#    記録した名前がないときは、業務の担当に、隔離の前にボリュームが使っていた policy を確認してから、名前を入れる
curl -k --netrc-file "$NETRC_TMP" \
  -X PATCH "https://<management-ip>/api/storage/volumes/<volume-uuid>" \
  -H "Content-Type: application/json" \
  -d '{"nas":{"export_policy":{"name":"<original-export-policy>"}}}'
# 5. 一時ファイルを消す
rm -f "$NETRC_TMP"
```

> **重要**: 認証情報は必ず Secrets Manager から取得すること。スクリプトやコマンド履歴にパスワードを残さない。上の `fsxn-cyber-resilience-fsxadmin` は既定の名前で、対象のファイルシステムのシークレットとは限らない。使う前に、シークレットのタグ `FileSystemId` と説明で、対象のファイルシステムのものか確かめる。
