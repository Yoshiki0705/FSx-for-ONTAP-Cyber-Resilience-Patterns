# FSx for ONTAP のポスト量子暗号対応 / Post-Quantum Cryptography for FSx for ONTAP

Amazon FSx for NetApp ONTAP（以下 FSx for ONTAP）のデータを、将来の量子コンピュータによる解読から守るために、いま何が使えて、何を確認し、何を追跡するかをまとめる。2026-12-31 に AWS と NetApp の文書を全文で読み、ap-northeast-1 の検証用ファイルシステムで通信を 1 回ずつ測った結果を含む。ここに書くのは技術的な現状で、規制への適合判断ではない。

This page summarizes what Amazon FSx for NetApp ONTAP (FSx for ONTAP) offers today against future quantum attacks on stored and transmitted data, what to check, and what to keep watching. It rests on AWS and NetApp documents read in full on 2026-12-31 and on single measurements against a verification file system in ap-northeast-1. It describes the technical position and is not a regulatory compliance judgment.

出典の区分は 4 つ。文書記載（AWS または NetApp の文書にある）、1 回実測（この環境で 1 回測った。再現は未確認）、推測（プロトコルの設計からの推論）、未確認（調べていない、または調べられなかった）。

Source labels: Documented (stated in an AWS or NetApp document), Measured once (measured once in this environment; not repeated), Hypothesis (inferred from the protocol design), Not checked (not examined, or could not be examined).

## 結論 / Conclusion

- 保存データの暗号化は AES-256 で、FSx が受け付ける KMS キーは対称キーだけである。AWS は、256 ビット対称暗号で保護された保存データは再暗号化や鍵の変更が要らないとしている（文書記載）。量子コンピュータの影響を受けるのは、公開鍵暗号で鍵を確立する通信と、デジタル署名である。
- クライアントから AWS の API エンドポイントへの TLS は、ハイブリッド鍵交換 X25519MLKEM768 で確立した。FSx、S3、KMS、Secrets Manager、STS、AWS Backup、CloudTrail の 7 エンドポイントと、FSx for ONTAP S3 Access Points 経由の `ListObjects`（CloudTrail の `tlsDetails.keyExchange`）、ONTAP 9.19.1P4D3 の REST API で確認した（1 回実測）。クライアントの TLS スタックが対応していることが前提になる。
- ONTAP の SSH は、ML-KEM を含む鍵交換を提示せず、`ecdh-sha2-nistp256` で確立した（1 回実測）。ONTAP の管理用証明書の署名は ECDSA P-384 で、認証は従来の暗号のままである。
- NFS、SMB、iSCSI のデータ経路について、FSx for ONTAP のガイドは Nitro ベース暗号化、Kerberos、SMB 暗号化、IPsec を説明しているが、鍵の確立方式のポスト量子対応には触れていない。ONTAP 9.17.1 以降は IPsec のポスト量子事前共有鍵（PPK）を文書に載せている。FSx for ONTAP での動作は未確認。各方式の条件は、FSx-for-ONTAP-Adoption-Playbook の[転送時暗号化の整理](#関連する記録--related-records)にある。
- ONTAP のポスト量子 SSL は、SSL の FIPS モードが無効のときだけ使われる（文書記載）。FIPS を有効にする要件がある環境では、この 2 つはトレードオフになる。FSx for ONTAP の `fsxadmin` ロールには `security config modify` があるが（9.18.1P6 のカタログ）、FIPS を切り替えて測ってはいない。
- 追跡は `scripts/pqc_watch.py` と週次の GitHub Actions で自動化した。変更があると Issue が立つ。

- Encryption at rest is AES-256, and FSx accepts only symmetric KMS keys. AWS states that data at rest protected with 256-bit symmetric cryptography needs no re-encryption or key change (Documented). Quantum computers threaten key establishment based on public-key cryptography, and digital signatures.
- TLS from a client to AWS API endpoints negotiated the hybrid key exchange X25519MLKEM768. This held for seven endpoints (FSx, S3, KMS, Secrets Manager, STS, AWS Backup, CloudTrail), for a `ListObjects` call through an FSx for ONTAP S3 Access Point (CloudTrail `tlsDetails.keyExchange`), and for the ONTAP 9.19.1P4D3 REST API (Measured once). The client's TLS stack must support it.
- ONTAP SSH did not offer a key exchange that includes ML-KEM and negotiated `ecdh-sha2-nistp256` (Measured once). The ONTAP management certificate is signed with ECDSA P-384, so authentication still uses classical cryptography.
- For NFS, SMB and iSCSI, the FSx for ONTAP guide describes Nitro-based encryption, Kerberos, SMB encryption and IPsec, and does not mention post-quantum support for key establishment. ONTAP 9.17.1 and later document post-quantum pre-shared keys (PPKs) for IPsec. Behavior on FSx for ONTAP is Not checked. The conditions of each method are in the FSx-for-ONTAP-Adoption-Playbook [in-transit encryption note](#関連する記録--related-records).
- ONTAP's post-quantum SSL is used only while SSL FIPS mode is disabled (Documented). Where a requirement mandates FIPS mode, the two are a trade-off. The `fsxadmin` role on FSx for ONTAP includes `security config modify` (9.18.1P6 catalog), but switching FIPS mode and measuring was not done.
- Tracking is automated with `scripts/pqc_watch.py` and a weekly GitHub Actions run. A change opens an Issue.

## 背景 / Background

「収集して後で解読する」攻撃（harvest now, decrypt later）は、いま盗聴した通信を、将来の量子コンピュータで解読する。守る対象は、公開鍵暗号（ECDH や RSA）で共有鍵を作る通信である。AES-256 のような対称暗号は、現在の業界の見解では対策が要らないとされ、AWS もこの前提で保存データの再暗号化をしない方針を示している。AWS の移行は、公開エンドポイントへの TLS、長期の署名鍵、TLS 証明書の署名の順に進む。AWS は、一部の機能を利用者の操作なしで有効にし、他はクライアントの更新や設定を求める（責任共有）。

A "harvest now, decrypt later" attacker records traffic today and decrypts it once a quantum computer is available. What needs protection is any traffic whose shared key was created with public-key cryptography (ECDH, RSA). Symmetric ciphers such as AES-256 are, on the current industry view, not at risk, and AWS plans no re-encryption of data at rest on that basis. AWS migrates in this order: TLS to public endpoints, long-lived signing keys, then signatures in TLS certificates. Some features are enabled without customer action and others need client updates or configuration (shared responsibility).

AWS が自社ページで挙げる各国の期限は次のとおり（2026-12-31 に読んだ。自組織に当てはまる要件は、所管の規制当局に確認する）。

The deadlines AWS lists on its own page are below (read 2026-12-31; confirm the requirements that apply to your organization with your regulator).

| 地域・機関 / Jurisdiction | 期限 / Timeline |
|---|---|
| 米国 NIST IR 8547（初期公開草案）/ US NIST IR 8547 (initial public draft) | 従来の公開鍵アルゴリズムを 2030 年までに非推奨、2035 年以降は不可 / Deprecate traditional public-key algorithms by 2030, disallow after 2035 |
| EU（欧州委員会の勧告）/ EU Commission recommendation | 10 年間秘匿が要るデータを扱う高リスクのシステムは 2030 年まで、他は 2035 年まで / High-risk systems (data to stay private for 10 years) by 2030, everything else by 2035 |
| 英国 NCSC / UK NCSC | 暗号の棚卸しを 2028 年、優先システムの移行を 2031 年、全体を 2035 年 / Discovery by 2028, high-priority systems by 2031, complete by 2035 |
| ドイツ BSI / Germany BSI | ハイブリッド方式を推奨。高リスクのシステムは 2030 年まで、2031 年以降は従来暗号を使わない / Hybrid recommended; high-risk systems by 2030, no traditional cryptography after 2031 |
| フランス ANSSI / France ANSSI | 機微なデータを扱う製品は 2027 年まで、市場の全製品は 2030 年から / Products handling sensitive data by 2027, all products on the market from 2030 |
| オーストラリア ASD / Australia ASD | 2030 年までに従来の公開鍵暗号の使用をやめる / No ongoing use of traditional asymmetric cryptography by 2030 |
| カナダ / Canada | 政府機関向け。公開ネットワーク上の「収集して後で解読」に弱い優先システムは 2031 年末まで、残りは 2035 年末まで / For government departments: priority systems exposed to harvest-now-decrypt-later by end of 2031, the rest by end of 2035 |

## NetApp の公開資料が述べる範囲 / What NetApp's Public Materials Cover

NetApp の発表ページは本文が 2 文で、詳細はブログへのリンクにある。2026-12-31 にブラウザで次の 4 点を全文で読んだ（スクリプトからは www.netapp.com が HTTP 403 を返す。PDF は `assets.netapp.com` の実体の URL なら取得できる）。

The NetApp announcement page has two sentences of body text and a link to a blog post. On 2026-12-31 four items were read in full in a browser (www.netapp.com returns HTTP 403 to scripts; the PDFs can be fetched from their `assets.netapp.com` URLs).

| 資料 / Material | 述べていること / What it states | 述べていないこと / What it leaves out |
|---|---|---|
| 発表ページ / Announcement page | 保存データの PQC が NIST の PQC アルゴリズムに準拠した、という 2 文 / Two sentences: PQC for at-rest data complies with NIST PQC algorithms | 対象の製品、リリース、機能 / Product, release, feature |
| ブログ（2025-04-14）/ Blog (2025-04-14) | 保存データと転送中データの両方で NIST 準拠の PQC アルゴリズムを「発表」。保存データは「量子耐性の鍵で再暗号化」、転送中は TLS 鍵交換の PQC 化と説明 / Announces NIST-compliant PQC algorithms for data at rest and in flight; describes at rest as re-encrypting with quantum-resistant keys, in flight as PQC key exchange in TLS | 実装した ONTAP のリリース、機能ごとのアルゴリズム、FSx for ONTAP への適用 / The ONTAP release, the algorithm per feature, applicability to FSx for ONTAP |
| ソリューション概要 SB-3952（2025、日本語 PDF）/ Solution brief SB-3952 (2025, Japanese PDF) | ファイルとブロックの NetApp 組み込み暗号化が NIST 2024 の PQC 規格に準拠すると述べ、AES-256 の透過的ディスク暗号化と FIPS 140-2 レベル 2 の自己暗号化ドライブに言及。アルゴリズムは Crystals-Kyber、Crystals-Dilithium と書く（標準化前の名称）/ States that NetApp built-in encryption for file and block complies with the NIST 2024 PQC standards, mentions AES-256 transparent disk encryption and FIPS 140-2 level 2 self-encrypting drives, and names Crystals-Kyber and Crystals-Dilithium (pre-standard names) | 同上 / Same |
| Futurum Group の市場概況（2025-04、NetApp が配布）/ Futurum Group market brief (2025-04, distributed by NetApp) | AES-256 は量子耐性があるとされ低リスク、リスクは公開鍵暗号と、外部鍵管理サーバーの認証鍵にあると述べる / Treats AES-256 as low risk and places the risk in public-key cryptography and the authentication keys of an external key manager | NetApp の製品の記述はない / No NetApp product is described |

この表から言えるのは、NetApp が PQC への取り組みを公表していること、製品の範囲と実装の詳細は資料に書かれていないことである。実装の根拠には、リリースと機能を名指しする ONTAP のドキュメント（9.17.1 の IPsec PPK、9.18.1 の SSL の ML-KEM、ML-DSA、SLH-DSA）を使う。ブログの「保存データを再暗号化する」と、AWS が示す「AES-256 の保存データに変更は不要」は、説明の方針が異なる。FSx for ONTAP の保存時暗号化は AWS KMS の対称キーが担うので、AWS の文書を採用し、NetApp の資料との関係は NetApp に確認する（未確認事項の表）。

What the table supports: NetApp has published its PQC work, and the materials do not give the product scope or implementation detail. For implementation evidence this page uses the ONTAP documents that name a release and a feature (IPsec PPK in 9.17.1, ML-KEM, ML-DSA and SLH-DSA for SSL in 9.18.1). The blog's "re-encrypt data at rest" and AWS's "no change needed for AES-256 data at rest" differ in approach. Encryption at rest on FSx for ONTAP rests on AWS KMS symmetric keys, so this page follows the AWS documents and puts the relation to NetApp's materials to NetApp (see the open items).

## 区間ごとの現状 / Status by Path

読み方: 「公開鍵への依存」は、その区間で共有鍵を作る方式が公開鍵暗号かどうか。右の 2 列に現状と区分を書く。測定の条件は「測定」の節にある。

How to read: "Public-key dependence" is whether the shared key on that path is created with public-key cryptography. The last two columns give the status and its label. Measurement conditions are in the "Measurements" section.

| 区間 / Path | 公開鍵への依存 / Public-key dependence | 現状 / Status | 区分 / Label |
|---|---|---|---|
| 保存データ（ファイルシステム、バックアップ）/ Data at rest (file system, backups) | なし（AES-256、対称キー）/ None (AES-256, symmetric keys) | 暗号化は自動で有効。KMS キーは対称キーだけを受け付ける。AWS は再暗号化を求めていない / Always encrypted; only symmetric KMS keys are accepted; AWS does not ask for re-encryption | 文書記載 / Documented |
| FSx、KMS、Secrets Manager、S3、AWS Backup などの API エンドポイント / API endpoints (FSx, KMS, Secrets Manager, S3, AWS Backup and others) | TLS 鍵交換 / TLS key exchange | 7 エンドポイントがハイブリッド X25519MLKEM768 を受け付けた。AWS の一覧は、FSx の行を「コントロールプレーンのエンドポイントで提供済み、クライアントの更新が必要」としている / Seven endpoints accepted hybrid X25519MLKEM768. AWS's service table lists the FSx row as launched on control-plane endpoints, with client updates required | 1 回実測 + 文書記載 / Measured once + Documented |
| FSx for ONTAP S3 Access Points（S3 API）/ FSx for ONTAP S3 Access Points (S3 API) | TLS 鍵交換 / TLS key exchange | S3 のガイドは、マルチリージョンアクセスポイントを除く全 S3 エンドポイントを挙げる。アクセスポイントのエイリアス経由の `ListObjects` が、CloudTrail で `X25519MLKEM768` と記録された（AWS CLI 2.38.3、awscrt 0.37.0）/ The S3 guide covers all S3 endpoints except Multi-Region Access Points. A `ListObjects` call through an access point alias was recorded as `X25519MLKEM768` in CloudTrail (AWS CLI 2.38.3, awscrt 0.37.0) | 1 回実測 + 文書記載 / Measured once + Documented |
| ONTAP REST API（HTTPS、管理）/ ONTAP REST API (HTTPS, management) | TLS 鍵交換、サーバー証明書の署名 / TLS key exchange, server-certificate signature | ONTAP 9.19.1P4D3（FIPS 無効）が、`X25519MLKEM768` のみを提示したクライアントと確立した。`SecP256r1MLKEM768` のみを提示した場合は handshake failure。証明書は ECDSA P-384 / ONTAP 9.19.1P4D3 (FIPS disabled) completed a handshake with a client offering only `X25519MLKEM768`. Offering only `SecP256r1MLKEM768` ended in handshake failure. The certificate is ECDSA P-384 | 1 回実測 / Measured once |
| ONTAP CLI（SSH）/ ONTAP CLI (SSH) | SSH 鍵交換 / SSH key exchange | サーバーの鍵交換一覧に ML-KEM を含む方式がなく、`ecdh-sha2-nistp256` で確立した。ホストのバナーは OpenSSH 9.9 / The server's key-exchange list had no ML-KEM method, and the session used `ecdh-sha2-nistp256`. The banner reported OpenSSH 9.9 | 1 回実測 / Measured once |
| NFS、SMB、iSCSI: Nitro ベース暗号化 / NFS, SMB, iSCSI: Nitro-based encryption | 鍵の確立方式は文書にない / Key-establishment method not stated | ガイドは AES-256 と述べ、同一リージョンの同一 VPC またはピアリングした VPC（Transit Gateway などの仮想ネットワーク機器を経由しない経路）で自動と述べる。ポスト量子の記述はない（FSx-for-ONTAP-Adoption-Playbook の整理と同じ読み）/ The guide says AES-256, automatic within the same Region in the same or a peered VPC (not through virtual network devices such as a transit gateway). It has no post-quantum wording (same reading as the FSx-for-ONTAP-Adoption-Playbook note) | 文書記載（ページに記述なし）/ Documented (page silent) |
| NFS、SMB: Kerberos、SMB 暗号化 / NFS, SMB: Kerberos, SMB encryption | Kerberos の通常の運用では対称鍵（証明書による初期認証を使う場合は公開鍵）/ Symmetric keys in normal Kerberos operation (public keys if certificate-based initial authentication is used) | SMB 暗号化は 128 ビットと 256 ビットで、クライアントが選ぶ。Kerberos の鍵設計から、TLS のような公開鍵による鍵交換は無いと考える / SMB encryption is 128 or 256 bit, chosen by the client. From the Kerberos key design, no TLS-style public-key exchange is expected | 推測 / Hypothesis |
| NFS over TLS（ONTAP 9.19.1）/ NFS over TLS (ONTAP 9.19.1) | TLS 鍵交換 / TLS key exchange | FSx-for-ONTAP-Adoption-Playbook は、9.19.1P4 の `fsxadmin` ロールでこの機能の権限が `none` だったと記録している。TLS 1.3 なので、権限が付けば ONTAP の TLS のポスト量子グループが論点になる / FSx-for-ONTAP-Adoption-Playbook records permission `none` for this feature in the `fsxadmin` role on 9.19.1P4. It is TLS 1.3, so the ONTAP TLS post-quantum groups would matter once a permission is granted | 1 回実測（Playbook）/ Measured once (Playbook) |
| NFS、SMB、iSCSI: IPsec / NFS, SMB, iSCSI: IPsec | IKEv2 の鍵交換（従来の DH/ECDH）/ IKEv2 key exchange (classical DH/ECDH) | ONTAP 9.17.1 以降は、PSK 認証にポスト量子 PSK（PPK、CLI の `-ppk-identity`）を使える。FSx for ONTAP の PSK 設定ページは PPK に触れていない。`fsxadmin` と `vsadmin` のロールに `security ipsec policy` がある（9.18.1P6 のカタログ。パラメータの有無は載らない）。IKEv2 の ML-KEM は IETF が RFC Editor の待ち行列にある段階で、ONTAP の対応は文書にない / ONTAP 9.17.1 and later accept a post-quantum pre-shared key (PPK, `-ppk-identity` in the CLI) with PSK authentication. The FSx for ONTAP PSK page does not mention PPKs. The `fsxadmin` and `vsadmin` roles include `security ipsec policy` (9.18.1P6 catalog, which lists commands, not parameters). IKEv2 ML-KEM is in the IETF RFC Editor queue; ONTAP support is not documented | ONTAP 側は文書記載、FSx for ONTAP 上は未確認 / Documented for ONTAP; Not checked on FSx for ONTAP |
| オンプレミスから VPC への経路（Site-to-Site VPN、Direct Connect）/ On-premises to VPC (Site-to-Site VPN, Direct Connect) | IKEv2 の鍵交換 / IKEv2 key exchange | AWS の一覧は、Site-to-Site VPN が IKEv2 の追加鍵交換（方式 35〜37 の ML-KEM）を選べる、Direct Connect は API エンドポイントがハイブリッド鍵交換に対応済みで MACsec の設定は更新済みのクライアントで行う、としている / AWS's table says Site-to-Site VPN can use an additional IKEv2 key exchange (ML-KEM, methods 35 to 37), and that Direct Connect API endpoints support hybrid key exchange, with MACsec configured using updated clients | 文書記載 / Documented |
| SnapMirror、クラスターピアリング、リージョン間のバックアップコピー / SnapMirror, cluster peering, cross-Region backup copy | ONTAP のクラスター間通信は TLS または IPsec を選べる（AWS のブログ）/ ONTAP intercluster traffic can use TLS or IPsec (AWS blog) | リージョン間の AWS ネットワークは物理層で暗号化される（AWS ガイド）。ONTAP のクラスター間通信と AWS Backup のコピーについて、ポスト量子の記述は読んだページにない / AWS says traffic between Regions is encrypted at the physical layer. The pages read have no post-quantum wording for ONTAP intercluster traffic or AWS Backup copies | 未確認 / Not checked |
| 署名（ONTAP 管理証明書、IPsec の証明書認証、このリポジトリの来歴証明）/ Signatures (ONTAP management certificate, IPsec certificate authentication, this repository's provenance) | デジタル署名 / Digital signature | AWS は、公開信頼の証明書へのポスト量子署名は業界の標準化と相互運用の確認を待つとし、KMS と AWS Private CA は ML-DSA を提供する。ONTAP 管理証明書は ECDSA P-384 を測った。IPsec の証明書認証と来歴証明の署名方式は従来型と推測する / AWS says post-quantum signatures in publicly trusted certificates wait for industry standards and interoperability work, while KMS and AWS Private CA offer ML-DSA. The ONTAP management certificate measured as ECDSA P-384. IPsec certificate authentication and provenance signatures are assumed to be classical | 推測 / Hypothesis |

## 測定 / Measurements

すべて 2026-12-31 に 1 回ずつ。ばらつきは測っていないので、一般化しない。

All run once on 2026-12-31. Variance was not measured, so do not generalize.

| 項目 / Item | 条件 / Condition |
|---|---|
| クライアント / Client | macOS、OpenSSL 4.1.0、OpenSSH 10.3p1、AWS CLI 2.38.3（awscrt 0.37.0）/ macOS, OpenSSL 4.1.0, OpenSSH 10.3p1, AWS CLI 2.38.3 (awscrt 0.37.0) |
| 対象 / Target | ap-northeast-1 の検証用ファイルシステム（第 1 世代 Single-AZ、ONTAP 9.19.1P4D3、`/api/security` の `fips.enabled` が `false`、IPsec 無効）/ A verification file system in ap-northeast-1 (first generation, Single-AZ, ONTAP 9.19.1P4D3, `fips.enabled` is `false` at `/api/security`, IPsec disabled) |
| AWS の API エンドポイント / AWS API endpoints | `openssl s_client -tls1_3 -groups X25519MLKEM768` で、ハイブリッドのみを提示。確立しなければ `-groups X25519` の対照を実行。`python3 scripts/pqc_watch.py probe` が同じ手順を実行する / Offered only the hybrid group; if it failed, ran a `-groups X25519` control. `python3 scripts/pqc_watch.py probe` runs the same steps |
| S3 Access Points / S3 Access Points | アクセスポイントのエイリアスに `aws s3api list-objects-v2 --max-keys 1` を 1 回実行し、約 5 分後に CloudTrail の S3 データイベント（リソース種別 `AWS::FSx::Volume`）の `tlsDetails` を読んだ / Ran `aws s3api list-objects-v2 --max-keys 1` once against an access point alias and read `tlsDetails` in the CloudTrail S3 data event (resource type `AWS::FSx::Volume`) about five minutes later |
| ONTAP REST / ONTAP REST | Session Manager のポートフォワード経由で、管理エンドポイントの 443 に `openssl s_client` を実行。この接続では認証情報を送っていない。`/api/security` の読み取りは別の 1 回の GET / `openssl s_client` against port 443 of the management endpoint through a Session Manager port forward. No credentials were sent on that connection. The `/api/security` read was a separate single GET |
| ONTAP SSH / ONTAP SSH | 同様にポート 22 へ `ssh -vv` を実行し、`PreferredAuthentications=none` で鍵交換のあとに終了 / `ssh -vv` to port 22 the same way, with `PreferredAuthentications=none`, stopping after key exchange |

AWS のページとの突き合わせ: AWS の一覧は、FSx の CloudTrail について「TLS バージョンと暗号スイートを記録し、鍵交換は近日対応」としている。S3 は `tlsDetails.keyExchange` を記録する。

Cross-check with AWS pages: the AWS table says CloudTrail records the TLS version and cipher suite for FSx, with key exchange coming soon. S3 records `tlsDetails.keyExchange`.

## 対応 / Actions

利用者側で今できること、方式の選び方を示す。FSx for ONTAP のファイルシステム側の設定変更は含まない。

What to do on the customer side now, and how to choose a method. None of it changes the file system's configuration.

### いま行えること / What You Can Do Now

1. クライアントの TLS スタックを確認する。AWS SDK ごとの条件は AWS の「Enabling hybrid post-quantum TLS」にある。Node.js は v22.20 と v24.9.0 以降、Go は 1.24 以降、Java v2 の CRT クライアントは 2.35.11 以降が既定で有効。Python、C++ の libcurl、ONTAP REST を呼ぶ自作クライアントは、システムの OpenSSL が 3.5 以降のときに有効になる。
2. 有効になったかを CloudTrail で確かめる。S3 と KMS と Secrets Manager は `tlsDetails.keyExchange` が `X25519MLKEM768` または `SecP256r1MLKEM768` なら成功。FSx の API は、AWS が記録の追加を予告している段階。
3. 経路上のプロキシ、ファイアウォール、ディープパケットインスペクションを試す。ハイブリッド鍵交換は ClientHello が大きく、通らない機器がある（S3 のガイドが同じ注意を書いている）。接続のタイムアウトも見直す。
4. 10 年以上秘匿が要るデータで、信頼できない網を通るクライアントには、ポスト量子の経路を選ぶ。選び方は下の表。
5. ONTAP の管理（REST、SSH）は VPC 内に閉じる。SSH は ML-KEM を使わないため、踏み台と Session Manager を経由し、インターネットから直接到達させない。
6. FIPS モードの要否を、規制の要件から決める。FIPS 無効の既定のままなら、ONTAP の REST はポスト量子の鍵交換を受け付ける。
7. 保存データの KMS キーは対称キーのままにする。ポスト量子のための再暗号化は、AWS の方針では不要。

1. Check the client TLS stack. Conditions per AWS SDK are in AWS's "Enabling hybrid post-quantum TLS". It is on by default in Node.js v22.20 and v24.9.0 or later, Go 1.24 or later, and the Java v2 CRT client 2.35.11 or later. Python, C++ with libcurl, and your own clients that call the ONTAP REST API get it when the system OpenSSL is 3.5 or later.
2. Confirm it in CloudTrail. For S3, KMS and Secrets Manager, `tlsDetails.keyExchange` of `X25519MLKEM768` or `SecP256r1MLKEM768` means success. For the FSx API, AWS says the field is coming.
3. Test the path through proxies, firewalls and deep packet inspection. The hybrid ClientHello is larger and some devices drop it (the S3 guide gives the same warning). Revisit connection timeouts.
4. For data that must stay confidential for 10 years or more and is reached by clients over untrusted networks, choose a post-quantum path. The table below shows how.
5. Keep ONTAP management (REST, SSH) inside the VPC. SSH did not use ML-KEM, so go through a bastion and Session Manager rather than exposing it to the internet.
6. Decide on FIPS mode from the regulatory requirement. With the default (FIPS disabled), the ONTAP REST API accepted the post-quantum key exchange.
7. Keep KMS keys for data at rest symmetric. Per AWS's position, no re-encryption is needed for post-quantum purposes.

### 通信方式の選び方 / Choosing an In-Transit Method

| 状況 / Situation | 選択肢 / Option | トレードオフ / Trade-off |
|---|---|---|
| クライアントが同一 VPC またはピアリングした VPC の対応する EC2 / Client is a supported EC2 instance in the same or a peered VPC | Nitro ベース暗号化 / Nitro-based encryption | ネットワーク性能への影響なし。鍵の確立方式のポスト量子対応は文書にない / No network performance impact; key-establishment post-quantum support is not documented |
| Active Directory に参加した SVM、NFS または SMB / AD-joined SVM, NFS or SMB | Kerberos、SMB 暗号化 / Kerberos, SMB encryption | ソフトウェア処理の分だけ性能に影響。公開鍵の鍵交換が無いと考えるのは推測 / Software cost on throughput; the absence of public-key exchange is a hypothesis |
| 上記に当てはまらない NFS、SMB、iSCSI / NFS, SMB, iSCSI where neither applies | IPsec（PSK、ONTAP 9.17.1 以降は PPK、または証明書）/ IPsec (PSK, PPK on ONTAP 9.17.1 and later, or certificates) | ソフトウェア処理の分だけ性能に影響。PPK は FSx for ONTAP で未確認、証明書認証の署名は従来型 / Software cost on throughput; PPK not checked on FSx for ONTAP; certificate signatures are classical |
| オンプレミスから VPC / On-premises to a VPC | Site-to-Site VPN の ML-KEM 追加鍵交換、Direct Connect + MACsec / Site-to-Site VPN with additional ML-KEM key exchange, Direct Connect with MACsec | VPN は IKEv2 と対応するカスタマーゲートウェイが前提 / The VPN needs IKEv2 and a compatible customer gateway |
| S3 API 経由 / Through the S3 API | S3 Access Points をハイブリッド TLS 対応のクライアントで呼ぶ / Call S3 Access Points from a client with hybrid TLS | クライアント側の更新が必要 / Needs client updates |

## 追跡の仕組み / Tracking Mechanism

AWS、NetApp、IETF、NIST の更新を、人が見に行かなくても拾う。構成は次のとおり。

The mechanism picks up AWS, NetApp, IETF and NIST updates without anyone visiting the pages. Its parts are below.

| 部品 / Part | 役割 / Role |
|---|---|
| `docs/agent/pqc-watchlist.json` | 監視するページと、各ページから拾う正規表現、変更が触れるこの文書の箇所、TLS プローブの対象。ページを足すときはここだけを編集する / The pages to watch, the regular expressions applied to each, the part of this document a change touches, and the TLS probe targets. Edit only this file to add a page |
| `docs/agent/pqc-observations.json` | 最後に承認した状態。`accept` だけが書く / The last accepted state. Only `accept` writes it |
| `scripts/pqc_watch.py` | `check`（差分の報告）、`accept`（基準の更新）、`probe`（TLS のハイブリッド鍵交換）、`validate`（オフライン検証）/ `check` (report differences), `accept` (update the baseline), `probe` (hybrid TLS key exchange), `validate` (offline check) |
| `.github/workflows/pqc-watch.yml` | 毎週月曜に `check` を実行し、差分または読み取りの失敗があれば Issue を作る。開いている Issue があれば、コメントを足す / Runs `check` every Monday and opens an Issue on a difference or a read failure; if one is already open, it adds a comment |
| `scripts/launchd/pqc-watch-weekly.sh` | 手元の Mac で `check --probe` を実行する任意の仕組み。GitHub のランナーの OpenSSL は 3.5 より古く、ハイブリッド鍵交換を提示できないため、プローブはここで行う / An optional local run of `check --probe`. The GitHub runner's OpenSSL is older than 3.5 and cannot offer the hybrid exchange, so the probe runs here |

差分の Issue が立ったときの手順:

1. Issue の報告にあるページを全文で読む。検索結果の抜粋を出典にしない。
2. この文書の該当する行を、JA と EN を同じ変更で直す。区分（文書記載、1 回実測、推測、未確認）を更新する。ベンダーの制約や非対応の記述を足すときは、`docs/agent/evidence-ledger.json` に登録して `[E-nnn]` を付ける。
3. 測れるものは測り直す（`python3 scripts/pqc_watch.py probe`、ONTAP の REST と SSH は下の手順）。
4. `python3 scripts/pqc_watch.py accept` を実行し、`docs/agent/pqc-observations.json` の差分を確認して一緒にコミットする。
5. `make test` を通す。

When a difference Issue appears:

1. Read each page named in the report in full. A search snippet is not a source.
2. Update the matching rows of this document, JA and EN in the same change, and update the labels (Documented, Measured once, Hypothesis, Not checked). When adding a statement about a vendor limitation or missing support, register it in `docs/agent/evidence-ledger.json` and cite `[E-nnn]`.
3. Re-measure what can be measured (`python3 scripts/pqc_watch.py probe`; for the ONTAP REST API and SSH, the steps below).
4. Run `python3 scripts/pqc_watch.py accept`, review the diff of `docs/agent/pqc-observations.json`, and commit it with the document.
5. Pass `make test`.

ONTAP の REST と SSH の測り直し（管理エンドポイントは VPC 内からのみ到達する。踏み台の Session Manager でポートフォワードする）:

Re-measuring the ONTAP REST API and SSH (the management endpoint is reachable only inside the VPC; forward the port through a bastion with Session Manager):

```bash
aws ssm start-session --target <bastion-instance-id> \
  --document-name AWS-StartPortForwardingSessionToRemoteHost \
  --parameters host=<management-endpoint-dns>,portNumber=443,localPortNumber=18443
echo | openssl s_client -brief -connect localhost:18443 -servername <management-endpoint-dns> \
  -tls1_3 -groups X25519MLKEM768 2>&1 | grep -E "Negotiated|alert"
```

SSH は `portNumber=22` で転送し、`ssh -vv -p <local-port> -o PreferredAuthentications=none <user>@localhost true` の `kex: algorithm:` の行を読む。

For SSH, forward `portNumber=22` and read the `kex: algorithm:` line of `ssh -vv -p <local-port> -o PreferredAuthentications=none <user>@localhost true`.

### 追跡の限界 / Limits of the Tracking

- AWS の What's New のフィードは直近の約 100 件で、数週間分である。週次の実行が数週間止まると、その間の項目を取りこぼす。
- 抽出は正規表現で、ページの構成が大きく変わると一致が 0 件になる。0 件になった場合も差分として報告される。
- NetApp の発表ページとブログは、スクリプトからの取得が HTTP 403 で拒否される（2026-12-31）。ブラウザで読む。この 2 つは任意扱いで、読めなくても失敗にしない。PDF 2 本は実体の URL のハッシュを比べ、変わったときだけ報告する。
- TLS プローブは OpenSSL 3.5 以降が要る。ONTAP の REST と SSH は VPC 内からの手動測定で、自動化していない。
- 差分の検出は、文書の更新を保証しない。Issue を閉じる前に、文書と基準の両方を更新する。

- The AWS What's New feed holds about the latest 100 items, a few weeks. If the weekly run stops for several weeks, items from that gap are missed.
- Extraction uses regular expressions. When a page is restructured, matches can drop to zero; that also appears as a difference.
- The NetApp announcement page and blog refuse scripts with HTTP 403 (2026-12-31). Read them in a browser. Both are optional, so a read failure does not fail the run. The two PDFs are compared by hash of their real URLs and reported only when they change.
- The TLS probe needs OpenSSL 3.5 or later. The ONTAP REST and SSH measurements are manual from inside the VPC and are not automated.
- Detecting a difference does not update the document. Before closing an Issue, update both the document and the baseline.

## 未確認事項 / Open Items

| 項目 / Item | 閉じ方 / How to close |
|---|---|
| FSx for ONTAP で IPsec の PPK（`-ppk-identity`）が使えるか。ONTAP の REST API で PPK を示すフィールド名は未特定（推測した名前は 400 で拒否されたが、これは不在の証拠にならない）/ Whether PPK (`-ppk-identity`) works on FSx for ONTAP. The REST field name for PPK is not identified (a guessed name returned 400, which is not evidence of absence) | 2026-12-31 に、FSx for ONTAP でこの設定がサポート対象かを AWS サポートへ問い合わせた。実機では、テスト用 SVM に IPsec ポリシーを作り、PPK 対応のクライアントと接続する。構成変更を伴うので、費用と後片付けを示して承認を得る / Asked AWS Support on 2026-12-31 whether this setting is supported on FSx for ONTAP. On a real system, create an IPsec policy on a test SVM and connect with a PPK-capable client. It changes configuration, so get approval with cost and cleanup first |
| SSL の FIPS モードを FSx for ONTAP で切り替えられるか。有効にしたときにポスト量子グループが使われなくなるか / Whether SSL FIPS mode can be switched on FSx for ONTAP, and whether the post-quantum groups stop once it is on | 2026-12-31 に、FSx for ONTAP で FIPS モードの変更がサポート対象かを AWS サポートへ問い合わせた。実機では、`security config show` で現状を読み、変更は検証用で 1 回測る。承認を得てから / Asked AWS Support on 2026-12-31 whether changing FIPS mode is supported on FSx for ONTAP. On a real system, read the state with `security config show` and measure a change once on a test system, with approval |
| Nitro ベース暗号化の鍵の確立方式 / Key-establishment method of Nitro-based encryption | EC2 のドキュメントを全文で読む。記載がなければ、AWS サポートへドキュメントの明確化を依頼する（承認を得てから）/ Read the EC2 documentation in full. If silent, ask AWS Support for a documentation clarification (after approval) |
| SnapMirror のクラスター間通信と AWS Backup のコピーのポスト量子対応 / Post-quantum position of SnapMirror intercluster traffic and AWS Backup copies | ONTAP のクラスターピアリングの暗号化方式の文書を全文で読む。2 つのファイルシステム間で TLS の鍵交換を 1 回測る / Read the ONTAP cluster-peering encryption documents in full; measure the TLS key exchange once between two file systems |
| このリポジトリが使う Lambda ランタイムの OpenSSL。ONTAP REST を呼ぶとき、ハイブリッドを提示できるか / OpenSSL in the Lambda runtimes this repository uses, and whether they can offer the hybrid exchange when calling the ONTAP REST API | ランタイム内で `python -c "import ssl; print(ssl.OPENSSL_VERSION)"` を実行する / Run `python -c "import ssl; print(ssl.OPENSSL_VERSION)"` inside the runtime |
| NetApp の PQC 発表が指す ONTAP のリリースと機能、FSx for ONTAP への適用、保存データの「再暗号化」の意味 / Which ONTAP release and feature NetApp's PQC announcement refers to, whether it applies to FSx for ONTAP, and what "re-encrypt data at rest" means | NetApp へ、対象のリリース・機能・アルゴリズムを問い合わせる（資料の範囲は上の節）/ Ask NetApp for the release, feature and algorithm (the scope of the materials is in the section above) |
| FSx for ONTAP のデータ経路（NFS、SMB、iSCSI）の PQC 対応が、AWS の公開文書に書かれていない（2026-12-31 に転送時暗号化のページと PQC のサービス別一覧を全文で読んだ）/ The PQC status of the FSx for ONTAP data paths (NFS, SMB, iSCSI) is not in AWS's public documents (the in-transit encryption page and the PQC service table, read in full on 2026-12-31) | 2026-12-31 に AWS サポートへ、暗号化方式ごとの鍵の確立方式の PQC 対応をユーザーガイドか PQC のサービス別一覧に載せること、対応しない方式では利用者が PQC を使う手段を載せること、をドキュメント改善と機能改善の要望として出した。反映の時期は公表されていない。2 つのページは `scripts/pqc_watch.py` が毎週読み、変わると Issue が立つ / Filed documentation and feature requests with AWS Support on 2026-12-31: state per encryption method whether key establishment supports PQC in the user guide or the PQC service table, and for methods that do not, how customers can use PQC. No timeline is published. `scripts/pqc_watch.py` reads both pages weekly and opens an Issue when they change |

## 関連する記録 / Related Records

- FSx-for-ONTAP-Adoption-Playbook: [転送時暗号化の方式ごとの条件と、保存時の暗号化](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/4457ec217f9063ba4fa1c34295c228169b8e0d55/docs/ja/domains/security-governance/notes/what-the-platform-gives-and-what-stays-yours.md)（Nitro、Kerberos、SMB 暗号化、IPsec。NFS over TLS の権限の記録を含む）。
- FSx-for-ONTAP-Adoption-Playbook: [ONTAP のリリースごとの機能と FSx for ONTAP での確認状況](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/4457ec217f9063ba4fa1c34295c228169b8e0d55/docs/ja/reference/ontap-release-features-and-fsx-for-ontap.md)。この文書の測定の前は、SSL のポスト量子アルゴリズムと IPsec の PPK を「未確認」としている。この文書の測定で、前者は管理エンドポイントについて 1 回確認した（ONTAP 9.19.1P4D3）。
- FSx-for-ONTAP-Adoption-Playbook: [管理面の保護と FIPS、TLS](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/4457ec217f9063ba4fa1c34295c228169b8e0d55/docs/ja/domains/security-governance/notes/admin-plane-protection-depends-on-several-controls.md)。
- FSx-for-ONTAP-Adoption-Playbook: [プロトコルや AWS サービスからの利用の実測記録の所在](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/4457ec217f9063ba4fa1c34295c228169b8e0d55/docs/ja/reference/verification-evidence-locator.md)。この所在マップは、レイクハウスや S3 のサイズ境界などの実測を指しており、IPsec の鍵交換や PPK の記録は含まない。IPsec の記録はこのリポジトリのコマンドカタログにあるコマンドの有無だけである <!-- spoke-checked: protocol -->。
- このリポジトリの ONTAP 9.18.1P6 のロールとコマンドのカタログ: [`fsx-ontap-9.18.1P6-roles.tsv`](../ontap-native/data/fsx-ontap-9.18.1P6-roles.tsv)、[`fsx-ontap-9.18.1P6-cli-user-capability.tsv`](../ontap-native/data/fsx-ontap-9.18.1P6-cli-user-capability.tsv)。

- FSx-for-ONTAP-Adoption-Playbook: [conditions per in-transit method, and encryption at rest](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/4457ec217f9063ba4fa1c34295c228169b8e0d55/docs/ja/domains/security-governance/notes/what-the-platform-gives-and-what-stays-yours.md) (Nitro, Kerberos, SMB encryption, IPsec; includes the permission record for NFS over TLS). The note is in Japanese.
- FSx-for-ONTAP-Adoption-Playbook: [ONTAP features by release and their status on FSx for ONTAP](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/4457ec217f9063ba4fa1c34295c228169b8e0d55/docs/ja/reference/ontap-release-features-and-fsx-for-ontap.md). Before the measurements on this page it lists SSL post-quantum algorithms and the IPsec PPK as not checked. These measurements checked the former once for the management endpoint (ONTAP 9.19.1P4D3).
- FSx-for-ONTAP-Adoption-Playbook: [admin-plane protection, FIPS and TLS](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/4457ec217f9063ba4fa1c34295c228169b8e0d55/docs/ja/domains/security-governance/notes/admin-plane-protection-depends-on-several-controls.md).
- FSx-for-ONTAP-Adoption-Playbook: [where the measurement records are for protocol and AWS-service access](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/4457ec217f9063ba4fa1c34295c228169b8e0d55/docs/ja/reference/verification-evidence-locator.md). The locator points to measurements such as the lakehouse and S3 size boundaries and has no record of IPsec key exchange or PPKs. The only IPsec record here is the presence of the commands in this repository's command catalog.
- This repository's ONTAP 9.18.1P6 role and command catalog: [`fsx-ontap-9.18.1P6-roles.tsv`](../ontap-native/data/fsx-ontap-9.18.1P6-roles.tsv), [`fsx-ontap-9.18.1P6-cli-user-capability.tsv`](../ontap-native/data/fsx-ontap-9.18.1P6-cli-user-capability.tsv).

## 参照 / References

読んだ日はすべて 2026-12-31。 / All read on 2026-12-31.

- [AWS Post-Quantum Cryptography](https://aws.amazon.com/security/post-quantum-cryptography/)
- [AWS post-quantum cryptography migration plan](https://aws.amazon.com/blogs/security/aws-post-quantum-cryptography-migration-plan/)
- [Migration to Post-Quantum Cryptography (regulatory timelines)](https://aws.amazon.com/security/post-quantum-cryptography/migrating-to-post-quantum-cryptography/)
- [Support for Post-Quantum Confidentiality (AWS service table)](https://aws.amazon.com/security/post-quantum-cryptography/aws-pq-readiness-confidentiality/)
- [FSx for ONTAP: Encrypting data in transit](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/encryption-in-transit.html)
- [FSx for ONTAP: Encryption of data at rest](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/encryption-at-rest.html)
- [FSx for ONTAP: Configuring IPsec using PSK authentication](https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/config-ipsec-psk-auth.html)
- [Amazon S3: Using hybrid post-quantum TLS](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingEncryptionInTransit.PQ-TLS.html)
- [AWS SDKs and Tools: Enabling hybrid post-quantum TLS](https://docs.aws.amazon.com/sdkref/latest/guide/pqtls-details.html)
- [ONTAP: Configure network security using FIPS (post-quantum SSL)](https://docs.netapp.com/us-en/ontap/networking/configure_network_security_using_federal_information_processing_standards_fips.html)
- [ONTAP: Configure IP security (PPK identity)](https://docs.netapp.com/us-en/ontap/networking/ipsec-configure.html)
- [ONTAP 9.17.1 What's new](https://docs.netapp.com/us-en/ontap/release-notes/whats-new-9171.html)
- [ONTAP 9.18.1 What's new](https://docs.netapp.com/us-en/ontap/release-notes/whats-new-9181.html)
- [IETF: ML-KEM for IKEv2](https://datatracker.ietf.org/doc/draft-ietf-ipsecme-ikev2-mlkem/)
- [NIST Post-Quantum Cryptography project](https://csrc.nist.gov/projects/post-quantum-cryptography)
