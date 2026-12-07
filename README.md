# FSx for ONTAP Cyber Resilience Patterns

[![CI](https://github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns/actions/workflows/ci.yml/badge.svg)](https://github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns/badge)](https://scorecard.dev/viewer/?uri=github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

🌐 **Language**: English | [日本語](docs/ja/README.md)

> Ransomware encrypting files on your NAS? Paired with the companion observability repository, the storage-layer block lands in under 2 minutes from ARP detection (measured on ONTAP 9.17.1P7D1). This repository adds approval-based quarantine with Step Functions. How long ARP itself takes to detect depends on load and model generation. Everything deploys as CloudFormation on AWS.

Multi-layered cyber resilience patterns for Amazon FSx for NetApp ONTAP — combining storage-native security, AI-powered threat prevention, and event-driven automated response.

Why FSx for ONTAP appears in a whole-system security pattern, and how the three pillars (supply chain, RTO/RPO with SLA/SLO/SLI, forensics) fit together: [Cyber Resilience Programme](docs/en/cyber-resilience-programme.md#why-fsx-for-ontap-appears-in-a-whole-system-implementation-pattern).
システム全体を安全に実装するパターンに FSx for ONTAP が現れる理由と 3 本の柱の関係: [サイバーレジリエンス プログラム](docs/ja/cyber-resilience-programme.md#fsx-for-ontap-を全体システムの実装パターンに置く理由)。

## はじめ方 / Get Started

| やりたいこと | ガイド | 所要時間 |
|-------------|--------|---------|
| アーキテクチャを理解する | [Architecture Overview](docs/architecture/overview.md) | 10 min |
| 新規環境にデプロイする | [Quickstart Deployment](docs/quickstart-deployment.md) | 45 min |
| 既存 FSx for ONTAP に追加する | [Existing Environment Guide](docs/deployment-guide-existing-fsxn.md) | 30 min |
| ARP アラートに対応する | [ARP Alert Triage Runbook](docs/runbooks/arp-alert-triage.md) | 5 min |
| ランサムウェア復旧を実行する | [Recovery Runbook](docs/runbooks/ransomware-recovery.md) | 15 min |
| セキュリティ層を比較する | [Security Layer Comparison](docs/comparison-security-layers.md) | 10 min |
| どの管理面で操作できるか調べる | [Management Planes for Cyber Resilience](docs/management-planes-cyber-resilience.md) | 10 min |
| NIST CSF 2.0 で全体像と限界を把握する | [Framework Mapping](docs/en/cyber-resilience-framework-mapping.md) | 15 min |
| ソフトウェアサプライチェーンの可視化と対応を導入する | [Supply-Chain Adoption Guide](docs/en/supply-chain-adoption-guide.md)（3 本の柱の位置づけは [Cyber Resilience Programme](docs/en/cyber-resilience-programme.md)） | 未測定 |
| 復旧時間と復旧点の目標（RTO/RPO、SLO）を実測から決める | [Recovery Objectives Guide](docs/en/recovery-objectives-guide.md)（測定は [Recovery Measurement Results](docs/en/recovery-measurement-results.md)） | 未測定 |
| 侵害の調査で残る証跡と、データ側の証拠保全を確認する | [Forensics Evidence Guide](docs/en/forensics-evidence-guide.md)（測定は [Forensics Measurement Results](docs/en/forensics-measurement-results.md)） | 未測定 |
| セルフマネージドの ONTAP をセキュリティアドバイザリに合わせてバージョンアップする | [ONTAP Upgrade Procedure](docs/ontap-native/ontap-upgrade-for-security-advisories.md) | 未測定 |
| 情報漏洩（持ち出し）を疑ったときに対応する | [Data Exfiltration Response Runbook](docs/runbooks/data-exfiltration-response.md) | 10 min |
| 管理面の侵害に備えて隔離バックアップを設計する | [Logically Air-Gapped Vault Guide](docs/data-protection/aws-backup-logically-air-gapped-vault.md) | 15 min |

## 役割別の読む順序 / Reading Order by Role

| Role | Reading order |
|------|---------------|
| Decision maker | [Framework mapping](docs/en/cyber-resilience-framework-mapping.md) (summary, governance reporting guidance) → [layer comparison: how to choose](docs/comparison-security-layers.md#選び方--how-to-choose) → [Adoption Playbook data protection module](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook/blob/main/docs/ja/domains/data-protection/README.md) |
| Architect | [Architecture Overview](docs/architecture/overview.md) → [framework mapping](docs/en/cyber-resilience-framework-mapping.md) → [logically air-gapped vault](docs/data-protection/aws-backup-logically-air-gapped-vault.md) → `docs/ontap-native/` ([SnapLock](docs/ontap-native/snaplock-configuration.md), [Tamperproof Snapshot](docs/ontap-native/tamperproof-snapshot.md), [MAV](docs/ontap-native/mav-configuration.md)) |
| Operator | [ARP Alert Triage](docs/runbooks/arp-alert-triage.md) → [Management Planes](docs/management-planes-cyber-resilience.md) → [Ransomware Recovery](docs/runbooks/ransomware-recovery.md) → [Data Exfiltration Response](docs/runbooks/data-exfiltration-response.md) → [Operational Considerations](docs/en/operational-considerations.md) |
| AI agent | [`llms.txt`](llms.txt) → [`AGENTS.md`](AGENTS.md) (Start here) → [framework mapping](docs/en/cyber-resilience-framework-mapping.md) → [`docs/agent/evidence-ledger.json`](docs/agent/evidence-ledger.json) → [`docs/agent/supply-chain-policy.json`](docs/agent/supply-chain-policy.json) |

## Architecture

```mermaid
flowchart TB
    subgraph Detect
        ARP[ARP/AI Detection]
        FP[FPolicy Events]
    end

    subgraph Scan
        TM[TrendAI File Security]
        DI[Deep Instinct]
    end

    subgraph Respond
        EB[EventBridge]
        SF[Step Functions]
        LM[Lambda — Block & Snapshot]
    end

    subgraph Protect
        SL[SnapLock WORM]
        TS[Tamperproof Snapshot]
        MAV[Multi-Admin Verification]
    end

    subgraph Recover
        FC[FlexClone + S3 AP Scan]
        SM[SnapMirror DR]
    end

    ARP --> EB
    FP --> EB
    TM --> EB
    DI --> EB
    EB --> SF --> LM
    LM --> Protect
    Protect --> Recover
```

| Layer | Technology | Role |
|-------|-----------|------|
| Storage-native | ARP, FPolicy, SnapLock, Tamperproof Snapshot, MAV (on FSx for ONTAP 9.18.1P6, enabling it with `fsxadmin` was refused in one observation [E-025]) | Detection & immutability |
| File scanning | TrendAI Vision One File Security | Real-time malware detection (Vscan/ICAP) |
| AI prevention | Deep Instinct for NetApp ONTAP | Zero-day threat prevention |
| Event-driven | FPolicy → EventBridge → Step Functions | Automated quarantine & response |
| Data protection | Snapshot, SnapMirror, FlexClone, AWS Backup logically air-gapped vault (documentation only, no template) | Recovery & evidence preservation |

<details>
<summary>📂 全パターン一覧 / All Patterns</summary>

| Solution | Directory | Description |
|----------|-----------|-------------|
| ONTAP Native Security | `solutions/ontap-native/` | ARP, FPolicy, SnapLock, MAV configurations (the MAV one is ONTAP-general; see [E-025](docs/agent/evidence-ledger.json)) |
| TrendAI File Security | `solutions/trendai-file-security/` | Vision One Vscan/ICAP + S3 AP integration |
| Deep Instinct | `solutions/deep-instinct/` | AI-powered file scanning patterns |
| Event-Driven Response | `solutions/event-driven-response/` | FPolicy → EventBridge → Step Functions |
| Observability | `solutions/observability/` | Security metrics & CloudWatch dashboard |
| SIEM Integration | `solutions/siem/` | Security Hub, Splunk/QRadar/CEF connectors |
| Compliance Evidence | `solutions/compliance/` | SOC2/ISO27001 evidence collection |
| ONTAP Catalog Snapshot | `solutions/ontap-catalog-snapshot/` | Lambda that records, per ONTAP version, the CLI commands and REST APIs the administrator can use, with a diff ([agent prompts](docs/agent-prompts/ontap-catalog-snapshot.md)) |
| Shared Library | `solutions/shared/` | ONTAP REST API client library |

**Templates** (`templates/`): `main.yaml` (nested stack orchestrator), `network.yaml`, `storage.yaml`, `event-driven.yaml`, `scanning.yaml`, `scanning-ha.yaml`, `observability.yaml`, `cost-scheduler.yaml`, `siem-integration.yaml`, `hub-aggregation.yaml`, `spoke-monitoring.yaml`

</details>

<details>
<summary>⚠️ 制約・注意事項 / Constraints</summary>

| Constraint | Impact | Mitigation |
|-----------|--------|-----------|
| SMB block is SVM-wide | All shares affected, not just target volume | Isolate high-risk workloads in dedicated SVMs |
| NTFS volumes: name-mapping deny ineffective | Must use AD account disable or NACL | See [operational considerations](docs/en/operational-considerations.md) |
| Domain Admins bypass blocking | Members of `FileSystemAdministratorsGroup` are unaffected | Test with non-admin users |
| Same-subnet NACL has no effect | Only export-policy deny works for same-subnet | Place clients and FSx for ONTAP ENIs in separate subnets |
| NFS client-side caching (up to 60s) | Already-mounted clients may perform I/O briefly | Use NACL for cross-subnet immediate block |
| ARP is not relied on for read-only exfiltration | Its documented inputs are write-side behaviour, so reads without encryption are not among its detection premises (inference) [E-012] | Use file access auditing and a SIEM; see the [Data Exfiltration Response Runbook](docs/runbooks/data-exfiltration-response.md) |

Full details: [Operational Considerations (EN)](docs/en/operational-considerations.md) | [運用上の注意事項 (JA)](docs/ja/operational-considerations.md)

Framework mapping: [NIST CSF 2.0 / SP 800-61 / IR 8374 (EN)](docs/en/cyber-resilience-framework-mapping.md) | [JA](docs/ja/cyber-resilience-framework-mapping.md)

</details>

<details>
<summary>📚 関連プロジェクト・記事 / Related</summary>

### Companion Repositories

| Repository | Relationship |
|-----------|--------------|
| [FSx for ONTAP Adoption Playbook](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook) | **Design guidance built on these patterns.** Which control to choose, what is irreversible, how to get approval. This repository holds the how; the Playbook holds the whether and why |
| [FSx for ONTAP Observability Integrations](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations) | Detection & response primitives (automated blocking, EMS pipeline, verified recovery) |
| [FSx for ONTAP S3 Access Points Serverless Patterns](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns) | S3 AP lifecycle patterns used by audit & recovery workflows |
| [FSx for ONTAP Agentic Access-Aware RAG](https://github.com/Yoshiki0705/FSx-for-ONTAP-Agentic-Access-Aware-RAG) | Permission-aware AI/RAG on the same data this repo protects |

Integration guide: [EN](docs/en/companion-repos-integration.md) | [JA](docs/ja/companion-repos-integration.md)

### Articles

- [Automated Access Blocking — From Ransomware Detection to Storage-Layer Deny](https://dev.to/aws-builders/automated-access-blocking-for-fsx-for-ontap-from-ransomware-detection-to-storage-layer-deny-4l2g) (EN)
- [Amazon FSx for NetApp ONTAP の自動アクセス遮断](https://hakobiya.hatenablog.com/entry/fsxn-automated-incident-response) (JA)

Full article list: [EN](docs/en/related-articles.md) | [JA](docs/ja/related-articles.md)

</details>

<details>
<summary>🔧 開発者向け / Development</summary>

### Prerequisites

- AWS CLI v2, Python 3.12+, make
- No AWS credentials required for linting and tests

### Quick Commands

```bash
make setup && source .venv/bin/activate   # Setup
make lint                                  # CloudFormation lint
make test                                  # Run tests (285 tests)
./scripts/validate-all.sh                  # Full pre-push validation
```

### Deploy

See [Quickstart Deployment Guide](docs/quickstart-deployment.md) for full instructions.

### Security

- GitHub Actions pinned to SHA hashes
- Secret detection via gitleaks
- Workflow security linting via zizmor
- OpenSSF Scorecard monitoring
- Automated dependency updates via Renovate

### Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

</details>

## License

[MIT](LICENSE)

## Author & Disclosure

**Yoshiki Fujiwara** — NetApp Cloud Solutions Architect, AWS Community Builder (Storage)

> This is a personal community contribution, not official NetApp or AWS documentation. Security layer comparisons use vendor-neutral, symmetric trade-off descriptions. Feedback welcome via [Issues](https://github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns/issues).

---

🌐 **Language**: English | [日本語](docs/ja/README.md)
