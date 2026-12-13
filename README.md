# FSx for ONTAP Cyber Resilience Patterns

[![CI](https://github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns/actions/workflows/ci.yml/badge.svg)](https://github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns/badge)](https://scorecard.dev/viewer/?uri=github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

🌐 **Language**: English | [日本語](docs/ja/README.md)

> Ransomware encrypting files on your NAS? The companion observability repository's Lambda blocked access at the storage layer in under 2 minutes from ARP detection (measured on ONTAP 9.17.1P7D1; the number of runs is recorded in the companion repository, not here). This repository adds approval-based quarantine with Step Functions. The quarantine workflow was run on FSx for ONTAP on 2026-12-08 (Tokyo Region, ONTAP 9.19.1P4, one test volume): quarantine, restore on approval, the reject path to a FlexClone, and the failure paths, recorded in the [ransomware recovery runbook](docs/runbooks/ransomware-recovery.md). Changing the export policy took a median of 830 ms per change once warm (8 runs); the whole workflow waits for a human approval, so its duration is not a fixed number. Unit tests against in-memory fakes of FSx, Secrets Manager and ONTAP REST cover the other behavior, and the constraints table below lists what neither shows. How long ARP itself takes to detect depends on load and model generation. The CloudFormation templates for the Network, Event-Driven and Storage stacks can be deployed; the Network and Event-Driven stacks were deployed for that run.

Multi-layered cyber resilience patterns for Amazon FSx for NetApp ONTAP — combining storage-native security, AI-powered threat prevention, and event-driven automated response.

Why FSx for ONTAP appears in a whole-system security pattern, and how the three pillars (supply chain, RTO/RPO with SLA/SLO/SLI, forensics) fit together: [Cyber Resilience Programme](docs/en/cyber-resilience-programme.md#why-fsx-for-ontap-appears-in-a-whole-system-implementation-pattern).
システム全体を安全に実装するパターンに FSx for ONTAP が現れる理由と 3 本の柱の関係: [サイバーレジリエンス プログラム](docs/ja/cyber-resilience-programme.md#fsx-for-ontap-を全体システムの実装パターンに置く理由)。

## Get Started

| Goal | Guide | Time to read or run |
|------|-------|------------------------|
| Understand the architecture | [Architecture Overview](docs/architecture/overview.md) | 10 min |
| Deploy to a new environment | [Quickstart Deployment](docs/quickstart-deployment.md) | 45 min |
| Read the stack-by-stack deployment guide | [Deployment Guide](docs/en/deployment-guide.md) | not timed |
| Decide the parameters of the Event-Driven stack | [Quickstart: Parameters to decide](docs/quickstart-deployment.md#決めるパラメーター) | not timed |
| Check the notification path after deployment | [Alert Path Verification](docs/en/alert-path-verification.md) | not timed |
| Add to an existing FSx for ONTAP | [Existing Environment Guide](docs/deployment-guide-existing-fsxn.md) | 30 min |
| Decide the parameters for your environment (all three pillars) | [Cyber Resilience Programme: Parameters to decide](docs/en/cyber-resilience-programme.md#parameters-to-decide) | not timed |
| Respond to an ARP alert | [ARP Alert Triage Runbook](docs/runbooks/arp-alert-triage.md) | 5 min |
| Run a ransomware recovery | [Recovery Runbook](docs/runbooks/ransomware-recovery.md) | 15 min |
| Compare security layers | [Security Layer Comparison](docs/comparison-security-layers.md) | 10 min |
| Find which management plane can do what | [Management Planes for Cyber Resilience](docs/management-planes-cyber-resilience.md) | 10 min |
| See the whole picture and limits against NIST CSF 2.0 | [Framework Mapping](docs/en/cyber-resilience-framework-mapping.md) | 15 min |
| Adopt software supply-chain visibility and response | [Supply-Chain Adoption Guide](docs/en/supply-chain-adoption-guide.md) (the three pillars are in the [Cyber Resilience Programme](docs/en/cyber-resilience-programme.md)) | not timed |
| Set recovery time and recovery point objectives (RTO/RPO, SLO) from measurements | [Recovery Objectives Guide](docs/en/recovery-objectives-guide.md) (measurements: [Recovery Measurement Results](docs/en/recovery-measurement-results.md)) | not timed |
| Check which evidence survives an investigation and how to preserve data-side evidence | [Forensics Evidence Guide](docs/en/forensics-evidence-guide.md) (measurements: [Forensics Measurement Results](docs/en/forensics-measurement-results.md)) | not timed |
| Upgrade self-managed ONTAP against security advisories | [ONTAP Upgrade Procedure](docs/ontap-native/ontap-upgrade-for-security-advisories.md) | not timed |
| Respond to suspected data exfiltration | [Data Exfiltration Response Runbook](docs/runbooks/data-exfiltration-response.md) | 10 min |
| Design isolated backups against management-plane compromise | [Logically Air-Gapped Vault Guide](docs/data-protection/aws-backup-logically-air-gapped-vault.md) | 15 min |
| Use recent AWS resilience updates with FSx for ONTAP (SnapMirror and clones from CloudFormation) | [AWS resilience updates and fit](docs/en/aws-resilience-updates-and-fit.md), [Runbook](docs/runbooks/native-replication-drill.md) | not timed |
| See ideas that add FSx for ONTAP to resilience updates for S3, EBS, EFS and EKS | [Seven ideas](docs/en/resilience-ideas-with-fsx-for-ontap.md) (with an FIS template) | not timed |

Each time is the author's estimate of one reading or one run; nobody timed them with a clock. "Not timed" means nobody ran the procedure end to end with a clock.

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
| ONTAP Native Security | `docs/ontap-native/` | ARP, FPolicy, SnapLock, MAV configuration guides (documents only, no template or code) (the MAV one is ONTAP-general; see [E-025](docs/agent/evidence-ledger.json)) |
| TrendAI File Security | `solutions/trendai-file-security/` | Vision One Vscan/ICAP + S3 AP integration notes (README only, no handler code; see `docs/trendai-file-security/`) |
| Deep Instinct | `solutions/deep-instinct/` | AI-powered file scanning notes (README only, no handler code; see `docs/deep-instinct/`) |
| Event-Driven Response | `solutions/event-driven-response/` | FPolicy → EventBridge → Step Functions |
| Observability | `solutions/observability/` | Security metrics & CloudWatch dashboard |
| ONTAP Catalog Snapshot | `solutions/ontap-catalog-snapshot/` | Lambda that records, per ONTAP version, the CLI commands and REST APIs the administrator can use, with a diff ([agent prompts](docs/agent-prompts/ontap-catalog-snapshot.md)) |
| Shared Library | `solutions/shared/` | ONTAP REST API client library |

**Templates** (`templates/`): `main.yaml` (nested stack orchestrator), `network.yaml`, `storage.yaml`, `event-driven.yaml`, `scanning.yaml`, `scanning-ha.yaml`, `observability.yaml`, `cost-scheduler.yaml`, `hub-aggregation.yaml`, `spoke-monitoring.yaml`

</details>

<details>
<summary>⚠️ 制約・注意事項 / Constraints</summary>

| Constraint | Impact | Mitigation |
|-----------|--------|-----------|
| SMB block is SVM-wide | All shares affected, not just target volume | Isolate high-risk workloads in dedicated SVMs |
| NFS quarantine moves one volume to a deny-all export policy | `restrict_export_policy` points the volume at the export policy `fsxn-quarantine-deny-all` (created in the SVM if it is missing) and returns the name of the policy the volume had, which the workflow keeps in its execution state. No rule of an existing policy is changed, so the other volumes of the SVM keep their access. `restore_export_policy` points the volume back at the recorded policy. It changes nothing and notifies if the name is missing, the policy no longer exists, or the volume uses a third policy. NFS only: SMB and S3 Access Points stay open (read from the code and exercised by unit tests against in-memory fakes of the FSx API, Secrets Manager and ONTAP REST; not run on a real file system) | Before a test, read which policy the volume uses (`volume show -fields policy`). An approval must carry `approvedBy` and `reason`. Close SMB and S3 Access Points separately; see the [recovery runbook](docs/runbooks/ransomware-recovery.md) |
| The quarantine Lambda finds the management endpoint through the FSx API | The Lambda turns the FSx volume and SVM IDs into ONTAP UUIDs and reads the file system's management endpoint with `fsx:DescribeVolumes`, `fsx:DescribeStorageVirtualMachines` and `fsx:DescribeFileSystems`. It runs in the VPC. `templates/network.yaml` creates a NAT gateway only when `EnableNatGateway` is `true` and creates no interface endpoint for FSx, so without one of them the call fails with a connection timeout and the workflow notifies (read from the templates; not run on a real file system) | Give the Lambda's subnets a route to the FSx API: a NAT gateway, or an interface VPC endpoint for FSx. `FsxManagementEndpoint` pins the management endpoint but does not remove the UUID lookup |
| NTFS volumes: name-mapping deny ineffective | Must use AD account disable or NACL | See [operational considerations](docs/en/operational-considerations.md) |
| Domain Admins bypass blocking | Members of `FileSystemAdministratorsGroup` are unaffected | Test with non-admin users |
| Same-subnet NACL has no effect | Only export-policy deny works for same-subnet | Place clients and FSx for ONTAP ENIs in separate subnets |
| NFS client-side caching (up to 60s, depending on the `actimeo` setting) | Already-mounted clients may perform I/O briefly | Use NACL for cross-subnet immediate block |
| ARP is not relied on for read-only exfiltration | Its documented inputs are write-side behaviour, so no documented condition fires on reads alone [E-012]; a read-only NFS workload (45,000 reads) raised no detection in 46 minutes while an encrypted control was detected in about 10 minutes (ONTAP 9.19.1P4, once); reads through S3 Access Points were not tested | Use file access auditing and a SIEM; see the [Data Exfiltration Response Runbook](docs/runbooks/data-exfiltration-response.md) |

Full details: [Operational Considerations (EN)](docs/en/operational-considerations.md) | [運用上の注意事項 (JA)](docs/ja/operational-considerations.md)

Framework mapping: [NIST CSF 2.0 / SP 800-61r3 / IR 8374r1 (EN)](docs/en/cyber-resilience-framework-mapping.md) | [JA](docs/ja/cyber-resilience-framework-mapping.md)

</details>

<details>
<summary>📚 関連プロジェクト・記事 / Related</summary>

### Companion Repositories

| Repository | Relationship |
|-----------|--------------|
| [FSx for ONTAP Adoption Playbook](https://github.com/Yoshiki0705/FSx-for-ONTAP-Adoption-Playbook) | **Design guidance built on these patterns.** Which control to choose, what is irreversible, how to get approval. This repository holds the how; the Playbook holds the whether and why |
| [FSx for ONTAP Observability Integrations](https://github.com/Yoshiki0705/FSx-for-ONTAP-Observability-integrations) | Detection & response primitives (automated blocking, EMS pipeline, verified recovery) |
| [FSx for ONTAP S3 Access Points Serverless Patterns](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns) | S3 Access Points lifecycle patterns used by audit & recovery workflows. [archive-verify-delete](https://github.com/Yoshiki0705/FSx-for-ONTAP-S3AccessPoints-Serverless-Patterns/blob/main/solutions/data-lifecycle/archive-verify-delete/README.en.md) copies rarely accessed files to an S3 Glacier storage class and removes them from the volume only after a checksum match and an approval, with signed approval records; the copies that remain after removal are covered [here](docs/data-protection/deletion-requests-and-retained-copies.md) |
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
make test                                  # Run tests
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
