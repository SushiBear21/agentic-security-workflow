# AI platform engineering and customer proof of value

Run the [platform extensions workflow](../../.github/workflows/platform-engineering.yml) and download its evidence artifact. The run records the source revision, checksums, individual control results and a customer decision packet.

| Area | Reproducible evidence | Operating acceptance |
| --- | --- | --- |
| Kubernetes and disconnected edge | Restricted admission, a positive and a denied connection against the in-cluster fixture, non-root/read-only runtime checks, scoped fixture Secret mount, no API token and preloaded image. Reuses the bounded offline workload. | CNI enforcement, production secret provider, runtime telemetry and disconnected hardware acceptance. Supply the OCI image and its verified provenance to a disconnected target through approved media. |
| AI and cloud posture | Expected inventory, discovered assets, fail/missing/stale outcomes ranked by control severity, approval-bound remediation and before/after receipt. The weekly schedule runs synthetic evidence after this workflow reaches the default branch. | Connect authorized cloud inventory sources, validate their completeness, and independently approve actual remediation. |
| Privacy and SaaS | A signed, short-lived fixture identity, server-side tenant membership and roles, cross-tenant checks, sensitive text classification, source lineage and verified active-store deletion. | Validate live IdP integration, tenant provisioning and deletion across replicas and backups. |
| Model lifecycle and continuity | Signed model records, fixture comparison metric and automatic stable rollback. Backup, corruption and recovery test reports elapsed recovery and committed data loss. | Validate actual model drift thresholds, production timing targets, retention, and backup custody. |
| Security data engineering | Normalized event categories, durable duplicate suppression and an allowlisted OTLP export. | Integrate a real collector and verify downstream delivery, schema compatibility, and alert disposition. |
| Secure GPU inference | Restricted pod profile and the CPU fixture establish the release and data boundary. CI submits the one-GPU job specification for server-side validation without scheduling it. Use a dedicated node pool, bounded GPU requests, signed device-plugin and driver inventory, and tenant-separated scheduling in the live pilot. | GPU allocation, device isolation, accelerator telemetry and throughput measurements. |
| OT and Azure | Reuse the passive OT asset and governance exercise. The Azure ARM reference disables public and local-key access and declares a private endpoint using an existing subnet and DNS zone. | Independent safety review and site integration for OT. Azure provider validation, subnet/DNS/managed-auth integration and approved deployment for Azure. |
| Post-quantum cryptography | ML-KEM-768, ML-DSA-65 and AES-GCM encrypt and verify an inert evidence envelope. Altered data and the wrong recipient were exercised. | Protocol interoperability, cryptographic design review, key custody and module validation. |
| Open-source contribution | The standalone evaluator now fails on response, source count or model-call regressions and keeps a failure receipt. [RAG contribution](https://github.com/SushiBear21/secure-enterprise-rag/pull/9) | Independent maintainer review, acceptance and recognition. |

## Import a posture snapshot

Supply normalized inventory files to the evidence runner with `--ai-snapshot` or `--cloud-snapshot`. Each file contains `source`, a timezone-aware `cutoff`, and arrays of `inventory` and `observations`. Inventory rows include asset `id`, `kind` and `owner`. Observations add `observed_at` and a `configuration` map of Boolean controls. Use the supported kind and control names in [the posture catalog](../../labs/platform_posture.py). Unregistered assets and incomplete, stale or failed controls block review eligibility. The runner hashes the supplied snapshot and records collection and independent validation separately.

## Customer workshop and decision

The synthetic customer needs private data processing, a traceable release decision, and service recovery after corrupt local state. Confirm tenant boundaries, retention authority, reviewer roles and recovery targets in discovery. Walk through the architecture and agree on test ownership. Demonstrate an allowed tenant read, rejected cross-tenant access, a bad release rollback and measured backup recovery. Close the workshop with a disposition for each unmet requirement. The artifact records measured technical results separately from modeled business value. Real customer discovery and acceptance require a participating customer.

## References

- [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) and [Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Azure Foundry networking](https://learn.microsoft.com/en-us/azure/ai-services/cognitive-services-virtual-networks)
- [OTLP specification](https://opentelemetry.io/docs/specs/otlp/)
- [NIST SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final) and [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [204](https://csrc.nist.gov/pubs/fips/204/final)
