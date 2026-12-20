# Enterprise engineering and governance evidence

Download the Enterprise engineering and governance evidence artifact from the pull request checks. Each report includes its scope and decision status. The separate audit step rehashes the checkout's evidence and verifies the signed statement. The signing key is generated in the lab and the embedded public key supports reproducibility. External trust and independent reviewer acceptance require separate evidence.

## Engineering workstreams

| Project | Evidence |
| --- | --- |
| Performance and scalability | `performance.json` covers three local process pool sizes with latency, throughput and policy denials. |
| Identity and privileged access | `privileged-identity.json` checks an OIDC ID token, fixture SAML handoff, SCIM deactivation and expiring PAM access. Live XML and provider integration remain open. |
| DSPM | `dspm.json` maps classified data to entitlements and exercises correction and retest. |
| AI security research | `research.json` compares a source-only detector with explicit policy under authored fixtures. Records the seed, source hash and limits. |
| Infrastructure and GPU | `gpu-operations.json` measures actual local linear inference. Run the same command with `--cuda` on an approved CUDA runner with PyTorch installed. Accelerator validation requires hardware. |
| AI FinOps | `finops.json` links measured worker CPU and inference timings to a rate scenario. Provider invoice evidence remains open. |
| Network/SASE | `sase.json` tests private access, managed device requirements and default-deny routing. Live proxy and device posture integration remain open. |
| DevSecOps factory | `statement.json` binds the artifact digests and source revision. CI rejects altered evidence, a missing subject and an invalid signature. Trusted signer configuration remains open. |
| Threat exposure management | `exposure.json` ranks supplied exposure signals and verifies a fixture retest. Real inventory and source ownership remain open. |
| Product and commercialization | `product.json` records discovery, requirements, pricing, pilot metrics and roadmap decisions. |
| Architecture review | `architecture.json` records an ADR, automated policy and exception expiry. |
| Multi-agent security | `multi-agent.json` tests signed handoff, approval separation and revocation of delegated work. |
| Training data integrity | `data-integrity.json` uses a signed dataset manifest and denies an unapproved edit. Content quality verification remains open. |
| Regulatory compliance | `regulatory.json` routes applicability and AI impact assessment for EU and US federal scenarios to named reviewers. |
| Detection engineering | `detection.json` reports regression outcomes, telemetry coverage and a promotion lifecycle. |

## Management workstreams

| Project | Evidence |
| --- | --- |
| AI engineering delivery | `delivery.json` records dependency-held stages from research to release and preserves the pending production decision. |
| ISO 27001 and ISO 42001 | `iso-management.json` covers shared management controls, AI-specific oversight, finding ownership and management review. |
| Quantitative cyber risk | `quantitative-risk.json` estimates modeled loss and control investment value using a reproducible frequency and magnitude scenario. |
| Independent assurance | `review-receipt.json` records a separate verifier and the exact evidence revision. An external assessment remains pending. |
| Engineering leadership | `leadership.json` schedules work across three fictional teams and records deferred work and staffing limits. |
| AI product management | `product.json` shares the engineering roadmap, pricing and pilot outputs. |
| Supplier risk and customer trust | `third-party-trust.json` records questionnaire themes, missing evidence, contract review and disclosure decisions. |
| PAM and nonhuman identity | `privileged-identity.json` and `multi-agent.json` cover employee lifecycle and bounded delegated agent work. |
| Multi-cloud governance | `multicloud.json` applies a common inventory and logging policy to AWS, Azure and GCP fixtures. |
| Security financial management | `security-finance.json` pairs modeled control investment with measured inference timing and capacity cost scenarios. |

## Operating evidence checklist

1. Provide the approved AWS sandbox, region, budget ceiling, operating window and teardown owner. Use synthetic inputs and a restricted pilot.
2. Pick the hosted model and persistent Kubernetes environment. Approve the workspaces, endpoint test scope, telemetry sources and retention before the pilot.
3. Name the pilot customer or users, technical reviewer and risk approver. Capture real acceptance and an independent reproduction receipt.
4. Run sustained operation against agreed availability, recovery and performance targets. Retain changes, incident records, monitoring history and an evidence allowlist. Map that history to the selected FedRAMP scope.
5. Identify a stewarded upstream project or an independently governed repository. Track submitted tests, review disposition and acceptance.

References include [ISO/IEC 42001](https://www.iso.org/standard/42001), [ISO/IEC 27001](https://www.iso.org/standard/27001), [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html), [SCIM Protocol](https://www.rfc-editor.org/rfc/rfc7644), and the [EU AI Act](https://eur-lex.europa.eu/eli/reg/2024/1689/oj).
