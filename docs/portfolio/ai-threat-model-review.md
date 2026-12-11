# AI threat model and architecture review

Portfolio project 12 · Synthetic architecture · Design review recorded 2026-12-11

## Reviewed baseline

The bounded gateway, Secure Enterprise RAG retrieval policy, MCP identity verifier, SQLite execution ledger and evidence store, provider fallback, and signed release and forensic records form the reviewed system. Customers, model providers, operators, reviewers, and CI are separate trust principals. Protected assets include tenant documents, retrieval context, workload credentials, approval receipts, release artifacts, and audit evidence. Assume the model and retrieved text are untrusted inputs. The host owns policy enforcement and effects.

| Boundary | Data flow | Required invariant |
| --- | --- | --- |
| B1 Customer to gateway | Identity, tenant context, input, response | Derive tenant from verified identity. Apply request and execution budgets. |
| B2 Gateway to retrieval and model | Authorized context and model draft | Filter before inference. Treat model drafts as untrusted proposals. Fallback must preserve data policy. |
| B3 Gateway to MCP and effect ledger | Scoped identity, proposal, approval, effect | Match audience, resource and exact approved payload. Reject expiry, revocation, mutation and replay. |
| B4 CI and operations to evidence storage | Signed release inputs, execution logs and retained artifacts | Verify artifact integrity against a separately trusted identity. Scope evidence access and retention by tenant. |

## STRIDE threat register

The paths describe defensive failure chains and their expected controls.

| ID | STRIDE | Failure chain and impact | Control and verification | Residual risk and owner |
| --- | --- | --- | --- | --- |
| T01 | Spoofing | B1/B3 → identity accepted for the wrong tenant or audience → action attributed to a different principal | Scope and audience checks, short lifetime, revocation. Reuse the workload identity cases in PR #56. | High until real federation is validated. Identity lead. |
| T02 | Tampering | B2/B3 → untrusted draft changes the proposed action after review → unauthorized effect | Host-built proposal and exact-payload approval. Changed requests fail and concurrent duplicate attempts commit only one effect in PR #58. | Medium until representative live-model and authenticated reviewer coverage exists. Platform lead. |
| T03 | Repudiation | B3/B4 → decision or effect cannot be tied to a trustworthy record → incident cannot be reconstructed | Persist decision records and verify a signed forensic checkpoint. Reuse the 28-record replay in PR #56. | High while the same lab owner controls retention and evidence. Assurance lead. |
| T04 | Information disclosure | B1/B2/B4 → wrong tenant context reaches retrieval, a provider, or retained evidence → sensitive data exposure | Apply tenant filters before inference, deny restricted content, test cross-tenant reads and expiry. See PRs #40 and #58 and the RAG repository. | High until provider routes, storage permissions, and deletion are validated in an approved environment. Data protection lead. |
| T05 | Denial of service | B1/B2/B3 → provider outage or workload saturation exhausts available capacity → slow or unavailable service | Enforce budgets, exercise cooldown and fallback, verify local restoration. See PRs #45 and #58. | Medium until representative load and recovery objectives are measured. SRE lead. |
| T06 | Elevation of privilege | B3 → delegated identity gains broader resource, tenant, lifetime, or delegation authority → restricted action | Enforce the parent scope and invalidate children on parent revocation. Exercise scoped delegation in PR #58. | High until federation and the authorization policy are reviewed independently. Identity lead. |
| T07 | Tampering | B4 → model or dependency manifest changes without release approval → unintended artifact reaches the gateway | Pin revisions and verify signed inventory and separate approval before release. See PR #56. | High until a trusted key custodian and rotation process are in place. Release lead. |

## Architecture review record

| Review item | Recorded disposition |
| --- | --- |
| Review type | Portfolio preparer design review of the four boundaries and linked evidence. |
| Decision | Accept the synthetic design for portfolio demonstration. Hold production promotion. |
| Findings | T01/T06 need federation evidence. T03/T07 require separate custody and key ownership. T04 requires approved-environment privacy validation. T02/T05 require broader model and reliability testing. |
| Required closeout evidence | Identity lead provides federation and delegated revocation results. Assurance lead provides an independently held evidence sample. Release lead provides trusted key and rotation evidence. Data protection lead provides tenant and deletion results. Platform/SRE leads provide approved-model regression and recovery results. |
| Decision authority | Production risk acceptance remains with the system owner after independent architecture and control review. |

Evidence references are historical PR and CI records. The design review did not reperform those runs.

- [RAG retrieval boundary](https://github.com/SushiBear21/secure-enterprise-rag)
- [DLP PR #40](https://github.com/SushiBear21/agentic-security-workflow/pull/40)
- [Gateway PR #45](https://github.com/SushiBear21/agentic-security-workflow/pull/45)
- [Assurance PR #56](https://github.com/SushiBear21/agentic-security-workflow/pull/56)
- [Integrated controls PR #58](https://github.com/SushiBear21/agentic-security-workflow/pull/58)
