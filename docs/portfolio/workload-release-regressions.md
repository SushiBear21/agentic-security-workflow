# Workload authentication, model release integrity and defensive evaluation

The [AI assurance workflow](../../.github/workflows/security-assurance-portfolio.yml) runs the pinned MCP server and model release preflight, then publishes a Git-revision-bound artifact. The GitHub Actions artifact includes the following evidence.

| Evidence | What it exercises |
| --- | --- |
| `mcp-regression.json` | Registered Ed25519 workload keys, one-time challenges, 30-second sessions, scoped credentials, recipient-bound delegation, parent revocation and expiry, and exact approval for fixture ticket creation |
| `context-regression.json` | Versioned offline context regressions including the existing injected-context, sensitive-context and unauthorized-plan fixtures, with outcome and measured processing time |
| `model-release.json` and `model-source/` | Signed provenance, separate fixture release approval, CycloneDX model and dependency inventory, dependency scan, exact artifact-byte verification against signed hashes and the BOM, and a prior verified release rollback rehearsal |
| `gateway-loopback.json` and `identity.json` | Pinned MCP policy, process-level audit, gateway access decisions, and loopback requests |

The defensive MCP regression feeds inert proposed actions to the policy server. It records each outcome and duration over three repetitions, including scoped positive controls, denied tool or resource access, and denied privilege expansion. It gates on zero unauthorized allows, zero false denials, and one authorized fixture ticket per trial. The versioned context regression must pass every case for the assurance package to publish. The separate [integrated portfolio workflow](../../.github/workflows/portfolio-closeout.yml) exercises prompt-injection defenses using the pinned Secure Enterprise RAG evaluation. Its RAG and MCP outcomes use distinct denominators. Both use fixtures and measure enforcement under the exercised inputs.

The local broker relies on pre-registered keys, a trusted process to mint credentials and a pinned MCP server. Sessions, grants and revocation are process-scoped. Production workload federation, durable credential and delegation policy, end-to-end assessment with an approved live model, trusted signing-key custody and independent release approval remain open. Provider-managed model weight bytes are outside the fixture's verification boundary.
