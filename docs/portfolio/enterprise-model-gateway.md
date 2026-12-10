# Enterprise AI Model Gateway — synthetic federal lab (#39)

**Status:** Candidate implementation; independent human acceptance and production suitability NOT established. All three adapters are deterministic local fixtures. No live LLM inference, AWS API call, GPU, model weights, classified material, production traffic, or chargeable resource is used.

## Reproduce
From repository root: `python -m unittest discover -s tests -p 'test_model_gateway.py' -v`.
CI: `.github/workflows/model-gateway.yml` produces `artifacts/gateway-evidence.json` and `SHA256SUMS` with a 14-day retention. Compare the SHA-256 digest after downloading. CI results must be read from the actual workflow run; passing locally does not establish CI success.

## Interface and integration boundary
`gateway.model_gateway.Gateway.execute(Request(...), disconnected=False)` is the common Python application API; `FixtureAdapter.complete(prompt)` is the swappable provider interface. `primary`, `secondary` and `offline` are all **mock** adapters, not live provider clients. This is a callable library, not a deployed HTTP endpoint. No cross-repository changes to secure-enterprise-rag or edge-lab PR #6; real RAG/Bedrock integration is deferred pending separate contract tests and approval. Existing #21 authorization, #32 sanitized SOC telemetry, #33 provenance, #34 DLP and #37 executive reporting remain independent control boundaries and are NOT implicitly invoked by this module.

## Security controls and negative cases
Role/classification/provider allowlist is embedded as explicit testable policy-as-code Python data. `analyst` may access public/internal fixtures; `restricted-operator` may only access offline fixtures including restricted data. Unknown identities/classifications and malformed tenant/principal IDs fail closed. Disconnected mode filters to offline *after* policy evaluation; a cloud-only authorization cannot bypass this restriction. Synthetic timeout/rate-limit/outage faults trigger ordered fallback only to authorized adapters; no network calls are implemented. Tests assert that cloud mock adapters are not called on restricted and disconnected-denial paths. An adapter contract failure rejects oversized token output. The implementation does not sandbox third-party adapters; any future real adapter must be separately audited for egress, retries, TLS, secrets, and data residency.

## Metering and observability
Prompt size / 4 is an **estimated** input token count, not provider tokenizer output. Output token counts are reported by the mock adapter. Preflight reserves input estimate + requested output budget against an in-memory tenant token ceiling; on success it records estimated consumed tokens and **illustrative** USD charges at fictional fixed per-1,000-token rates. It is not billing, not atomic across workers, and does not persist state. The sanitized JSON export includes mock event IDs, tenant labels, classification, provider, estimated token count, estimated cost and observed local wall-clock latency. It excludes prompts, responses, principal IDs and secrets; do not put real personal identifiers in tenant labels. The event format is OpenTelemetry-*compatible in concept*, not an SDK/OTLP export or validated trace pipeline. SLO demonstration thresholds: 99% request success and p95 < 250 ms; measurements are local mock service latency only, not end-to-end cloud inference or a sustained load test. Error counts include provider unavailability, and policy denials are separate. No synthetic claims of actual production SLOs.

## Fictional federal RFI and transition packet
**Scenario:** Fictional Federal Agency A requests an AI gateway that routes public/internal workloads to approved providers while restricting classified-like synthetic fixtures to an offline mock. No real agency data or government authorization is involved.

**Acceptance matrix:** A1 approved public request routes primary; A2 timeout uses secondary; A3 both cloud mocks unavailable routes offline; A4 restricted request never calls cloud; A5 unknown principal fails closed; A6 disconnected cloud-only request is denied without cloud invocation; A7 budget oversubscription rejected; A8 exported telemetry contains no fixture secret; A9 failure recovery returns primary; A10 telemetry SLO snapshot includes measured mock latency and denominators. Each has a dedicated unittest scenario. Operator must independently verify GitHub CI and approve the evidence; no simulated test is an actual human sign-off.

**Federal handoff:** Operator owns policy inventory, model source approval, exception review, cost threshold and outage drills. Security lead owns privacy/data boundary review and provenance integration; engineering lead owns future live adapter implementation, multi-worker budgets and monitoring. Before pilot: threat model, authorization boundary, approved provider terms, redaction review, independent control tests, customer acceptance and actual monitoring/rollback rehearsals. Recovery for this lab is simply restoring mock adapter mode to `ok`; no infrastructure rollback or production recovery has been tested.

**Roadmap:** (1) offline fixture baseline and negative tests (this PR); (2) authenticated HTTP facade, OPA/Rego external policy and #21/#34 integration; (3) consented live Bedrock/provider adapters with approved credentials, model source #33 checks, egress controls and OTLP; (4) staging performance/cost calibration and human-approved federal pilot. Stages 2–4 are not implemented.

**Illustrative service tiers:** Lab-only offline tier (no cost), internal approved-provider tier (fictional per-token estimate), restricted offline tier (strict role restriction). No customer contracts or actual service availability are implied.

**Illustrative business case:** Evaluate synthetic tenant adoption, policy-denial rate, estimated request cost, fallback rate and operator minutes saved against a measured baseline before making any return-on-investment claim. No real customer adoption, contract capture, labor savings or commercial product ownership is claimed.

## Framework traceability (illustrative, not certification)
NIST AI RMF GOVERN/MAP: owner, model route and classification inventory; MEASURE/MANAGE: denied path, fallback and token budget checks. NIST SP 800-53 AC-3: role/classification policy; SC-7: disconnected no-cloud invocation; AU-12: sanitized event export; SI-4: event/SLO inspection; SA-12/SR-4: external provenance requirements deferred to #33. These are partial laboratory demonstrations, not control satisfaction, FedRAMP authorization or NIST certification.

## Open limitations
No HTTP API, real LLM, GPU, Kubernetes deployment, persistent ledger, transactional concurrency, network isolation test, independent cryptographic signer, OPA engine, OTLP exporter, live AWS/other provider, cost invoice, classified boundary, production metrics or real federal acceptance. Existing PRs #40–#43 and secure-enterprise-rag PR #6 own related files and must be merged/reconciled separately. Keep issue #39 open pending owner review and full integration.

## Integrated loopback platform

The production-style lab starts an ephemeral loopback HTTP service, executes a bounded acceptance exercise and exits. It calls the pinned MCP identity lab from #52 for signed short-lived authorization and its existing exact-request maker/checker gate. The route derives identity from authenticated claims. Analyst requests use their authorized mock route. Restricted requests require an executor and separate approval, execute only against the offline adapter, and reject changed or replayed requests. Expired and revoked credentials are denied. The approval action is available to the trusted local harness.

```sh
python -m gateway.platform --mcp-checkout PATH_TO_PINNED_52_CHECKOUT \
  --dlp-checkout PATH_TO_PINNED_40_CHECKOUT --supply-checkout PATH_TO_PINNED_38_CHECKOUT \
  --rag-checkout PATH_TO_PINNED_RAG_CHECKOUT --ledger gateway.sqlite --output gateway-evidence.json
```

Use the four checkout revisions in the Gateway workflow. Before the HTTP rehearsal, the existing DLP exercise verifies denied egress paths and the model supply preflight checks the pinned RAG sources and fixtures, rejects a changed candidate, and verifies stable rollback. The gateway evidence binds those results by digest. These are release preflights. Per-request DLP integration with a live model route remains pending. Use a new ledger when rerunning the exercise. SQLite serializes cumulative token budget reservations and completion IDs for the single fixture tenant and carries them across service instances. The HTTP exercise injects rate limits, timeout and adapter unavailability, then exercises recovery and disconnected routing. The evidence includes OTLP JSON spans with sanitized attributes, observed handler latency, a deliberate-outage success numerator and token/cost estimates. Exercise rates apply to the authored fault scenarios.

The existing federal RFI, tiers, adoption plan, and runbook remain the product context. [Federal handoff lab](https://github.com/SushiBear21/agentic-security-workflow/pull/41) and [executive reporting](https://github.com/SushiBear21/agentic-security-workflow/pull/43) are the integration references. Deployment-grade identity and keys, multi-tenant operations, OTLP collector delivery, real model APIs and production performance, independently accepted approvals, and external control-plane integrations remain pending. No paid resources are involved.
