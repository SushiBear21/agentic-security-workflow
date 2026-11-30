# AI discovery and synthetic DLP rehearsal — issue #34

## Run and inspect

From the repository root, Python 3.13, no cloud account, dependencies or credentials needed:

    python -m unittest discover -s tests -p test_ai_discovery_dlp.py -v
    python -m tower.ai_discovery_dlp --output /tmp/ai-discovery-dlp-new

Open dashboard.html and control-tower/dashboard.html in the new evidence directory.
Inspect inventory.json, delta.json, cases.json, metrics.json and audit.json. Verify
manifest.json against the SHA-256 of every listed file. The Control Tower ZIP uses
its existing verifier (python -m tower verify <path/to/evidence.zip>). Use a fresh
output directory on each run. The GitHub Actions artifact contains the same files,
test stdout/stderr, and revision metadata.

## Boundaries and integration

- The discovery simulator reconciles two authored ID snapshots against a fixed
  trusted catalog. The approved path includes application, agent, API, model and
  provider; the inventory also identifies four unapproved/shadow assets and a
  retired agent. Risk and ownership are authored, not inferred. No network
  scanning, vendor connectors, real application discovery or user telemetry.
- This is an additive module under tower; the draft PR is stacked on #27
  (issue #21 identity work) at 7f29a781aad203797888803a95fe0065729b9e33. It reuses
  MCPIdentityLab's signed identity/expiry/revocation verifier and lock, the
  existing PRINCIPALS role assignments and a separate exact model-route grant.
  The evidence:read token is a prerequisite for this lab, not a model:invoke
  OAuth scope. The adapter calls private lab methods; stabilize a public
  verification interface and separate model audience/scope before real use.
- Secure Enterprise RAG app/rag_service.py authorizes retrieval audiences and
  assembles question plus retrieved evidence before Bedrock Converse. This lab
  models that final inference boundary with a question, context list and
  additional outbound text. It does NOT patch or deploy the RAG runtime, its
  external retrieval query, SDK or guardrail; it does not reproduce its actual
  service authorization. Treat classification as fixture metadata, not
  authenticated labels. The production integration would need trusted labels,
  authorized retrieval, pre-retrieval and pre-inference gates, destination
  enforcement outside the application, and a separately reviewed adapter.
- Exact route matching denies unknown, substituted and unapproved providers,
  even for otherwise authorized fixture principals. No URL is fetched. The
  in-process mock captures only sanitized wire content for assertions; no
  captured payload is exported. Restricted labels or markers block; supported
  fictional confidential markers are redacted. Unknown schema, wrong scope,
  expired or revoked identity fail closed. No actual clinical/PHI inputs.
- Audit stores fixed synthetic principal aliases, route class, policy version,
  decision, reason and counts; no caller-provided IDs, URLs, prompts, tokens,
  arbitrary exception strings or raw prompt hashes. Existing tower.core.event
  chains the metadata, and tower.report exports an actual Control Tower report
  with four synthetic vendor-review findings and no proposals/approvals.
  The existing blocked AI quality decision is not changed. No automated
  remediation, human approval or claim of an independent reviewer.

## Expected fixture metrics (not observed until the test run)

Ten authored content cases: TP=6, FP=1, TN=2, FN=1, precision=6/7,
recall=6/7. A benign placeholder collides with the marker pattern; a fictional
underscore variant evades it. Six extra policy cases are denied without mock
invocation. Total 16 requests: 3 allow, 6 redact, 7 deny; 9 mock calls and zero
denied requests cross the boundary. Policy negatives are excluded from content
precision/recall. Coverage is 9 observed of 10 known catalog assets (including
the retired entry); 5/9 observed assets are approved. Neither number measures
real discovery coverage or adoption. Adoption remains null.

## Operator triage

1. Review inventory delta, unassigned owners, unapproved assets and risk.
2. Inspect fixed decision codes and counts; never request raw prompt logs.
3. Route review to the fictional vendor-risk team via the existing Control
   Tower finding register. Do not approve a route solely because it appeared
   in discovery; review owner, classification, provider and data flow first.
4. If an unauthorized route or leak is observed, stop the lab, keep only
   sanitized evidence, review the gate and fixtures, rerun tests, and verify
   the manifest. Do not retry unfiltered requests or enable a real provider.
5. Re-run after policy changes, comparing case populations and exact revision.
   Independent review and real integration remain open.

## Limits

Pattern matching is intentionally narrow; not a generalized DLP/PHI scanner,
not a comprehensive prompt injection defense, and no inspection of encoded,
obfuscated, semantic, binary or cross-field split secrets. The known false
negative crosses ONLY the inert mock boundary with fictional text. The local
caller and process are trusted; direct calls to the mock bypass the gate.
The identity service uses in-memory revocation and lab-only transport. The
audit chain and manifests detect edits but are not independently signed or
immutable. No live adoption, commercial security operations, regulatory
compliance or production readiness claims. No paid infrastructure or external
provider calls are made by the module.
