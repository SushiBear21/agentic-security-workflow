# Operating pilot and portfolio acceptance

The pilot joins seven employer requirements into one evidence review. The existing [operating review](operating-review.md), [federal readiness package](federal-readiness.md), and [career-gap exercises](career-gap-acceptance.md) provide the rehearsal baselines. The new workflow validates the review packet and exercises all seven routes with synthetic receipts.

| Workstream | Operating record to capture | Who needs to attest |
| --- | --- | --- |
| Secure AI deployment | Use the protected ECS staging workflow with a reviewed immutable revision. Record scoped workload identity, revocation, smoke-test results, and a witnessed rollback. | Platform owner and release reviewer |
| AI security testing | Run the same approved benign and defensive fixtures before and after the mitigation. Record the hosted model version, per-case outcome, false-block count, latency and cost. Preserve one diagnosed failure and its retest. | Model owner and evaluation reviewer |
| Cloud security | Preserve the originating AWS event, alert and detection timestamps, triage decision, and recovery test. Use one correlation identifier across the incident record. | SOC owner and recovery witness |
| Engineering governance | Record the release owner, exact revision, risk exception or finding, decision, and retest receipt. Obtain a separate technical review. | Release owner and independent reviewer |
| Federal authorization | Import authorized monitoring evidence and retain a fresh observation, missed or stale evidence, and a corrective retest. Keep evidence scope and formal assessment decisions distinct. | Control owner and qualified assessor |
| Enterprise transformation | Report the sponsor decision for one rollout wave, with an eligible-user denominator, activated users and repeat-use window. Keep public portfolio metrics scoped to approved material. | Product sponsor and rollout owner |
| Contractor financial management | Document an actual forecast, variance or margin decision, and bid/no-bid or renewal review. Preserve decision ownership and a sanitized reconciliation reviewed by finance. | Practice owner, finance and capture lead |

## Pilot scope and release review

Before any live work, record the AWS sandbox alias and region, sponsor and teardown owner, approved spending ceiling, operating window, hosting/model scope and telemetry permissions. Use scoped credentials in the protected environment. An entered scope is a record for review. Deployment remains subject to the existing protected release workflow. Recruit participating users and an independent reviewer. Contractor-side acceptance requires an actual assignment and finance/capture review.

Run `python -m labs.operating_pilot --fixture --evidence-root NEW_DIR --output NEW_PACKET.json` for the rehearsal. For an approved evidence review, use `--request REQUEST.json` with a private evidence directory. The request includes `mode`, optional `scope`, and `records` keyed by workstream. Each record names its owner and carries artifact type, safe filename and SHA-256, plus the required Boolean outcomes in the [pilot validator](../../labs/operating_pilot.py). A complete packet can be ready for review. It cannot grant deployment authority, authenticate an approver or validate independently asserted contents. Store live receipts in approved private storage.
