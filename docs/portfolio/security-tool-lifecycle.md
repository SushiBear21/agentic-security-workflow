# Security tool lifecycle & GitOps sandbox (#36)

**Scope:** personal offline portfolio. CrowdStrike and Axonius are example vendor names only; SASE providers, prices, metrics, contracts, users and reviews are fictional. No vendor API, AWS or Azure provisioning, spend, commercial account ownership or production experience is claimed.

## Runbook

From repository root (Python 3.13, Terraform 1.9.8 for the CI rehearsal):

```sh
python -m unittest discover -s tests -p test_security_tool_lifecycle.py -v
python -m tower.security_tool_lifecycle --output lifecycle-evidence
```

Inspect report.json, dashboard.md and dashboard.csv. Compare renewal dates against the fixed 2026-12-02 date; 30-day urgent and 90-day forecast buckets are not a forecast of actual churn. Coverage is per tool (do not aggregate overlapping populations); SLA is successful sample count / fixture sample count; health is red below 90% coverage or 99.5% SLA or at least two open incidents, amber below 95% coverage or renewal within 60 days, green otherwise. Adoption uses the existing tower.adoption.measure function on a separate five-user synthetic cohort. Prices are annual USD assumptions; $320k baseline and $315k proposed imply $5k annual savings and $15k headroom against $330k budget, excluding transition costs and taxes. The $5k pilot is a recommendation with fixture approval, not a sale or purchase. Legacy SASE retirement is contingent on a fictional 50/50 migration acceptance; no actual network cutover is shown.

## GitOps boundaries and evidence

Reuse existing app.workflow.digest, tower.core.transition/verify (immutable findings, exact-payload review and ticket audit), and tower.adoption.measure. Review the evidence-linked decisions and exact baseline/candidate hashes. The wrapper checks fixture approver role, expiry, policy, plan digest and baseline before local state transition. A separate review authorizes reverse plan. The local Terraform configuration uses only builtin terraform_data resources, so apply/destroy only manipulate an ephemeral local state file. Terraform plans are saved and executed without changing the plan, and CI verifies observed output equals the candidate and restored baseline. Negative variable checks cannot create vendor resources. The direct Terraform CLI is **not** an independently enforced human approval boundary; a trusted CI operator can bypass Python, edit files or recreate fixture approval. No remote state, actual IAM, vendor permissions or independently authenticated humans; replay from a copied baseline is possible. Do not use this for real procurement or actual infrastructure. Approval of the existing AI quality gate remains separate and blocked where applicable.

## Coordination and acceptance

Reviewed main 3f4ac7fc608fec8264e2a291a696a766182eb93a; #9/#17 existing release and adoption patterns; #20 existing AWS design (mock/fixture scope); #22 monitoring evidence and #34 discovery/DLP PR #40; PR #41 federal handoff. Open PRs #13/#14/#23/#24/#26/#27/#28/#31/#35/#38/#40/#41 own shared files including README, PORTFOLIO, tests.yml and portfolio-extensions.yml. This extension deliberately adds new isolated files only, deferring root README link until the owning PRs land. This runbook is the new lab's entry point. No competing edits or merges. The dashboard export is a separate consumer of existing adoption and control-tower core, not a replacement for either. Existing PR-only DLP and ConMon modules are not imported into main prematurely.

## Selected control analogies and handoff

| Requirement | Example controls (NIST SP 800-53 Rev 5) | Evidence |
|---|---|---|
| R-01 asset ownership/coverage | CM-8, CA-7 | inventory and reconciliation |
| R-02 supplier review and transition | SR-6, SA-9, CM-3 | scorecard, migration assumption, exact plan |
| R-03 scoped configuration/rollback | AC-6, CM-6, CP-10 | policy and Terraform plan/output checks |
| R-04 decision accountability | AU-3, CM-3 | core proposal and audit state |

These are selected illustrative mappings, not compliance attestations. The fixture procurement reviewer owns renewal and approval; platform operator owns local rehearsal and recovery; vendor risk lead owns unresolved scorecard risks. Escalate missing/stale inventory, failed SLA, drift or incomplete migration; do not approve a real change. Retain the exact commit, CI test output, plan hashes and dashboard, review before reuse, and record actual owner acceptance separately.

CI uses a dedicated read-only workflow, no cloud identity, no secrets, and publishes evidence only. See the GitHub Actions run for actual test outcomes; passing tests do not mean a live vendor deployment. Independent review and root README integration remain pending.
