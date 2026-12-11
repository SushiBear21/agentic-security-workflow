# Enterprise AI security maturity and investment strategy

Portfolio project 22 · Fictional three-year investment decision · USD millions

The scenario assumes eight AI services. The maturity scale runs from 0 (absent), 1 (ad hoc), 2 (documented), 3 (standardized and measured), to 4 (independently verified and continuously improved). Baseline scores are scenario assumptions. The final-year targets require evidence on the portfolio inventory and operating records.

| Capability | Baseline | Year 1 | Year 2 | Year 3 | Evidence for the Year 3 target |
| --- | ---: | ---: | ---: | ---: | --- |
| Inventory and governance | 1 | 2 | 3 | 4 | 8/8 services have an owner, data classification, risk decision, and quarterly evidence review. |
| Identity and data protection | 1 | 2 | 3 | 3 | 8/8 services enforce scoped identities, retention, and tenant isolation tests. |
| Model release integrity | 1 | 2 | 3 | 3 | 100% of in-scope releases carry verified provenance, dependency inventory, and approval. |
| Evaluation and monitoring | 1 | 2 | 3 | 3 | 8/8 services have monitored thresholds, negative regression gates and tracked exceptions. |
| Incident response and supplier assurance | 1 | 2 | 2 | 3 | All critical suppliers have exit terms and playbooks. Two timed response exercises meet approved thresholds. |

## Funding, staffing, and decision gates

Loaded staff cost is modeled at $0.20M per full-time equivalent per year. Nonlabor covers tooling, training, exercises and independent assessment. Staff counts represent planned capacity.

| Year | Investment and owners | FTE | Labor | Nonlabor | Total | Release gate |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| 1 | Inventory and risk baseline. Platform and data leads deploy identity, DLP, and approval in two pilot services. | 5 | 1.00 | 0.40 | 1.40 | 8/8 services inventoried. Both pilots pass access and release gates before expansion. |
| 2 | Platform engineering rolls out the release controls to six services. SOC and assurance staff introduce telemetry and response exercises. | 7 | 1.40 | 0.50 | 1.90 | 6/8 services covered. Every covered release carries provenance and approval. Run a recovery exercise and disposition findings. |
| 3 | Operations expands to all eight services. Risk and procurement owners run independent review and supplier exit exercises. | 6 | 1.20 | 0.60 | 1.80 | 8/8 controls covered, second incident drill complete, independent evidence disposition recorded. |
| Total | Three annual staffing decisions | 18 FTE-years | 3.60 | 1.50 | 5.10 | Each tranche is contingent on the preceding gate. |

Staffing mix by year is platform engineering **2/3/2**, security operations and assurance **1/2/2**, data and identity **1/1/1**, and governance and procurement **1/1/1**. The executive sponsor owns tranche decisions. Workstream leads own delivery, and assurance reviews the evidence before funding is released.

## Investment decision

| Option | Modeled cost | Decision |
| --- | ---: | --- |
| Baseline only | 1.40 | Funds inventory and two pilots. Residual risks remain across the other six services. |
| Staged expansion | 5.10 | Preferred. Approve $1.40M for Year 1 and reserve $3.70M subject to demonstrated controls and staffing. |
| Accelerated expansion | 5.80 | Front-loads $0.70M for parallel integrations and validation. Defer unless the pilot supports the required throughput and capacity. |

| Risk | Modeled baseline | Year 1 milestone | Year 2 milestone | Year 3 milestone |
| --- | --- | --- | --- | --- |
| Unauthorized access or tenant data exposure | 8 services lack standardized verification | Verify 2 | Verify 6 | Verify 8 |
| Untraceable model release | 0/8 services use a standard gated release | Gate 2 | Gate 6 | Gate 8 |
| Slow or unverified incident response | No timed exercises on record in the scenario | Baseline timing and agree objectives | Run and retest first exercise | Complete second exercise and record independent disposition |

Measure coverage against the eight-service inventory, and report exception age, recovery timing, and independently reviewed evidence alongside the maturity score. Coverage milestones are risk indicators. The scenario does not estimate realized loss reduction. If a tranche gate fails, hold expansion, record the accountable owner and remediation date, and reassess funding after retest.

- [Executive transformation baseline](https://github.com/SushiBear21/agentic-security-workflow/pull/43)
- [Investment and pilot scenario evidence](https://github.com/SushiBear21/agentic-security-workflow/pull/58)
