# Executive cybersecurity and AI modernization

Fictional federal portfolio. All stakeholders, financial projections, baselines, targets and decisions in this case are scenario inputs. The technical lab outputs support a reproducible walkthrough.

## Charter and accountability

The sponsor commissions a 15-month modernization to extend endpoint visibility, apply access policy to high-risk routes, consolidate overlapping licenses, and pilot a bounded AI review workflow. The steering committee meets monthly to review service coverage, sustained availability, spend versus plan, unresolved risk and upcoming contract decisions.

| Decision | Accountable | Responsible | Consulted | Informed |
| --- | --- | --- | --- | --- |
| Fund, defer or expand phase | Executive sponsor | Program manager | CFO, CISO, Contracting Officer | Component leads |
| Technical acceptance | CISO | Security and delivery leads | Privacy, platform operations | Sponsor |
| Contract action | Contracting Officer | Contracting team | COR, legal, finance | Vendor and sponsor |
| Inspect vendor performance | COR | Delivery and service leads | Contracting Officer | Sponsor |
| AI pilot rollout | CISO | AI product owner | Privacy, identity and model governance | Pilot users |
| Operational incident decision | CISO | Incident commander | Component and vendor leads | Sponsor |

## Delivery and stage gates

| Months | Phase | Gate and rollback |
| --- | --- | --- |
| 1–3 | Mobilize | Inventory licenses and enrolled endpoints, define organization logging and data boundary, and approve the baseline. Preserve current service and archive configuration. |
| 4–6 | Pilot | Sample CDM/EDR coverage; verify least privilege, positive and negative network paths, and access/audit receipts. Retain the previous pilot policy and endpoint baseline. |
| 7–12 | Scale | Canary Zero Trust and limited AI cohorts. Enforce role and classification boundaries, permissioned fallback, runtime detection and human approvals. Pause the candidate on failed recovery, denial or telemetry gates. |
| 13–15 | Transition | Reconcile runbooks, monitoring, recovery evidence, training and ownership. The sponsor and CISO record separate delivery and risk dispositions. |

Architecture starts with normalized endpoint inventory and an organization audit trail. The cloud archive provides evidence to governance and monitoring. The AI gateway routes only authorized classes, agent actions use an explicit role and approval boundary, and the SOC receives sanitized events. Integration depends on authoritative inventory IDs, time-aligned audit records, credential ownership and fixed rollback artifacts.

## Acquisition and assurance

Track phased funding and obligations separately. Compare overlapping entitlements with measured utilization and contract renewal dates. Estimate consolidation using the licensing baseline, target costs, exit fees, migration and service overlap. Monthly vendor scorecards cover service achievement, corrective-action age, artifact completeness and incident reporting. The COR validates evidence and recommends remedies to the Contracting Officer.

Map selected safeguards to NIST SP 800-53 and applicable FedRAMP evidence. Use the POA&M for open findings and confirm source custody and assigned owners. SOC 2 and ISO workpapers support sample selection. Their scope differs from federal authorization. Use the AI governance evidence and MCP lab for approval and revocation tests. Independent assessors retain their findings and risk dispositions.

| Implemented lab evidence | Reference |
| --- | --- |
| AWS design, ConMon manifest and retest | [PR #49](https://github.com/SushiBear21/agentic-security-workflow/pull/49) |
| Selected Class A SDR and OSCAL schema checks | [PR #46](https://github.com/SushiBear21/agentic-security-workflow/pull/46) |
| Audit evidence reconciliation | [PR #51](https://github.com/SushiBear21/agentic-security-workflow/pull/51) |
| Incident package, timing and recovery | [PR #50](https://github.com/SushiBear21/agentic-security-workflow/pull/50) |
| Model routing and metering | [PR #45](https://github.com/SushiBear21/agentic-security-workflow/pull/45) |
| Governance and exact-request retest | [PR #52](https://github.com/SushiBear21/agentic-security-workflow/pull/52) |

## Reproduce the decision package

```sh
python -m unittest discover -s tests -p 'test_modernization_case.py' -v
python -m tower.modernization_case --output modernization-case
python -m tower.executive_platform --output executive-controls
```

The generated one-page brief and JSON record include three tabletop decisions and their tradeoffs. The reused dashboard and control tower report trace alerts to the authored records. Planning KPIs include denominators and owners. Actuals are unpopulated.

## Interview and resume use

- **Case study STAR**. A fictional agency faced overlapping endpoint tooling, fragmented approvals and a funding cut. The case sets a portfolio baseline, compares options, stages technical delivery and preserves control funding. The modeled cut scenario leaves $180K of reserve and a delayed expansion.
- **Case study resume bullet**. Built a simulated $36M federal cyber and AI modernization case with phased funding, vendor remediation, evidence-linked stage gates and a three-scenario executive briefing.
- **Professional experience**. Describe actual CISA COR and DHS CDM work separately, using verified scope and accomplishments. For example, describe oversight of endpoint visibility and tooling consolidation across DHS components and cite only substantantiated figures. The $36M budget and $1.6M sourcing scenario belong to the simulation.
