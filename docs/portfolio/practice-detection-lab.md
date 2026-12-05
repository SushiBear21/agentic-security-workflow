# Federal Cybersecurity Practice & Detection Maturity — SYNTHETIC LAB

Scope: fictional annual $27.4M services portfolio; no actual contractor P&L, bookings, sales, staff, customers, contracts, production SOC or commercial SOAR deployment. All identifiers, costs, SLAs, incident outcomes and timings are fabricated training fixtures. No AWS/Tines/API provisioning.

## Reproduction
```sh
python -m unittest discover -s tests -p test_practice_detection.py -v
python -m tower.practice_simulation --output practice-evidence.json
python -m tower.detection_maturity --output detection-evidence.json
```
Evidence JSON is canonical-content SHA256 digested (hash excludes its own digest); generated in CI as artifacts. Never treat an artifact SHA as an external audit signature. This lab uses Python standard library only.

## Practice director simulation (#25 #36 #37 #16 #19; issue #47)
Five fictional services: CDM $7.2M, SOC/MDR $6.8M, EDR/XDR $4.9M, Zero Trust $4.4M, cloud security $4.1M. 100 fictional FTE by role, loaded role costs as reference assumptions; service direct-cost ratios are independent cost estimates and must **not** be added to role costs (avoid double-counting). Indirect cost is 12% of modeled revenue; gross margin is (revenue-direct)/revenue and contribution margin additionally subtracts allocated indirect. This is not GAAP net profit. Utilization influences modeled revenue with fixed direct costs (simplification). SLA attainment, renewal probabilities, weighted capture pipeline ($14M qualified, $5.9M weighted), backlog and remediation days are assumptions, not observed performance. Pipeline is **not booked revenue**.

Sensitivity: -5% rates, -5 utilization percentage points, +10% direct labor costs, -10 renewal probability points. Model reports scenario revenue/margin/renewal-at-risk. Resource allocation actions require matching reviewer approval but remain non-executing. Executive export includes service revenue, gross/contribution margins, utilization, renewals, pipeline, staffing, and SLA/backlog KPIs. Do not conflate scenario deltas with measured improvements.

Contractor-side practice director competency map, **illustrative** (GDIT RQ232929 job requirements must be independently checked against a live employer posting): pricing and margin -> cost model; workforce and utilization -> 100-FTE staffing fixture; capture and renewals -> weighted pipeline/renewal risk; service delivery -> SLA/backlog/remediation indicators; executive decision support -> scenario dashboard and explicit approval gate. This does not establish actual director-level commercial P&L or sales ownership.

## Detection maturity (#18 #32 #36; issue #47)
Local Python SOAR **equivalent**, not Tines. Four synthetic source families EDR/SIEM/cloud/identity. Narrow OCSF-*aligned* field subset (class_uid/category_uid/time/uid), **not** OCSF conformance. Sigma-*style* rule metadata, **not** Sigma parser/validation. MITRE ATT&CK technique identifiers T1059/T1110/T1562.008/T1098 are illustrative mappings, not coverage of full ATT&CK or verified detection efficacy. Deterministic rule-based triage is an AI-assistant **placeholder**, not an evaluated LLM. Response only simulates containment with exact case/action/reviewer/token authorization; denies absent/mismatched/replayed approvals. No external actions.

32 labeled synthetic events produce TP/FP/FN/TN, precision/recall and source/technique coverage. Baseline vs automation MTTD, MTTR, analyst effort and false positives are **assumed scenario inputs**, not empirical measurements; comparisons cannot support productivity or detection improvement claims. MDR-to-internal-SOC transition checklist includes rule ownership, shift coverage, incident commander, escalation, approval roster, runbook and SLA. No actual 24x7 service established.

## Outstanding acceptance / independent sign-off
- [ ] Replace assumed MTTD/MTTR/effort with instrumented, timestamped paired executions; measure denominators, distributions and repeated trials.
- [ ] Validate OCSF schema version against official schema; compile and test actual Sigma rules using a supported engine; verify ATT&CK mappings and false-positive behavior with independent labeled fixtures.
- [ ] Connect bounded agent telemetry and existing SIEM/SOAR/EDR workbench, with sanitized trace IDs and response audit evidence; no production integration.
- [ ] Reconcile role-based loaded costs with service direct costs, validate pricing methodology, cash-flow/capture forecasting, contract types (FFP/T&M/cost-plus), staffing constraints and scenario distributions.
- [ ] Confirm GDIT RQ232929 posting requirements from authoritative employer source; map any missing responsibilities.
- [ ] Independent practice/pricing owner, SOC incident commander, security reviewer and executive sponsor approval **pending**. No issue closure or merge until review.

## Resume language (truthful)
- Built a **synthetic $27.4M federal cybersecurity practice simulation** modeling five service lines, assumed staffing, pricing, margin, utilization, pipeline, renewal and sensitivity scenarios; did **not** own commercial P&L or sales.
- Developed an **offline, synthetic detection maturity lab** with OCSF-aligned fields, Sigma-style rules, ATT&CK references, approval-gated simulated containment and reproducible tests; scenario timing assumptions are **not** measured production SOC results.
