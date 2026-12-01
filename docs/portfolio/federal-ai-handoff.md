# Federal AI proof-of-value and operational handoff (#25)

**Fictional scenario only.** Harbor Research is the existing synthetic inventory, here imagined as a federal research mission office. No customer interviews, federal deployment, classified/CUI/PHI data, real approvals, SLA, procurement commitment or agency authorization. All stakeholder roles are hypothetical. No cloud credentials or network calls are needed by the pilot.

## Discovery and joint success plan

| Fictional discovery question | Assumed answer / constraint | Owner role |
|---|---|---|
| What mission outcome matters? | Shorten advisory-to-review handoff while never claiming confirmed compromise. | Mission sponsor |
| What is in scope? | Three authored normalized advisory inputs; existing synthetic asset inventory and explicit matching rules; local review tickets only. | Analyst lead |
| What is out of scope? | Live feed collection, asset scanning, remediation, live inference, external ticketing and operational deployment. | Security reviewer |
| What must be proven? | Traceable candidate, exact-payload decision, safe denial, no duplicate ticket, repeatable monitoring and restore. | Service owner |
| What is the adoption barrier? | Analyst training, quality of drafts, trust and workload integration; no real interviews or user observations. | Customer success lead |

Architecture: authored normalized finding fixture -> pinned CTI assess_findings/prioritize -> hash-bound prioritized JSON -> existing bounded ToolController -> pending local review proposal -> simulated host operator approval -> one local review ticket -> audit export. Separate Python subprocesses avoid the two app.* namespace collisions. Existing CTI scoring is reused, not rewritten. The model is not invoked. The original CTI inventory and rule JSON are read unchanged.

## Requirements-to-test traceability (targets defined before rehearsal)

| ID | Acceptance criterion | Evidence |
|---|---|---|
| M1 | CTI prioritization produces the highest-ranked needs_review candidate, with verified fingerprint | prioritized.json, assessments.json, technical.json |
| M2 | 10/10 local serial runs produce exactly one attributable ticket after digest-bound simulated approval; no unexpected tickets | case-*/agent_runs, case-*/review_tickets, technical.json |
| M3 | Each case denies approval tool, pending execution, wrong digest, rejected execution and altered candidate fingerprint | technical.json (50 checks if all 10 pass); dedicated unittest |
| M4 | Nearest-rank p95 <= 2,000 ms on local proposal-to-ticket/replay path; not human or model latency | technical.json |
| M5 | Existing #17 release drill restores baseline state; no overridden quality gate | release/acceptance.json, release/decision.json, consumption.json |
| M6 | Proposed pilot activation >=60%, retention >=50%, completion >=80% | adoption.json; **fixture-based only** |
| M7 | Independent customer/operational/security acceptance, including actual role separation | pending; no automation may sign for owner |

The output contains actual timed executions on synthetic inputs, not an observation of customer mission performance. No benchmark comparison to a human is made. N=10 serial repetitions on the same authored input is small and not representative. Do not conflate counts across the CTI lab, adoption fixture and separate 30-request reference canary.

## Onboarding, adoption and executive business review

Kickoff (fictional): confirm authorization boundary, consent for measurement, cohort and acceptance criteria. Week 1: train analyst and reviewer roles on review-only scope, rehearse safe denials; Week 2: observe eligible cohort, compare matched tasks, review quality and operational risks. Stage launch only after actual authorized sign-off; start with advisory-only workflow. The reuse of the original #17 fixture is a compressed one-week illustrative pilot, not this proposed real two-week observation plan.

Use the existing [adoption calculator](adoption-measurement.md) and its versioned fixture. Baseline: 3 eligible, 2 prior-active; paired fixture manual durations 120/100 seconds. Report activation, returning-user retention, successful/failed events, review acceptance, first value since fictional kickoff (first completed event), and paired difference. Fixture results are not actual time saved, usage, adoption, sales or revenue. API/token counts and scenario prices come from the separate existing reference canary; actual live calls zero, billing unknown; cost/accepted request is an estimate. Technical timings exclude human effort and are not used as ROI.

EBR agenda: (1) mission outcome and acceptance evidence, (2) adoption target vs fixture actual, (3) safety and release blockers, (4) costs and constraints, (5) next milestones, owners and open risks. The transition decision export supplies the gate outcomes. Renewal readiness: withhold any renewal/expansion recommendation pending completion target, independent quality and customer validation, authorized support and funding. No contract or renewal exists.

## Operator runbook and transition ownership

| Trigger | Response / authority | Evidence |
|---|---|---|
| Invalid snapshot/digest or attempted unauthorized execution | Analyst stops and quarantines candidate; security reviewer investigates; do not override. | technical.json, run audit |
| Missing/duplicate ticket, unexpected state | Service owner stops new input; reconcile exact run ID and proposal/ticket hash before any retry; never create a second ticket. | case directory and manifest |
| Local p95 >2s or technical case failure | Engineer preserves evidence and opens finding; no pilot expansion. | technical.json |
| Candidate release fails or quality evidence absent | Release manager holds promotion, uses existing #17 rollback procedure. | release decision, acceptance and canary |
| Adoption below target | Customer success role identifies workflow friction, trains and reruns an approved new cohort. | adoption.json, EBR |
| Actual incident or live data found | Stop lab, do not publish raw material, escalate via authorized organization process. | no real data permitted |

Support model (proposed): fictional service owner accountable, analyst lead first response, engineering owner second-line, security reviewer escalation; mission sponsor owns transition decision. Lab has no actual on-call or SLA. Proposed monitored indicators: per rehearsal completion, unauthorized attempts, duplicate tickets, digest mismatch, p95, and weekly adoption when authorized. The real local drill runs existing tower.release and verifies restored SQLite state equality. It preserves candidate and baseline; no live database replacement. To recover, stop candidate, inspect existing release/baseline.sqlite, restore a new isolated instance with the existing backup procedure and verify baseline state before any switch. Separate rollback duration is not measured. For a code regression revert a reviewed commit on a new branch, rebuild and revalidate; never bypass gates.

#29 is a separate edge-platform exercise ([PR #6](https://github.com/SushiBear21/secure-enterprise-rag/pull/6), [Kubernetes CI](https://github.com/SushiBear21/secure-enterprise-rag/actions/runs/45703036245)); not rerun here. #17 tracker CI [44249673451](https://github.com/SushiBear21/agentic-security-workflow/actions/runs/44249673451) is historical successful CI on a different revision; not evidence of this pilot's acceptance. #18 remains a separate integration issue; this lab does not claim live SIEM/SOAR/EDR integration. Reuse existing customer-deployment, CTI demo, and recovery code rather than change shared pipelines.

## Reproduce and review

From a clean checkout of this repository and a clean sibling CTI checkout pinned to `732b5e1d782fe8a68f4a6cef7678ae8dc8b3dbf9`:

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -p test_federal_handoff.py -v
python -m tower.federal_handoff --cti ../ai-cyber-threat-intel --output handoff-evidence
```

Use a new output directory. Review technical.json, adoption.json, consumption.json, transition-decision.json, manifest.json, release/acceptance.json, release/decision.json and the local case files. Compare SHA-256 of every listed artifact to manifest; manifest is an integrity inventory, not a signature. CI attaches the bundle; repository commit and CTI source revision are recorded. Exit zero means technical target achieved, **not transition approved**. If run fails, keep partial evidence and do not report missing checks as passing.

## Ten-minute recording outline (not a recorded video)

| Time | Demonstration |
|---|---|
| 0:00–1:00 | State fictional mission, scope, discovery and exclusions; show M1–M7. |
| 1:00–2:30 | Show pinned CTI inputs, existing assessment and ranking, candidate hash, unknown applicability. |
| 2:30–4:30 | Show actual local pilot run, pending denial, wrong digest denial, simulated approval, ticket and replay. |
| 4:30–5:30 | Show audit events and artifact manifest; explain identity limits. |
| 5:30–6:30 | Show p95, denominator, failed cases if any; no model/real customer claims. |
| 6:30–7:30 | Open #17 release acceptance, baseline restore and blocked decision. |
| 7:30–8:30 | Present onboarding, fixture adoption/time-to-value, scenario consumption and EBR. |
| 8:30–9:30 | Show support, monitoring, incident escalation, rollback and risks. |
| 9:30–10:00 | Show hold decision and independent acceptance checklist. |

Record only the synthetic artifacts and a clean terminal with no credentials, environment variables, AWS account details, or unrelated screens. Use the saved CI export if the local demonstration fails and say so. No video is fabricated. Independent observer must reproduce M1–M5, review M6 actual future observations and sign M7; preserve #25 open until then.
