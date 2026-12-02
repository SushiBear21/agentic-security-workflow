# Executive program management and enterprise AI transformation lab (#37)

**Synthetic personal portfolio, not a Turnitin or Coinbase engagement.** No real
enterprise users, actual executive decisions, customer data, model calls, revenue,
cash savings, live write actions, or external deployment. This extension addresses
the capability themes supplied in #37, not a verified current employer job description.

## Reproduce and inspect

From repository root, Python 3.13, no cloud credentials or external dependencies:

```sh
python -m unittest discover -s tests -p 'test_executive_platform.py' -v
python -m tower.executive_platform --output /tmp/executive-report-new
```

Open dashboard.html in that new directory; the JSON contains the underlying typed
claims, source row and snapshot hashes, pilot decision register, raw paired machine
timings, adoption denominators, sensitivity assumptions and limitations. The
manifest checks file integrity, not signer identity. The CI artifact records the
actual checkout SHA and Python version. Never overwrite a prior output directory.

Optional local human rehearsal (not automatically executed in CI):

```sh
python -m tower.executive_platform --output /tmp/executive-review-new --review-issue EX-5
```

Inspect the entire proposal including the source hashes and pending recommendation;
type the exact displayed APPROVE plus full SHA-256 only if you intend to rehearse
approval of a synthetic review ticket. Anything else rejects the proposal.
The separate execution transition consumes the approval. The resulting receipt
is local only. No independently authenticated approver or actual investment
authorization is provided. The default report performs **no approvals**.

## Architecture and coordination

- Reuse app.workflow.digest, tower.core transitions/audit and tower.access_demo
  fixed fixture roles and audit verifier. The adapter maps portfolio issues to
  benign review findings; core risk score is a placeholder (1), while the source
  portfolio risk is authoritative for the report. Do not treat the ticket as
  an actual patch finding or use its illustrative control mapping as compliance.
- Reuse tower.adoption.measure and the existing adoption-v1 fixture; explicitly
  remove its self-reported timing pairs so they cannot be mistaken for measured
  productivity. #17 delivery, SLOs and customer adoption remain separate.
- PR #27 (#19/#21) and PR #31 (#30) remain open. Their files were inspected, not
  copied or merged. The existing main-branch bounded approval mechanism is used
  instead; no claim of their stronger session/token or signed-nonce enforcement.
  Future integration: replace the fixture-role boundary with authenticated,
  scoped identity and durable authorization; consume #19 exception evidence.
- PR #42 (#36) owns security-tool lifecycle, its own workflow and sandbox files;
  this branch does not modify them. PR #41 owns customer-deployment.md.
  Case study changes here are confined to ai-program-delivery-case-study.md.
- Fixed schema, synthetic-only IDs and role enums, dates, bounded numeric fields,
  dependency validation and filtering for role-specific reads. Role selection
  is trusted local code, not an authenticated API. Cross-owner dependency
  details are omitted from owner views, with an incomplete-scope indicator.
- Typed flags only: overdue is due before as-of and open; blocked is an unfinished
  dependency; high risk is open score >=15; exception expiry is before as-of,
  expiring is within seven days inclusive. No generative text is treated as
  factual evidence. Claim verifier matches exact structured claims and evidence.
- Approval wrapper separates requester, approver, executor; exact digest,
  expiry, rejection, deny-before-approval, replay rejection and sanitized denial
  audit. In-memory only; local roles can be impersonated by the trusted caller,
  no independent identity, immutable storage or durable replay guarantee.
  The original human_quality block is unchanged.

## Transformation operating model

| Workstream | Owner role | Deliverable / gate |
|---|---|---|
| Discover | Transformation lead | Inventory workflows, baseline process maps, data classification, employee skills and pain points |
| Prioritize | Executive committee | Value × feasibility score; hold for unresolved dependencies, high risk or near/expired exceptions |
| Enable workforce | Enablement lead | Role-based literacy, safe-use training, practice exercises, manager champions, competency assessment |
| Pilot | Delivery and security | Two-week consented cohort, representative tasks, error and safety thresholds, paired baseline/intervention |
| Scale | Product and risk owners | Evidence-based go/no-go, adoption, service support, documented acceptance, rollback, escalation |
| Sustain | Executive committee | Monthly KPI review, quarterly maturity reassessment, exception owners/dates and remediation backlog |

Maturity rubric: 1 ad hoc (no consistent process), 2 repeatable (local practices),
3 defined (documented accountable standards), 4 measured (repeatable evidence
and targets), 5 optimized (feedback-driven improvement). Six supplied fixture
ratings are illustrative self-assessments, not audit evidence. The training cohort
is fictional (20 eligible, 12 completed, 9 passed); adoption uses a separate
existing three-user synthetic cohort, not the same population. No aggregation
across these cohorts. Before a real pilot, set explicit success criteria, baseline
and denominator, collect consented telemetry with no raw prompts, define quality
review, accessibility and privacy controls, require sponsor and security approval.
Proposed pilot targets: >=60% activation, >=80% completion, no unauthorized effects;
these are not observed real adoption. Track activation, retention, completion,
draft acceptance, quality and exceptions; measure time including review/rework.

## Evaluation and economics

Seven independently authored expected structured flags in one six-issue fixture.
Precision/recall compare sets; missed commitments count omitted overdue flags.
Four deliberately unsupported variants exercise wrong claim, unknown ID, altered
evidence hash and additional commentary. These are small authored deterministic
regressions, not model accuracy, semantic hallucination testing or generalization.

Actual machine timing: 40 paired repeats, alternating execution order, same
serialized output required, compare linear dependency lookup versus indexed lookup.
Warm-up excluded; perf_counter_ns; input parsing/validation excluded from both.
Report all raw samples, median each arm and mean paired difference, including
negative savings. This measures software runtime on six records, not human
productivity or AI uplift; shared hashing/serialization dominates small workloads.
Human paired task observations and real employee pilot remain pending.

ROI sensitivity is separate from measured runtime. Fictional 20 users, 30 tasks
per user/month, $80 loaded hourly rate, $12,000 annual cost. Cross 25/50/75%
adoption with 30/90/180 assumed seconds saved; annual gross capacity value =
users × adoption × tasks/month × 12 × seconds/3600 × hourly rate. Net = gross
minus annual cost; ROI = net / cost. Include low/negative scenarios; capacity
value is not realized cash savings. No inference from machine timings to human ROI.

## Governance and handoff

Committee reviews overdue remediation, blocked dependency, high-risk item, and
expiring/expired exception by ID and evidence digest. Recommendations and priority
scores are not decisions; register remains pending accountable review. Do not
override exceptions or approve spend through this lab. Selected governance themes:
NIST AI RMF Govern/Map (roles, context, prioritization), Measure (quality and
denominators), Manage (risk gates and escalation); conceptual mapping only.

Owner should independently inspect the run, test exact human confirmation and
reject paths, assess representative reporting tasks, and approve any integration
with #19/#21/#30 after their PRs are reviewed. Keep issue open until independent
acceptance and real human productivity/identity testing as applicable.
