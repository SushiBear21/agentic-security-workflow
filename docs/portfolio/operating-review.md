# Portfolio operating review

Run the [integrated GitHub Actions workflow](../../.github/workflows/portfolio-closeout.yml) and open `operating-review/index.html` from its evidence artifact. The workflow regenerates evidence from pinned source revisions. Each workstream links its evidence JSON. The artifact includes SHA-256 checksums and the checkout revision.

## AWS staging

```mermaid
flowchart TD
    CI["GitHub Actions and protected environment"] -->|OIDC scoped deployment role| ECS["Private ECS workload"]
    Registry["ECR immutable candidate image"] --> ECS
    ECS --> Gateway["Gateway, RAG and bounded agents"]
    ECS -->|Deployment health and rollback| Operator["Staging operator"]
    ECS -->|Audit and configuration| Evidence["CloudTrail and Config archive"]
    Billing["Payer budget for linked workload account"] -->|Forecast and actual alerts| Operator
```

The offline workflow validates the pinned Terraform landing zone and workload budget with mock AWS providers. The new budget requires an owner-supplied monthly amount and email. It sets forecast and actual notifications at 80% and 100%. AWS billing alerts are delayed and do not stop spending. The offline workflow also runs ECS deployment tests for wrong account, stale plan, failed health check, rollback and concurrent change, and exercises the packaged runtime with networking disabled.

For an authorized live run, confirm the payer and existing staging account, set the billing owner and approved spend, and review the Terraform plan from the budget module and pinned landing zone. Use the existing protected staging workflows for an immutable ECR digest, exact reviewed plan, least-privilege deployment role, distinct task and execution roles, and a known-good ECS task revision. Capture target identity, reviewed plan digest, CloudWatch service/target health, rollback result, and budget alert delivery. Operational and cost approval remain required before any provisioning. [AWS Budgets documentation](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html)

## Delivery and governance evidence

The runner entries are historical measurements from three pinned GitHub rehearsal jobs. Their elapsed time measures CI execution. DORA metrics require an explicit production deployment feed. Supply `--deployments` with `source`, `environment` set to `production`, ISO `start` and `end`, and `deployments` containing unique IDs, commit and deployment timestamps, failure/rework flags and optional recovery timestamps. The dashboard reports missing production records and retains the number of failures without recovery inside the window. [DORA metric definitions](https://dora.dev/insights/dora-metrics-history/)

Use `--jira-export` with a complete Jira REST search export and `--jira-issue` to resolve inbound Blocks links. Provide `--revision` to bind the candidate to the selected GitHub evidence, and supply an optional reviewed local decision containing `decision` and the exact `request_sha256`. Production release still uses the protected environment. The default artifact uses a synthetic Jira export, which exercises a blocked dependency.

The trust packet pairs each selected mapping with its evidence request, sample hash and owner. The retest stays open until independent disposition. The customer questionnaire is held for disclosure review.

## Measurement boundaries

The SOC replays a labeled synthetic event set through the pinned detector and approval-gated response path. MTTD is local ingest-to-alert wall time for detected true positives. MTTR is alert-to-validated simulated response for approved true positives. False-positive rate uses benign events as its denominator. The separate endpoint exercise records observed containment and recovery timings with the integrity-checked #50 incident report. CI records scripted review and leaves human effort blank. Run the packet command with `--operator` for a local human trial and record prompt-to-decision elapsed time. A local operator trial does not authenticate an independent reviewer.

The transformation packet attaches measured paired machine timings separately from hypothetical adoption, cost and ROI. The practice packet reconciles the underlying contract ledger, allocates integer FTE within per-contract staffing bands, and exposes a six-FTE capacity scenario, contribution sensitivities and modeled renewals. Capture pipeline value remains outside booked revenue. Finance, capture and practice owner decisions remain open.
