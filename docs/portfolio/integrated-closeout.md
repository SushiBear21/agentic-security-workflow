# Integrated AI security portfolio closeout

This follow-up executes the prior labs and binds the resulting records to a governance and release decision. All identities, systems and customer data are fictional. Production promotion stays blocked.

| Scope | Evidence |
| --- | --- |
| Agent execution, integration and delegation | Existing RAG context and gateway run alongside a SQLite execution ledger. Separate approval survives reopen, denied paths produce zero additional effects, and simultaneous duplicate attempts create one effect. A delegation cannot widen tenant, resource, expiry or depth. Revoking the parent invalidates the child. |
| Data security, monitoring and resilience | Tests enforce tenant scope, restricted data denial and retention. Inspect lineage digests, provider cooldown and fallback, routing regression, authorization budgets and verified SQLite restoration. The non-root container runs with networking disabled. |
| Trust and financial decisions | The report reruns the existing two-product audit and ConMon reconciliation, publishes a scoped questionnaire and vendor-risk follow-up, and builds the pilot continuation memo from the existing executive transformation output. Cash conversion and payback are modeled. |
| Architecture and governance | The evidence report exposes four threat boundaries, residual risks, selected AI RMF and SP 800-53 mappings, and the pinned shared ConMon retest. The release decision keeps production acceptance pending. |
| Inherited evidence | The parent assurance workflows rerun model signing, identity, the forensic checkpoint and PQC primitive compatibility. Earlier release, modernization, Zero Trust and practice labs remain evidence sources, with their separate acceptance records. |

```sh
python -m unittest discover -s tests -p test_integrated_assurance.py -v
python -m labs.portfolio_closeout --runtime-only
docker build -f Dockerfile.assurance -t assurance-fixture .
docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL assurance-fixture
```

The integrated workflow regenerates the exact pinned source bundles and publishes them alongside the derived reports. These controls exercise application authorization and safe provider-contract fixtures. Enterprise model performance, real collaborative agent behavior, workload federation, formal independent attestations, write-once custody, audited operating history and authorization are pending. The optional PQC rollout plans should validate hybrid protocol interoperability with approved implementations before migration. The scope preserves the existing spending constraints.

The local-model workflow runs one real CPU inference with checksum-checked TinyStories weights on a benign input. The response passes through a strict proposal parser and can only create a pending record. The receipt retains response and runner digests, elapsed time and effect count. This small model exercises the integration boundary. Production model coverage and human acceptance remain pending.

## Architecture review, procurement, and investment portfolio projects

- [AI threat model and architecture review](ai-threat-model-review.md)
- [AI vendor risk and procurement package](ai-vendor-risk-procurement.md)
- [Enterprise AI security maturity and investment strategy](ai-security-maturity-investment.md)
