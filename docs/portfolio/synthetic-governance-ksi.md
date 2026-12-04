# Synthetic AI, privacy, financial governance and FedRAMP 20x KSI lab

**Scope:** illustrative, fictional control evidence; not an assessment, authorization, audit, certification, or claim of control effectiveness. This extension is isolated from active audit PRs #14/#24, governance PR #27 and ConMon PR #23. It does not alter those owners' files.

## Reproduction

```sh
python -m unittest discover -s tests -p 'test_governance_crosswalk.py' -v
python -m labs.governance_crosswalk --output-dir governance-export
python -m json.tool governance-export/management-report.json >/dev/null
python -m json.tool governance-export/oscal-component-draft.json >/dev/null
```

The default report has **eight missing observations and BLOCKED**; this is intentional. Tests provide synthetic positive, tampered, stale, future, failed and expired-exception cases. Evidence IDs map one-to-one to selected controls, but do not prove the underlying safeguards. The deterministic SHA-256 is an integrity checksum over fixture observations, not independent attestation. The output contains the exact generation timestamp, eight selected control mappings, fictional control owners, status, escalation count, reviewer pending flag and a checksum.

## Scope and applicability

- **ISO/IEC 42001**: selected AI management themes, AI impact assessment owner and evidence request EV-AI-01. The actual AI impact assessment, stakeholder consultation, risk appetite and independent evaluation are missing; normative ISO text is not reproduced.
- **ISO/IEC 27701**: selected privacy management responsibilities and processing review EV-PR-01. Fictional privacy officer; no real PII, legal basis, data-subject requests or controller/processor determination.
- **GLBA Safeguards Rule**: fictional financial institution risk and oversight mapping EV-FI-01. Coverage and regulator applicability unconfirmed; no actual customer information.
- **PCI DSS v4.0.1**: fictional payment-system change control EV-FI-02. No cardholder data environment, segmentation validation, QSA review or ROC.
- **SOX ITGC**: fictional financial-reporting change approval EV-FI-03. No public issuer, materiality determination, actual ICFR audit or auditor reliance.
- **FedRAMP 20x**: selected Class A KSI-CMT-LMC (changes), KSI-MLA-EVC (configuration), KSI-SVC-VRI (integrity). The current official 2026 rules page records a December 1, 2026 force_by_class revision. This is a KSI *mapping rehearsal*, not a claim that the selected observations meet 20x assessment criteria. See [official KSI catalog](https://www.fedramp.gov/2026/providers/20x/a/key-security-indicators/) and [Security Decision Record requirements](https://www.fedramp.gov/2026/reference/security-decision-record/).
- **NIST SP 800-53 Rev. 5**: the official KSI page supplies the associated mappings; this lab does not equate a KSI demonstration to implementation of every associated control.
- **OSCAL**: exports a draft OSCAL-shaped component-definition JSON with `oscal-version: 1.1.3` as an illustrative target only. JSON parsing and structural tests are **not official OSCAL schema validation**. Before integration, pin the applicable [NIST OSCAL release and schema](https://github.com/usnistgov/OSCAL/releases), run the official JSON schema validator, resolve any incompatibilities and record the actual schema digest/version. Do not ingest as validated OSCAL until that step passes.

## Evidence and reviewer gaps

Reuse source artifacts only by immutable Git revision, artifact digest, measured timestamp and verified provenance; never turn a fixture pass into verified AWS operating evidence. This lab intentionally does not read actual AWS or existing #22 ConMon evidence because active PR #23 owns its generated package and no cross-branch evidence was independently imported.

Earlier audit PR #24 reports a first retention rehearsal but **zero completed monthly GitHub cycles** at its last review, and independent custody/reviewer signoff remains pending. ISO-F01 remains open. The three tracker retests LC-01/PRM-01/INC-01 are lab executions with pending independent dispositions. Evidence expiration and custody must be rechecked before closure. No synthetic reviewer approval is supplied.

## Next validation gate

Run dedicated CI, inspect exported artifact and checked-out commit SHA, pin and validate the current OSCAL JSON schema, and have independent reviewers evaluate framework applicability and sample evidence. Keep issues #16, #19 and #22 open.
