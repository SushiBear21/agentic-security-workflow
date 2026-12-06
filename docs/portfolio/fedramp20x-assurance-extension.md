# FedRAMP 20x assurance extension — synthetic only

This additive workstream extends PR #46 and issue #22, linking governance #19, AWS foundation #20, audit #16 and model gateway #39. It does not modify those parallel workstreams. **Not a FedRAMP authorization, certification, official Security Decision Record, complete Class A assessment, GovCloud deployment, or DoD IL5/IL6 authorization.**

## Official sources reviewed December 6, 2026

- [2026 Class A KSI catalog](https://www.fedramp.gov/2026/providers/20x/a/key-security-indicators/): updated December 1, 2026.
- [Class C SDR rules](https://www.fedramp.gov/2026/providers/20x/c/security-decision-record/): SDR-CSO-MTD, SDR-CSO-FRR, SDR-CSX-KSI, SDR-CSX-KMT.
- [Class C verification rules](https://www.fedramp.gov/2026/reference/20x/c/fedramp-certification/): FRC-CSX-VVK calls for two automated methods per applicable KSI; this lab has neither continuous validation nor that coverage.
- [Class A certification rules](https://www.fedramp.gov/2026/providers/20x/a/fedramp-certification/): three required and five optional KSIs; this is **not** an assertion that the selected three are a complete or compliant Class A set.

## Reproduce offline

```sh
python -m unittest discover -s tests -p 'test_fedramp20x_assurance.py' -v
python -m labs.fedramp20x_assurance --output fedramp20x-export/report.json
python -m json.tool fedramp20x-export/report.json >/dev/null
sha256sum fedramp20x-export/report.json
```

No AWS resources or paid services are provisioned. Default evidence is missing: the expected gate is BLOCKED, with three synthetic POA&M findings. The tests cover all fixture-pass (lab eligible only), stale, tampered, drifted, future, failed, and significant-change approval denial. All observations are fictional. The fixture SHA is a tamper check, not provenance or attestation. The report has a deterministic digest when the as-of time is fixed.

## Boundary and governance

A fictional model gateway entering the system boundary triggers a significant-change impact assessment and blocks deployment pending human security review and authorizing-official decision. The simulated SDR carries metadata and KSI summaries but deliberately records absent independent verification, validation, 30-day and annual historical metrics. Official SDR JSON schema and NIST OSCAL component-definition schema validation remain **unverified**. The existing PR #46 OSCAL-shaped export must not be called schema-valid. Reuse #20 account/logging fixture evidence only with provenance and an explicit synthetic label. No reviewer approval is invented.

## DoD IL5/IL6 roadmap

Conceptual gates: mission and data classification; appropriate authorized hosting and inherited controls; DISA cloud computing SRG overlays, boundary/connectivity, personnel and encryption; assessment and DoD authorization. No classified data, government sponsorship, IL5/IL6 operational environment or authorization is present.

## Independent acceptance and resume wording

Pending: complete official class-specific KSI applicability matrix; pin official SDR and OSCAL schemas and validate actual exports; prove at least the applicable number of independent automated verification methods; collect sustained daily metric history and actual AWS evidence; map findings to risk owners/due dates/retests; assess the AI significant change and obtain an actual human decision; independently review package and source provenance.

Honest resume example: **Built a synthetic FedRAMP 20x assurance prototype** mapping selected 2026 KSIs to tamper-checked fixture evidence, freshness/drift gates, mock POA&M, a blocked AI-boundary change, and an IL5/IL6 planning checklist; created reproducible offline tests. **Did not** obtain FedRAMP/DoD authorization, conduct independent assessment, or operate a production compliance program.
