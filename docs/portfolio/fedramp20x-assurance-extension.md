# FedRAMP 20x Class A assurance exercise

This portfolio package exercises eight indicators in a synthetic service boundary. Its deployment decision stays blocked. The schema results record structural conformance. Operating evidence, program applicability, artifact URI resolution and independent decisions are tracked separately.

## Class A scope

The matrix uses required KSI-CMT-LMC, KSI-CNA-RNT and KSI-SVC-SIN. It selects optional KSI-IAM-AAM, KSI-IAM-SNU, KSI-IAM-SUS, KSI-MLA-EVC and KSI-SVC-VRI. Each has a designated owner, an objective and two named fixture checks. The five optional choices are specific to the fictional service boundary. [Class A certification rule](https://www.fedramp.gov/2026/providers/20x/a/fedramp-certification/) · [Class A KSI catalog](https://www.fedramp.gov/2026/providers/20x/a/key-security-indicators/)

The daily observation input is a JSON array of records wrapped as `{"record": {...}, "sha256": "..."}`. A record contains `ksi`, a timezone-aware `observed_at`, `source` set to `synthetic_fixture`, and the two named Boolean values under `checks`. The digest covers the record. The collection model counts complete days in UTC and keeps failed days separate from missing days. It exposes 30- and 365-day coverage windows so a reviewer can see the difference between an executed fixture and sustained collection. Class A permits historical metrics in its SDR. [Class A SDR rules](https://www.fedramp.gov/2026/providers/20x/a/security-decision-record/)

## Reproduce and validate

```sh
python -m pip install -r labs/requirements-fedramp.txt
python -m labs.fedramp_schemas .local/fedramp-schemas
python -m labs.fedramp_class_a --schema-dir .local/fedramp-schemas --output .local/fedramp-missing
python -m labs.fedramp_class_a --schema-dir .local/fedramp-schemas --output .local/fedramp-retest --demo
```

Preparing the schemas downloads three public files and checks their exact SHA-256 digests. Evidence generation and validation then use the local copies, including the explicitly registered common definitions for the SDR. The validator applies the NIST OSCAL 1.1.3 component-definition schema and GSA's 2026-06-24 SDR schema v1.1.2. Use a new output directory for each run. The receipt records the schema hashes and the SHA-256 of each validated document's canonical JSON. The CI artifact also records raw file hashes and the Git checkout. [FedRAMP schema catalog](https://www.fedramp.gov/schemas/) · [NIST OSCAL 1.1.3 release](https://github.com/usnistgov/OSCAL/releases/tag/v1.1.3)

The output contains the human-readable and JSON synthetic SDR, validated OSCAL component definition, Class A evidence matrix, POA&M and validation receipt. The missing-evidence path opens eight findings. The two-day exercise leaves one historical failed network check, a passing retest and a finding pending independent disposition. All eight indicators have passing current fixtures, and both release gates stay blocked. The example package-overview URI is a reserved fixture address.

CI optionally links the integrity-checked shared AWS and ConMon index from the pin in the workflow. Use `--aws-index` to reproduce that linkage. The index carries its revision and ConMon manifest digest. Its mocked plan references remain supplemental and do not satisfy a Class A evidence check. [Shared AWS evidence PR](https://github.com/SushiBear21/agentic-security-workflow/pull/49)

## Acceptance remaining

- Collect real AWS evidence and operating history for the actual boundary.
- Confirm applicability of rules beyond the eight-KSI matrix, supply resolvable source artifacts, and obtain independent verification under appropriate custody.
- Validate each implemented measure against the production service. Review and close POA&M findings at the authorized level.
- Assess the hypothetical AI gateway change and obtain an actual security and authorizing-official decision. The IL5/IL6 roadmap remains conceptual.

No AWS resources were provisioned.

## Automated freshness monitoring

Run the CLI with `--monitoring-demo --as-of now` and a new output directory to generate the monitoring packet. The demo exercises five current passing indicators, one current failed indicator, one stale indicator and one missing indicator. A prior failed network check remains open after its current retest, yielding four POA&M items overall. The report records each indicator's evidence age, last observation, owner, and daily UTC cutoff. For a separately captured set of synthetic observations, use `--observations path.json --as-of now`.

The pull-request workflow generates and validates all three packets against the pinned official NIST OSCAL component definition and FedRAMP SDR schemas. The daily GitHub Actions schedule becomes active when this workflow is on the default branch. The scheduled exercise uses synthetic observations and keeps the deployment gate blocked.
