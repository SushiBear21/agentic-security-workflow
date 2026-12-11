# AI vendor risk and procurement package

Portfolio project 15 · Synthetic acquisition for a hosted model and its gateway, logging, and retrieval integrations

## Evaluation and award recommendation

Rate each criterion from 0 (no evidence) to 4 (demonstrated with reviewable evidence). The weighted score is the sum of weight × rating ÷ 4. Score at least 75/100 and pass every mandatory gate before recommending award. Record the scope, date, version, and assessor for each artifact. The security lead owns technical verification, privacy owns data-use review, and the contracting officer owns award and changes.

| Criterion | Weight | Vendor A | Vendor B | Expected evidence |
| --- | ---: | ---: | ---: | --- |
| Data handling and privacy | 25 | 4 | 2 | Data flow, retention schedule, training terms, deletion receipt |
| Identity and integration | 20 | 3 | 3 | Roles, federation and tenant isolation demonstration |
| Model provenance and release integrity | 20 | 3 | 2 | Provider inventory, release notice, signed inventory or equivalent evidence |
| Incident response and auditability | 15 | 3 | 3 | Redacted event sample, response plan and notification rehearsal |
| Resilience and exit | 10 | 3 | 2 | Recovery results and sample portable export |
| Subprocessors and contract alignment | 10 | 3 | 2 | Subprocessor list, change process, signed contract exceptions |
| Weighted total | 100 | 81.25 | 58.75 | Illustrative ratings |

Mandatory gates require written data-use limits, evidence of tenant isolation, incident notice commitments, and an approved subprocessor list. In the fictional evaluation, A meets the score threshold and is conditionally preferred. Its deletion/export demonstration remains pending. B fails the data-use gate and the score threshold. Both remain on hold for award.

## Proposed clauses and contract acceptance

The following clauses are modeled solicitation terms for a fictional program.

| ID | Proposed contract language | Acceptance evidence and owner |
| --- | --- | --- |
| C01 | Supplier shall process customer data only to deliver the contracted service. Supplier shall exclude prompts, outputs, embeddings, and logs from model training or product improvement unless the customer authorizes that use in writing. | Privacy lead reconciles the data map and signed terms, including each subprocessor. Any unapproved secondary use fails the data-use gate. |
| C02 | Supplier shall enforce tenant isolation, least privilege, and attributable administrative access across model, retrieval, and logging integrations. | Security lead observes cross-tenant denied cases, revoked access denied, and audit attribution. All three pass before restricted data onboarding. |
| C03 | Supplier shall identify material model, dependency, and subprocessor changes and notify the customer at least 30 days before planned material changes. Customer approval is required before promoting a change that expands access or data use. Emergency changes require prompt notice and a documented review. | Release owner reconciles one pinned candidate to its provenance and dependency inventory, reviews the change notice, and verifies rollback. Approved subprocessors have documented obligations. |
| C04 | Supplier shall notify the customer within 24 hours of discovering a suspected incident affecting customer data or service integrity, preserve evidence, and provide daily updates until containment unless otherwise agreed. | Incident lead runs a tabletop and verifies timed notification, a custody record, and a corrective-action report. |
| C05 | Supplier shall provide scoped, timestamped audit exports and meet the contract retention schedule. On termination or request, supplier shall provide an export and certify deletion, including backup expiry, within the agreed schedule. | Data owner restores a sample export, verifies its integrity and scope, and reviews the deletion receipt. Closeout requires verified export and deletion evidence. |
| C06 | Supplier shall meet the agreed availability and recovery objectives, disclose material service degradation, and maintain an exit plan covering model, data, and interface dependencies. | SRE lead observes a rehearsal against fixture targets of four hours RTO and one hour RPO, including provider fallback and equivalent data policy. |

The contract team reviews exceptions before award. Material exceptions affecting mandatory gates keep the decision on hold. Post-award, the COR tracks the evidence register, coordinates technical acceptance, and escalates unresolved findings to the contracting officer. Review provider and subprocessor changes upon notice, access and evidence quarterly, and recovery and exit annually in this scenario.

- [Existing vendor lifecycle exercise](https://github.com/SushiBear21/agentic-security-workflow/pull/42)
- [Acquisition comparison](https://github.com/SushiBear21/agentic-security-workflow/pull/55)
- [Integrated vendor follow-up and customer questionnaire](https://github.com/SushiBear21/agentic-security-workflow/pull/58)
