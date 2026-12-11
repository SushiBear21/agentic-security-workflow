# Enterprise AI security architecture, validation and investment

This portfolio extension regenerates the existing integrated evidence and adds four independent report sections. The executive brief summarizes the decision and opens review items.

| Project | Result and evidence |
| --- | --- |
| Enterprise AI security reference architecture | Four account roles, trust-boundary rules, and three architecture decision records with alternatives and rollback. The workflow replays the pinned AWS landing-zone designs using Terraform mock providers and exercises the non-root, isolated container. Inspect `terraform-reference.jsonl` and `program/architecture.json`. |
| AI security validation and assurance | A separate verification module checks source digests, recomputes audit sequence and link hashes, and compares inert denied-effect, tenant, and RAG policy outcomes with expected results. The findings include owners and closure tests. Inspect `program/validation.json`. |
| AI vendor risk and procurement | A fictional three-supplier scorecard evaluates lifecycle, incident, deletion and provenance requirements. Mandatory evidence gates take precedence over price. Compare the recommended review candidate with the lower-risk alternative. Inspect `program/vendor-risk.json`. |
| AI security maturity and investment | Five capabilities use a five-level maturity rubric, dependencies and a constrained selection model across three budget ceilings. The investment memo preserves the prior modeled ROI distinctions and an executive hold on expansion pending evidence. Inspect `program/investment.json`. |

The [closeout workflow](../../.github/workflows/portfolio-closeout.yml) defines the exact checkouts and commands. Run its unit checks with `python -m unittest discover -s tests -p test_architecture_program.py -v`. The AWS portion needs Terraform's public provider binaries. After download, mocked plans and the reference container use synthetic inputs and no functioning AWS account. The evidence pack has its own SHA-256 manifest.

The account-role design draws on the AWS Security Reference Architecture. The maturity work extends the repository's AI RMF evidence; the modeled capability scale and risk points are local planning assumptions. [AWS SRA](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/architecture.html) · [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework)

Third-party-style verification here is a separate automated implementation. Reviewer-controlled custody, independently signed dispositions, actual risk reduction and supplier acceptance are pending. The live AWS deployment still requires approved credentials and operating evidence. No AWS resources were provisioned.
