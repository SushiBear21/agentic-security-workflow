# AI assurance and post-quantum portfolio

The CI workflow exercises four defensive workstreams against separate, pinned checkouts. It uploads source receipts, checksums, review records, an incident report and the migration dashboard. All workloads and incidents use fictional inputs and local effects.

| Workstream | Acceptance evidence |
| --- | --- |
| Model supply chain | Replay the existing DLP and RAG/model provenance gates. Bind the verified model and dependency inventory, three dependency scans and pinned gateway revision to an Ed25519 manifest. Verify a separate fixture reviewer signature before the HTTP rehearsal. Tampering, changed revision and same-key approval fail. |
| Enterprise identity and Zero Trust | Reuse the existing MCP lab for a 30-second workload credential. Exercise exact resource and approval checks, lifecycle and revocation. Export redacted, attributable command audit and one authorized mock action. |
| Incident response and forensics | Reperform the existing endpoint/model drill. Link the endpoint/model and identity records without combining their clocks. Verify a separately keyed custody checkpoint, sequence and hash chain. Generate a Markdown investigator report and retain primary logs. |
| Post-quantum migration | Prioritize a fictional non-NSS crypto inventory against mission impact, sensitivity and exposure. Reperform actual library compatibility for X25519, ML-KEM-768 and ML-DSA-65. Export dependency, rollback, and budget gates and an executive dashboard. |

```sh
python -m pip install -r requirements.txt -r labs/security-assurance-requirements.txt
python -m unittest discover -s tests -p test_security_assurance_portfolio.py -v
```

Replay the full [assurance workflow](../../.github/workflows/security-assurance-portfolio.yml) with its pinned checkouts, `pip-audit` commands and `python -m labs.security_assurance_portfolio` invocation. The scan queries the public vulnerability service. The lab creates a new SQLite file and writes evidence to a new directory. Review `index.html`, `investigation.md` and `pqc-migration.json` in the output.

Public keys in the export let a reviewer reperform signature checks after the reviewer has independently confirmed the expected public-key fingerprints and checkout. Signing keys are generated in memory and discarded. The reviewed release is a local loopback exercise. A signer with control of every output could replace the manifest and keys together. The forensic log is tamper-evident against its signed checkpoint and separately trusted key. Write-once retention and third-party chain of custody require operational controls.

For the PQC roadmap, OMB M-26-15 confirms the phased guidance for covered civilian systems and excludes national security systems. The tests cover standardized algorithm primitives with a pinned library. TLS interoperability, operator accreditation, module validation and actual deployment remain pending. [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf) · [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

Independent release and security dispositions, production workload identity federation and real incident acceptance remain pending. No paid cloud resources are needed.
