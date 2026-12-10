# Governance release evidence and MCP permissions

```sh
python -m unittest discover -s tests -p 'test_ai_governance_mcp_lab.py' -v
python -m unittest discover -s tests -p 'test_governance_release_evidence.py' -v
python -m tower.governance_release_evidence --output governance-release-evidence
```

The exported packet combines the existing governance evidence package with three selected outcomes. It maps executed identity and maker/checker checks and the AWS configuration drill to the outcomes with owners and rationale. Evidence is versioned and hashed with its timestamp, revision, source and status. Its fixed timestamps represent the fixture clock.

The remediated path is eligible for lab review at three of three checks. The blocked path opens three owned exceptions with due dates and retests for missing identity evidence, stale change evidence and failed AWS configuration evidence. All three controls are required by the exercise policy and cannot be overridden. The technical decisions bind the evidence set, mapping and exception state. The underlying deployment decision stays `NO_GO` and a human release disposition remains pending.

The existing MCP protocol exercises role and resource scope, expiry, credential and approval revocation, maker/checker separation, and audit redaction. The additional executed retest changes the approved request, then submits the original and retries it. The altered and replayed requests are denied, while the approved request creates exactly one local ticket. Independent review of approval identity and production token handling, and verification of the live holdout and release scan, remain separate acceptance items. [Related financial governance and FedRAMP 20x crosswalk](https://github.com/SushiBear21/agentic-security-workflow/pull/46)

The reconstructed source snapshot passed 123 Python tests on December 10, 2026. The output packet recorded three checks passing in the remediated path and three open exceptions in the blocked path. The new pull request runs its own CI against the Git checkout.
