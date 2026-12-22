# Three lines and executive risk decisions

Open `executive-risk.html` and `three-lines-risk.json` in the enterprise evidence artifact. The existing build and separate verifier attest to both files. The exercise uses synthetic roles and assumptions.

| Accountability | Exercise |
| --- | --- |
| First line | Engineering owns the risk, proposes the design and owns open remediation. |
| Second line | Security risk independently challenges the control design within management and returns missing controls for revision. |
| Third line | Internal audit models independent assurance through a separate check tied to the reviewed design and test receipt. |
| Governing body | A fictional risk committee records a bounded exception and handles expiration and escalation. |

The AI action, identity revocation, supply-chain release and infrastructure recovery scenarios begin with incomplete designs. A separate reviewer challenges the requirement, the first line revises the design, and simulated assurance checks the revised version. Supply-chain signer custody lacks a passing test, so its proposed residual loss stays a target estimate and the decision uses inherent loss. Recovery has an expired exception and requires escalation. The exception includes an owner, approval role, deadline and compensating control. Each remediation requires independent closure evidence.

The FAIR-informed model uses 12 monthly event opportunities and a sampled annual loss magnitude per trial. It compares inherent and target residual annual loss using paired draws, then reports mean and P90 per scenario. Threat likelihood and loss are synthetic and need operational calibration. A passing fixture does not establish realized loss reduction. The executive report keeps risks separate because severity and event dependencies require calibration before aggregating them.

Run `python -m unittest discover -s tests -p test_enterprise_risk_governance.py -v`, then regenerate the [enterprise evidence](enterprise-evidence.md).

- [IIA Three Lines Model](https://www.theiia.org/globalassets/documents/resources/the-iias-three-lines-model-an-update-of-the-three-lines-of-defense-july-2020/three-lines-model-updated-english.pdf)
- [Open FAIR](https://www.opengroup.org/open-fair)
