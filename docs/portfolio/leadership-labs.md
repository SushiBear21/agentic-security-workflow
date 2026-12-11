# Five cybersecurity leadership portfolio exercises

The exercises use fictional inputs and run offline. They distinguish design assumptions, measured software behavior and validation still needed from people or operating environments.

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -p 'test_leadership_portfolio.py' -v
python -m labs.leadership_portfolio --output leadership-evidence
```

Open `leadership-evidence/index.html` for the executive dashboard. Each card links to its JSON report. The CI artifact records the checkout and verifies the file manifest. Use a new output directory on each run.

| Exercise | Evidence and decision |
| --- | --- |
| Practice Director | Builds on #47 and PR #48. Seven contracts cover five service lines and a fictional $82.2M annual portfolio. Review P&L, 300 planned FTE, contract service performance, staffing continuity, rates, utilization, labor sensitivity, and recompete gates. Capture potential sits outside booked revenue. |
| Enterprise Zero Trust | Assesses five maturity pillars in twelve fictional units. View the $23.2M, three-year 3/5/4-unit plan, ownership, acquisition strategy, architecture decisions, and rollback gates. Benchmarks and target coverage are planning inputs. |
| AI defensive evaluation | Reuses the bounded access and context tests. Rehearses scope, role, restricted context, absent approval, approved execution and replay outcomes using inert fixtures. Compares the current context handling with a reviewed-context requirement. Sample metrics quantify policy behavior under the authored conditions. |
| Acquisition intelligence | Evaluates fictional tools and contract alternatives under coverage and vendor-risk rules. Costs use three years of licensing and one-time transition, with overlap tracked separately. The deterministic requirements draft links to its invented source excerpts. The review command binds an optional self-attested decision to the exact digest. The exercise cannot authorize a purchase. |
| OT/ICS governance | Prioritizes a fictional water-service inventory by service impact and likelihood. Tracks segmentation reviews, recovery objectives, an incident tabletop, selected Rev. 3 overlay references and a separate Rev. 4 draft watchlist. Risk reduction is modeled. |

For the acquisition review exercise, append `--review-acquisition` and confirm the displayed digest as the fixture reviewer. Real procurement decisions require the authorized review chain. To review externally generated suggestions, pass `--requirements-draft` with an array of `requirement` and `capability` pairs. The import rejects omissions, duplicate IDs and tags that disagree with the grounded fixture map. The offline workflow makes zero model calls.

The OT baseline uses the final Rev. 3 publication. The September 2026 Rev. 4 initial public draft informs optional planning notes for CSF 2.0 governance, enterprise risk, asset monitoring and management-function protection. Program leads still need to validate actual safety assumptions and operating evidence. [NIST Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final) · [NIST Rev. 4 initial public draft](https://csrc.nist.gov/pubs/sp/800/82/r4/ipd)

Zero Trust planning references [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) and the [CISA maturity model](https://www.cisa.gov/resources-tools/resources/zero-trust-maturity-model). The unit maturity inputs and financial targets are invented for the exercise.

Follow the [executive modernization case](https://github.com/SushiBear21/agentic-security-workflow/pull/54) for the related fictional federal sponsor view and the [Secure Enterprise RAG evaluation backlog](https://github.com/SushiBear21/secure-enterprise-rag/issues/7) for the related defensive evaluation. Independent acceptance, actual forecast and outcomes, and operating validation remain pending.
