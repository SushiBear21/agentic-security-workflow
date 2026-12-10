# Commercial SaaS delivery simulation

The fictional customer pilot runs from kickoff and an agreed data boundary through customer training, staged launch rehearsal and support handoff. The customer program sponsor owns the release decision. Service Operations owns the support queue, severity routing and operational rollback. The delivery lead owns comparison against the agreed pilot targets.

| Measure | Proposed target | Fixture result |
| --- | ---: | ---: |
| Activation among eligible pilot users | 70% | 6/8, 75% |
| Repeat activity among users previously active | 65% | 3/4, 75% |
| Completed workflows among attempts | 90% | 8/10, 80% |
| Estimated cost per successful workflow | At most $0.01 | Approximately $0.0006 |
| Estimated minutes saved per success | 0.75 | 1 |

The fictional observation window is December 7 through December 9 UTC. The usage fixture contains 18 API calls and 1,100 estimated tokens. The assumed rate is $0.004 per 1,000 tokens. The time-savings estimate compares a 180-second manual task with a 120-second assisted task, across eight successful tasks. No live inference was used. The recommendation holds broader rollout because workflow completion missed its target.

The measured engineering packet binds browser and smoke results to the tested revision, image, scan and SBOM. It verifies the original record ID and digest after an intentionally broken candidate starts with missing credentials. The recovery clock starts after the blocked candidate has been observed and ends after authenticated recovery smoke completes. The proposed rehearsal limits are all baseline and browser checks passing and verified recovery within 30 seconds.

The historical series records three selected successful tracker jobs, their checked-out revisions, their runner log spans and the eligible, blocked and recovered outcomes. The selected-run rates are 3/3. This sample does not estimate all historical or production deploys.

- [Original tracker rehearsal](https://github.com/SushiBear21/agentic-security-workflow/actions/runs/44249673451)
- [Audit retention branch rehearsal](https://github.com/SushiBear21/agentic-security-workflow/actions/runs/44917825871)
- [AWS-linked audit rehearsal](https://github.com/SushiBear21/agentic-security-workflow/actions/runs/48603744124)

Run `python -m unittest discover -s tests -p 'test_commercial_delivery.py' -v`. The Evidence tracker release rehearsal publishes `commercial-delivery.json` alongside the exact-revision scan, SBOM and recovery receipts. With those files under `evidence/`, run `python -m tracker.commercial_delivery --evidence evidence --output commercial-delivery.json` from the tested checkout. The generated packet holds the rollout recommendation, evidence and owners. A customer or delegated human must enter an actual disposition outside this simulation.
