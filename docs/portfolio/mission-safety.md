# Mission safety and execution evidence

| Workstream | Evidence |
| --- | --- |
| Mandatory safety case | A mission ledger requires the exact safety case reference, mission, policy lifetime and a model evidence record. |
| Cross-session authorization | Approved intent and mission policy survive opening a second runner. Approval is single use. The legacy entry point denies requests on a mission-enrolled ledger. |
| Delegation | An exhaustive finite check compares the predicate used by the ledger with a reference authority lattice. The tested domain includes tenant, scope, time, depth and revocation. |
| Planner validation | Fixed negative fixtures exercise wrong mission, missing evidence reference, unregistered capability, invalid cost and peer approval. |
| Capability restriction | The application admits one mock action. The existing Docker rehearsal also runs the mission with network disabled, read-only root and dropped capabilities. |
| Model behavior | A fixture compares expected outcomes and rejects behavior drift, missing cases and unknown cases. Trusted admission must supply the evidence record. Real backdoor detection requires a separate model evaluation and operating assurance. |
| Multi-agent mission budget | A shared SQLite transaction enforces budget and exactly one effect across two planners and reopened sessions. |
| Incident evidence | Stable reason codes and the ledger hash chain record denied decisions for inspection. The existing enterprise verifier binds the exported rehearsal to its source revision. |

Run `python -m labs.mission_safety --database NEW_LEDGER.sqlite`, or use `mission-safety.json` in the enterprise evidence bundle and `mission-container.json` in the integrated closeout bundle.

The rehearsal uses trusted in-process fixture identities. Authentication, clock and custody are deployment responsibilities. The finite proof covers the predicate over the stated domain. Audit labels describe decisions at this boundary. The SQLite effect is a mock record.
