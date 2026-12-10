# Combined defensive incident exercise

The lab associates a Sysmon case and an AI model canary rejection through an explicit fixture scenario. The endpoint workbench parses the pinned Sysmon fixture, correlates the SIEM case, and records isolation and rollback in disposable SQLite. The AI drill uses the existing output-contract monitor and stable-route checks. The exercise has zero live model, EDR or cloud calls.

```sh
python -m tower.combined_incident --endpoint-checkout PATH_TO_PINNED_WORKBENCH --output combined-incident.json
```

Use a clean checkout of [the endpoint workbench](https://github.com/SushiBear21/aws-security-response-lab/pull/2) at `7018def69bf97feda639e76cfc880e4f92f8b0f0`. The default uses scripted fixture approvals. Add `--manual-approval` to ask the local operator for separate confirmations of the exact isolation and rollback digests. Local confirmation is self-attested.

The case record identifies the fixture commander and captures detection, triage, approval, containment, rollback, validated recovery and stable-only resume on the same clock. Timings measure elapsed time within a local rehearsal. The post-incident corrective action is assigned to Detection Engineering and checks that redelivery of seven events creates zero new cases. A human reviewer should reperform the exercise, inspect the incident decisions and attest separately to any approval they actually supplied.

On December 10, 2026, an offline rehearsal using the exported pinned source recorded 0.045573 seconds from detection to containment and 0.115424 seconds from containment to validated recovery. It ingested seven events, correlated three events into one case, denied both unapproved actions, and restored the simulated connected state. The branch suite ran 133 tests, with 131 passing and two checkout-dependent integration tests skipped. The new CI workflow exercises the pinned endpoint checkout directly.
