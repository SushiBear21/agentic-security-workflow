# Federal cloud authorization and leadership portfolio

Open `authorization/index.html` and `leadership/index.html` from the workflow artifact. The checkout, local test records, upstream revisions and SHA-256 manifests support reproduction.

| Deliverable | Review artifact |
| --- | --- |
| FedRAMP High and IL5 crosswalk | Eight selected common control topics, official High family references, public SRG sections and separate IL5 delta review, and explicit CCI and inheritance gaps |
| CNSSI 1253 mapping | Candidate CIA values and per-control Appendix D table references for baseline selection, tailoring, overlay and inheritance approvals |
| AWS GovCloud architecture | Reference boundary and responsibilities below, with a linked supplemental AWS design receipt |
| SSP and POA&M | Generated linked JSON with provisional ownership, control descriptions, milestones, evidence IDs and review status |
| Simulated 3PAO | Evidence request and test plan, fixture observations and retest workflow |
| Continuous monitoring | HTML dashboard and JSON report with per-resource freshness, pass, fail, missing and unverified states |
| ATO decision | Hold recommendation with reasons, open findings and document digests |
| Multi-cloud evidence | Offline readers for selected fields from AWS Config, Azure Policy and GCP Security Command Center exports. Classification-to-control mapping requires owner review |

## GovCloud authorization boundary

```mermaid
flowchart TD
    Access["Approved mission connection"] --> Workload["GovCloud workload account and private subnets"]
    Management["Separate management account"] --> Workload
    Workload --> Archive["GovCloud log archive and retention boundary"]
    Archive --> Review["Security account and assessment reviewers"]
    Peer["Separate Azure and GCP sandboxes"] --> Portal["Approved export review"]
    Review --> Portal
```

Verify the specific GovCloud region, services, identities, connection design, tenant isolation, applicable provider provisional authorization, service boundary and customer responsibility before use. Keep logs, backups, keys, configuration and metadata within the approved boundary and review transfer controls. Apply scoped workload and assessment roles. Treat the commercial AWS design evidence as supplementary design input. Azure and GCP are separate evidence sources and carry no inherited GovCloud or DoD assurance.

The selected FedRAMP High control references serve as the comparison anchor. Verify SRG version, authorized service scope, applicable CCIs, test objectives, overlays and parameters with the mission owner and assessor. The three CNSSI impact values are synthetic planning assumptions. The SSP and POA&M are local JSON review drafts. Convert approved content to the required submission templates or OSCAL profiles for the selected authorization path.

Use `python -m labs.federal_authorization --output NEW_DIR` to regenerate the default exercise. Add `--evidence FILE --as-of TIME` to read approved exports. Each row includes `source`, a reviewed `control` mapping, `scope`, and provider `payload`. Avoid real identifiers and sensitive content in public CI. The workflow uses a 24-hour lab cadence and imports local exports without cloud API calls. The GCP adapter treats an inactive or absent finding as insufficient evidence for a pass.

## Five leadership workstreams

The workflow regenerates the pinned Practice Director P&L and staffing model, 12-unit Zero Trust transformation, defensive AI evaluation, cyber acquisition scenarios and OT governance program. The acceptance packet includes timed practice lookups, phased Zero Trust gates, harmless RAG and authorization fixtures, a decision-bound acquisition review and OT safety gates. The AI evaluation reports fixture policy decisions and lower-level regression metrics. It does not measure live attack success. The acquisition lab accepts a model-drafted requirements file and requires an exact recommendation receipt for local review. The OT exercise uses NIST SP 800-82 Rev. 3 as its final baseline and tracks Rev. 4 draft changes for review.

- [FedRAMP Rev. 5 High](https://www.fedramp.gov/2026/providers/rev5/d/fedramp-certification/)
- [DoD Cloud Computing SRG entry point](https://public.cyber.mil/dccs/)
- [CNSSI 1253 (2022 public copy)](https://rmf.org/wp-content/uploads/2022/10/CNSSI_1253_2022.pdf)
- [GovCloud documentation](https://docs.aws.amazon.com/govcloud-us/latest/UserGuide/whatis.html)
- [NIST SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [NIST SP 800-82 Rev. 4 draft](https://csrc.nist.gov/pubs/sp/800/82/r4/ipd)
