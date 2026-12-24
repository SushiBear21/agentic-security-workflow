"""Regulated control evidence, defensive graph analysis, and board decisions."""

from html import escape

from app.workflow import digest
from labs.enterprise_defense import apply_data_remediation, dspm
from labs.enterprise_governance import architecture, third_party
from labs.platform_data import classify

SEC = "https://www.sec.gov/files/rules/final/2024/34-100155.pdf"
FTC = "https://www.ftc.gov/business-guidance/resources/ftc-safeguards-rule-what-your-business-needs-know"
DFS = "https://www.dfs.ny.gov/system/files/documents/2023/12/rf23_nycrr_part_500_amend02_20231101.pdf"


def regulatory(incident_hours=(74, 50, 25 * 24)):
    # The three fictional scenarios assume that the applicable triggering
    # conditions and timestamps are already established by counsel.
    controls = [
        ("SEC Regulation S-P", "17 CFR 248.30(a)(3)-(5)", SEC, "covered institution",
         "Covered incident response, customer notification analysis and provider oversight", 72,
         "provider awareness to covered institution notification for the qualifying provider breach"),
        ("GLBA / FTC Safeguards Rule", "16 CFR 314.4(f), (j)", FTC,
         "financial institution within FTC jurisdiction",
         "Provider oversight and notice to FTC for a qualifying notification event", 30 * 24,
         "discovery to FTC notice, assuming qualifying event involving at least 500 consumers"),
        ("NYDFS Part 500", "23 NYCRR 500.11, 500.17(a)", DFS, "covered entity",
         "Service provider security and notice to DFS of a reportable incident", 72,
         "covered entity determination to DFS notification for a reportable incident"),
    ]
    elapsed = dict(zip(("SEC Regulation S-P", "NYDFS Part 500", "GLBA / FTC Safeguards Rule"),
                       incident_hours, strict=True))
    rows = []
    for name, section, source, applicability, requirement, hours, clock in controls:
        observed = elapsed[name]
        if type(observed) is not int or observed < 0:
            raise ValueError("Elapsed hours must be a nonnegative integer")
        rows.append({"framework": name, "cite": section, "source": source, "applies_if": applicability,
                     "control_design": requirement, "time_basis": clock, "outer_limit_hours": hours,
                     "fixture_elapsed_hours": observed, "result": "pass maximum window" if observed <= hours else "fail",
                     "owner": "Privacy and Compliance",
                     "applicability_status": "synthetic assumptions; counsel review pending"})
    return {"control_mapping": rows, "supplier_review": third_party(),
            "customer_data_controls": ["inventory and least privilege", "access logging", "retention and disposal"],
            "board_reporting": {"open_timing_findings": sum(row["result"] == "fail" for row in rows),
                                "owner": "CISO and Compliance", "external_notification": "no actual incident or filing"},
            "limits": "Fixture tests outer windows only. Also evaluate promptness, coverage, exceptions and other obligations."}


def architecture_board():
    expired = architecture()
    current = architecture(20)
    return {"board": {"chair": "Chief Architect", "voting": ["Security", "Privacy", "Platform"],
                      "dissent": "Retention exception must remain bounded and reviewed"},
            "reference_architecture": ["private gateway", "identity-scoped retrieval", "approved model boundary",
                                       "immutable review logs", "backup and recovery"],
            "adr": expired["adr"], "exception_review": {"before_expiry": current["decision"],
                                                       "at_expiry": expired["decision"],
                                                       "record": expired["exception"]},
            "zero_trust_maturity": [{"pillar": "identity", "baseline": 2, "target": 3},
                                    {"pillar": "data", "baseline": 1, "target": 3},
                                    {"pillar": "workloads", "baseline": 2, "target": 4}],
            "lifecycle": ["inventory", "approve reference design", "deploy", "validate controls", "retire"],
            "independent_review": "pending"}


def knowledge_graph():
    types = {"asset-1": "asset", "id-1": "identity", "vuln-1": "finding", "ai-1": "model",
             "data-1": "dataset", "vendor-1": "vendor", "ctrl-1": "control", "ctrl-2": "control"}
    edges = [
        ("asset-1", "owned_by", "id-1"), ("asset-1", "serves", "ai-1"),
        ("ai-1", "uses", "data-1"), ("ai-1", "supported_by", "vendor-1"),
        ("vuln-1", "observed_on", "asset-1"), ("ctrl-1", "covers", "data-1"), ("ctrl-2", "covers", "ai-1"),
    ]
    supported = {target for _, kind, target in edges if kind == "covers"}
    evidence_targets = {"asset-1", "ai-1", "data-1"}
    scored = [{"entity": ident, "reason": "control coverage gap", "priority": 3 if ident == "asset-1" else 2}
              for ident in sorted(evidence_targets - supported)]
    draft = {"candidate": "asset-1", "claimed_priority": 3, "evidence_ids": ["vuln-1", "asset-1"]}
    checked = (set(draft["evidence_ids"]) <= types.keys() and
               any(r["entity"] == draft["candidate"] and r["priority"] == draft["claimed_priority"] for r in scored))
    return {"nodes": types, "relationships": [{"source": a, "relationship": b, "target": c} for a, b, c in edges],
            "control_coverage_findings": scored, "prioritization_draft": draft,
            "draft_supported_by_policy": checked, "draft_source": "scripted AI-assistance fixture",
            "scope": "defensive ownership and control coverage. No exploit or intrusion paths."}


def data_transformation():
    text = "Synthetic contact example@example.invalid"
    classification = classify(text)
    asset = {"id": "customer-contacts", "classification": "restricted" if classification == "restricted" else "internal",
             "entitlements": ["data-owner", "guest"], "public": True}
    before = dspm([asset])
    plan = {"asset_sha256": digest(asset), "changes": {"public": False, "entitlements": ["data-owner"]}}
    receipt = {"decision": "approve", "plan_sha256": digest(plan)}
    after = dspm([apply_data_remediation(asset, plan, receipt)])
    privacy = {"scope": "synthetic data discovery", "classification": asset["classification"],
               "ai_export": "deny" if asset["classification"] == "restricted" else "review",
               "source_sha256": digest(text), "raw_content_published": False,
               "retention_owner": "Privacy", "approved_use": "human-only review in this rehearsal"}
    return {"discovery": privacy, "exposure_before": before, "exposure_after": after,
            "remediation_sha256": receipt["plan_sha256"], "independent_validation": "pending"}


def board(risk, program, m_and_a, regulations):
    # Standalone scenarios share assumptions; do not add their exposures.
    return {"scope": "simulation; decision packet for a fictional board",
            "decision_requests": [
                {"topic": "modernization", "proposal": "Review the pilot investment tranche", "owner": "CISO",
                 "decision": "review pending", "program_usd": program["total_budget_usd"]},
                {"topic": "integration", "proposal": "Review the lowest-maturity target before proceeding",
                 "owner": "Integration Lead", "decision": m_and_a["targets"][-1]["decision"]},
                {"topic": "regulatory reporting", "proposal": "Resolve the late fixture notice",
                 "owner": "Compliance", "decision": "retest required"},
            ],
            "standalone_risk_exposures": [
                {"id": r["risk_id"], "decision_basis_expected_usd": r["decision_basis_expected_usd"], "state": r["state"]}
                for r in risk["risks"]],
            "open_remediations": risk["summary"]["open_remediations"],
            "regulatory_findings": regulations["board_reporting"]["open_timing_findings"],
            "performance_targets": program["tracking"],
            "approvals": {"risk_acceptance": "pending", "recorded_by": "fictional board secretariat"}}


def board_dashboard(packet):
    board = packet["board-report"]
    rows = "".join("<tr>" + "".join(f"<td>{escape(str(item[key]))}</td>" for key in ("topic", "proposal", "decision"))
                   + "</tr>" for item in board["decision_requests"])
    keys = ("transformation-program", "ma-integration", "three-lines-risk", "ai-investment",
            "financial-services-governance", "federal-customer-success", "architecture-board",
            "board-report", "knowledge-graph", "commercial-product", "data-security-transformation", "federal-capture")
    links = "".join(f'<li><a href="{key}.json">{key.replace("-", " ").capitalize()}</a></li>' for key in keys)
    return ("<!doctype html><html lang='en'><meta charset='utf-8'><title>Cybersecurity board review</title>"
            "<style>body{font:16px system-ui;max-width:66rem;margin:2rem auto;padding:0 1rem}"
            "table{border-collapse:collapse}td,th{padding:.65rem;text-align:left;border-bottom:1px solid #ddd}</style>"
            "<h1>Cybersecurity board review</h1><p>Synthetic portfolio and operating decisions</p>"
            f"<p>{board['open_remediations']} open remediations · {board['regulatory_findings']} timing finding</p>"
            "<table><thead><tr><th>Topic</th><th>Proposal</th><th>Decision</th></tr></thead>"
            f"<tbody>{rows}</tbody></table><h2>Portfolio workstreams</h2><ul>{links}</ul></html>\n")
