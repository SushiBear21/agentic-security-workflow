"""Map audit workpapers into a traceable customer trust and remediation register."""
from app.workflow import digest
from labs.portfolio_closeout import customer_trust

MAPPINGS = {
    "A-ACCESS": ("CC6.1", "A.5.18"),
    "SH-LOG": ("CC7.2", "A.8.15"),
    "B-PATCH": ("CC7.1", "A.8.8"),
    "SH-MON": ("CC7.2", "A.8.16"),
    "B-CHANGE": ("CC8.1", "A.8.32"),
}


def packet(audit):
    trust = customer_trust(audit)
    remediation = []
    controls = []
    for row in audit["requests"]:
        finding = audit["findings"].get(row.get("finding"))
        samples = row["sample"]
        mapping = MAPPINGS.get(row["control"])
        if mapping:
            controls.append({"request": row["id"], "owner": row["owner"], "control": row["control"],
                             "soc_2_tsc": mapping[0], "iso_27001_2022_annex_a": mapping[1],
                             "status": row["status"], "sample_sha256": digest(samples)})
        if finding:
            linked = audit.get("shared_aws_reconciliation", {})
            retest = (linked if row["id"] == linked.get("request") else None)
            remediation.append({"finding": row["finding"], "request": row["id"], "owner": finding["owner"],
                                "baseline": row["status"], "next_action": finding["action"],
                                "retest_evidence": retest, "retest_reference": finding["retest"],
                                "state": "awaiting independent closure" if retest else "awaiting evidence and retest",
                                "closure": "pending"})
    if {row["finding"] for row in remediation} != audit["findings"].keys():
        raise ValueError("Each audit finding must map back to an evidence request")
    return {**trust, "mapping_scope": "selected illustrative control mappings",
            "controls": controls, "remediation": remediation, "customer_disclosure": "hold for review"}
