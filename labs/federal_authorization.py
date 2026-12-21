"""Assemble a synthetic authorization package and track operating evidence."""

import argparse
from collections import Counter
from datetime import datetime, timedelta
from hashlib import sha256
from html import escape
import json
from pathlib import Path

from app.workflow import digest

AS_OF = "2026-12-21T12:00:00+00:00"
HIGH = "https://www.fedramp.gov/2026/providers/rev5/d/controls/"
SRG = "https://public.cyber.mil/dccs/"
CNSSI = "https://rmf.org/wp-content/uploads/2022/10/CNSSI_1253_2022.pdf"

# Common SP 800-53 Rev. 5 IDs for the selected comparison. DoD deltas and NSS
# overlays require their own source versions and an authorized boundary decision.
CONTROLS = {
    "AC-2": ("access-control", "Identity", "Review privileged and service account lifecycles"),
    "AC-6": ("access-control", "Identity", "Test role scoping and separate administrator duties"),
    "AU-2": ("audit-and-accountability", "Logging", "Reconcile required audit events and custody"),
    "CA-7": ("assessment-authorization-and-monitoring", "Assurance", "Verify evidence cadence and owner escalation"),
    "CM-6": ("configuration-management", "Platform", "Review configuration baseline and security deviations"),
    "CP-9": ("contingency-planning", "Continuity", "Run a witnessed backup and restoration drill"),
    "SC-7": ("system-and-communications-protection", "Network", "Verify tenant isolation, approved connections and egress"),
    "SI-2": ("system-and-information-integrity", "Platform", "Validate patch policy and sample remediation"),
}
CNSSI_TABLES = {"AC": "D-1", "AU": "D-3", "CA": "D-4", "CM": "D-5",
                "CP": "D-6", "SC": "D-18", "SI": "D-19"}
IL5_REFERENCES = {"SC-7": ["3.7.3 impact scope", "5.9.1 Cloud Access Point", "5.9.2 network planes"],
                  "CA-7": ["6.4 continuous monitoring and POA&Ms"]}
SRG_COPY = "https://rmf.org/wp-content/uploads/2025/05/DoD-Cloud-Service-Provider-SRG-Jan-2025.pdf"

SOURCES = {"aws-config": "AWS", "azure-policy": "Azure", "gcp-scc": "GCP"}
REQUIRED = {("AWS", control) for control in CONTROLS} | {("Azure", "CM-6"), ("GCP", "SI-2")}


def time(value):
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() is None:
        raise ValueError("Evidence timestamp needs a UTC offset")
    return parsed


def crosswalk():
    rows = []
    for ident, (family, owner, evidence) in CONTROLS.items():
        rows.append({"control": ident, "fedramp_high_reference": HIGH + family + "/",
                     "owner": owner, "shared_test_objective": evidence,
                     "il5": {"srg_source": SRG, "public_review_copy": SRG_COPY,
                             "related_sections": IL5_REFERENCES.get(ident, ["3.7.3 impact scope"]),
                             "review_state": "pending", "cci_ids": [],
                             "action": "Verify applicable baseline, parameters, CCIs and customer responsibilities against approved SRG package"},
                     "cnssi_1253": {"source": CNSSI, "edition": "2022", "appendix_d_table": CNSSI_TABLES[ident.split("-")[0]],
                                    "review_state": "pending",
                                    "action": "Confirm CIA categorization, Appendix D selection, overlays, tailoring and inheritance"}})
    return {"scope": "selected FedRAMP High control comparison and DoD/NSS applicability worksheet", "rows": rows,
            "nss_categorization": {"confidentiality": "high", "integrity": "high", "availability": "moderate",
                                   "basis": "illustrative impact assumptions pending information type validation",
                                   "selection_method": "preserve separate CIA values and review the Appendix D privacy baseline",
                                   "nss_overlay_selection": "pending mission owner and authorizing official review"}}


def normalize(envelope):
    kind, raw = envelope["source"], envelope["payload"]
    if kind == "aws-config":
        state = {"COMPLIANT": "pass", "NON_COMPLIANT": "fail"}.get(raw["ComplianceType"])
        resource, observed = raw["ComplianceResourceId"], raw["OrderingTimestamp"]
    elif kind == "azure-policy":
        state = {"Compliant": "pass", "NonCompliant": "fail"}.get(raw["complianceState"])
        resource, observed = raw["resourceId"], raw["timestamp"]
    elif kind == "gcp-scc":
        # A finding can attest a failure. Inactive and absent findings do not attest compliance.
        state = "fail" if raw["state"] == "ACTIVE" else None
        resource, observed = raw["resourceName"], raw["eventTime"]
    else:
        raise ValueError("Unsupported provider export")
    control = envelope["control"]
    if control not in CONTROLS or not resource or envelope["scope"] not in {"fixture", "operator-export"}:
        raise ValueError("Unsupported control, resource or evidence scope")
    return {"provider": SOURCES[kind], "control": control, "scope": envelope["scope"],
            "resource": resource, "state": state or "unverified", "observed_at": time(observed),
            "source_sha256": digest(envelope)}


def monitor(envelopes, cutoff):
    cutoff = time(cutoff)
    latest = {}
    for envelope in envelopes:
        row = normalize(envelope)
        if row["observed_at"] > cutoff:
            raise ValueError("Future evidence")
        key = row["provider"], row["control"], row["resource"]
        previous = latest.get(key)
        if previous and previous["observed_at"] == row["observed_at"]:
            raise ValueError("Duplicate timestamp for provider/control/resource")
        if not previous or previous["observed_at"] < row["observed_at"]:
            latest[key] = row
    result = []
    pairs = REQUIRED | {(k[0], k[1]) for k in latest}
    for provider, control in sorted(pairs):
        samples = []
        for key, row in sorted(latest.items()):
            if key[:2] != (provider, control):
                continue
            age = (cutoff - row["observed_at"]).total_seconds()
            samples.append({**row, "observed_at": row["observed_at"].isoformat(), "age_seconds": age,
                            "state": "stale" if age > 86400 else row["state"]})
        states = {row["state"] for row in samples}
        state = next((s for s in ("fail", "stale", "unverified", "pass") if s in states), "missing")
        result.append({"id": f"{provider}-{control}", "provider": provider, "control": control,
                       "state": state, "samples": samples, "cadence_hours": 24, "owner": CONTROLS[control][1]})
    return {"as_of": cutoff.isoformat(), "rows": result, "counts": dict(Counter(row["state"] for row in result))}


def fixtures():
    return [
        {"source": "aws-config", "control": control, "scope": "fixture",
         "payload": {"ComplianceResourceId": "gov-" + control, "OrderingTimestamp": stamp,
                     "ComplianceType": verdict}}
        for control, stamp, verdict in (
            ("AC-2", AS_OF, "COMPLIANT"),
            ("AU-2", "2026-12-19T12:00:00+00:00", "COMPLIANT"),
            ("SC-7", AS_OF, "NON_COMPLIANT"))
    ] + [
        {"source": "azure-policy", "control": "CM-6", "scope": "fixture",
         "payload": {"resourceId": "azure-fixture", "timestamp": AS_OF, "complianceState": "Compliant"}},
        {"source": "gcp-scc", "control": "SI-2", "scope": "fixture",
         "payload": {"resourceName": "gcp-fixture", "eventTime": AS_OF, "state": "ACTIVE"}},
    ]


def package(envelopes, cutoff, shared=None):
    monitoring = monitor(envelopes, cutoff)
    docs = crosswalk()
    aws_rows = [row for row in monitoring["rows"] if row["provider"] == "AWS"]
    due = (time(cutoff) + timedelta(days=30)).date().isoformat()
    poam = []
    for row in monitoring["rows"]:
        if row["state"] != "pass":
            poam.append({"id": "POAM-" + row["id"], "evidence_id": row["id"], "control": row["control"],
                         "boundary": "GovCloud candidate" if row["provider"] == "AWS" else "separate comparative sandbox",
                         "condition": row["state"], "owner": row["owner"], "due": due,
                         "milestone": "Collect or correct evidence and submit a retest", "status": "open",
                         "closure_authority": "independent disposition pending"})
    ssp = {"system": "Fictional Federal AI Evidence Service", "boundary": "GovCloud reference workload",
           "excluded": ["Azure sandbox", "GCP sandbox", "classified data", "commercial AWS"],
           "environment": "reference only", "roles": ["system owner", "security owner", "mission owner", "AO"],
           "controls": [{"id": r["control"], "owner": r["owner"], "implementation": CONTROLS[r["control"]][2],
                         "implementation_status": "proposed", "evidence_id": r["id"]} for r in aws_rows]}
    assessment = {"type": "simulated 3PAO coordination", "assessment_plan": [
        {"test": "TEST-" + row["control"], "control": row["control"], "objective": CONTROLS[row["control"]][2],
         "methods": ["examine", "interview", "test"], "evidence_id": row["id"]} for row in aws_rows],
        "workflow": ["confirm scope", "agree test plan", "sample evidence", "issue draft findings", "review retests", "issue report"],
        "observations": [{"evidence_id": row["id"], "fixture_outcome": row["state"]} for row in aws_rows],
        "assessment_independence": "pending qualified assessor", "assessment_report": "simulation only"}
    if shared is not None:
        if digest(shared["record"]) != shared["sha256"] or shared["record"]["aws_api_calls"] != 0:
            raise ValueError("Expected the checksummed shared synthetic AWS receipt")
        ssp["supplemental_design_evidence"] = shared["sha256"]
    decision = {"recommendation": "HOLD", "authority": "AO decision pending", "authorized_to_operate": False,
                "reasons": ["Verify approved hosting scope and IL5 mission eligibility", "Complete control and overlay review",
                            "Obtain independently assessed operating evidence and residual risk acceptance"],
                "open_govcloud_findings": sum(r["boundary"] == "GovCloud candidate" for r in poam),
                "artifacts": {name: digest(record) for name, record in (("ssp", ssp), ("poam", poam),
                               ("assessment", assessment), ("monitoring", monitoring), ("crosswalk", docs))}}
    return {"crosswalk": docs, "ssp": ssp, "poam": poam, "assessment": assessment, "monitoring": monitoring,
            "ato-decision": decision}


def dashboard(records):
    monitor = records["monitoring"]
    rows = "".join("<tr>" + "".join(f"<td>{escape(str(row[k]))}</td>"
                   for k in ("provider", "control", "state", "owner")) + "</tr>" for row in monitor["rows"])
    links = "".join(f'<li><a href="{name}.json">{escape(name)}</a></li>' for name in records)
    return ('<!doctype html><html lang="en"><meta charset="utf-8"><title>Authorization readiness</title>'
            '<style>body{font:16px system-ui;max-width:64rem;margin:3rem auto;padding:0 1rem}'
            'td,th{padding:.55rem;text-align:left;border-bottom:1px solid #ddd}</style>'
            '<h1>Authorization readiness</h1><p><strong>Hold</strong> · Synthetic assessment package</p>'
            f'<p>Evidence cutoff {escape(monitor["as_of"])}</p><table><thead><tr>'
            '<th>Provider</th><th>Control</th><th>Evidence state</th><th>Owner</th></tr></thead>'
            f'<tbody>{rows}</tbody></table><h2>Review documents</h2><ul>{links}</ul></html>\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--shared", type=Path)
    parser.add_argument("--as-of", default=AS_OF)
    args = parser.parse_args()
    inputs = json.loads(args.evidence.read_bytes()) if args.evidence else fixtures()
    shared = json.loads(args.shared.read_bytes()) if args.shared else None
    records = package(inputs, args.as_of, shared)
    args.output.mkdir(parents=True, exist_ok=False)
    for name, record in records.items():
        (args.output / (name + ".json")).write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    (args.output / "index.html").write_text(dashboard(records), encoding="utf-8")
    (args.output / "SHA256SUMS").write_text("".join(f"{sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
        for p in sorted(args.output.iterdir())), encoding="ascii")
    print(json.dumps({"controls": len(CONTROLS), "evidence": records["monitoring"]["counts"],
                      "poam": len(records["poam"]), "decision": records["ato-decision"]["recommendation"]}))


if __name__ == "__main__":
    main()
