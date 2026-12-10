"""Synthetic cross-framework governance evidence. No compliance/authorization claims."""
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

SOURCE = {
 "fedramp_ksi": "FedRAMP Consolidated Rules for 2026, Class A, 2026-12-01 KSI revisions; https://www.fedramp.gov/2026/providers/20x/a/key-security-indicators/",
 "oscal": "OSCAL component-definition illustrative export; official schema validation NOT performed",
 "iso": "ISO/IEC 42001 and ISO/IEC 27701 selected thematic mapping, not normative text",
 "financial": "GLBA Safeguards Rule, PCI DSS v4.0.1, SOX ITGC applicability illustrative only"
}
MAPPINGS = [
 ("AI-01","ISO/IEC 42001","AI impact assessment","ai_governance","EV-AI-01"),
 ("PR-01","ISO/IEC 27701","Privacy responsibility and PII processing assessment","privacy_officer","EV-PR-01"),
 ("FI-01","GLBA Safeguards Rule","Risk assessment and safeguards oversight","security_officer","EV-FI-01"),
 ("FI-02","PCI DSS 4.0.1","Change control for in-scope payment environment","change_manager","EV-FI-02"),
 ("FI-03","SOX ITGC","Financial-reporting relevant change approval","it_control_owner","EV-FI-03"),
 ("KSI-CMT-LMC","FedRAMP 20x Class A","Logging changes","cloud_security","EV-KSI-01"),
 ("KSI-MLA-EVC","FedRAMP 20x Class A","Evaluating configurations","cloud_security","EV-KSI-02"),
 ("KSI-SVC-VRI","FedRAMP 20x Class A","Validating resource integrity","release_owner","EV-KSI-03")
]
def digest(obj):
    return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(",",":")).encode()).hexdigest()
def parse_time(value):
    d=datetime.fromisoformat(value.replace("Z","+00:00"))
    if d.tzinfo is None: raise ValueError("timezone required")
    return d.astimezone(timezone.utc)
def evaluate(evidence, now, max_age_days=30):
    results=[]
    for control,framework,description,owner,eid in MAPPINGS:
        item=evidence.get(eid)
        status="missing"
        if item:
            try:
                measured=parse_time(item["measured_at"])
                content=item["observation"]
                if not isinstance(content,dict): raise ValueError("observation must be object")
                if digest(content)!=item["sha256"]: status="integrity_failure"
                elif measured>now: status="future_dated"
                elif (now-measured).total_seconds()>max_age_days*86400: status="stale"
                elif item.get("result")!="pass": status="failed"
                else: status="fixture_pass"
            except (ValueError,KeyError,TypeError): status="invalid"
        results.append(dict(control=control,framework=framework,description=description,owner=owner,evidence_id=eid,status=status,independent_review="pending"))
    return results
def evaluate_exceptions(exceptions,now):
    out=[]
    for e in exceptions:
        due=parse_time(e["expires_at"])
        out.append(dict(id=e["id"],control=e["control"],expired=now>=due,age_days=max(0,(now-parse_time(e["opened_at"])).days),repeat_count=e.get("repeat_count",0),escalate=now>=due or e.get("repeat_count",0)>1 or (now-parse_time(e["opened_at"])).days>30,disposition="pending_human_review"))
    return out
def build(now=None, evidence=None, exceptions=None):
    now=now or datetime.now(timezone.utc)
    evidence=evidence or {}
    exceptions=exceptions or []
    rows=evaluate(evidence,now)
    risk=evaluate_exceptions(exceptions,now)
    eligible=all(x["status"]=="fixture_pass" for x in rows) and not any(x["escalate"] for x in risk)
    report={"kind":"synthetic_governance_evidence","as_of":now.isoformat(),"sources":SOURCE,"controls":rows,"exceptions":risk,"metrics":{"controls_total":len(rows),"fixture_pass":sum(x["status"]=="fixture_pass" for x in rows),"missing_or_unverified":sum(x["status"]!="fixture_pass" for x in rows),"escalations":sum(x["escalate"] for x in risk)},"technical_gate":"LAB_ELIGIBLE_NOT_APPROVED" if eligible else "BLOCKED","human_approval":"not_provided","assumptions":["Fictional financial-services firm; no assertion of GLBA covered status, PCI cardholder-data environment or SOX issuer scope","Selected themes do not reproduce licensed ISO normative control text","FedRAMP 20x KSI evidence is synthetic and does not meet an authorization pathway"]}
    report["sha256"]=digest(report)
    return report
def oscal_component(report):
    # OSCAL-shaped export, intentionally not claimed schema-validated.
    import uuid
    components=[]
    for r in report["controls"]:
        components.append({"uuid":str(uuid.uuid5(uuid.NAMESPACE_URL,r["control"])),"type":"software","title":r["control"],"description":r["description"],"props":[{"name":"evidence-id","value":r["evidence_id"]},{"name":"fixture-status","value":r["status"]}]})
    return {"component-definition":{"uuid":str(uuid.uuid5(uuid.NAMESPACE_URL,"synthetic-governance-2026")),"metadata":{"title":"Synthetic governance crosswalk — NOT ASSESSED","last-modified":report["as_of"],"version":"0.1.0","oscal-version":"1.1.3"},"components":components}}
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--input",help="Synthetic JSON with evidence and exceptions")
    p.add_argument("--output-dir",default="governance-export")
    args=p.parse_args()
    source=json.loads(Path(args.input).read_text()) if args.input else {}
    report=build(evidence=source.get("evidence",{}),exceptions=source.get("exceptions",[]))
    dest=Path(args.output_dir);dest.mkdir(parents=True,exist_ok=True)
    for name,obj in [("management-report.json",report),("oscal-component-draft.json",oscal_component(report))]:
        (dest/name).write_text(json.dumps(obj,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report["metrics"],sort_keys=True))
    print(report["technical_gate"])
if __name__=="__main__":main()
