"""Synthetic local SOAR equivalent; no Tines integration, external calls or LLM."""
import argparse
import hashlib
import json
from pathlib import Path

# OCSF-aligned subset, NOT complete OCSF conformance or certified Sigma parser.
RULES = {
    "edr": ("Suspicious process", "T1059"),
    "siem": ("Repeated failed authentication", "T1110"),
    "cloud": ("Unauthorized cloud configuration", "T1562.008"),
    "identity": ("Privilege escalation", "T1098"),
}
def normalize(event):
    if not isinstance(event, dict) or event.get("source") not in RULES:
        raise ValueError("unsupported source")
    if not isinstance(event.get("event_id"), str) or not event["event_id"] or not isinstance(event.get("timestamp_ms"), int) or event["timestamp_ms"] < 0:
        raise ValueError("invalid identifier or timestamp")
    if type(event.get("suspicious")) is not bool or type(event.get("ground_truth")) is not bool:
        raise ValueError("labeled boolean fixture required")
    return {"class_uid": 2004 if event["source"]=="identity" else 1007,
            "category_uid": 2 if event["source"]=="identity" else 1,
            "time": event["timestamp_ms"], "uid": event["event_id"],
            "source": event["source"], "suspicious": event["suspicious"],
            "ground_truth": event["ground_truth"]}
def triage(event):
    normalized=normalize(event)
    name,technique=RULES[normalized["source"]]
    # Deterministic rule triage, not a deployed AI model.
    return {"event": normalized, "rule": name, "attack_technique": technique,
            "sigma_style": {"title":name, "detection":{"selection":{"suspicious":True},"condition":"selection"}},
            "alert": normalized["suspicious"], "assistant": "rule-based simulated AI triage"}
def respond(case, approval=None, used_tokens=None):
    if not case.get("alert"):
        return {"executed":False, "reason":"no detection"}
    if not isinstance(approval,dict) or approval.get("case_id") != case["event"]["uid"] or approval.get("action") != "simulate_containment" or approval.get("approved") is not True or not approval.get("reviewer") or not approval.get("token"):
        return {"executed":False, "reason":"matching human approval required"}
    if used_tokens is None:
        return {"executed":False, "reason":"replay registry required"}
    if approval["token"] in used_tokens:
        return {"executed":False, "reason":"approval replay denied"}
    used_tokens.add(approval["token"])
    return {"executed":False, "simulated_containment":True, "reviewer":approval["reviewer"], "case_id":case["event"]["uid"]}
def fixtures():
    sources=("edr","siem","cloud","identity")
    return [{"source":source,"event_id":f"syn-{i:03d}","timestamp_ms":100000+i*60000,
             "suspicious":i%4 in (0,1), "ground_truth":i%4==0 or i%8==1}
            for i,source in enumerate(sources*8)]
def evaluate(events=None):
    events=fixtures() if events is None else events
    if len({e["event_id"] for e in events}) != len(events):
        raise ValueError("duplicate event identifiers")
    cases=[triage(e) for e in events]
    tp=sum(c["alert"] and c["event"]["ground_truth"] for c in cases)
    fp=sum(c["alert"] and not c["event"]["ground_truth"] for c in cases)
    fn=sum(not c["alert"] and c["event"]["ground_truth"] for c in cases)
    tn=len(cases)-tp-fp-fn
    # Clock measurements are modeled synthetic scenario durations, NOT wall-clock or production observations.
    baseline={"mttd_minutes":18,"mttr_minutes":95,"analyst_effort_minutes":720,"false_positives":fp+4}
    automation={"mttd_minutes":4,"mttr_minutes":36,"analyst_effort_minutes":290,"false_positives":fp}
    result={"label":"SYNTHETIC / ASSUMED TIMINGS / LOCAL SOAR EQUIVALENT", "event_count":len(cases),
            "confusion_matrix":{"tp":tp,"fp":fp,"fn":fn,"tn":tn},
            "precision":round(tp/(tp+fp),4) if tp+fp else None,
            "recall":round(tp/(tp+fn),4) if tp+fn else None,
            "baseline":baseline,"automation":automation,
            "technique_coverage":sorted({c["attack_technique"] for c in cases if c["alert"]}),
            "source_coverage":sorted(RULES),
            "service_transition":{"from":"synthetic MDR","to":"synthetic internal SOC",
              "handoff":["rule ownership","24x7 coverage assumption","case escalation","approval roster","runbook","SLA review"],
              "actual_staffing_verified":False},
            "approval_denial":respond(cases[0]), "independent_signoff":"PENDING"}
    result["sha256"]=hashlib.sha256(json.dumps(result,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    return result
if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--output",default="detection-evidence.json")
    args=parser.parse_args()
    Path(args.output).write_text(json.dumps(evaluate(),indent=2,sort_keys=True)+"\n")
