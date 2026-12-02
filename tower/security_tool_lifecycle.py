"""Offline vendor lifecycle exercise; no vendor SDK, credentials, or cloud calls."""
import argparse
import csv
import json
from copy import deepcopy
from datetime import date
from pathlib import Path
from app.workflow import digest
from tower.adoption import measure
from tower.core import empty, transition, verify

AS_OF = date(2026, 12, 2)
BUDGET = 330000
# Synthetic contracts, not actual vendor pricing or measured operational performance.
ROWS = [
    ("edr", "CrowdStrike", "endpoint-security", "2026-01-01", "2026-12-31", 120000, 1000, 960, 999, 1000, 2),
    ("asset", "Axonius", "asset-security", "2026-04-01", "2027-03-31", 80000, 1000, 920, 995, 1000, 1),
    ("sase", "SASE (fictional primary)", "network-security", "2026-02-01", "2027-01-31", 100000, 500, 450, 998, 1000, 1),
    ("legacy", "SASE (fictional overlap)", "network-security", "2026-01-01", "2026-12-31", 20000, 50, 40, 990, 1000, 2),
]
ROLES = {"edr": "endpoint-security", "asset": "asset-security",
         "sase": "network-security", "legacy": "network-security"}
# Explicit overlap: the 50 legacy seats are contained within primary eligible cohort.
REQUIREMENTS = {
    "R-01": "Retain EDR and asset visibility; investigate uncovered assets.",
    "R-02": "Consolidate overlapping SASE contracts only after documented migration and acceptance.",
    "R-03": "Enforce local-only scope, scoped read permissions, and annual budget.",
    "R-04": "Require review of each commercial decision; no automatic purchase or renewal.",
}
def inventory():
    out = []
    for key, vendor, owner, start, end, cost, eligible, active, up, total, incidents in ROWS:
        out.append(dict(id=key, vendor=vendor, owner=owner, start=start, renewal=end,
                        annual_usd=cost, eligible=eligible, observed_covered=active,
                        sla_good=up, sla_total=total, open_incidents=incidents,
                        status="active", source="synthetic connector fixture"))
    return out

def reconcile(rows, observed):
    ids = {r["id"] for r in rows}
    if len(ids) != len(rows) or not ids <= set(ROLES):
        raise ValueError("Duplicate or unknown inventory IDs")
    if not isinstance(observed, dict) or not set(observed) <= set(ROLES):
        raise ValueError("Unknown observed inventory")
    result = []
    for row in rows:
        key = row["id"]
        n = observed.get(key)
        if n is not None and (type(n) is not int or not 0 <= n <= row["eligible"]):
            raise ValueError("Invalid observed count")
        result.append({"id": key, "expected": row["eligible"], "observed": n,
                       "missing": n is None, "gap": None if n is None else row["eligible"]-n})
    return result

def scorecards(rows):
    result = []
    for r in rows:
        renewal = date.fromisoformat(r["renewal"])
        if date.fromisoformat(r["start"]) > renewal:
            raise ValueError("Invalid contract period")
        days = (renewal-AS_OF).days
        coverage = r["observed_covered"]/r["eligible"]
        sla = r["sla_good"]/r["sla_total"]
        # Explicit rubric: red when coverage <90%, SLA <99.5%, or 2+ open incidents.
        health = "red" if coverage < .9 or sla < .995 or r["open_incidents"] >= 2 else (
            "amber" if coverage < .95 or days <= 60 else "green")
        result.append({"id": r["id"], "days_to_renewal": days,
                       "renewal_band": "due_or_overdue" if days <= 30 else "next_90_days" if days <= 90 else "later",
                       "coverage": coverage, "coverage_denominator": r["eligible"],
                       "sla": sla, "sla_denominator": r["sla_total"], "sla_target": .995,
                       "open_incidents": r["open_incidents"], "health": health,
                       "annual_usd": r["annual_usd"], "evidence_sha256": digest(r)})
    return result

def adoption():
    # Cohort is separate from endpoint coverage. No real users or timing claims.
    return measure(dict(schema_version=1, synthetic=True,
        window_start="2026-11-18T00:00:00Z", window_end="2026-12-02T00:00:00Z",
        eligible_users=["u1","u2","u3","u4","u5"], prior_active_users=["u1","u2","u3"],
        events=[dict(id=str(i), user_id=u, at="2026-11-26T12:00:00Z", kind=k)
                for i,(u,k) in enumerate([("u1","workflow_completed"),("u2","workflow_completed"),
                   ("u4","workflow_completed"),("u3","workflow_failed"),("u2","workflow_completed")])]))

def configuration():
    return {"scope":"local", "resources":{
        r["id"]: {"owner":r["owner"], "annual_usd":r["annual_usd"],
                 "permissions":["read_inventory"], "public_access":False}
        for r in inventory()}}

def target():
    c = configuration()
    del c["resources"]["legacy"]
    c["resources"]["sase"]["annual_usd"] = 110000
    c["resources"]["sase-pilot"] = {"owner":"network-security","annual_usd":5000,
                                  "permissions":["read_inventory"],"public_access":False}
    return c

def cost(config):
    return sum(r["annual_usd"] for r in config["resources"].values())

def validate(config):
    if set(config) != {"scope","resources"} or config["scope"] != "local":
        raise ValueError("Local-only configuration required")
    rows = config["resources"]
    allowed = {**ROLES, "sase-pilot":"network-security"}
    if not isinstance(rows, dict) or not {"edr","asset","sase"} <= set(rows) <= set(allowed):
        raise ValueError("Required or unapproved resource")
    for key,r in rows.items():
        if (set(r) != {"owner","annual_usd","permissions","public_access"} or
            r["owner"] != allowed[key] or r["permissions"] != ["read_inventory"] or
            r["public_access"] is not False or type(r["annual_usd"]) is not int or
            not 0 <= r["annual_usd"] <= BUDGET):
            raise ValueError("Invalid resource scope, owner, permissions, or cost")
    if cost(config) > BUDGET:
        raise ValueError("Budget exceeded")

def plan(baseline, candidate, migration):
    validate(baseline)
    validate(candidate)
    if "legacy" in baseline["resources"] and "legacy" not in candidate["resources"]:
        # Explicitly simulated acceptance, no production assertion.
        expected = {"synthetic":True,"eligible":50,"migrated":50,"accepted":True}
        if migration != expected:
            raise ValueError("Legacy retirement lacks migration acceptance")
    b,c=baseline["resources"],candidate["resources"]
    return {"synthetic":True,"baseline_sha256":digest(baseline),
            "candidate":deepcopy(candidate),"candidate_sha256":digest(candidate),
            "migration":deepcopy(migration),"requirements":["R-02","R-03","R-04"],
            "create":sorted(set(c)-set(b)),"delete":sorted(set(b)-set(c)),
            "update":sorted(k for k in set(b)&set(c) if b[k]!=c[k]),
            "annual_before_usd":cost(baseline),"annual_after_usd":cost(candidate)}

def decision(state, key, evidence, requirement, action, approver="fixture-procurement-reviewer",
             approved=True):
    """Reuse existing immutable findings, exact-digest decisions, tickets and audit chain."""
    if approver != "fixture-procurement-reviewer":
        raise ValueError("Reviewer role not allowed")
    f = dict(id=key,synthetic=True,kind="vendor",category="vendor_assurance_gap",
             title=action,owner="fixture vendor-risk lead",likelihood=3,impact=4,
             milestone=requirement,due="2026-12-31",dependencies=[],
             evidence="Synthetic evidence SHA-256: "+digest(evidence),expected_positive=True)
    state,_=transition(state,"ingest",{"findings":[f]},"fixture-requester",100)
    state,p=transition(state,"propose",{"id":key,"draft":action,"provider":"reference_fixture"},
                       "fixture-requester",101)
    state,_=transition(state,"approve" if approved else "reject",
                       {"id":p,"sha256":p,"effort_seconds":0},approver,102)
    if approved:
        state,_=transition(state,"execute",{"id":p},"fixture-operator",103)
    return state,p

def apply(baseline, proposed, state, ticket, now=104):
    verify(state)
    if plan(baseline, proposed["candidate"], proposed["migration"]) != proposed:
        raise ValueError("Plan changed or baseline drift")
    p=state["proposals"].get(ticket,{})
    t=state["tickets"].get(ticket)
    f=state["findings"].get("PLAN-36",{})
    a=p.get("approval") or {}
    if (not t or p.get("state")!="EXECUTED" or p.get("payload")!=t["payload"] or
        p["payload"]["finding_id"]!="PLAN-36" or
        f.get("evidence")!="Synthetic evidence SHA-256: "+digest(proposed) or
        a.get("actor")!="fixture-procurement-reviewer" or a.get("decision")!="approve" or
        not a["at"] <= now < a["expires"]):
        raise ValueError("Exact reviewed plan ticket required")
    return deepcopy(proposed["candidate"])

def exercise():
    rows=inventory()
    scores=scorecards(rows)
    baseline,candidate=configuration(),target()
    migration={"synthetic":True,"eligible":50,"migrated":50,"accepted":True}
    proposed=plan(baseline,candidate,migration)
    decisions=[
        ("RENEW-EDR",rows[0],"R-01","Review EDR renewal; remediate 40 uncovered endpoints",True),
        ("RENEW-ASSET",rows[1],"R-01","Review asset renewal; reconcile 80 uncovered assets",True),
        ("CONSOLIDATE",proposed,"R-02","Consolidate overlapping SASE after fixture acceptance",True),
        ("EXPAND",proposed,"R-03","Approve bounded 5000 USD SASE pilot",True),
        ("UNBOUNDED",proposed,"R-04","Reject unbounded expansion request",False),
        ("PLAN-36",proposed,"R-03","Authorize exact local fixture change",True),
    ]
    state=empty()
    links=[]
    for key,evidence,req,action,approved in decisions:
        state,p=decision(state,key,evidence,req,action,approved=approved)
        links.append({"id":key,"requirement":req,"evidence_sha256":digest(evidence),
                      "proposal_sha256":p,"decision":"approved_fixture" if approved else "denied_fixture",
                      "action":action})
    try:
        apply(baseline,proposed,state,links[-2]["proposal_sha256"])
    except ValueError:
        denied=True
    else:
        raise RuntimeError("Denied proposal unexpectedly executed")
    applied=apply(baseline,proposed,state,links[-1]["proposal_sha256"])
    # Recovery is a separately reviewed reverse plan, not an automatic destructive write.
    reverse=plan(applied,baseline,None)
    recovery_state,recovery_ticket=decision(empty(),"PLAN-36",reverse,"R-03",
                                          "Authorize exact local rollback")
    restored=apply(applied,reverse,recovery_state,recovery_ticket)
    assert digest(restored)==digest(baseline)
    verify(state)
    return {"synthetic":True,"as_of":AS_OF.isoformat(),"requirements":REQUIREMENTS,
            "inventory":rows,"reconciliation":reconcile(rows,{r["id"]:r["observed_covered"] for r in rows}),
            "scorecards":scores,"adoption":adoption(),"decisions":links,
            "plan":proposed,"baseline":baseline,"applied":applied,"restored":restored,
            "rollback_plan":reverse,"rollback_ticket":recovery_ticket,
            "rollback_state":recovery_state,"audit_state":state,"denied_no_effect":denied,
            "budget_usd":BUDGET,"annual_savings_usd":cost(baseline)-cost(applied),
            "headroom_usd":BUDGET-cost(applied),"rollback_verified":digest(restored)==digest(baseline),
            "scope":"synthetic estimates, local fixture decisions; no live vendor or cloud operations"}

def generate(output):
    out=Path(output)
    out.mkdir(parents=True,exist_ok=False)
    report=exercise()
    for name,value in {"report":report,"baseline":report["baseline"],"candidate":report["applied"]}.items():
        data={"configuration":value} if name!="report" else value
        (out/(name+".json")).write_text(json.dumps(data,indent=2)+"\n")
    with (out/"dashboard.csv").open("w",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=list(report["scorecards"][0]))
        writer.writeheader()
        writer.writerows(report["scorecards"])
    lines=["# Synthetic security tooling dashboard","",
           "Annual current: $%s | proposed: $%s | savings: $%s | headroom: $%s" %
           (cost(report["baseline"]),cost(report["applied"]),report["annual_savings_usd"],report["headroom_usd"]),
           "", "| Tool | Coverage | SLA | Health | Days to renewal |",
           "|---|---:|---:|---|---:|"]
    for r in report["scorecards"]:
        lines.append("| %s | %.1f%% | %.1f%% | %s | %s |" %
                     (r["id"],100*r["coverage"],100*r["sla"],r["health"],r["days_to_renewal"]))
    lines += ["","Activation: %s/%s; retention: %s/%s" %
              tuple(report["adoption"][k] for k in ("active_users","eligible_users","retained_users","prior_active_users")),
              "All prices, populations, SLA samples and decisions are fictional. Coverage is per tool, not summed."]
    (out/"dashboard.md").write_text("\n".join(lines)+"\n")
    manifest={p.name:digest(json.loads(p.read_text())) for p in out.glob("*.json")}
    (out/"canonical-json-manifest.json").write_text(json.dumps(manifest,indent=2)+"\n")
    return report

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",required=True)
    a=p.parse_args()
    r=generate(a.output)
    print(json.dumps({k:r[k] for k in ("annual_savings_usd","headroom_usd","rollback_verified","denied_no_effect")}))
