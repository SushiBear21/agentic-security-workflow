"""Offline executive portfolio companion: deterministic evidence, not LLM performance."""
import argparse
import html
import json
import statistics
from copy import deepcopy
from datetime import date, timedelta
from pathlib import Path
from time import perf_counter_ns, time
import math
import hashlib

from app.workflow import digest
from tower import adoption, core
from tower.access_demo import PRINCIPALS, verify_audit

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/executive_portfolio_v1.json"
OWNERS = {"security", "delivery", "enablement"}
MILESTONES = {"pilot", "launch", "scale"}
DIMENSIONS = {"strategy", "governance", "data", "workforce", "delivery", "measurement"}
FIELDS = {"id","owner","milestone","status","due","deps","risk","exception",
          "cost","benefit","value","feasibility"}


def require(ok):
    if not ok:
        raise ValueError("invalid synthetic portfolio or scope")


def integer(v, low, high):
    require(type(v) is int and low <= v <= high)


def day(v):
    require(isinstance(v, str))
    d = date.fromisoformat(v)
    require(d.isoformat() == v)
    return d


def validate(data):
    require(isinstance(data, dict) and set(data) == {
        "schema","synthetic","as_of","issues","maturity","training","economics"})
    require(data["synthetic"] is True and type(data["schema"]) is int and data["schema"] == 1)
    day(data["as_of"])
    rows = data["issues"]
    require(isinstance(rows, list) and 1 <= len(rows) <= 50)
    ids = set()
    for r in rows:
        require(isinstance(r, dict) and set(r) == FIELDS)
        ident = r["id"]
        require(isinstance(ident, str) and ident.startswith("EX-") and
                ident[3:].isascii() and ident[3:].isdigit() and len(ident) <= 8 and ident not in ids)
        ids.add(ident)
        require(r["owner"] in OWNERS and r["milestone"] in MILESTONES and r["status"] in {"open","done"})
        day(r["due"])
        if r["exception"] is not None:
            day(r["exception"])
        integer(r["risk"],1,25)
        for k in ("cost","benefit"):
            integer(r[k],0,10_000_000)
        for k in ("value","feasibility"):
            integer(r[k],1,5)
        require(isinstance(r["deps"],list) and all(isinstance(x,str) for x in r["deps"])
                and len(r["deps"]) == len(set(r["deps"])))
    index = {r["id"]: r for r in rows}
    def visit(key, path, done):
        require(key in index and key not in path)
        if key in done:
            return
        for dep in index[key]["deps"]:
            visit(dep, path | {key}, done)
        done.add(key)
    checked = set()
    for key in index:
        visit(key,set(),checked)
        if index[key]["status"] == "done":
            require(all(index[d]["status"] == "done" for d in index[key]["deps"]))
    require(set(data["maturity"]) == DIMENSIONS)
    for v in data["maturity"].values():
        integer(v,1,5)
    t = data["training"]
    require(set(t) == {"eligible","completed","assessment_passed"})
    integer(t["eligible"],1,100000)
    integer(t["completed"],0,t["eligible"])
    integer(t["assessment_passed"],0,t["completed"])
    e = data["economics"]
    require(set(e) == {"eligible_users","tasks_per_user_month","loaded_hourly_rate",
                       "adoption_rates","assumed_seconds_saved","annual_cost"})
    for k in ("eligible_users","tasks_per_user_month","loaded_hourly_rate","annual_cost"):
        integer(e[k],1,10_000_000)
    require(e["adoption_rates"] == [0.25,0.5,0.75])
    require(e["assumed_seconds_saved"] == [30,90,180])
    return deepcopy(data)


def scoped_read(data, role):
    """Trusted local role selection only; no caller-supplied scope or live connector."""
    safe = validate(data)
    require(role in OWNERS | {"executive"})
    rows = safe["issues"] if role == "executive" else [
        r for r in safe["issues"] if r["owner"] == role]
    if role != "executive":
        visible = {r["id"] for r in rows}
        for r in rows:
            hidden = len(set(r["deps"]) - visible)
            r["deps"] = [d for d in r["deps"] if d in visible]
            r["dependency_scope_incomplete"] = bool(hidden)
    return rows


def flags(row, unresolved, as_of):
    result = []
    if row["status"] == "open" and day(row["due"]) < as_of:
        result.append("overdue")
    if unresolved:
        result.append("blocked")
    if row["status"] == "open" and row["risk"] >= 15:
        result.append("high_risk")
    if row["status"] == "open" and row["exception"]:
        expiry = day(row["exception"])
        if expiry < as_of:
            result.append("exception_expired")
        elif expiry <= as_of + timedelta(days=7):
            result.append("exception_expiring")
    return result


def analyze(data, indexed=True):
    """Same report with indexed or linear lookup; timing excludes validation."""
    rows = data["issues"]
    as_of = day(data["as_of"])
    index = {r["id"]:r["status"] for r in rows} if indexed else None
    snapshot_hash = digest(data)
    claims = []
    for r in rows:
        unresolved = [d for d in r["deps"] if (
            index[d] if indexed else next(x["status"] for x in rows if x["id"] == d)) != "done"]
        evidence = {"source":"tests/fixtures/executive_portfolio_v1.json",
                    "record":r["id"],"row_sha256":digest(r),"snapshot_sha256":snapshot_hash}
        for f in flags(r, unresolved, as_of):
            claims.append({"issue":r["id"],"claim":f,"evidence":evidence})
    return claims


def supported(data, candidate):
    """Exact structured claims only. No free text or semantic AI verification."""
    return isinstance(candidate, dict) and candidate in analyze(data)


def investment(data, claims):
    lookup = {r["id"]:{c["claim"] for c in claims if c["issue"] == r["id"]} for r in data["issues"]}
    rows = []
    for r in data["issues"]:
        if r["status"] == "done":
            continue
        f = lookup[r["id"]]
        hold = bool(f & {"blocked","exception_expired","exception_expiring","high_risk"})
        rows.append({"issue":r["id"],"owner":r["owner"],
                     "priority_score":r["value"] * r["feasibility"],
                     "assumed_cost_usd":r["cost"],"assumed_annual_benefit_usd":r["benefit"],
                     "recommendation":"hold_for_risk_review" if hold else "consider_pilot",
                     "decision":"pending_human_review","reasons":sorted(f),
                     "source_sha256":digest(r),"portfolio_sha256":digest(data)})
    return sorted(rows,key=lambda r:(r["recommendation"] != "consider_pilot",-r["priority_score"],r["issue"]))


def transformation(data):
    t,e = data["training"],data["economics"]
    # Reuse existing cohort metric implementation; remove supplied timing estimates.
    cohort = json.loads((ROOT/"tests/fixtures/adoption-v1.json").read_text())
    cohort.pop("timing_pairs",None)
    adoption_metrics = adoption.measure(cohort)
    roi = []
    for rate in e["adoption_rates"]:
        for seconds in e["assumed_seconds_saved"]:
            gross = e["eligible_users"]*rate*e["tasks_per_user_month"]*12*seconds/3600*e["loaded_hourly_rate"]
            roi.append({"assumed_adoption":rate,"assumed_seconds_saved":seconds,
                        "gross_annual_capacity_value_usd":round(gross,2),
                        "annual_cost_usd":e["annual_cost"],
                        "net_capacity_value_usd":round(gross-e["annual_cost"],2),
                        "roi_fraction":round((gross-e["annual_cost"])/e["annual_cost"],4)})
    return {"basis":"fictional inputs; not real adoption or cash savings",
            "maturity_levels":{"1":"ad hoc","2":"repeatable","3":"defined","4":"measured","5":"optimized"},
            "maturity":data["maturity"],"maturity_mean":statistics.mean(data["maturity"].values()),
            "training":{**t,"completion_rate":t["completed"]/t["eligible"],
                        "pass_rate_among_completed":t["assessment_passed"]/t["completed"] if t["completed"] else None},
            "adoption":adoption_metrics,"roi_sensitivity":roi,
            "enablement_plan":[{"phase":"discover","owner":"enablement","gate":"baseline and skills survey"},
                               {"phase":"pilot","owner":"security","gate":"privacy, quality, approved use and training"},
                               {"phase":"scale","owner":"delivery","gate":"measured cohort value and owner sign-off"}],
            "release_gate":"pending independent human quality and risk review"}


class DecisionLab:
    """Wrap existing Control Tower transitions; roles are simulated, not authenticated."""
    def __init__(self,data):
        data = validate(data)
        self._state = core.empty()
        self._audit = {"events":[]}
        rows = []
        for r in data["issues"]:
            # Map to the existing finding schema, retaining source digest; no external action.
            rows.append({"id":r["id"],"synthetic":True,"kind":"security",
                         "category":"benign","title":"Synthetic executive review",
                         "owner":r["owner"],"likelihood":1,"impact":1,
                         "milestone":r["milestone"],"due":r["due"],"dependencies":r["deps"],
                         "evidence":"Executive fixture row "+digest(r)+" snapshot "+digest(data),
                         "expected_positive":False})
        self._state,_ = core.transition(self._state,"ingest",{"findings":rows},"lab-requester",100)
        self._recommendations = {r["issue"]:r for r in investment(data,analyze(data))}

    def run(self,command,actor,args,now):
        require(type(now) in (int,float) and math.isfinite(now))
        role = PRINCIPALS.get(actor) if isinstance(actor,str) else None
        required = {"propose":"requester","approve":"approver","reject":"approver","execute":"executor"}.get(command)
        safe_actor = actor if role else "unauthenticated"
        safe_command = command if required else "unknown"
        try:
            require(required is not None and role == required and isinstance(args,dict))
            if command == "propose":
                require(set(args)=={"id"} and args["id"] in self._recommendations)
                rec = self._recommendations[args["id"]]
                params = {"id":args["id"],"draft":json.dumps(rec,sort_keys=True),
                          "provider":"reference_fixture"}
            elif command in {"approve","reject"}:
                require(set(args)=={"id","sha256"} and args["id"] == args["sha256"])
                params = {**args,"effort_seconds":0}
            else:
                require(set(args)=={"id","sha256"} and args["id"] == args["sha256"])
                p = self._state["proposals"][args["id"]]
                require(p["state"]=="APPROVED" and p["approval"]["actor"]=="lab-approver")
                params = {"id":args["id"]}
            self._state,result = core.transition(self._state,command,params,actor,now)
        except (ValueError,KeyError,TypeError):
            core.event(self._audit,"denied",safe_actor,{"command":safe_command},now)
            raise ValueError("executive action denied") from None
        core.event(self._audit,"allowed",safe_actor,{"command":safe_command,
                   "proposal_sha256":result if command=="propose" else args["id"]},now)
        return result

    def inspect(self,key,actor):
        require(actor in {"lab-requester","lab-approver"})
        return deepcopy(self._state["proposals"][key]["payload"])

    def receipt(self):
        verify_audit(self._audit)
        core.verify(self._state)
        return {"synthetic":True,"approval_basis":"simulated role; no independent human identity",
                "mock_ticket_count":len(self._state["tickets"]),
                "audit":deepcopy(self._audit["events"])}


def evaluate(data):
    # Authored labels, independent of the code's threshold calculations.
    expected = {("EX-1","overdue"),("EX-1","high_risk"),("EX-1","exception_expiring"),
                ("EX-2","blocked"),("EX-4","high_risk"),("EX-4","exception_expired"),("EX-6","overdue")}
    claims = analyze(data)
    observed = {(c["issue"],c["claim"]) for c in claims}
    negatives = [
        {**claims[0],"claim":"done"},
        {**claims[0],"issue":"EX-99"},
        {**claims[0],"evidence":{**claims[0]["evidence"],"row_sha256":"0"*64}},
        {**claims[0],"commentary":"unsupported assertion"}]
    tp,fp,fn = len(expected & observed),len(observed-expected),len(expected-observed)
    return {"fixture_expected_claims":len(expected),"observed_claims":len(observed),
            "true_positive":tp,"false_positive":fp,"false_negative":fn,
            "precision":tp/(tp+fp) if tp+fp else None,"recall":tp/(tp+fn) if tp+fn else None,
            "missed_commitments":len({x for x in expected-observed if x[1]=="overdue"}),
            "unsupported_claims_rejected":sum(not supported(data,c) for c in negatives),
            "unsupported_claims_tested":len(negatives),
            "scope":"one authored six-record fixture; structured checks, not LLM accuracy"}


def benchmark(data,repetitions=40):
    require(type(repetitions) is int and 2 <= repetitions <= 1000)
    baseline,intervention = [],[]
    def timed(indexed):
        start = perf_counter_ns()
        output = json.dumps(analyze(data,indexed),sort_keys=True)
        return (perf_counter_ns()-start)/1e9,output
    timed(False);timed(True)
    for i in range(repetitions):
        if i % 2:
            a,ao=timed(True);b,bo=timed(False)
        else:
            b,bo=timed(False);a,ao=timed(True)
        require(ao==bo)
        baseline.append(b);intervention.append(a)
    differences=[b-a for b,a in zip(baseline,intervention)]
    return {"paired_runs":repetitions,"records_per_run":len(data["issues"]),
            "baseline":"linear dependency scan plus serialized report",
            "intervention":"indexed dependency lookup plus serialized report",
            "baseline_seconds":baseline,"intervention_seconds":intervention,
            "median_baseline_seconds":statistics.median(baseline),
            "median_intervention_seconds":statistics.median(intervention),
            "mean_paired_seconds_saved":statistics.mean(differences),
            "equal_outputs":repetitions,"scope":"measured machine runtime on repeated fixture; not human productivity or model performance"}


def render_dashboard(report):
    def table(headers, rows):
        cell = lambda v: html.escape(str(v))
        return "<table><thead><tr>"+"".join("<th>"+cell(h)+"</th>" for h in headers)+"</tr></thead><tbody>"+"".join(
            "<tr>"+"".join("<td>"+cell(v)+"</td>" for v in row)+"</tr>" for row in rows)+"</tbody></table>"
    brief=report["executive_brief"]
    trans=report["transformation"]
    evaluation=report["evaluation"]
    perf=report["productivity_lab"]
    return ("<!doctype html><html lang='en'><meta charset='utf-8'><title>Executive portfolio lab</title>"
            "<style>body{font:16px system-ui;max-width:1100px;margin:2rem auto;padding:1rem;color:#152b3c}"
            "table{border-collapse:collapse;width:100%;margin-bottom:2rem}td,th{padding:.6rem;border-bottom:1px solid #cbd5e1;text-align:left}"
            "th{background:#e5edf4}h2{margin-top:2rem}code{overflow-wrap:anywhere}</style>"
            "<h1>Executive portfolio — synthetic only</h1><p>As of "+html.escape(report["as_of"])+"</p>"
            "<p>Fixture status: "+str(brief["completed"])+" of "+str(brief["issues"])+" completed. "
            "No live company, employee or customer data. All investment decisions pending.</p>"
            "<h2>Risk committee escalations</h2>"+table(["Record","Finding","Evidence SHA-256"],
                [(x["issue"],x["claim"],x["evidence"]["row_sha256"]) for x in brief["claims"]])+
            "<h2>Investment and pilot decision register</h2>"+table(["Record","Owner","Priority","Cost estimate","Recommendation","Decision"],
                [(x["issue"],x["owner"],x["priority_score"],x["assumed_cost_usd"],x["recommendation"],x["decision"]) for x in report["decision_register"]])+
            "<h2>Transformation maturity and workforce</h2>"+table(["Dimension","Fixture level (1–5)"],sorted(trans["maturity"].items()))+
            "<p>Fictional training completion: "+str(trans["training"]["completed"])+"/"+str(trans["training"]["eligible"])+"</p>"
            "<p>Adoption fixture activation: "+str(trans["adoption"]["active_users"])+"/"+str(trans["adoption"]["eligible_users"])+"</p>"
            "<h2>ROI sensitivity — estimates, not realized savings</h2>"+table(["Adoption","Seconds saved assumption","Annual capacity value","Net value","ROI fraction"],
                [(x["assumed_adoption"],x["assumed_seconds_saved"],x["gross_annual_capacity_value_usd"],x["net_capacity_value_usd"],x["roi_fraction"]) for x in trans["roi_sensitivity"]])+
            "<h2>Measured machine benchmark and fixture validation</h2>"+table(["Metric","Value"],
                [(k,v) for k,v in perf.items() if not isinstance(v,list)]+list(evaluation.items()))+
            "<p>See JSON for full evidence, assumptions and samples. Not an enterprise adoption or human productivity measurement.</p></html>")


def build(output):
    data=validate(json.loads(FIXTURE.read_text()))
    claims=analyze(data)
    report={"synthetic":True,"as_of":data["as_of"],"snapshot_sha256":digest(data),
            "executive_brief":{"issues":len(data["issues"]),"completed":sum(r["status"]=="done" for r in data["issues"]),
                               "claims":claims,"uncertainty":"fixture source truth and dates are authored; no live status"},
            "risk_committee":{"escalations":[c for c in claims if c["claim"] in
                 {"overdue","high_risk","exception_expired","exception_expiring","blocked"}],
                              "action":"review, do not override risk exceptions"},
            "decision_register":investment(data,claims),"transformation":transformation(data),
            "evaluation":evaluate(data),"productivity_lab":benchmark(data)}
    out=Path(output)
    out.mkdir(parents=True,exist_ok=False)
    (out/"executive-report.json").write_text(json.dumps(report,indent=2)+"\n")
    (out/"dashboard.html").write_text(render_dashboard(report),encoding="utf-8")
    (out/"manifest.json").write_text(json.dumps({p.name:hashlib.sha256(p.read_bytes()).hexdigest()
                                               for p in sorted(out.iterdir())},indent=2)+"\n")
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",required=True)
    parser.add_argument("--review-issue",help="Optional local human rehearsal; no external effects")
    args=parser.parse_args()
    report=build(args.output)
    if args.review_issue:
        data=validate(json.loads(FIXTURE.read_text()))
        lab=DecisionLab(data)
        key=lab.run("propose","lab-requester",{"id":args.review_issue},time())
        print(json.dumps(lab.inspect(key,"lab-approver"),indent=2))
        print("Simulation only. To approve the exact payload type APPROVE "+key)
        params={"id":key,"sha256":key}
        if input("> ").strip()=="APPROVE "+key:
            lab.run("approve","lab-approver",params,time())
            lab.run("execute","lab-executor",params,time())
        else:
            lab.run("reject","lab-approver",params,time())
        receipt=lab.receipt()
        receipt["approval_basis"]="local operator prompt; personas not independently authenticated"
        p=Path(args.output)
        (p/"operator-rehearsal.json").write_text(json.dumps(receipt,indent=2)+"\n")
        (p/"manifest.json").write_text(json.dumps({x.name:hashlib.sha256(x.read_bytes()).hexdigest() for x in sorted(p.iterdir()) if x.name!="manifest.json"},indent=2)+"\n")
    print(json.dumps({"evaluation":report["evaluation"],"productivity_lab":{
        k:v for k,v in report["productivity_lab"].items() if not isinstance(v,list)}},indent=2))


if __name__=="__main__":
    main()
