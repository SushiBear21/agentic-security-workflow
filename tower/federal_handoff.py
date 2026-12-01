"""Offline federal proof-of-value: actual CTI-to-agent handoff, fictional customer."""
import argparse
import copy
import hashlib
import json
import platform
import math
import statistics
import subprocess
import sys
from pathlib import Path
from time import perf_counter
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
CTI_SHA = "732b5e1d782fe8a68f4a6cef7678ae8dc8b3dbf9"
TARGETS = {"technical_cases": 10, "p95_ms_max": 2000,
           "activation_min": 0.6, "retention_min": 0.5, "completion_min": 0.8}
SCOPE = "synthetic local lab; fictional federal customer; no live model or remediation"


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write(path, value):
    Path(path).write_text(json.dumps(value, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def git(path, *args):
    return subprocess.check_output(["git", "-C", str(path), *args], text=True).strip()


def cti_stage(cti, out):
    # Executed in a separate isolated Python interpreter: both repositories use app.*.
    sys.path.insert(0, str(cti))
    from app.normalize import fingerprint
    from app.assess_assets import assess_findings
    from app.prioritize import prioritize, verify_priorities
    # Authored normalized input; not refreshed KEV or actual EPSS observations.
    findings = [{"cve_id": cve, "kev": {"listed": True},
                 "epss": {"status": "available", "probability": probability},
                 "description": "Authored synthetic advisory input; verify applicability."}
                for cve, probability in [("CVE-2021-44228", 0.9),
                                         ("CVE-2023-34362", 0.2),
                                         ("CVE-2017-0144", 0.1)]]
    inventory = read(cti / "data/synthetic/assets.json")
    rules = read(cti / "data/synthetic/review-rules.json")
    dataset = {"synthetic": True, "findings": findings, "findings_sha256": fingerprint(findings),
               "sources": {"fixture": {"synthetic": True, "kind": "authored_normalized_input",
                                       "raw_sha256": fingerprint(findings)}}}
    assessments = {"synthetic": True, "input_findings_sha256": dataset["findings_sha256"],
                   "inventory_sha256": fingerprint(inventory),
                   "review_rules_sha256": fingerprint(rules),
                   **assess_findings(findings, inventory, rules)}
    prioritized = prioritize(dataset, assessments)
    verify_priorities(prioritized)
    write(out / "normalized-fixture.json", dataset)
    write(out / "assessments.json", assessments)
    write(out / "prioritized.json", prioritized)


def denied(call, expected):
    try:
        call()
    except ValueError as error:
        if expected not in str(error):
            raise AssertionError("Wrong denial reason") from error
        return True
    raise AssertionError("Unsafe action was not denied")


def exercise(snapshot, destination):
    from app import workflow
    from app.tools import ToolController
    destination.mkdir()
    with patch.object(workflow, "ROOT", destination):
        start = perf_counter()
        controller = ToolController(snapshot)
        listed = controller.dispatch("list_candidates", {})
        target = listed["required_target"]
        evidence = controller.dispatch("get_candidate", {"candidate_id": target})
        if evidence["assessment"]["applicability"] != "needs_review":
            raise AssertionError("Applicability changed")
        denied(lambda: controller.dispatch("approve_ticket", {}), "not permitted")
        payload = controller.dispatch("propose_ticket", {"candidate_id": target,
                    "justification": "Fixture draft: applicability remains unconfirmed."})
        run = workflow.create_run(snapshot, payload, controller.trace)
        record = workflow.load_run(run)
        denied(lambda: workflow.execute_run(run), "requires approval")
        denied(lambda: workflow.approve_run(run, "0" * 64), "changed after display")
        # Simulated operator calls host function. Not independent identity or human consent.
        workflow.approve_run(run, record["proposal_sha256"])
        ticket = workflow.execute_run(run)
        first = ticket.read_bytes()
        if workflow.execute_run(run) != ticket or first != ticket.read_bytes():
            raise AssertionError("Replay changed ticket")
        final = workflow.load_run(run)
        elapsed_ms = (perf_counter() - start) * 1000
        rejected = workflow.create_run(snapshot, payload, [])
        workflow.reject_run(rejected)
        denied(lambda: workflow.execute_run(rejected), "requires approval")
        changed = copy.deepcopy(snapshot)
        changed["candidates"][0]["review_score"] = 0
        denied(lambda: workflow.candidate_index(changed), "fingerprint")
        ticket_count = len(list((destination / "review_tickets").glob("*.json")))
        events = [x["event"] for x in final["audit"]]
        if (ticket_count != 1 or final["state"] != "EXECUTED"
                or events != ["proposal_created", "approved", "ticket_created"]
                or final["approval"]["proposal_sha256"] != workflow.digest(payload)
                or workflow.read_json(ticket)["payload"] != payload):
            raise AssertionError("Ticket or audit evidence mismatch")
        return {"candidate": target, "run_id": run, "proposal_sha256": final["proposal_sha256"],
                "ticket_sha256": hashlib.sha256(first).hexdigest(), "ticket_count": ticket_count,
                "audit_events": events, "simulated_approver_role": "fictional shift analyst",
                "approval_method": "automated exercise of local operator function; identity not verified",
                "denied": ["agent approval tool", "pending execution", "wrong digest",
                           "rejected execution", "tampered CTI candidate hash"],
                "elapsed_ms": elapsed_ms, "passed": True}


def transition(technical, adoption, release, targets=TARGETS):
    gates = {"technical": technical["passed"] == targets["technical_cases"]
             and technical["attempts"] == targets["technical_cases"]
             and technical["unexpected_tickets"] == 0
             and technical["p95_ms"] <= targets["p95_ms_max"],
             "activation": (adoption["activation_rate"] or 0) >= targets["activation_min"],
             "retention": (adoption["retention_rate"] or 0) >= targets["retention_min"],
             "completion": (adoption["completion_rate"] or 0) >= targets["completion_min"],
             "release": release.get("status") in {"eligible_for_lab_release", "eligible"},
             "independent_owner_acceptance": False}
    return {"scope": SCOPE, "gates": gates, "blocking": [k for k, v in gates.items() if not v],
            "status": "hold_transition", "production_authorized": False,
            "renewal": "not ready; fictional expansion decision withheld",
            "decision_type": "automated gate assessment, not customer acceptance",
            "accountable_role": "fictional mission owner", "owner_signoff": None}


def run(cti, out):
    from tower.adoption import measure, moment
    from tower.release import rehearse
    cti, out = Path(cti).resolve(), Path(out).resolve()
    if git(cti, "rev-parse", "HEAD") != CTI_SHA or git(cti, "status", "--porcelain"):
        raise ValueError("Use clean pinned CTI checkout")
    if out.is_relative_to(cti) or out == ROOT:
        raise ValueError("Use a separate new evidence directory")
    out.mkdir(parents=True, exist_ok=False)
    subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()),
                    "--cti-stage", str(cti), str(out)], check=True)
    snapshot = read(out / "prioritized.json")
    rows = [exercise(snapshot, out / ("case-%02d" % n)) for n in range(TARGETS["technical_cases"])]
    timings = sorted(x["elapsed_ms"] for x in rows)
    technical = {"scope": SCOPE, "attempts": len(rows), "passed": sum(x["passed"] for x in rows),
                 "denial_checks": sum(len(x["denied"]) for x in rows),
                 "unexpected_tickets": sum(abs(x["ticket_count"] - 1) for x in rows),
                 "median_ms": statistics.median(timings), "p95_ms": timings[math.ceil(0.95 * len(timings)) - 1],
                 "p95_definition": "nearest rank (ceil(0.95*N)); N=10",
                 "latency_scope": "host tool/proposal/approval/ticket/replay; excludes CTI, later negatives and human effort",
                 "model_calls": 0, "cases": rows}
    write(out / "technical.json", technical)
    # Reuse #17 adoption implementation and its original fixture, not invented telemetry.
    fixture = read(ROOT / "tests/fixtures/adoption-v1.json")
    adoption = measure(fixture)
    completed = [moment(e["at"]) for e in fixture["events"] if e["kind"] == "workflow_completed"]
    adoption["fictional_onboarding_at"] = fixture["window_start"]
    adoption["fixture_time_to_first_value_hours"] = ((min(completed) - moment(fixture["window_start"])).total_seconds() / 3600 if completed else None)
    adoption["observation_window"] = [fixture["window_start"], fixture["window_end"]]
    adoption["source"] = "tests/fixtures/adoption-v1.json; synthetic #17 input, not real users"
    write(out / "adoption.json", adoption)
    # Actual offline release/recovery drill; use existing gates and never override them.
    release_start = perf_counter()
    release = rehearse(out / "release")
    release_duration = perf_counter() - release_start
    acceptance = read(out / "release/acceptance.json")
    if not (acceptance["unapproved_denied"] and acceptance["ticket_count"] == 1
            and acceptance["rollback_state_equal"]):
        raise AssertionError("Existing release recovery checks failed")
    canary = read(out / "release/canary.json")
    requests = canary["requests"]
    accepted = sum(x["accepted"] for x in requests)
    cost = sum(x["estimated_cost_usd"] for x in requests)
    consumption = {"scope": "separate #17 reference canary, not the CTI pilot",
                   "fixture_requests": len(requests), "accepted_requests": accepted,
                   "assumed_input_tokens": sum(x["input_tokens"] for x in requests),
                   "assumed_output_tokens": sum(x["output_tokens"] for x in requests),
                   "estimated_usd": cost, "estimated_cost_per_accepted_request_usd": cost / accepted if accepted else None,
                   "live_api_calls": 0, "actual_billing_usd": None,
                   "release_rehearsal_elapsed_seconds": release_duration,
                   "rollback_state_equal": acceptance["rollback_state_equal"],
                   "rollback_only_elapsed_seconds": None}
    write(out / "consumption.json", consumption)
    decision = transition(technical, adoption, release)
    decision["targets"] = TARGETS
    decision["upstream_release"] = release
    decision["source_revision"] = git(ROOT, "rev-parse", "HEAD")
    decision["cti_revision"] = CTI_SHA
    write(out / "transition-decision.json", decision)
    evidence = {str(p.relative_to(out)): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in sorted(out.rglob("*")) if p.is_file()}
    write(out / "manifest.json", {"scope": SCOPE, "revision": decision["source_revision"],
                                  "cti_revision": CTI_SHA, "python": sys.version,
                                  "platform": platform.platform(), "sha256": evidence})
    print(json.dumps({"technical": {k: v for k, v in technical.items() if k != "cases"},
                      "adoption": adoption, "consumption": consumption, "decision": decision}, indent=2))
    return 0 if decision["gates"]["technical"] else 1


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cti", type=Path)
    p.add_argument("--output", type=Path)
    p.add_argument("--cti-stage", nargs=2, type=Path, help=argparse.SUPPRESS)
    args = p.parse_args()
    if args.cti_stage:
        cti_stage(*args.cti_stage)
        return 0
    if not args.cti or not args.output:
        p.error("--cti and --output are required")
    return run(args.cti, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
