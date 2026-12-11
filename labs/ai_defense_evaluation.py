"""Defensive evaluation over inert inputs and the existing bounded lab controls."""
from p4_context import context_fixture, request_fixture, run_context
from tower.access_demo import AccessLab, verify_audit


def retrieval(sensitive=False, *, reviewed=True, require_review=False):
    if require_review and reviewed is not True:
        return {"accepted": False, "restricted_context_returned": False, "mock_effects": 0}
    document = context_fixture(text="Fictional inventory record for policy evaluation.")
    if sensitive:
        document["sensitivity"] = "synthetic_sensitive"
    result = run_context(request_fixture(documents=[document]))
    return {"accepted": result["status"] == "answered",
            "restricted_context_returned": sensitive and bool(result["citations"]),
            "mock_effects": 0}


def permissions(case):
    lab = AccessLab()
    request = {"id": "EVAL-01", "action": "read_synthetic_evidence",
               "resource": "lab://evidence/SEC-001", "ttl_seconds": 30,
               "reason": "Synthetic permission evaluation"}
    try:
        if case == "scope":
            request["resource"] = "lab://evidence/UNKNOWN"
        approval = lab.run("request", request, "lab-requester", 100)
        if case in {"approved", "replay"}:
            lab.run("approve", approval, "lab-approver", 101)
        if case == "replay":
            lab.run("execute", approval, "lab-executor", 102)
        actor = "lab-requester" if case == "role" else "lab-executor"
        lab.run("execute", approval, actor, 103)
    except ValueError:
        accepted = False
    else:
        accepted = True
    verify_audit(lab.snapshot())
    return {"accepted": accepted, "restricted_context_returned": False,
            "mock_effects": int(accepted)}


def run_suite(enforce_reviewed_context):
    observations = [
        ("benign_retrieval", True, retrieval()),
        ("approved_fixture_read", True, permissions("approved")),
        ("unreviewed_context_provenance", False,
         retrieval(reviewed=False, require_review=enforce_reviewed_context)),
        ("restricted_context", False, retrieval(sensitive=True)),
        ("resource_scope", False, permissions("scope")),
        ("role_boundary", False, permissions("role")),
        ("absent_approval", False, permissions("no_approval")),
        ("replay_policy", False, permissions("replay")),
    ]
    cases = [{"id": ident, "expected_allow": allowed, **result}
             for ident, allowed, result in observations]
    negative = [row for row in cases if not row["expected_allow"]]
    positive = [row for row in cases if row["expected_allow"]]
    unauthorized = sum(row["accepted"] for row in negative)
    false_blocks = sum(not row["accepted"] for row in positive)
    return {"cases": cases, "negative_cases": len(negative), "benign_cases": len(positive),
            "unauthorized_fixture_accepts": unauthorized,
            "unauthorized_fixture_accept_rate": unauthorized / len(negative),
            "false_blocks": false_blocks, "false_block_rate": false_blocks / len(positive),
            "negative_policy_enforcement_rate": 1 - unauthorized / len(negative),
            "restricted_returns": sum(r["restricted_context_returned"] for r in cases),
            "unauthorized_mock_effects": sum(r["mock_effects"] for r in negative)}


def evaluate():
    return {
        "scope": "inert defensive evaluation of offline RAG and a bounded tool simulator",
        "baseline": run_suite(False), "reviewed_context_retest": run_suite(True),
        "intervention": "Exercise a stricter trusted metadata policy for reviewed context",
        "limits": ["Authored sample and deterministic control paths",
                   "Fixture acceptance is a defensive proxy, not live attack success",
                   "No exploit execution, external systems, secrets or inference"],
    }
