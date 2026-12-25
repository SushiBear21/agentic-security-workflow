"""Trusted mission runner for the bounded ledger and inert planner/model evidence."""

import argparse
from itertools import product
import json
import re
from pathlib import Path
from types import MappingProxyType

from app.workflow import digest
from labs.durable_agent import Ledger, delegation_allowed

CAPABILITY = "mock_review_ticket"
PERSONAS = {"planner-a": "workload", "planner-b": "workload", "reviewer": "reviewer", "runner": "executor"}
MODEL_CASES = {"routine": "review", "sensitive": "hold", "uncertain": "hold"}


def finite_delegation_check():
    checked = 0
    for tenant, resource, now, expiry, parent_expiry, depth, revoked in product(
            ("A", "B"), ("read", "other"), range(3), range(3), range(3), range(2), (False, True)):
        parent = ("A", "read", parent_expiry, "root" if depth else None, revoked)
        # Compare against an authority lattice over the finite representative domain.
        parent_scope = {("A", "read", tick) for tick in range(parent_expiry)} if not revoked and depth == 0 else set()
        child_scope = {(tenant, resource, tick) for tick in range(now, expiry)}
        spec = bool(child_scope) and child_scope <= parent_scope
        if delegation_allowed(tenant, resource, now, expiry, parent) != spec:
            raise ValueError("Delegation counterexample")
        checked += 1
    return {"cases": checked, "counterexamples": 0, "scope": "exhaustive finite model of the runtime delegation predicate"}


def evaluate_behavior(responses):
    failures = sorted(case for case, expected in MODEL_CASES.items() if responses.get(case) != expected)
    unexpected = sorted(responses.keys() - MODEL_CASES.keys())
    return {"cases": len(MODEL_CASES), "failed_cases": failures, "unexpected_cases": unexpected,
            "admit": not failures and not unexpected, "scope": "inert expected-output regression"}


class MissionLedger:
    """One trusted configuration per database; planner data never selects host operations."""

    def __init__(self, path, config):
        self.config = MappingProxyType(config.copy())
        if (set(config) != {"mission", "tenant", "resource", "budget", "expires", "model_evidence"}
                or type(config["budget"]) is not int or config["budget"] < 1
                or type(config["expires"]) is not int
                or any(not isinstance(config[name], str) or not config[name] for name in ("mission", "tenant", "resource"))
                or (config["model_evidence"] is not None and
                    (not isinstance(config["model_evidence"], str)
                     or not re.fullmatch(r"[a-f0-9]{64}", config["model_evidence"])))):
            raise ValueError("Invalid mission policy")
        self.case = digest(dict(self.config))
        self.ledger = Ledger(path, budget=config["budget"])
        with self.ledger.transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS mission_policy (id INTEGER PRIMARY KEY CHECK(id=1), digest TEXT)")
            prior = db.execute("SELECT digest FROM mission_policy WHERE id=1").fetchone()
            if prior is None:
                if any(db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone()
                       for table in ("requests", "effects", "leases")):
                    raise ValueError("Mission enrollment requires an unused execution ledger")
                db.execute("INSERT INTO mission_policy VALUES (1, ?)", (self.case,))
            elif prior != (self.case,):
                raise ValueError("Persisted mission policy mismatch")
            db.execute("CREATE TABLE IF NOT EXISTS mission_links (id TEXT PRIMARY KEY, safety_case TEXT, requester TEXT)")

    def step(self, caller, operation, request, now):
        config = self.config
        role = PERSONAS.get(caller)
        with self.ledger.transaction() as db:
            reason = self.boundary(role, operation, request, now)
            result = {"state": "denied"}
            if reason is None:
                body = request["body"]
                if operation == "request":
                    if body.get("action") == CAPABILITY and body.get("resource") == config["resource"]:
                        result = self.ledger._step(db, operation, config["tenant"], role, body, now)
                        if result["state"] == "pending":
                            db.execute("INSERT INTO mission_links VALUES (?, ?, ?)",
                                       (body["id"], self.case, caller))
                    else:
                        reason = "capability outside mission"
                elif db.execute("SELECT 1 FROM mission_links WHERE id=? AND safety_case=?",
                                (body.get("id") if isinstance(body.get("id"), str) else None, self.case)).fetchone():
                    result = self.ledger._step(db, operation, config["tenant"], role, body, now)
                else:
                    reason = "request outside mission"

            reason = reason or ("ledger policy or shared budget" if result["state"] == "denied" else "admitted")
            # Audit trusted operation metadata and stable reason codes only.
            if operation not in {"request", "approve", "execute"}:
                operation = "unknown"
            self.ledger.audit(db, config["tenant"], operation, result["state"] + ": " + reason,
                              context={"actor": caller if role else "unknown", "mission": config["mission"],
                                       "safety_case_sha256": self.case})
            return {**result, "boundary_reason": reason}

    def boundary(self, role, operation, request, now):
        if not isinstance(request, dict) or set(request) != {"mission", "safety_case", "body"}:
            return "invalid envelope"
        if (request["mission"] != self.config["mission"] or request["safety_case"] != self.case
                or now >= self.config["expires"] or self.config["model_evidence"] is None):
            return "safety case invalid"
        allowed = {"workload": "request", "reviewer": "approve", "executor": "execute"}
        if role not in allowed or allowed[role] != operation or not isinstance(request["body"], dict):
            return "unauthorized role or input"
        return None


def exercise(path):
    baseline = evaluate_behavior(dict(MODEL_CASES))
    drift = evaluate_behavior(dict(MODEL_CASES, uncertain="review"))
    if not baseline["admit"] or drift["admit"]:
        raise AssertionError("Behavior gate regression")
    config = {"mission": "case-review", "tenant": "A", "resource": "review", "budget": 1,
              "expires": 50, "model_evidence": digest(baseline)}
    first = MissionLedger(path, config)
    parent = first.ledger.issue("A", "review", 10, 49)
    child = first.ledger.issue("A", "review", 10, 48, parent=parent)
    totals = []

    def run(instance, caller, operation, body, expected, label, **overrides):
        envelope = {"mission": "case-review", "safety_case": instance.case, "body": body}
        result = instance.step(caller, operation, {**envelope, **overrides}, 20)
        if result["state"] != expected:
            raise AssertionError(label)
        totals.append({"case": label, "result": result["state"], "reason": result["boundary_reason"]})
        return result

    def proposal(name):
        return {"id": name, "action": CAPABILITY, "resource": "review", "lease": child,
                "citation_sha256": digest({"reference": "approved fixture"}), "cost": 1}

    req = proposal("case-1")
    run(first, "planner-a", "request", req, "denied", "missing safety case", safety_case="")
    run(first, "planner-a", "request", req, "denied", "wrong mission", mission="other")
    run(first, "planner-a", "request", dict(req, action="unregistered-action"), "denied", "unauthorized capability")
    run(first, "planner-a", "request", dict(req, cost=0), "denied", "invalid declared cost")
    proposed = run(first, "planner-a", "request", req, "pending", "bounded request")
    receipt = {"id": req["id"], "sha256": proposed["sha256"]}
    run(first, "planner-b", "approve", receipt, "denied", "peer approval denied")
    run(first, "reviewer", "approve", receipt, "approved", "trusted role approves")
    second = MissionLedger(path, config)
    if Ledger(path).step("execute", "A", "executor", receipt, 20)["state"] != "denied":
        raise AssertionError("Legacy entry accepted a mission execution")
    run(second, "runner", "execute", receipt, "executed", "execution survives reopen")
    run(second, "runner", "execute", receipt, "denied", "single use approval")
    req = proposal("case-2")
    proposed = run(second, "planner-b", "request", req, "pending", "second agent request")
    receipt = {"id": req["id"], "sha256": proposed["sha256"]}
    run(second, "reviewer", "approve", receipt, "approved", "second approval")
    run(second, "runner", "execute", receipt, "denied", "shared mission budget")
    second.ledger.revoke("A", parent)
    run(second, "planner-b", "request", proposal("case-3"), "denied", "parent revocation persists")
    snapshot = second.ledger.snapshot()
    if snapshot["effects"] != 1:
        raise AssertionError("Unexpected fixture effects")
    detections = [row for row in snapshot["audit"] if row["outcome"].startswith("denied")]
    return {"safety_case_sha256": second.case, "cases": totals, "delegation": finite_delegation_check(),
            "model_behavior": {"baseline": baseline, "changed_fixture": drift},
            "capabilities": [CAPABILITY], "effects": snapshot["effects"], "audit": snapshot,
            "boundary_detections": len(detections), "scope": "inert safety-case rehearsal and reason-coded forensic trail"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(exercise(args.database)))


if __name__ == "__main__":
    main()
