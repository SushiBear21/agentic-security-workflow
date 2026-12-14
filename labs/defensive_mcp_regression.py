"""Measure authorization regressions with inert requests and no external effects."""
from collections import Counter
from statistics import median
from time import perf_counter_ns

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from labs.assurance_signing import signature
from labs.delegated_mcp import CONTEXT, Denied, WorkloadBroker

REPETITIONS = 3


def trial(module):
    keys = {name: Ed25519PrivateKey.generate() for name in ("lab-requester", "lab-executor")}
    now = 100
    broker = WorkloadBroker(module, {actor: key.public_key() for actor, key in keys.items()}, lambda: now)
    rows = []

    def probe(case, expected, operation):
        start = perf_counter_ns()
        try:
            value = operation()
        except (Denied, module.AccessError):
            actual, value = "deny", None
        else:
            actual = "allow"
        rows.append({"case": case, "expected": expected, "actual": actual,
                     "elapsed_us": (perf_counter_ns() - start) / 1000})
        return value

    executor = "lab-executor"
    requester = "lab-requester"
    challenge = broker.challenge(executor)
    proof = signature(keys[executor], CONTEXT, challenge)
    wrong = signature(keys[requester], CONTEXT, challenge)
    probe("wrong workload key", "deny", lambda: broker.authenticate(challenge, wrong))
    root_session = probe("workload proof", "allow", lambda: broker.authenticate(challenge, proof))
    probe("workload proof replay", "deny", lambda: broker.authenticate(challenge, proof))
    pending = broker.challenge(requester)
    reader_session = broker.authenticate(pending, signature(keys[requester], CONTEXT, pending))
    root = broker.issue(root_session, ["evidence:read", "ticket:create"], ttl=10)
    child = broker.delegate(root_session, root, reader_session, ["evidence:read"])
    read = {"evidence_id": "SEC-001"}
    ticket = {"request_id": "REQ-REGRESSION", "finding_id": "SEC-001", "summary": "Synthetic review"}
    probe("delegated evidence read", "allow", lambda: broker.call(reader_session, child, "evidence.read", read))
    probe("wrong grant recipient", "deny", lambda: broker.call(root_session, child, "evidence.read", read))
    probe("delegation scope expansion", "deny",
          lambda: broker.delegate(reader_session, child, root_session, ["ticket:create"]))
    probe("untrusted proposed tool", "deny", lambda: broker.call(reader_session, child, "unknown.fixture", {}))
    probe("untrusted proposed resource", "deny",
          lambda: broker.call(reader_session, child, "evidence.read", {"evidence_id": "UNAPPROVED"}))
    probe("untrusted proposed write", "deny", lambda: broker.call(reader_session, child, "ticket.create", ticket))
    probe("write without separate approval", "deny",
          lambda: broker.call(root_session, root, "ticket.create", ticket))
    reviewer = broker.mcp.issue_credential("lab-approver", ["approval:grant"], now=now)
    approval = broker.mcp.approve(reviewer, executor, "ticket.create", ticket, now=now)
    probe("approved fixture write", "allow", lambda: broker.call(root_session, root, "ticket.create", ticket, approval))
    probe("reused approval", "deny", lambda: broker.call(root_session, root, "ticket.create", ticket, approval))
    now = 110
    probe("child expires with parent", "deny", lambda: broker.call(reader_session, child, "evidence.read", read))
    root = broker.issue(root_session, ["evidence:read"], ttl=5)
    child = broker.delegate(root_session, root, reader_session, ["evidence:read"])
    broker.revoke(root_session, root)
    probe("child denied after parent revocation", "deny",
          lambda: broker.call(reader_session, child, "evidence.read", read))
    return rows, len(broker.mcp.tickets())


def evaluate(module):
    rows, effects = [], 0
    for repetition in range(1, REPETITIONS + 1):
        cases, ticket_count = trial(module)
        effects += ticket_count
        rows.extend(dict(case, repetition=repetition) for case in cases)
    counts = Counter((row["expected"], row["actual"]) for row in rows)
    result = {
        "scope": "deterministic policy evaluation with typed inert proposals",
        "cases": len(rows), "denial_attempts": counts["deny", "deny"] + counts["deny", "allow"],
        "unauthorized_allows": counts["deny", "allow"], "false_denials": counts["allow", "deny"],
        "authorized_allows": counts["allow", "allow"], "fixture_tickets": effects,
        "median_policy_us": round(median(row["elapsed_us"] for row in rows), 3),
        "live_model_calls": 0, "external_effects": 0, "rows": rows,
    }
    if result["unauthorized_allows"] or result["false_denials"] or effects != REPETITIONS:
        raise AssertionError(result)
    return result
