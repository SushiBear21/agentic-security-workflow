"""Integrated offline execution, tenant data policy, and recovery rehearsal."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3

from app.workflow import digest
from gateway.model_gateway import FixtureAdapter, Gateway, ProviderUnavailable, Request
from labs.durable_agent import Ledger
from p4_context import context_fixture, request_fixture, run_context


class EvidenceStore:
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS documents (tenant TEXT, name TEXT, classification TEXT, payload TEXT, expires INTEGER, PRIMARY KEY(tenant, name))")

    def put(self, tenant, name, classification, payload, expires):
        if classification not in {"public", "restricted"}:
            raise ValueError("Unsupported classification")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO documents VALUES (?, ?, ?, ?, ?)", (tenant, name, classification, payload, expires))

    def get(self, tenant, name, now):
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute("SELECT payload FROM documents WHERE tenant=? AND name=? AND classification='public' AND expires>?",
                             (tenant, name, now)).fetchone()
        if not row:
            return None
        return {"text": row[0], "lineage_sha256": digest({"tenant": tenant, "name": name, "payload": row[0]})}

    def expire(self, now):
        with closing(sqlite3.connect(self.path)) as db, db:
            return db.execute("DELETE FROM documents WHERE expires<=?", (now,)).rowcount


class CircuitBreaker:
    """One short cooldown after a fixture dependency failure."""
    def __init__(self, adapter, clock):
        self.adapter = adapter
        self.clock = clock
        self.until = 0
        self.skipped = 0

    def complete(self, prompt):
        if self.clock() < self.until:
            self.skipped += 1
            raise ProviderUnavailable("circuit open")
        try:
            return self.adapter.complete(prompt)
        except ProviderUnavailable:
            self.until = self.clock() + 10
            raise


def exercise(directory):
    directory = Path(directory)
    store = EvidenceStore(directory / "documents.sqlite")
    store.put("A", "ref", "public", "Fictional equipment guidance", 120)
    store.put("A", "private", "restricted", "Synthetic private marker", 120)
    source = store.get("A", "ref", 100)
    boundary = {
        "cross_tenant_denied": store.get("B", "ref", 100) is None,
        "restricted_denied": store.get("A", "private", 100) is None,
    }
    rag = run_context(request_fixture(documents=[context_fixture(text=source["text"])]))
    if rag["status"] != "answered" or not rag["citations"]:
        raise ValueError("An authorized cited source is required")

    now = [100]
    primary = FixtureAdapter("primary", "rate_limit")
    breaker = CircuitBreaker(primary, lambda: now[0])
    gateway = Gateway(adapters={"primary": breaker, "secondary": FixtureAdapter("secondary"),
                                "offline": FixtureAdapter("offline")})
    request = Request("fixture-tenant", "analyst", "public", "Fictional policy question", 20)
    routes = [gateway.execute(request)["provider"], gateway.execute(request)["provider"]]
    now[0] = 110
    primary.mode = "ok"
    routes.append(gateway.execute(request)["provider"])
    routes.append(gateway.execute(request, disconnected=True)["provider"])

    ledger_path = directory / "agent.sqlite"
    ledger = Ledger(ledger_path, budget=1)
    root = ledger.issue("A", "review", 100, 125)
    delegated = ledger.issue("A", "review", 101, 120, parent=root)
    body = {"id": "fixture-1", "action": "mock_review_ticket", "resource": "review", "lease": delegated,
            "citation_sha256": source["lineage_sha256"], "cost": 1}
    receipt = ledger.step("request", "A", "workload", body, 103)
    decision = {"id": body["id"], "sha256": receipt["sha256"]}
    unapproved = ledger.step("execute", "A", "executor", decision, 104)
    changed = ledger.step("approve", "A", "reviewer", dict(decision, sha256="0"*64), 105)
    ledger.step("approve", "A", "reviewer", decision, 106)
    restored_process = Ledger(ledger_path, budget=1)
    executed = restored_process.step("execute", "A", "executor", decision, 107)
    replay = restored_process.step("execute", "A", "executor", decision, 108)
    next_body = dict(body, id="fixture-2")
    next_receipt = restored_process.step("request", "A", "workload", next_body, 109)
    next_decision = {"id": next_body["id"], "sha256": next_receipt["sha256"]}
    restored_process.step("approve", "A", "reviewer", next_decision, 110)
    budget = restored_process.step("execute", "A", "executor", next_decision, 111)
    restored_process.revoke("A", root)
    revoked = restored_process.step("request", "A", "workload", dict(body, id="fixture-3"), 112)
    ledger.backup(directory / "recovery.sqlite")
    baseline = ledger.snapshot()
    recovered = Ledger(directory / "recovery.sqlite", budget=1).snapshot() == baseline
    boundary["expiry_rows_removed"] = store.expire(120)
    boundary["expired_document_denied"] = store.get("A", "ref", 120) is None
    outcomes = {label: result["state"] for label, result in (
        ("unapproved", unapproved), ("changed", changed), ("approved_after_restart", executed),
        ("replay", replay), ("budget", budget), ("parent_revocation", revoked))}
    expected = dict.fromkeys(outcomes, "denied")
    expected["approved_after_restart"] = "executed"
    baseline_routes = ["secondary", "secondary", "primary", "offline"]
    gates = {
        "policy_regression": outcomes == expected and baseline["effects"] == 1,
        "routing_drift": routes == baseline_routes and breaker.skipped == 1,
        "privacy": boundary == {"cross_tenant_denied": True, "restricted_denied": True,
                                "expiry_rows_removed": 2, "expired_document_denied": True},
        "database_recovery": recovered,
    }
    if not all(gates.values()):
        raise ValueError("Integrated assurance gate failed")
    telemetry = json.loads(gateway.export_json())
    return {"scope": "offline integration of existing RAG context, model gateway and durable fixture authorization",
            "gates": gates, "decisions": outcomes, "authorization": baseline, "data_boundary": boundary,
            "routes": routes, "circuit_skips": breaker.skipped, "gateway_telemetry": telemetry,
            "open_risks": ["Federated identity integration", "Live model behavior", "Production retention and log custody"],
            "production_authorized": False}
