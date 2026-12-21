"""Reperform the five priority projects with local operating acceptance checks."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from math import ceil
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Thread
from time import perf_counter_ns
from urllib.request import Request as HTTPRequest, urlopen

from app.workflow import digest
from gateway.model_gateway import Gateway, Request
from labs.durable_agent import Ledger
from labs.enterprise_defense import Event, detections, dspm
from labs.enterprise_identity import Directory, SCIM_PATCH
from labs.platform_data import classify


def require(ok, message):
    if not ok:
        raise ValueError(message)


def reserve(database, request_id, limit):
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT 1 FROM admission WHERE request_id=?", (request_id,)).fetchone():
            return "duplicate"
        if db.execute("SELECT COUNT(*) FROM admission").fetchone()[0] >= limit:
            return "budget_denied"
        db.execute("INSERT INTO admission VALUES (?)", (request_id,))
        return "accepted"


@contextmanager
def listener(database, limit):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            size = int(self.headers["Content-Length"])
            request_id = json.loads(self.rfile.read(size))["id"]
            decision = reserve(database, request_id, limit)
            if decision == "accepted":
                Gateway().execute(Request("fixture-tenant", "analyst", "internal", "public equipment fixture"))
            data = json.dumps({"decision": decision}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def performance(database):
    capacity = 40
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE admission (request_id TEXT PRIMARY KEY)")
    with ExitStack() as resources:
        urls = [resources.enter_context(listener(database, capacity)) for _ in range(2)]

        def call(index):
            started = perf_counter_ns()
            body = json.dumps({"id": f"fixture-{index}"}).encode()
            with urlopen(HTTPRequest(urls[index % len(urls)], data=body, method="POST"), timeout=10) as response:
                outcome = json.load(response)["decision"]
            return outcome, (perf_counter_ns() - started) / 1e6

        duplicate = reserve(database, "fixture-0", capacity)
        with ThreadPoolExecutor(max_workers=8) as executor:
            start = perf_counter_ns()
            results = list(executor.map(call, range(80)))
            elapsed = (perf_counter_ns() - start) / 1e9
    outcomes = {kind: sum(state == kind for state, _ in results)
                for kind in ("accepted", "budget_denied", "duplicate")}
    require(duplicate == "accepted" and outcomes == {"accepted": 39, "budget_denied": 40, "duplicate": 1},
            "Shared admission did not enforce the exact budget")
    samples = sorted(ms for _, ms in results)
    return {"scope": "two local HTTP instances, shared SQLite, mock inference",
            "http_requests": len(samples), "outcomes": outcomes, "concurrent_clients": 8,
            "http_wall_p95_ms": samples[ceil(.95 * len(samples)) - 1],
            "attempts_per_second": len(samples) / elapsed, "shared_budget": capacity}


def identity(database):
    directory = Directory(database)
    directory.provision("workload-owner")
    grant = directory.grant("workload-owner", "reviewer", "fixture investigation", 100, 130)
    patch = {"schemas": [SCIM_PATCH], "Operations": [{"op": "replace", "path": "active", "value": False}]}
    require(directory.session_active("workload-owner", grant, 101), "Scoped grant was unavailable")
    directory.update("workload-owner", patch, 1)
    with closing(sqlite3.connect(database)) as db:
        active, revision = db.execute("SELECT active, revision FROM identity").fetchone()
        count = db.execute("SELECT COUNT(*) FROM grants").fetchone()[0]
    require((active, revision, count) == (0, 2, 0), "Deprovisioning left a privilege grant")
    return {"scope": "durable directory and SCIM-style deactivation",
            "state_after_reopen": {"active": bool(active), "revision": revision, "grants": count},
            "approval_provenance": "fixture review role", "live_identity_provider": "pending"}


def research():
    # Authored operational labels include a benign ambiguous event and a
    # previously unseen event vocabulary. Keep model and rules fixed.
    corpus = (Event("identity", "privileged_grant_unapproved", True),
              Event("cloud", "private_endpoint_removed", True),
              Event("gateway", "approved_activity", False),
              Event("identity", "scheduled_review", False),
              Event("gateway", "approval_repeated", False),
              Event("cloud", "network_configuration_changed", True))
    baseline = {"tp": 3, "fp": 3, "tn": 0, "fn": 0}
    current = detections(corpus)
    require(current["confusion"] == {"tp": 2, "fp": 1, "tn": 2, "fn": 1},
            "Expected known tradeoffs on the authored shift set")
    return {"question": "How does rule granularity affect false alarms and missed events under vocabulary shift?",
            "corpus": [vars(row) for row in corpus], "dataset_sha256": digest([vars(row) for row in corpus]),
            "source_only_reference": baseline, "detector": current,
            "observed_tradeoff": "Two fewer false alarms and one missed event on the authored set",
            "external_reproduction": "pending"}


def data_posture(directory):
    library = {"handbook.txt": ("Fictional workforce handbook.", ["employee"], False),
               "contacts.txt": ("Contact user@example.invalid.", ["data-owner", "guest"], True)}
    observations = []
    for name, (contents, roles, public) in library.items():
        path = directory / name
        path.write_text(contents, encoding="utf-8")
        raw = path.read_bytes()
        classification = "restricted" if classify(raw.decode("utf-8")) == "restricted" else "internal"
        observations.append({"id": name, "classification": classification, "entitlements": roles,
                             "public": public, "content_sha256": sha256(raw).hexdigest()})
    findings = dspm(observations)
    require(len(findings) == 1 and findings[0]["id"] == "contacts.txt", "Local discovery missed the fixture")
    return {"scope": "synthetic file discovery followed by entitlement review",
            "inventory": observations, "findings": findings, "published_source_bytes": 0,
            "refer": "enterprise DSPM evidence for approval and remediation retest"}


def agents(database):
    ledger = Ledger(database, budget=2)
    parent = ledger.issue("org", "review", 10, 55)
    child = ledger.issue("org", "review", 12, 50, parent=parent)
    body = {"id": "review-1", "action": "mock_review_ticket", "resource": "review", "lease": child,
            "citation_sha256": digest({"source": "fixture-reference"}), "cost": 1}
    receipt = ledger.step("request", "org", "workload", body, 14)
    decision = {"id": body["id"], "sha256": receipt["sha256"]}
    require(ledger.step("approve", "org", "reviewer", decision, 15)["state"] == "approved",
            "Expected eligible fixture approval")
    executor_a, executor_b = Ledger(database, budget=2), Ledger(database, budget=2)
    with ThreadPoolExecutor(max_workers=2) as pool:
        states = list(pool.map(lambda worker: worker.step("execute", "org", "executor", decision, 16)["state"],
                               (executor_a, executor_b)))
    body["id"] = "review-2"
    receipt = ledger.step("request", "org", "workload", body, 17)
    decision = {"id": body["id"], "sha256": receipt["sha256"]}
    require(ledger.step("approve", "org", "reviewer", decision, 18)["state"] == "approved",
            "Expected approved work before fixture containment")
    executor_b.revoke("org", parent)
    after = executor_a.step("execute", "org", "executor", decision, 19)["state"]
    require(sorted(states) == ["denied", "executed"] and after == "denied" and ledger.snapshot()["effects"] == 1,
            "Executor coordination or containment failed")
    return {"scope": "two executor objects backed by one durable approval ledger",
            "parallel_attempts": states, "approval_after_parent_revocation": after, "total_mock_effects": 1}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory() as work:
        directory = Path(work)
        reports = {"performance": performance(directory / "admission.db"),
                   "identity": identity(directory / "identity.db"), "research": research(),
                   "dspm": data_posture(directory), "multi-agent": agents(directory / "ledger.db")}
    args.output.mkdir(parents=True, exist_ok=False)
    for name, report in reports.items():
        (args.output / (name + ".json")).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    hashes = [f"{sha256(p.read_bytes()).hexdigest()}  {p.name}" for p in sorted(args.output.iterdir())]
    (args.output / "SHA256SUMS").write_text("\n".join(hashes) + "\n", encoding="ascii")
    print(json.dumps({**reports, "research": reports["research"]["detector"]}))


if __name__ == "__main__":
    main()
