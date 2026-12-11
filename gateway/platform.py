"""Loopback model gateway with the existing MCP lab and durable fixture accounting."""
import argparse
from contextlib import closing
import importlib.util
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import RLock, Thread
from time import time, time_ns
from urllib.error import HTTPError
from urllib.request import Request as HTTPRequest, urlopen
from uuid import uuid4

from app.workflow import digest
from gateway.model_gateway import FixtureAdapter, Gateway, GatewayError, Request, SAFE_ID, estimated_input_tokens

IDENTITY_REVISION = "a1652fd5c2e9019cf170885f142ea22fdd5e6926"
DLP_REVISION = "ff897fab8a8b42a6287b269b5cf07adda39f7276"
SUPPLY_REVISION = "63e952eb39a61920387a4a54dece3c200f15668a"
ACTORS = {"lab-requester": "analyst", "lab-executor": "restricted-operator"}
FIELDS = {"id", "classification", "prompt", "budget_tokens"}


def assert_checkout(checkout, revision):
    checkout = checkout.resolve()
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=checkout, text=True).strip()

    if git("rev-parse", "HEAD") != revision or git("status", "--porcelain", "--untracked-files=no"):
        raise ValueError("Expected clean pinned source")
    return checkout


def load_identity(checkout):
    """Load the local, pinned MCP implementation selected by the operator."""
    path = assert_checkout(checkout, IDENTITY_REVISION) / "tower/mcp_identity_lab.py"
    spec = importlib.util.spec_from_file_location("pinned_mcp_identity", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def approval_request(body):
    return {"request_id": "REQ-" + digest(body["id"])[:40], "finding_id": "SEC-001",
            "summary": "Restricted gateway fixture " + digest(body)}


class Platform:
    def __init__(self, module, ledger, *, budget=120, disconnected=False, clock=time):
        self.identity = module.MCPIdentityLab()
        self.access_error = module.AccessError
        self.db = ledger
        self.clock = clock
        self.budget = budget
        self.disconnected = disconnected
        self.adapters = {key: FixtureAdapter(key) for key in ("primary", "secondary", "offline")}
        self.lock = RLock()
        self.spans = []
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS completion (id TEXT PRIMARY KEY, tokens INTEGER, cost REAL)")
            db.execute("CREATE TABLE IF NOT EXISTS spent_approval (id TEXT PRIMARY KEY)")

    def issue(self, actor, scopes, ttl=60):
        return self.identity.issue_credential(actor, scopes, now=self.clock(), ttl_seconds=ttl)

    def approve(self, token, body):
        return self.identity.approve(token, "lab-executor", "ticket.create",
                                     approval_request(body), now=self.clock())

    @staticmethod
    def valid(body):
        return (isinstance(body, dict) and set(body) == FIELDS
                and isinstance(body["id"], str) and SAFE_ID.fullmatch(body["id"])
                and body["classification"] in ("public", "internal", "restricted")
                and isinstance(body["prompt"], str) and 0 < len(body["prompt"]) <= 2048
                and type(body["budget_tokens"]) is int and 12 <= body["budget_tokens"] <= 1024)

    def execute(self, body, token, approval=None):
        start = time_ns()
        with self.lock:
            code, status, result = self._execute(body, token, approval)
            attributes = {"http.response.status_code": {"intValue": str(code)},
                          "gateway.outcome": {"stringValue": status}}
            if result:
                attributes["gateway.fixture_provider"] = {"stringValue": result["provider"]}
            self.spans.append({
                "traceId": uuid4().hex, "spanId": uuid4().hex[:16], "name": "POST /v1/completions",
                "kind": 2, "startTimeUnixNano": str(start), "endTimeUnixNano": str(max(start, time_ns())),
                "attributes": [{"key": k, "value": v} for k, v in attributes.items()],
            })
            return code, result or {"error": status}

    def _execute(self, body, token, approval):
        if not self.valid(body):
            return 400, "invalid_request", None
        now = self.clock()
        try:
            self.identity.call_tool("evidence.read", {"evidence_id": "SEC-001"}, token, now=now)
            actor, _, _ = self.identity._identity(token, now)
        except self.access_error:
            return 401, "credential_denied", None
        if body["classification"] == "restricted" and actor != "lab-executor":
            return 403, "role_denied", None
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM completion WHERE id = ?", (body["id"],)).fetchone():
                return 409, "duplicate_completion", None
            spent = db.execute("SELECT COALESCE(SUM(tokens), 0) FROM completion").fetchone()[0]
            if spent + estimated_input_tokens(body["prompt"]) + body["budget_tokens"] > self.budget:
                return 429, "budget_denied", None
            if body["classification"] == "restricted":
                # Consume the exact-request human-simulator receipt before the only mock effect.
                if db.execute("SELECT 1 FROM spent_approval WHERE id = ?", (body["id"],)).fetchone():
                    return 409, "duplicate_restricted_request", None
                try:
                    self.identity.call_tool("ticket.create", approval_request(body), token, approval, now=now)
                except self.access_error:
                    return 403, "approval_denied", None
                db.execute("INSERT INTO spent_approval VALUES (?)", (body["id"],))
            engine = Gateway(adapters=self.adapters, tenant_limits={"fixture-tenant": self.budget})
            engine.meter.usage["fixture-tenant"] = {"tokens": spent, "estimated_usd": 0.0}
            request = Request("fixture-tenant", ACTORS[actor], body["classification"], body["prompt"],
                              body["budget_tokens"])
            try:
                result = engine.execute(request, disconnected=self.disconnected)
            except GatewayError as exc:
                error = str(exc)
                return (429 if error == "budget_denied" else 503), error, None
            tokens = result["estimated_input_tokens"] + result["reported_output_tokens"]
            db.execute("INSERT INTO completion VALUES (?, ?, ?)", (body["id"], tokens,
                                                                    result["estimated_cost_usd"]))
        return 200, "completed", result

    def evidence(self):
        with self.lock, closing(sqlite3.connect(self.db)) as db:
            samples = sorted((int(s["endTimeUnixNano"]) - int(s["startTimeUnixNano"])) / 1e6 for s in self.spans)
            eligible = [int(span["attributes"][0]["value"]["intValue"]) for span in self.spans
                        if int(span["attributes"][0]["value"]["intValue"]) in (200, 503)]
            successes, tokens, costs = db.execute(
                "SELECT COUNT(*), COALESCE(SUM(tokens),0), COALESCE(SUM(cost),0) FROM completion").fetchone()
            return {
                "scope": "loopback fixture service with no provider network calls",
                "identity_revision": IDENTITY_REVISION,
                "requests": len(samples), "completion_rows": successes, "estimated_tokens": tokens,
                "estimated_usd": round(costs, 8), "observed_p95_ms": samples[(95 * len(samples) - 1)//100] if samples else None,
                "availability": {"eligible": len(eligible), "success": eligible.count(200),
                                 "target": .99, "p95_ms_target": 250},
                "resourceSpans": [{"resource": {"attributes": [
                    {"key": "service.name", "value": {"stringValue": "synthetic-model-gateway"}}]},
                    "scopeSpans": [{"scope": {"name": "gateway.platform"}, "spans": list(self.spans)}]}],
                "mock_provider_call_counts": {name: provider.calls for name, provider in self.adapters.items()},
                "identity_audit": self.identity.audit(),
            }


def http_server(platform):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def answer(self, status, result):
            data = json.dumps(result).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/health":
                self.answer(200, {"status": "ok", "mock": True})
            else:
                self.answer(404, {"error": "not_found"})

        def do_POST(self):
            if self.path != "/v1/completions":
                return self.answer(404, {"error": "not_found"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 1 <= length <= 16384 or self.headers.get_content_type() != "application/json":
                    raise ValueError
                self.connection.settimeout(3)
                body = json.loads(self.rfile.read(length))
            except (ValueError, TimeoutError, RecursionError):
                return self.answer(400, {"error": "invalid_json"})
            scheme, _, token = self.headers.get("Authorization", "").partition(" ")
            self.answer(*platform.execute(body, token if scheme == "Bearer" else None,
                                          self.headers.get("X-Lab-Approval")))

    return ThreadingHTTPServer(("127.0.0.1", 0), Handler)


def exercise(platform):
    server = http_server(platform)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    user = platform.issue("lab-requester", ["evidence:read"])
    executor = platform.issue("lab-executor", ["evidence:read", "ticket:create"])
    reviewer = platform.issue("lab-approver", ["approval:grant"])
    wrong_scope = platform.issue("lab-requester", ["ticket:create"])
    revoked = platform.issue("lab-requester", ["evidence:read"])
    platform.identity.revoke_credential(revoked, now=platform.clock())
    body = {"id": "open", "classification": "public", "prompt": "synthetic fixture", "budget_tokens": 20}
    restricted = dict(body, id="restricted", classification="restricted")
    approval = platform.approve(reviewer, restricted)
    path = f"http://127.0.0.1:{server.server_port}/v1/completions"

    def post(payload, token, approval_id=None):
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        if approval_id:
            headers["X-Lab-Approval"] = approval_id
        try:
            response = urlopen(HTTPRequest(path, json.dumps(payload).encode(), headers), timeout=4)
        except HTTPError as error:
            response = error
        with response:
            return response.status, json.load(response).get("provider")

    try:
        routes = {"scope_denied": post(body, wrong_scope), "revoked_denied": post(body, revoked)}
        platform.adapters["primary"].mode = "rate_limit"
        routes["failover"] = post(body, user)
        routes["role_denied"] = post(restricted, user, approval)
        routes["approval_denied"] = post(restricted, executor)
        routes["altered_denied"] = post(dict(restricted, prompt="changed fixture"), executor, approval)
        routes["approved"] = post(restricted, executor, approval)
        routes["replay_denied"] = post(restricted, executor, approval)
        platform.adapters["primary"].mode = "timeout"
        platform.adapters["secondary"].mode = "offline"
        platform.adapters["offline"].mode = "offline"
        routes["outage"] = post(dict(body, id="outage"), user)
        platform.adapters["offline"].mode = "ok"
        platform.adapters["primary"].mode = "ok"
        routes["recovered"] = post(dict(body, id="recovered"), user)
        platform.disconnected = True
        routes["disconnected"] = post(dict(body, id="disconnected"), user)
        expected = {"scope_denied": (401, None), "revoked_denied": (401, None),
                    "failover": (200, "secondary"), "role_denied": (403, None),
                    "approval_denied": (403, None), "altered_denied": (403, None),
                    "approved": (200, "offline"), "replay_denied": (409, None),
                    "outage": (503, None), "recovered": (200, "primary"), "disconnected": (200, "offline")}
        if routes != expected:
            raise AssertionError(routes)
        return {"paths": routes, **platform.evidence()}
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def release_preflight(dlp_source, supply_source, rag_source, *, evidence_dir=None):
    dlp_source = assert_checkout(dlp_source, DLP_REVISION)
    supply_source = assert_checkout(supply_source, SUPPLY_REVISION)
    with TemporaryDirectory() as work:
        directory = Path(work)
        dlp, supply = directory / "dlp", directory / "supply"
        subprocess.run([sys.executable, "-B", "-m", "tower.ai_discovery_dlp", "--output", str(dlp)],
                       cwd=dlp_source, check=True, capture_output=True, text=True, timeout=90)
        subprocess.run([sys.executable, "-B", "-m", "tower.model_supply",
                        "--rag-root", str(rag_source.resolve()), "--output", str(supply)],
                       cwd=supply_source, check=True, capture_output=True, text=True, timeout=90)
        dlp_metrics = json.loads((dlp / "metrics.json").read_bytes())
        dlp_cases = json.loads((dlp / "cases.json").read_bytes())
        model = json.loads((supply / "model-supply.json").read_bytes())
        if (dlp_metrics["denied_with_mock_call"] != 0
                or not all(row["decision"] == row["expected_decision"] for row in dlp_cases["detector"])
                or not all(row["decision"] == "DENY" for row in dlp_cases["policy"])):
            raise ValueError("DLP release preflight failed")
        if model["rollback_verified"] is not True or model["production_authorized"] is not False:
            raise ValueError("Model provenance release preflight failed")
        if evidence_dir is not None:
            evidence_dir.mkdir(parents=True, exist_ok=False)
            for name in ("model-supply.json", "model-sbom.json"):
                (evidence_dir / name).write_bytes((supply / name).read_bytes())
        return {"dlp_revision": DLP_REVISION, "dlp_cases": dlp_metrics["attempts"], "dlp_metrics_sha256": digest(dlp_metrics),
                "denied_with_mock_call": dlp_metrics["denied_with_mock_call"],
                "model_supply_revision": model["code_revision"], "model_rollback_verified": model["rollback_verified"],
                "rag_revision": model["rag"]["revision"], "model_supply_sha256": digest(model),
                "scope": "executed release fixtures and pinned RAG source validation"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mcp-checkout", required=True, type=Path)
    parser.add_argument("--dlp-checkout", required=True, type=Path)
    parser.add_argument("--supply-checkout", required=True, type=Path)
    parser.add_argument("--rag-checkout", required=True, type=Path)
    parser.add_argument("--ledger", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.ledger.exists():
        parser.error("use a new SQLite ledger for each rehearsal")
    preflight = release_preflight(args.dlp_checkout, args.supply_checkout, args.rag_checkout)
    report = {"release_preflight": preflight, **exercise(Platform(load_identity(args.mcp_checkout), args.ledger))}
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(json.dumps({k: report[k] for k in ("requests", "completion_rows", "estimated_tokens", "observed_p95_ms")}))


if __name__ == "__main__":
    main()
