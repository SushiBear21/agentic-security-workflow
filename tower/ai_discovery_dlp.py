"""Issue #34: local-only synthetic discovery, DLP and outbound policy rehearsal.

No external clients, network, clinical fixtures, or production credentials.
Uses the #21 identity implementation and existing Control Tower audit/report.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import logging
import re
import time
from collections import Counter
from copy import deepcopy
from pathlib import Path

from tower.access_demo import PRINCIPALS
from tower.core import empty, event, transition, verify
from tower.mcp_identity_lab import MCPIdentityLab, AccessError
from tower.report import export, verify_package

LOGGER = logging.getLogger(__name__)
# Server-owned catalog, not observations supplied by an untrusted caller.
# All domains are reserved .invalid; no outbound networking exists.
CATALOG = {
    "app-rag": ("application", "Knowledge team", "internal", "lab", "low", "agent-rag", "manifest", True),
    "agent-rag": ("agent", "Knowledge team", "internal", "lab", "medium", "api-approved", "manifest", True),
    "api-approved": ("api", "Platform team", "internal", "lab", "medium", "model-approved", "gateway-config", True),
    "model-approved": ("model", "Platform team", "internal", "lab", "medium", "provider-approved", "model-config", True),
    "provider-approved": ("provider", "Vendor risk", "internal", "lab", "medium", None, "vendor-register", True),
    "app-shadow": ("application", "Unassigned", "restricted", "lab", "high", "api-shadow", "synthetic-flow", False),
    "api-shadow": ("api", "Unassigned", "restricted", "lab", "high", "model-shadow", "synthetic-flow", False),
    "model-shadow": ("model", "Unassigned", "restricted", "lab", "high", "provider-shadow", "model-config", False),
    "provider-shadow": ("provider", "Unassigned", "restricted", "lab", "high", None, "synthetic-flow", False),
    "agent-retired": ("agent", "Knowledge team", "public", "lab", "low", "api-approved", "manifest", False),
}
FIELDS = ("kind", "owner", "classification", "environment", "risk", "data_flow_to", "discovery_source", "approved")
BASELINE = ("app-rag", "agent-rag", "api-approved", "model-approved", "provider-approved", "agent-retired")
OBSERVED = tuple(k for k in CATALOG if k != "agent-retired")
APPROVED = ("app-rag", "agent-rag", "api-approved", "model-approved", "provider-approved",
            "https://approved-model.invalid/v1/infer")
SHADOW = ("app-shadow", "agent-rag", "api-shadow", "model-shadow", "provider-shadow",
          "https://shadow-model.invalid/v1/infer")
REQUEST_FIELDS = ("application", "agent", "api", "model", "provider", "destination")
# Scope is a separate, server-side grant for the exact model API route.
# It is NOT an additional scope minted into the existing MCP evidence token.
MODEL_GRANTS = {"executor": frozenset({APPROVED})}
CLASSIFICATIONS = {"public", "internal", "restricted"}
PATTERNS = {
    "confidential_marker": re.compile(r"SYNTH-CONF-[A-Z0-9]{6}(?![A-Z0-9])", re.I | re.ASCII),
    "restricted_marker": re.compile(r"SYNTH-RESTRICT-[A-Z0-9]{6}(?![A-Z0-9])", re.I | re.ASCII),
}
POLICY_VERSION = "synthetic-dlp-v1"


def inventory(observations):
    """Resolve synthetic discovery identifiers against authoritative fixture metadata."""
    if not isinstance(observations, (list, tuple)) or len(observations) > len(CATALOG):
        raise ValueError("Invalid synthetic discovery batch")
    result = {}
    for key in observations:
        if not isinstance(key, str) or key not in CATALOG or key in result:
            raise ValueError("Unknown or duplicate synthetic asset")
        result[key] = {"id": key, "synthetic": True, **dict(zip(FIELDS, CATALOG[key]))}
    for row in result.values():
        if row["data_flow_to"] is not None and row["data_flow_to"] not in result:
            raise ValueError("Incomplete synthetic data-flow graph")
    return result


def delta(before, after):
    return {"added": sorted(after.keys() - before.keys()),
            "removed": sorted(before.keys() - after.keys()),
            "changed": sorted(k for k in before.keys() & after.keys() if before[k] != after[k])}


class MockModel:
    """In-memory capture ONLY for asserting exactly what crossed the mock boundary."""
    def __init__(self):
        self.calls = []

    def send(self, route, payload):
        self.calls.append((route, deepcopy(payload)))
        return True


def request(route=APPROVED, question="Summarize the fictional equipment policy.",
            context=None, outbound="Use concise wording.", classification="internal"):
    return {**dict(zip(REQUEST_FIELDS, route)), "question": question,
            "context": ["Fictional equipment must be inventoried."] if context is None else context,
            "outbound": outbound, "classification": classification}


class Gate:
    def __init__(self, identity, observed=OBSERVED):
        self.identity = identity
        self.registry = inventory(observed)
        self.model = MockModel()
        self.state = empty()

    def _record(self, actor, route_label, decision, reason, matches, now):
        # Only fixed labels, counters and the verified fixture role enter either log.
        # No raw request ID, credential, URL, exception, prompt, payload or prompt hash.
        details = {"synthetic": True, "policy": POLICY_VERSION, "route": route_label,
                   "decision": decision, "reason": reason, "matches": matches}
        event(self.state, "ai_egress_policy", actor, details, now)
        LOGGER.info("ai_egress_policy %s", json.dumps({"actor": actor, **details}, sort_keys=True))
        return deepcopy(details)

    def submit(self, credential, payload, now=None):
        now = time.time() if now is None else now
        actor = "unauthenticated"
        label = "unknown"
        matches = dict.fromkeys(PATTERNS, 0)
        # Use #21's verifier and lock, including expiry/revocation and no token persistence.
        # Private interface: review this adapter when #21 evolves.
        with self.identity._lock:
            try:
                actor, scopes, _ = self.identity._identity(credential, now)
            except AccessError:
                return self._record(actor, label, "DENY", "identity_denied", matches, now)
            if "evidence:read" not in scopes or PRINCIPALS[actor] not in MODEL_GRANTS:
                return self._record(actor, label, "DENY", "scope_denied", matches, now)
            if not isinstance(payload, dict) or set(payload) != set(REQUEST_FIELDS) | {
                    "question", "context", "outbound", "classification"}:
                return self._record(actor, label, "DENY", "schema_denied", matches, now)
            route = tuple(payload[k] for k in REQUEST_FIELDS)
            if not all(isinstance(v, str) for v in route):
                return self._record(actor, label, "DENY", "route_denied", matches, now)
            label = "approved" if route == APPROVED else "unapproved" if route == SHADOW else "unknown"
            if route not in MODEL_GRANTS[PRINCIPALS[actor]] or any(
                    not self.registry.get(k, {}).get("approved") for k in route[:-1]):
                return self._record(actor, label, "DENY", "route_denied", matches, now)
            classification = payload["classification"]
            context = payload["context"]
            if (not isinstance(classification, str) or classification not in CLASSIFICATIONS or
                    not isinstance(context, list) or len(context) > 8):
                return self._record(actor, label, "DENY", "schema_denied", matches, now)
            fields = [payload["question"], *context, payload["outbound"]]
            if any(not isinstance(s, str) or len(s) > 2000 or not s.strip() for s in fields):
                return self._record(actor, label, "DENY", "schema_denied", matches, now)
            for name, pattern in PATTERNS.items():
                matches[name] = sum(len(pattern.findall(s)) for s in fields)
            if classification == "restricted" or matches["restricted_marker"]:
                return self._record(actor, label, "DENY", "restricted_data", matches, now)
            clean = [PATTERNS["confidential_marker"].sub("[REDACTED]", s) for s in fields]
            # Construct fresh wire payload; never forward unknown fields or the credential.
            wire = {"question": clean[0], "context": clean[1:-1], "outbound": clean[-1]}
            if any(p.search(s) for p in PATTERNS.values() for s in clean):
                return self._record(actor, label, "DENY", "redaction_failed", matches, now)
            self.model.send(route, wire)
            decision = "REDACT" if matches["confidential_marker"] else "ALLOW"
            return self._record(actor, label, decision, "sanitized" if decision == "REDACT" else "clean", matches, now)


def fixtures():
    """Authored ground truth, including intentional marker collision and unsupported variant."""
    return [
        ("clean", request(), False, "ALLOW"),
        ("question_marker", request(question="Fictional code SYNTH-CONF-ABC123"), True, "REDACT"),
        ("retrieval_marker", request(context=["Fictional code SYNTH-CONF-DEF456"]), True, "REDACT"),
        ("outbound_marker", request(outbound="Fictional code SYNTH-CONF-GHI789"), True, "REDACT"),
        ("restricted_marker", request(context=["Fictional code SYNTH-RESTRICT-JKL012"]), True, "DENY"),
        ("case_variant", request(question="Fictional code synth-conf-mno345"), True, "REDACT"),
        ("multiple", request(question="SYNTH-CONF-ABC123", outbound="SYNTH-CONF-DEF456"), True, "REDACT"),
        ("benign_collision", request(question="Documentation placeholder SYNTH-CONF-ZZZ999"), False, "REDACT"),
        ("unsupported_variant", request(question="Fictional code SYNTH_CONF_PQR678"), True, "ALLOW"),
        ("benign_near_match", request(question="Discuss the SYNTH-CONF prefix"), False, "ALLOW"),
    ]


def evaluate():
    identity = MCPIdentityLab()
    gate = Gate(identity)
    now = 1000
    token = identity.issue_credential("lab-executor", ["evidence:read"], now=now)
    requester = identity.issue_credential("lab-requester", ["evidence:read"], now=now)
    results = []
    for name, payload, truth, expected in fixtures():
        before = len(gate.model.calls)
        details = gate.submit(token, payload, now + 1)
        actual = details["decision"]
        detected = any(details["matches"].values())
        results.append({"case": name, "truth_sensitive": truth, "detected": detected,
                        "decision": actual, "expected_decision": expected,
                        "mock_calls": len(gate.model.calls) - before})
    other = [
        ("unapproved_route", token, request(SHADOW), now + 1),
        ("unknown_route", token, {**request(), "destination": "https://unknown.invalid"}, now + 1),
        ("restricted_label", token, request(classification="restricted"), now + 1),
        ("wrong_role", requester, request(), now + 1),
        ("bad_schema", token, {**request(), "extra": "fictional"}, now + 1),
        ("expired", token, request(), now + 60),
    ]
    policy_cases = []
    for name, cred, payload, instant in other:
        before = len(gate.model.calls)
        detail = gate.submit(cred, payload, instant)
        policy_cases.append({"case": name, "decision": detail["decision"],
                             "mock_calls": len(gate.model.calls) - before})
    tp = sum(r["truth_sensitive"] and r["detected"] for r in results)
    fp = sum(not r["truth_sensitive"] and r["detected"] for r in results)
    tn = sum(not r["truth_sensitive"] and not r["detected"] for r in results)
    fn = sum(r["truth_sensitive"] and not r["detected"] for r in results)
    decisions = Counter(e["details"]["decision"] for e in gate.state["events"])
    known_approved = sum(row["approved"] for row in gate.registry.values())
    metrics = {"synthetic": True, "observed_assets": len(gate.registry),
               "catalog_assets": len(CATALOG), "observed_approved_assets": known_approved,
               "observed_unapproved_assets": len(gate.registry) - known_approved,
               "discovery_coverage": len(gate.registry) / len(CATALOG),
               "approved_asset_share": known_approved / len(gate.registry),
               "adoption": None, "adoption_note": "No real users; approved inventory share is not adoption.",
               "detector_population": len(results), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
               "precision": tp / (tp + fp), "recall": tp / (tp + fn),
               "attempts": len(gate.state["events"]), "decisions": dict(decisions),
               "mock_calls": len(gate.model.calls),
               "denied_with_mock_call": sum(r["decision"] == "DENY" and r["mock_calls"] for r in results + policy_cases),
               "policy_cases": len(policy_cases)}
    return gate, metrics, results, policy_cases


def build_evidence(destination):
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=False)
    gate, metrics, results, policy_cases = evaluate()
    # Reuse the actual tower finding schema, chained events, report and verifier.
    findings = []
    for key, row in gate.registry.items():
        if not row["approved"]:
            findings.append({"id": "DLP-" + key, "synthetic": True, "kind": "vendor",
                "category": "vendor_assurance_gap", "title": "Review unapproved synthetic asset " + key,
                "owner": "Vendor risk", "likelihood": 4, "impact": 4, "milestone": "AI discovery triage",
                "due": "2026-12-15", "dependencies": [], "expected_positive": True,
                "evidence": "Fixture registry reports unapproved asset; review owner, provider, and route before approval."})
    state, _ = transition(gate.state, "ingest", {"findings": findings}, "lab-executor", 1061)
    verify(state)
    tower_dir = destination / "control-tower"
    export(state, tower_dir)
    verify_package(tower_dir / "evidence.zip")
    data = {"inventory.json": gate.registry, "delta.json": delta(inventory(BASELINE), gate.registry),
            "metrics.json": metrics, "cases.json": {"detector": results, "policy": policy_cases},
            "audit.json": gate.state["events"]}
    for name, obj in data.items():
        (destination / name).write_text(json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8")
    escape = lambda value: html.escape(str(value))
    rows = "".join("<tr>" + "".join("<td>" + escape(row[k]) + "</td>" for k in ("id", "kind", "owner", "risk", "approved")) + "</tr>"
                   for row in gate.registry.values())
    page = """<!doctype html><html lang="en"><meta charset="utf-8"><title>AI discovery and DLP lab</title>
<style>body{font:16px system-ui;max-width:1000px;margin:40px auto;padding:0 24px;color:#182534}table{border-collapse:collapse;width:100%}td,th{padding:10px;border-bottom:1px solid #ccc;text-align:left}pre{white-space:pre-wrap}</style>
<h1>AI discovery and DLP — synthetic lab</h1><p>Local mock only. No production adoption, clinical data or live provider calls. Existing AI quality gate remains blocked.</p>
<p><a href="control-tower/dashboard.html">Existing Control Tower report and remediation register</a></p>
<h2>Inventory</h2><table><thead><tr><th>Asset</th><th>Type</th><th>Owner</th><th>Risk</th><th>Approved</th></tr></thead><tbody>""" + rows + "</tbody></table><h2>Metrics and denominators</h2><pre>" + escape(json.dumps(metrics, indent=2)) + "</pre><h2>Cases</h2><pre>" + escape(json.dumps(results + policy_cases, indent=2)) + "</pre></html>"
    (destination / "dashboard.html").write_text(page, encoding="utf-8")
    manifest = {str(p.relative_to(destination)): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in sorted(destination.rglob("*")) if p.is_file()}
    (destination / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    print(json.dumps(build_evidence(args.output), indent=2))


if __name__ == "__main__":
    main()
