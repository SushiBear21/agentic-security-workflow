import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from tower.ai_discovery_dlp import (
    APPROVED, BASELINE, CATALOG, OBSERVED, SHADOW, Gate, build_evidence,
    delta, evaluate, inventory, request,
)
from tower.core import verify
from tower.mcp_identity_lab import MCPIdentityLab
from tower.report import verify_package


class DiscoveryDLPTests(unittest.TestCase):
    def setUp(self):
        self.identity = MCPIdentityLab()
        self.gate = Gate(self.identity)
        self.token = self.identity.issue_credential("lab-executor", ["evidence:read"], now=1000)

    def submit(self, payload, token=None, now=1001):
        return self.gate.submit(self.token if token is None else token, payload, now)

    def denied(self, payload, reason, token=None, now=1001):
        before = len(self.gate.model.calls)
        result = self.submit(payload, token, now)
        self.assertEqual((result["decision"], result["reason"]), ("DENY", reason))
        self.assertEqual(len(self.gate.model.calls), before)

    def test_registry_and_risk(self):
        current = inventory(OBSERVED)
        self.assertEqual(len(current), 9)
        self.assertEqual({r["kind"] for r in current.values()}, {"application", "agent", "api", "model", "provider"})
        self.assertEqual(sum(r["approved"] for r in current.values()), 5)
        self.assertEqual(current["app-shadow"]["risk"], "high")
        self.assertEqual(current["app-shadow"]["owner"], "Unassigned")
        self.assertTrue(all(r["synthetic"] and r["discovery_source"] for r in current.values()))

    def test_delta(self):
        actual = delta(inventory(BASELINE), inventory(OBSERVED))
        self.assertEqual(actual, {"added": ["api-shadow", "app-shadow", "model-shadow", "provider-shadow"],
                                  "removed": ["agent-retired"], "changed": []})
        changed = inventory(OBSERVED)
        changed["app-rag"]["risk"] = "high"
        self.assertEqual(delta(inventory(OBSERVED), changed)["changed"], ["app-rag"])

    def test_invalid_inventory(self):
        for values in [("unknown",), ("app-rag", "app-rag"), ("app-rag",), [None]]:
            with self.subTest(values=values), self.assertRaises(ValueError):
                inventory(values)

    def test_approved_route(self):
        self.assertEqual(self.submit(request())["decision"], "ALLOW")
        self.assertEqual(self.gate.model.calls[0][0], APPROVED)
        self.assertEqual(set(self.gate.model.calls[0][1]), {"question", "context", "outbound"})

    def test_unapproved_provider(self):
        self.denied(request(SHADOW), "route_denied")

    def test_destination_exact_match(self):
        for destination in ["https://approved-model.invalid.evil.invalid/v1/infer",
                            "https://approved-model.invalid/v1/infer?x=1",
                            "https://approved-model.invalid/v2/infer",
                            "https://approved-model.invalid@shadow-model.invalid/v1/infer"]:
            self.denied({**request(), "destination": destination}, "route_denied")

    def test_mismatched_model_and_provider(self):
        self.denied({**request(), "model": "model-shadow"}, "route_denied")
        self.denied({**request(), "provider": "provider-shadow"}, "route_denied")

    def test_missing_discovery_route(self):
        gate = Gate(self.identity, OBSERVED[5:])
        result = gate.submit(self.token, request(), 1001)
        self.assertEqual(result["decision"], "DENY")
        self.assertFalse(gate.model.calls)

    def test_role_and_scope(self):
        for actor, scopes in [("lab-requester", ["evidence:read"]),
                              ("lab-approver", ["evidence:read"]),
                              ("lab-executor", ["ticket:create"])]:
            token = self.identity.issue_credential(actor, scopes, now=1000)
            self.denied(request(), "scope_denied", token)

    def test_expired_and_revoked(self):
        self.denied(request(), "identity_denied", now=1060)
        self.identity.revoke_credential(self.token, now=1001)
        self.denied(request(), "identity_denied", now=1002)

    def test_forged_token_and_wrong_audience(self):
        self.denied(request(), "identity_denied", "fictional-invalid-token")
        token = self.identity.issue_credential("lab-executor", ["evidence:read"], now=1000, audience="wrong")
        self.denied(request(), "identity_denied", token)

    def test_redaction_all_text_boundaries(self):
        data = request(question="SYNTH-CONF-ABC123",
                       context=["first synth-conf-DEF456", "second SYNTH-CONF-GHI789"],
                       outbound="SYNTH-CONF-JKL012")
        result = self.submit(data)
        self.assertEqual(result["decision"], "REDACT")
        self.assertEqual(result["matches"]["confidential_marker"], 4)
        self.assertEqual(self.gate.model.calls[0][1],
                         {"question": "[REDACTED]", "context": ["first [REDACTED]", "second [REDACTED]"],
                          "outbound": "[REDACTED]"})
        self.assertEqual(data["question"], "SYNTH-CONF-ABC123")

    def test_restricted_deny_all_text_boundaries(self):
        for field in ["question", "context", "outbound"]:
            value = ["SYNTH-RESTRICT-ABC123"] if field == "context" else "SYNTH-RESTRICT-ABC123"
            self.denied({**request(), field: value}, "restricted_data")
        self.denied(request(classification="restricted"), "restricted_data")

    def test_malformed_and_bounded(self):
        for payload in [None, {"question": "fictional"}, {**request(), "extra": "fictional"},
                        {**request(), "context": [{}]}, {**request(), "context": ["x"] * 9},
                        {**request(), "question": "x" * 2001}, {**request(), "question": " "},
                        {**request(), "classification": []}]:
            self.denied(payload, "schema_denied")
        self.denied({**request(), "provider": []}, "route_denied")

    def test_logs_never_echo_untrusted_fields(self):
        with self.assertLogs("tower.ai_discovery_dlp", level="INFO") as captured:
            self.submit(request(question="FICTIONAL-RAW-QUESTION", context=["SYNTH-CONF-ABC123"],
                                outbound="FICTIONAL-RAW-OUTBOUND"))
            self.denied({**request(), "destination": "FICTIONAL-RAW-URL"}, "route_denied")
            self.denied(request(), "identity_denied", "FICTIONAL-RAW-TOKEN")
            self.denied({**request(), "extra": "FICTIONAL-RAW-EXTRA"}, "schema_denied")
        logs = "\n".join(captured.output) + json.dumps(self.gate.state)
        for raw in ["FICTIONAL-RAW", "SYNTH-CONF-ABC123", self.token]:
            self.assertNotIn(raw, logs)
        verify(self.gate.state)
        self.assertEqual(self.gate.state["events"][0]["actor"], "lab-executor")
        self.assertEqual(self.gate.state["events"][2]["actor"], "unauthenticated")

    def test_accuracy_regression_including_known_limits(self):
        _, metrics, cases, policies = evaluate()
        self.assertEqual((metrics["tp"], metrics["fp"], metrics["tn"], metrics["fn"]), (6, 1, 2, 1))
        self.assertAlmostEqual(metrics["precision"], 6 / 7)
        self.assertAlmostEqual(metrics["recall"], 6 / 7)
        self.assertEqual(metrics["decisions"], {"ALLOW": 3, "REDACT": 6, "DENY": 7})
        self.assertEqual(metrics["mock_calls"], 9)
        self.assertEqual(metrics["denied_with_mock_call"], 0)
        self.assertTrue(all(r["expected_decision"] == r["decision"] for r in cases))
        self.assertTrue(all(r["decision"] == "DENY" and r["mock_calls"] == 0 for r in policies))

    def test_control_tower_and_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "evidence"
            metrics = build_evidence(directory)
            manifest = json.loads((directory / "manifest.json").read_text())
            self.assertEqual(set(manifest), {str(p.relative_to(directory)) for p in directory.rglob("*")
                                             if p.is_file()} - {"manifest.json"})
            for name, sha in manifest.items():
                self.assertEqual(hashlib.sha256((directory / name).read_bytes()).hexdigest(), sha)
            self.assertTrue(verify_package(directory / "control-tower/evidence.zip"))
            state = json.loads((directory / "control-tower/state.json").read_text())
            verify(state)
            self.assertEqual(len(state["findings"]), 4)
            self.assertEqual(len(state["events"]), metrics["attempts"] + 1)
            self.assertFalse(state["proposals"])
            for path in directory.rglob("*"):
                if path.is_file() and path.suffix != ".zip":
                    text = path.read_text()
                    self.assertNotIn("SYNTH-CONF-ABC123", text)
                    self.assertNotIn("SYNTH_CONF_PQR678", text)
                    self.assertNotIn("SYNTH-RESTRICT-JKL012", text)
            with self.assertRaises(FileExistsError):
                build_evidence(directory)

    def test_audit_tamper_detected(self):
        self.submit(request())
        self.gate.state["events"][0]["details"]["decision"] = "DENY"
        with self.assertRaises(ValueError):
            verify(self.gate.state)


if __name__ == "__main__":
    unittest.main()
