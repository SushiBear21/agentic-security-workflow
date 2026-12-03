import json
import unittest
from gateway.model_gateway import Gateway, Request, FixtureAdapter, GatewayError

def req(principal="analyst", classification="public", prompt="fictional input", budget_tokens=100, tenant="agency-demo"):
    return Request(tenant, principal, classification, prompt, budget_tokens)

class GatewayTests(unittest.TestCase):
    def test_primary(self):
        g = Gateway()
        self.assertEqual(g.execute(req())["provider"], "primary")
        self.assertTrue(g.execute(req())["mock"])

    def test_fallback_and_recovery(self):
        a = {n: FixtureAdapter(n) for n in ("primary", "secondary", "offline")}
        a["primary"].mode = "timeout"
        g = Gateway(adapters=a)
        self.assertEqual(g.execute(req())["provider"], "secondary")
        a["primary"].mode = "ok"
        self.assertEqual(g.execute(req())["provider"], "primary")

    def test_rate_limit_and_offline(self):
        g = Gateway(adapters={"primary": FixtureAdapter("primary", "rate_limit"),
                              "secondary": FixtureAdapter("secondary", "offline"),
                              "offline": FixtureAdapter("offline")})
        self.assertEqual(g.execute(req())["provider"], "offline")
        self.assertEqual(g.execute(req(), disconnected=True)["provider"], "offline")
        self.assertEqual(g.egress_attempts, 0)

    def test_restricted_never_falls_back_to_cloud(self):
        g = Gateway()
        self.assertEqual(g.execute(req("restricted-operator", "restricted"))["provider"], "offline")
        self.assertEqual(g.adapters["primary"].calls, 0)
        self.assertEqual(g.adapters["secondary"].calls, 0)

    def test_denied_role_and_classification(self):
        g = Gateway()
        for r in (req("unknown"), req("analyst", "restricted"), req(tenant="unsafe tenant"),
                  req(prompt="x" * 2049), req(budget_tokens=0)):
            with self.assertRaisesRegex(GatewayError, "policy_denied"):
                g.execute(r)
        self.assertEqual(sum(a.calls for a in g.adapters.values()), 0)

    def test_disconnected_denial_no_egress(self):
        g = Gateway(policies={"analyst": {"public": ("primary",)}})
        with self.assertRaisesRegex(GatewayError, "no_authorized_offline_provider"):
            g.execute(req(), disconnected=True)
        self.assertEqual(g.adapters["primary"].calls, 0)

    def test_budget_reservation_and_attribution(self):
        g = Gateway(tenant_limits={"agency-demo": 110})
        g.execute(req(budget_tokens=100))
        with self.assertRaisesRegex(GatewayError, "budget_denied"):
            g.execute(req(budget_tokens=100))
        self.assertGreater(g.meter.usage["agency-demo"]["estimated_usd"], 0)

    def test_output_contract(self):
        class Bad(FixtureAdapter):
            def complete(self, prompt):
                return {"text": "bad", "output_tokens": 9999}
        g = Gateway(adapters={"primary": Bad("primary")})
        with self.assertRaisesRegex(GatewayError, "provider_token_contract"):
            g.execute(req())
        self.assertEqual(g.meter.success, 0)

    def test_sanitized_telemetry(self):
        secret = "FAKE-SECRET-PATIENT-123456"
        g = Gateway()
        g.execute(req(prompt=secret))
        output = g.export_json()
        self.assertNotIn(secret, output)
        self.assertNotIn("synthetic-response:", output)
        self.assertNotIn("restricted-operator", output)
        self.assertEqual(json.loads(output)["schema"], "synthetic.gateway.telemetry.v1")

    def test_slo_metrics_are_observed_not_production(self):
        g = Gateway()
        g.execute(req())
        s = g.meter.snapshot()
        self.assertEqual(s["requests"], 1)
        self.assertEqual(s["availability"], 1)
        self.assertGreaterEqual(s["p95_latency_ms"], 0)

if __name__ == "__main__":
    unittest.main()
