import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from gateway.platform import Platform, exercise, load_identity


@unittest.skipUnless(os.environ.get("GATEWAY_MCP_CHECKOUT"), "pinned MCP checkout not supplied")
class PlatformTests(unittest.TestCase):
    def setUp(self):
        self.module = load_identity(Path(os.environ["GATEWAY_MCP_CHECKOUT"]))

    def test_end_to_end_http_and_sanitized_otlp(self):
        with TemporaryDirectory() as folder:
            report = exercise(Platform(self.module, Path(folder) / "ledger.db"))
        self.assertEqual((report["requests"], report["completion_rows"]), (11, 4))
        self.assertEqual(report["availability"]["eligible"], 5)
        self.assertEqual(report["availability"]["success"], 4)
        self.assertEqual(len(report["resourceSpans"][0]["scopeSpans"][0]["spans"]), 11)
        self.assertNotIn("synthetic fixture", json.dumps(report))
        self.assertEqual(sum(row["authorization_decision"] == "APPROVAL_CONSUMED"
                             for row in report["identity_audit"]), 1)

    def test_expiration_and_restart_budget(self):
        clock = [100]
        body = {"id": "one", "classification": "public", "prompt": "sample", "budget_tokens": 12}
        with TemporaryDirectory() as folder:
            ledger = Path(folder) / "ledger.db"
            app = Platform(self.module, ledger, budget=26, clock=lambda: clock[0])
            expired = app.issue("lab-requester", ["evidence:read"], ttl=1)
            clock[0] = 101
            self.assertEqual(app.execute(body, expired)[0], 401)
            user = app.issue("lab-requester", ["evidence:read"])
            self.assertEqual(app.execute(body, user)[0], 200)
            replay = Platform(self.module, ledger, budget=26)
            new_user = replay.issue("lab-requester", ["evidence:read"])
            self.assertEqual(replay.execute(body, new_user)[0], 409)
            self.assertEqual(replay.execute(dict(body, id="two"), new_user)[0], 429)
