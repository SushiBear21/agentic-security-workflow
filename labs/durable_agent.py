"""Durable, bounded mock execution for trusted local fixture identities."""
from contextlib import contextmanager
import json
import sqlite3
from pathlib import Path
from uuid import uuid4

from app.workflow import digest

ROLES = {"workload": "request", "reviewer": "approve", "executor": "execute"}


def delegation_allowed(tenant, resource, now, expiry, parent):
    if parent is None:
        return False
    parent_tenant, parent_resource, parent_expiry, ancestor, revoked = parent
    return (tenant == parent_tenant and resource == parent_resource and not revoked
            and ancestor is None and now < expiry <= parent_expiry)


class Ledger:
    def __init__(self, path, budget=3):
        self.path = Path(path)
        self.budget = budget
        with self.transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS requests (id TEXT PRIMARY KEY, tenant TEXT, body TEXT, sig TEXT, state TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS effects (id TEXT PRIMARY KEY, tenant TEXT, cost INTEGER)")
            db.execute("CREATE TABLE IF NOT EXISTS leases (id TEXT PRIMARY KEY, tenant TEXT, resource TEXT, expiry INTEGER, parent TEXT, revoked INTEGER)")
            db.execute("CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY, row TEXT, sha TEXT)")

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path, isolation_level=None)
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def audit(db, tenant, operation, outcome, context=None):
        previous = db.execute("SELECT seq, sha FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        row = {"tenant": tenant, "operation": operation, "outcome": outcome,
               "sequence": previous[0] + 1 if previous else 1, "previous_sha256": previous[1] if previous else None}
        if context is not None:
            row["context"] = context
        db.execute("INSERT INTO audit VALUES (?, ?, ?)", (row["sequence"], json.dumps(row), digest(row)))

    def issue(self, tenant, resource, now, expiry, parent=None):
        if not 0 < expiry - now <= 60:
            raise ValueError("Lease lifetime must be between 1 and 60 seconds")
        with self.transaction() as db:
            if parent:
                authority = db.execute("SELECT tenant, resource, expiry, parent, revoked FROM leases WHERE id=?",
                                       (parent,)).fetchone()
                if not delegation_allowed(tenant, resource, now, expiry, authority):
                    raise ValueError("Delegation must preserve tenant, resource, expiry and depth")
            ident = uuid4().hex
            db.execute("INSERT INTO leases VALUES (?, ?, ?, ?, ?, 0)", (ident, tenant, resource, expiry, parent))
            self.audit(db, tenant, "delegate" if parent else "issue", "allow")
            return ident

    @staticmethod
    def active(db, ident, tenant, resource, now):
        row = db.execute("SELECT tenant, resource, expiry, parent, revoked FROM leases WHERE id=?", (ident,)).fetchone()
        if not row or row[:2] != (tenant, resource) or row[2] <= now or row[-1]:
            return False
        if row[3] is None:
            return True
        return Ledger.active(db, row[3], tenant, resource, now)

    def revoke(self, tenant, ident):
        with self.transaction() as db:
            changed = db.execute("UPDATE leases SET revoked=1 WHERE id=? AND tenant=?", (ident, tenant)).rowcount
            self.audit(db, tenant, "revoke", "allow" if changed else "deny")
            return bool(changed)

    def step(self, operation, tenant, role, body, now):
        with self.transaction() as db:
            protected = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='mission_policy'").fetchone()
            result = ({"state": "denied"} if protected else
                      self._step(db, operation, tenant, role, body, now))
            self.audit(db, tenant, operation, result["state"])
            return result

    def _step(self, db, operation, tenant, role, body, now):
        denied = {"state": "denied"}
        if ROLES.get(role) != operation or not isinstance(body, dict):
            return denied
        if operation == "request":
            if set(body) != {"id", "action", "resource", "lease", "citation_sha256", "cost"}:
                return denied
            citation = body["citation_sha256"]
            if (body["action"] != "mock_review_ticket" or type(body["cost"]) is not int or body["cost"] != 1
                    or not isinstance(citation, str) or len(citation) != 64
                    or any(c not in "0123456789abcdef" for c in citation)
                    or any(not isinstance(body[field], str) or not body[field] for field in ("id", "lease", "resource"))
                    or not self.active(db, body["lease"], tenant, body["resource"], now)):
                return denied
            data = {"tenant": tenant, **body}
            checksum = digest(data)
            updated = db.execute("INSERT OR IGNORE INTO requests VALUES (?, ?, ?, ?, 'pending')",
                                 (body["id"], tenant, json.dumps(data), checksum)).rowcount
            return {"state": "pending", "sha256": checksum} if updated else denied
        if set(body) != {"id", "sha256"} or any(not isinstance(value, str) for value in body.values()):
            return denied
        row = db.execute("SELECT body, sig, state FROM requests WHERE id=? AND tenant=?",
                         (body["id"], tenant)).fetchone()
        if not row or row[1] != body["sha256"]:
            return denied
        data = json.loads(row[0])
        if digest(data) != row[1] or not self.active(db, data["lease"], tenant, data["resource"], now):
            return denied
        if operation == "approve" and row[2] == "pending":
            db.execute("UPDATE requests SET state='approved' WHERE id=?", (body["id"],))
            return {"state": "approved"}
        if operation != "execute" or row[2] != "approved":
            return denied
        already = db.execute("SELECT COALESCE(SUM(cost), 0) FROM effects WHERE tenant=?", (tenant,)).fetchone()[0]
        if already + data["cost"] > self.budget:
            return denied
        # Approval consumption and the only effect commit together.
        db.execute("INSERT INTO effects VALUES (?, ?, ?)", (body["id"], tenant, data["cost"]))
        db.execute("UPDATE requests SET state='executed' WHERE id=?", (body["id"],))
        return {"state": "executed"}

    def snapshot(self):
        with self.transaction() as db:
            count = db.execute("SELECT COUNT(*) FROM effects").fetchone()[0]
            audit = [{**json.loads(row), "sha256": checksum} for row, checksum in
                     db.execute("SELECT row, sha FROM audit ORDER BY seq")]
        previous = None
        for sequence, event in enumerate(audit, 1):
            payload = {key: value for key, value in event.items() if key != "sha256"}
            if (payload["sequence"] != sequence or payload["previous_sha256"] != previous
                    or digest(payload) != event["sha256"]):
                raise ValueError("Audit integrity check failed")
            previous = event["sha256"]
        return {"effects": count, "audit": audit, "tip_sha256": previous}

    def backup(self, target):
        source, destination = sqlite3.connect(self.path), sqlite3.connect(target)
        try:
            source.backup(destination)
        finally:
            source.close()
            destination.close()
