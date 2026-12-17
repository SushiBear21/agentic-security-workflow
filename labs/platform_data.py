"""Exercise tenant access, privacy enforcement and sanitized security event ingestion."""

from collections import Counter
from contextlib import closing
import json
import re
import sqlite3
from time import time_ns

from app.workflow import digest
from labs.assurance_signing import signature, verify
from labs.integrated_assurance import EvidenceStore

IDENTITY_CONTEXT = "offline-saas-issuer-v1"
ISSUER = "https://identity.example.invalid"
AUDIENCE = "portfolio-saas"
SAFE_ID = re.compile(r"[a-zA-Z0-9_-]{1,64}")


def classify(text):
    if re.search(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b", text):
        return "restricted"
    return "public"


class TenantPlatform:
    def __init__(self, path, issuer_key, memberships):
        self.store = EvidenceStore(path)
        self.key = issuer_key
        self.memberships = memberships

    def identity(self, claims, proof, tenant, action, now):
        from cryptography.exceptions import InvalidSignature

        if set(claims) != {"iss", "aud", "sub", "iat", "exp"}:
            raise PermissionError("Unrecognized claims")
        try:
            verify(self.key, IDENTITY_CONTEXT, claims, proof)
        except (InvalidSignature, TypeError, ValueError):
            raise PermissionError("Untrusted identity") from None
        if (claims["iss"] != ISSUER or claims["aud"] != AUDIENCE
                or type(claims["iat"]) is not int or type(claims["exp"]) is not int
                or not claims["iat"] <= now < claims["exp"] <= claims["iat"] + 300):
            raise PermissionError("Identity constraints failed")
        role = self.memberships.get((claims["sub"], tenant))
        if role not in ({"writer"} if action == "write" else {"reader", "writer"}):
            raise PermissionError("Tenant membership or role denied")

    def add(self, claims, proof, tenant, name, text, now, retention_seconds):
        self.identity(claims, proof, tenant, "write", now)
        if type(retention_seconds) is not int or not 1 <= retention_seconds <= 3600:
            raise ValueError("Outside fixture retention policy")
        self.store.put(tenant, name, classify(text), text, now + retention_seconds)

    def read(self, claims, proof, tenant, name, now):
        self.identity(claims, proof, tenant, "read", now)
        return self.store.get(tenant, name, now)


def tenancy(path, private):
    platform = TenantPlatform(path, private.public_key(),
                              {("alice", "A"): "writer", ("bob", "B"): "writer", ("chris", "A"): "reader"})
    def assertion(sub):
        claims = {"sub": sub, "iss": ISSUER, "aud": AUDIENCE, "iat": 100, "exp": 160}
        return claims, signature(private, IDENTITY_CONTEXT, claims)

    alice, bob, chris = [assertion(user) for user in ("alice", "bob", "chris")]
    platform.add(*alice, "A", "ref", "Access policy for fictional inventory", 101, 20)
    platform.add(*bob, "B", "ref", "Another tenant's public document", 101, 20)
    platform.add(*alice, "A", "sensitive", "Contact example@example.invalid", 101, 10)

    def denied(call):
        try:
            call()
        except PermissionError:
            return True
        return False

    permitted = platform.read(*chris, "A", "ref", 102)
    checks = {
        "signed_identity_and_scoped_read": bool(permitted),
        "cross_tenant_denied": denied(lambda: platform.read(*bob, "A", "ref", 102)),
        "same_document_id_isolated": permitted != platform.read(*bob, "B", "ref", 102),
        "rbac_write_denied": denied(lambda: platform.add(*chris, "A", "other", "Example", 102, 20)),
        "restricted_rag_read_denied": platform.read(*alice, "A", "sensitive", 103) is None,
        "expired_identity_denied": denied(lambda: platform.read(*alice, "A", "ref", 160)),
        "modified_claims_denied": denied(lambda: platform.read(dict(bob[0], sub="alice"), bob[1], "A", "ref", 102)),
        "retention_boundary_denied": platform.read(*alice, "A", "ref", 121) is None,
        "expired_rows_deleted": platform.store.expire(121) == 3,
    }
    if not all(checks.values()):
        raise AssertionError(checks)
    return {"checks": checks, "lineage_sha256": permitted["lineage_sha256"],
            "scope": "pinned synthetic issuer and application-side RBAC",
            "deletion_scope": "active fixture database"}


def normalize(row):
    mapping = {"cloud": {"config.failed": "configuration"}, "gateway": {"auth.denied": "access"},
               "runtime": {"process.policy_denied": "runtime"}}
    if (not SAFE_ID.fullmatch(row["id"]) or type(row["timestamp_ns"]) is not int
            or row["timestamp_ns"] <= 0 or row["action"] not in mapping.get(row["source"], {})):
        raise ValueError("Unsupported security event")
    return {"id": row["id"], "timestamp_ns": row["timestamp_ns"], "source": row["source"],
            "category": mapping[row["source"]][row["action"]], "action": row["action"]}


def events(path):
    now = time_ns()
    inputs = [{"id": f"E-{i}", "source": source, "action": action, "timestamp_ns": now + i,
               "body": "restricted fixture data"}
              for i, (source, action) in enumerate((("cloud", "config.failed"),
                  ("gateway", "auth.denied"), ("runtime", "process.policy_denied")))]
    duplicates = 0
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS event (id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        for raw in [*inputs, *inputs]:
            row = normalize(raw)
            payload = json.dumps(row, sort_keys=True)
            inserted = db.execute("INSERT OR IGNORE INTO event VALUES (?, ?)", (row["id"], payload))
            if not inserted.rowcount:
                if db.execute("SELECT payload FROM event WHERE id=?", (row["id"],)).fetchone()[0] != payload:
                    raise ValueError("Identifier matched different event")
                duplicates += 1
        rows = [json.loads(row[0]) for row in db.execute("SELECT payload FROM event ORDER BY id")]
    logs = [{"timeUnixNano": str(row["timestamp_ns"]), "severityNumber": 13,
             "severityText": "WARN", "body": {"stringValue": row["action"]},
             "attributes": [{"key": "event." + key, "value": {"stringValue": row[key]}}
                            for key in ("id", "source", "category")]} for row in rows]
    otlp = {"resourceLogs": [{"scopeLogs": [{"scope": {"name": "portfolio.security"}, "logRecords": logs}]}]}
    if "restricted fixture data" in json.dumps(otlp):
        raise ValueError("Unexpected event content exported")
    return {"scope": "local normalized security events; OTLP JSON export", "stored": len(rows),
            "duplicate_deliveries": duplicates, "alerts_by_category": dict(Counter(row["category"] for row in rows)),
            "otlp": otlp, "event_sha256": [digest(row) for row in rows]}
