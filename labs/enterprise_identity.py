"""Local federation and identity lifecycle acceptance checks."""
from contextlib import closing
import sqlite3

from app.workflow import digest
from labs.assurance_signing import signature, verify
from labs.durable_agent import Ledger

SCIM_PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
SAML_CONTEXT = "verified-saml-handoff-fixture-v1"


def require(value, reason):
    if not value:
        raise ValueError(reason)


class Directory:
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE identity (id TEXT PRIMARY KEY, active INTEGER, revision INTEGER)")
            db.execute("CREATE TABLE grants (id TEXT PRIMARY KEY, subject TEXT, expires INTEGER)")

    def provision(self, subject):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO identity VALUES (?, 1, 1)", (subject,))

    def update(self, subject, payload, revision):
        require(payload == {"schemas": [SCIM_PATCH], "Operations": [
            {"op": "replace", "path": "active", "value": False}]}, "Unsupported SCIM operation")
        with closing(sqlite3.connect(self.path)) as db, db:
            changed = db.execute("UPDATE identity SET active=0, revision=revision+1 WHERE id=? AND revision=?",
                                 (subject, revision))
            require(changed.rowcount == 1, "Stale identity revision")
            db.execute("DELETE FROM grants WHERE subject=?", (subject,))

    def grant(self, subject, approver, reason, now, expiry):
        require(approver == "reviewer" and subject != approver and reason == "fixture investigation"
                and 0 < expiry - now <= 60, "Privileged session requires approval and bounded duration")
        ident = digest({"subject": subject, "issued": now, "expiry": expiry})
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            require(db.execute("SELECT active FROM identity WHERE id=?", (subject,)).fetchone() == (1,),
                    "Inactive requester")
            db.execute("INSERT INTO grants VALUES (?, ?, ?)", (ident, subject, expiry))
        return ident

    def session_active(self, subject, grant, now):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT 1 FROM grants JOIN identity ON grants.subject=identity.id "
                              "WHERE grants.id=? AND subject=? AND active=1 AND expires>?",
                              (grant, subject, now)).fetchone() is not None


def federated_identity(path, key):
    from datetime import datetime, timezone
    from cryptography.hazmat.primitives import serialization
    import jwt

    now = int(datetime.now(timezone.utc).timestamp())
    issuer, relying_party = "https://issuer.example.invalid", "portfolio-review"
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.PEM,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    claims = {"iss": issuer, "aud": relying_party, "sub": "analyst", "exp": now + 120,
              "iat": now, "nonce": "fixture-request"}
    token = jwt.encode(claims, private, algorithm="EdDSA")

    def validate(value, audience):
        decoded = jwt.decode(value, public, algorithms=["EdDSA"], audience=audience, issuer=issuer,
                             options={"require": ["iss", "aud", "sub", "exp", "iat", "nonce"]})
        require(decoded["nonce"] == "fixture-request", "Unexpected login nonce")
        return decoded["sub"]

    def rejected(operation, error=ValueError):
        try:
            operation()
        except error:
            return True
        return False

    subject = validate(token, relying_party)
    directory = Directory(path)
    directory.provision(subject)
    grant = directory.grant(subject, "reviewer", "fixture investigation", now, now + 30)
    assertion = {"subject": subject, "issuer": issuer, "audience": relying_party,
                 "expires": now + 30, "fixture_verified_gateway": True}
    proof = signature(key, SAML_CONTEXT, assertion)
    verify(key.public_key(), SAML_CONTEXT, assertion, proof)
    checks = {"oidc_signed_id_token_verified": subject == "analyst",
              "oidc_wrong_audience_denied": rejected(lambda: validate(token, "another-app"), jwt.InvalidTokenError),
              "saml_gateway_handoff": assertion["issuer"] == issuer and assertion["audience"] == relying_party,
              "privilege_before_expiry": directory.session_active(subject, grant, now),
              "privilege_denied_at_expiry": not directory.session_active(subject, grant, now + 30),
              "self_approval_denied": rejected(lambda: directory.grant(subject, subject, "fixture investigation", now, now + 30))}
    patch = {"schemas": [SCIM_PATCH], "Operations": [{"op": "replace", "path": "active", "value": False}]}
    directory.update(subject, patch, 1)
    checks["scim_deactivation_revokes_grant"] = not directory.session_active(subject, grant, now)
    checks["stale_scim_revision_denied"] = rejected(lambda: directory.update(subject, patch, 1))
    require(all(checks.values()), "Identity acceptance failed")
    return {"checks": checks, "saml_scope": "verified-claims handoff fixture; XML and live IdP pending",
            "scim_scope": "local lifecycle handler for active=false; network provisioning pending",
            "privileged_grant_ttl_seconds": 30, "live_idp": "pending"}


def orchestration(path, key):
    ledger = Ledger(path, budget=1)
    context = "fixture-agent-intake-v1"
    root = ledger.issue("workspace", "review", 10, 60)
    delegate = ledger.issue("workspace", "review", 12, 50, parent=root)
    body = {"id": "review1", "action": "mock_review_ticket", "resource": "review", "lease": delegate,
            "citation_sha256": digest({"approved_reference": "training fixture"}), "cost": 1}
    envelope = {"agent": "review-assistant", "tenant": "workspace", "body": body}
    auth = signature(key, context, envelope)
    verify(key.public_key(), context, envelope, auth)
    require(envelope["agent"] == "review-assistant", "Unregistered workload")
    receipt = ledger.step("request", envelope["tenant"], "workload", envelope["body"], 15)
    decision = {"id": body["id"], "sha256": receipt["sha256"]}
    self_approval = ledger.step("approve", "workspace", "workload", decision, 16)
    approved = ledger.step("approve", "workspace", "reviewer", decision, 17)
    ledger.revoke("workspace", root)
    containment = ledger.step("execute", "workspace", "executor", decision, 18)
    checks = {"request_verified": receipt["state"] == "pending", "independent_role_approved": approved["state"] == "approved",
              "same_agent_approval_denied": self_approval["state"] == "denied",
              "revoked_parent_contained_child": containment["state"] == "denied",
              "no_effect_after_containment": ledger.snapshot()["effects"] == 0}
    require(all(checks.values()), "Agent containment acceptance failed")
    return {"checks": checks, "boundary": "signed local handoff and durable bounded leases"}
