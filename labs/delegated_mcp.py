"""Authenticate fixture workloads and narrow their authority at the MCP boundary."""
from dataclasses import dataclass
from math import floor
from secrets import token_urlsafe
from threading import RLock

from cryptography.exceptions import InvalidSignature

from labs.assurance_signing import verify

CONTEXT = "portfolio-mcp-workload-authentication-v1"
SCOPES = {
    "lab-requester": frozenset({"evidence:read"}),
    "lab-executor": frozenset({"evidence:read", "ticket:create"}),
}
TTL = 30


class Denied(ValueError):
    """A fixture policy rejected the operation."""


@dataclass(frozen=True)
class Session:
    actor: str
    expires: int


@dataclass(frozen=True)
class Grant:
    session: str
    scopes: frozenset
    expires: int
    mcp_token: str
    parent: str | None = None


class WorkloadBroker:
    """Local broker. Registration and human approval stay outside the agent interface."""

    def __init__(self, module, public_keys, clock):
        if set(public_keys) - SCOPES.keys():
            raise ValueError("Unknown fixture identities")
        self.module = module
        self.mcp = module.MCPIdentityLab()
        self._keys = dict(public_keys)
        self._clock = clock
        self._lock = RLock()
        self._challenges = {}
        self._sessions = {}
        self._grants = {}
        self._revoked = set()

    def challenge(self, actor):
        with self._lock:
            if actor not in self._keys:
                raise Denied("unregistered workload")
            now = self._clock()
            self._challenges = {key: value for key, value in self._challenges.items() if value.expires > now}
            nonce = token_urlsafe(24)
            self._challenges[nonce] = Session(actor, now + TTL)
            return {"actor": actor, "nonce": nonce, "audience": self.module.AUDIENCE}

    def authenticate(self, challenge, proof):
        if (not isinstance(challenge, dict) or set(challenge) != {"actor", "nonce", "audience"}
                or not all(isinstance(value, str) for value in challenge.values())):
            raise Denied("invalid challenge")
        with self._lock:
            pending = self._challenges.get(challenge["nonce"])
            now = self._clock()
            if (pending is None or pending.expires <= now or pending.actor != challenge["actor"]
                    or challenge["audience"] != self.module.AUDIENCE):
                raise Denied("invalid or expired challenge")
            try:
                verify(self._keys[pending.actor], CONTEXT, challenge, proof)
            except (InvalidSignature, ValueError, TypeError):
                raise Denied("invalid workload proof") from None
            del self._challenges[challenge["nonce"]]
            session = token_urlsafe(24)
            self._sessions[session] = Session(pending.actor, now + TTL)
            return session

    def _session(self, handle, now):
        session = self._sessions.get(handle)
        if session is None or session.expires <= now or handle in self._revoked:
            raise Denied("invalid, expired or revoked session")
        return session

    def _grant(self, handle, session, now):
        grant = self._grants.get(handle)
        if grant is None or grant.session != session:
            raise Denied("grant belongs to a different workload session")
        ancestor = handle
        while ancestor is not None:
            entry = self._grants[ancestor]
            self._session(entry.session, now)
            if entry.expires <= now or ancestor in self._revoked:
                raise Denied("expired or revoked grant")
            ancestor = entry.parent
        return grant

    def issue(self, session, scopes, ttl=TTL):
        with self._lock:
            now = self._clock()
            return self._issue(session, scopes, ttl, now)

    def _issue(self, session, scopes, ttl, now, parent=None, limit=None):
        owner = self._session(session, now)
        scopes = frozenset(scopes)
        if (type(ttl) is not int or not 1 <= ttl <= TTL or not scopes
                or not scopes <= SCOPES[owner.actor] or (limit and not scopes <= limit.scopes)):
            raise Denied("grant scope or lifetime denied")
        expires = min(now + ttl, owner.expires, limit.expires if limit else owner.expires)
        lifespan = floor(expires - now)
        if lifespan < 1:
            raise Denied("grant would expire before use")
        token = self.mcp.issue_credential(owner.actor, sorted(scopes), now=now, ttl_seconds=lifespan)
        handle = token_urlsafe(24)
        self._grants[handle] = Grant(session, scopes, now + lifespan, token, parent)
        return handle

    def delegate(self, session, grant, recipient_session, scopes, ttl=TTL):
        with self._lock:
            now = self._clock()
            parent = self._grant(grant, session, now)
            return self._issue(recipient_session, scopes, ttl, now, grant, parent)

    def revoke(self, session, grant):
        with self._lock:
            now = self._clock()
            entry = self._grant(grant, session, now)
            self.mcp.revoke_credential(entry.mcp_token, now=now)
            self._revoked.add(grant)

    def call(self, session, grant, tool, args, approval=None):
        with self._lock:
            now = self._clock()
            entry = self._grant(grant, session, now)
            return self.mcp.call_tool(tool, args, entry.mcp_token, approval, now=now)
