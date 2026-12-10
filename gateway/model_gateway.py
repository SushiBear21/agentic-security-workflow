"""Offline, synthetic enterprise model gateway. No external network or model inference."""
from __future__ import annotations
from dataclasses import dataclass, field
from hashlib import sha256
from time import perf_counter
import json
import re

CLASSIFICATIONS = ("public", "internal", "restricted")
PROVIDER_COST_USD_PER_1K = {"primary": 0.002, "secondary": 0.003, "offline": 0.0}
SAFE_ID = re.compile(r"^[a-zA-Z0-9_-]{1,48}$")

def estimated_input_tokens(prompt):
    return max(1, (len(prompt) + 3) // 4)


class GatewayError(Exception):
    pass

class ProviderUnavailable(GatewayError):
    pass

@dataclass(frozen=True)
class Request:
    tenant: str
    principal: str
    classification: str
    prompt: str
    budget_tokens: int = 100

@dataclass
class Meter:
    usage: dict = field(default_factory=dict)
    events: list = field(default_factory=list)
    latency_ms: list = field(default_factory=list)
    success: int = 0
    denied: int = 0
    errors: int = 0

    def snapshot(self):
        n = self.success + self.denied + self.errors
        samples = sorted(self.latency_ms)
        p95 = samples[max(0, (95 * len(samples) + 99) // 100 - 1)] if samples else None
        return {"requests": n, "success": self.success, "denied": self.denied,
                "errors": self.errors, "availability": self.success / n if n else None,
                "p95_latency_ms": p95, "slo": {"availability_target": 0.99, "p95_ms_target": 250},
                "estimated_usd_by_tenant": {k: round(v["estimated_usd"], 8) for k, v in self.usage.items()}}

class FixtureAdapter:
    """Deterministic mock adapter; responses are NOT model outputs."""
    def __init__(self, name, mode="ok"):
        self.name, self.mode = name, mode
        self.calls = 0

    def complete(self, prompt):
        self.calls += 1
        if self.mode in ("offline", "timeout", "rate_limit"):
            raise ProviderUnavailable(self.mode)
        return {"text": "synthetic-response:" + sha256(prompt.encode()).hexdigest()[:12],
                "output_tokens": 12}

class Gateway:
    def __init__(self, adapters=None, policies=None, tenant_limits=None):
        self.adapters = adapters or {n: FixtureAdapter(n) for n in PROVIDER_COST_USD_PER_1K}
        self.policies = policies or {
            "analyst": {"public": ("primary", "secondary", "offline"),
                        "internal": ("primary", "secondary", "offline")},
            "restricted-operator": {"public": ("offline",), "internal": ("offline",),
                                    "restricted": ("offline",)}}
        self.tenant_limits = tenant_limits or {}
        self.meter = Meter()
        self.egress_attempts = 0

    def _allowed(self, req):
        if not SAFE_ID.fullmatch(req.tenant) or not SAFE_ID.fullmatch(req.principal):
            return ()
        if req.classification not in CLASSIFICATIONS or not isinstance(req.prompt, str):
            return ()
        if len(req.prompt) > 2048 or not 1 <= req.budget_tokens <= 1024:
            return ()
        return self.policies.get(req.principal, {}).get(req.classification, ())

    def execute(self, req: Request, disconnected=False):
        start = perf_counter()
        allowed = self._allowed(req)
        try:
            if not allowed:
                self.meter.denied += 1
                raise GatewayError("policy_denied")
            state = self.meter.usage.setdefault(req.tenant, {"tokens": 0, "estimated_usd": 0.0})
            tokens_in = estimated_input_tokens(req.prompt)  # character-based fixture estimate
            reserve = tokens_in + req.budget_tokens
            if state["tokens"] + reserve > self.tenant_limits.get(req.tenant, 10000):
                self.meter.denied += 1
                raise GatewayError("budget_denied")
            candidates = tuple(n for n in allowed if not disconnected or n == "offline")
            if not candidates:
                self.meter.denied += 1
                raise GatewayError("no_authorized_offline_provider")
            for name in candidates:
                adapter = self.adapters.get(name)
                if adapter is None:
                    continue
                try:
                    result = adapter.complete(req.prompt)
                except ProviderUnavailable:
                    continue
                out = result["output_tokens"]
                if not isinstance(out, int) or out < 0 or out > req.budget_tokens:
                    self.meter.errors += 1
                    raise GatewayError("provider_token_contract")
                consumed = tokens_in + out
                state["tokens"] += consumed
                state["estimated_usd"] += consumed * PROVIDER_COST_USD_PER_1K[name] / 1000
                self.meter.success += 1
                self.meter.events.append({"trace_id": sha256(f"{req.tenant}:{len(self.meter.events)}".encode()).hexdigest()[:32],
                                          "event": "gateway.complete", "tenant": req.tenant,
                                          "classification": req.classification, "provider": name,
                                          "estimated_tokens": consumed, "mock": True})
                return {"text": result["text"], "provider": name, "mock": True,
                        "estimated_input_tokens": tokens_in, "reported_output_tokens": out,
                        "estimated_cost_usd": round(consumed * PROVIDER_COST_USD_PER_1K[name] / 1000, 8)}
            self.meter.errors += 1
            raise GatewayError("providers_unavailable")
        finally:
            self.meter.latency_ms.append(round((perf_counter() - start) * 1000, 4))

    def export_json(self):
        """Safe export contains no prompts, responses, principal identifiers or secrets."""
        return json.dumps({"schema": "synthetic.gateway.telemetry.v1", "events": self.meter.events,
                           "metrics": self.meter.snapshot()}, sort_keys=True)
