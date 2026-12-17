"""Evaluate inventory snapshots and reconcile fixture remediation without cloud writes."""

from datetime import datetime, timedelta
from app.workflow import digest

AI_RULES = {
    "registry": {"signed_artifact": 5, "approved_source": 4},
    "inference": {"private_endpoint": 5, "request_audit": 3, "workload_identity": 4},
    "vector_index": {"tenant_filter": 5, "retention_policy": 3},
}
CLOUD_RULES = {
    "s3": {"public_access_block": 5, "encryption": 4},
    "trail": {"multi_region": 4, "log_validation": 3},
    "compute": {"private_network": 5, "logging": 3},
}
CADENCE = timedelta(hours=24)


def timestamp(value):
    dt = datetime.fromisoformat(value)
    if dt.utcoffset() is None:
        raise ValueError("Inventory timestamps require a UTC offset")
    return dt


def scan(observations, inventory, rules, cutoff):
    expected = {row["id"]: row for row in inventory}
    if len(expected) != len(inventory):
        raise ValueError("Duplicate expected assets")
    discovered = {}
    for row in observations:
        ident = row["id"]
        if ident in discovered or row["kind"] not in rules or timestamp(row["observed_at"]) > cutoff:
            raise ValueError("Invalid inventory observation")
        if ident in expected and expected[ident]["kind"] != row["kind"]:
            raise ValueError("Asset kind changed")
        discovered[ident] = row
    findings = []
    for ident in sorted(expected.keys() | discovered.keys()):
        source = discovered.get(ident)
        asset = expected[ident] if ident in expected else discovered[ident]
        for control, weight in rules[asset["kind"]].items():
            value = source["configuration"].get(control) if source else None
            if value is not None and type(value) is not bool:
                raise ValueError("Control observations require Boolean values")
            if source is None or value is None:
                state = "missing"
            elif cutoff - timestamp(source["observed_at"]) > CADENCE:
                state = "stale"
            else:
                state = "pass" if value else "fail"
            if state != "pass":
                findings.append({"asset": ident, "control": control, "state": state,
                                 "priority": weight * (2 if state == "fail" else 1),
                                 "owner": asset.get("owner", "inventory review"),
                                 "source_sha256": digest(source) if source else None})
    return {"inventory_count": len(expected), "discovered_count": len(discovered),
            "unregistered_assets": sorted(discovered.keys() - expected.keys()),
            "findings": sorted(findings, key=lambda row: (-row["priority"], row["asset"], row["control"])),
            "decision": "hold" if findings or discovered.keys() - expected.keys() else "review eligible"}


def remediate(source, plan, approval, rules):
    """Apply a narrowly scoped change to a fixture only after exact review."""
    if (approval != {"decision": "approve", "plan_sha256": digest(plan)}
            or plan["asset"] != source["id"] or plan["before_sha256"] != digest(source)):
        raise PermissionError("Unapproved or stale configuration change")
    control = plan["control"]
    if control not in rules[source["kind"]] or source["configuration"].get(control) is not False:
        raise ValueError("Expected a known failing control")
    return {**source, "configuration": {**source["configuration"], control: True}}


def fixture(rules):
    cutoff = timestamp("2026-12-17T18:00:00+00:00")
    inventory, observed = [], []
    for index, (kind, controls) in enumerate(rules.items()):
        asset = {"id": f"ASSET-{index + 1}", "kind": kind, "owner": f"{kind} service owner"}
        inventory.append(asset)
        if index < 2:
            values = dict.fromkeys(controls, True)
            if index == 0:
                values[next(iter(values))] = False
            observed.append({**asset, "configuration": values,
                             "observed_at": (cutoff - timedelta(hours=25 * index)).isoformat()})
    discovered_kind = next(reversed(rules))
    observed.append({"id": "ASSET-UNREGISTERED", "kind": discovered_kind, "observed_at": cutoff.isoformat(),
                     "configuration": dict.fromkeys(rules[discovered_kind], True)})
    baseline = scan(observed, inventory, rules, cutoff)
    if baseline["unregistered_assets"] != ["ASSET-UNREGISTERED"] or baseline["decision"] != "hold":
        raise AssertionError("A newly discovered asset did not trigger review")
    control = baseline["findings"][0]
    plan = {"asset": control["asset"], "control": control["control"], "before_sha256": digest(observed[0])}
    approval = {"decision": "approve", "plan_sha256": digest(plan)}
    try:
        remediate(observed[0], plan, {"decision": "approve", "plan_sha256": "0" * 64}, rules)
    except PermissionError:
        unapproved = True
    else:
        raise AssertionError("Receipt for another fixture change was accepted")
    fixed = remediate(observed[0], plan, approval, rules)
    updated = [fixed, *observed[1:]]
    retest = scan(updated, inventory, rules, cutoff)
    if control["state"] != "fail" or any(row["asset"] == fixed["id"] for row in retest["findings"]):
        raise AssertionError("Remediation retest did not clear the exact fixture finding")
    return {"scope": "synthetic snapshot and corrective retest", "cutoff": cutoff.isoformat(),
            "baseline": baseline, "retest": retest,
            "change_receipt": {"finding": control, "before_sha256": digest(observed[0]),
                               "after_sha256": digest(fixed), "plan_sha256": approval["plan_sha256"],
                               "unapproved_change_denied": unapproved, "independent_closure": "pending"}}
