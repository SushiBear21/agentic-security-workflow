"""Defensive data, network, exposure and detection acceptance."""
from collections import Counter
from dataclasses import dataclass
from random import Random
from time import perf_counter_ns

from app.workflow import digest


def dspm(records):
    allowed = {"restricted": {"data-owner", "privacy-reviewer"}, "internal": {"employee", "data-owner"}}
    findings = []
    for row in records:
        if row["classification"] not in allowed:
            raise ValueError("Unclassified asset requires review")
        excess = sorted(set(row["entitlements"]) - allowed[row["classification"]])
        if excess or row["public"]:
            findings.append({"id": row["id"], "unexpected_roles": excess, "public": row["public"],
                             "priority": 10 * row["public"] + 2 * len(excess), "asset_sha256": digest(row)})
    return sorted(findings, key=lambda row: (-row["priority"], row["id"]))


def apply_data_remediation(record, plan, approval):
    if (approval != {"decision": "approve", "plan_sha256": digest(plan)}
            or plan["asset_sha256"] != digest(record)):
        raise PermissionError("A current exact remediation approval is required")
    changes = plan["changes"]
    if (set(changes) != {"public", "entitlements"} or changes["public"] is not False
            or not set(changes["entitlements"]) <= set(record["entitlements"])):
        raise ValueError("Remediation must reduce fixture exposure")
    return {**record, **changes}


def data_posture():
    records = [{"id": "training-store", "classification": "restricted", "entitlements": ["data-owner", "guest"],
                "public": True}, {"id": "training-docs", "classification": "internal", "entitlements": ["employee"],
                "public": False}]
    before = dspm(records)
    plan = {"asset_sha256": digest(records[0]), "changes": {"public": False, "entitlements": ["data-owner"]}}
    approval = {"decision": "approve", "plan_sha256": digest(plan)}
    for record, receipt in ((records[0], None), ({**records[0], "public": False}, approval)):
        try:
            apply_data_remediation(record, plan, receipt)
        except PermissionError:
            pass
        else:
            raise AssertionError("Unapproved or stale remediation was accepted")
    after = dspm([apply_data_remediation(records[0], plan, approval), records[1]])
    if len(before) != 1 or after:
        raise ValueError("Data entitlement retest failed")
    return {"before": before, "after": after, "fixture_approval_sha256": approval["plan_sha256"], "negative_remediation_checks": 2,
            "scope": "catalog of preclassified data; production discovery pending"}


def sase(request):
    return (request["subject_active"] and request["managed_device"] and request["destination"] == "private-inference"
            and request["zone"] == "workforce" and request["protocol"] == "https")


def network():
    base = {"subject_active": True, "managed_device": True, "destination": "private-inference",
            "zone": "workforce", "protocol": "https"}
    checks = {"managed_private_access": sase(base),
              "unmanaged_denied": not sase(dict(base, managed_device=False)),
              "unapproved_web_destination_denied": not sase(dict(base, destination="external")),
              "workload_segmentation": not sase(dict(base, zone="build")),
              "revoked_subject_denied": not sase(dict(base, subject_active=False))}
    return {"checks": checks, "default": "deny", "scope": "ZTNA and destination policy fixture; proxy integration pending"}


def exposures(records):
    decisions = []
    for row in records:
        if any(type(row[k]) is not bool for k in ("known_exploited", "internet_reachable", "confirmed_fixed")):
            raise ValueError("Expected independently sourced Boolean exposure signals")
        if type(row["impact"]) is not int or not 1 <= row["impact"] <= 5:
            raise ValueError("Impact must be between 1 and 5")
        if not row["confirmed_fixed"]:
            decisions.append({"id": row["id"], "owner": row["owner"], "score": row["impact"] +
                              5 * row["known_exploited"] + 3 * row["internet_reachable"]})
    return sorted(decisions, key=lambda row: (-row["score"], row["id"]))


def exposure_lab():
    rows = [{"id": "EXT-1", "known_exploited": True, "internet_reachable": True, "impact": 5,
             "confirmed_fixed": False, "owner": "platform"},
            {"id": "INT-2", "known_exploited": False, "internet_reachable": False, "impact": 3,
             "confirmed_fixed": False, "owner": "identity"}]
    baseline = exposures(rows)
    retest = exposures([dict(rows[0], confirmed_fixed=True), rows[1]])
    if [r["id"] for r in baseline] != ["EXT-1", "INT-2"] or [r["id"] for r in retest] != ["INT-2"]:
        raise ValueError("Exposure scoring or retest failed")
    return {"scope": "precollected fixture exposure records", "baseline": baseline, "retest": retest,
            "approval": "independent closure pending"}


@dataclass(frozen=True)
class Event:
    source: str
    action: str
    expected: bool


RULES = {("identity", "privileged_grant_unapproved"): "DETECT-IDENTITY-001",
         ("cloud", "private_endpoint_removed"): "DETECT-CLOUD-001",
         ("gateway", "approval_repeated"): "DETECT-GATEWAY-001"}


def detections(events):
    counts = Counter()
    coverage = set()
    for row in events:
        match = RULES.get((row.source, row.action))
        if match:
            coverage.add(match)
        counts["tp" if row.expected and match else "fn" if row.expected else "fp" if match else "tn"] += 1
    return {"cases": sum(counts.values()), "confusion": {k: counts[k] for k in ("tp", "fp", "tn", "fn")},
            "rules_exercised": sorted(coverage), "lifecycle": ["author", "test", "owner review", "deploy", "retune"]}


def benchmark():
    seed = 20261220
    rng = Random(seed)
    events = []
    for source, action in RULES:
        events.extend(Event(source, action, True) for _ in range(32))
        events.extend(Event(source, "approved_control_activity", False) for _ in range(64))
    rng.shuffle(events)
    start = perf_counter_ns()
    result = detections(events)
    elapsed = (perf_counter_ns() - start) / 1e6
    if result["confusion"] != {"tp": 96, "fp": 0, "tn": 192, "fn": 0}:
        raise AssertionError("Rule regression failed")
    # A signal-only reference flags every record that enters the reviewed sources.
    baseline = {"tp": 96, "fp": 192, "tn": 0, "fn": 0}
    manuscript = {
        "question": "How does explicit rule matching compare with a source-only detector on authored fixtures?",
        "seed": seed, "dataset_sha256": digest([row.__dict__ for row in events]),
        "baseline_confusion": baseline, "observed": result, "wall_ms": elapsed,
        "limitations": "Fixture labels are derived from the declared scenario; external validity requires held-out data",
        "review": "internal reproducibility; publication and independent replication pending",
    }
    return manuscript, result


def dataset_integrity(key):
    from cryptography.exceptions import InvalidSignature
    from labs.assurance_signing import signature, verify

    rows = [{"record": "T-1", "label": "approved", "source": "training-fixture"},
            {"record": "T-2", "label": "approved", "source": "training-fixture"}]
    manifest = {"dataset_sha256": digest(rows), "row_count": len(rows), "approved_source": "training-fixture"}
    context = "fixture-training-admission-v1"
    proof = signature(key, context, manifest)
    verify(key.public_key(), context, manifest, proof)

    def ingest(dataset):
        if (len(dataset) != manifest["row_count"] or digest(dataset) != manifest["dataset_sha256"]
                or any(row["source"] != manifest["approved_source"] for row in dataset)):
            return False
        return True

    changed = [dict(rows[0], label="requires review"), rows[1]]
    try:
        verify(key.public_key(), context, dict(manifest, row_count=3), proof)
    except InvalidSignature:
        signature_denied = True
    else:
        signature_denied = False
    checks = {"approved_dataset_admitted": ingest(rows), "unexpected_label_edit_denied": not ingest(changed),
              "altered_manifest_denied": signature_denied}
    if not all(checks.values()):
        raise ValueError("Training admission failed")
    return {"checks": checks, "manifest": manifest,
            "scope": "approved manifest integrity; content quality and model behavior review pending"}
