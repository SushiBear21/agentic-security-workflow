"""Correlate harmless incident records with a signed, tamper-evident custody log."""
from datetime import datetime

from app.workflow import digest
from labs.assurance_signing import key_id, signature, verify

CONTEXT = "synthetic-ai-forensic-checkpoint-v1"


def timeline(incident, workload):
    if incident["sha256"] != digest(incident["record"]) or workload["audit_sha256"] != digest(workload["audit"]):
        raise ValueError("Source evidence digest mismatch")
    sources = (
        ("endpoint-model-drill", [{"time": r["at"], "action": r["stage"], "role": r["actor"],
                                  "decision": r["decision"], "original_sha256": r["evidence_sha256"]}
                                 for r in incident["record"]["timeline"]]),
        ("workload-policy-drill", [{"time": r["at"], "action": r["tool"], "role": r["actor"],
                                   "decision": r["authorization_decision"], "original_sha256": digest(r)}
                                  for r in workload["audit"]]),
    )
    rows = []
    for source, events in sources:
        # The fixture identity clock and wall-clock endpoint rehearsal cannot be interleaved.
        to_time = datetime.fromisoformat if source == "endpoint-model-drill" else float
        times = [to_time(event["time"]) for event in events]
        if times != sorted(times):
            raise ValueError("Evidence is out of order within its source clock")
        for event in events:
            body = {"sequence": len(rows) + 1, "source": source, "event": event,
                    "previous_sha256": rows[-1]["sha256"] if rows else None}
            rows.append({**body, "sha256": digest(body)})
    return rows


def package(incident, workload, custody_key):
    rows = timeline(incident, workload)
    checkpoint = {"count": len(rows), "tip_sha256": rows[-1]["sha256"],
                  "source_sha256": {"endpoint": incident["sha256"], "identity": workload["audit_sha256"]},
                  "custody_key_sha256": key_id(custody_key.public_key())}
    return {"chain": rows, "checkpoint": checkpoint, "proof": signature(custody_key, CONTEXT, checkpoint),
            "guarantee": "tamper-evident with a separately retained public key and checkpoint",
            "clock_alignment": "separate source timelines; conceptual association only",
            "investigation": {
                "finding": "The fixture gateway action was denied outside policy and the model candidate remained disabled",
                "containment": "Reviewed SQLite-only isolation and rejected unapproved privileged requests",
                "recovery": "Verified endpoint baseline and stable candidate route using the existing drill",
                "remaining": "Retain evidence under independent custody and confirm incident owner disposition",
            }}


def validate(packet, public):
    checkpoint = packet["checkpoint"]
    if checkpoint["custody_key_sha256"] != key_id(public):
        raise ValueError("Unrecognized evidence custodian")
    verify(public, CONTEXT, checkpoint, packet["proof"])
    previous = None
    for index, entry in enumerate(packet["chain"], 1):
        row = {key: value for key, value in entry.items() if key != "sha256"}
        if row["sequence"] != index or row["previous_sha256"] != previous or digest(row) != entry["sha256"]:
            raise ValueError("Custody chain mutation or ordering defect")
        previous = entry["sha256"]
    if checkpoint["count"] != len(packet["chain"]) or checkpoint["tip_sha256"] != previous:
        raise ValueError("Evidence chain does not match signed checkpoint")
