"""Rehearse an evidence-tracker customer launch with measured and authored inputs."""
import argparse
from collections import Counter
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess

from app.workflow import digest
from tower.adoption import measure

HISTORY = Path(__file__).resolve().parents[1] / "tests/fixtures/commercial-tracker-ci.json"
TARGETS = {"activation_rate": .70, "retention_rate": .65, "completion_rate": .90,
           "cost_per_success_usd": .01, "minutes_saved_per_success": .75}
TECHNICAL_TARGETS = {"baseline_check_rate": 1., "browser_check_rate": 1., "recovery_seconds": 30.}
ACCEPTANCE = ("eligible_for_review", "blocked", "eligible_for_review")


def cohort():
    # Fictional attempts with scripted API counts and elapsed task comparisons.
    return [
        ("p1", True, 2, 120), ("p2", True, 2, 160), ("p3", True, 2, 110),
        ("p5", True, 2, 110), ("p6", True, 2, 150), ("p7", True, 2, 100),
        ("p5", True, 2, 110), ("p2", True, 2, 100), ("p4", False, 1, 75),
        ("p8", False, 1, 65),
    ]


def adoption(attempts):
    eligible = [f"p{index}" for index in range(1, 9)]
    successes = sum(row[1] for row in attempts)
    tokens = sum(row[3] for row in attempts)
    events = [{"id": f"pilot-{index}", "user_id": row[0], "at": f"2026-12-08T12:{index:02}:00Z",
               "kind": "workflow_completed" if row[1] else "workflow_failed"} for index, row in enumerate(attempts)]
    measured = measure({
        "schema_version": 1, "synthetic": True, "eligible_users": eligible,
        "prior_active_users": eligible[:4], "window_start": "2026-12-07T00:00:00Z",
        "window_end": "2026-12-10T00:00:00Z", "events": events,
        "timing_pairs": [{"task_id": event["id"], "manual_seconds": 180, "assisted_seconds": 120}
                         for event, row in zip(events, attempts, strict=True) if row[1]],
    })
    estimated_cost = tokens / 1000 * .004
    measured.update({"api_requests": sum(row[2] for row in attempts), "estimated_tokens": tokens,
                     "estimated_cost_usd": estimated_cost, "rate_usd_per_1k_tokens": .004,
                     "cost_per_success_usd": estimated_cost / successes if successes else None,
                     "minutes_saved_per_success": measured["mean_seconds_saved"] / 60 if successes else None,
                     "total_minutes_saved": successes * (measured["mean_seconds_saved"] or 0) / 60,
                     "population": "Eight fictional pilot users; four previously active",
                     "window": ["2026-12-07T00:00:00Z", "2026-12-10T00:00:00Z"],
                     "source": "authored fixture; assumed 180s manual and 120s assisted on successful tasks"})
    gates = {key: measured[key] is not None and (
        measured[key] <= target if key == "cost_per_success_usd" else measured[key] >= target
    ) for key, target in TARGETS.items()}
    return {"metrics": measured, "targets": TARGETS, "gates": gates,
            "recommendation": "recommend staged launch review" if all(gates.values()) else "hold expansion"}


def timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def historical(rows):
    if len(rows) < 2 or len({row["run_id"] for row in rows}) != len(rows):
        raise ValueError("Distinct source runs required")
    durations = []
    for row in rows:
        elapsed = (timestamp(row["finished"]) - timestamp(row["started"])).total_seconds()
        if elapsed <= 0 or not re.fullmatch(r"[0-9a-f]{40}", row["checkout"]):
            raise ValueError("Invalid historical CI record")
        durations.append({**row, "runner_log_span_seconds": round(elapsed, 3)})
    return {
        "basis": "selected successful tracker rehearsal jobs, runner startup through cleanup marker",
        "runs": durations, "acceptance_pass_rate": sum(r["acceptance_passed"] is True for r in rows) / len(rows),
        "candidate_block_rate": sum(r["observed_outcomes"][1] == "blocked" for r in rows) / len(rows),
        "limits": "Selected runs only. No population-wide pipeline reliability claim.",
    }


def checked_release(directory, revision):
    def load(name):
        return json.loads((directory / f"{name}.json").read_bytes())

    release = load("tracker-release")
    if release["commit"] != revision or release["promotion_authorized"] is not False:
        raise ValueError("Release evidence revision or authorization mismatch")
    paths = {"browser": "browser", "baseline": "baseline", "candidate": "candidate",
             "recovery": "recovery", "scan": "tracker-scan", "sbom": "tracker-sbom"}
    for key, name in paths.items():
        actual = sha256((directory / f"{name}.json").read_bytes()).hexdigest()
        if release["inputs_sha256"][key] != actual:
            raise ValueError(f"Release input digest mismatch: {key}")
    baseline, browser, recovery = (load(name) for name in ("baseline", "browser", "recovery"))
    timing = load("commercial-timing")
    elapsed = (timing["recovered_ns"] - timing["blocked_ns"]) / 1e9
    if elapsed < 0 or recovery.get("preserved_baseline") is not True or not baseline.get("record_id") or not re.fullmatch(
        r"[0-9a-f]{64}", baseline.get("record_sha256", "")
    ):
        raise ValueError("Recovery verification or timing is incomplete")
    states = tuple(release["phases"][phase]["outcome"] for phase in ("baseline", "candidate", "recovery"))
    checks = {"baseline_check_rate": int(baseline.get("passed") is True),
              "browser_check_rate": int(browser.get("passed") is True), "recovery_seconds": elapsed}
    gates = {**release["phases"]["recovery"]["gates"],
             "runtime_acceptance": states == ACCEPTANCE and release["rehearsal_passed"] is True,
             "recovery_slo": elapsed <= TECHNICAL_TARGETS["recovery_seconds"]}
    return {
        "source": "measured container and Chromium rehearsal", "environment": "GitHub runner loopback",
        "revision": revision, "decision_observed_at": timing["observed_at"],
        "release_sha256": digest(release), "image_id": release["image_id"],
        "phases": states, "targets": TECHNICAL_TARGETS, "metrics": checks, "gates": gates,
        "passed_http_checks": len(baseline["checks"]) if baseline["passed"] else 0,
        "passed_browser_checks": len(browser["checks"]) if browser["passed"] else 0,
        "preserved_baseline": {"record_id": baseline["record_id"], "sha256": baseline["record_sha256"]},
    }


def packet(evidence, revision):
    technical = checked_release(evidence, revision)
    pilot = adoption(cohort())
    return {
        "scope": "fictional commercial SaaS rollout with measured lab CI evidence",
        "landmarks": [
            {"milestone": "Kickoff and data boundary", "owner": "Customer Success", "outcome": "fixture agreed"},
            {"milestone": "Pilot readiness and staged rehearsal", "owner": "Delivery Lead", "outcome": "lab exercised"},
            {"milestone": "Broader launch", "owner": "Customer Program Sponsor", "outcome": pilot["recommendation"]},
            {"milestone": "Support handoff", "owner": "Service Operations", "outcome": "runbook and escalation exercise"},
        ],
        "pilot": pilot, "technical": technical,
        "historic_ci": historical(json.loads(HISTORY.read_bytes())),
        "decision": {"owner_role": "Customer Program Sponsor", "reviewed_revision": revision,
                     "technical_recommendation": "eligible for review" if all(technical["gates"].values()) else "blocked",
                     "rollout_recommendation": pilot["recommendation"], "actual_owner_decision": None,
                     "promotion_authorized": False},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    report = packet(args.evidence, revision)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump({"report": report, "sha256": digest(report)}, stream, indent=2)
        stream.write("\n")
    print(json.dumps({"pilot": report["decision"]["rollout_recommendation"],
                      "recovery_seconds": report["technical"]["metrics"]["recovery_seconds"],
                      "historical_runs": len(report["historic_ci"]["runs"])}))


if __name__ == "__main__":
    main()
