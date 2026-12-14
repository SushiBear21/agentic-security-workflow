"""Measure runner telemetry and join release candidates to Jira work and dependencies."""
from datetime import datetime
import re
from statistics import median

from app.workflow import digest

REVISION = re.compile(r"[0-9a-f]{40}")
ISSUE = re.compile(r"[A-Z][A-Z0-9]+-[1-9][0-9]*")
REPOSITORY = "SushiBear21/agentic-security-workflow"


def stamp(value):
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.utcoffset() is None:
        raise ValueError("Timestamp requires an offset")
    return result


def ci_metrics(records):
    jobs = set()
    rows = []
    for row in records:
        job = row["job_id"]
        run = row["run_id"]
        elapsed = (stamp(row["finished"]) - stamp(row["started"])).total_seconds()
        if (type(job) is not int or job <= 0 or type(run) is not int or run <= 0 or job in jobs
                or elapsed <= 0 or not REVISION.fullmatch(row["checkout"])
                or type(row["acceptance_passed"]) is not bool):
            raise ValueError("Invalid or duplicate GitHub rehearsal runner record")
        jobs.add(job)
        rows.append({"url": f"https://github.com/{REPOSITORY}/actions/runs/{run}/job/{job}",
                     "checkout": row["checkout"], "elapsed_seconds": elapsed,
                     "passed": row["acceptance_passed"]})
    return {"scope": "selected historical GitHub Actions rehearsal jobs",
            "rows": rows, "observed_jobs": len(rows), "passed": sum(row["passed"] for row in rows),
            "median_seconds": median(row["elapsed_seconds"] for row in rows) if rows else None}


def delivery_performance(feed):
    """Measure only explicitly identified production deployment events within the observation window."""
    if feed is None:
        return {"status": "awaiting production deployment records", "metrics": None}
    start, end = (stamp(feed[key]) for key in ("start", "end"))
    seconds = (end - start).total_seconds()
    if feed["environment"] != "production" or seconds <= 0 or not feed["source"].strip():
        raise ValueError("Provide the production source and a positive measurement window")
    records = feed["deployments"]
    if len({row["id"] for row in records}) != len(records):
        raise ValueError("Duplicate deployment")
    lead, recovery = [], []
    failures = rework = 0
    for row in records:
        deployed, commit = (stamp(row[key]) for key in ("deployed_at", "commit_at"))
        if not row["id"] or not start <= deployed < end or commit > deployed:
            raise ValueError("Deployment outside the window or invalid change lead time")
        if any(type(row[key]) is not bool for key in ("failed", "rework")):
            raise ValueError("Deployment needs explicit failure and rework classifications")
        lead.append((deployed - commit).total_seconds())
        failures += row["failed"]
        rework += row["rework"]
        if row.get("recovered_at"):
            recovered = stamp(row["recovered_at"])
            if not row["failed"] or not deployed <= recovered < end:
                raise ValueError("Invalid failed deployment recovery")
            recovery.append((recovered - deployed).total_seconds())
    count = len(records)
    return {"status": "computed from supplied production records", "source": feed["source"],
            "source_sha256": digest(feed), "window": {key: feed[key] for key in ("start", "end")},
            "deployment_count": count, "failed_deployments": failures,
            "failed_deployments_without_recovery_in_window": failures - len(recovery),
            "metrics": {"deployment_frequency_per_week": count * 604800 / seconds,
                        "median_change_lead_seconds": median(lead) if lead else None,
                        "median_failed_deployment_recovery_seconds": median(recovery) if recovery else None,
                        "change_fail_rate": failures / count if count else None,
                        "deployment_rework_rate": rework / count if count else None}}


def jira_dependencies(export, target):
    """Read a Jira REST search export. Only linked inward Blocks issues gate a release."""
    statuses, dependencies = {}, {}
    if export.get("isLast") is False or export.get("total", 0) > len(export["issues"]):
        raise ValueError("Provide a complete Jira export")
    for issue in export["issues"]:
        key, fields = issue["key"], issue["fields"]
        if key in statuses or not ISSUE.fullmatch(key):
            raise ValueError("Invalid or duplicate Jira issue")
        statuses[key] = fields["status"]["statusCategory"]["key"]
        dependencies[key] = sorted({item["inwardIssue"]["key"] for item in fields["issuelinks"]
                                    if item["type"]["name"] == "Blocks" and "inwardIssue" in item})
    if not ISSUE.fullmatch(target):
        raise ValueError("Provide a Jira release issue key")

    def open_blockers(key, trail):
        if key in trail:
            raise ValueError("Circular Jira blocking dependency")
        return {blocker for child in dependencies.get(key, [])
                for blocker in open_blockers(child, trail | {key})} | (
                    {key} if statuses.get(key) != "done" else set())

    blockers = open_blockers(target, set()) - {target}
    if target not in statuses:
        blockers.add(target)
    return {"issue": target, "open_blockers": sorted(blockers),
            "known_status": statuses.get(target), "export_sha256": digest(export)}


def release(candidate, ci, dependencies, approval=None):
    relevant = [row for row in ci["rows"] if row["checkout"] == candidate]
    reasons = []
    if not relevant or any(not row["passed"] for row in relevant):
        reasons.append("candidate requires exact-revision passing CI")
    if dependencies["open_blockers"]:
        reasons.append("unresolved Jira dependencies")
    request = {"revision": candidate, "jira": dependencies, "ci": relevant}
    checksum = digest(request)
    if approval != {"decision": "approve", "request_sha256": checksum}:
        reasons.append("exact release approval pending")
    return {"request": request, "request_sha256": checksum, "open_gates": reasons,
            "decision": "hold" if reasons else "eligible for release review",
            "authority": "local evidence only; protected environment review is required to deploy"}
