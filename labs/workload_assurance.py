"""Reperform the pinned MCP policy with a fictional workload identity."""
from app.workflow import digest


def exercise(module):
    lab = module.MCPIdentityLab()
    workload = lab.issue_credential("lab-executor", ["evidence:read", "ticket:create"], now=100, ttl_seconds=30)
    read_only = lab.issue_credential("lab-requester", ["evidence:read"], now=100, ttl_seconds=30)
    reviewer = lab.issue_credential("lab-approver", ["approval:grant"], now=100, ttl_seconds=60)
    wrong_audience = lab.issue_credential("lab-executor", ["evidence:read"], now=100,
                                          audience="other-fixture-service")
    rows = []

    def probe(label, expected, tool, body, token, at, approval=None):
        try:
            lab.call_tool(tool, body, token, approval, now=at)
        except module.AccessError:
            actual = "DENY"
        else:
            actual = "ALLOW"
        rows.append({"case": label, "expected": expected, "actual": actual})

    evidence = {"evidence_id": "SEC-001"}
    ticket = {"request_id": "REQ-WORKLOAD", "finding_id": "SEC-001", "summary": "Fictional review request"}
    probe("scoped resource", "ALLOW", "evidence.read", evidence, workload, 101)
    probe("resource outside scope", "DENY", "evidence.read", {"evidence_id": "UNKNOWN"}, workload, 102)
    probe("wrong audience", "DENY", "evidence.read", evidence, wrong_audience, 103)
    probe("read-only actor", "DENY", "ticket.create", ticket, read_only, 104)
    probe("missing approval", "DENY", "ticket.create", ticket, workload, 105)
    approval = lab.approve(reviewer, "lab-executor", "ticket.create", ticket, now=106)
    probe("changed approved request", "DENY", "ticket.create", dict(ticket, summary="Different fixture"),
          workload, 107, approval)
    probe("approved exact request", "ALLOW", "ticket.create", ticket, workload, 108, approval)
    probe("approval replay", "DENY", "ticket.create", ticket, workload, 109, approval)
    revoke_ticket = dict(ticket, request_id="REQ-REVOCATION")
    revoked_receipt = lab.approve(reviewer, "lab-executor", "ticket.create", revoke_ticket, now=110)
    lab.revoke_approval(reviewer, revoked_receipt, now=111)
    probe("revoked permission receipt", "DENY", "ticket.create", revoke_ticket, workload, 112, revoked_receipt)
    lab.revoke_credential(read_only, now=113)
    probe("revoked credential", "DENY", "evidence.read", evidence, read_only, 114)
    probe("expired workload", "DENY", "evidence.read", evidence, workload, 130)
    audit = lab.audit()
    if (any(row["actual"] != row["expected"] for row in rows) or len(lab.tickets()) != 1
            or [row["seq"] for row in audit] != list(range(1, len(audit) + 1))):
        raise ValueError("Workload rehearsal did not meet its authorization baseline")
    return {"scope": "pinned MCP implementation with fixture principals", "cases": rows,
            "ttl_seconds": 30, "local_ticket_count": len(lab.tickets()),
            "audit": audit, "audit_sha256": digest(audit),
            "production_workload_identity": "pending deployment and review"}
