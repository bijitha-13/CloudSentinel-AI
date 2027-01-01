import json
from pathlib import Path
from datetime import datetime, timezone

BASE = Path("remediation")
PROPOSALS = BASE / "configuration_change_proposals.json"
APPROVALS = BASE / "approval_decisions.json"
OUTPUT = BASE / "execution_dry_run_report.json"


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def has_placeholder(value):
    if isinstance(value, str):
        return "<" in value or ">" in value
    if isinstance(value, dict):
        return any(has_placeholder(v) for v in value.values())
    if isinstance(value, list):
        return any(has_placeholder(v) for v in value)
    return False


def main():
    proposals = load(PROPOSALS)["proposals"]

    if not APPROVALS.exists():
        approvals = {"test_mode": False, "decisions": []}
        print("Approval file: NOT FOUND")
        print("All proposals will be blocked.")
    else:
        approvals = load(APPROVALS)

        if approvals.get("test_mode") is not False:
            raise ValueError("Test-mode approvals cannot authorize execution.")

    results = []

    for proposal in proposals:
        decision = next(
            (
                item for item in approvals.get("decisions", [])
                if item.get("proposal_id") == proposal["proposal_id"]
            ),
            None
        )

        reasons = []

        if not decision or decision.get("decision") != "APPROVED":
            reasons.append("No genuine APPROVED decision.")

        if not decision or decision.get("execution_authorized") is not True:
            reasons.append("Execution authorization is not explicitly enabled.")

        if proposal.get("is_executable") is not True:
            reasons.append("Proposal is not marked executable.")

        if proposal.get("approval_status") != "PENDING_APPROVAL":
            reasons.append("Proposal approval status is not pending.")

        if has_placeholder(proposal.get("proposed_change", {})):
            reasons.append("Proposed change contains unresolved placeholders.")

        results.append({
            "proposal_id": proposal["proposal_id"],
            "resource": proposal["resource"],
            "dry_run_status": "BLOCKED" if reasons else "READY_FOR_REVIEW",
            "reasons": reasons,
            "executed": False
        })

    report = {
        "report_name": "CloudSentinel Remediation Execution Dry Run",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "dry_run_only": True,
        "gcp_changes_made": False,
        "execution_performed": False,
        "results": results
    }

    OUTPUT.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("Proposals checked:", len(results))
    print("Blocked:", sum(r["dry_run_status"] == "BLOCKED" for r in results))
    print("Ready for review:", sum(r["dry_run_status"] == "READY_FOR_REVIEW" for r in results))
    print("Execution performed: False")
    print("GCP changes made: False")
    print("Saved:", OUTPUT)


if __name__ == "__main__":
    main()