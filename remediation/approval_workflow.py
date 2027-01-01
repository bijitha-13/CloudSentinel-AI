
import argparse
import json
from pathlib import Path
from datetime import datetime, timezone

BASE = Path("remediation")
PROPOSALS_FILE = BASE / "configuration_change_proposals.json"
APPROVAL_FILE = BASE / "approval_decisions.json"
TEST_FILE = BASE / "approval_workflow_test.json"


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--test",
        action="store_true",
        help="Run an isolated test without creating a real approval"
    )
    args = parser.parse_args()

    if not PROPOSALS_FILE.exists():
        raise FileNotFoundError(PROPOSALS_FILE)

    report = load_json(PROPOSALS_FILE)
    proposals = report["proposals"]

    output_file = TEST_FILE if args.test else APPROVAL_FILE

    if output_file.exists():
        decision_data = load_json(output_file)
    else:
        decision_data = {
            "report_name": "CloudSentinel Approval Decisions",
            "test_mode": args.test,
            "decisions": []
        }

    if decision_data.get("test_mode") != args.test:
        raise ValueError("Approval file mode mismatch.")

    recorded_ids = {
        item["proposal_id"] for item in decision_data["decisions"]
    }

    print("\nCloudSentinel Approval Workflow")
    print("Mode:", "TEST ONLY" if args.test else "APPROVAL")
    print("Pending proposals:", len(proposals) - len(recorded_ids))

    proposal_id = input("\nEnter proposal ID: ").strip()

    proposal = next(
        (p for p in proposals if p["proposal_id"] == proposal_id),
        None
    )

    if proposal is None:
        raise ValueError("Proposal ID not found.")

    if proposal_id in recorded_ids:
        raise ValueError("A decision already exists for this proposal.")

    if proposal["approval_status"] != "PENDING_APPROVAL":
        raise ValueError("Proposal is not pending approval.")

    print("\nFinding:", proposal["title"])
    print("Rule:", proposal["rule_id"])
    print("Severity:", proposal["severity"])
    print("Resource:", proposal["resource"])
    print("Proposed change:")
    print(json.dumps(proposal["proposed_change"], indent=2))

    approver = input("\nApprover identity: ").strip()
    if not approver:
        raise ValueError("Approver identity is required.")

    reason = input("Decision reason: ").strip()
    if not reason:
        raise ValueError("Decision reason is required.")

    decision = input("Decision (approve/reject): ").strip().lower()

    if decision not in ("approve", "reject"):
        raise ValueError("Enter approve or reject.")

    if args.test:
        status = "TEST_APPROVED" if decision == "approve" else "TEST_REJECTED"
    else:
        status = "APPROVED" if decision == "approve" else "REJECTED"

    record = {
        "proposal_id": proposal_id,
        "finding_number": proposal["finding_number"],
        "rule_id": proposal["rule_id"],
        "approver": approver,
        "decision": status,
        "reason": reason,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "execution_authorized": False
    }

    decision_data["decisions"].append(record)
    decision_data["updated_at_utc"] = datetime.now(timezone.utc).isoformat()

    output_file.write_text(
        json.dumps(decision_data, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )

    print("\nDecision recorded:", status)
    print("Execution authorized: False")
    print("GCP changes made: False")
    print("Saved:", output_file)


if __name__ == "__main__":
    main()
