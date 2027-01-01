from project_config import PROJECT_ID
import json
from pathlib import Path
from datetime import datetime, timezone

base = Path("remediation")

def load(name):
    return json.loads((base / name).read_text(encoding="utf-8-sig"))

before = load("firewall_before_remediation.json")
after = load("firewall_after_remediation.json")
approval = load("approval_workflow_test.json")
dry = load("execution_dry_run_report.json")
proposals = load("configuration_change_proposals.json")

decision = next(
    d for d in approval["decisions"]
    if d["proposal_id"] == "REMED-1"
)

proposal = next(
    p for p in proposals["proposals"]
    if p["proposal_id"] == "REMED-1"
)

checks = {
    "test_approval_recorded": decision["decision"] == "TEST_APPROVED",
    "test_approval_not_execution_authorized": decision["execution_authorized"] is False,
    "dry_run_only": dry["dry_run_only"] is True,
    "dry_run_made_no_changes": dry["gcp_changes_made"] is False,
    "source_range_updated": after["sourceRanges"] == ["192.0.2.0/24"],
    "protocol_and_port_preserved": after["allowed"] == before["allowed"],
    "network_preserved": after["network"] == before["network"],
    "target_tags_preserved": after.get("targetTags") == before.get("targetTags"),
}

if not all(checks.values()):
    print("VALIDATION FAILED")
    for name, passed in checks.items():
        print(f"{name}: {'PASS' if passed else 'FAIL'}")
    raise SystemExit(1)

recorded_at = datetime.now(timezone.utc).isoformat()

history = {
    "report_name": "CloudSentinel Remediation History",
    "recorded_at_utc": recorded_at,
    "project_id": PROJECT_ID,
    "environment": "ISOLATED_TEST_ENVIRONMENT",
    "proposal_reference": proposal["proposal_id"],
    "finding_reference": proposal["rule_id"],
    "original_proposal_resource": proposal["resource"],
    "actual_remediated_resource": after["name"],
    "resource_mapping_note": (
        "The proposal referenced default-allow-rdp. "
        "The actual approved demonstration was performed on "
        "cloudsentinel-test-allow-rdp in the isolated test VPC."
    ),
    "approval": {
        "workflow_test_decision": decision["decision"],
        "workflow_test_approver": decision["approver"],
        "workflow_test_reason": decision["reason"],
        "workflow_execution_authorized": False,
        "actual_change_authorization": (
            "Separate explicit user confirmation in this conversation "
            "for this exact test firewall rule and source-range change."
        ),
        "approval_source": "Conversation confirmation",
    },
    "execution": {
        "status": "EXECUTED",
        "method": "User-operated gcloud CLI",
        "command": (
            "gcloud compute firewall-rules update "
            "cloudsentinel-test-allow-rdp "
            f"--project={PROJECT_ID} "
            "--source-ranges=192.0.2.0/24"
        ),
        "execution_performed": True,
        "gcp_changes_made": True,
    },
    "configuration_change": {
        "before_source_ranges": before["sourceRanges"],
        "after_source_ranges": after["sourceRanges"],
        "before_allowed": before["allowed"],
        "after_allowed": after["allowed"],
        "network": after["network"],
        "target_tags": after.get("targetTags"),
        "priority": after["priority"],
        "documentation_cidr_only": True,
    },
    "verification": {
        "status": "CONFIGURATION_VERIFIED",
        "method": "gcloud describe and before/after JSON comparison",
        "checks": checks,
        "reachability_test": "NOT_TESTED_NO_VM_ATTACHED",
        "effective_firewall_evaluation": "NOT_PERFORMED",
    },
    "rollback": {
        "status": "NOT_PERFORMED",
        "rollback_evidence": "firewall_before_remediation.json",
        "rollback_method": (
            "Restore the original source ranges if rollback is approved."
        ),
    },
    "limitations": [
        "192.0.2.0/24 is a reserved documentation-only CIDR.",
        "The test approval JSON did not authorize execution.",
        "The actual change had separate explicit user authorization.",
        "The original proposal resource differs from the actual test resource.",
        "No VM or RDP reachability test was performed.",
        "The JSON history file is not tamper-proof or cryptographically signed.",
    ],
    "evidence_files": [
        "approval_workflow_test.json",
        "configuration_change_proposals.json",
        "execution_dry_run_report.json",
        "firewall_before_remediation.json",
        "firewall_after_remediation.json",
    ],
}

output = base / "remediation_history.json"
output.write_text(json.dumps(history, indent=2), encoding="utf-8")

print("History saved:", output)
print("Validation checks:", len(checks))
print("All checks passed:", all(checks.values()))
print("Execution status:", history["execution"]["status"])
print("Verification status:", history["verification"]["status"])
print("Rollback status:", history["rollback"]["status"])
print("GCP changes recorded:", history["execution"]["gcp_changes_made"])
print("VALIDATION: PASS")
