
import json
from pathlib import Path
from datetime import datetime, timezone

INPUT = Path("reports/security_remediation_recommendations_report.json")
OUTPUT = Path("remediation/configuration_change_proposals.json")

RULE_PLANS = {
    "FW-001": {
        "change_type": "FIREWALL_SOURCE_RESTRICTION",
        "proposed_change": {
            "rule": "default-allow-ssh",
            "source_ranges": ["<APPROVED_ADMIN_CIDR>"],
            "allowed_protocol": "tcp",
            "allowed_port": 22
        },
        "prerequisites": [
            "Identify approved administrator source CIDRs.",
            "Check legitimate SSH access requirements.",
            "Review inherited firewall policies and target resources."
        ],
        "verification": "Confirm SSH ingress is limited to approved sources.",
        "rollback": "Restore the recorded original source ranges if access is disrupted."
    },
    "FW-002": {
        "change_type": "FIREWALL_SOURCE_RESTRICTION",
        "proposed_change": {
            "rule": "default-allow-rdp",
            "source_ranges": ["<APPROVED_ADMIN_CIDR>"],
            "allowed_protocol": "tcp",
            "allowed_port": 3389
        },
        "prerequisites": [
            "Identify approved administrator source CIDRs.",
            "Confirm whether RDP is operationally required.",
            "Review inherited firewall policies and target resources."
        ],
        "verification": "Confirm RDP ingress is limited to approved sources.",
        "rollback": "Restore the recorded original source ranges if access is disrupted."
    },
    "FW-003": {
        "change_type": "FIREWALL_RULE_NARROWING",
        "proposed_change": {
            "rule": "default-allow-internal",
            "source_ranges": ["<APPROVED_INTERNAL_CIDRS>"],
            "protocols_and_ports": "<ONLY_REQUIRED_PROTOCOLS_AND_PORTS>"
        },
        "prerequisites": [
            "Identify application communication dependencies.",
            "Determine required internal CIDRs, protocols and ports.",
            "Preserve required monitoring and service connectivity."
        ],
        "verification": "Confirm only approved internal traffic is permitted.",
        "rollback": "Restore the recorded original rule if required services fail."
    },
    "FW-004": {
        "change_type": "ICMP_SOURCE_RESTRICTION",
        "proposed_change": {
            "rule": "default-allow-icmp",
            "source_ranges": ["<APPROVED_DIAGNOSTIC_CIDRS>"],
            "protocol": "icmp"
        },
        "prerequisites": [
            "Determine whether ICMP is required.",
            "Identify approved diagnostic and monitoring sources."
        ],
        "verification": "Confirm ICMP access is limited to approved sources.",
        "rollback": "Restore the original rule if required diagnostics stop working."
    },
    "FW-005": {
        "change_type": "FIREWALL_LOGGING_REVIEW",
        "proposed_change": {
            "enable_logging": True,
            "scope": "INDIVIDUAL_FIREWALL_RULE"
        },
        "prerequisites": [
            "Review logging cost and expected log volume.",
            "Determine monitoring and retention requirements.",
            "Obtain approval before enabling logging."
        ],
        "verification": "Confirm firewall rule logging is enabled and logs are available.",
        "rollback": "Restore the original logging setting if necessary."
    },
    "LOG-001": {
        "change_type": "MANUAL_AUDIT_INVESTIGATION",
        "proposed_change": {
            "configuration_change": False,
            "action": "Review IAM policy change events and compare before-and-after policies."
        },
        "prerequisites": [
            "Identify the actor and affected principal.",
            "Compare before-and-after IAM policies.",
            "Check authorization and change approvals."
        ],
        "verification": "Document whether the change was authorized and justified.",
        "rollback": "No automatic rollback. Consider a separately reviewed correction only if unauthorized access is established."
    },
    "LOG-002": {
        "change_type": "IAM_PERMISSION_REVIEW",
        "proposed_change": {
            "role": "roles/iam.serviceAccountTokenCreator",
            "action": "REMOVE_OR_RESTRICT_ONLY_IF_UNNECESSARY",
            "member": "<REVIEWED_MEMBER>",
            "scope": "<REVIEWED_RESOURCE_SCOPE>"
        },
        "prerequisites": [
            "Identify the exact member and service account.",
            "Review effective permissions and resource scope.",
            "Confirm business requirements and dependent workloads.",
            "Obtain approval before changing IAM policy."
        ],
        "verification": "Confirm unnecessary access is removed without breaking legitimate workloads.",
        "rollback": "Restore the exact previous binding if an approved change causes disruption."
    }
}


def main():
    if not INPUT.exists():
        raise FileNotFoundError(f"Input report not found: {INPUT}")

    report = json.loads(INPUT.read_text(encoding="utf-8-sig"))
    proposals = []

    for finding in report["findings"]:
        rule_id = finding["rule_id"]
        plan = RULE_PLANS.get(rule_id)

        if plan is None:
            raise ValueError(f"No proposal plan for rule: {rule_id}")

        proposals.append({
            "proposal_id": f"REMED-{finding['finding_number']}",
            "finding_number": finding["finding_number"],
            "rule_id": rule_id,
            "title": finding["title"],
            "severity": finding["severity"],
            "resource": finding["resource"],
            "original_evidence": finding["evidence"],
            "original_recommendation": finding["remediation_recommendation"],
            "evidence_limitations": finding["evidence_limitations"],
            "change_type": plan["change_type"],
            "proposed_change": plan["proposed_change"],
            "prerequisites": plan["prerequisites"],
            "verification_plan": plan["verification"],
            "rollback_plan": plan["rollback"],
            "approval_status": "PENDING_APPROVAL",
            "execution_status": "NOT_EXECUTED",
            "requires_human_approval": True,
            "requires_manual_values": True,
            "is_executable": False
        })

    result = {
        "report_name": "CloudSentinel Configuration Change Proposals",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_file": str(INPUT),
        "total_proposals": len(proposals),
        "automatic_execution": False,
        "gcp_changes_made": False,
        "proposals": proposals
    }

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(
        json.dumps(result, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )

    print("Configuration proposal generation complete")
    print("Total proposals:", len(proposals))
    print("Rule types:", len(set(p["rule_id"] for p in proposals)))
    print("Human approval required:", all(
        p["requires_human_approval"] for p in proposals
    ))
    print("Executable proposals:", sum(
        p["is_executable"] for p in proposals
    ))
    print("GCP changes made:", result["gcp_changes_made"])
    print("Output:", OUTPUT)


if __name__ == "__main__":
    main()
