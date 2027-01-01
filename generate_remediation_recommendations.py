import json
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

source_path = Path("reports/security_finding_explanations_report.json")
output_path = Path("reports/security_remediation_recommendations_report.json")

data = json.loads(source_path.read_text(encoding="utf-8"))

templates = {
    "FW-001": {
        "objective": "Remove unrestricted public SSH ingress.",
        "actions": [
            "Identify the administrators and approved source IP ranges that require SSH access.",
            "Replace 0.0.0.0/0 with the smallest approved source CIDR ranges.",
            "Consider Identity-Aware Proxy (IAP) TCP forwarding or a controlled bastion access path where appropriate.",
            "Confirm the firewall target tags or service accounts apply only to the intended workloads.",
            "Preserve an approved administrative access path before removing the existing rule."
        ],
        "verification": [
            "Inspect the effective firewall rules for the intended VM or workload.",
            "Confirm TCP port 22 is not allowed from unrestricted public IPv4 sources.",
            "Test SSH access from an approved administrative path and confirm unauthorized paths are blocked."
        ],
        "caution": "Do not remove the only working administrative access path. This finding does not prove that a VM is attached or SSH is reachable.",
        "basis": "DIRECT_CIS_SUPPORT"
    },
    "FW-002": {
        "objective": "Remove unrestricted public RDP ingress.",
        "actions": [
            "Identify the administrators and approved source IP ranges that require RDP access.",
            "Replace 0.0.0.0/0 with the smallest approved source CIDR ranges.",
            "Consider IAP TCP forwarding or a controlled bastion access path where appropriate.",
            "Confirm firewall targets apply only to the intended workloads.",
            "Preserve an approved administrative access path before changing the rule."
        ],
        "verification": [
            "Inspect effective firewall rules for the intended VM or workload.",
            "Confirm TCP port 3389 is not allowed from unrestricted public IPv4 sources.",
            "Test RDP through the approved administrative path and verify unauthorized paths are blocked."
        ],
        "caution": "Do not remove the only working administrative access path. This finding does not prove that a VM is attached or RDP is reachable.",
        "basis": "DIRECT_CIS_SUPPORT"
    },
    "FW-003": {
        "objective": "Reduce unnecessarily broad internal network communication.",
        "actions": [
            "Document which workloads need to communicate and which protocols and ports each application requires.",
            "Replace broad TCP and UDP port ranges with only the required ports.",
            "Narrow the 10.128.0.0/9 source range to the smallest required workload or subnet ranges where practical.",
            "Review the ICMP allowance shown in the Console rule and retain it only if required.",
            "Use specific firewall targets instead of applying the rule to all instances where practical."
        ],
        "verification": [
            "Inspect effective rules and confirm only required sources, targets, protocols and ports remain allowed.",
            "Test required application connectivity between workloads.",
            "Confirm unnecessary internal communication is blocked."
        ],
        "caution": "The Console inspection showed TCP, UDP and ICMP. The original finding specifically describes broad TCP and UDP access. Narrowing the rule without dependency testing could interrupt internal services.",
        "basis": "DIRECT_CIS_SUPPORT"
    },
    "FW-004": {
        "objective": "Avoid unrestricted ICMP ingress where it is not required.",
        "actions": [
            "Identify monitoring, diagnostics and network troubleshooting requirements for ICMP.",
            "If ICMP is required, restrict its source to approved monitoring or administrative ranges.",
            "If ICMP is not required, remove the broad ingress allowance through the approved change process.",
            "Review firewall targets to ensure the rule does not apply more broadly than necessary."
        ],
        "verification": [
            "Inspect effective firewall rules and confirm ICMP is not unrestricted from 0.0.0.0/0 unless explicitly justified.",
            "Test approved monitoring and diagnostic operations after the change."
        ],
        "caution": "Do not disable ICMP blindly if monitoring or network diagnostics depend on it.",
        "basis": "DIRECT_CIS_SUPPORT"
    },
    "LOG-002": {
        "objective": "Validate and minimize the privileged Service Account Token Creator assignment.",
        "actions": [
            "Review the audit event's actor, affected service account, assigned member, timestamp and change method.",
            "Confirm the assignment has an approved business justification and change record.",
            "Identify the exact target service account and determine the resource scope of the role binding.",
            "Review effective inherited and direct permissions to establish who can impersonate the target service account.",
            "If unnecessary, remove the assignment through the approved IAM change process; otherwise narrow it to the required identity and resource scope.",
            "Review relevant audit records for subsequent service account impersonation or token-generation activity."
        ],
        "verification": [
            "Inspect the resulting IAM policy at the relevant resource scope.",
            "Confirm only approved identities retain the required Token Creator permission.",
            "Review audit records for subsequent use and confirm the intended workload still functions."
        ],
        "caution": "The role assignment event does not prove that impersonation occurred or that the change was unauthorized. Confirm the target identity and scope before changing access.",
        "basis": "DIRECT_CIS_SUPPORT"
    },
    "LOG-001": {
        "objective": "Establish whether the recorded IAM policy modification was authorized and appropriate.",
        "actions": [
            "Review the event timestamp, actor, principal, affected resource and API method.",
            "Retrieve and compare the relevant IAM policy before and after the change, if historical policy data is available.",
            "Check the organization's change ticket, approval or deployment record.",
            "Review whether the modification introduced broad roles, privileged access or unnecessary service account permissions.",
            "If an unauthorized change is confirmed, follow the incident and change-management process to restore the approved policy.",
            "Record the review outcome and retain supporting audit evidence."
        ],
        "verification": [
            "Confirm the resulting IAM policy matches the approved access design.",
            "Confirm any unintended privileged bindings have been addressed.",
            "Record the actor, change, approval status and remediation outcome."
        ],
        "caution": "An IAM policy modification audit event alone does not establish malicious activity, unauthorized access or the exact before-and-after policy difference.",
        "basis": "AUDIT_CONTEXT_ONLY"
    },
    "FW-005": {
        "objective": "Improve visibility into traffic handled by selected firewall rules where operationally justified.",
        "actions": [
            "Determine whether traffic-level visibility is required for each affected firewall rule.",
            "Review expected log volume, retention requirements, operational value and potential logging costs.",
            "Enable firewall-rule logging selectively for rules where the visibility is justified.",
            "Ensure the appropriate team can access and review the resulting firewall logs.",
            "Define monitoring or alerting for relevant traffic patterns where useful."
        ],
        "verification": [
            "Inspect the selected firewall rules and confirm the intended logging setting is enabled.",
            "Generate or observe applicable test traffic and confirm expected firewall log entries appear.",
            "Confirm log access, retention and monitoring are working as intended."
        ],
        "caution": "The existing CIS excerpts provide limited contextual support, not direct proof of a CIS requirement to enable per-rule traffic logging. This is a general operational best practice, not a direct CIS compliance claim. Firewall traffic logging is distinct from Cloud Audit Logs."
        ,
        "basis": "GENERAL_OPERATIONAL_BEST_PRACTICE"
    }
}

results = []
errors = []

for index, item in enumerate(data.get("findings", []), start=1):
    finding = item.get("finding", {})
    rule_id = finding.get("rule_id")

    if rule_id not in templates:
        errors.append(f"Finding {index}: no template for {rule_id}")
        continue

    template = templates[rule_id]
    sources = item.get("sources", [])
    source_classes = sorted({
        source.get("relevance_assessment")
        for source in sources
        if source.get("relevance_assessment")
    })

    recommendation = {
        "objective": template["objective"],
        "priority": finding.get("severity", "UNKNOWN"),
        "actions": template["actions"],
        "verification_steps": template["verification"],
        "cautions_and_limitations": template["caution"],
        "evidence_basis": template["basis"],
        "source_relevance_assessments": source_classes,
        "source_citations": sources
    }

    results.append({
        "finding_number": index,
        "rule_id": rule_id,
        "title": finding.get("title"),
        "severity": finding.get("severity"),
        "resource": finding.get("resource"),
        "evidence": finding.get("evidence"),
        "original_recommendation": finding.get("recommendation"),
        "explanation": item.get("explanation"),
        "evidence_limitations": item.get("evidence_limitations"),
        "remediation_recommendation": recommendation,
        "explanation_generation_status": item.get("generation_status")
    })

severity_counts = Counter(x["severity"] for x in results)
rule_counts = Counter(x["rule_id"] for x in results)
basis_counts = Counter(
    x["remediation_recommendation"]["evidence_basis"] for x in results
)

report = {
    "report_name": "CloudSentinel AI Remediation Recommendations",
    "generation_method": "deterministic_rule_specific_templates",
    "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    "input_file": str(source_path),
    "output_file": str(output_path),
    "total_findings": len(results),
    "severity_counts": dict(severity_counts),
    "rule_counts": dict(rule_counts),
    "evidence_basis_counts": dict(basis_counts),
    "console_inspection": {
        "status": "COMPLETED_FOR_FIREWALL_RULES",
        "observed_rules": [
            "default-allow-icmp",
            "default-allow-internal",
            "default-allow-rdp",
            "default-allow-ssh"
        ],
        "common_settings": "Ingress, Allow, priority 65534, default network, targets all instances, logging off.",
        "inherited_firewall_policy_limitation": "Organization-level inherited firewall policies were not verified because the Console inspection lacked compute.organizations.listAssociations permission.",
        "changes_made": False
    },
    "gcp_changes_made": False,
    "findings": results,
    "validation": {
        "passed": False,
        "errors": errors
    }
}

if len(results) != data.get("total_findings"):
    errors.append("Generated finding count does not match the source report.")

for entry in results:
    rec = entry["remediation_recommendation"]
    if not rec["objective"] or not rec["actions"] or not rec["verification_steps"]:
        errors.append(f"Incomplete recommendation: {entry['rule_id']}")

if len(rule_counts) != 7:
    errors.append("Expected seven distinct finding rule IDs.")

report["validation"] = {
    "passed": len(errors) == 0,
    "errors": errors,
    "checks": [
        "Source findings preserved",
        "Rule-specific recommendations generated",
        "Verification steps included",
        "Cautions and limitations included",
        "Source citation metadata preserved",
        "No GCP resources modified"
    ]
}

output_path.parent.mkdir(parents=True, exist_ok=True)
output_path.write_text(
    json.dumps(report, indent=2, ensure_ascii=False),
    encoding="utf-8"
)

print("REMEDIATION RECOMMENDATION REPORT")
print("=" * 55)
print("Input findings:", data.get("total_findings"))
print("Generated recommendations:", len(results))
print("Distinct rules:", len(rule_counts))
print("Severity counts:", dict(severity_counts))
print("Evidence basis counts:", dict(basis_counts))
print("Validation:", "PASSED" if not errors else "FAILED")
print("Output:", output_path.resolve())

if errors:
    for error in errors:
        print("ERROR:", error)
    raise SystemExit(1)

print("\nRULE COVERAGE:")
for rule, count in sorted(rule_counts.items()):
    print(f"{rule}: {count}")

print("\nNo GCP resources were modified.")
