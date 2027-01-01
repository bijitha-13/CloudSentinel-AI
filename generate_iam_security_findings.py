
import json
from pathlib import Path
from datetime import datetime, timezone

from project_config import PROJECT_ID
REPORT_DIR = Path("reports")
OUTPUT_FILE = REPORT_DIR / "iam_security_findings_report.json"

INPUT_FILES = [
    "admin_privilege_assessment.json",
    "service_account_security_findings.json",
    "iam_excessive_permissions_refined.json",
    "least_privilege_recommendations_report.json",
    "iam_policy_collection_report.json",
    "service_account_role_assignments.json",
    "service_account_impersonation_inspection.json",
    "default_service_account_iam_assessment.json",
    "service_account_key_assessment.json",
]

CONSOLE_FILE = REPORT_DIR / "iam_console_findings_observations.txt"


def load_json_file(filename):
    path = REPORT_DIR / filename
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def create_finding(
    finding_id,
    title,
    severity,
    category,
    evidence,
    risk,
    recommendation,
    status="REVIEW_REQUIRED",
):
    return {
        "finding_id": finding_id,
        "title": title,
        "severity": severity,
        "category": category,
        "status": status,
        "evidence": evidence,
        "risk": risk,
        "recommendation": recommendation,
    }


def main():
    REPORT_DIR.mkdir(exist_ok=True)

    # Load all source reports.
    source_reports = {}
    missing_files = []

    for filename in INPUT_FILES:
        path = REPORT_DIR / filename

        if not path.exists():
            missing_files.append(filename)
            continue

        source_reports[filename] = load_json_file(filename)

    if missing_files:
        print("ERROR: Missing input reports:")
        for filename in missing_files:
            print(f"- {filename}")
        return

    if not CONSOLE_FILE.exists():
        print("ERROR: Console observations file not found.")
        return

    console_observations = CONSOLE_FILE.read_text(
        encoding="utf-8"
    )

    findings = []

    findings.append(create_finding(
        "IAM-001",
        "Broad administrative roles assigned to human user",
        "CRITICAL",
        "ADMINISTRATIVE_PRIVILEGE",
        [
            "Owner (Legacy) is directly assigned at project level.",
            "Organization Administrator is inherited.",
            "Project Mover is inherited.",
            "Service Usage Admin is inherited.",
        ],
        "The combination of broad project and organization "
        "administrative privileges creates a high-impact "
        "privilege concentration.",
        "Review each administrative role and retain only "
        "the permissions required for the user's responsibilities."
    ))

    findings.append(create_finding(
        "IAM-002",
        "Service Account Token Creator assignment",
        "HIGH",
        "SERVICE_ACCOUNT_IMPERSONATION",
        [
            "Direct Service Account Token Creator assignment "
            "was observed for the human user on the reader "
            "service account.",
            "Python ADC uses service account impersonation.",
        ],
        "A principal with token creation access can obtain "
        "short-lived credentials for the service account.",
        "Restrict impersonation to the required principal "
        "and service account. Review the scope of the grant."
    ))

    findings.append(create_finding(
        "IAM-003",
        "Cloud Asset Viewer permission scope",
        "HIGH",
        "BROAD_PREDEFINED_ROLE",
        [
            "Reader service account has Cloud Asset Viewer.",
            "Earlier permission analysis identified sensitive "
            "asset and IAM metadata export permission candidates."
        ],
        "Broad asset inventory visibility may expose "
        "sensitive resource and IAM metadata.",
        "Review whether the application needs the full "
        "predefined role or a narrower custom role."
    ))

    findings.append(create_finding(
        "IAM-004",
        "Compute Network Viewer permission scope",
        "MEDIUM",
        "BROAD_PREDEFINED_ROLE",
        [
            "Reader service account has Compute Network Viewer.",
            "Earlier analysis identified this role for "
            "narrower-role investigation."
        ],
        "The role provides broad network and compute "
        "resource visibility beyond individual resources.",
        "Compare the role permissions with the application's "
        "actual API usage and investigate narrower access."
    ))

    findings.append(create_finding(
        "IAM-005",
        "Private Logs Viewer grants sensitive log access",
        "HIGH",
        "SENSITIVE_LOG_ACCESS",
        [
            "Reader service account has Private Logs Viewer.",
            "Earlier permission analysis identified "
            "private log access permissions."
        ],
        "Private log visibility may expose sensitive "
        "operational or application information.",
        "Confirm that private log access is required and "
        "limit its scope where possible."
    ))

    findings.append(create_finding(
        "IAM-006",
        "Service account IAM policy visibility incomplete",
        "MEDIUM",
        "ASSESSMENT_VISIBILITY",
        [
            "Python service account IAM policy retrieval "
            "returned HTTP 403.",
            "Effective service account access could not "
            "be fully verified."
        ],
        "Incomplete policy visibility prevents a complete "
        "assessment of who can manage or impersonate "
        "the service accounts.",
        "Have an authorized administrator review the "
        "service account IAM policies. Do not grant "
        "additional permissions solely to clear this finding."
    ))

    findings.append(create_finding(
        "IAM-007",
        "Default service account effective access not fully verified",
        "MEDIUM",
        "SERVICE_ACCOUNT_ACCESS",
        [
            "No direct project-level role binding was identified.",
            "No VM instances were found in the earlier inventory.",
            "Inherited and resource-level access were not fully verified."
        ],
        "Unverified inherited or resource-level permissions "
        "may leave effective access incompletely assessed.",
        "Review inherited organization, folder, project, "
        "and resource-level access."
    ))

    findings.append(create_finding(
        "IAM-008",
        "No user-managed service account keys listed",
        "INFORMATIONAL",
        "SERVICE_ACCOUNT_AUTHENTICATION",
        [
            "Previously inspected Console key views showed "
            "no user-managed keys listed for the two accounts."
        ],
        "This reduces evidence of user-managed key exposure "
        "in the inspected views, but does not establish that "
        "all authentication methods are absent."
        ,
        "Continue using short-lived credentials where "
        "appropriate and monitor key creation activity.",
        status="OBSERVATION"
    ))

    findings.append(create_finding(
        "IAM-009",
        "No confirmed excessive permissions identified",
        "INFORMATIONAL",
        "LEAST_PRIVILEGE",
        [
            "Earlier refined permission analysis identified "
            "zero confirmed excessive permissions.",
            "Five assigned roles and 988 unique permissions "
            "were reviewed in the earlier analysis."
        ],
        "No permissions were confirmed excessive by the "
        "existing analysis. This does not prove that every "
        "permission is necessary.",
        "Continue validating role permissions against "
        "actual application requirements.",
        status="OBSERVATION"
    ))

    findings.append(create_finding(
        "IAM-010",
        "No matching IAM policy change events returned",
        "INFORMATIONAL",
        "AUDIT_LOG_REVIEW",
        [
            "SetIamPolicy query returned zero results "
            "for the last seven days.",
            "GenerateAccessToken query returned zero results "
            "for the last seven days."
        ],
        "The selected audit log queries returned no matching "
        "events. This does not prove that no activity occurred "
        "or that all relevant audit logs were available.",
        "Continue periodic audit log reviews and verify "
        "Data Access audit logging configuration.",
        status="OBSERVATION"
    ))

    severity_order = [
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "INFORMATIONAL",
    ]

    severity_counts = {
        severity: sum(
            1 for finding in findings
            if finding["severity"] == severity
        )
        for severity in severity_order
    }

    report = {
        "project_id": PROJECT_ID,
        "assessment": "IAM Security Findings",
        "task": "6.7",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "overall_risk": "HIGH",
        "source_reports_loaded": list(source_reports.keys()),
        "source_report_count": len(source_reports),
        "console_observations_file": str(CONSOLE_FILE),
        "console_observations_included": True,
        "console_observations_text": console_observations,
        "finding_count": len(findings),
        "severity_counts": severity_counts,
        "findings": findings,
        "assessment_limitations": [
            "Service account IAM policy retrieval returned HTTP 403.",
            "Effective inherited and resource-level access "
            "was not fully verified.",
            "Zero audit log query results do not prove "
            "that no activity occurred.",
            "Zero confirmed excessive permissions does not "
            "prove every assigned permission is necessary.",
            "No IAM changes were performed by this report."
        ],
        "changes_performed": False,
        "iam_bindings_changed": False,
        "service_account_keys_changed": False,
        "custom_roles_created": False,
        "recommendations_only": True,
    }

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n========== IAM SECURITY FINDINGS ==========")
    print(f"Project: {PROJECT_ID}")
    print(f"Source reports loaded: {len(source_reports)}")
    print(f"Console evidence included: Yes")
    print(f"Total findings: {len(findings)}")

    print("\nSeverity summary:")
    for severity in severity_order:
        print(f"{severity}: {severity_counts[severity]}")

    print(f"\nOverall risk: {report['overall_risk']}")
    print(f"Report: {OUTPUT_FILE}")
    print("IAM bindings changed: False")
    print("Service account keys changed: False")
    print("Custom roles created: False")


if __name__ == "__main__":
    main()
