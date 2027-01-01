
import json
from pathlib import Path
from datetime import datetime, timezone

REPORT_DIR = Path("reports")
OUTPUT_FILE = REPORT_DIR / "service_account_security_findings.json"

FILES = {
    "inventory": "service_account_inventory_console.json",
    "roles": "service_account_role_assignments.json",
    "sensitive": "service_account_sensitive_permissions.json",
    "impersonation": "service_account_impersonation_inspection.json",
    "keys": "service_account_key_assessment.json",
    "usage": "default_service_account_usage.json",
    "default_iam": "default_service_account_iam_assessment.json",
    "policy": "iam_policy_collection_report.json",
}

from project_config import (
    READER_SERVICE_ACCOUNT,
    DEFAULT_COMPUTE_SERVICE_ACCOUNT,
    ADMIN_EMAIL,
)

DEFAULT_SA = DEFAULT_COMPUTE_SERVICE_ACCOUNT

READER_SA = READER_SERVICE_ACCOUNT


def load_report(filename):
    path = REPORT_DIR / filename

    if not path.exists():
        raise FileNotFoundError(
            f"Required evidence report missing: {path}"
        )

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def add_finding(
    findings,
    finding_id,
    title,
    severity,
    confidence,
    account,
    description,
    evidence,
    recommendation,
    status="REVIEW_REQUIRED",
):
    findings.append({
        "finding_id": finding_id,
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "service_account": account,
        "status": status,
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation,
    })


def main():
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    data = {
        key: load_report(filename)
        for key, filename in FILES.items()
    }

    inventory = data["inventory"]
    role_report = data["roles"]
    sensitive = data["sensitive"]
    impersonation = data["impersonation"]
    keys = data["keys"]
    usage = data["usage"]
    default_iam = data["default_iam"]
    policy = data["policy"]

    findings = []

    # -------------------------------------------------
    # 1. Inventory observations
    # -------------------------------------------------

    accounts = inventory.get("service_accounts", [])

    add_finding(
        findings,
        "SA-001",
        "Two enabled service accounts identified",
        "INFORMATIONAL",
        "HIGH",
        "PROJECT",
        "The Console inventory confirms two enabled service "
        "accounts in the project.",
        {
            "inventory_status": inventory.get("inventory_status"),
            "account_count": len(accounts),
            "accounts": [
                {
                    "email": account.get("email"),
                    "status": account.get("status"),
                }
                for account in accounts
            ],
        },
        "Maintain an inventory of service accounts and "
        "periodically review ownership, purpose, and usage.",
        "OBSERVATION",
    )

    # -------------------------------------------------
    # 2. Reader service account role assessment
    # -------------------------------------------------

    reader_roles = (
        role_report.get("service_accounts", {})
        .get(READER_SA, {})
        .get("roles", [])
    )

    reader_role_names = [
        item.get("role") for item in reader_roles
    ]

    add_finding(
        findings,
        "SA-002",
        "Reader service account has five direct project roles",
        "MEDIUM",
        "HIGH",
        READER_SA,
        "The reader service account has five direct project "
        "role assignments. Their combined permissions should "
        "be reviewed against the functions actually used by "
        "CloudSentinel AI.",
        {
            "role_count": len(reader_roles),
            "roles": reader_role_names,
            "assignment_scope": "PROJECT",
        },
        "Map each role to the Python modules and API operations "
        "that require it. Remove or narrow permissions only "
        "after validating project functionality and obtaining "
        "authorization.",
    )

    # -------------------------------------------------
    # 3. Sensitive permission candidates
    # -------------------------------------------------

    sensitive_roles = sensitive.get("roles", {})
    candidate_details = []

    for role_name, role_data in sensitive_roles.items():
        for candidate in role_data.get(
            "sensitive_candidates", []
        ):
            candidate_details.append({
                "role": role_name,
                "permission": candidate.get("permission"),
                "categories": candidate.get("categories", []),
            })

    add_finding(
        findings,
        "SA-003",
        "Sensitive permission candidates found in reader roles",
        "MEDIUM",
        "MEDIUM",
        READER_SA,
        "Pattern-based analysis identified sensitive permission "
        "candidates. These are review candidates and are not "
        "proof of excessive access or exploitation.",
        {
            "roles_inspected": sensitive.get("roles_inspected"),
            "total_permissions": sensitive.get("total_permissions"),
            "candidate_count": len(candidate_details),
            "candidates": candidate_details,
        },
        "Review each candidate against CloudSentinel AI's "
        "actual requirements. Pay particular attention to "
        "Cloud Asset export permissions and private logging "
        "permissions.",
    )

    # -------------------------------------------------
    # 4. Impersonation relationship
    # -------------------------------------------------

    add_finding(
        findings,
        "SA-004",
        "Reader service account has a direct Token Creator assignment",
        "MEDIUM",
        "HIGH",
        READER_SA,
        "Console inspection showed the user's account with "
        "Service Account Token Creator access on the reader "
        "service account. This supports the existing "
        "service-account impersonation workflow but should "
        "be reviewed for least privilege.",
        {
            "evidence_source": "Google Cloud Console - Principals with access",
            "principal": ADMIN_EMAIL,
            "role": "Service Account Token Creator",
            "inheritance": "DIRECT",
            "python_policy_retrieval": "FAILED_HTTP_403",
        },
        "Keep impersonation restricted to authorized principals. "
        "Review whether the assignment is necessary for the "
        "Python ADC workflow and protect the principal's "
        "credentials.",
    )

    # -------------------------------------------------
    # 5. Service account IAM policy access limitation
    # -------------------------------------------------

    failed_policy_checks = [
        item for item in impersonation.get("results", [])
        if item.get("status") != "SUCCESS"
    ]

    add_finding(
        findings,
        "SA-005",
        "Service account IAM policies could not be retrieved",
        "MEDIUM",
        "HIGH",
        "BOTH_SERVICE_ACCOUNTS",
        "The Python IAM API could not retrieve the service "
        "account policies because iam.serviceAccounts.getIamPolicy "
        "was denied. Empty bindings in failed responses cannot "
        "be interpreted as absence of access.",
        {
            "failed_policy_checks": len(failed_policy_checks),
            "results": [
                {
                    "service_account": item.get("service_account"),
                    "status": item.get("status"),
                    "http_status": (
                        item.get("error", {}).get("http_status")
                    ),
                }
                for item in failed_policy_checks
            ],
        },
        "Retain the Console observations and obtain an authorized "
        "policy review if complete impersonation analysis is "
        "required. Do not treat failed API responses as empty policies.",
    )

    # -------------------------------------------------
    # 6. User-managed keys
    # -------------------------------------------------

    key_accounts = keys.get("service_accounts", [])

    no_keys_accounts = [
        item.get("email")
        for item in key_accounts
        if item.get("user_managed_keys") == "NONE_LISTED"
    ]

    add_finding(
        findings,
        "SA-006",
        "No user-managed service account keys listed",
        "INFORMATIONAL",
        "HIGH",
        "BOTH_SERVICE_ACCOUNTS",
        "The Console Keys tab showed no user-managed keys "
        "for either service account. This does not rule out "
        "Google-managed credentials or workload identity.",
        {
            "accounts_with_no_keys_listed": no_keys_accounts,
            "evidence_method": keys.get("evidence_method"),
        },
        "Continue avoiding unnecessary user-managed keys. "
        "Use managed identity and short-lived credentials "
        "where supported.",
        "OBSERVATION",
    )

    # -------------------------------------------------
    # 7. Default service account VM usage
    # -------------------------------------------------

    add_finding(
        findings,
        "SA-007",
        "Default service account has no VM attachment identified",
        "INFORMATIONAL",
        "HIGH",
        DEFAULT_SA,
        "Compute Engine aggregated instance listing succeeded "
        "and returned zero VM instances. No VM attachment to "
        "the default service account was identified.",
        {
            "api_status": usage.get("api_status"),
            "total_vm_instances": usage.get("total_vm_instances"),
            "matching_vm_count": usage.get("matching_vm_count"),
            "console_observation": usage.get("console_observation"),
        },
        "Reassess usage before deploying workloads. If a workload "
        "uses this identity in the future, grant only the "
        "permissions it needs.",
        "OBSERVATION",
    )

    # -------------------------------------------------
    # 8. Default service account project IAM
    # -------------------------------------------------

    add_finding(
        findings,
        "SA-008",
        "No direct project-level binding found for default service account",
        "INFORMATIONAL",
        "HIGH",
        DEFAULT_SA,
        "The successful project IAM policy inspection found "
        "no direct project-level role binding for the default "
        "Compute Engine service account.",
        {
            "project_policy_status": default_iam.get(
                "project_policy_status"
            ),
            "total_project_bindings": default_iam.get(
                "total_project_bindings"
            ),
            "direct_binding_status": default_iam.get(
                "direct_project_binding_status"
            ),
            "direct_bindings": default_iam.get(
                "direct_project_bindings"
            ),
        },
        "Continue reviewing effective access at organization, "
        "folder, resource, and service-account levels. Do not "
        "assume that the absence of a project binding means "
        "the account has no effective permissions.",
        "OBSERVATION",
    )

    # -------------------------------------------------
    # 9. Default service account access limitation
    # -------------------------------------------------

    add_finding(
        findings,
        "SA-009",
        "Default service account effective access is not fully verified",
        "MEDIUM",
        "HIGH",
        DEFAULT_SA,
        "Resource-level service account IAM policy retrieval "
        "failed with HTTP 403, and inherited organization or "
        "folder access was not verified. Its complete effective "
        "permissions therefore remain unknown.",
        {
            "resource_level_policy": default_iam.get(
                "resource_level_iam_policy"
            ),
            "inherited_access": default_iam.get(
                "inherited_organization_or_folder_access"
            ),
        },
        "Record this as an assessment limitation. Arrange an "
        "authorized review of inherited and resource-level "
        "permissions before making a final effective-access "
        "determination.",
    )

    # -------------------------------------------------
    # 10. API inventory limitation
    # -------------------------------------------------

    api_inventory = inventory.get("python_api_collection", {})

    add_finding(
        findings,
        "SA-010",
        "Service account inventory API request was denied",
        "LOW",
        "HIGH",
        "PROJECT",
        "The Python service account inventory request failed "
        "with HTTP 403 because iam.serviceAccounts.list was "
        "not available to the assessment identity. The two "
        "accounts were instead confirmed through the Console.",
        {
            "api_status": api_inventory.get("status"),
            "http_status": api_inventory.get("http_status"),
            "missing_permission": api_inventory.get(
                "missing_permission"
            ),
            "console_inventory_status": inventory.get(
                "inventory_status"
            ),
        },
        "Preserve the Console inventory evidence. Do not "
        "interpret the failed API request as an empty inventory.",
        "OBSERVATION",
    )

    # -------------------------------------------------
    # Final consolidated report
    # -------------------------------------------------

    severity_counts = {}

    for finding in findings:
        severity = finding["severity"]
        severity_counts[severity] = (
            severity_counts.get(severity, 0) + 1
        )

    result = {
        "report_name": "CloudSentinel AI Service Account Security Findings",
        "project_id": inventory.get("project_id"),
        "generated_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "assessment_scope": [
            "Service account inventory",
            "Project-level role assignments",
            "Sensitive permission candidates",
            "Service account impersonation",
            "User-managed keys",
            "Default service account VM usage",
            "Default service account project IAM",
        ],
        "accounts_assessed": [
            account.get("email") for account in accounts
        ],
        "total_findings": len(findings),
        "severity_summary": severity_counts,
        "findings": findings,
        "assessment_limitations": [
            "Service account IAM policy retrieval failed with HTTP 403.",
            "Inherited organization and folder permissions were not verified.",
            "Sensitive permission candidates are not automatically excessive.",
            "No user-managed keys listed does not rule out other authentication methods.",
        ],
        "source_reports": list(FILES.values()),
        "iam_changes_performed": False,
    }

    OUTPUT_FILE.write_text(
        json.dumps(result, indent=2),
        encoding="utf-8",
    )

    print("\n========== SERVICE ACCOUNT SECURITY FINDINGS ==========")
    print(f"Project: {result['project_id']}")
    print(f"Accounts assessed: {len(accounts)}")
    print(f"Total findings: {len(findings)}")

    for severity, count in severity_counts.items():
        print(f"{severity}: {count}")

    print("\nFindings:")
    for finding in findings:
        print(
            f"{finding['finding_id']} | "
            f"{finding['severity']} | "
            f"{finding['title']}"
        )

    print(f"\nReport generated: {OUTPUT_FILE.resolve()}")
    print("No IAM changes performed.")


if __name__ == "__main__":
    main()
