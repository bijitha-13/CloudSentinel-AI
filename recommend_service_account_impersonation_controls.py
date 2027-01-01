from project_config import PROJECT_ID

import json
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"
OUTPUT_FILE = REPORT_DIR / "service_account_impersonation_recommendations.json"

recommendations = [
    {
        "control": "Restrict Service Account Token Creator",
        "priority": "HIGH",
        "current_evidence": (
            "Console inspection showed a direct Service Account Token Creator "
            "grant to the project user on the CloudSentinel reader service account."
        ),
        "recommendation": (
            "Keep Token Creator access limited to explicitly authorized principals "
            "and only the specific service accounts they need to impersonate."
        ),
        "validation": (
            "Review the service account Principals with access page and verify "
            "that no unnecessary users, groups or service accounts have this role."
        )
    },
    {
        "control": "Avoid broad project-level impersonation grants",
        "priority": "HIGH",
        "current_evidence": (
            "The reader service account is used by the CloudSentinel Python ADC workflow."
        ),
        "recommendation": (
            "Prefer granting impersonation on the individual reader service account "
            "rather than granting Token Creator broadly at project or organization scope."
        ),
        "validation": (
            "Review project and organization IAM bindings and the service account "
            "IAM policy when the required read permission is available."
        )
    },
    {
        "control": "Separate service account use from impersonation",
        "priority": "HIGH",
        "current_evidence": (
            "The reader service account has five project roles. The human user "
            "also has broad administrative access."
        ),
        "recommendation": (
            "Keep the reader identity limited to assessment operations. "
            "Do not give application users Owner or service account administration "
            "permissions merely to support impersonation."
        ),
        "validation": (
            "Review who can use the service account and who can change its IAM policy."
        )
    },
    {
        "control": "Use short-lived impersonated credentials",
        "priority": "HIGH",
        "current_evidence": (
            "The Python application uses service account impersonation for ADC."
        ),
        "recommendation": (
            "Continue using short-lived impersonated credentials instead of "
            "creating long-lived service account keys."
        ),
        "validation": (
            "Verify the Python ADC configuration uses impersonated credentials "
            "and does not fall back to a downloaded service account key."
        )
    },
    {
        "control": "Audit impersonation activity",
        "priority": "MEDIUM",
        "current_evidence": (
            "The project has an audit logging assessment and a security rule engine."
        ),
        "recommendation": (
            "Monitor service account token creation and impersonation-related "
            "audit activity. Alert on unexpected principals or unusual usage."
        ),
        "validation": (
            "Confirm the relevant audit events are enabled, retained and accessible "
            "to the security assessment."
        )
    },
    {
        "control": "Review service account policy visibility",
        "priority": "MEDIUM",
        "current_evidence": (
            "Programmatic service account IAM policy retrieval returned HTTP 403 "
            "because the reader lacks iam.serviceAccounts.getIamPolicy."
        ),
        "recommendation": (
            "Use authorized Console review or an appropriately approved read-only "
            "assessment identity to verify service account IAM policies."
        ),
        "validation": (
            "Do not interpret the failed API retrieval as evidence that no "
            "impersonation grants exist."
        )
    }
]

report = {
    "project_id": PROJECT_ID,
    "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    "task": "6.6.6",
    "assessment": "Service account impersonation security recommendations",
    "evidence_sources": [
        "reports/service_account_impersonation_inspection.json",
        "reports/service_account_role_assignments.json",
        "reports/service_account_security_findings.json"
    ],
    "recommendations_count": len(recommendations),
    "recommendations": recommendations,
    "limitations": [
        "Service account IAM policy API retrieval returned HTTP 403.",
        "Console observations and project-level policy data do not establish "
        "all effective inherited or resource-level permissions.",
        "Recommendations do not modify IAM configuration."
    ],
    "iam_changes_performed": False
}

REPORT_DIR.mkdir(exist_ok=True)

with OUTPUT_FILE.open("w", encoding="utf-8") as file:
    json.dump(report, file, indent=4)

print("\n========== SERVICE ACCOUNT IMPERSONATION RECOMMENDATIONS ==========")
print("Project:", report["project_id"])
print("Recommendations:", report["recommendations_count"])

for item in recommendations:
    print(f'{item["priority"]}: {item["control"]}')

print("\nReport:", OUTPUT_FILE)
print("IAM changes performed:", report["iam_changes_performed"])
