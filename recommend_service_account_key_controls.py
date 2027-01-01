
import json
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"

INPUT_FILE = REPORT_DIR / "service_account_key_assessment.json"
OUTPUT_FILE = REPORT_DIR / "service_account_key_control_recommendations.json"

with INPUT_FILE.open("r", encoding="utf-8") as file:
    assessment = json.load(file)

recommendations = [
    {
        "control": "Avoid user-managed service account keys",
        "priority": "HIGH",
        "recommendation": "Prefer attached service account identity or short-lived impersonated credentials instead of downloadable JSON keys.",
        "validation": "Review the service account Keys page and confirm whether any user-managed keys exist."
    },
    {
        "control": "Use short-lived credentials",
        "priority": "HIGH",
        "recommendation": "Continue using service account impersonation for local development and automation where appropriate.",
        "validation": "Verify the Python ADC configuration and credential lifetime."
    },
    {
        "control": "Restrict key creation and upload",
        "priority": "HIGH",
        "recommendation": "Restrict iam.serviceAccountKeys.create and iam.serviceAccountKeys.upload to explicitly authorized administrators.",
        "validation": "Review IAM roles and applicable organization policies."
    },
    {
        "control": "Monitor authentication activity",
        "priority": "MEDIUM",
        "recommendation": "Review audit logs for service account key creation, key upload, token generation and impersonation activity.",
        "validation": "Confirm the required audit log categories are enabled and retained."
    },
    {
        "control": "Rotate and revoke keys when necessary",
        "priority": "MEDIUM",
        "recommendation": "If user-managed keys are ever introduced, establish ownership, rotation, expiry and revocation procedures.",
        "validation": "Maintain a documented key inventory and review schedule."
    },
    {
        "control": "Protect local credentials",
        "priority": "HIGH",
        "recommendation": "Keep credential files and access tokens out of source control, reports and application logs.",
        "validation": "Review repository ignore rules and scan project files for accidentally committed credentials."
    }
]

report = {
    "project_id": assessment.get("project_id"),
    "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    "task": "6.6.7",
    "assessment": "Service account key and authentication security recommendations",
    "source_report": str(INPUT_FILE.relative_to(BASE_DIR)),
    "recommendation_count": len(recommendations),
    "observed_key_status": "No user-managed keys were listed in the inspected Console views.",
    "limitations": [
        "Console observations do not prove that every authentication method is absent.",
        "Short-lived credentials and attached identities are separate from user-managed keys.",
        "Audit log coverage must be verified independently."
    ],
    "recommendations": recommendations,
    "iam_changes_performed": False,
    "keys_created_or_deleted": False
}

with OUTPUT_FILE.open("w", encoding="utf-8") as file:
    json.dump(report, file, indent=4)

print("\n========== SERVICE ACCOUNT KEY CONTROL RECOMMENDATIONS ==========")
print("Project:", report["project_id"])
print("Recommendations:", report["recommendation_count"])
for item in recommendations:
    print(f'{item["priority"]}: {item["control"]}')

print("\nReport:", OUTPUT_FILE)
print("IAM changes performed:", report["iam_changes_performed"])
print("Keys created or deleted:", report["keys_created_or_deleted"])
