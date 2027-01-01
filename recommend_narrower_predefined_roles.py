
import json
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"

INPUT_FILE = REPORT_DIR / "iam_excessive_permissions_refined.json"
OUTPUT_FILE = REPORT_DIR / "narrower_predefined_role_recommendations.json"

with INPUT_FILE.open("r", encoding="utf-8") as file:
    assessment = json.load(file)

recommendations = [
    {
        "current_role": "roles/browser",
        "title": "Browser",
        "recommendation": "RETAIN",
        "reason": "Supports project visibility and IAM policy collection.",
        "alternative": None,
        "validation_required": False
    },
    {
        "current_role": "roles/cloudasset.viewer",
        "title": "Cloud Asset Viewer",
        "recommendation": "INVESTIGATE_NARROWER_ROLE",
        "reason": (
            "Required for resource and IAM policy discovery, "
            "but includes broad export, analysis, search and other capabilities."
        ),
        "alternative": (
            "Evaluate a combination of narrower predefined roles. "
            "If no predefined roles cover the required Cloud Asset Inventory "
            "permissions, consider a custom role."
        ),
        "validation_required": True
    },
    {
        "current_role": "roles/cloudkms.viewer",
        "title": "Cloud KMS Viewer",
        "recommendation": "RETAIN_WITH_SCOPE_REVIEW",
        "reason": (
            "Supports keyring, key, key-version and KMS security inspection."
        ),
        "alternative": (
            "Evaluate narrower KMS predefined roles or a custom role "
            "if advanced EKM, HSM and Autokey capabilities are not required."
        ),
        "validation_required": True
    },
    {
        "current_role": "roles/compute.networkViewer",
        "title": "Compute Network Viewer",
        "recommendation": "INVESTIGATE_NARROWER_ROLE",
        "reason": (
            "Supports Compute and network visibility, but includes "
            "permissions not evidenced in the inspected application source."
        ),
        "alternative": (
            "Evaluate Compute Viewer and narrower network-related roles "
            "against the exact API operations used. Consider a custom role "
            "for the remaining required permissions."
        ),
        "validation_required": True
    },
    {
        "current_role": "roles/logging.privateLogViewer",
        "title": "Private Logs Viewer",
        "recommendation": "RETAIN_WITH_SENSITIVE_ACCESS_REVIEW",
        "reason": (
            "Supports audit log and private log inspection used by "
            "the security assessment and rule engine."
        ),
        "alternative": (
            "Evaluate whether a narrower logging role and specific "
            "log-view access can meet the application's requirements."
        ),
        "validation_required": True
    }
]

report = {
    "project_id": assessment.get("project_id"),
    "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    "task": "6.6.4",
    "assessment": "Narrower predefined role recommendations",
    "source_report": str(INPUT_FILE.relative_to(BASE_DIR)),
    "roles_reviewed": len(recommendations),
    "recommendations": recommendations,
    "important_limitations": [
        "Alternatives are candidates and have not been permission-tested.",
        "Exact API operation requirements must be validated.",
        "Custom roles may be needed when predefined roles are too broad.",
        "No IAM bindings or role definitions were changed."
    ],
    "iam_changes_performed": False
}

REPORT_DIR.mkdir(exist_ok=True)

with OUTPUT_FILE.open("w", encoding="utf-8") as file:
    json.dump(report, file, indent=4)

print("\n========== NARROWER PREDEFINED ROLE RECOMMENDATIONS ==========")
print("Project:", report["project_id"])
print("Roles reviewed:", report["roles_reviewed"])

for item in recommendations:
    print(
        f'{item["title"]}: '
        f'{item["recommendation"]}'
    )

print("\nReport:", OUTPUT_FILE)
print("IAM changes performed:", report["iam_changes_performed"])
