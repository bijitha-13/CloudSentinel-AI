
import json
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"

INPUT_FILES = {
    "iam_role_inspection": "iam_role_inspection_report.json",
    "iam_policy_collection": "iam_policy_collection_report.json",
    "service_account_roles": "service_account_role_assignments.json",
    "excessive_permissions": "iam_excessive_permissions_refined.json",
    "narrower_predefined_roles": "narrower_predefined_role_recommendations.json",
    "custom_role_recommendations": "custom_iam_role_recommendations.json",
    "impersonation_recommendations": "service_account_impersonation_recommendations.json",
    "key_control_recommendations": "service_account_key_control_recommendations.json"
}

loaded_reports = {}
missing_files = []

for report_name, filename in INPUT_FILES.items():
    path = REPORT_DIR / filename

    if not path.exists():
        missing_files.append(filename)
        continue

    with path.open("r", encoding="utf-8") as file:
        loaded_reports[report_name] = json.load(file)

if missing_files:
    print("\nERROR: Required input reports are missing:")
    for filename in missing_files:
        print("-", filename)
    raise SystemExit(1)

excessive = loaded_reports["excessive_permissions"]
narrower = loaded_reports["narrower_predefined_roles"]
custom = loaded_reports["custom_role_recommendations"]
impersonation = loaded_reports["impersonation_recommendations"]
key_controls = loaded_reports["key_control_recommendations"]

recommendation_groups = {
    "narrower_predefined_roles": narrower.get("recommendations", []),
    "custom_iam_roles": custom.get("recommendations", []),
    "service_account_impersonation": impersonation.get("recommendations", []),
    "service_account_key_and_authentication": key_controls.get("recommendations", [])
}

all_recommendations = []

for category, items in recommendation_groups.items():
    for item in items:
        all_recommendations.append({
            "category": category,
            **item
        })

report = {
    "project_id": excessive.get("project_id"),
    "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    "phase": "6",
    "task": "6.6.8",
    "assessment": "Consolidated least-privilege IAM recommendations",
    "source_reports": list(INPUT_FILES.values()),
    "evidence_summary": {
        "roles_reviewed": excessive.get("processed_role_count"),
        "unique_permissions": excessive.get(
            "unique_permission_count_across_assigned_roles"
        ),
        "confirmed_excessive_permissions": len(
            excessive.get("confirmed_excessive_permissions", [])
        ),
        "predefined_roles_reviewed": narrower.get("roles_reviewed"),
        "custom_role_candidates": custom.get("custom_role_candidates", []),
        "conditional_custom_role_candidates": custom.get(
            "conditional_custom_role_candidates", []
        )
    },
    "recommendation_counts": {
        category: len(items)
        for category, items in recommendation_groups.items()
    },
    "recommendations": all_recommendations,
    "important_assessment_limitations": [
        "A permission not found in inspected source code is not automatically unnecessary.",
        "Candidate permissions require API and application validation.",
        "Some IAM policy inspection operations were blocked by HTTP 403.",
        "Console and API role permission counts showed discrepancies.",
        "Service account effective access was not fully verified.",
        "Custom role permissions have not yet been tested.",
        "No IAM changes were performed during this assessment."
    ],
    "deployment_status": {
        "custom_roles_created": False,
        "iam_bindings_changed": False,
        "service_account_keys_changed": False,
        "recommendations_only": True
    }
}

OUTPUT_FILE = REPORT_DIR / "least_privilege_recommendations_report.json"

with OUTPUT_FILE.open("w", encoding="utf-8") as file:
    json.dump(report, file, indent=4)

print("\n========== LEAST-PRIVILEGE RECOMMENDATION REPORT ==========")
print("Project:", report["project_id"])
print("Source reports loaded:", len(loaded_reports))
print("Roles reviewed:", report["evidence_summary"]["roles_reviewed"])
print("Unique permissions:", report["evidence_summary"]["unique_permissions"])
print(
    "Confirmed excessive permissions:",
    report["evidence_summary"]["confirmed_excessive_permissions"]
)

print("\nRecommendation counts:")
for category, count in report["recommendation_counts"].items():
    print(f"{category}: {count}")

print("\nTotal recommendations:", len(all_recommendations))
print("Report:", OUTPUT_FILE)
print("Custom roles created:", report["deployment_status"]["custom_roles_created"])
print("IAM bindings changed:", report["deployment_status"]["iam_bindings_changed"])
