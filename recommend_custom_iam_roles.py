
import json
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"

INPUT_FILE = REPORT_DIR / "iam_excessive_permissions_refined.json"
PREDEFINED_FILE = REPORT_DIR / "narrower_predefined_role_recommendations.json"
OUTPUT_FILE = REPORT_DIR / "custom_iam_role_recommendations.json"

for path in (INPUT_FILE, PREDEFINED_FILE):
    if not path.exists():
        raise FileNotFoundError(f"Required report not found: {path}")

with INPUT_FILE.open("r", encoding="utf-8") as file:
    assessment = json.load(file)

with PREDEFINED_FILE.open("r", encoding="utf-8") as file:
    predefined = json.load(file)

recommendations = [
    {
        "current_role": "roles/cloudasset.viewer",
        "custom_role_recommended": True,
        "priority": "HIGH",
        "proposed_custom_role_id": "cloudSentinelAssetInventoryReader",
        "purpose": "Read only the Cloud Asset Inventory resource and IAM policy information required by CloudSentinel.",
        "required_permission_status": "NOT_YET_VERIFIED",
        "permissions_to_include": [],
        "permissions_to_exclude_from_initial_design": [
            "Export capabilities not used by the application",
            "Asset analysis and query capabilities not evidenced in application source",
            "Saved-query and other-cloud-connection capabilities not evidenced in application source",
            "Recommender asset-insight capabilities not evidenced in application source"
        ],
        "validation": [
            "Identify the exact IAM permissions required by the listAssets API calls.",
            "Confirm the permissions required for RESOURCE and IAM_POLICY content types.",
            "Compare the verified requirements with the current role definition.",
            "Test the custom role in a non-production or controlled project before replacing the current role."
        ],
        "reason": "The current predefined role is broad. Source review confirms resource inventory and IAM policy discovery are application requirements, but exact minimum permissions still need verification."
    },
    {
        "current_role": "roles/compute.networkViewer",
        "custom_role_recommended": True,
        "priority": "MEDIUM",
        "proposed_custom_role_id": "cloudSentinelComputeNetworkReader",
        "purpose": "Provide only the verified Compute and network read operations required by CloudSentinel.",
        "required_permission_status": "PARTIALLY_IDENTIFIED",
        "permissions_to_include": [
            "compute.instances.list"
        ],
        "permissions_requiring_api_validation": [
            "Exact permissions required by aggregated instance listing",
            "Exact permissions required by any Compute API operations retained by the application"
        ],
        "permissions_to_review_for_exclusion": [
            "compute.instances.getGuestAttributes",
            "compute.instances.getScreenshot",
            "compute.instances.getSerialPortOutput"
        ],
        "validation": [
            "Verify the exact permissions required by aggregatedList.",
            "Confirm whether network discovery uses Cloud Asset Inventory or Compute APIs.",
            "Test all required application discovery functions using the proposed role."
        ],
        "reason": "Source review found aggregated Compute instance listing, but did not find application use of guest attributes, screenshots or serial-port output. Those permissions are candidates for exclusion, not yet confirmed unnecessary."
    },
    {
        "current_role": "roles/cloudkms.viewer",
        "custom_role_recommended": False,
        "priority": "LOW",
        "proposed_custom_role_id": None,
        "required_permission_status": "PREDEFINED_ROLE_SCOPE_REVIEW",
        "permissions_to_include": [],
        "reason": "The existing role supports KMS keyring, key, version and IAM inspection. Consider a custom role only if a verified narrower predefined role cannot meet those needs."
    },
    {
        "current_role": "roles/logging.privateLogViewer",
        "custom_role_recommended": "CONDITIONAL",
        "priority": "MEDIUM",
        "proposed_custom_role_id": "cloudSentinelAuditLogReader",
        "required_permission_status": "NOT_YET_VERIFIED",
        "permissions_to_include": [],
        "permissions_to_review": [
            "logging.logEntries.list",
            "logging.privateLogEntries.list",
            "logging.queries.usePrivate",
            "logging.views.access"
        ],
        "validation": [
            "Identify which log entries and views the application actually reads.",
            "Confirm whether private log access is required for the selected audit log sources.",
            "Test the required log queries with the narrowest supported permissions and resource scope."
        ],
        "reason": "The application reads audit and security logs. Private log access is sensitive, so evaluate a custom role and narrower log-view access, but do not remove required access before testing."
    },
    {
        "current_role": "roles/browser",
        "custom_role_recommended": False,
        "priority": "LOW",
        "proposed_custom_role_id": None,
        "required_permission_status": "RETAIN_PREDEFINED_ROLE",
        "permissions_to_include": [],
        "reason": "The current assessment considers Browser justified for project visibility and IAM policy collection."
    }
]

report = {
    "project_id": assessment.get("project_id"),
    "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    "task": "6.6.5",
    "assessment": "Custom IAM role recommendations",
    "source_reports": [
        str(INPUT_FILE.relative_to(BASE_DIR)),
        str(PREDEFINED_FILE.relative_to(BASE_DIR))
    ],
    "roles_reviewed": len(recommendations),
    "custom_role_candidates": [
        item["current_role"]
        for item in recommendations
        if item["custom_role_recommended"] is True
    ],
    "conditional_custom_role_candidates": [
        item["current_role"]
        for item in recommendations
        if item["custom_role_recommended"] == "CONDITIONAL"
    ],
    "recommendations": recommendations,
    "limitations": [
        "This is a design recommendation, not a final custom-role permission definition.",
        "Exact required permissions must be verified against Google Cloud API requirements.",
        "Permissions identified for review are not automatically confirmed unnecessary.",
        "Custom roles must be tested against all application functions before replacing existing roles.",
        "No custom roles were created and no IAM bindings were changed."
    ],
    "custom_roles_created": False,
    "iam_bindings_changed": False
}

with OUTPUT_FILE.open("w", encoding="utf-8") as file:
    json.dump(report, file, indent=4)

print("\n========== CUSTOM IAM ROLE RECOMMENDATIONS ==========")
print("Project:", report["project_id"])
print("Roles reviewed:", report["roles_reviewed"])
print("Custom role candidates:", len(report["custom_role_candidates"]))

for role in report["recommendations"]:
    print(
        f'{role["current_role"]}: '
        f'{role["custom_role_recommended"]}'
    )

print("\nReport:", OUTPUT_FILE)
print("Custom roles created:", report["custom_roles_created"])
print("IAM bindings changed:", report["iam_bindings_changed"])
