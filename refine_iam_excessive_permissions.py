
import json
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"

INPUT_FILE = REPORT_DIR / "iam_excessive_permissions_analysis.json"
OUTPUT_FILE = REPORT_DIR / "iam_excessive_permissions_refined.json"

with INPUT_FILE.open("r", encoding="utf-8") as file:
    original = json.load(file)

role_assessments = {
    "roles/browser": {
        "classification": "JUSTIFIED",
        "reason": (
            "Supports project visibility and project IAM policy "
            "collection through resourcemanager.projects.getIamPolicy."
        ),
        "review_candidates": [],
    },
    "roles/cloudasset.viewer": {
        "classification": "BROAD_ROLE_REVIEW",
        "reason": (
            "Used for storage, network, KMS and IAM asset discovery. "
            "The predefined role includes many additional asset "
            "export, analysis and service permissions."
        ),
        "review_candidates": [
            "Broad Cloud Asset export and analysis operations",
            "Recommender permissions outside the current assessment scope",
        ],
    },
    "roles/cloudkms.viewer": {
        "classification": "JUSTIFIED_WITH_SCOPE_REVIEW",
        "reason": (
            "Supports KMS keyring, key, key version, metadata "
            "and KMS IAM policy inspection."
        ),
        "review_candidates": [
            "Advanced EKM, HSM, Autokey and related capabilities",
        ],
    },
    "roles/compute.networkViewer": {
        "classification": "REVIEW_CANDIDATES_IDENTIFIED",
        "reason": (
            "Supports VPC, subnet, firewall and VM exposure discovery. "
            "Some permissions are not used in the inspected source code."
        ),
        "review_candidates": [
            "compute.instances.getGuestAttributes",
            "compute.instances.getScreenshot",
            "compute.instances.getSerialPortOutput",
            "Additional advanced networking service permissions",
        ],
        "unused_in_inspected_source": [
            "compute.instances.getGuestAttributes",
            "compute.instances.getScreenshot",
            "compute.instances.getSerialPortOutput",
        ],
    },
    "roles/logging.privateLogViewer": {
        "classification": "JUSTIFIED_WITH_SENSITIVE_ACCESS_REVIEW",
        "reason": (
            "Supports audit log inspection across activity, data access, "
            "system event and policy categories. Data Access monitoring "
            "includes service-account token generation events."
        ),
        "review_candidates": [
            "logging.privateLogEntries.list",
            "logging.queries.usePrivate",
            "Other permissions not individually mapped to implemented features",
        ],
    },
}

source_roles = original.get("role_analysis", [])

if not source_roles:
    raise ValueError(
        "No role records found under the expected 'role_analysis' field."
    )

refined_roles = []

for role in source_roles:
    role_name = role.get("role")
    assessment = role_assessments.get(role_name)

    if assessment is None:
        raise ValueError(f"No assessment mapping found for: {role_name}")

    refined_roles.append({
        "role_name": role_name,
        "title": role.get("title"),
        "permission_count_from_api": role.get("permission_count_from_api"),
        "permission_count_in_source": role.get("permission_count_in_source"),
        "service_namespace_counts": role.get("service_namespace_counts", {}),
        "review_indicators": role.get("review_indicators", []),
        "classification": assessment["classification"],
        "reason": assessment["reason"],
        "review_candidates": assessment["review_candidates"],
        "unused_in_inspected_source": assessment.get(
            "unused_in_inspected_source", []
        ),
    })

if len(refined_roles) != 5:
    raise ValueError(
        f"Expected 5 assigned roles, but processed {len(refined_roles)}."
    )

report = {
    "project_id": original.get("project_id"),
    "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    "assessment_type": "Source-code-informed IAM role review",
    "source_analysis_role_count": original.get("assigned_role_count"),
    "processed_role_count": len(refined_roles),
    "unique_permission_count_across_assigned_roles": (
        original.get("unique_permission_count_across_assigned_roles")
    ),
    "method": [
        "Google Cloud Console role inspection",
        "IAM role definition API inspection",
        "Project IAM policy collection",
        "Python source-code review",
        "Permission pattern analysis",
    ],
    "important_limitations": [
        "Unused in inspected source does not prove excessive access.",
        "Predefined roles contain permissions for multiple capabilities.",
        "Some permissions may support dependencies or future features.",
        "Service account IAM policy retrieval returned HTTP 403.",
        "Console and API role permission counts differ and remain unresolved.",
        "No IAM permissions or bindings were changed.",
    ],
    "confirmed_excessive_permissions": [],
    "roles": refined_roles,
}

with OUTPUT_FILE.open("w", encoding="utf-8") as file:
    json.dump(report, file, indent=4)

print("=" * 65)
print("CLOUDSENTINEL AI - REFINED IAM PERMISSION ASSESSMENT")
print("=" * 65)

for role in refined_roles:
    print(f"\nRole: {role['role_name']}")
    print(f"Title: {role['title']}")
    print(f"Permissions: {role['permission_count_from_api']}")
    print(f"Classification: {role['classification']}")
    print(f"Review candidates: {len(role['review_candidates'])}")

print("\nRoles processed:", len(refined_roles))
print("Confirmed excessive permissions:", len(
    report["confirmed_excessive_permissions"]
))
print("No IAM changes performed.")
print(f"\nReport generated: {OUTPUT_FILE}")
