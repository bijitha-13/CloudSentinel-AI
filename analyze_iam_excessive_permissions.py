
import json
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent

ROLE_REPORT = BASE_DIR / "reports" / "iam_role_inspection_report.json"
POLICY_REPORT = BASE_DIR / "reports" / "iam_policy_collection_report.json"
OUTPUT_FILE = BASE_DIR / "reports" / "iam_excessive_permissions_analysis.json"

from project_config import READER_SERVICE_ACCOUNT

READER_SA = "serviceAccount:" + READER_SERVICE_ACCOUNT

# GCP service namespaces expected in the current CloudSentinel AI assessment.
EXPECTED_SERVICES = {
    "roles/browser": {"resourcemanager"},
    "roles/cloudasset.viewer": {"cloudasset", "resourcemanager"},
    "roles/cloudkms.viewer": {"cloudkms", "resourcemanager"},
    "roles/compute.networkViewer": {
        "compute", "resourcemanager", "servicenetworking", "serviceusage"
    },
    "roles/logging.privateLogViewer": {"logging", "resourcemanager"},
}

# Sensitive or particularly broad permission patterns to review.
REVIEW_PATTERNS = {
    "private_log_access": [
        "logging.privateLogEntries.list",
        "logging.queries.usePrivate",
    ],
    "workload_information_access": [
        "compute.instances.getScreenshot",
        "compute.instances.getSerialPortOutput",
        "compute.instances.getGuestAttributes",
    ],
    "broad_asset_operations": [
        ".export",
        ".analyze",
        ".search",
    ],
    "iam_visibility": [
        "getIamPolicy",
        "listIamPolicy",
        "searchAllIamPolicies",
        "queryIamPolicy",
    ],
}


def load_json(path):
    if not path.exists():
        raise FileNotFoundError(f"Required report not found: {path}")
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def classify_permission(permission):
    parts = permission.split(".")
    return parts[0] if parts else "unknown"


def find_review_indicators(permissions):
    indicators = []

    for category, patterns in REVIEW_PATTERNS.items():
        matches = [
            permission
            for permission in permissions
            if any(pattern in permission for pattern in patterns)
        ]

        if matches:
            indicators.append({
                "category": category,
                "count": len(matches),
                "permissions": matches,
            })

    return indicators


def main():
    role_data = load_json(ROLE_REPORT)
    policy_data = load_json(POLICY_REPORT)

    role_definitions = {
        role["name"]: role
        for role in role_data.get("role_definitions", [])
    }

    bindings = policy_data.get(
        "project_iam_policy", {}
    ).get("bindings", [])

    # Identify roles assigned specifically to the reader service account.
    assigned_roles = []

    for binding in bindings:
        if READER_SA in binding.get("members", []):
            assigned_roles.append(binding["role"])

    role_results = []
    all_permissions = set()

    for role_name in assigned_roles:
        definition = role_definitions.get(role_name)

        if definition is None:
            role_results.append({
                "role": role_name,
                "status": "ROLE_DEFINITION_NOT_FOUND",
            })
            continue

        permissions = definition.get("permissions", [])
        all_permissions.update(permissions)

        service_counts = Counter(
            classify_permission(permission)
            for permission in permissions
        )

        expected = EXPECTED_SERVICES.get(role_name, set())

        outside_expected_services = [
            permission
            for permission in permissions
            if classify_permission(permission) not in expected
        ]

        role_results.append({
            "role": role_name,
            "title": definition.get("title"),
            "description": definition.get("description"),
            "launch_stage": definition.get("stage"),
            "permission_count_from_api": len(permissions),
            "permission_count_in_source": definition.get(
                "permission_count"
            ),
            "service_namespace_counts": dict(
                sorted(service_counts.items())
            ),
            "review_indicators": find_review_indicators(permissions),
            "permissions_outside_expected_service_namespaces": {
                "count": len(outside_expected_services),
                "permissions": outside_expected_services,
            },
            "assessment": (
                "REVIEW_REQUIRED"
                if outside_expected_services
                or find_review_indicators(permissions)
                else "NO_AUTOMATED_REVIEW_INDICATOR"
            ),
        })

    policy_status = policy_data.get(
        "service_account_iam_policy", {}
    ).get("status", "UNKNOWN")

    result = {
        "project_id": role_data.get("project_id"),
        "analysis_time_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "analysis_type": "Read-only IAM excessive-permission screening",
        "reader_service_account": READER_SA.replace(
            "serviceAccount:", ""
        ),
        "assigned_reader_roles": assigned_roles,
        "assigned_role_count": len(assigned_roles),
        "unique_permission_count_across_assigned_roles": len(
            all_permissions
        ),
        "role_analysis": role_results,
        "collection_limitations": {
            "service_account_iam_policy_status": policy_status,
            "service_account_iam_policy_error": (
                policy_data.get("service_account_iam_policy", {})
                .get("error")
                if policy_status != "SUCCESS"
                else None
            ),
        },
        "important_interpretation": [
            "A permission count alone does not prove excessive access.",
            "Namespace comparisons are screening indicators, not proof of unnecessary access.",
            "Predefined role definitions list available permissions, not permissions actually exercised.",
            "Effective access may also depend on resource scope, inheritance, IAM Conditions, and Deny policies.",
            "Review indicators require comparison with actual project requirements before confirming a finding.",
        ],
    }

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(result, file, indent=2)

    print("=" * 65)
    print("CLOUDSENTINEL AI - IAM EXCESSIVE PERMISSIONS SCREENING")
    print("=" * 65)
    print("Project:", result["project_id"])
    print("Reader roles found:", len(assigned_roles))
    print("Unique permissions:", len(all_permissions))
    print()

    for role in role_results:
        print("Role:", role["role"])

        if "permission_count_from_api" not in role:
            print("  Status:", role["status"])
            continue

        print("  Permissions:", role["permission_count_from_api"])
        print("  Assessment:", role["assessment"])
        print("  Review indicators:",
              len(role["review_indicators"]))
        print("  Outside expected namespaces:",
              role["permissions_outside_expected_service_namespaces"]["count"])
        print()

    print("Service account IAM policy status:", policy_status)
    print("Report generated:", OUTPUT_FILE)
    print("=" * 65)


if __name__ == "__main__":
    main()
