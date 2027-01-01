import json
from pathlib import Path
from collections import defaultdict
from datetime import datetime, timezone

INPUT_FILE = Path("reports/admin_role_definitions_report.json")
OUTPUT_FILE = Path("reports/admin_role_privilege_analysis.json")

def classify(permission):
    categories = []

    # IAM policy control
    if (
        permission.endswith(".setIamPolicy")
        or "PolicyBinding" in permission
        and any(x in permission for x in [
            ".create", ".update", ".delete"
        ])
        or permission.startswith("iam.policybindings.")
        and any(x in permission for x in [
            ".create", ".update", ".delete"
        ])
    ):
        categories.append("IAM_POLICY_CONTROL")

    # IAM role management
    if permission.startswith("iam.roles.") and any(
        x in permission for x in [
            ".create", ".update", ".delete", ".undelete"
        ]
    ):
        categories.append("IAM_ROLE_MANAGEMENT")

    # Service account and key management
    if permission.startswith("iam.serviceAccounts.") or (
        permission.startswith("iam.serviceAccountKeys.")
    ):
        if any(x in permission for x in [
            ".create", ".delete", ".update", ".setIamPolicy",
            ".disable", ".enable", ".signBlob", ".signJwt",
            ".getAccessToken", ".implicitDelegation"
        ]):
            categories.append("SERVICE_ACCOUNT_CONTROL")

    # Organization hierarchy
    if permission.startswith("resourcemanager.") and any(
        x in permission for x in [
            ".move", ".delete", ".create", ".update", ".setIamPolicy"
        ]
    ):
        categories.append("RESOURCE_HIERARCHY_ADMIN")

    # Service and API management
    if permission.startswith("serviceusage.") and any(
        x in permission for x in [
            ".enable", ".disable", ".update"
        ]
    ):
        categories.append("SERVICE_API_AND_POLICY_CONTROL")

    # Logging and audit configuration
    if permission.startswith("logging.") and any(
        x in permission for x in [
            ".create", ".update", ".delete"
        ]
    ):
        categories.append("LOGGING_CONFIGURATION_CONTROL")

    # KMS administration
    if permission.startswith("cloudkms.") and any(
        x in permission for x in [
            ".create", ".update", ".destroy", ".restore", ".delete"
        ]
    ):
        categories.append("KMS_ADMINISTRATION")

    # Storage administration
    if permission.startswith("storage.") and any(
        x in permission for x in [
            ".create", ".update", ".delete", ".setIamPolicy"
        ]
    ):
        categories.append("STORAGE_ADMINISTRATION")

    return categories


def main():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Input report not found: {INPUT_FILE}"
        )

    with INPUT_FILE.open(encoding="utf-8") as file:
        source = json.load(file)

    analysis = {
        "project_id": source.get("project_id"),
        "analysis_time_utc": datetime.now(timezone.utc).isoformat(),
        "source_report": str(INPUT_FILE),
        "purpose": "Identify security-sensitive administrative permissions",
        "classification_is_not_excessive_access_verdict": True,
        "roles": []
    }

    for role in source["roles"]:
        if role.get("status") != "SUCCESS":
            continue

        grouped = defaultdict(list)

        for permission in role.get("permissions", []):
            for category in classify(permission):
                grouped[category].append(permission)

        grouped = {
            category: sorted(set(permissions))
            for category, permissions in sorted(grouped.items())
        }

        total = sum(len(items) for items in grouped.values())

        role_result = {
            "role_name": role["role_name"],
            "title": role.get("title"),
            "total_role_permissions": role.get("permission_count"),
            "sensitive_category_count": len(grouped),
            "sensitive_permission_matches": total,
            "categories": grouped
        }

        analysis["roles"].append(role_result)

        print(f"\n{role_result['title']}")
        print(f"Role: {role['role_name']}")
        print(f"Total role permissions: {role_result['total_role_permissions']}")
        print(f"Sensitive category matches: {total}")

        for category, permissions in grouped.items():
            print(f"\n  {category}: {len(permissions)}")
            for permission in permissions:
                print(f"    {permission}")

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(analysis, file, indent=4)

    print("\n========== ANALYSIS SUMMARY ==========")
    print(f"Roles analysed: {len(analysis['roles'])}")
    print(f"Report generated: {OUTPUT_FILE.resolve()}")
    print("No IAM changes performed.")
    print("Classification does not prove excessive access.")


if __name__ == "__main__":
    main()
