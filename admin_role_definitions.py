
import json
from pathlib import Path
from datetime import datetime, timezone

import google.auth
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from project_config import PROJECT_ID
ADMIN_ROLES = [
    "roles/owner",
    "roles/resourcemanager.organizationAdmin",
    "roles/resourcemanager.projectMover",
    "roles/serviceusage.serviceUsageAdmin",
]

OUTPUT_FILE = Path("reports/admin_role_definitions_report.json")

HIGH_IMPACT_PATTERNS = [
    "setIamPolicy",
    "createPolicyBinding",
    "updatePolicyBinding",
    "deletePolicyBinding",
    "projects.move",
    "services.enable",
    "services.disable",
    "quotas.update",
    "consumerpolicy.update",
    "mcppolicy.update",
    "serviceAccountKeys.create",
    "serviceAccountKeys.delete",
    "roles.create",
    "roles.update",
    "roles.delete",
]

def classify_permission(permission):
    return any(pattern in permission for pattern in HIGH_IMPACT_PATTERNS)


def main():
    credentials, _ = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )

    iam_service = build(
        "iam",
        "v1",
        credentials=credentials,
        cache_discovery=False
    )

    report = {
        "project_id": PROJECT_ID,
        "collection_time_utc": datetime.now(timezone.utc).isoformat(),
        "collection_method": "Google IAM API - roles.get",
        "read_only": True,
        "roles": [],
    }

    for role_name in ADMIN_ROLES:
        print(f"\nInspecting: {role_name}")

        try:
            role = iam_service.roles().get(name=role_name).execute()
            permissions = sorted(role.get("includedPermissions", []))

            high_impact = [
                permission for permission in permissions
                if classify_permission(permission)
            ]

            role_result = {
                "role_name": role.get("name", role_name),
                "title": role.get("title"),
                "description": role.get("description"),
                "stage": role.get("stage"),
                "deleted": role.get("deleted", False),
                "permission_count": len(permissions),
                "high_impact_permission_count": len(high_impact),
                "high_impact_permissions": high_impact,
                "permissions": permissions,
                "status": "SUCCESS",
            }

            print(f"Title: {role_result['title']}")
            print(f"Permissions: {len(permissions)}")
            print(f"High-impact candidates: {len(high_impact)}")

        except HttpError as error:
            role_result = {
                "role_name": role_name,
                "status": "FAILED",
                "error": str(error),
            }
            print(f"API error: {error}")

        except Exception as error:
            role_result = {
                "role_name": role_name,
                "status": "FAILED",
                "error": str(error),
            }
            print(f"Error: {error}")

        report["roles"].append(role_result)

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    successful = sum(
        role["status"] == "SUCCESS" for role in report["roles"]
    )

    print("\n========== COLLECTION SUMMARY ==========")
    print(f"Roles requested: {len(ADMIN_ROLES)}")
    print(f"Roles successfully collected: {successful}")
    print(f"Roles failed: {len(ADMIN_ROLES) - successful}")
    print(f"Report generated: {OUTPUT_FILE.resolve()}")
    print("No IAM changes performed.")


if __name__ == "__main__":
    main()
