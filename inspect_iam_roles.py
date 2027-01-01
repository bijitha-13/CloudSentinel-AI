
import json
import os

import google.auth
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from project_config import PROJECT_ID
ROLES_TO_INSPECT = [
    "roles/browser",
    "roles/cloudasset.viewer",
    "roles/cloudkms.viewer",
    "roles/compute.networkViewer",
    "roles/logging.privateLogViewer",
]


def main():
    print("=" * 65)
    print("IAM ROLE AND PERMISSION INSPECTION")
    print("=" * 65)

    credentials, project = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )

    service_account = getattr(
        credentials, "service_account_email", None
    )

    print("\n1. AUTHENTICATION INFORMATION")
    print("-" * 65)
    print("Python credential type:", type(credentials).__name__)
    print("Default project:", project or "Not specified")
    print("Credential service account:",
          service_account or "Not exposed by credential object")

    iam_service = build(
        "iam", "v1",
        credentials=credentials,
        cache_discovery=False
    )

    crm_service = build(
        "cloudresourcemanager", "v1",
        credentials=credentials,
        cache_discovery=False
    )

    # Store all inspection results for JSON reporting.
    results = {
        "project_id": PROJECT_ID,
        "authentication": {
            "credential_type": type(credentials).__name__,
            "default_project": project,
            "service_account": service_account
        },
        "role_definitions": [],
        "project_iam_policy": {}
    }

    print("\n2. ROLE DEFINITIONS")
    print("-" * 65)

    for role_name in ROLES_TO_INSPECT:
        print(f"\nRole: {role_name}")

        try:
            role = iam_service.roles().get(
                name=role_name
            ).execute()

            permissions = role.get("includedPermissions", [])

            role_data = {
                "name": role.get("name"),
                "title": role.get("title"),
                "description": role.get("description"),
                "stage": role.get("stage"),
                "permission_count": len(permissions),
                "permissions": permissions
            }

            results["role_definitions"].append(role_data)

            print("Title:", role_data["title"])
            print("Description:", role_data["description"])
            print("Stage:", role_data["stage"])
            print("Permission count:", len(permissions))

            print("First 10 permissions:")
            for permission in permissions[:10]:
                print(" -", permission)

        except HttpError as error:
            print("API request failed.")
            print("HTTP status:", error.resp.status)
            print("Details:", error)

            results["role_definitions"].append({
                "name": role_name,
                "error": str(error)
            })

    print("\n3. PROJECT IAM POLICY AND ROLE BINDINGS")
    print("-" * 65)

    try:
        policy = crm_service.projects().getIamPolicy(
            resource=PROJECT_ID,
            body={}
        ).execute()

        bindings = policy.get("bindings", [])

        results["project_iam_policy"] = policy

        print("Project:", PROJECT_ID)
        print("Policy version:", policy.get("version"))
        print("Total role bindings:", len(bindings))

        for binding in bindings:
            print("\nRole:", binding.get("role"))
            print("Members:")

            for member in binding.get("members", []):
                print(" -", member)

    except HttpError as error:
        print("Could not retrieve project IAM policy.")
        print("HTTP status:", error.resp.status)
        print("Details:", error)

        results["project_iam_policy"] = {
            "error": str(error)
        }

    # Create reports directory if it does not exist.
    os.makedirs("reports", exist_ok=True)

    # Save inspection results.
    report_path = os.path.join(
        "reports",
        "iam_role_inspection_report.json"
    )

    with open(report_path, "w", encoding="utf-8") as file:
        json.dump(results, file, indent=4)

    print("\n4. JSON REPORT GENERATED")
    print("-" * 65)
    print("Report path:", os.path.abspath(report_path))

    print("\n" + "=" * 65)
    print("IAM INSPECTION FINISHED")
    print("=" * 65)


if __name__ == "__main__":
    main()
