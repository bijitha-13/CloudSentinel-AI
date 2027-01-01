
import json
from pathlib import Path
from datetime import datetime, timezone

import google.auth
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError


from project_config import (PROJECT_ID, READER_SERVICE_ACCOUNT, DEFAULT_COMPUTE_SERVICE_ACCOUNT)

SERVICE_ACCOUNTS = {
    READER_SERVICE_ACCOUNT: "CloudSentinel Reader",
    DEFAULT_COMPUTE_SERVICE_ACCOUNT: "Compute Engine Default Service Account"
}

OUTPUT_FILE = Path("reports/service_account_role_assignments.json")


def main():
    credentials, _ = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )

    crm = build(
        "cloudresourcemanager",
        "v1",
        credentials=credentials,
        cache_discovery=False
    )

    print("========== SERVICE ACCOUNT ROLE ASSESSMENT ==========")
    print("Project:", PROJECT_ID)

    try:
        policy = crm.projects().getIamPolicy(
            resource=PROJECT_ID,
            body={"options": {"requestedPolicyVersion": 3}}
        ).execute()

    except HttpError as error:
        print("IAM policy retrieval failed:", error)
        return

    results = {}

    for email, display_name in SERVICE_ACCOUNTS.items():
        matched_roles = []

        for binding in policy.get("bindings", []):
            member = "serviceAccount:" + email

            if member in binding.get("members", []):
                matched_roles.append({
                    "role": binding.get("role"),
                    "condition": binding.get("condition"),
                    "assignment_scope": "PROJECT",
                    "inheritance": "DIRECT"
                })

        results[email] = {
            "display_name": display_name,
            "roles_found": len(matched_roles),
            "roles": matched_roles,
            "assessment_status": (
                "ROLES_FOUND" if matched_roles
                else "NO_PROJECT_LEVEL_BINDING_FOUND"
            )
        }

        print()
        print("Service account:", email)
        print("Roles found:", len(matched_roles))

        if matched_roles:
            for role in matched_roles:
                print(" -", role["role"])
                if role["condition"]:
                    print("   Condition:", role["condition"])
        else:
            print("No direct project-level role binding found.")

    report = {
        "project_id": PROJECT_ID,
        "collection_method": "Cloud Resource Manager projects.getIamPolicy",
        "collection_time_utc": datetime.now(timezone.utc).isoformat(),
        "policy_version": policy.get("version", 1),
        "service_accounts": results,
        "scope_limitation": (
            "This report identifies project-level IAM bindings only. "
            "It does not establish whether organization-level or "
            "folder-level inherited roles exist."
        ),
        "changes_performed": False
    }

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print()
    print("Report generated:", OUTPUT_FILE.resolve())
    print("No IAM changes performed.")


if __name__ == "__main__":
    main()
