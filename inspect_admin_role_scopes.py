
import json
from pathlib import Path
from datetime import datetime, timezone

import google.auth
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from project_config import PROJECT_ID, ORGANIZATION_ID, ADMIN_EMAIL
ORG_ID = ORGANIZATION_ID

USER_EMAIL = ADMIN_EMAIL

if not ORGANIZATION_ID or not ADMIN_EMAIL:
    raise RuntimeError(
        "Set CLOUDSENTINEL_ORGANIZATION_ID and "
        "CLOUDSENTINEL_ADMIN_EMAIL in .env before running this script."
    )


ADMIN_ROLES = {
    "roles/owner",
    "roles/resourcemanager.organizationAdmin",
    "roles/resourcemanager.projectMover",
    "roles/serviceusage.serviceUsageAdmin",
}

OUTPUT_FILE = Path("reports/admin_role_scope_report.json")


def inspect_policy(client, resource_name, scope_type):
    print(f"\nInspecting {scope_type}: {resource_name}")

    try:
        if scope_type == "ORGANIZATION":
            response = client.organizations().getIamPolicy(
                resource=resource_name,
                body={"options": {"requestedPolicyVersion": 3}}
            ).execute()

        else:
            response = client.projects().getIamPolicy(
                resource=resource_name,
                body={"options": {"requestedPolicyVersion": 3}}
            ).execute()

        findings = []

        for binding in response.get("bindings", []):
            role = binding.get("role")

            if role not in ADMIN_ROLES:
                continue

            members = binding.get("members", [])

            if not any(USER_EMAIL.lower() in member.lower()
                       for member in members):
                continue

            finding = {
                "scope_type": scope_type,
                "resource": resource_name,
                "role": role,
                "members": members,
                "condition": binding.get("condition"),
            }

            findings.append(finding)

            print(f"Role: {role}")
            print(f"Members: {members}")
            print(f"Condition: {binding.get('condition')}")

        return {
            "scope_type": scope_type,
            "resource": resource_name,
            "policy_version": response.get("version"),
            "status": "SUCCESS",
            "matching_assignments": findings,
        }

    except HttpError as error:
        print(f"API error: {error}")

        return {
            "scope_type": scope_type,
            "resource": resource_name,
            "status": "FAILED",
            "error": str(error),
            "matching_assignments": [],
        }

    except Exception as error:
        print(f"Error: {error}")

        return {
            "scope_type": scope_type,
            "resource": resource_name,
            "status": "FAILED",
            "error": str(error),
            "matching_assignments": [],
        }


def main():
    credentials, _ = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )

    client = build(
        "cloudresourcemanager",
        "v3",
        credentials=credentials,
        cache_discovery=False
    )

    report = {
        "project_id": PROJECT_ID,
        "organization_id": ORG_ID,
        "principal_examined": USER_EMAIL,
        "collection_time_utc": datetime.now(timezone.utc).isoformat(),
        "read_only": True,
        "scope_checks": [],
    }

    organization_result = inspect_policy(
        client,
        f"organizations/{ORG_ID}",
        "ORGANIZATION"
    )

    project_result = inspect_policy(
        client,
        f"projects/{PROJECT_ID}",
        "PROJECT"
    )

    report["scope_checks"].extend([
        organization_result,
        project_result
    ])

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    total = sum(
        len(item["matching_assignments"])
        for item in report["scope_checks"]
    )

    print("\n========== SCOPE INSPECTION SUMMARY ==========")
    print(f"Principal: {USER_EMAIL}")
    print(f"Successful checks: {sum(x['status'] == 'SUCCESS' for x in report['scope_checks'])}")
    print(f"Failed checks: {sum(x['status'] == 'FAILED' for x in report['scope_checks'])}")
    print(f"Matching direct assignments: {total}")
    print(f"Report generated: {OUTPUT_FILE.resolve()}")
    print("No IAM changes performed.")


if __name__ == "__main__":
    main()
