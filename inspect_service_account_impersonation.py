
import json
from pathlib import Path

import google.auth
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from project_config import (PROJECT_ID, READER_SERVICE_ACCOUNT, DEFAULT_COMPUTE_SERVICE_ACCOUNT)

SERVICE_ACCOUNTS = [
    READER_SERVICE_ACCOUNT,
    DEFAULT_COMPUTE_SERVICE_ACCOUNT,
]

OUTPUT_FILE = Path("reports/service_account_impersonation_inspection.json")

SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]

SENSITIVE_ROLES = {
    "roles/iam.serviceAccountTokenCreator",
    "roles/iam.serviceAccountUser",
    "roles/iam.serviceAccountAdmin",
}

SENSITIVE_PERMISSIONS = {
    "iam.serviceAccounts.getAccessToken",
    "iam.serviceAccounts.signBlob",
    "iam.serviceAccounts.signJwt",
    "iam.serviceAccounts.actAs",
    "iam.serviceAccounts.setIamPolicy",
}


def main():
    credentials, _ = google.auth.default(scopes=SCOPES)
    iam = build("iam", "v1", credentials=credentials, cache_discovery=False)

    results = []

    for email in SERVICE_ACCOUNTS:
        print(f"\nInspecting: {email}")

        item = {
            "service_account": email,
            "status": None,
            "bindings": [],
            "sensitive_role_bindings": [],
            "error": None,
        }

        resource = f"projects/{PROJECT_ID}/serviceAccounts/{email}"

        try:
            policy = (
                iam.projects()
                .serviceAccounts()
                .getIamPolicy(resource=resource)
                .execute()
            )

            item["status"] = "SUCCESS"

            for binding in policy.get("bindings", []):
                role = binding.get("role", "")
                members = binding.get("members", [])

                record = {
                    "role": role,
                    "members": members,
                    "condition": binding.get("condition"),
                }

                item["bindings"].append(record)

                if role in SENSITIVE_ROLES:
                    item["sensitive_role_bindings"].append(record)

            print("Policy retrieved successfully.")
            print(f"Bindings: {len(item['bindings'])}")

            for binding in item["bindings"]:
                print(
                    f"Role: {binding['role']} | "
                    f"Members: {', '.join(binding['members'])}"
                )

        except HttpError as error:
            item["status"] = "FAILED"
            item["error"] = {
                "http_status": error.resp.status,
                "message": str(error),
            }

            print(f"API request failed: HTTP {error.resp.status}")
            print(error)

        results.append(item)

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    report = {
        "project_id": PROJECT_ID,
        "service_accounts_inspected": len(results),
        "results": results,
        "iam_changes_performed": False,
    }

    OUTPUT_FILE.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    print("\n========== INSPECTION SUMMARY ==========")

    for item in results:
        print(
            f"{item['service_account']} | "
            f"Status: {item['status']} | "
            f"Sensitive role bindings: "
            f"{len(item['sensitive_role_bindings'])}"
        )

    print(f"\nReport generated: {OUTPUT_FILE.resolve()}")
    print("No IAM changes performed.")


if __name__ == "__main__":
    main()
