
import json
from pathlib import Path
from datetime import datetime, timezone

import google.auth
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from project_config import PROJECT_ID

OUTPUT_FILE = Path("reports/service_account_inventory.json")


def main():
    credentials, _ = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )

    iam_client = build(
        "iam",
        "v1",
        credentials=credentials,
        cache_discovery=False
    )

    report = {
        "project_id": PROJECT_ID,
        "collection_time_utc": datetime.now(timezone.utc).isoformat(),
        "collection_method": "Google Cloud IAM API v1",
        "read_only": True,
        "service_accounts": [],
        "status": "SUCCESS",
        "errors": []
    }

    try:
        response = iam_client.projects().serviceAccounts().list(
            name=f"projects/{PROJECT_ID}"
        ).execute()

        accounts = response.get("accounts", [])

        for account in accounts:
            item = {
                "email": account.get("email"),
                "name": account.get("displayName"),
                "unique_id": account.get("uniqueId"),
                "oauth2_client_id": account.get("oauth2ClientId"),
                "description": account.get("description"),
                "disabled": account.get("disabled", False),
                "status": (
                    "DISABLED"
                    if account.get("disabled", False)
                    else "ENABLED"
                ),
                "creation_time": account.get("createTime"),
                "key_status": "NOT_CHECKED_IN_THIS_STEP"
            }

            report["service_accounts"].append(item)

            print("\nService Account:", item["email"])
            print("Name:", item["name"])
            print("Status:", item["status"])
            print("Unique ID:", item["unique_id"])

        while response.get("nextPageToken"):
            response = iam_client.projects().serviceAccounts().list(
                name=f"projects/{PROJECT_ID}",
                pageToken=response["nextPageToken"]
            ).execute()

            for account in response.get("accounts", []):
                item = {
                    "email": account.get("email"),
                    "name": account.get("displayName"),
                    "unique_id": account.get("uniqueId"),
                    "oauth2_client_id": account.get("oauth2ClientId"),
                    "description": account.get("description"),
                    "disabled": account.get("disabled", False),
                    "status": (
                        "DISABLED"
                        if account.get("disabled", False)
                        else "ENABLED"
                    ),
                    "creation_time": account.get("createTime"),
                    "key_status": "NOT_CHECKED_IN_THIS_STEP"
                }

                report["service_accounts"].append(item)

                print("\nService Account:", item["email"])
                print("Name:", item["name"])
                print("Status:", item["status"])
                print("Unique ID:", item["unique_id"])

    except HttpError as error:
        report["status"] = "FAILED"
        report["errors"].append(str(error))
        print("\nIAM API error:", error)

    except Exception as error:
        report["status"] = "FAILED"
        report["errors"].append(str(error))
        print("\nError:", error)

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n========== SERVICE ACCOUNT INVENTORY ==========")
    print("Project:", PROJECT_ID)
    print("Collection status:", report["status"])
    print("Service accounts found:", len(report["service_accounts"]))
    print("Enabled:", sum(
        item["status"] == "ENABLED"
        for item in report["service_accounts"]
    ))
    print("Disabled:", sum(
        item["status"] == "DISABLED"
        for item in report["service_accounts"]
    ))
    print("Report generated:", OUTPUT_FILE.resolve())
    print("No IAM changes performed.")


if __name__ == "__main__":
    main()
