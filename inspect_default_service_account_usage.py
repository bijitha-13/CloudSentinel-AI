
import json
from pathlib import Path
from datetime import datetime, timezone

import google.auth
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from project_config import PROJECT_ID, DEFAULT_COMPUTE_SERVICE_ACCOUNT
DEFAULT_SA = DEFAULT_COMPUTE_SERVICE_ACCOUNT

OUTPUT_FILE = Path(
    "reports/default_service_account_usage.json"
)

SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]


def main():
    credentials, _ = google.auth.default(scopes=SCOPES)

    compute = build(
        "compute",
        "v1",
        credentials=credentials,
        cache_discovery=False,
    )

    matching_vms = []
    total_vms = 0
    errors = []

    print("========== DEFAULT SERVICE ACCOUNT USAGE ==========")
    print(f"Project: {PROJECT_ID}")

    try:
        request = compute.instances().aggregatedList(
            project=PROJECT_ID
        )

        while request is not None:
            response = request.execute()

            for scope, data in response.get(
                "items", {}
            ).items():

                instances = data.get("instances", [])

                for instance in instances:
                    total_vms += 1

                    service_accounts = [
                        account.get("email")
                        for account in instance.get(
                            "serviceAccounts", []
                        )
                    ]

                    uses_default = (
                        DEFAULT_SA in service_accounts
                    )

                    if uses_default:
                        matching_vms.append({
                            "name": instance.get("name"),
                            "zone": instance.get("zone"),
                            "status": instance.get("status"),
                            "service_accounts": service_accounts,
                        })

            request = compute.instances().aggregatedList_next(
                previous_request=request,
                previous_response=response,
            )

    except HttpError as error:
        errors.append({
            "http_status": error.resp.status,
            "message": str(error),
        })

        print(f"Compute API error: HTTP {error.resp.status}")

    if errors:
        status = "FAILED"
    else:
        status = "SUCCESS"

    report = {
        "project_id": PROJECT_ID,
        "assessment_time": datetime.now(
            timezone.utc
        ).isoformat(),
        "api_status": status,
        "total_vm_instances": total_vms,
        "default_service_account": DEFAULT_SA,
        "matching_vm_count": len(matching_vms),
        "matching_vms": matching_vms,
        "errors": errors,
        "console_observation": (
            "No VM rows displayed in Compute Engine Console"
        ),
        "iam_changes_performed": False,
    }

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    OUTPUT_FILE.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    print(f"API status: {status}")
    print(f"VM instances found: {total_vms}")
    print(
        "VMs using default service account: "
        f"{len(matching_vms)}"
    )

    for vm in matching_vms:
        print(
            f"{vm['name']} | {vm['zone']} | "
            f"{vm['status']}"
        )

    print(f"Report: {OUTPUT_FILE.resolve()}")
    print("No IAM changes performed.")


if __name__ == "__main__":
    main()
