
import json
from project_config import (PROJECT_ID, READER_SERVICE_ACCOUNT, DEFAULT_COMPUTE_SERVICE_ACCOUNT)
from pathlib import Path
from datetime import datetime, timezone

OUTPUT_FILE = Path("reports/service_account_inventory_console.json")

report = {
    "project_id": PROJECT_ID,
    "collection_method": "Google Cloud Console",
    "collection_time_utc": datetime.now(timezone.utc).isoformat(),
    "inventory_status": "CONSOLE_CONFIRMED",
    "service_account_count": 2,
    "service_accounts": [
        {
            "email": READER_SERVICE_ACCOUNT,
            "name": "cloudsentinel-reader",
            "status": "ENABLED",
            "user_managed_keys": "NONE_LISTED",
            "description": (
                "Read-only identity for CloudSentinel AI "
                "to inspect Google Cloud resources and security configurations."
            )
        },
        {
            "email": DEFAULT_COMPUTE_SERVICE_ACCOUNT,
            "name": "Compute Engine default service account",
            "status": "ENABLED",
            "user_managed_keys": "NONE_LISTED",
            "description": None
        }
    ],
    "python_api_collection": {
        "status": "FAILED",
        "http_status": 403,
        "missing_permission": "iam.serviceAccounts.list",
        "returned_accounts": 0
    },
    "changes_performed": False
}

OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

with OUTPUT_FILE.open("w", encoding="utf-8") as file:
    json.dump(report, file, indent=4)

print("========== CONSOLE INVENTORY EVIDENCE ==========")
print("Project:", report["project_id"])
print("Service accounts confirmed:", report["service_account_count"])
print("Reader service account: ENABLED")
print("Compute default service account: ENABLED")
print("User-managed keys: NONE LISTED")
print("Python API status: FAILED (403)")
print("Missing permission: iam.serviceAccounts.list")
print("Report generated:", OUTPUT_FILE.resolve())
print("No IAM changes performed.")
