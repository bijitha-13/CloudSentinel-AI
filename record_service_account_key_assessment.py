
import json
from pathlib import Path
from datetime import datetime, timezone

from project_config import (PROJECT_ID, READER_SERVICE_ACCOUNT, DEFAULT_COMPUTE_SERVICE_ACCOUNT)

service_accounts = [
    {
        "email": READER_SERVICE_ACCOUNT,
        "name": "cloudsentinel-reader",
        "status": "ENABLED",
        "user_managed_keys": "NONE_LISTED",
        "evidence_source": "Google Cloud Console - Keys tab",
    },
    {
        "email": DEFAULT_COMPUTE_SERVICE_ACCOUNT,
        "name": "Compute Engine default service account",
        "status": "ENABLED",
        "user_managed_keys": "NONE_LISTED",
        "evidence_source": "Google Cloud Console - Keys tab",
    },
]

report = {
    "project_id": PROJECT_ID,
    "assessment": "Service Account Key and Authentication Risk",
    "collected_at": datetime.now(timezone.utc).isoformat(),
    "service_accounts": service_accounts,
    "findings": [
        {
            "finding": "NO_USER_MANAGED_KEYS_LISTED",
            "severity": "INFORMATIONAL",
            "description": (
                "Neither service account displayed user-managed "
                "keys in the Google Cloud Console."
            ),
        },
        {
            "finding": "ALTERNATIVE_AUTHENTICATION_STILL_POSSIBLE",
            "severity": "INFORMATIONAL",
            "description": (
                "Absence of user-managed keys does not rule out "
                "Google-managed credentials or workload identity."
            ),
        },
    ],
    "iam_changes_performed": False,
    "evidence_method": "Console observations recorded by Python",
}

output = Path("reports/service_account_key_assessment.json")
output.parent.mkdir(parents=True, exist_ok=True)

output.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8",
)

print("========== SERVICE ACCOUNT KEY ASSESSMENT ==========")
print(f"Project: {PROJECT_ID}")

for account in service_accounts:
    print(f"\nService account: {account['name']}")
    print(f"Status: {account['status']}")
    print(f"User-managed keys: {account['user_managed_keys']}")

print("\nBoth accounts: NO USER-MANAGED KEYS LISTED")
print(f"Report generated: {output.resolve()}")
print("No IAM changes performed.")
