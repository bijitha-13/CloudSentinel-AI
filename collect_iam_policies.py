
import json
from datetime import datetime, timezone
from pathlib import Path

import google.auth
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError


from project_config import PROJECT_ID, READER_SERVICE_ACCOUNT
SERVICE_ACCOUNT = READER_SERVICE_ACCOUNT

REPORT_DIR = Path("reports")
REPORT_DIR.mkdir(exist_ok=True)

report = {
    "project_id": PROJECT_ID,
    "collection_time_utc": datetime.now(timezone.utc).isoformat(),
    "collection_method": "Google Cloud Python APIs",
    "project_iam_policy": {},
    "service_account_iam_policy": {},
}

# Use the existing Application Default Credentials.
# These are configured to impersonate the reader service account.
credentials, detected_project = google.auth.default()

print("Authenticated successfully.")
print("Detected project:", detected_project)
print("Target project:", PROJECT_ID)

# --------------------------------------------------
# 1. Collect project IAM policy
# --------------------------------------------------

print("\nCollecting project IAM policy...")

try:
    crm = build(
        "cloudresourcemanager",
        "v1",
        credentials=credentials,
        cache_discovery=False,
    )

    project_policy = crm.projects().getIamPolicy(
        resource=PROJECT_ID,
        body={
            "options": {
                "requestedPolicyVersion": 3
            }
        },
    ).execute()

    bindings = project_policy.get("bindings", [])

    report["project_iam_policy"] = {
        "status": "SUCCESS",
        "policy_version": project_policy.get("version"),
        "etag": project_policy.get("etag"),
        "total_bindings": len(bindings),
        "bindings": bindings,
        "audit_configs": project_policy.get("auditConfigs", []),
    }

    print("Project policy collected successfully.")
    print("Policy version:", project_policy.get("version"))
    print("Total bindings:", len(bindings))
    print("Audit configurations:", len(project_policy.get("auditConfigs", [])))

except HttpError as error:
    report["project_iam_policy"] = {
        "status": "FAILED",
        "error": str(error),
    }
    print("Project policy collection failed:", error)

# --------------------------------------------------
# 2. Collect reader service account IAM policy
# --------------------------------------------------

print("\nCollecting reader service account IAM policy...")

try:
    iam = build(
        "iam",
        "v1",
        credentials=credentials,
        cache_discovery=False,
    )

    service_account_resource = (
        f"projects/{PROJECT_ID}/serviceAccounts/{SERVICE_ACCOUNT}"
    )

    sa_policy = iam.projects().serviceAccounts().getIamPolicy(
    resource=service_account_resource,
    options_requestedPolicyVersion=3,
).execute()

    sa_bindings = sa_policy.get("bindings", [])

    report["service_account_iam_policy"] = {
        "status": "SUCCESS",
        "resource": service_account_resource,
        "policy_version": sa_policy.get("version"),
        "etag": sa_policy.get("etag"),
        "total_bindings": len(sa_bindings),
        "bindings": sa_bindings,
    }

    print("Service account policy collected successfully.")
    print("Policy version:", sa_policy.get("version"))
    print("Total bindings:", len(sa_bindings))

except HttpError as error:
    report["service_account_iam_policy"] = {
        "status": "FAILED",
        "resource": (
            f"projects/{PROJECT_ID}/serviceAccounts/{SERVICE_ACCOUNT}"
        ),
        "error": str(error),
    }

    print("Service account policy collection failed.")
    print("API response:", error)

# --------------------------------------------------
# 3. Save structured report
# --------------------------------------------------

output_file = REPORT_DIR / "iam_policy_collection_report.json"

with output_file.open("w", encoding="utf-8") as file:
    json.dump(report, file, indent=4)

print("\n========================================")
print("IAM POLICY COLLECTION SUMMARY")
print("========================================")

print(
    "Project policy:",
    report["project_iam_policy"].get("status")
)

print(
    "Service account policy:",
    report["service_account_iam_policy"].get("status")
)

print("Report saved to:", output_file)
print("========================================")
