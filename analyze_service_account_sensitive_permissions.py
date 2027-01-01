
import json
from pathlib import Path
from datetime import datetime, timezone

import google.auth
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError


from project_config import PROJECT_ID, READER_SERVICE_ACCOUNT

ROLES = [
    "roles/browser",
    "roles/cloudasset.viewer",
    "roles/cloudkms.viewer",
    "roles/compute.networkViewer",
    "roles/logging.privateLogViewer"
]

OUTPUT_FILE = Path(
    "reports/service_account_sensitive_permissions.json"
)


def classify_permission(permission):
    p = permission.lower()
    categories = []

    if "setiampolicy" in p or "setiampolicy" in p:
        categories.append("IAM_POLICY_ADMINISTRATION")

    if (
        "serviceaccounts.create" in p
        or "serviceaccounts.delete" in p
        or "serviceaccounts.update" in p
        or "serviceaccounts.setiampolicy" in p
    ):
        categories.append("SERVICE_ACCOUNT_ADMINISTRATION")

    if any(term in p for term in [
        "getaccesstoken",
        "signblob",
        "signjwt",
        "actas"
    ]):
        categories.append("IMPERSONATION_OR_CREDENTIAL_ACCESS")

    if "serviceaccountkeys." in p:
        categories.append("SERVICE_ACCOUNT_KEY_MANAGEMENT")

    if any(term in p for term in [
        "encrypt",
        "decrypt",
        "rawencrypt",
        "rawdecrypt"
    ]):
        categories.append("CRYPTOGRAPHIC_OPERATIONS")

    if any(term in p for term in [
        "storage.objects.get",
        "storage.objects.list",
        "storage.objects.create",
        "storage.objects.delete"
    ]):
        categories.append("STORAGE_DATA_ACCESS")

    if any(term in p for term in [
        "logging.logentries.list",
        "logging.privatelogentries.list",
        "logging.views.access",
        "logging.queries.useprivate"
    ]):
        categories.append("SENSITIVE_LOG_ACCESS")

    if any(term in p for term in [
        "compute.instances.set",
        "compute.instances.create",
        "compute.instances.delete",
        "compute.firewalls.create",
        "compute.firewalls.update",
        "compute.firewalls.delete"
    ]):
        categories.append("COMPUTE_OR_NETWORK_ADMINISTRATION")

    if any(term in p for term in [
        "resourcemanager.projects.setiampolicy",
        "resourcemanager.organizations.setiampolicy"
    ]):
        categories.append("RESOURCE_HIERARCHY_IAM_ADMINISTRATION")

        if any(term in p for term in [
        "compute.instances.getscreenshot",
        "compute.instances.getserialportoutput",
        "compute.instances.getguestattributes"
    ]):
         categories.append("VM_DIAGNOSTIC_DATA_ACCESS")

    if any(term in p for term in [
        "cloudasset.assets.exportiamserviceaccountkeys",
        "cloudasset.assets.exportsecretmanagersecrets",
        "cloudasset.assets.exportiampolicy"
    ]):
        categories.append("SENSITIVE_ASSET_METADATA_EXPORT")

    return categories


def main():
    credentials, _ = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )

    iam = build(
        "iam",
        "v1",
        credentials=credentials,
        cache_discovery=False
    )

    results = {}
    total_permissions = 0
    total_candidates = 0

    print("========== SENSITIVE PERMISSION ASSESSMENT ==========")
    print("Project:", PROJECT_ID)

    for role_name in ROLES:
        print("\nInspecting:", role_name)

        try:
            role = iam.roles().get(
                name=role_name
            ).execute()

            permissions = role.get("includedPermissions", [])
            candidates = []

            for permission in permissions:
                categories = classify_permission(permission)

                if categories:
                    candidates.append({
                        "permission": permission,
                        "categories": categories
                    })

            results[role_name] = {
                "title": role.get("title"),
                "stage": role.get("stage"),
                "permission_count": len(permissions),
                "sensitive_candidates": candidates,
                "candidate_count": len(candidates),
                "all_permissions": permissions,
                "retrieval_status": "SUCCESS"
            }

            total_permissions += len(permissions)
            total_candidates += len(candidates)

            print("Role title:", role.get("title"))
            print("Permissions:", len(permissions))
            print("Sensitive candidates:", len(candidates))

            for item in candidates:
                print(
                    "  -",
                    item["permission"],
                    "|",
                    ", ".join(item["categories"])
                )

        except HttpError as error:
            results[role_name] = {
                "retrieval_status": "FAILED",
                "error": str(error)
            }
            print("Role retrieval failed:", error)

    report = {
        "project_id": PROJECT_ID,
        "service_account": READER_SERVICE_ACCOUNT,
        "collection_method": "Google Cloud IAM Roles API",
        "collection_time_utc": datetime.now(timezone.utc).isoformat(),
        "roles_inspected": len(ROLES),
        "total_permissions": total_permissions,
        "total_sensitive_candidates": total_candidates,
        "classification_note": (
            "Pattern-based candidate identification only. "
            "A candidate is not automatically excessive or exploitable. "
            "Review role purpose and actual project usage."
        ),
        "roles": results,
        "changes_performed": False
    }

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n========== ASSESSMENT SUMMARY ==========")
    print("Roles inspected:", len(ROLES))
    print("Permissions retrieved:", total_permissions)
    print("Sensitive candidates:", total_candidates)
    print("Report:", OUTPUT_FILE.resolve())
    print("No IAM changes performed.")


if __name__ == "__main__":
    main()
