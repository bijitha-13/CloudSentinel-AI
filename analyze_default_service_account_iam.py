
import json
from pathlib import Path
from datetime import datetime, timezone

from project_config import PROJECT_ID, DEFAULT_COMPUTE_SERVICE_ACCOUNT
DEFAULT_SA = DEFAULT_COMPUTE_SERVICE_ACCOUNT

INPUT_FILE = Path(
    "reports/iam_policy_collection_report.json"
)

OUTPUT_FILE = Path(
    "reports/default_service_account_iam_assessment.json"
)

BROAD_ROLES = {
    "roles/owner",
    "roles/editor",
    "roles/iam.serviceAccountAdmin",
    "roles/iam.serviceAccountTokenCreator",
    "roles/iam.serviceAccountUser",
}

def main():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(INPUT_FILE)

    with INPUT_FILE.open(
        "r", encoding="utf-8"
    ) as file:
        report = json.load(file)

    policy = report.get("project_iam_policy", {})

    if policy.get("status") != "SUCCESS":
        raise RuntimeError(
            "Project IAM policy collection was not successful."
        )

    bindings = policy.get("bindings", [])

    matching_bindings = []
    broad_role_bindings = []

    expected_member = f"serviceAccount:{DEFAULT_SA}"

    for binding in bindings:
        role = binding.get("role", "")
        members = binding.get("members", [])

        if expected_member in members:
            record = {
                "role": role,
                "members": members,
                "condition": binding.get("condition"),
            }

            matching_bindings.append(record)

            if role in BROAD_ROLES:
                broad_role_bindings.append(record)

    if matching_bindings:
        direct_binding_status = "FOUND"
    else:
        direct_binding_status = "NOT_FOUND"

    result = {
        "project_id": PROJECT_ID,
        "assessment_time": datetime.now(
            timezone.utc
        ).isoformat(),
        "service_account": DEFAULT_SA,
        "project_policy_status": "SUCCESS",
        "project_policy_version": policy.get(
            "policy_version"
        ),
        "total_project_bindings": len(bindings),
        "direct_project_bindings": matching_bindings,
        "direct_project_binding_status": (
            direct_binding_status
        ),
        "broad_role_bindings": broad_role_bindings,
        "resource_level_iam_policy": (
            "NOT_VERIFIED_HTTP_403"
        ),
        "inherited_organization_or_folder_access": (
            "NOT_VERIFIED"
        ),
        "iam_changes_performed": False,
    }

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    OUTPUT_FILE.write_text(
        json.dumps(result, indent=2),
        encoding="utf-8",
    )

    print(
        "========== DEFAULT SERVICE ACCOUNT IAM =========="
    )
    print(f"Project: {PROJECT_ID}")
    print(f"Project bindings inspected: {len(bindings)}")
    print(
        f"Direct project bindings: "
        f"{len(matching_bindings)}"
    )
    print(
        f"Broad role bindings: "
        f"{len(broad_role_bindings)}"
    )
    print(
        f"Direct binding status: "
        f"{direct_binding_status}"
    )
    print(
        "Resource-level policy: "
        "NOT VERIFIED (HTTP 403)"
    )
    print("Inherited access: NOT VERIFIED")
    print(f"Report: {OUTPUT_FILE.resolve()}")
    print("No IAM changes performed.")


if __name__ == "__main__":
    main()
