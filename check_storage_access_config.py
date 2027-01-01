
import json
import google.auth
from google.auth.transport.requests import Request
from google.cloud import asset_v1

# --------------------------------------------------
# 1. GCP project configuration
# --------------------------------------------------

from project_config import PROJECT_ID
# --------------------------------------------------
# 2. Classify IAM roles
# --------------------------------------------------

def classify_access(role, principal):

    # Public identities
    if principal in [
        "allUsers",
        "allAuthenticatedUsers"
    ]:
        return "PUBLIC ACCESS"

    # Powerful legacy storage roles
    if role in [
        "roles/storage.legacyBucketOwner",
        "roles/storage.legacyObjectOwner"
    ]:
        return "HIGH PRIVILEGE"

    # Read-oriented legacy storage roles
    if role in [
        "roles/storage.legacyBucketReader",
        "roles/storage.legacyObjectReader"
    ]:
        return "READ-ORIENTED"

    # Service identities
    if (
        "gserviceaccount.com" in principal
        or "serviceAgent" in role
    ):
        return "SERVICE IDENTITY"

    return "OTHER"

# --------------------------------------------------
# 3. Authenticate to Google Cloud
# --------------------------------------------------

credentials, project = google.auth.default(
    scopes=["https://www.googleapis.com/auth/cloud-platform"]
)

credentials.refresh(Request())

# --------------------------------------------------
# 4. Create Cloud Asset Inventory client
# --------------------------------------------------

client = asset_v1.AssetServiceClient(
    credentials=credentials
)

# --------------------------------------------------
# 5. Load discovered bucket configuration
# --------------------------------------------------

with open(
    "data/discovered_assets.json",
    "r",
    encoding="utf-8"
) as file:

    discovered_data = json.load(file)

print("CloudSentinel AI - Storage Access Configuration Assessment")
print("=" * 70)

# --------------------------------------------------
# 6. Request bucket IAM policies
# --------------------------------------------------

request = asset_v1.ListAssetsRequest(
    parent=f"projects/{PROJECT_ID}",
    asset_types=["storage.googleapis.com/Bucket"],
    content_type=asset_v1.ContentType.IAM_POLICY,
    page_size=100
)

bucket_count = 0

# Summary counters
access_summary = {
    "HIGH PRIVILEGE": 0,
    "READ-ORIENTED": 0,
    "SERVICE IDENTITY": 0,
    "PUBLIC ACCESS": 0,
    "OTHER": 0
}

for asset in client.list_assets(request=request):

    bucket_count += 1

    bucket_name = asset.name.split("/")[-1]

    print("\nBucket:", bucket_name)
    print("-" * 70)

    # --------------------------------------------------
    # 7. Read saved bucket configuration
    # --------------------------------------------------

    configuration = next(
        (
            item["configuration"]
            for item in discovered_data["storage_buckets"]
            if item["configuration"].get("name") == bucket_name
        ),
        {}
    )

    iam_config = configuration.get("iamConfiguration", {})

    ubla = iam_config.get(
        "uniformBucketLevelAccess", {}
    ).get("enabled", False)

    pap = iam_config.get(
        "publicAccessPrevention", "unknown"
    )

    print("Uniform Bucket-Level Access:", ubla)
    print("Public Access Prevention:", pap)

    # --------------------------------------------------
    # 8. Classify IAM roles and principals
    # --------------------------------------------------

    print("\nIAM Access Classification:")

    if asset.iam_policy and asset.iam_policy.bindings:

        for binding in asset.iam_policy.bindings:

            for member in binding.members:

                category = classify_access(
                    binding.role,
                    member
                )

                access_summary[category] += 1

                print("\nRole:", binding.role)
                print("Principal:", member)
                print("Access Category:", category)

    else:

        print("No IAM policy bindings returned.")

    # --------------------------------------------------
    # 9. Evaluate bucket security configuration
    # --------------------------------------------------

    print("\nAccess Configuration Assessment:")

    if ubla:
        print("PASS: Uniform Bucket-Level Access is enabled.")
    else:
        print("REVIEW: Uniform Bucket-Level Access is not enabled.")

    if pap == "enforced":
        print("PASS: Public Access Prevention is enforced.")
    else:
        print(
            "REVIEW: Public Access Prevention is not confirmed as enforced."
        )

# --------------------------------------------------
# 10. Display access classification summary
# --------------------------------------------------

print("\n" + "=" * 70)
print("IAM ACCESS CLASSIFICATION SUMMARY")

for category, count in access_summary.items():
    print(f"{category}: {count}")

print("\nTotal buckets assessed:", bucket_count)
print("Storage access configuration assessment completed.")
