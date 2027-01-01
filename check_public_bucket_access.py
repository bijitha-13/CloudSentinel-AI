
import google.auth
from google.auth.transport.requests import Request
from google.cloud import asset_v1

# Google Cloud project details
from project_config import PROJECT_ID
# Get Application Default Credentials
credentials, project = google.auth.default(
    scopes=["https://www.googleapis.com/auth/cloud-platform"]
)

credentials.refresh(Request())

# Create Cloud Asset Inventory client
client = asset_v1.AssetServiceClient(
    credentials=credentials
)

print("CloudSentinel AI - Public Storage Access Assessment")
print("=" * 65)

# --------------------------------------------------
# 1. Read previously discovered bucket configurations
# --------------------------------------------------

import json

with open("data/discovered_assets.json", "r", encoding="utf-8") as file:
    discovered_data = json.load(file)

bucket_configurations = {}

for bucket in discovered_data["storage_buckets"]:

    configuration = bucket["configuration"]

    bucket_name = configuration.get("name")

    iam_configuration = configuration.get(
        "iamConfiguration", {}
    )

    bucket_configurations[bucket_name] = {
        "public_access_prevention": iam_configuration.get(
            "publicAccessPrevention", "unknown"
        ),
        "uniform_bucket_level_access": iam_configuration.get(
            "uniformBucketLevelAccess", {}
        ).get("enabled", False)
    }

# --------------------------------------------------
# 2. Retrieve bucket IAM policies
# --------------------------------------------------

request = asset_v1.ListAssetsRequest(
    parent=f"projects/{PROJECT_ID}",
    asset_types=["storage.googleapis.com/Bucket"],
    content_type=asset_v1.ContentType.IAM_POLICY,
    page_size=100
)

bucket_count = 0

for asset in client.list_assets(request=request):

    bucket_count += 1

    bucket_name = asset.name.split("/")[-1]

    settings = bucket_configurations.get(bucket_name, {})

    pap = settings.get("public_access_prevention", "unknown")

    ubla = settings.get(
        "uniform_bucket_level_access", False
    )

    public_members = []

    print("\nBucket:", bucket_name)
    print("-" * 65)

    # --------------------------------------------------
    # 3. Inspect public IAM principals
    # --------------------------------------------------

    if asset.iam_policy:

        for binding in asset.iam_policy.bindings:

            for member in binding.members:

                if member in (
                    "allUsers",
                    "allAuthenticatedUsers"
                ):
                    public_members.append(member)

    print("Public IAM principals:", public_members or "None")
    print("Public Access Prevention:", pap)
    print("Uniform Bucket-Level Access:", ubla)

    # --------------------------------------------------
    # 4. Evaluate public access protection
    # --------------------------------------------------

    print("\nSecurity Assessment:")

    if pap == "enforced":

        if public_members:
            print(
                "PROTECTED: Public Access Prevention is enforced. "
                "Broad IAM principals are present but public access "
                "is blocked by this setting."
            )
        else:
            print(
                "SECURE AGAINST PUBLIC ACCESS: No broad public "
                "principals detected and Public Access Prevention "
                "is enforced."
            )

    elif public_members:

        print(
            "HIGH RISK: Broad public IAM principals detected "
            "and Public Access Prevention is not confirmed as enforced."
        )

    elif pap == "unknown":

        print(
            "INCONCLUSIVE: Public Access Prevention setting "
            "could not be confirmed."
        )

    else:

        print(
            "NO PUBLIC IAM BINDING DETECTED: No broad public "
            "principals found. Public Access Prevention is not "
            "confirmed as enforced."
        )

    if ubla:
        print("Access Control: Uniform bucket-level access enabled.")
    else:
        print("Access Control: Uniform bucket-level access not enabled.")

print("\n" + "=" * 65)
print("Total buckets assessed:", bucket_count)
print("Public storage access assessment completed.")
