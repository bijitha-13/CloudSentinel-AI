
import google.auth
from google.auth.transport.requests import Request
from google.cloud import asset_v1

# --------------------------------------------------
# 1. GCP configuration
# --------------------------------------------------

from project_config import PROJECT_ID
BUCKET_NAME = "cloudsentinel-ai-test-517019"

# --------------------------------------------------
# 2. Authenticate
# --------------------------------------------------

credentials, project = google.auth.default(
    scopes=["https://www.googleapis.com/auth/cloud-platform"]
)

credentials.refresh(Request())

# --------------------------------------------------
# 3. Create Cloud Asset Inventory client
# --------------------------------------------------

client = asset_v1.AssetServiceClient(
    credentials=credentials
)

# --------------------------------------------------
# 4. Request live bucket resource information
# --------------------------------------------------

request = asset_v1.ListAssetsRequest(
    parent=f"projects/{PROJECT_ID}",
    asset_types=["storage.googleapis.com/Bucket"],
    content_type=asset_v1.ContentType.RESOURCE,
    page_size=100
)

print("CloudSentinel AI - Storage Encryption Assessment")
print("=" * 65)

bucket_count = 0

for asset in client.list_assets(request=request):

    configuration = asset.resource.data

    bucket_name = configuration.get("name", "")

    if bucket_name != BUCKET_NAME:
        continue

    bucket_count += 1

    encryption = configuration.get("encryption", {})

    # Check default encryption key
    default_kms_key = encryption.get("defaultKmsKeyName")

    print("\nBucket:", bucket_name)
    print("\nDefault Encryption:")

    if default_kms_key:
        print("Encryption type: Customer-managed (CMEK)")
        print("KMS key:", default_kms_key)
    else:
        print("Encryption type: Google-managed")
        print("Default customer-managed KMS key: Not configured")

    # Check encryption enforcement rules
    enforcement_rules = [
        (
            "Google-managed keys",
            "googleManagedEncryptionEnforcementConfig"
        ),
        (
            "Cloud KMS keys",
            "customerManagedEncryptionEnforcementConfig"
        ),
        (
            "Customer-supplied keys",
            "customerSuppliedEncryptionEnforcementConfig"
        )
    ]

    print("\nEncryption Enforcement Rules:")

    for label, field in enforcement_rules:

        rule = encryption.get(field, {})

        restriction = rule.get(
            "restrictionMode",
            "NotRestricted"
        )

        if restriction == "NotRestricted":
            status = "ALLOWED"
        elif restriction == "FullyRestricted":
            status = "RESTRICTED"
        else:
            status = "UNKNOWN"

        print(f"{label}: {status}")

if bucket_count == 0:
    print("\nTarget bucket was not found.")

print("\n" + "=" * 65)
print("Total matching buckets assessed:", bucket_count)
print("Storage encryption assessment completed.")
