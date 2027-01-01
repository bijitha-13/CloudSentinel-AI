
import google.auth
from google.cloud import asset_v1
from google.api_core.exceptions import (
    Forbidden,
    PermissionDenied,
    GoogleAPICallError
)

from project_config import PROJECT_ID
ASSET_TYPES = [
    "cloudkms.googleapis.com/KeyRing",
    "cloudkms.googleapis.com/CryptoKey"
]

print("CloudSentinel AI - Cloud KMS Resource Discovery")
print("=" * 60)

try:
    credentials, project = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )

    credentials.refresh(
        __import__("google.auth.transport.requests", fromlist=["Request"]).Request()
    )

    print("Google Cloud authentication successful.")

    client = asset_v1.AssetServiceClient(
        credentials=credentials
    )

    for asset_type in ASSET_TYPES:
        print("\nChecking:", asset_type)
        print("-" * 60)

        request = asset_v1.ListAssetsRequest(
            parent=f"projects/{PROJECT_ID}",
            asset_types=[asset_type],
            content_type=asset_v1.ContentType.RESOURCE,
            page_size=100
        )

        total = 0

        for asset in client.list_assets(request=request):
            total += 1
            print("Resource name:", asset.name)
            print("Asset type:", asset.asset_type)

        print("Total discovered:", total)

    print("\nKMS resource discovery completed.")

except (Forbidden, PermissionDenied) as error:
    print("ERROR: Permission denied.")
    print("Details:", error)

except GoogleAPICallError as error:
    print("ERROR: Google Cloud API request failed.")
    print("Details:", error)

except Exception as error:
    print("ERROR: Unexpected issue.")
    print("Details:", error)

print("=" * 60)
