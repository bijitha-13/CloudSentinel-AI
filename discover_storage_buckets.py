
import google.auth
from google.cloud import asset_v1
from google.auth.transport.requests import Request

# Google Cloud project ID
from project_config import PROJECT_ID
# Get Application Default Credentials
credentials, project = google.auth.default(
    scopes=["https://www.googleapis.com/auth/cloud-platform"]
)

# Refresh temporary credentials
credentials.refresh(Request())

# Create Cloud Asset Inventory client
client = asset_v1.AssetServiceClient(
    credentials=credentials
)

# Prepare request to discover Cloud Storage buckets
request = asset_v1.ListAssetsRequest(
    parent=f"projects/{PROJECT_ID}",
    asset_types=["storage.googleapis.com/Bucket"],
    content_type=asset_v1.ContentType.RESOURCE,
    page_size=100
)

# Fetch Cloud Storage buckets
assets = client.list_assets(request=request)

print("CloudSentinel AI - Storage Bucket Discovery")
print("-" * 50)

count = 0

for asset in assets:
    print("Bucket Resource:", asset.name)
    print("Asset Type:", asset.asset_type)
    print("-" * 50)

    count += 1

print("Total buckets discovered:", count)
