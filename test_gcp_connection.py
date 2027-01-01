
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
client = asset_v1.AssetServiceClient(credentials=credentials)

# Request a maximum of 5 cloud resources
request = asset_v1.ListAssetsRequest(
    parent=f"projects/{PROJECT_ID}",
    content_type=asset_v1.ContentType.RESOURCE,
    page_size=5
)

# Fetch cloud resources
assets = client.list_assets(request=request)

print("GCP connection: successful")
print("Project:", PROJECT_ID)
print("\nDiscovered resources:")

count = 0

for asset in assets:
    print("Resource:", asset.name)
    print("Asset type:", asset.asset_type)
    print("-" * 40)

    count += 1

    if count >= 5:
        break

print("Resources displayed:", count)
