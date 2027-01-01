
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

# Define Compute and Network asset types
asset_types = [
    "compute.googleapis.com/Instance",
    "compute.googleapis.com/Network",
    "compute.googleapis.com/Subnetwork",
    "compute.googleapis.com/Firewall"
]

# Prepare asset discovery request
request = asset_v1.ListAssetsRequest(
    parent=f"projects/{PROJECT_ID}",
    asset_types=asset_types,
    content_type=asset_v1.ContentType.RESOURCE,
    page_size=100
)

# Fetch Compute and Network resources
assets = client.list_assets(request=request)

print("CloudSentinel AI - Compute and Network Discovery")
print("-" * 55)

count = 0

for asset in assets:
    print("Resource:", asset.name)
    print("Asset Type:", asset.asset_type)
    print("-" * 55)

    count += 1

print("Total Compute and Network resources discovered:", count)
