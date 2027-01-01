import google.auth

from google.cloud import asset_v1
from google.auth.transport.requests import Request


# GCP project ID
from project_config import PROJECT_ID
# Authenticate with Google Cloud
credentials, project = google.auth.default(
    scopes=["https://www.googleapis.com/auth/cloud-platform"]
)

# Refresh temporary credentials
credentials.refresh(Request())


# Create Cloud Asset Inventory client
client = asset_v1.AssetServiceClient(
    credentials=credentials
)

print("Google Cloud authentication successful.")

# Prepare the first page request
request = asset_v1.ListAssetsRequest(
    parent=f"projects/{PROJECT_ID}",
    asset_types=["storage.googleapis.com/Bucket"],
    content_type=asset_v1.ContentType.RESOURCE,
    page_size=1
)

# Initialize pagination variables
total_assets = 0
page_number = 1

print("\nCloudSentinel AI - Automatic Pagination")
print("-" * 45)

# Continue while another page is available
while True:

    # Request the current page
    response = client.list_assets(
        request=request
    )

    # Process assets in the current page
    page_count = len(response.assets)
    total_assets += page_count

    print(f"Page {page_number}: {page_count} assets")

    # Check whether another page exists
    if not response.next_page_token:
        break

    # Prepare the next page request
    request.page_token = response.next_page_token

    page_number += 1

print("-" * 45)
print("Total assets discovered:", total_assets)
print("Pagination completed.")