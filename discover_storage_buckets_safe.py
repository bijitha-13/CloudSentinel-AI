import logging
import google.auth

from google.cloud import asset_v1
from google.auth.transport.requests import Request

from google.api_core.exceptions import (
    Forbidden,
    Unauthorized,
    NotFound,
    GoogleAPICallError
)


# Configure logging
logging.basicConfig(
    filename="cloudsentinel.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)


# GCP project ID
from project_config import PROJECT_ID


try:


    # Authenticate with Google Cloud
    credentials, project = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )

    # Refresh credentials
    credentials.refresh(Request())

    logging.info("Google Cloud authentication successful.")

    # Create Cloud Asset Inventory client
    client = asset_v1.AssetServiceClient(
        credentials=credentials
    )

    # Prepare bucket discovery request
    request = asset_v1.ListAssetsRequest(
        parent=f"projects/{PROJECT_ID}",
        asset_types=["storage.googleapis.com/Bucket"],
        content_type=asset_v1.ContentType.RESOURCE,
        page_size=100
    )

    # Fetch storage buckets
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

    logging.info(
        "Storage bucket discovery completed. Total buckets: %s",
        count
    )


except Forbidden as error:
    logging.error("Permission denied: %s", error)
    print("ERROR: Permission denied. Check service account IAM roles.")


except Unauthorized as error:
    logging.error("Authentication failed: %s", error)
    print("ERROR: Authentication failed. Check GCP credentials.")


except NotFound as error:
    logging.error("Requested resource not found: %s", error)
    print("ERROR: Requested GCP resource was not found.")


except GoogleAPICallError as error:
    logging.error("Google Cloud API error: %s", error)
    print("ERROR: Google Cloud API request failed.")


except Exception as error:
    logging.exception("Unexpected error during asset discovery.")
    print("ERROR: An unexpected error occurred:", error)
