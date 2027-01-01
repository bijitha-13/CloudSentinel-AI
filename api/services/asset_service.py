
import google.auth
from google.cloud import asset_v1
from google.protobuf.json_format import MessageToDict


from api.core.config import GOOGLE_CLOUD_PROJECT as PROJECT_ID

ASSET_TYPES = [
    "storage.googleapis.com/Bucket",
    "compute.googleapis.com/Instance",
    "compute.googleapis.com/Network",
    "compute.googleapis.com/Subnetwork",
    "compute.googleapis.com/Firewall",
]


def discover_assets(asset_type=None):
    if asset_type and asset_type not in ASSET_TYPES:
        raise ValueError("Unsupported asset type.")

    credentials, _ = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )

    client = asset_v1.AssetServiceClient(credentials=credentials)

    request = asset_v1.ListAssetsRequest(
        parent=f"projects/{PROJECT_ID}",
        asset_types=[asset_type] if asset_type else ASSET_TYPES,
        content_type=asset_v1.ContentType.RESOURCE,
        page_size=100,
    )

    results = []

    for asset in client.list_assets(request=request):
        results.append(
            MessageToDict(
                asset._pb,
                preserving_proto_field_name=True
            )
        )

    return {
        "project_id": PROJECT_ID,
        "total_assets": len(results),
        "assets": results,
    }
