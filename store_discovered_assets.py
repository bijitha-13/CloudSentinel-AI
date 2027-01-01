
import json
import google.auth

from collections.abc import Mapping, Iterable
from datetime import datetime, timezone
from google.cloud import asset_v1, resourcemanager_v3
from google.iam.v1 import iam_policy_pb2
from google.auth.transport.requests import Request
from google.protobuf.json_format import MessageToDict


# Convert GCP resource data into JSON-compatible Python data
def make_json_safe(value):

    # Handle dictionary-like objects, including MapComposite
    if isinstance(value, Mapping):
        return {
            str(key): make_json_safe(item)
            for key, item in value.items()
        }

    # Handle Protocol Buffers messages
    elif hasattr(value, "DESCRIPTOR"):
        return make_json_safe(
            MessageToDict(
                value,
                preserving_proto_field_name=True
            )
        )

    # Handle lists, tuples and GCP repeated containers
    elif isinstance(value, Iterable) and not isinstance(
        value, (str, bytes, bytearray)
    ):
        return [
            make_json_safe(item)
            for item in value
        ]

    # Return ordinary values
    return value


# GCP project details
from project_config import PROJECT_ID
OUTPUT_FILE = "data/discovered_assets.json"


# Authenticate using service account impersonation
credentials, project = google.auth.default(
    scopes=["https://www.googleapis.com/auth/cloud-platform"]
)

credentials.refresh(Request())


# Create GCP clients
asset_client = asset_v1.AssetServiceClient(
    credentials=credentials
)

project_client = resourcemanager_v3.ProjectsClient(
    credentials=credentials
)


# Main inventory structure
discovered_data = {
    "discovery_metadata": {
        "project_id": PROJECT_ID,
        "collected_at": datetime.now(timezone.utc).isoformat()
    },
    "project_info": {},
    "storage_buckets": [],
    "iam_policies": [],
    "compute_instances": [],
    "networks": [],
    "subnetworks": [],
    "firewall_rules": []
}


# 1. Collect project information
project_info = project_client.get_project(
    request=resourcemanager_v3.GetProjectRequest(
        name=f"projects/{PROJECT_ID}"
    )
)

discovered_data["project_info"] = {
    "project_id": project_info.project_id,
    "project_number": project_info.name.split("/")[-1],
    "project_name": project_info.display_name,
    "project_state": int(project_info.state)
}


# 2. Collect project-level IAM policies
iam_request = iam_policy_pb2.GetIamPolicyRequest(
    resource=f"projects/{PROJECT_ID}"
)

policy = project_client.get_iam_policy(request=iam_request)

for binding in policy.bindings:
    discovered_data["iam_policies"].append({
        "role": binding.role,
        "members": list(binding.members)
    })


# 3. Define GCP resource types
resource_categories = {
    "storage_buckets": "storage.googleapis.com/Bucket",
    "compute_instances": "compute.googleapis.com/Instance",
    "networks": "compute.googleapis.com/Network",
    "subnetworks": "compute.googleapis.com/Subnetwork",
    "firewall_rules": "compute.googleapis.com/Firewall"
}


# 4. Discover and collect resources using pagination

for category, asset_type in resource_categories.items():

    print(f"\nDiscovering: {category}")

    request = asset_v1.ListAssetsRequest(
        parent=f"projects/{PROJECT_ID}",
        asset_types=[asset_type],
        content_type=asset_v1.ContentType.RESOURCE,
        page_size=100
    )

    total_count = 0
    page_number = 1

    while True:

        # Request the current page
        response = asset_client.list_assets(
            request=request
        )

        print(
            f"Page {page_number}: "
            f"{len(response.assets)} assets"
        )

        # Process assets returned in this page
        for asset in response.assets:

            resource_data = {}

            if asset.resource and asset.resource.data:
                resource_data = make_json_safe(
                    asset.resource.data
                )

            discovered_data[category].append({
                "resource_name": asset.name,
                "asset_type": asset.asset_type,
                "configuration": resource_data
            })

            total_count += 1

        # Stop if no more pages are available
        if not response.next_page_token:
            break

        # Use the token to request the next page
        request.page_token = response.next_page_token

        page_number += 1

    print(f"Total {category} discovered: {total_count}")


# 5. Save discovered information as JSON
with open(OUTPUT_FILE, "w", encoding="utf-8") as json_file:
    json.dump(discovered_data, json_file, indent=4)


# 6. Display collection summary
print("CloudSentinel AI - Asset Storage")
print("-" * 45)
print("Project:", PROJECT_ID)
print("Project information: collected")

for category, resources in discovered_data.items():
    if isinstance(resources, list):
        print(f"{category}: {len(resources)}")

print("-" * 45)
print("Asset information saved successfully.")
print("Output file:", OUTPUT_FILE)
