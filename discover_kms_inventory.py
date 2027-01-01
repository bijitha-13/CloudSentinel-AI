
import google.auth
from google.auth.transport.requests import Request
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from project_config import PROJECT_ID
print("CloudSentinel AI - KMS Inventory Assessment")
print("=" * 65)

try:
    # Step 1: Authenticate using existing ADC impersonation
    credentials, project = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )

    credentials.refresh(Request())

    print("Google Cloud authentication successful.")

    # Step 2: Create KMS Inventory API client
    kms_inventory = build(
        "kmsinventory",
        "v1",
        credentials=credentials,
        cache_discovery=False
    )

    print("KMS Inventory API client initialized.")

    # Step 3: Request cryptographic keys
    request = kms_inventory.projects().cryptoKeys().list(
        parent=f"projects/{PROJECT_ID}",
        pageSize=1000
    )

    total_keys = 0
    page_number = 1

    while request is not None:
        response = request.execute()

        keys = response.get("cryptoKeys", [])

        print(f"\nPage {page_number}: {len(keys)} keys")

        for key in keys:
            total_keys += 1

            print("\nKey name:", key.get("name", "Not available"))
            print("Purpose:", key.get("purpose", "Not available"))
            print("Created:", key.get("createTime", "Not available"))
            print(
                "Rotation period:",
                key.get("rotationPeriod", "Not configured")
            )
            print(
                "Next rotation:",
                key.get("nextRotationTime", "Not configured")
            )

            version_template = key.get("versionTemplate", {})
            print(
                "Protection level:",
                version_template.get(
                    "protectionLevel", "Not available"
                )
            )

            primary = key.get("primary", {})
            if primary:
                print(
                    "Primary key version state:",
                    primary.get("state", "Not available")
                )
            else:
                print("Primary key version: Not available")

        # Step 4: Retrieve the next page, if available
        request = kms_inventory.projects().cryptoKeys().list_next(
            previous_request=request,
            previous_response=response
        )

        page_number += 1

    print("\n" + "=" * 65)
    print("KMS INVENTORY SUMMARY")
    print("Total cryptographic keys discovered:", total_keys)

    if total_keys == 0:
        print("No cryptographic keys returned by the inventory API.")
    else:
        print("Cryptographic key inventory retrieved successfully.")

    print("KMS inventory assessment completed.")

except HttpError as error:
    print("\nGoogle Cloud API error:", error)

except Exception as error:
    print("\nUnexpected error:", error)

print("=" * 65)
