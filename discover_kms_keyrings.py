
import google.auth
from google.cloud import kms

from project_config import PROJECT_ID
LOCATION_ID = "asia-south1"

print("CloudSentinel AI - KMS Key Ring Discovery")
print("=" * 60)

try:
    credentials, project = google.auth.default()

    client = kms.KeyManagementServiceClient(
        credentials=credentials
    )

    parent = (
        f"projects/{PROJECT_ID}/locations/{LOCATION_ID}"
    )

    print(f"GCP Project: {PROJECT_ID}")
    print(f"KMS Location: {LOCATION_ID}")
    print("Discovering KMS Key Rings...")
    print("-" * 60)

    keyrings = list(
        client.list_key_rings(
            request={"parent": parent}
        )
    )

    if not keyrings:
        print("No KMS Key Rings found in this location.")

    for keyring in keyrings:
        print(f"Key Ring: {keyring.name}")

    print("-" * 60)
    print(f"Total Key Rings discovered: {len(keyrings)}")
    print("KMS Key Ring discovery completed.")

except Exception as error:
    print("KMS Key Ring discovery failed.")
    print(f"Error: {error}")
