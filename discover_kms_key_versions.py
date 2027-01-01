
import google.auth
from google.cloud import kms

from project_config import PROJECT_ID
LOCATION_ID = "asia-south1"
KEYRING_ID = "cloudsentinel-test-keyring"
CRYPTO_KEY_ID = "cloudsentinel-test-key"

print("CloudSentinel AI - KMS Key Version Assessment")
print("=" * 60)

try:
    credentials, project = google.auth.default()

    print("Google Cloud authentication successful.")

    client = kms.KeyManagementServiceClient(
        credentials=credentials
    )

    crypto_key_name = (
        f"projects/{PROJECT_ID}/locations/{LOCATION_ID}"
        f"/keyRings/{KEYRING_ID}/cryptoKeys/{CRYPTO_KEY_ID}"
    )

    # Retrieve CryptoKey details
    crypto_key = client.get_crypto_key(
        request={"name": crypto_key_name}
    )

    primary_version_name = crypto_key.primary.name

    print(
    f"Scheduled destruction duration: "
    f"{crypto_key.destroy_scheduled_duration.total_seconds() / 86400:.0f} days"
)
    print(f"\nCryptographic Key: {crypto_key.name}")
    print(f"Primary Version: {primary_version_name}")

    # Discover individual key versions
    versions = list(
        client.list_crypto_key_versions(
            request={"parent": crypto_key_name}
        )
    )

    print(f"\nTotal versions discovered: {len(versions)}")
    print("-" * 60)

    for version in versions:

        print(f"\nVersion ID: {version.name.split('/')[-1]}")
        print(f"Full resource name: {version.name}")
        print(f"State: {version.state.name}")
        print(f"Algorithm: {version.algorithm.name}")
        print(f"Protection level: {version.protection_level.name}")
        print(f"Created on: {version.create_time}")
        print(f"Primary version: {version.name == primary_version_name}")

    print("\n" + "=" * 60)
    print("KMS KEY VERSION SUMMARY")
    print("=" * 60)

    print(f"Total versions: {len(versions)}")
    print(f"Primary version: {primary_version_name.split('/')[-1]}")

    enabled_versions = sum(
        1 for version in versions
        if version.state == kms.CryptoKeyVersion.CryptoKeyVersionState.ENABLED
    )

    print(f"Enabled versions: {enabled_versions}")

    print("\nKMS key version assessment completed.")

except Exception as error:
    print("\nKMS key version assessment failed.")
    print(f"Error: {error}")
