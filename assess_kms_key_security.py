
import google.auth
from google.cloud import kms

from project_config import PROJECT_ID
LOCATION_ID = "asia-south1"
KEYRING_ID = "cloudsentinel-test-keyring"
CRYPTO_KEY_ID = "cloudsentinel-test-key"

print("CloudSentinel AI - KMS Security Configuration Assessment")
print("=" * 70)

try:
    credentials, project = google.auth.default()

    print("Google Cloud authentication successful.")

    client = kms.KeyManagementServiceClient(
        credentials=credentials
    )

    key_name = (
        f"projects/{PROJECT_ID}/locations/{LOCATION_ID}"
        f"/keyRings/{KEYRING_ID}/cryptoKeys/{CRYPTO_KEY_ID}"
    )

    # Retrieve cryptographic key configuration
    crypto_key = client.get_crypto_key(
        request={"name": key_name}
    )

    print("\nKEY CONFIGURATION")
    print("-" * 70)

    print(f"Key Name: {crypto_key.name}")
    print(f"Purpose: {crypto_key.purpose.name}")
    print(f"Protection Level: {crypto_key.primary.protection_level.name}")
    print(f"Algorithm: {crypto_key.primary.algorithm.name}")

    # Rotation assessment
    rotation_days = (
        crypto_key.rotation_period.total_seconds() / 86400
        if crypto_key.rotation_period
        else 0
    )

    print("\nKEY ROTATION ASSESSMENT")
    print("-" * 70)

    print(f"Rotation Period: {rotation_days:.0f} days")
    print(f"Next Rotation: {crypto_key.next_rotation_time}")

    # Scheduled destruction assessment
    destruction_days = (
        crypto_key.destroy_scheduled_duration.total_seconds() / 86400
    )

    print("\nKEY DESTRUCTION CONFIGURATION")
    print("-" * 70)

    print(f"Scheduled Destruction Duration: {destruction_days:.0f} days")

    # Key version assessment
    versions = list(
        client.list_crypto_key_versions(
            request={"parent": key_name}
        )
    )

    primary_version = crypto_key.primary.name

    print("\nKEY VERSION ASSESSMENT")
    print("-" * 70)

    print(f"Total Versions: {len(versions)}")

    for version in versions:
        version_id = version.name.split("/")[-1]

        print(f"\nVersion ID: {version_id}")
        print(f"State: {version.state.name}")
        print(f"Primary: {version.name == primary_version}")

    enabled_versions = sum(
        1 for version in versions
        if version.state == kms.CryptoKeyVersion.CryptoKeyVersionState.ENABLED
    )

    print("\n" + "=" * 70)
    print("KMS SECURITY ASSESSMENT SUMMARY")
    print("=" * 70)

    print(f"Protection Level: {crypto_key.primary.protection_level.name}")
    print(f"Algorithm: {crypto_key.primary.algorithm.name}")
    print(f"Rotation Period: {rotation_days:.0f} days")
    print(f"Destruction Duration: {destruction_days:.0f} days")
    print(f"Total Key Versions: {len(versions)}")
    print(f"Enabled Key Versions: {enabled_versions}")

    print("\nKMS security configuration assessment completed.")

except Exception as error:
    print("\nKMS security assessment failed.")
    print(f"Error: {error}")
