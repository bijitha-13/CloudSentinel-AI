
import google.auth
from google.cloud import kms

from project_config import PROJECT_ID
LOCATION_ID = "asia-south1"
KEYRING_ID = "cloudsentinel-test-keyring"
CRYPTO_KEY_ID = "cloudsentinel-test-key"

print("CloudSentinel AI - KMS Key IAM Assessment")
print("=" * 65)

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

    policy = client.get_iam_policy(
        request={"resource": key_name}
    )

    print("\nCryptographic Key:")
    print(key_name)

    print("\nIAM POLICY DETAILS")
    print("-" * 65)

    if not policy.bindings:
        print("No IAM bindings returned for this key.")
    else:
        for binding in policy.bindings:
            print(f"\nRole: {binding.role}")

            for member in binding.members:
                print(f"  Principal: {member}")

    print("\n" + "=" * 65)
    print("KMS KEY IAM ASSESSMENT SUMMARY")
    print("=" * 65)
    print(f"Total IAM role bindings: {len(policy.bindings)}")

    print("\nKMS key IAM assessment completed.")

except Exception as error:
    print("\nKMS key IAM assessment failed.")
    print(f"Error: {error}")
