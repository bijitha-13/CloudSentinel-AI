
import google.auth
from google.cloud import kms

from project_config import PROJECT_ID
LOCATION_ID = "asia-south1"
KEYRING_ID = "cloudsentinel-test-keyring"
CRYPTO_KEY_ID = "cloudsentinel-test-key"

PLAINTEXT = "CloudSentinel AI security test"

print("CloudSentinel AI - KMS Encryption Test")
print("=" * 60)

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

    print(f"\nCryptographic Key: {key_name}")

    # Convert readable text into bytes
    plaintext_bytes = PLAINTEXT.encode("utf-8")

    print(f"\nOriginal Plaintext: {PLAINTEXT}")

    # Encrypt the plaintext using Cloud KMS
    response = client.encrypt(
        request={
            "name": key_name,
            "plaintext": plaintext_bytes
        }
    )

    ciphertext = response.ciphertext

    print("\nENCRYPTION RESULT")
    print("-" * 60)
    print("Encryption successful.")
    print(f"Ciphertext length: {len(ciphertext)} bytes")
    print(f"Ciphertext: {ciphertext.hex()}")

except Exception as error:
    print("\nKMS encryption failed.")
    print(f"Error: {error}")
