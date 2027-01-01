
import google.auth
from google.cloud import kms

from project_config import PROJECT_ID

print("CloudSentinel AI - KMS Connection Test")
print("=" * 50)

try:
    credentials, project = google.auth.default()

    print("Google Cloud authentication successful.")
    print(f"Detected project: {project}")
    print(f"Credentials type: {type(credentials).__name__}")

    client = kms.KeyManagementServiceClient(
        credentials=credentials
    )

    print("Cloud KMS client initialized successfully.")
    print("KMS connection test completed.")

except Exception as error:
    print("KMS connection test failed.")
    print(f"Error: {error}")
