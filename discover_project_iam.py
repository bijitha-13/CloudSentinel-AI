
import google.auth
from google.cloud import resourcemanager_v3
from google.iam.v1 import iam_policy_pb2

from project_config import PROJECT_ID
print("CloudSentinel AI - Project IAM Assessment")
print("=" * 65)

try:
    credentials, project = google.auth.default()

    print("Google Cloud authentication successful.")

    client = resourcemanager_v3.ProjectsClient(
        credentials=credentials
    )

    resource_name = f"projects/{PROJECT_ID}"

    request = iam_policy_pb2.GetIamPolicyRequest(
        resource=resource_name
    )

    policy = client.get_iam_policy(request=request)

    print(f"\nProject: {PROJECT_ID}")
    print("\nPROJECT IAM POLICY DETAILS")
    print("-" * 65)

    for binding in policy.bindings:
        print(f"\nRole: {binding.role}")

        for member in binding.members:
            print(f"  Principal: {member}")

    print("\n" + "=" * 65)
    print("PROJECT IAM ASSESSMENT SUMMARY")
    print("=" * 65)
    print(f"Total IAM role bindings: {len(policy.bindings)}")
    print("\nProject IAM assessment completed.")

except Exception as error:
    print("\nProject IAM assessment failed.")
    print(f"Error: {error}")
