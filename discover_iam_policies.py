import google.auth
from google.cloud import resourcemanager_v3
from google.iam.v1 import iam_policy_pb2
from google.auth.transport.requests import Request

# Google Cloud project ID
from project_config import PROJECT_ID
# Get Application Default Credentials
credentials, project = google.auth.default(
    scopes=["https://www.googleapis.com/auth/cloud-platform"]
)

# Refresh temporary credentials
credentials.refresh(Request())

# Create Resource Manager API client
client = resourcemanager_v3.ProjectsClient(
    credentials=credentials
)

# Prepare IAM policy request
request = iam_policy_pb2.GetIamPolicyRequest(
    resource=f"projects/{PROJECT_ID}"
)

# Fetch IAM policy
policy = client.get_iam_policy(request=request)

print("CloudSentinel AI - IAM Policy Discovery")
print("-" * 50)

# Display IAM roles and their members
for binding in policy.bindings:
    print("Role:", binding.role)

    for member in binding.members:
        print("Member:", member)

    print("-" * 50)

print("IAM policy discovery completed.")