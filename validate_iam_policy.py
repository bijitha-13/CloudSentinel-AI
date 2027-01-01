
import google.auth
from googleapiclient.discovery import build

from project_config import PROJECT_ID
print("=" * 65)
print("CLOUDSENTINEL AI - IAM POLICY VALIDATION")
print("=" * 65)

# Step 1: Authenticate using Application Default Credentials
credentials, default_project = google.auth.default(
    scopes=["https://www.googleapis.com/auth/cloud-platform"]
)

print("\n1. AUTHENTICATION")
print("Default project:", default_project)
print("Credential type:", type(credentials).__name__)

# Step 2: Connect to Cloud Resource Manager API
crm_service = build(
    "cloudresourcemanager",
    "v1",
    credentials=credentials,
    cache_discovery=False
)

# Step 3: Retrieve IAM policy, requesting policy version 3
policy = crm_service.projects().getIamPolicy(
    resource=PROJECT_ID,
    body={
        "options": {
            "requestedPolicyVersion": 3
        }
    }
).execute()

bindings = policy.get("bindings", [])

print("\n2. POLICY INFORMATION")
print("Project:", PROJECT_ID)
print("Policy version:", policy.get("version"))
print("Total bindings:", len(bindings))

# Step 4: Validate each binding
print("\n3. BINDING VALIDATION")
print("-" * 65)

valid_count = 0

for index, binding in enumerate(bindings, start=1):
    role = binding.get("role")
    members = binding.get("members", [])
    condition = binding.get("condition")

    valid = bool(role and members)

    if valid:
        valid_count += 1

    print(f"\nBinding {index}")
    print("Role:", role)
    print("Principal count:", len(members))

    for member in members:
        print("Principal:", member)

    print("Condition:", condition if condition else "None")
    print("Validation:", "PASS" if valid else "CHECK REQUIRED")

# Step 5: Final summary
print("\n4. VALIDATION SUMMARY")
print("-" * 65)
print("Total bindings:", len(bindings))
print("Valid bindings:", valid_count)
print("Invalid bindings:", len(bindings) - valid_count)
print("Expected previous binding count: 9")
print("Binding count matches previous report:", len(bindings) == 9)

print("\nIAM POLICY VALIDATION FINISHED")
print("=" * 65)
