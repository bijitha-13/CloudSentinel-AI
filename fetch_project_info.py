
import google.auth
from google.cloud import resourcemanager_v3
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

# Fetch project information
request = resourcemanager_v3.GetProjectRequest(
    name=f"projects/{PROJECT_ID}"
)

project_info = client.get_project(request=request)

# Display project information
print("GCP Project Information")
print("-" * 40)
print("Project ID:", project_info.project_id)
print("Project Number:", project_info.name.split("/")[-1])
print("Project Name:", project_info.display_name)
print("Project State:", project_info.state)
