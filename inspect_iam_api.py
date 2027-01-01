from getpass import getpass
from dashboard.api_client import login
import requests

email = input("Admin email: ").strip()
password = getpass("Admin password: ")

token = login(email, password)

headers = {"Authorization": f"Bearer {token}"}
base_url = "http://127.0.0.1:8000"

endpoints = [
    "/api/v1/iam/analysis",
    "/api/v1/iam/policies",
    "/api/v1/iam/permissions",
    "/api/v1/iam/recommendations",
    "/api/v1/iam/default-service-account",
]

for endpoint in endpoints:
    print(f"\n===== {endpoint} =====")
    response = requests.get(
        base_url + endpoint,
        headers=headers,
        timeout=30,
    )
    print("HTTP Status:", response.status_code)

    if response.ok:
        data = response.json()
        print("Response type:", type(data).__name__)

        if isinstance(data, dict):
            for key, value in data.items():
                if isinstance(value, list):
                    print(f"{key}: list with {len(value)} records")
                    if value:
                        print("First record fields:",
                              list(value[0].keys())
                              if isinstance(value[0], dict)
                              else type(value[0]).__name__)
                elif isinstance(value, dict):
                    print(f"{key}: dictionary fields {list(value.keys())}")
                else:
                    print(f"{key}: {value}")
        elif isinstance(data, list):
            print("Records:", len(data))
    else:
        print("Request failed:", response.text[:300])
