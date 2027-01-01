from getpass import getpass
from collections import Counter
import requests

base = "http://127.0.0.1:8000"

email = input("Admin email: ").strip()
password = getpass("Admin password: ")

login = requests.post(
    f"{base}/api/v1/auth/token",
    json={"email": email, "password": password},
    timeout=15,
)
login.raise_for_status()
token = login.json()["access_token"]

response = requests.get(
    f"{base}/api/v1/assessments",
    headers={"Authorization": f"Bearer {token}"},
    timeout=30,
)
response.raise_for_status()
data = response.json()

print("\n===== ASSESSMENT SUMMARY =====")
for key, value in data["assessment_summary"].items():
    print(f"{key}: {value}")

print("\n===== SEVERITY COUNTS =====")
for severity, count in sorted(
    Counter(f.get("severity", "Unknown") for f in data["findings"]).items()
):
    print(f"{severity}: {count}")

print("\n===== SAMPLE FINDING =====")
if data["findings"]:
    finding = data["findings"][0]
    for key, value in finding.items():
        print(f"{key}: {value}")

