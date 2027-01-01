from getpass import getpass
import requests

base_url = "http://127.0.0.1:8000"

email = input("Admin email: ").strip()
password = getpass("Admin password: ")

try:
    login = requests.post(
        f"{base_url}/api/v1/auth/token",
        json={"email": email, "password": password},
        timeout=15
    )
    print("Login HTTP status:", login.status_code)

    if login.status_code != 200:
        print("Login failed:", login.text)
        raise SystemExit(1)

    token = login.json()["access_token"]
    print("Admin authentication: PASS")

    response = requests.get(
        f"{base_url}/api/v1/assets",
        headers={"Authorization": f"Bearer {token}"},
        timeout=30
    )
    print("Assets API HTTP status:", response.status_code)

    if response.status_code != 200:
        print("Assets request failed:", response.text)
        raise SystemExit(1)

    data = response.json()
    print("Assets API: PASS")
    print("Project ID:", data.get("project_id"))
    print("Total assets:", data.get("total_assets"))
    print("Returned asset records:", len(data.get("assets", [])))

    if data.get("assets"):
        print("First asset fields:", list(data["assets"][0].keys()))

except requests.RequestException as exc:
    print("Connection error:", str(exc))
