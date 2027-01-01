import os
import requests

API_BASE_URL = os.getenv(
    "CLOUDSENTINEL_API_URL",
    "http://127.0.0.1:8000"
).rstrip("/")


def login(email: str, password: str) -> str:
    response = requests.post(
        f"{API_BASE_URL}/api/v1/auth/token",
        json={"email": email, "password": password},
        timeout=15,
    )
    response.raise_for_status()
    return response.json()["access_token"]


def get_assets(token: str) -> dict:
    response = requests.get(
        f"{API_BASE_URL}/api/v1/assets",
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()

def get_assessments(token: str) -> dict:
    response = requests.get(
        f"{API_BASE_URL}/api/v1/assessments",
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()


def get_iam_analysis(token: str) -> dict:
    response = requests.get(
        f"{API_BASE_URL}/api/v1/iam/analysis",
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()


def get_iam_policies(token: str) -> dict:
    response = requests.get(
        f"{API_BASE_URL}/api/v1/iam/policies",
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()


def get_iam_permissions(token: str) -> dict:
    response = requests.get(
        f"{API_BASE_URL}/api/v1/iam/permissions",
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()


def get_iam_recommendations(token: str) -> dict:
    response = requests.get(
        f"{API_BASE_URL}/api/v1/iam/recommendations",
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()


def get_default_service_account(token: str) -> dict:
    response = requests.get(
        f"{API_BASE_URL}/api/v1/iam/default-service-account",
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()



def explain_question(
    token: str,
    question: str,
    top_k: int = 5,
    retrieval_query: str | None = None,
) -> dict:
    payload = {
        "question": question,
        "top_k": top_k,
        "retrieval_query": retrieval_query,
    }

    response = requests.post(
        f"{API_BASE_URL}/api/v1/ai/explain",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
        timeout=315,
    )

    response.raise_for_status()
    return response.json()


def get_remediation_proposals(token: str) -> dict:
    response = requests.get(
        f"{API_BASE_URL}/api/v1/remediation/proposals",
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()

def get_remediation_history(token: str) -> dict:
    response = requests.get(
        f"{API_BASE_URL}/api/v1/remediation/history",
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()


def get_remediation_dry_run(token: str) -> dict:
    response = requests.get(
        f"{API_BASE_URL}/api/v1/remediation/dry-run",
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()


def get_verification_records(token: str) -> dict:
    response = requests.get(
        f"{API_BASE_URL}/api/v1/remediation/verification-records",
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()
