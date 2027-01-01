import os
from pathlib import Path

from dotenv import load_dotenv


# Load local environment configuration.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
ENV_FILE = PROJECT_ROOT / ".env"

load_dotenv(dotenv_path=ENV_FILE, override=False)


JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

GOOGLE_CLOUD_PROJECT = os.getenv("GOOGLE_CLOUD_PROJECT")

if not GOOGLE_CLOUD_PROJECT:
    raise RuntimeError(
        "GOOGLE_CLOUD_PROJECT is missing. "
        "Configure it in the environment before starting the API."
    )

RAG_WORKER_URL = os.getenv(
    "RAG_WORKER_URL",
    "http://127.0.0.1:8001",
)


def get_jwt_secret() -> str:
    secret = os.environ.get("CLOUDSENTINEL_JWT_SECRET")

    if not secret or len(secret.encode("utf-8")) < 32:
        raise RuntimeError(
            "CLOUDSENTINEL_JWT_SECRET is missing or too short. "
            "Configure a secure secret before using authentication."
        )

    return secret