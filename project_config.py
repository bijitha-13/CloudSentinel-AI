"""Shared configuration for CloudSentinel GCP scripts."""

import os
from pathlib import Path
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent

load_dotenv(ROOT_DIR / ".env")

PROJECT_ID = os.getenv("GOOGLE_CLOUD_PROJECT", "").strip()
READER_SERVICE_ACCOUNT = os.getenv(
    "CLOUDSENTINEL_READER_SERVICE_ACCOUNT", ""
).strip()

if not PROJECT_ID:
    raise RuntimeError(
        "GOOGLE_CLOUD_PROJECT is missing. Configure it in the project .env file."
    )


DEFAULT_COMPUTE_SERVICE_ACCOUNT = os.getenv(
    "CLOUDSENTINEL_DEFAULT_SERVICE_ACCOUNT", ""
).strip()

ORGANIZATION_ID = os.getenv(
    "CLOUDSENTINEL_ORGANIZATION_ID", ""
).strip()

ADMIN_EMAIL = os.getenv(
    "CLOUDSENTINEL_ADMIN_EMAIL", ""
).strip()
