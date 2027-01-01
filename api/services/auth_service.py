import secrets
import sqlite3
from datetime import datetime, timezone

from pwdlib import PasswordHash

from api.core.database import get_connection


password_hasher = PasswordHash.recommended()

VALID_ROLES = {
    "viewer",
    "analyst",
    "approver",
    "admin",
}


def hash_password(password: str) -> str:
    if not isinstance(password, str) or not 12 <= len(password) <= 128:
        raise ValueError("Password must contain 12–128 characters.")

    return password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return password_hasher.verify(password, password_hash)
    except Exception:
        return False


def create_user(email: str, password: str, role: str):
    email = email.strip().lower()

    if not email or len(email) > 254 or "@" not in email:
        raise ValueError("A valid email address is required.")

    if role not in VALID_ROLES:
        raise ValueError("Invalid user role.")

    hashed_password = hash_password(password)

    user = {
        "user_id": secrets.token_urlsafe(24),
        "email": email,
        "password_hash": hashed_password,
        "role": role,
        "is_active": 1,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    try:
        with get_connection() as connection:
            connection.execute(
                """
                INSERT INTO users (
                    user_id,
                    email,
                    password_hash,
                    role,
                    is_active,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    user["user_id"],
                    user["email"],
                    user["password_hash"],
                    user["role"],
                    user["is_active"],
                    user["created_at"],
                ),
            )
    except sqlite3.IntegrityError:
        raise ValueError("A user with this email already exists.")

    return {
        "user_id": user["user_id"],
        "email": user["email"],
        "role": user["role"],
        "is_active": True,
    }


def get_user_by_email(email: str):
    with get_connection() as connection:
        user = connection.execute(
            """
            SELECT user_id, email, password_hash, role,
                   is_active, created_at
            FROM users
            WHERE email = ?
            """,
            (email.strip().lower(),),
        ).fetchone()

    return dict(user) if user else None


def get_user_by_id(user_id: str):
    with get_connection() as connection:
        user = connection.execute(
            """
            SELECT user_id, email, role, is_active, created_at
            FROM users
            WHERE user_id = ?
            """,
            (user_id,),
        ).fetchone()

    return dict(user) if user else None


def authenticate_user(email: str, password: str):
    user = get_user_by_email(email)

    if not user or not user["is_active"]:
        return None

    if not verify_password(password, user["password_hash"]):
        return None

    return {
        "user_id": user["user_id"],
        "email": user["email"],
        "role": user["role"],
        "is_active": True,
    }