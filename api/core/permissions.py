from fastapi import Depends, HTTPException, status

from api.core.security import get_current_user


ROLE_PERMISSIONS = {
    "viewer": {
        "assets.read",
        "assessments.read",
        "iam.read",
        "remediation.read",
    },
    "analyst": {
        "assets.read",
        "assessments.read",
        "iam.read",
        "remediation.read",
        "ai.explain",
        "remediation.verify",
    },
    "approver": {
        "assets.read",
        "assessments.read",
        "iam.read",
        "remediation.read",
        "ai.explain",
        "remediation.verify",
        "remediation.approve",
    },
    "admin": {
        "assets.read",
        "assessments.read",
        "iam.read",
        "remediation.read",
        "ai.explain",
        "remediation.verify",
        "remediation.approve",
        "users.manage",
    },
}


def require_permission(permission: str):
    def permission_checker(
        current_user: dict = Depends(get_current_user),
    ):
        role = current_user["role"]
        allowed_permissions = ROLE_PERMISSIONS.get(role, set())

        if permission not in allowed_permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to perform this action.",
            )

        return current_user

    return permission_checker