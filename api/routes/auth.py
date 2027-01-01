import logging

from fastapi import APIRouter, Depends, HTTPException, status

from api.core.config import ACCESS_TOKEN_EXPIRE_MINUTES
from api.core.security import create_access_token, get_current_user
from api.schemas.auth import LoginRequest, TokenResponse, UserResponse
from api.services.auth_service import authenticate_user


logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/v1/auth",
    tags=["Authentication"],
)


@router.post("/token", response_model=TokenResponse)
def login(request: LoginRequest):
    try:
        user = authenticate_user(
            request.email,
            request.password,
        )

        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        token = create_access_token(user)

        return TokenResponse(
            access_token=token,
            expires_in=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        )

    except HTTPException:
        raise
    except Exception:
        logger.exception("Authentication request failed.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is unavailable.",
        )


@router.get("/me", response_model=UserResponse)
def get_my_profile(
    current_user: dict = Depends(get_current_user),
):
    return current_user