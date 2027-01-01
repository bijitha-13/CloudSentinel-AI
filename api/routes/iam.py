import logging

from fastapi import APIRouter, HTTPException, Depends

from api.core.permissions import require_permission

from api.services.iam_service import (
    get_iam_analysis,
    get_iam_policies,
    get_iam_permissions,
    get_iam_recommendations,
    get_default_service_account_analysis,
)

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/v1/iam",
    tags=["IAM Analysis"],
)


def retrieve_report(report_function, error_message):
    try:
        return report_function()
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=error_message)
    except Exception:
        logger.exception("IAM report retrieval failed.")
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve IAM report.",
        )


@router.get("/analysis")
def iam_analysis(
    current_user: dict = Depends(require_permission("iam.read"))
):
    return retrieve_report(
        get_iam_analysis,
        "IAM security findings report not found.",
    )


@router.get("/policies")
def iam_policies(
    current_user: dict = Depends(require_permission("iam.read"))
):
    return retrieve_report(
        get_iam_policies,
        "IAM policy report not found.",
    )


@router.get("/permissions")
def iam_permissions(
    current_user: dict = Depends(require_permission("iam.read"))
):
    return retrieve_report(
        get_iam_permissions,
        "IAM permissions report not found.",
    )


@router.get("/recommendations")
def iam_recommendations(
    current_user: dict = Depends(require_permission("iam.read"))
):
    return retrieve_report(
        get_iam_recommendations,
        "IAM recommendations report not found.",
    )


@router.get("/default-service-account")
def default_service_account(
    current_user: dict = Depends(require_permission("iam.read"))
):
    return retrieve_report(
        get_default_service_account_analysis,
        "Default service account assessment not found.",
    )
