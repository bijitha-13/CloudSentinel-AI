import logging

from fastapi import APIRouter, HTTPException
from fastapi import Depends
from api.core.permissions import require_permission

from api.services.assessment_service import (
    get_assessment_report,
    get_cis_compliance_report,
)

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/v1/assessments",
    tags=["Assessments"],
)


@router.get("")
def get_assessments(
    current_user: dict = Depends(require_permission("assessments.read"))
):
    try:
        return get_assessment_report()
    except FileNotFoundError:
        raise HTTPException(
            status_code=404,
            detail="Security assessment report not found.",
        )
    except Exception:
        logger.exception("Security assessment report retrieval failed.")
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve security assessment report.",
        )


@router.get("/cis")
def get_cis_assessment(
    current_user: dict = Depends(require_permission("assessments.read"))
):
    try:
        return get_cis_compliance_report()
    except FileNotFoundError:
        raise HTTPException(
            status_code=404,
            detail="CIS compliance report not found.",
        )
    except Exception:
        logger.exception("CIS compliance report retrieval failed.")
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve CIS compliance report.",
        )