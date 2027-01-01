import logging
from typing import Literal

from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel, ConfigDict, Field, field_validator

from api.core.permissions import require_permission

from api.services.remediation_service import (
    InvalidEvidenceReferenceError,
    RemediationConflictError,
    RemediationNotFoundError,
    get_dry_run_report,
    get_proposal,
    get_proposals,
    get_remediation_history,
    get_verification_records,
    record_approval,
    record_verification_evidence,
)

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/v1/remediation",
    tags=["Remediation"],
)


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    proposal_id: str = Field(min_length=1, max_length=50)
    reason: str = Field(min_length=1, max_length=2000)
    decision: Literal["approve", "reject"]

    @field_validator("proposal_id", "reason")
    @classmethod
    def reject_blank_values(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("Field cannot be blank.")
        return value


class VerificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    proposal_id: str = Field(min_length=1, max_length=50)
    verification_status: Literal[
        "CONFIGURATION_VERIFIED",
        "FAILED",
        "MANUAL_REVIEW_REQUIRED",
        "NOT_VERIFIED",
    ]
    method: str = Field(min_length=1, max_length=500)
    notes: str = Field(min_length=1, max_length=3000)
    evidence_files: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("proposal_id", "method", "notes")
    @classmethod
    def reject_blank_values(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("Field cannot be blank.")
        return value


def handle_service_error(error):
    if isinstance(error, RemediationNotFoundError):
        raise HTTPException(
            status_code=404,
            detail="Remediation proposal or record not found.",
        )

    if isinstance(error, RemediationConflictError):
        raise HTTPException(
            status_code=409,
            detail="Remediation operation conflicts with the current state.",
        )

    if isinstance(error, InvalidEvidenceReferenceError):
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )

    if isinstance(error, FileNotFoundError):
        logger.warning("Required remediation evidence file is unavailable.")
        raise HTTPException(
            status_code=404,
            detail="Required remediation evidence is unavailable.",
        )

    logger.exception("Unexpected remediation service failure.")
    raise HTTPException(
        status_code=500,
        detail="Remediation operation failed.",
    )


@router.get("/proposals")
def list_proposals(
    current_user: dict = Depends(require_permission("remediation.read"))
):
    try:
        return get_proposals()
    except Exception as error:
        handle_service_error(error)


@router.get("/proposals/{proposal_id}")
def retrieve_proposal(
    proposal_id: str,
    current_user: dict = Depends(require_permission("remediation.read"))
):
    try:
        return get_proposal(proposal_id)
    except Exception as error:
        handle_service_error(error)


@router.get("/history")
def retrieve_remediation_history(
    current_user: dict = Depends(require_permission("remediation.read"))
):
    try:
        return get_remediation_history()
    except Exception as error:
        handle_service_error(error)


@router.get("/dry-run")
def retrieve_dry_run_report(
    current_user: dict = Depends(require_permission("remediation.read"))
):
    try:
        return get_dry_run_report()
    except Exception as error:
        handle_service_error(error)


@router.post("/approve")
def approve_remediation(
    request: ApprovalRequest,
    current_user: dict = Depends(require_permission("remediation.approve")),
):
    try:
        return record_approval(
            proposal_id=request.proposal_id,
            approver=current_user["email"],
            reason=request.reason,
            decision=request.decision,
        )
    except Exception as error:
        handle_service_error(error)


@router.post("/verify")
def verify_remediation(
    request: VerificationRequest,
    current_user: dict = Depends(require_permission("remediation.verify")),
):
    try:
        return record_verification_evidence(
            proposal_id=request.proposal_id,
            submitted_by=current_user["email"],
            verification_status=request.verification_status,
            method=request.method,
            notes=request.notes,
            evidence_files=request.evidence_files,
        )
    except Exception as error:
        handle_service_error(error)


@router.get("/verification-records")
def retrieve_verification_records(
    current_user: dict = Depends(require_permission("remediation.read"))
):
    try:
        return get_verification_records()
    except Exception as error:
        handle_service_error(error)
