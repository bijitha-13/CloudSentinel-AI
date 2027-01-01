import logging

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator
from fastapi import APIRouter, HTTPException, Depends
from api.core.permissions import require_permission

from api.services.rag_service import generate_explanation

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/v1/ai",
    tags=["AI Explanations"],
)


class ExplanationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: str = Field(min_length=1, max_length=4000)
    top_k: int = Field(default=5, ge=1, le=10)
    retrieval_query: str | None = Field(default=None, max_length=4000)

    @field_validator("question", "retrieval_query")
    @classmethod
    def reject_blank_text(cls, value):
        if value is not None and not value.strip():
            raise ValueError("Text cannot be blank.")
        return value


@router.post("/explain")
def explain_security_question(
    request: ExplanationRequest,
    current_user: dict = Depends(require_permission("ai.explain"))
):
    try:
        return generate_explanation(
            question=request.question.strip(),
            top_k=request.top_k,
            retrieval_query=(
                request.retrieval_query.strip()
                if request.retrieval_query is not None
                else None
            ),
        )
    except RuntimeError:
        logger.exception("AI explanation service request failed.")
        raise HTTPException(
            status_code=502,
            detail="AI explanation service is unavailable.",
        )