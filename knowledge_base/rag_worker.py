import logging

logger = logging.getLogger(__name__)

from functools import lru_cache

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from knowledge_base.llm_integration import CloudSentinelRAGAssistant


app = FastAPI(
    title="CloudSentinel AI RAG Worker",
    description="Local evidence-grounded security explanation service.",
    version="1.0.0",
)


class ExplanationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: str = Field(min_length=1, max_length=4000)
    top_k: int = Field(default=5, ge=1, le=10)
    retrieval_query: str | None = Field(default=None, max_length=4000)

@lru_cache(maxsize=1)
def get_assistant():
    return CloudSentinelRAGAssistant(
        timeout=300,
        num_predict=350,
    )


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "CloudSentinel AI RAG Worker",
        "model": "qwen2.5:1.5b",
    }


@app.post("/explain")
def explain(request: ExplanationRequest):
    try:
        assistant = get_assistant()

        return assistant.answer(
            question=request.question,
            top_k=request.top_k,
            retrieval_query=request.retrieval_query,
        )

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    except RuntimeError:
        raise HTTPException(
            status_code=502,
        )
    except Exception:
      logger.exception("RAG explanation service failed")
    raise HTTPException(
        status_code=500,
        detail="RAG explanation service failed.",
    )
