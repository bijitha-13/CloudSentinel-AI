
from contextlib import asynccontextmanager

from fastapi import FastAPI

from api.core import config
from api.core.database import initialize_auth_database
from api.routes.assets import router as assets_router
from api.routes.assessments import router as assessments_router
from api.routes.iam import router as iam_router
from api.routes.ai import router as ai_router
from api.routes.remediation import router as remediation_router
from api.routes.auth import router as auth_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_auth_database()
    yield


app = FastAPI(
    title="CloudSentinel AI API",
    description="Backend API for CloudSentinel AI cloud security assessment.",
    version="1.0.0",
    lifespan=lifespan,
)


@app.get("/health", tags=["Health"])
async def health_check():
    return {
        "status": "healthy",
        "application": "CloudSentinel AI API",
        "message": "API process is running"
    }


app.include_router(assets_router)
app.include_router(assessments_router)
app.include_router(iam_router)
app.include_router(ai_router)
app.include_router(remediation_router)
app.include_router(auth_router)
