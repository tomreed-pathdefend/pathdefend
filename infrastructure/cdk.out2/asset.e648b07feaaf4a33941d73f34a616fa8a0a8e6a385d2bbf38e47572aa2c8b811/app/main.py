from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.v1 import router as v1_router
from app.api.agent import router as agent_router
from app.core.config import settings
import app.models.tenant  # noqa: F401
import app.models.scan  # noqa: F401
import app.models.template  # noqa: F401
import app.models.knowledge_package  # noqa: F401

app = FastAPI(
    title="PathDefend API",
    description="Cybersecurity Attack Path Analysis Platform",
    version="0.1.0",
    docs_url="/docs" if settings.environment != "production" else None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://app.pathdefend.io",
        "http://localhost:3000",
        "http://PathDe-Front-9JK4A8ei644p-652883624.us-west-2.elb.amazonaws.com",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(v1_router, prefix="/api")
app.include_router(agent_router, prefix="/api")


@app.get("/health")
def health():
    return {"status": "ok", "service": "pathdefend-api"}
