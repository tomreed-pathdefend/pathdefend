from fastapi import APIRouter
from app.api.agent.endpoints import ingest

router = APIRouter(prefix="/agent")
router.include_router(ingest.router, prefix="/v1", tags=["Agent Ingest"])
