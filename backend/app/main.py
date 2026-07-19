import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.v1 import router as v1_router
from app.api.agent import router as agent_router
from app.core.config import settings
from app.core.neo4j import driver as neo4j_driver
import app.models.tenant  # noqa: F401
import app.models.scan  # noqa: F401
import app.models.template  # noqa: F401
import app.models.knowledge_package  # noqa: F401
import app.models.member  # noqa: F401
import app.models.chat  # noqa: F401
import app.models.public_chat_session  # noqa: F401
import app.models.daily_snapshot  # noqa: F401
import app.models.attack_pattern  # noqa: F401

logger = logging.getLogger("pathdefend.startup")

_NEO4J_INDEXES = [
    "CREATE INDEX asset_tenant_ip IF NOT EXISTS FOR (n:Asset) ON (n.tenant_id, n.ip_address)",
    "CREATE INDEX asset_tenant_id IF NOT EXISTS FOR (n:Asset) ON (n.tenant_id, n.id)",
    "CREATE INDEX vuln_tenant_cve IF NOT EXISTS FOR (n:Vulnerability) ON (n.tenant_id, n.cve)",
    "CREATE INDEX alert_tenant_technique IF NOT EXISTS FOR (n:Alert) ON (n.tenant_id, n.technique)",
]

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create Neo4j indexes on startup (idempotent — IF NOT EXISTS)
    try:
        with neo4j_driver.session() as session:
            for idx in _NEO4J_INDEXES:
                session.run(idx)
        logger.info("Neo4j indexes created/verified")
    except Exception as exc:
        logger.warning(f"Neo4j index setup skipped (not yet available): {exc}")
    yield

app = FastAPI(
    lifespan=lifespan,
    title="PathDefend API",
    description="Cybersecurity Attack Path Analysis Platform",
    version="0.1.0",
    docs_url="/docs" if settings.environment != "production" else None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://pathdefend.com",
        "https://www.pathdefend.com",
        "https://app.pathdefend.com",
        "http://localhost:3000",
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
