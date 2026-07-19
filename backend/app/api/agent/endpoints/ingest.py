"""
PathDefend Cloud — Agent Ingest Endpoint
-----------------------------------------
Receives anonymized knowledge packages from Local Stack instances.
Auth: API key (X-API-Key header), NOT Cognito JWT.

Privacy contract: this endpoint must NEVER log or persist raw_ids,
hostnames, IPs, usernames, or any other customer-identifying data.
It only processes the anonymized payload (patterns, CVEs, MITRE, ontology stats).
"""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import Optional

from app.core.database import get_db
from app.core.config import settings
from app.models.knowledge_package import KnowledgePackageRecord

router = APIRouter()


# ---------------------------------------------------------------------------
# API key auth (machine-to-machine, not Cognito)
# ---------------------------------------------------------------------------

def verify_api_key(x_api_key: str = Header(...)):
    valid_keys = set(filter(None, settings.agent_api_keys.split(",")))
    if x_api_key not in valid_keys:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")
    return x_api_key


# ---------------------------------------------------------------------------
# Ingest endpoint
# ---------------------------------------------------------------------------

class OntologyStatsIn(BaseModel):
    node_count: int
    edge_count: int
    internet_facing_count: int
    node_type_distribution: dict[str, int]
    edge_type_distribution: dict[str, int]


class AttackPatternIn(BaseModel):
    pattern_id: str
    frequency: int
    risk_score: float
    entry_point_type: str
    target_type: str
    hop_count_avg: float
    mitre_techniques: list[str]
    cves: list[str]
    technology_stack: list[str]
    edge_sequence: list[str]


class KnowledgePackageIn(BaseModel):
    package_id: str
    tenant_id: str
    generated_at: datetime
    local_stack_version: str = "1.0.0"
    ontology_stats: OntologyStatsIn
    attack_patterns: list[AttackPatternIn]
    mitre_techniques: list[str]
    cves: list[str]
    technology_stack: list[str]
    risk_features: dict[str, float]
    derived_context: dict[str, object]


@router.post("/knowledge-package", status_code=status.HTTP_201_CREATED)
def ingest_knowledge_package(
    payload: KnowledgePackageIn,
    db: Session = Depends(get_db),
    api_key: str = Depends(verify_api_key),
):
    # Validate tenant exists
    from app.models.tenant import Tenant
    tenant = db.query(Tenant).filter(Tenant.id == payload.tenant_id).first()
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant not found")

    # Persist the knowledge package record
    record = KnowledgePackageRecord(
        id=payload.package_id,
        tenant_id=payload.tenant_id,
        generated_at=payload.generated_at,
        local_stack_version=payload.local_stack_version,
        node_count=payload.ontology_stats.node_count,
        edge_count=payload.ontology_stats.edge_count,
        internet_facing_count=payload.ontology_stats.internet_facing_count,
        node_type_distribution=payload.ontology_stats.node_type_distribution,
        edge_type_distribution=payload.ontology_stats.edge_type_distribution,
        attack_patterns=[p.model_dump() for p in payload.attack_patterns],
        mitre_techniques=payload.mitre_techniques,
        cves=payload.cves,
        technology_stack=payload.technology_stack,
        risk_features=payload.risk_features,
        derived_context=payload.derived_context,
        received_at=datetime.now(timezone.utc),
    )

    db.add(record)
    db.commit()
    db.refresh(record)

    return {
        "status": "accepted",
        "package_id": record.id,
        "patterns_received": len(payload.attack_patterns),
        "mitre_techniques": len(payload.mitre_techniques),
        "cves": len(payload.cves),
    }
