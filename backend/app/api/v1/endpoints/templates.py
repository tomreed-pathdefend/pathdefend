import json
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.auth import require_admin, require_analyst
from app.core.database import get_db
from app.core.neo4j import get_neo4j
from app.models.scan import CloudProvider, Scan, ScanStatus
from app.models.template import IndustryTemplate

router = APIRouter()

INDUSTRIES = ["healthcare", "finance", "manufacturing", "retail", "government"]

_CRITICAL_NODE_TYPES = {"Database", "OT", "Cloud"}
_INTERNET_NODE_TYPES = {"Internet"}


class TemplateResponse(BaseModel):
    id: str
    name: str
    industry: str
    description: str
    node_count: int
    edge_count: int
    path_count: int
    compliance_frameworks: list
    is_public: bool

    class Config:
        from_attributes = True


def _to_response(t: IndustryTemplate) -> TemplateResponse:
    gd = t.graph_definition or {}
    return TemplateResponse(
        id=t.id,
        name=t.name,
        industry=t.industry,
        description=t.description,
        node_count=len(gd.get("nodes", [])),
        edge_count=len(gd.get("edges", [])),
        path_count=len(t.attack_paths or []),
        compliance_frameworks=t.compliance_frameworks or [],
        is_public=t.is_public,
    )


@router.get("/", response_model=list[TemplateResponse])
def list_templates(db: Session = Depends(get_db)):
    """Public endpoint — no auth required."""
    templates = db.query(IndustryTemplate).filter(IndustryTemplate.is_public == True).all()
    return [_to_response(t) for t in templates]


@router.get("/industries")
def list_industries():
    return {"industries": INDUSTRIES}


@router.get("/{template_id}", response_model=TemplateResponse)
def get_template(template_id: str, db: Session = Depends(get_db)):
    t = db.query(IndustryTemplate).filter(IndustryTemplate.id == template_id).first()
    if not t:
        raise HTTPException(status_code=404, detail="Template not found")
    return _to_response(t)


def _build_result_summary(nodes: list, attack_paths: list) -> dict:
    sev_weights = {"critical": 2.5, "high": 1.5, "medium": 0.5, "low": 0.1}
    risk_score = min(10.0, sum(sev_weights.get(p.get("severity", "medium"), 0.5) for p in attack_paths))
    return {
        "assets_discovered": len(nodes),
        "attack_paths_found": len(attack_paths),
        "risk_score": round(risk_score, 1),
        "attack_paths": [
            {
                "name": p.get("name", ""),
                "severity": p.get("severity", "medium"),
                "techniques": p.get("mitre_techniques", []),
            }
            for p in attack_paths
        ],
    }


@router.post("/{template_id}/load")
def load_template(
    template_id: str,
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
    neo4j=Depends(get_neo4j),
):
    """Write template graph into Neo4j and create a Scan record."""
    t = db.query(IndustryTemplate).filter(IndustryTemplate.id == template_id).first()
    if not t:
        raise HTTPException(status_code=404, detail="Template not found")

    scan_id = str(uuid.uuid4())
    tenant_id = member.tenant_id
    gd = t.graph_definition or {}
    nodes = gd.get("nodes", [])
    edges = gd.get("edges", [])

    # Clear any stale data for this scan
    neo4j.run(
        "MATCH (n:Asset {scan_id: $scan_id, tenant_id: $tenant_id}) DETACH DELETE n",
        scan_id=scan_id, tenant_id=tenant_id,
    )

    for node in nodes:
        internet_facing = node["type"] in _INTERNET_NODE_TYPES
        critical = node["type"] in _CRITICAL_NODE_TYPES
        neo4j.run(
            """
            CREATE (n:Asset {
                id: $id, scan_id: $scan_id, tenant_id: $tenant_id,
                type: $type, name: $name,
                internet_facing: $internet_facing, critical: $critical,
                severity: $severity, cvss_score: $cvss_score, has_cve: $has_cve,
                provider: $provider, metadata: $metadata
            })
            """,
            id=node["id"],
            scan_id=scan_id,
            tenant_id=tenant_id,
            type=node["type"],
            name=node["label"],
            internet_facing=internet_facing,
            critical=critical,
            severity="high" if critical else "low",
            cvss_score=0.0,
            has_cve=False,
            provider="template",
            metadata=json.dumps({"template_id": template_id}),
        )

    for edge in edges:
        neo4j.run(
            """
            MATCH (a:Asset {id: $src, scan_id: $scan_id})
            MATCH (b:Asset {id: $tgt, scan_id: $scan_id})
            CREATE (a)-[:CAN_REACH {protocol: $protocol}]->(b)
            """,
            src=edge["source"],
            tgt=edge["target"],
            scan_id=scan_id,
            protocol=edge.get("protocol", ""),
        )

    now = datetime.utcnow()
    scan = Scan(
        id=scan_id,
        tenant_id=tenant_id,
        name=f"{t.name} (Template)",
        provider=CloudProvider.template,
        status=ScanStatus.completed,
        config={"template_id": template_id},
        result_summary=_build_result_summary(nodes, t.attack_paths or []),
        started_at=now,
        completed_at=now,
    )
    db.add(scan)
    db.commit()

    return {"scan_id": scan_id, "message": f"Template '{t.name}' loaded"}
