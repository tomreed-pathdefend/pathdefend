"""
Admin utility endpoints — destructive operations, owner-only.
"""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.auth import require_owner
from app.core.database import get_db
from app.core.neo4j import get_neo4j
from app.models.scan import Scan
from app.models.asset import TenantAsset
from app.models.vulnerability import TenantVulnerability
from app.models.alert import TenantAlert
from app.models.daily_snapshot import DailySnapshot
from app.models.public_chat_session import PublicChatSession

router = APIRouter()


@router.delete("/graph", status_code=200)
def wipe_tenant_graph(
    member=Depends(require_owner()),
    db: Session = Depends(get_db),
    neo4j=Depends(get_neo4j),
):
    """
    Wipe all Neo4j nodes and Postgres scan/asset/vuln/alert records for the
    calling user's tenant. Leaves Cognito users, TenantMember rows, and the
    Tenant row intact. Use to reset a tenant to a clean state before re-uploading.
    """
    tenant_id = member.tenant_id

    # ── Neo4j: delete all nodes (and their relationships) for this tenant ──
    result = neo4j.run(
        "MATCH (n {tenant_id: $tid}) DETACH DELETE n RETURN count(n) AS deleted",
        tid=tenant_id,
    )
    neo4j_deleted = (result.single() or {}).get("deleted", 0)

    # ── Postgres: delete scans + derived tables ────────────────────────────
    alerts_deleted = db.query(TenantAlert).filter(
        TenantAlert.tenant_id == tenant_id
    ).delete(synchronize_session=False)

    vulns_deleted = db.query(TenantVulnerability).filter(
        TenantVulnerability.tenant_id == tenant_id
    ).delete(synchronize_session=False)

    assets_deleted = db.query(TenantAsset).filter(
        TenantAsset.tenant_id == tenant_id
    ).delete(synchronize_session=False)

    scans_deleted = db.query(Scan).filter(
        Scan.tenant_id == tenant_id
    ).delete(synchronize_session=False)

    snapshots_deleted = db.query(DailySnapshot).filter(
        DailySnapshot.tenant_id == tenant_id
    ).delete(synchronize_session=False)

    db.commit()

    return {
        "tenant_id": tenant_id,
        "neo4j_nodes_deleted": neo4j_deleted,
        "scans_deleted": scans_deleted,
        "assets_deleted": assets_deleted,
        "vulnerabilities_deleted": vulns_deleted,
        "alerts_deleted": alerts_deleted,
        "snapshots_deleted": snapshots_deleted,
    }


@router.get("/public-chat-sessions")
def list_public_chat_sessions(
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    _member=Depends(require_owner()),
    db: Session = Depends(get_db),
):
    """List all public chat sessions (visitor conversations), newest first."""
    offset = (page - 1) * limit
    total = db.query(PublicChatSession).count()
    sessions = (
        db.query(PublicChatSession)
        .order_by(PublicChatSession.last_message_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "total": total,
        "page": page,
        "limit": limit,
        "items": [
            {
                "id": s.id,
                "session_id": s.session_id,
                "page": s.page,
                "message_count": s.message_count,
                "first_message": s.messages[0]["content"] if s.messages else "",
                "created_at": s.created_at.isoformat() if s.created_at else None,
                "last_message_at": s.last_message_at.isoformat() if s.last_message_at else None,
                "messages": s.messages,
            }
            for s in sessions
        ],
    }
