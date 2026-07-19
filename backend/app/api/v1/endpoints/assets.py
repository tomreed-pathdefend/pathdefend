from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.core.auth import require_analyst
from app.core.database import get_db
from app.core.neo4j import get_neo4j
from app.models.asset import TenantAsset
from app.models.vulnerability import TenantVulnerability

router = APIRouter()


@router.get("/")
def list_assets(
    type: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    internet_facing: Optional[bool] = Query(None),
    provider: Optional[str] = Query(None),
    date_from: Optional[str] = Query(None),
    date_to: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
):
    q = db.query(TenantAsset).filter(TenantAsset.tenant_id == member.tenant_id)
    if type:
        q = q.filter(TenantAsset.asset_type == type)
    if severity:
        q = q.filter(TenantAsset.criticality == severity)
    if internet_facing is not None:
        q = q.filter(TenantAsset.is_internet_facing == internet_facing)
    if provider:
        q = q.filter(TenantAsset.provider == provider)
    if date_from:
        q = q.filter(func.date(TenantAsset.last_seen_at) >= date_from)
    if date_to:
        # Show assets that existed on or before date_to (first_seen_at <= date_to).
        # Combined with last_seen_at >= date_from this gives "active on date X" semantics.
        from sqlalchemy import or_
        q = q.filter(or_(TenantAsset.first_seen_at.is_(None), func.date(TenantAsset.first_seen_at) <= date_to))

    total = q.count()
    items = q.offset((page - 1) * limit).limit(limit).all()

    # By-type breakdown (same filters as the main query)
    by_type: dict[str, int] = {}
    for a in q.all():
        t = a.asset_type or "Unknown"
        by_type[t] = by_type.get(t, 0) + 1

    return {
        "total": total,
        "by_type": by_type,
        "items": [
            {
                "id": a.id,
                "raw_id": a.raw_id,
                "display_name": a.display_name,
                "asset_type": a.asset_type,
                "platform": a.platform,
                "ip_address": a.ip_address,
                "fqdn": a.fqdn,
                "os_version": a.os_version,
                "is_internet_facing": a.is_internet_facing,
                "criticality": a.criticality,
                "provider": a.provider,
                "technology_stack": a.technology_stack,
                "last_seen_at": a.last_seen_at.isoformat() if a.last_seen_at else None,
            }
            for a in items
        ],
    }


@router.get("/available-dates")
def get_asset_available_dates(
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
):
    from app.models.daily_snapshot import DailySnapshot
    from sqlalchemy import or_
    snap_dates = (
        db.query(DailySnapshot.snapshot_date)
        .filter(DailySnapshot.tenant_id == member.tenant_id)
        .order_by(DailySnapshot.snapshot_date)
        .all()
    )
    valid = []
    for (d,) in snap_dates:
        cnt = db.query(func.count(TenantAsset.id)).filter(
            TenantAsset.tenant_id == member.tenant_id,
            or_(TenantAsset.asset_type != "Identity", TenantAsset.asset_type.is_(None)),
            func.date(TenantAsset.last_seen_at) >= d,
            or_(TenantAsset.first_seen_at.is_(None), func.date(TenantAsset.first_seen_at) <= d),
        ).scalar() or 0
        if cnt > 0:
            valid.append(str(d))
    return valid


@router.get("/{asset_id}")
def get_asset(
    asset_id: str,
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
    neo4j=Depends(get_neo4j),
):
    asset = db.query(TenantAsset).filter(
        TenantAsset.id == asset_id,
        TenantAsset.tenant_id == member.tenant_id,
    ).first()
    if not asset:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Asset not found")

    vulns = db.query(TenantVulnerability).filter(
        TenantVulnerability.tenant_id == member.tenant_id,
        TenantVulnerability.asset_raw_id == asset.raw_id,
    ).all()

    # Fetch connected nodes from Neo4j
    connected_nodes = []
    if asset.ip_address:
        result = neo4j.run(
            """
            MATCH (a:Asset {tenant_id: $tid, ip_address: $ip})-[:CAN_REACH]->(b:Asset)
            RETURN b LIMIT 20
            """,
            tid=member.tenant_id, ip=asset.ip_address,
        )
        for r in result:
            props = dict(r["b"])
            connected_nodes.append({
                "id": props.get("id", ""),
                "name": props.get("name", ""),
                "type": props.get("type", "Asset"),
                "ip_address": props.get("ip_address", ""),
            })

    return {
        "id": asset.id,
        "raw_id": asset.raw_id,
        "display_name": asset.display_name,
        "asset_type": asset.asset_type,
        "platform": asset.platform,
        "ip_address": asset.ip_address,
        "fqdn": asset.fqdn,
        "os_version": asset.os_version,
        "is_internet_facing": asset.is_internet_facing,
        "criticality": asset.criticality,
        "provider": asset.provider,
        "technology_stack": asset.technology_stack,
        "first_seen_at": asset.first_seen_at.isoformat() if asset.first_seen_at else None,
        "last_seen_at": asset.last_seen_at.isoformat() if asset.last_seen_at else None,
        "connected_nodes": connected_nodes,
        "vulnerabilities": [
            {
                "cve": v.cve,
                "cvss_score": v.cvss_score,
                "severity": v.severity,
                "is_kev": v.is_kev,
                "name": v.name,
                "port": v.port,
            }
            for v in vulns
        ],
    }
