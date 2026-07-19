from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.core.auth import require_analyst
from app.core.database import get_db
from app.models.alert import TenantAlert

router = APIRouter()


@router.get("/")
def list_alerts(
    severity: Optional[str] = Query(None),
    technique: Optional[str] = Query(None),
    provider: Optional[str] = Query(None),
    date_from: Optional[str] = Query(None),
    date_to: Optional[str] = Query(None),
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
):
    q = db.query(TenantAlert).filter(TenantAlert.tenant_id == member.tenant_id)
    if severity:
        q = q.filter(TenantAlert.severity == severity)
    if technique:
        q = q.filter(TenantAlert.mitre_technique == technique)
    if provider:
        q = q.filter(TenantAlert.provider == provider)
    if date_from:
        q = q.filter(func.date(TenantAlert.last_seen_at) >= date_from)
    if date_to:
        from sqlalchemy import or_
        q = q.filter(or_(TenantAlert.first_seen_at.is_(None), func.date(TenantAlert.first_seen_at) <= date_to))

    items = q.order_by(TenantAlert.last_seen_at.desc()).all()

    total = len(items)
    critical_count = sum(1 for a in items if (a.severity or "").lower() == "critical")
    techniques = {a.mitre_technique for a in items}
    affected_assets = {a.asset_raw_id for a in items}

    return {
        "total": total,
        "critical_count": critical_count,
        "technique_count": len(techniques),
        "affected_asset_count": len(affected_assets),
        "items": [
            {
                "id": a.id,
                "mitre_technique": a.mitre_technique,
                "title": a.title,
                "category": a.category,
                "severity": a.severity,
                "confidence": a.confidence,
                "asset_raw_id": a.asset_raw_id,
                "asset_ip": a.asset_ip,
                "asset_name": a.asset_name,
                "provider": a.provider,
                "first_seen_at": a.first_seen_at.isoformat() if a.first_seen_at else None,
                "last_seen_at": a.last_seen_at.isoformat() if a.last_seen_at else None,
            }
            for a in items
        ],
    }


@router.get("/available-dates")
def get_alert_available_dates(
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
        cnt = db.query(func.count(TenantAlert.id)).filter(
            TenantAlert.tenant_id == member.tenant_id,
            func.date(TenantAlert.last_seen_at) >= d,
            or_(TenantAlert.first_seen_at.is_(None), func.date(TenantAlert.first_seen_at) <= d),
        ).scalar() or 0
        if cnt > 0:
            valid.append(str(d))
    return valid


@router.get("/{technique}")
def get_alert_technique(
    technique: str,
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
):
    alerts = db.query(TenantAlert).filter(
        TenantAlert.tenant_id == member.tenant_id,
        TenantAlert.mitre_technique == technique,
    ).all()
    if not alerts:
        raise HTTPException(status_code=404, detail="Technique not found")

    canonical = alerts[0]
    return {
        "mitre_technique": technique,
        "category": canonical.category,
        "severity": canonical.severity,
        "provider": canonical.provider,
        "affected_assets": [
            {
                "asset_raw_id": a.asset_raw_id,
                "asset_ip": a.asset_ip,
                "asset_name": a.asset_name,
                "first_seen_at": a.first_seen_at.isoformat() if a.first_seen_at else None,
                "last_seen_at": a.last_seen_at.isoformat() if a.last_seen_at else None,
            }
            for a in alerts
        ],
    }
