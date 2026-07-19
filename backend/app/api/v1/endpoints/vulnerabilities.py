from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.core.auth import require_analyst
from app.core.database import get_db
from app.models.vulnerability import TenantVulnerability

router = APIRouter()


@router.get("/")
def list_vulnerabilities(
    severity: Optional[str] = Query(None),
    is_kev: Optional[bool] = Query(None),
    provider: Optional[str] = Query(None),
    date_from: Optional[str] = Query(None),
    date_to: Optional[str] = Query(None),
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
):
    q = db.query(TenantVulnerability).filter(TenantVulnerability.tenant_id == member.tenant_id)
    if severity:
        q = q.filter(TenantVulnerability.severity == severity)
    if is_kev is not None:
        q = q.filter(TenantVulnerability.is_kev == is_kev)
    if provider:
        q = q.filter(TenantVulnerability.provider == provider)
    if date_from:
        q = q.filter(func.date(TenantVulnerability.last_seen_at) >= date_from)
    if date_to:
        from sqlalchemy import or_
        q = q.filter(or_(TenantVulnerability.first_seen_at.is_(None), func.date(TenantVulnerability.first_seen_at) <= date_to))

    items = q.order_by(TenantVulnerability.cvss_score.desc()).all()

    total = len(items)
    kev_count = sum(1 for v in items if v.is_kev)
    critical_count = sum(1 for v in items if v.severity and v.severity.lower() == "critical")
    avg_cvss = round(sum(v.cvss_score or 0.0 for v in items) / total, 2) if total > 0 else 0.0

    return {
        "total": total,
        "kev_count": kev_count,
        "critical_count": critical_count,
        "avg_cvss": avg_cvss,
        "items": [
            {
                "id": v.id,
                "cve": v.cve,
                "name": v.name,
                "cvss_score": v.cvss_score,
                "severity": v.severity,
                "is_kev": v.is_kev,
                "asset_raw_id": v.asset_raw_id,
                "asset_ip": v.asset_ip,
                "asset_name": v.asset_name,
                "port": v.port,
                "plugin_id": v.plugin_id,
                "exploitability": v.exploitability,
                "provider": v.provider,
                "last_seen_at": v.last_seen_at.isoformat() if v.last_seen_at else None,
            }
            for v in items
        ],
    }


@router.get("/available-dates")
def get_vuln_available_dates(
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
        cnt = db.query(func.count(TenantVulnerability.id)).filter(
            TenantVulnerability.tenant_id == member.tenant_id,
            func.date(TenantVulnerability.last_seen_at) >= d,
            or_(TenantVulnerability.first_seen_at.is_(None), func.date(TenantVulnerability.first_seen_at) <= d),
        ).scalar() or 0
        if cnt > 0:
            valid.append(str(d))
    return valid


@router.get("/{cve}")
def get_vulnerability(
    cve: str,
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
):
    vulns = db.query(TenantVulnerability).filter(
        TenantVulnerability.tenant_id == member.tenant_id,
        TenantVulnerability.cve == cve,
    ).all()
    if not vulns:
        raise HTTPException(status_code=404, detail="CVE not found")

    # Use highest CVSS record as the canonical detail
    canonical = max(vulns, key=lambda v: v.cvss_score or 0.0)

    return {
        "cve": cve,
        "name": canonical.name,
        "cvss_score": canonical.cvss_score,
        "severity": canonical.severity,
        "is_kev": any(v.is_kev for v in vulns),
        "exploitability": canonical.exploitability,
        "provider": canonical.provider,
        "affected_assets": [
            {
                "asset_raw_id": v.asset_raw_id,
                "asset_ip": v.asset_ip,
                "asset_name": v.asset_name,
                "port": v.port,
                "last_seen_at": v.last_seen_at.isoformat() if v.last_seen_at else None,
            }
            for v in vulns
        ],
    }
