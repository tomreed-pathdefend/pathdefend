"""
One-time backfill script — generate DailySnapshot rows from existing scan data.

Date resolution (in priority order):
  1. scan.scan_date — explicitly set by AI tenants (sim date)
  2. parsed from scan.name — "— YYYY-MM-DD" suffix pattern
  3. date(scan.created_at) — real upload date (real tenants)

Groups completed scans by (tenant_id, resolved_date) and writes one snapshot
row per group. Attack paths are taken from the CURRENT Neo4j graph state.

Usage:
    cd backend
    python scripts/backfill_snapshots.py
"""
import sys
import os
import re
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import uuid
from datetime import date, datetime, timedelta
from collections import defaultdict

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.models.scan import Scan, ScanStatus
from app.models.daily_snapshot import DailySnapshot
from app.core.neo4j import driver as neo4j_driver
from app.utils.attack_path_runner import run_attack_paths

engine = create_engine(settings.database_url)
SessionLocal = sessionmaker(bind=engine)

_DATE_SUFFIX_RE = re.compile(r"—\s*(\d{4}-\d{2}-\d{2})")


def _resolve_scan_date(scan: Scan) -> date:
    """Return the best available date for snapshot grouping."""
    # 1. Explicit scan_date (AI tenants post-migration)
    if scan.scan_date:
        return scan.scan_date
    # 2. Parse "— YYYY-MM-DD" from scan name (AI tenant historical scans)
    if scan.name:
        m = _DATE_SUFFIX_RE.search(scan.name)
        if m:
            try:
                return date.fromisoformat(m.group(1))
            except ValueError:
                pass
    # 3. Real upload date (real tenants)
    return scan.created_at.date() if scan.created_at else date.today()


def backfill():
    db = SessionLocal()
    try:
        scans = db.query(Scan).filter(Scan.status == ScanStatus.completed).all()
        print(f"Found {len(scans)} completed scans")

        # Group by (tenant_id, resolved_date)
        groups: dict[tuple, list[Scan]] = defaultdict(list)
        for s in scans:
            d = _resolve_scan_date(s)
            groups[(s.tenant_id, d)].append(s)

        print(f"Found {len(groups)} (tenant, date) groups")

        # Run attack paths once per tenant (current state)
        tenant_ids = list({g[0] for g in groups})
        tenant_paths: dict[str, list] = {}
        with neo4j_driver.session() as neo4j:
            for tid in tenant_ids:
                paths = run_attack_paths(tid, neo4j)
                tenant_paths[tid] = paths
                print(f"  Tenant {tid}: {len(paths)} paths")

        inserted = 0
        updated = 0

        for (tenant_id, snap_date), day_scans in sorted(groups.items()):
            existing = db.query(DailySnapshot).filter(
                DailySnapshot.tenant_id == tenant_id,
                DailySnapshot.snapshot_date == snap_date,
            ).first()

            paths = tenant_paths.get(tenant_id, [])
            assets_total = max((s.result_summary.get("assets_discovered", 0) for s in day_scans), default=0)
            vuln_total = max((s.result_summary.get("vulnerabilities_found", 0) or 0 for s in day_scans), default=0)
            alerts_total = max((s.result_summary.get("alerts_found", 0) or 0 for s in day_scans), default=0)
            conns_total = max((s.result_summary.get("connections_found", 0) or 0 for s in day_scans), default=0)
            risk_score = max((s.result_summary.get("risk_score", 0.0) or 0.0 for s in day_scans), default=0.0)
            parse_errors = sum(s.result_summary.get("parse_errors", 0) or 0 for s in day_scans)
            scan_ids = [s.id for s in day_scans]

            prev = db.query(DailySnapshot).filter(
                DailySnapshot.tenant_id == tenant_id,
                DailySnapshot.snapshot_date == snap_date - timedelta(days=1),
            ).first()
            prev_ids = {p["id"] for p in (prev.attack_paths or [])} if prev else set()
            curr_ids = {p["id"] for p in paths}
            new_paths = [p for p in paths if p["id"] not in prev_ids]
            resolved_paths = [p for p in (prev.attack_paths or []) if p["id"] not in curr_ids] if prev else []

            if existing:
                existing.scan_ids = scan_ids
                existing.scan_count = len(scan_ids)
                existing.assets_total = assets_total
                existing.vulnerabilities_total = vuln_total
                existing.alerts_total = alerts_total
                existing.connections_total = conns_total
                existing.risk_score = risk_score
                existing.parse_errors = parse_errors
                existing.attack_paths = paths
                existing.attack_path_count = len(paths)
                existing.new_paths = new_paths
                existing.resolved_paths = resolved_paths
                existing.new_assets = []
                existing.updated_at = datetime.utcnow()
                updated += 1
            else:
                db.add(DailySnapshot(
                    id=str(uuid.uuid4()),
                    tenant_id=tenant_id,
                    snapshot_date=snap_date,
                    scan_ids=scan_ids,
                    scan_count=len(scan_ids),
                    assets_total=assets_total,
                    vulnerabilities_total=vuln_total,
                    alerts_total=alerts_total,
                    connections_total=conns_total,
                    risk_score=risk_score,
                    parse_errors=parse_errors,
                    attack_paths=paths,
                    attack_path_count=len(paths),
                    new_paths=new_paths,
                    resolved_paths=resolved_paths,
                    new_assets=[],
                ))
                inserted += 1

        db.commit()
        print(f"\nDone. Inserted: {inserted}, Updated: {updated}")

    finally:
        db.close()


if __name__ == "__main__":
    backfill()
