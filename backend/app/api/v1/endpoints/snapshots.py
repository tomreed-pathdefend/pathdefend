import json
import logging
import uuid
from datetime import date, timedelta

import boto3

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.core.auth import require_analyst
from app.core.config import settings
from app.core.database import get_db
from app.core.neo4j import get_neo4j
from app.models.daily_snapshot import DailySnapshot
from app.models.scan import Scan, ScanStatus
from app.utils.attack_path_runner import run_attack_paths, _get_path_recommendations
from app.utils.k12_inference import risk_score_from_paths
from app.utils.template_coverage import get_tenant_coverage

logger = logging.getLogger(__name__)
router = APIRouter()


def _summary(r: DailySnapshot) -> dict:
    return {
        "snapshot_date": str(r.snapshot_date),
        "risk_score": r.risk_score,
        "attack_path_count": r.attack_path_count,
        "new_paths_count": len(r.new_paths or []),
        "resolved_paths_count": len(r.resolved_paths or []),
        "assets_total": r.assets_total,
        "identities_total": r.identities_total,
        "vulnerabilities_total": r.vulnerabilities_total,
        "alerts_total": r.alerts_total,
        "edges_total": r.edges_total,
        "connections_total": r.connections_total,
        "scan_count": r.scan_count,
        "parse_errors": r.parse_errors,
    }


@router.get("/")
def list_snapshots(
    days: int = Query(default=90, ge=1, le=365),
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
):
    cutoff = date.today() - timedelta(days=days)
    rows = (
        db.query(DailySnapshot)
        .filter(
            DailySnapshot.tenant_id == member.tenant_id,
            DailySnapshot.snapshot_date >= cutoff,
        )
        .order_by(DailySnapshot.snapshot_date.desc())
        .all()
    )
    return [_summary(r) for r in rows]


@router.get("/{snapshot_date}")
def get_snapshot(
    snapshot_date: str,
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
):
    try:
        d = date.fromisoformat(snapshot_date)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid date format. Use YYYY-MM-DD.")

    row = db.query(DailySnapshot).filter(
        DailySnapshot.tenant_id == member.tenant_id,
        DailySnapshot.snapshot_date == d,
    ).first()

    if not row:
        raise HTTPException(status_code=404, detail=f"No snapshot for {snapshot_date}")

    def _inject_recommendations(paths: list) -> list:
        for p in paths:
            if not p.get("recommendations"):
                p["recommendations"] = _get_path_recommendations(
                    p.get("id") or p.get("pattern_id", ""),
                    p.get("cves", []),
                )
        return paths

    return {
        **_summary(row),
        "attack_paths": _inject_recommendations(list(row.attack_paths or [])),
        "new_paths": _inject_recommendations(list(row.new_paths or [])),
        "resolved_paths": _inject_recommendations(list(row.resolved_paths or [])),
        "new_assets": row.new_assets or [],
    }


# ---------------------------------------------------------------------------
# Helpers for S3 re-parse replay
# ---------------------------------------------------------------------------

_HVT_KEYWORDS = {
    "powerschool", "sis", " ad ", "ad.", "dc01", "dc02", " dc ", "domaincontrol",
    "database", " db ", "db.", "student", "finance", "payroll", "erp", "ldap",
    "activedirect", "schoology", "infinite campus", "canvas", "kronos",
}


def _is_high_value_target(name: str) -> bool:
    if not name:
        return False
    low = name.lower()
    return any(kw in low for kw in _HVT_KEYWORDS)


def _is_external_ip(ip: str) -> bool:
    return bool(ip) and not (
        ip.startswith("10.")
        or ip.startswith("192.168.")
        or (ip.startswith("172.") and len(ip) > 4 and 16 <= int(ip.split(".")[1]) <= 31)
        or ip.startswith("127.")
        or ip.startswith("169.254.")
    )


def _replay_scans_to_neo4j(scans: list, tenant_id: str, neo4j) -> dict:
    """
    1. Clear all Neo4j nodes/edges for this tenant.
    2. Re-fetch each scan's S3 file, re-parse with the current (fixed) parsers.
    3. Write fresh assets + vulns + connections to Neo4j from scratch.

    Returns a summary dict with counts.
    """
    from app.parsers import auto_detect, get_parser

    if not settings.scan_storage_s3_bucket:
        return {"replayed_scans": 0, "assets_merged": 0, "error": "no S3 bucket configured"}

    # ── Step 1: Wipe all existing Neo4j data for this tenant ──────────────
    neo4j.run(
        "MATCH (n {tenant_id: $tid}) DETACH DELETE n",
        tid=tenant_id,
    )

    s3 = boto3.client("s3", region_name="us-west-2")
    today_str = date.today().isoformat()

    replayed = 0
    total_assets = 0
    server_ips_seen: list[str] = []

    for scan in scans:
        cfg = scan.config or {}
        s3_key = cfg.get("s3_key")
        parser_slug = cfg.get("parser") or cfg.get("parser_slug")

        if not s3_key:
            logger.warning(f"Scan {scan.id} has no s3_key in config — skipping")
            continue

        # Fetch file from S3
        try:
            obj = s3.get_object(Bucket=settings.scan_storage_s3_bucket, Key=s3_key)
            content = obj["Body"].read().decode("utf-8-sig")
        except Exception as exc:
            logger.warning(f"S3 fetch failed for {s3_key}: {exc}")
            continue

        # Determine format from filename
        filename = s3_key.rsplit("/", 1)[-1]
        fmt = "json" if filename.lower().endswith(".json") else "csv"

        # Resolve parser
        parser = None
        if parser_slug:
            try:
                parser = get_parser(parser_slug)
            except Exception:
                pass
        if parser is None:
            parser = auto_detect(content, fmt)
        if parser is None:
            logger.warning(f"Cannot detect parser for {s3_key} — skipping")
            continue

        # Parse
        try:
            result = parser.parse(content, fmt)
        except Exception as exc:
            logger.warning(f"Parse failed for {s3_key}: {exc}")
            continue

        if not result.assets and not result.vulns and not result.connections:
            continue

        replayed += 1

        # Build vuln index for CVSS enrichment on assets
        vuln_index: dict[str, tuple[float, bool]] = {}
        for v in result.vulns:
            aid = v.raw_asset_id or ""
            prev_cvss, prev_cve = vuln_index.get(aid, (0.0, False))
            vuln_index[aid] = (max(prev_cvss, v.cvss or 0.0), prev_cve or bool(v.cve))

        # ── Write assets to Neo4j ──────────────────────────────────────────
        for asset in result.assets:
            node_id = f"{tenant_id}:{asset.raw_id}" if asset.raw_id else f"{tenant_id}:{uuid.uuid4()}"
            node_name = asset.display_name or asset.raw_id or node_id
            cvss, has_cve = vuln_index.get(asset.raw_id or "", (0.0, False))
            severity = asset.criticality.value.lower() if asset.criticality else "low"
            asset_type_val = asset.asset_type.value.lower() if asset.asset_type else ""
            is_critical = severity in ("critical", "high") or asset_type_val in ("server", "database")
            is_hvt = _is_high_value_target(node_name)
            ip_address = asset.ip_address or ""

            if ip_address:
                neo4j.run(
                    """
                    MERGE (n:Asset {tenant_id: $tenant_id, ip_address: $ip_address})
                    ON CREATE SET
                        n.id = $id, n.name = $name, n.type = $type,
                        n.internet_facing = $internet_facing, n.critical = $critical,
                        n.high_value_target = $high_value_target,
                        n.severity = $severity, n.cvss_score = $cvss_score,
                        n.has_cve = $has_cve, n.provider = $provider,
                        n.metadata = $metadata,
                        n.first_seen_date = $today, n.last_seen_date = $today
                    ON MATCH SET
                        n.id = $id, n.name = $name,
                        n.type = CASE
                            WHEN n.type = 'DomainController' THEN n.type
                            WHEN $type IN ['Server', 'Database'] THEN $type
                            WHEN n.type IN ['Server', 'Database'] THEN n.type
                            ELSE $type END,
                        n.high_value_target = (coalesce(n.high_value_target, false) OR $high_value_target),
                        n.cvss_score = CASE WHEN $cvss_score > n.cvss_score THEN $cvss_score ELSE n.cvss_score END,
                        n.has_cve = (n.has_cve OR $has_cve),
                        n.critical = (n.critical OR $critical),
                        n.last_seen_date = $today
                    """,
                    tenant_id=tenant_id, ip_address=ip_address,
                    id=node_id, name=node_name,
                    type=asset.asset_type.value if asset.asset_type else "Endpoint",
                    internet_facing=bool(asset.is_internet_facing),
                    critical=is_critical, high_value_target=is_hvt, severity=severity,
                    cvss_score=cvss, has_cve=has_cve,
                    provider=parser.PRODUCT_SLUG,
                    metadata=json.dumps({"parser": parser.PRODUCT_SLUG}),
                    today=today_str,
                )
                if asset_type_val in ("server", "database"):
                    server_ips_seen.append(ip_address)
            else:
                neo4j.run(
                    """
                    MERGE (n:Asset {tenant_id: $tenant_id, id: $id})
                    ON CREATE SET
                        n.name = $name, n.type = $type,
                        n.internet_facing = $internet_facing, n.critical = $critical,
                        n.high_value_target = $high_value_target,
                        n.severity = $severity, n.cvss_score = $cvss_score,
                        n.has_cve = $has_cve, n.provider = $provider,
                        n.ip_address = '', n.metadata = $metadata,
                        n.first_seen_date = $today, n.last_seen_date = $today
                    ON MATCH SET
                        n.type = CASE
                            WHEN n.type = 'DomainController' THEN n.type
                            WHEN $type IN ['Server', 'Database'] THEN $type
                            WHEN n.type IN ['Server', 'Database'] THEN n.type
                            ELSE $type END,
                        n.high_value_target = (coalesce(n.high_value_target, false) OR $high_value_target),
                        n.cvss_score = CASE WHEN $cvss_score > n.cvss_score THEN $cvss_score ELSE n.cvss_score END,
                        n.has_cve = (n.has_cve OR $has_cve),
                        n.critical = (n.critical OR $critical),
                        n.last_seen_date = $today
                    """,
                    tenant_id=tenant_id, id=node_id, name=node_name,
                    type=asset.asset_type.value if asset.asset_type else "Endpoint",
                    internet_facing=bool(asset.is_internet_facing),
                    critical=is_critical, high_value_target=is_hvt, severity=severity,
                    cvss_score=cvss, has_cve=has_cve,
                    provider=parser.PRODUCT_SLUG,
                    metadata=json.dumps({"parser": parser.PRODUCT_SLUG}),
                    today=today_str,
                )
            total_assets += 1

        # ── Write vulns + HAS_VULNERABILITY edges ──────────────────────────
        for v in result.vulns:
            asset_ip = v.asset_ip or ""
            neo4j.run(
                """
                MERGE (vn:Vulnerability {tenant_id: $tid, cve: $cve})
                ON CREATE SET vn.cvss_score=$cvss, vn.severity=$sev, vn.is_kev=$kev,
                              vn.name=$name, vn.port=$port, vn.exploitability=$expl,
                              vn.provider=$provider
                ON MATCH SET  vn.cvss_score = CASE WHEN $cvss > vn.cvss_score THEN $cvss ELSE vn.cvss_score END,
                              vn.is_kev = (vn.is_kev OR $kev)
                """,
                tid=tenant_id, cve=v.cve, cvss=v.cvss or 0.0,
                sev=v.severity, kev=bool(v.is_kev),
                name=v.name or "", port=v.port or 0,
                expl=v.exploitability or 0.0, provider=parser.PRODUCT_SLUG,
            )
            if asset_ip:
                neo4j.run(
                    """
                    MATCH (a:Asset {tenant_id: $tid, ip_address: $ip})
                    MATCH (vn:Vulnerability {tenant_id: $tid, cve: $cve})
                    MERGE (a)-[:HAS_VULNERABILITY {port: $port}]->(vn)
                    """,
                    tid=tenant_id, ip=asset_ip, cve=v.cve, port=v.port or 0,
                )
            else:
                neo4j.run(
                    """
                    MATCH (a:Asset {tenant_id: $tid, id: $node_id})
                    MATCH (vn:Vulnerability {tenant_id: $tid, cve: $cve})
                    MERGE (a)-[:HAS_VULNERABILITY {port: $port}]->(vn)
                    """,
                    tid=tenant_id, node_id=f"{tenant_id}:{v.raw_asset_id}",
                    cve=v.cve, port=v.port or 0,
                )

        # ── Write connections + CAN_REACH edges ────────────────────────────
        from datetime import datetime as _dt
        for conn in result.connections:
            src = conn.source_raw_id or ""
            tgt = conn.target_raw_id or ""
            if not src or not tgt:
                continue
            protocol = conn.edge_type.value if conn.edge_type else "Unknown"
            ts = _dt.utcnow().isoformat()
            src_ext = _is_external_ip(src)
            tgt_ext = _is_external_ip(tgt)
            neo4j.run(
                """
                MERGE (s:Asset {tenant_id: $tid, ip_address: $src})
                ON CREATE SET s.id=$sid, s.name=$src, s.type='Endpoint',
                    s.internet_facing=$src_ext, s.critical=false,
                    s.severity='low', s.cvss_score=0.0, s.has_cve=false,
                    s.provider=$provider, s.metadata='{}'
                MERGE (t:Asset {tenant_id: $tid, ip_address: $tgt})
                ON CREATE SET t.id=$tid2, t.name=$tgt, t.type='Endpoint',
                    t.internet_facing=$tgt_ext, t.critical=false,
                    t.severity='low', t.cvss_score=0.0, t.has_cve=false,
                    t.provider=$provider, t.metadata='{}'
                MERGE (s)-[r:CAN_REACH {protocol: $protocol, port: $port}]->(t)
                ON CREATE SET r.first_seen_at=$ts, r.last_seen_at=$ts
                ON MATCH SET  r.last_seen_at=$ts
                """,
                tid=tenant_id, src=src, tgt=tgt,
                sid=f"{tenant_id}:{src}", tid2=f"{tenant_id}:{tgt}",
                src_ext=src_ext, tgt_ext=tgt_ext,
                protocol=protocol, port=conn.port or 0,
                provider=parser.PRODUCT_SLUG, ts=ts,
            )

    # ── Repair any Endpoint nodes that should be Server/Database ──────────
    if server_ips_seen:
        try:
            neo4j.run(
                """
                UNWIND $ips AS ip
                MATCH (n:Asset {tenant_id: $tid, ip_address: ip})
                WHERE n.type = 'Endpoint'
                SET n.type = 'Server', n.critical = true
                """,
                tid=tenant_id, ips=server_ips_seen,
            )
        except Exception as exc:
            logger.warning(f"Server type repair failed (non-fatal): {exc}")

    # ── Section 6f: HAS_ACCESS edges for identity/credential paths ─────────
    # Mirrors scans.py section 6f exactly. Without this step, AP-K12-005
    # (Staff Credential → DC) and AP-K12-017 (Service Account → DC) never
    # fire after a recalculate because Pattern 5/11 traverse HAS_ACCESS edges.
    from datetime import datetime as _dtnow, timezone as _tz
    has_identity_nodes = neo4j.run(
        "MATCH (n:Asset {tenant_id: $tid, type: 'Identity'}) RETURN count(n) AS cnt",
        tid=tenant_id,
    ).single()
    if has_identity_nodes and (has_identity_nodes["cnt"] or 0) > 0:
        now_ts = _dtnow.now(_tz.utc)
        # Remove stale HAS_ACCESS edges to non-HVT targets
        neo4j.run(
            """
            MATCH (id:Asset {tenant_id: $tid, type: 'Identity'})
                  -[r:HAS_ACCESS]->
                  (target:Asset {tenant_id: $tid})
            WHERE NOT coalesce(target.high_value_target, false)
            DELETE r
            """,
            tid=tenant_id,
        )
        # Create HAS_ACCESS edges from every Identity node to every HVT critical server
        neo4j.run(
            """
            MATCH (id:Asset {tenant_id: $tid, type: 'Identity'})
            MATCH (dc:Asset {tenant_id: $tid})
            WHERE dc.critical = true AND coalesce(dc.high_value_target, false) = true
            AND NOT id.critical
            MERGE (id)-[r:HAS_ACCESS {protocol: 'Kerberos', port: 88}]->(dc)
            ON CREATE SET r.inferred = true, r.first_seen_at = $now, r.last_seen_at = $now
            ON MATCH SET  r.last_seen_at = $now
            """,
            tid=tenant_id,
            now=now_ts,
        )

    return {"replayed_scans": replayed, "assets_merged": total_assets}


@router.post("/{snapshot_date}/recalculate")
def recalculate_snapshot(
    snapshot_date: str,
    member=Depends(require_analyst()),
    neo4j=Depends(get_neo4j),
    db: Session = Depends(get_db),
):
    """
    Re-parse the S3 scan files for this date through the current (fixed) parsers,
    write fresh assets + vulns into Neo4j, then re-run attack path traversal
    and update the snapshot.
    """
    try:
        d = date.fromisoformat(snapshot_date)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid date format. Use YYYY-MM-DD.")

    row = db.query(DailySnapshot).filter(
        DailySnapshot.tenant_id == member.tenant_id,
        DailySnapshot.snapshot_date == d,
    ).first()
    if not row:
        raise HTTPException(status_code=404, detail=f"No snapshot for {snapshot_date}")

    scans = db.query(Scan).filter(
        Scan.tenant_id == member.tenant_id,
        Scan.scan_date == d,
        Scan.status == ScanStatus.completed,
    ).all()
    if not scans:
        raise HTTPException(
            status_code=422,
            detail=f"No scan data for {snapshot_date} — cannot recalculate",
        )

    # Re-parse S3 files → write fresh assets + vulns into Neo4j
    replay_summary = _replay_scans_to_neo4j(scans, member.tenant_id, neo4j)
    logger.info(f"[recalculate] {member.tenant_id} {snapshot_date}: {replay_summary}")

    # Re-run attack path traversal against the now-updated graph
    coverage = get_tenant_coverage(db, member.tenant_id)
    ap_result = run_attack_paths(member.tenant_id, neo4j, db=db, coverage=coverage)
    paths = ap_result["paths"]

    # Diff vs previous day
    prev = db.query(DailySnapshot).filter(
        DailySnapshot.tenant_id == member.tenant_id,
        DailySnapshot.snapshot_date == d - timedelta(days=1),
    ).first()
    prev_ids = {p["id"] for p in (prev.attack_paths or [])} if prev else set()
    curr_ids = {p["id"] for p in paths}

    row.attack_paths = paths
    row.attack_path_count = len(paths)
    row.risk_score = risk_score_from_paths(paths)
    row.new_paths = [p for p in paths if p["id"] not in prev_ids]
    row.resolved_paths = [p for p in (prev.attack_paths or []) if p["id"] not in curr_ids] if prev else []
    db.commit()

    return {
        **_summary(row),
        "attack_paths": row.attack_paths or [],
        "new_paths": row.new_paths or [],
        "resolved_paths": row.resolved_paths or [],
        "new_assets": row.new_assets or [],
        "replay": replay_summary,
    }
