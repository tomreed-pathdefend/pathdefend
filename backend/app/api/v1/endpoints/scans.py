import json
import logging
import threading
import uuid
from datetime import date, datetime, timedelta, timezone
from typing import Optional

import boto3
import botocore.exceptions

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session, sessionmaker

from app.core.auth import require_analyst, require_admin
from app.core.config import settings
from app.core.database import get_db, engine
from app.core.neo4j import get_neo4j
from app.core.queue import enqueue_scan
from app.models.scan import CloudProvider, Scan, ScanStatus
from app.models.asset import TenantAsset
from app.models.vulnerability import TenantVulnerability
from app.models.alert import TenantAlert
from app.models.daily_snapshot import DailySnapshot
from app.utils.k12_inference import infer_k12_attack_paths, risk_score_from_paths
from app.utils.attack_path_runner import run_attack_paths
from app.utils.enrichment import enrich_vulns_background

router = APIRouter()
logger = logging.getLogger(__name__)

_SessionLocal = sessionmaker(bind=engine)


def _upsert_daily_snapshot(tenant_id: str, scan_id: str, snapshot_date: date | None = None) -> None:
    """
    Compute and upsert a DailySnapshot for a tenant.
    snapshot_date: use scan_date (sim time) when provided, else date.today() (real clock).
    Runs in a daemon thread — opens its own DB + Neo4j sessions.
    """
    import traceback
    from app.core.neo4j import driver as neo4j_driver
    db = _SessionLocal()
    try:
        today = snapshot_date or date.today()

        # Run live Neo4j traversal (explicit open/close — matches neo4j.py pattern)
        from app.utils.template_coverage import get_tenant_coverage
        coverage = get_tenant_coverage(db, tenant_id)
        neo4j = neo4j_driver.session()
        try:
            ap_result = run_attack_paths(tenant_id, neo4j, db=db, coverage=coverage)
        finally:
            neo4j.close()
        paths = ap_result["paths"]
        topology_confidence = ap_result.get("topology_confidence", "unknown")

        # Scans uploaded on this date (for scan_count / parse_errors / scan_ids)
        today_scans = db.query(Scan).filter(
            Scan.tenant_id == tenant_id,
            Scan.status == ScanStatus.completed,
            func.coalesce(Scan.scan_date, func.date(Scan.created_at)) == today,
        ).all()
        scan_ids = [s.id for s in today_scans]
        parse_errors = sum(s.result_summary.get("parse_errors", 0) or 0 for s in today_scans)

        # ── Counts for THIS day only — filter by last_seen_at date ──────────
        # Each day is independent: Monday's 10k ≠ Tuesday's 11k, they cannot
        # be accumulated. We count only entities last seen on snapshot_date.
        identities_total = db.query(func.count(TenantAsset.id)).filter(
            TenantAsset.tenant_id == tenant_id,
            TenantAsset.asset_type == "Identity",
            func.date(TenantAsset.last_seen_at) == today,
        ).scalar() or 0

        from sqlalchemy import or_
        assets_total = db.query(func.count(TenantAsset.id)).filter(
            TenantAsset.tenant_id == tenant_id,
            or_(TenantAsset.asset_type != "Identity", TenantAsset.asset_type.is_(None)),
            func.date(TenantAsset.last_seen_at) == today,
        ).scalar() or 0

        vuln_total = db.query(func.count(TenantVulnerability.id)).filter(
            TenantVulnerability.tenant_id == tenant_id,
            func.date(TenantVulnerability.last_seen_at) == today,
        ).scalar() or 0

        alerts_total_val = db.query(func.count(TenantAlert.id)).filter(
            TenantAlert.tenant_id == tenant_id,
            func.date(TenantAlert.last_seen_at) == today,
        ).scalar() or 0

        # Edge count from Neo4j graph
        try:
            neo4j_edges = neo4j_driver.session()
            result = neo4j_edges.run(
                "MATCH (:Asset {tenant_id: $tid})-[r]->(:Asset {tenant_id: $tid}) "
                "RETURN count(r) AS cnt",
                tid=tenant_id,
            )
            record = result.single()
            edges_total = int(record["cnt"]) if record else 0
            neo4j_edges.close()
        except Exception:
            edges_total = 0

        # Risk score derived from attack paths
        risk_score = risk_score_from_paths(paths) if paths else 0.0
        conns_total = edges_total  # keep connections_total in sync

        # Diff vs yesterday
        prev = db.query(DailySnapshot).filter(
            DailySnapshot.tenant_id == tenant_id,
            DailySnapshot.snapshot_date == today - timedelta(days=1),
        ).first()
        prev_ids = {p["id"] for p in (prev.attack_paths or [])} if prev else set()
        curr_ids = {p["id"] for p in paths}
        new_paths = [p for p in paths if p["id"] not in prev_ids]
        resolved_paths = [p for p in (prev.attack_paths or []) if p["id"] not in curr_ids] if prev else []

        # New assets first seen today
        new_assets = [
            a.display_name or a.ip_address or a.raw_id
            for a in db.query(TenantAsset).filter(
                TenantAsset.tenant_id == tenant_id,
                func.date(TenantAsset.first_seen_at) == today,
            ).limit(50).all()
        ]

        existing = db.query(DailySnapshot).filter(
            DailySnapshot.tenant_id == tenant_id,
            DailySnapshot.snapshot_date == today,
        ).first()

        if existing:
            existing.scan_ids = scan_ids
            existing.scan_count = len(scan_ids)
            existing.assets_total = assets_total
            existing.identities_total = identities_total
            existing.vulnerabilities_total = vuln_total
            existing.alerts_total = alerts_total_val
            existing.connections_total = conns_total
            existing.edges_total = edges_total
            existing.risk_score = risk_score
            existing.parse_errors = parse_errors
            existing.attack_paths = paths
            existing.attack_path_count = len(paths)
            existing.new_paths = new_paths
            existing.resolved_paths = resolved_paths
            existing.new_assets = new_assets
            existing.updated_at = datetime.utcnow()
        else:
            db.add(DailySnapshot(
                id=str(uuid.uuid4()),
                tenant_id=tenant_id,
                snapshot_date=today,
                scan_ids=scan_ids,
                scan_count=len(scan_ids),
                assets_total=assets_total,
                identities_total=identities_total,
                vulnerabilities_total=vuln_total,
                alerts_total=alerts_total_val,
                connections_total=conns_total,
                edges_total=edges_total,
                risk_score=risk_score,
                parse_errors=parse_errors,
                attack_paths=paths,
                attack_path_count=len(paths),
                new_paths=new_paths,
                resolved_paths=resolved_paths,
                new_assets=new_assets,
            ))
        db.commit()
        print(f"[snapshot] {tenant_id} {today}: {len(paths)} paths, {assets_total} assets, "
              f"{identities_total} identities, {vuln_total} vulns, {alerts_total_val} alerts, "
              f"{edges_total} edges, {len(scan_ids)} scans, topology={topology_confidence}", flush=True)
    except Exception:
        print(f"[snapshot] ERROR for {tenant_id}:", flush=True)
        traceback.print_exc()
        db.rollback()
    finally:
        db.close()


class ScanCreate(BaseModel):
    name: str
    provider: CloudProvider
    config: Optional[dict] = {}


class ScanResponse(BaseModel):
    id: str
    name: str
    provider: str
    status: str
    result_summary: dict
    config: Optional[dict] = None
    scan_date: Optional[date] = None
    created_at: Optional[datetime] = None

    class Config:
        from_attributes = True


@router.get("/", response_model=list[ScanResponse])
def list_scans(
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
):
    return db.query(Scan).filter(Scan.tenant_id == member.tenant_id).all()


@router.post("/", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
def create_scan(
    payload: ScanCreate,
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
):
    scan = Scan(
        id=str(uuid.uuid4()),
        tenant_id=member.tenant_id,
        name=payload.name,
        provider=payload.provider,
        config=payload.config,
        status=ScanStatus.pending,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    enqueue_scan(scan.id, member.tenant_id, payload.provider.value, payload.config or {})
    return scan


def _cidr_to_ip_prefix(cidr: str) -> str | None:
    """Convert CIDR (e.g. '10.1.0.0/24') to an IP prefix string for STARTS WITH
    matching ('10.1.0.'). Returns None for /0, /8 spanning all space, or 'any'."""
    cidr = cidr.strip().lower()
    if cidr in ("any", "0.0.0.0/0", ""):
        return None
    if "/" not in cidr:
        # Plain IP — match exactly (append nothing, STARTS WITH "x.x.x.x" works)
        return cidr + "."  # won't match anything useful without trailing dot, return as-is
    ip, prefix_len_str = cidr.split("/", 1)
    try:
        prefix_len = int(prefix_len_str)
    except ValueError:
        return None
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    if prefix_len >= 24:
        return ".".join(parts[:3]) + "."
    if prefix_len >= 16:
        return ".".join(parts[:2]) + "."
    if prefix_len >= 8:
        return parts[0] + "."
    return None  # /0–/7 too broad


def _is_external_ip(ip: str) -> bool:
    """Return True if IP is not RFC1918 private (i.e. internet-facing)."""
    return bool(ip) and not (
        ip.startswith("10.")
        or ip.startswith("192.168.")
        or ip.startswith("172.") and len(ip) > 4 and 16 <= int(ip.split(".")[1]) <= 31
        or ip.startswith("127.")
        or ip.startswith("169.254.")
    )


def _infer_subnet_edges(tenant_id: str, neo4j) -> None:
    """Create CAN_REACH edges between assets sharing a /24 subnet when no real
    network data exists for the tenant. Edges are tagged inferred=true so the UI
    can distinguish them and they are deleted the moment real network data arrives.
    """
    from collections import defaultdict
    rows = neo4j.run(
        "MATCH (a:Asset {tenant_id: $tid}) "
        "WHERE a.ip_address IS NOT NULL AND a.ip_address <> '' "
        "RETURN a.ip_address AS ip",
        tid=tenant_id,
    )
    subnet_groups: dict[str, list[str]] = defaultdict(list)
    for row in rows:
        parts = (row["ip"] or "").split(".")
        if len(parts) == 4:
            subnet_groups[".".join(parts[:3])].append(row["ip"])

    now = datetime.now(timezone.utc)
    for ips in subnet_groups.values():
        ips = list(set(ips))
        if len(ips) < 2:
            continue
        neo4j.run(
            """
            UNWIND $ips AS src_ip
            UNWIND $ips AS tgt_ip
            WITH src_ip, tgt_ip WHERE src_ip <> tgt_ip
            MATCH (a:Asset {tenant_id: $tid, ip_address: src_ip})
            MATCH (b:Asset {tenant_id: $tid, ip_address: tgt_ip})
            MERGE (a)-[r:CAN_REACH {protocol: 'inferred', port: 0}]->(b)
            ON CREATE SET r.inferred = true, r.first_seen_at = $now, r.last_seen_at = $now
            ON MATCH SET  r.last_seen_at = $now
            """,
            tid=tenant_id, ips=ips, now=now,
        )


@router.post("/upload", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
def upload_scan(
    name: str = Form(...),
    parser_slug: Optional[str] = Form(None),
    scan_date: Optional[str] = Form(None),
    file: UploadFile = File(...),
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
    neo4j=Depends(get_neo4j),
):
    """Accept a security tool export, parse it, write to Neo4j, and return a completed scan."""
    from app.parsers import auto_detect, get_parser

    content = file.file.read().decode("utf-8", errors="replace")
    filename = file.filename or ""
    fmt = (
        "json" if filename.lower().endswith(".json")
        else "txt"  if filename.lower().endswith(".txt")
        else "csv"
    )

    scan_id = str(uuid.uuid4())
    tenant_id = member.tenant_id

    # Save raw file to S3 if bucket is configured (non-fatal on failure)
    # Key structure: {slug}_{tenant_id}/{YYYY_MM_DD}/{stem}_{YYYY_MM_DD}.{ext}
    s3_key = None
    if settings.scan_storage_s3_bucket:
        try:
            import boto3
            from app.models.tenant import Tenant
            tenant = db.query(Tenant).filter(Tenant.id == tenant_id).first()
            tenant_slug = tenant.slug if tenant else "unknown"
            date_str = (scan_date or date.today().isoformat()).replace("-", "_")
            stem, _, ext = filename.rpartition(".")
            dated_filename = f"{stem}_{date_str}.{ext}" if stem else f"{filename}_{date_str}"
            s3_key = f"{tenant_slug}_{tenant_id}/{date_str}/{dated_filename}"
            s3 = boto3.client("s3", region_name="us-west-2")
            s3.put_object(
                Bucket=settings.scan_storage_s3_bucket,
                Key=s3_key,
                Body=content.encode("utf-8"),
                ContentType=file.content_type or "text/plain",
                Metadata={"tenant_id": tenant_id, "scan_id": scan_id},
            )
        except Exception as exc:
            logger.warning(f"S3 file save failed (non-fatal): {exc}")

    if parser_slug:
        try:
            parser = get_parser(parser_slug)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    else:
        parser = auto_detect(content, fmt)
        if parser is None:
            raise HTTPException(
                status_code=422,
                detail="Could not identify file format. Specify parser_slug manually.",
            )

    result = parser.parse(content, fmt)

    # Build vuln index: raw_asset_id → (max_cvss, has_cve)
    vuln_index: dict[str, tuple[float, bool]] = {}
    for v in result.vulns:
        asset_id = v.raw_asset_id or ""
        prev_cvss, prev_cve = vuln_index.get(asset_id, (0.0, False))
        vuln_index[asset_id] = (
            max(prev_cvss, v.cvss or 0.0),
            prev_cve or bool(v.cve),
        )

    # ── Graph: tenant-scoped MERGE ─────────────────────────────────────────────
    # Nodes are keyed by (tenant_id, ip_address) when an IP is available,
    # otherwise by (tenant_id, id). This allows Meraki IP-based connections to
    # merge onto Defender/AD nodes that were created with hostname raw_ids.

    today_str = date.today().isoformat()
    stale_cutoff = (date.today() - timedelta(days=7)).isoformat()

    # W-002: High-value target keyword detection.
    # Servers and databases are marked critical=true broadly (by type), inflating attack
    # path counts. high_value_target=true is set via name-matching to distinguish verified
    # high-value nodes (student records, domain controllers, SIS) from generic servers.
    # high_value_target boosts risk scoring but does not replace the critical flag.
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

    for asset in result.assets:
        node_id = f"{tenant_id}:{asset.raw_id}" if asset.raw_id else f"{tenant_id}:{uuid.uuid4()}"
        node_name = asset.display_name or asset.raw_id or node_id
        cvss, has_cve = vuln_index.get(asset.raw_id or "", (0.0, False))
        severity = asset.criticality.value.lower() if asset.criticality else "low"
        # Servers and databases are always critical attack path targets regardless
        # of the scanner's criticality rating (e.g. CrowdStrike gives status="normal"
        # servers Severity.medium, but they're still critical infrastructure).
        _server_types = {"server", "database"}
        asset_type_val = (asset.asset_type.value.lower() if asset.asset_type else "")
        is_critical = severity in ("critical", "high") or asset_type_val in _server_types
        # W-002: high_value_target distinguishes verified-critical nodes from generic servers
        is_hvt = _is_high_value_target(node_name)
        ip_address = asset.ip_address or ""

        if ip_address:
            # MERGE by IP — allows later Meraki flows to find this node by IP
            neo4j.run(
                """
                MERGE (n:Asset {tenant_id: $tenant_id, ip_address: $ip_address})
                ON CREATE SET
                    n.id = $id, n.name = $name, n.type = $type,
                    n.internet_facing = $internet_facing, n.critical = $critical,
                    n.high_value_target = $high_value_target,
                    n.severity = $severity, n.cvss_score = $cvss_score,
                    n.has_cve = $has_cve, n.provider = $provider,
                    n.metadata = $metadata, n.first_seen_date = $today,
                    n.last_seen_date = $today
                ON MATCH SET
                    n.id = $id, n.name = $name,
                    n.type = CASE
                        WHEN n.type = 'DomainController' THEN n.type
                        WHEN $type IN ['Server', 'Database'] THEN $type
                        WHEN n.type IN ['Server', 'Database'] THEN n.type
                        ELSE $type END,
                    n.provider = $provider,
                    n.internet_facing = CASE WHEN coalesce(n.last_seen_date, '1970-01-01') < $stale_cutoff
                                             THEN $internet_facing
                                             ELSE (n.internet_facing OR $internet_facing) END,
                    n.critical = CASE WHEN coalesce(n.last_seen_date, '1970-01-01') < $stale_cutoff
                                      THEN $critical
                                      ELSE (n.critical OR $critical) END,
                    n.high_value_target = (coalesce(n.high_value_target, false) OR $high_value_target),
                    n.cvss_score = CASE WHEN coalesce(n.last_seen_date, '1970-01-01') < $stale_cutoff
                                        THEN $cvss_score
                                        ELSE CASE WHEN $cvss_score > n.cvss_score THEN $cvss_score ELSE n.cvss_score END END,
                    n.has_cve = CASE WHEN coalesce(n.last_seen_date, '1970-01-01') < $stale_cutoff
                                     THEN $has_cve
                                     ELSE (n.has_cve OR $has_cve) END,
                    n.severity = $severity,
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
                today=today_str, stale_cutoff=stale_cutoff,
            )
        else:
            # MERGE by id — no IP available (AD users, identity assets, etc.)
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
                    n.provider = $provider,
                    n.internet_facing = CASE WHEN coalesce(n.last_seen_date, '1970-01-01') < $stale_cutoff
                                             THEN $internet_facing
                                             ELSE (n.internet_facing OR $internet_facing) END,
                    n.critical = CASE WHEN coalesce(n.last_seen_date, '1970-01-01') < $stale_cutoff
                                      THEN $critical
                                      ELSE (n.critical OR $critical) END,
                    n.high_value_target = (coalesce(n.high_value_target, false) OR $high_value_target),
                    n.cvss_score = CASE WHEN coalesce(n.last_seen_date, '1970-01-01') < $stale_cutoff
                                        THEN $cvss_score
                                        ELSE CASE WHEN $cvss_score > n.cvss_score THEN $cvss_score ELSE n.cvss_score END END,
                    n.has_cve = CASE WHEN coalesce(n.last_seen_date, '1970-01-01') < $stale_cutoff
                                     THEN $has_cve
                                     ELSE (n.has_cve OR $has_cve) END,
                    n.severity = $severity,
                    n.last_seen_date = $today
                """,
                tenant_id=tenant_id, id=node_id,
                name=node_name,
                type=asset.asset_type.value if asset.asset_type else "Endpoint",
                internet_facing=bool(asset.is_internet_facing),
                critical=is_critical, high_value_target=is_hvt, severity=severity,
                cvss_score=cvss, has_cve=has_cve,
                provider=parser.PRODUCT_SLUG,
                metadata=json.dumps({"parser": parser.PRODUCT_SLUG}),
                today=today_str, stale_cutoff=stale_cutoff,
            )

    # last_seen_at on network edges drives both:
    #   1. The 30-day staleness filter in Pattern 7/8/9 (attack_path_runner.py)
    #   2. The Network page date filter (network.py: last_seen_at >= date_from)
    # When a scan_date (sim date) is provided, use it so both filters work
    # correctly against the simulated date. For real uploads with no scan_date,
    # fall back to wall-clock time as before.
    # first_seen_at still records the original session_time for historical context.
    now_network = (
        datetime.strptime(scan_date, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        if scan_date
        else datetime.now(timezone.utc)
    )

    for conn in result.connections:
        src_raw = conn.source_raw_id or ""
        tgt_raw = conn.target_raw_id or ""
        if not src_raw or not tgt_raw:
            continue
        protocol = conn.edge_type.value if conn.edge_type else "Unknown"
        session_ts = conn.session_time or now_network

        # CIDR-based connections (firewall policy parsers: palo_alto_policy,
        # fortigate_policy, cisco_acl) emit source_raw_id / target_raw_id as
        # "10.1.0.0/24" prefixes.  Match existing Asset nodes by IP prefix rather
        # than creating stub nodes — we can't create stubs for subnets.
        if "/" in src_raw or "/" in tgt_raw:
            src_prefix = _cidr_to_ip_prefix(src_raw)
            tgt_prefix = _cidr_to_ip_prefix(tgt_raw)
            if not src_prefix or not tgt_prefix:
                continue
            neo4j.run(
                """
                MATCH (src:Asset {tenant_id: $tid})
                WHERE src.ip_address STARTS WITH $src_prefix
                MATCH (tgt:Asset {tenant_id: $tid})
                WHERE tgt.ip_address STARTS WITH $tgt_prefix
                  AND src <> tgt
                MERGE (src)-[r:CAN_REACH {protocol: $protocol, port: $port}]->(tgt)
                ON CREATE SET r.first_seen_at = $ts, r.last_seen_at = $now_ts,
                              r.from_policy = true
                ON MATCH SET  r.last_seen_at = $now_ts
                """,
                tid=tenant_id,
                src_prefix=src_prefix, tgt_prefix=tgt_prefix,
                protocol=protocol, port=conn.port or 0,
                ts=session_ts, now_ts=now_network,
            )
            continue

        src_ip = src_raw
        tgt_ip = tgt_raw
        # External IPs (non-RFC1918) are internet-facing by definition
        src_external = _is_external_ip(src_ip)
        tgt_external = _is_external_ip(tgt_ip)
        # MERGE source and target nodes by IP — creates stubs if they don't
        # exist yet, or links to existing Defender/AD nodes that carry the same IP
        neo4j.run(
            """
            MERGE (src:Asset {tenant_id: $tenant_id, ip_address: $src_ip})
            ON CREATE SET
                src.id = $src_id, src.name = $src_ip, src.type = 'Endpoint',
                src.internet_facing = $src_external, src.critical = false,
                src.severity = 'low', src.cvss_score = 0.0, src.has_cve = false,
                src.provider = $provider, src.metadata = '{}'
            MERGE (tgt:Asset {tenant_id: $tenant_id, ip_address: $tgt_ip})
            ON CREATE SET
                tgt.id = $tgt_id, tgt.name = $tgt_ip, tgt.type = 'Endpoint',
                tgt.internet_facing = $tgt_external, tgt.critical = false,
                tgt.severity = 'low', tgt.cvss_score = 0.0, tgt.has_cve = false,
                tgt.provider = $provider, tgt.metadata = '{}'
            MERGE (src)-[r:CAN_REACH {protocol: $protocol, port: $port}]->(tgt)
            ON CREATE SET r.first_seen_at = $session_ts, r.last_seen_at = $now_ts
            ON MATCH SET  r.last_seen_at = $now_ts
            """,
            tenant_id=tenant_id,
            src_ip=src_ip, src_id=f"{tenant_id}:{src_ip}", src_external=src_external,
            tgt_ip=tgt_ip, tgt_id=f"{tenant_id}:{tgt_ip}", tgt_external=tgt_external,
            protocol=protocol, port=conn.port or 0, provider=parser.PRODUCT_SLUG,
            session_ts=session_ts, now_ts=now_network,
        )

    now = datetime.utcnow()
    # When a scan_date (sim date) is provided, use it as last_seen_at so that
    # daily snapshot filters (last_seen_at == snapshot_date) find the records.
    last_seen_ts = (
        datetime.strptime(scan_date, "%Y-%m-%d") if scan_date else now
    )

    # ── 6a: Asset upsert to Postgres ──────────────────────────────────────────
    for asset in result.assets:
        ip = asset.ip_address or ""
        raw_id = asset.raw_id or ""
        # Try match by (tenant_id, ip_address) first, then by (tenant_id, raw_id)
        existing = None
        if ip:
            existing = db.query(TenantAsset).filter(
                TenantAsset.tenant_id == tenant_id,
                TenantAsset.ip_address == ip,
            ).first()
        if not existing and raw_id:
            existing = db.query(TenantAsset).filter(
                TenantAsset.tenant_id == tenant_id,
                TenantAsset.raw_id == raw_id,
            ).first()
        if existing:
            existing.last_seen_at = last_seen_ts
            existing.scan_id = scan_id
        else:
            db.add(TenantAsset(
                tenant_id=tenant_id,
                scan_id=scan_id,
                raw_id=raw_id,
                display_name=asset.display_name or raw_id,
                asset_type=asset.asset_type.value if asset.asset_type else "Endpoint",
                platform=asset.platform.value if asset.platform else "Unknown",
                ip_address=ip or None,
                os_version=asset.os_version,
                is_internet_facing=bool(asset.is_internet_facing),
                criticality=asset.criticality.value if asset.criticality else "medium",
                provider=parser.PRODUCT_SLUG,
                technology_stack=asset.technology_stack or [],
                first_seen_at=last_seen_ts,
                last_seen_at=last_seen_ts,
            ))

    # ── 6b: Vulnerability Neo4j nodes + HAS_VULNERABILITY edges + Postgres upsert ──
    for v in result.vulns:
        asset_ip = v.asset_ip or ""
        # Neo4j: MERGE Vulnerability node
        neo4j.run(
            """
            MERGE (vn:Vulnerability {tenant_id: $tid, cve: $cve})
            ON CREATE SET vn.cvss_score=$cvss, vn.severity=$sev, vn.is_kev=$kev,
                          vn.name=$name, vn.port=$port, vn.plugin_id=$plugin_id,
                          vn.exploitability=$expl, vn.provider=$provider
            ON MATCH SET  vn.cvss_score = CASE WHEN $cvss > vn.cvss_score THEN $cvss ELSE vn.cvss_score END,
                          vn.is_kev = (vn.is_kev OR $kev)
            """,
            tid=tenant_id, cve=v.cve, cvss=v.cvss or 0.0,
            sev=v.severity, kev=bool(v.is_kev),
            name=v.name, port=v.port or 0, plugin_id=v.plugin_id or "",
            expl=v.exploitability or 0.0, provider=parser.PRODUCT_SLUG,
        )
        # Link to Asset by IP (preferred) or by raw_asset_id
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
            # Fallback: match by raw_asset_id == node id or name
            node_id = f"{tenant_id}:{v.raw_asset_id}"
            neo4j.run(
                """
                MATCH (a:Asset {tenant_id: $tid, id: $node_id})
                MATCH (vn:Vulnerability {tenant_id: $tid, cve: $cve})
                MERGE (a)-[:HAS_VULNERABILITY {port: $port}]->(vn)
                """,
                tid=tenant_id, node_id=node_id, cve=v.cve, port=v.port or 0,
            )

        # Postgres upsert: match on (tenant_id, cve, asset_raw_id)
        pg_vuln = db.query(TenantVulnerability).filter(
            TenantVulnerability.tenant_id == tenant_id,
            TenantVulnerability.cve == v.cve,
            TenantVulnerability.asset_raw_id == (v.raw_asset_id or ""),
        ).first()
        if pg_vuln:
            pg_vuln.last_seen_at = last_seen_ts
            pg_vuln.scan_id = scan_id
            if v.cvss and v.cvss > (pg_vuln.cvss_score or 0.0):
                pg_vuln.cvss_score = v.cvss
            if v.is_kev:
                pg_vuln.is_kev = True
        else:
            db.add(TenantVulnerability(
                tenant_id=tenant_id,
                scan_id=scan_id,
                asset_raw_id=v.raw_asset_id or "",
                asset_ip=asset_ip or None,
                asset_name=v.raw_asset_id or "",
                cve=v.cve,
                cvss_score=v.cvss or 0.0,
                severity=v.severity,
                is_kev=bool(v.is_kev),
                name=v.name or "",
                port=v.port or 0,
                plugin_id=v.plugin_id or "",
                exploitability=v.exploitability or 0.0,
                provider=parser.PRODUCT_SLUG,
                first_seen_at=last_seen_ts,
                last_seen_at=last_seen_ts,
            ))

    # ── 6c: Alert Neo4j nodes + TRIGGERED_ALERT edges + Postgres upsert ────────
    for al in result.alerts:
        asset_ip = al.asset_ip or ""
        sev_str = al.severity.value if hasattr(al.severity, 'value') else str(al.severity)
        # Use all captured techniques; fall back to single mitre_technique if list is empty
        all_techniques = al.mitre_techniques if al.mitre_techniques else ([al.mitre_technique] if al.mitre_technique else ["T0000"])

        # One Neo4j Alert node per technique — keeps graph querying simple
        for technique in all_techniques:
            neo4j.run(
                """
                MERGE (aln:Alert {tenant_id: $tid, technique: $technique})
                ON CREATE SET aln.category=$cat, aln.severity=$sev,
                              aln.confidence=$conf, aln.provider=$provider
                ON MATCH SET  aln.severity = CASE WHEN $sev = 'critical' THEN 'critical'
                                                  WHEN $sev = 'high' AND aln.severity <> 'critical' THEN 'high'
                                                  ELSE aln.severity END
                """,
                tid=tenant_id, technique=technique,
                cat=al.category, sev=sev_str,
                conf=al.confidence, provider=parser.PRODUCT_SLUG,
            )
            if asset_ip:
                neo4j.run(
                    """
                    MATCH (a:Asset {tenant_id: $tid, ip_address: $ip})
                    MATCH (aln:Alert {tenant_id: $tid, technique: $technique})
                    MERGE (a)-[:TRIGGERED_ALERT]->(aln)
                    """,
                    tid=tenant_id, ip=asset_ip, technique=technique,
                )
            else:
                node_id = f"{tenant_id}:{al.raw_asset_id}"
                neo4j.run(
                    """
                    MATCH (a:Asset {tenant_id: $tid, id: $node_id})
                    MATCH (aln:Alert {tenant_id: $tid, technique: $technique})
                    MERGE (a)-[:TRIGGERED_ALERT]->(aln)
                    """,
                    tid=tenant_id, node_id=node_id, technique=technique,
                )

        # Parse detected_at timestamp if provided
        detected_ts = None
        if al.detected_at:
            try:
                detected_ts = datetime.fromisoformat(al.detected_at.replace("Z", "+00:00"))
            except (ValueError, AttributeError):
                detected_ts = None

        # Postgres upsert: prefer source_alert_id when available for deduplication;
        # fall back to (tenant_id, mitre_technique, asset_raw_id) to preserve
        # existing behavior for parsers that don't provide a native alert ID.
        pg_alert = None
        if al.source_alert_id:
            pg_alert = db.query(TenantAlert).filter(
                TenantAlert.tenant_id == tenant_id,
                TenantAlert.source_alert_id == al.source_alert_id,
            ).first()
        if pg_alert is None:
            pg_alert = db.query(TenantAlert).filter(
                TenantAlert.tenant_id == tenant_id,
                TenantAlert.mitre_technique == al.mitre_technique,
                TenantAlert.asset_raw_id == (al.raw_asset_id or ""),
            ).first()

        if pg_alert:
            pg_alert.last_seen_at = last_seen_ts
            pg_alert.scan_id = scan_id
            if al.title and not pg_alert.title:
                pg_alert.title = al.title
            if al.source_alert_id and not pg_alert.source_alert_id:
                pg_alert.source_alert_id = al.source_alert_id
            if detected_ts and not pg_alert.detected_at:
                pg_alert.detected_at = detected_ts
        else:
            db.add(TenantAlert(
                tenant_id=tenant_id,
                scan_id=scan_id,
                asset_raw_id=al.raw_asset_id or "",
                asset_ip=asset_ip or None,
                asset_name=al.raw_asset_id or "",
                mitre_technique=al.mitre_technique,
                title=al.title or None,
                category=al.category or "",
                severity=sev_str,
                confidence=al.confidence,
                provider=parser.PRODUCT_SLUG,
                source_alert_id=al.source_alert_id or None,
                detected_at=detected_ts,
                first_seen_at=detected_ts or last_seen_ts,
                last_seen_at=last_seen_ts,
            ))

    # ── 6d: Correct internet_facing based on actual IP (post-processing) ────────
    # Parsers vary in reliability for this flag. Any node whose IP is non-RFC1918
    # is factually internet-facing regardless of what the parser reported.
    # Collect public IPs from this scan and set the flag directly in Neo4j.
    public_ips = [
        a.ip_address for a in result.assets
        if a.ip_address and _is_external_ip(a.ip_address)
    ]
    if public_ips:
        neo4j.run(
            """
            UNWIND $ips AS ip
            MATCH (n:Asset {tenant_id: $tid, ip_address: ip})
            SET n.internet_facing = true
            """,
            tid=tenant_id, ips=public_ips,
        )

    # ── 6d-bis: Repair Server/Database nodes misclassified as Endpoint ──────
    # Network parsers (Meraki, FortiGate) create IP-based stub nodes typed
    # 'Endpoint' before asset parsers (AD, Defender) run.  If a stub was
    # created at a server's IP before the asset upload corrected it, the CASE
    # logic in the MERGE ON MATCH should upgrade it — but if the write order
    # left a stale Endpoint behind, force-correct it here.
    server_ips = [
        a.ip_address for a in result.assets
        if a.ip_address
        and a.asset_type
        and a.asset_type.value.lower() in ("server", "database")
    ]
    if server_ips:
        try:
            neo4j.run(
                """
                UNWIND $ips AS ip
                MATCH (n:Asset {tenant_id: $tid, ip_address: ip})
                WHERE n.type = 'Endpoint'
                SET n.type = 'Server', n.critical = true
                """,
                tid=tenant_id, ips=server_ips,
            )
        except Exception as _e:
            logger.warning("6d-bis server-type repair failed (non-fatal): %s", _e)

    # ── 6e: Subnet-based edge inference ──────────────────────────────────────
    # When a scan upload brings network connections, delete stale inferred edges
    # (real topology supersedes them). When there are no connections and the tenant
    # has zero real CAN_REACH edges, infer /24-subnet reachability so that attack
    # path detection works on day-1 before any firewall/Meraki export is uploaded.
    if result.connections:
        # Real network data present — remove previously inferred edges for this tenant
        neo4j.run(
            """
            MATCH (a:Asset {tenant_id: $tid})-[r:CAN_REACH {inferred: true}]->(:Asset {tenant_id: $tid})
            DELETE r
            """,
            tid=tenant_id,
        )
    else:
        # No network data in this upload — check if tenant has any real edges
        row = neo4j.run(
            """
            MATCH (a:Asset {tenant_id: $tid})-[r:CAN_REACH]->(b:Asset {tenant_id: $tid})
            WHERE coalesce(r.inferred, false) = false
            RETURN count(r) AS cnt
            """,
            tid=tenant_id,
        ).single()
        if not (row and row["cnt"] > 0):
            _infer_subnet_edges(tenant_id, neo4j)

    # ── 6f: HAS_ACCESS edges for credential/identity paths (AP-K12-005) ──────
    # When an AD/Identity scan is present, create HAS_ACCESS edges from all
    # Identity nodes to high-value critical servers (DCs, SIS, DB) for this tenant.
    # Models: domain user account → Kerberos authentication to domain-joined service.
    # Targets must be BOTH critical=true AND high_value_target=true — this excludes
    # generic servers and any workstations that were wrongly classified as Server type.
    # These edges enable Pattern 5 in run_attack_paths().
    has_identity = any(
        a.asset_type and a.asset_type.value == "Identity"
        for a in result.assets
    )
    if has_identity:
        now_ts = datetime.now(timezone.utc)
        # First: clean up any stale HAS_ACCESS edges to non-HVT targets (e.g. workstations
        # that were incorrectly typed Server and thus critical, but are not real servers).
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

    from app.utils.template_coverage import get_tenant_coverage, get_enabled_template_ids
    coverage = get_tenant_coverage(db, tenant_id, current_slug=parser.PRODUCT_SLUG)
    enabled_tmpl_ids = get_enabled_template_ids(coverage)
    inferred_paths = infer_k12_attack_paths(result.assets, vuln_index, connections=result.connections, enabled_template_ids=enabled_tmpl_ids)
    risk_score = risk_score_from_paths(inferred_paths)

    # Vulnerability stats for vulnerability-producing parsers (Tenable, Qualys, etc.)
    vuln_sev_count: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in result.vulns:
        sev = (v.severity.value if hasattr(v.severity, "value") else str(v.severity)).lower()
        if sev in vuln_sev_count:
            vuln_sev_count[sev] += 1
    vuln_total = sum(vuln_sev_count.values())

    # Top CVEs for detail-page display — sorted by CVSS descending, up to 50
    top_cves = sorted(
        [
            {
                "cve": v.cve,
                "cvss": round(v.cvss or 0.0, 1),
                "severity": (v.severity.value if hasattr(v.severity, "value") else str(v.severity)).lower(),
                "host": v.raw_asset_id or "",
                "name": v.name or "",
            }
            for v in result.vulns
            if v.cve
        ],
        key=lambda x: -x["cvss"],
    )[:50]

    # Connection stats for network-traffic parsers (Meraki, FortiGate, etc.)
    connections_found = len(result.connections)
    protocol_breakdown: dict[str, int] = {}
    for conn in result.connections:
        proto = conn.edge_type.value if conn.edge_type else "other"
        protocol_breakdown[proto] = protocol_breakdown.get(proto, 0) + 1

    # Asset detail for asset-producing parsers (Defender, AD, Google, Jamf, etc.)
    top_assets = [
        {
            "name": (a.display_name or a.raw_id or "")[:80],
            "type": a.asset_type.value if hasattr(a.asset_type, "value") else str(a.asset_type),
            "platform": a.platform.value if hasattr(a.platform, "value") else str(a.platform),
            "ip": a.ip_address or "",
            "os": (a.os_version or "")[:60],
            "internet_facing": a.is_internet_facing,
            "criticality": a.criticality.value if hasattr(a.criticality, "value") else str(a.criticality),
        }
        for a in result.assets
    ][:100]

    asset_type_breakdown: dict[str, int] = {}
    for a in result.assets:
        t = a.asset_type.value if hasattr(a.asset_type, "value") else str(a.asset_type)
        asset_type_breakdown[t] = asset_type_breakdown.get(t, 0) + 1

    # Alert detail for alert-producing parsers (Defender Alerts, CrowdStrike, Sentinel, etc.)
    alert_sev_count: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for al in result.alerts:
        sev = (al.severity.value if hasattr(al.severity, "value") else str(al.severity)).lower()
        if sev in alert_sev_count:
            alert_sev_count[sev] += 1
    alerts_total = sum(alert_sev_count.values())

    top_alerts = [
        {
            "technique": al.mitre_technique,
            "category": al.category or "",
            "asset": al.raw_asset_id or "",
            "ip": al.asset_ip or "",
            "severity": (al.severity.value if hasattr(al.severity, "value") else str(al.severity)).lower(),
            "confidence": round(al.confidence or 1.0, 2),
        }
        for al in result.alerts
    ][:100]

    # Parse optional scan_date (AI tenants pass sim_date; real tenants omit it)
    parsed_scan_date: date | None = None
    if scan_date:
        try:
            parsed_scan_date = date.fromisoformat(scan_date)
        except ValueError:
            pass

    scan = Scan(
        id=scan_id,
        tenant_id=tenant_id,
        name=name,
        provider=CloudProvider.upload,
        status=ScanStatus.completed,
        scan_date=parsed_scan_date,
        config={"parser": parser.PRODUCT_SLUG, "filename": filename, "s3_key": s3_key},
        result_summary={
            "assets_discovered": len(result.assets),
            "top_assets": top_assets if top_assets else None,
            "asset_type_breakdown": asset_type_breakdown if asset_type_breakdown else None,
            "vulnerabilities_found": vuln_total,
            "vulnerabilities": {**vuln_sev_count, "total": vuln_total} if vuln_total > 0 else None,
            "top_cves": top_cves if top_cves else None,
            "connections_found": connections_found if connections_found > 0 else None,
            "protocol_breakdown": protocol_breakdown if connections_found > 0 else None,
            "alerts_found": alerts_total if alerts_total > 0 else None,
            "alert_severity_breakdown": {**alert_sev_count, "total": alerts_total} if alerts_total > 0 else None,
            "top_alerts": top_alerts if top_alerts else None,
            "attack_paths_found": len(inferred_paths),
            "risk_score": risk_score,
            "parse_errors": len(result.errors),
            "attack_paths": [
                {"id": p["id"], "name": p["name"], "severity": p["severity"], "techniques": p["techniques"]}
                for p in inferred_paths
            ],
        },
        started_at=now,
        completed_at=now,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    threading.Thread(
        target=_upsert_daily_snapshot,
        args=(tenant_id, scan_id, parsed_scan_date),
        daemon=True,
    ).start()

    # Background CVE enrichment: replace keyword-based KEV + severity-proxy
    # exploitability with real EPSS scores and CISA KEV catalog lookup.
    if result.vulns:
        from app.core.neo4j import driver as _neo4j_driver
        cve_list = list({v.cve for v in result.vulns if v.cve})
        threading.Thread(
            target=enrich_vulns_background,
            args=(tenant_id, cve_list, _SessionLocal, _neo4j_driver),
            daemon=True,
        ).start()

    return scan


@router.post("/seed-trends", status_code=status.HTTP_201_CREATED)
def seed_trends(
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
):
    """
    DEV ONLY — insert 13 weeks of synthetic scan data for the current tenant.
    Simulates a realistic K-12 district: early FAILs → improving → PASS streak.
    Safe to call multiple times (deletes existing seeded rows first).
    """
    # Delete any previously seeded rows for this tenant
    db.query(Scan).filter(
        Scan.tenant_id == member.tenant_id,
        Scan.name.like("seed-%"),
    ).delete(synchronize_session=False)
    db.commit()

    now = datetime.utcnow()
    # Monday of current week
    this_monday = (now - timedelta(days=now.weekday())).replace(
        hour=12, minute=0, second=0, microsecond=0
    )

    # 13 weeks of data: (weeks_ago, attack_paths, assets, parse_errors, risk_score)
    # Pattern: weeks 13-11 FAIL, week 10 partial, weeks 9-1 PASS with improving assets
    weekly_plan = [
        (12, 2, 620,  2, 6.5),   # W1  — FAIL: early, errors, low paths
        (11, 1, 580,  3, 5.0),   # W2  — FAIL: bad week
        (10, 3, 710,  1, 7.5),   # W3  — FAIL: 3 paths, 1 error
        (9,  4, 890,  1, 9.0),   # W4  — FAIL: 4 paths but has error
        (8,  4, 940,  0, 9.5),   # W5  — PASS: first clean week
        (7,  4, 1020, 0, 10.0),  # W6  — PASS
        (6,  4, 1050, 0, 10.0),  # W7  — PASS
        (5,  4, 1080, 0, 10.0),  # W8  — PASS
        (4,  4, 1120, 0, 10.0),  # W9  — PASS
        (3,  4, 1150, 0, 10.0),  # W10 — PASS
        (2,  4, 1160, 0, 10.0),  # W11 — PASS
        (1,  4, 1170, 0, 10.0),  # W12 — PASS
        (0,  4, 1180, 0, 10.0),  # W13 — PASS (current week)
    ]

    inserted = []
    for weeks_ago, paths, assets, errors, risk in weekly_plan:
        ts = this_monday - timedelta(weeks=weeks_ago) + timedelta(days=1)  # Tuesday
        scan = Scan(
            id=str(uuid.uuid4()),
            tenant_id=member.tenant_id,
            name=f"seed-week-{13 - weeks_ago}",
            provider=CloudProvider.upload,
            status=ScanStatus.completed,
            config={"parser": "seeded", "filename": "synthetic.csv"},
            result_summary={
                "assets_discovered": assets,
                "attack_paths_found": paths,
                "risk_score": risk,
                "parse_errors": errors,
                "attack_paths": [
                    {"name": "AP-K12-001", "severity": "critical", "techniques": ["T1566"]},
                    {"name": "AP-K12-002", "severity": "critical", "techniques": ["T1190"]},
                    {"name": "AP-K12-003", "severity": "high",     "techniques": ["T1068"]},
                    {"name": "AP-K12-004", "severity": "high",     "techniques": ["T1021"]},
                ][:paths],
            },
            started_at=ts,
            completed_at=ts,
            created_at=ts,
        )
        db.add(scan)
        inserted.append(f"seed-week-{13 - weeks_ago}")

    db.commit()
    return {"seeded": len(inserted), "weeks": inserted}


@router.get("/history")
def get_scan_history(
    weeks: int = Query(default=13, ge=1, le=52),
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
):
    """Return weekly aggregated scan data for the last N weeks."""
    now = datetime.utcnow()
    cutoff = now - timedelta(weeks=weeks)

    scans = (
        db.query(Scan)
        .filter(
            Scan.tenant_id == member.tenant_id,
            Scan.status == ScanStatus.completed,
            Scan.created_at >= cutoff,
        )
        .order_by(Scan.created_at)
        .all()
    )

    # Group scans by ISO (year, week)
    week_buckets: dict[tuple[int, int], list[Scan]] = {}
    for scan in scans:
        key = scan.created_at.isocalendar()[:2]
        week_buckets.setdefault(key, []).append(scan)

    # Build all ISO weeks in range (Monday of each week)
    result_weeks = []
    # Find the Monday of the cutoff week
    current_monday = (now - timedelta(days=now.weekday())).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    # Walk backwards to fill weeks, then reverse
    week_starts = []
    ptr = current_monday
    for _ in range(weeks):
        week_starts.append(ptr)
        ptr -= timedelta(weeks=1)
    week_starts.reverse()

    for monday in week_starts:
        iso = monday.isocalendar()
        key = (iso[0], iso[1])
        week_label = f"{iso[0]}-W{iso[1]:02d}"
        week_start_str = monday.strftime("%Y-%m-%d")

        bucket = week_buckets.get(key, [])
        if not bucket:
            result_weeks.append({
                "week_label": week_label,
                "week_start": week_start_str,
                "risk_score": 0.0,
                "assets_discovered": 0,
                "attack_paths_found": 0,
                "parse_errors": 0,
                "scan_count": 0,
                "passed": False,
            })
            continue

        risk_score = max(
            (s.result_summary.get("risk_score") or 0.0) for s in bucket
        )
        attack_paths_found = max(
            (s.result_summary.get("attack_paths_found") or 0) for s in bucket
        )
        assets_discovered = max(
            (s.result_summary.get("assets_discovered") or 0) for s in bucket
        )
        parse_errors = sum(
            (s.result_summary.get("parse_errors") or 0) for s in bucket
        )
        scan_count = len(bucket)
        passed = risk_score >= 7.5 and parse_errors == 0

        result_weeks.append({
            "week_label": week_label,
            "week_start": week_start_str,
            "risk_score": risk_score,
            "assets_discovered": assets_discovered,
            "attack_paths_found": attack_paths_found,
            "parse_errors": parse_errors,
            "scan_count": scan_count,
            "passed": passed,
        })

    # Trailing consecutive pass streak
    consecutive_passes = 0
    for w in reversed(result_weeks):
        if w["scan_count"] > 0 and w["passed"]:
            consecutive_passes += 1
        elif w["scan_count"] > 0:
            break

    return {
        "weeks": result_weeks,
        "consecutive_passes": consecutive_passes,
        "total_weeks": weeks,
    }


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(
    scan_id: str,
    member=Depends(require_admin()),
    db: Session = Depends(get_db),
):
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.tenant_id == member.tenant_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    # Graph nodes are tenant-scoped and persistent across scans — only remove the Postgres record
    db.delete(scan)
    db.commit()


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(
    scan_id: str,
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
):
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.tenant_id == member.tenant_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@router.get("/{scan_id}/raw", response_class=PlainTextResponse)
def get_scan_raw(
    scan_id: str,
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
):
    """Return the raw uploaded file content for a scan (fetched from S3)."""
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.tenant_id == member.tenant_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    s3_key = (scan.config or {}).get("s3_key")
    if not s3_key or not settings.scan_storage_s3_bucket:
        raise HTTPException(status_code=404, detail="Raw file not available — S3 storage was not configured when this scan was uploaded")
    try:
        s3 = boto3.client("s3", region_name="us-west-2")
        obj = s3.get_object(Bucket=settings.scan_storage_s3_bucket, Key=s3_key)
        content = obj["Body"].read().decode("utf-8", errors="replace")
        filename = (scan.config or {}).get("filename", "raw_file")
        return PlainTextResponse(content, headers={"Content-Disposition": f'inline; filename="{filename}"'})
    except botocore.exceptions.ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code in ("NoSuchKey", "404"):
            raise HTTPException(status_code=404, detail="Raw file not found in storage")
        raise HTTPException(status_code=502, detail=f"Storage error: {code}")


@router.post("/{scan_id}/backfill", response_model=ScanResponse)
def backfill_scan(
    scan_id: str,
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
    neo4j=Depends(get_neo4j),
):
    """
    Reconstruct missing result_summary fields (top_assets, top_cves, top_alerts,
    connections_found, etc.) from Postgres for scans that predate those fields.
    Safe to call multiple times — only patches fields that are currently null/missing.
    """
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.tenant_id == member.tenant_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.status != ScanStatus.completed:
        raise HTTPException(status_code=400, detail="Scan is not completed")

    rs = dict(scan.result_summary or {})

    # Helper: query by scan_id first; if nothing found, fall back to tenant-wide.
    # The asset upsert overwrites scan_id with the latest scan, so old scan IDs
    # return 0 rows — falling back to tenant-wide is the correct recovery.
    def _assets(limit: int = 100):
        rows = db.query(TenantAsset).filter(
            TenantAsset.scan_id == scan_id,
            TenantAsset.tenant_id == member.tenant_id,
        ).limit(limit).all()
        if not rows:
            rows = db.query(TenantAsset).filter(
                TenantAsset.tenant_id == member.tenant_id,
            ).limit(limit).all()
        return rows

    def _vulns(limit: int = 50):
        rows = db.query(TenantVulnerability).filter(
            TenantVulnerability.scan_id == scan_id,
            TenantVulnerability.tenant_id == member.tenant_id,
        ).order_by(TenantVulnerability.cvss_score.desc()).limit(limit).all()
        if not rows:
            rows = db.query(TenantVulnerability).filter(
                TenantVulnerability.tenant_id == member.tenant_id,
            ).order_by(TenantVulnerability.cvss_score.desc()).limit(limit).all()
        return rows

    def _alerts(limit: int = 100):
        rows = db.query(TenantAlert).filter(
            TenantAlert.scan_id == scan_id,
            TenantAlert.tenant_id == member.tenant_id,
        ).limit(limit).all()
        if not rows:
            rows = db.query(TenantAlert).filter(
                TenantAlert.tenant_id == member.tenant_id,
            ).limit(limit).all()
        return rows

    # ── Assets ────────────────────────────────────────────────────────────────
    if rs.get("top_assets") is None and (rs.get("assets_discovered") or 0) > 0:
        assets = _assets()
        if assets:
            top_assets = [
                {
                    "name": (a.display_name or a.raw_id or "")[:80],
                    "type": a.asset_type or "Endpoint",
                    "platform": a.platform or "Unknown",
                    "ip": a.ip_address or "",
                    "os": (a.os_version or "")[:60],
                    "internet_facing": a.is_internet_facing,
                    "criticality": a.criticality or "Medium",
                }
                for a in assets
            ]
            asset_type_breakdown: dict[str, int] = {}
            for a in assets:
                t = a.asset_type or "Endpoint"
                asset_type_breakdown[t] = asset_type_breakdown.get(t, 0) + 1
            rs["top_assets"] = top_assets
            rs["asset_type_breakdown"] = asset_type_breakdown

    # ── Vulnerabilities ───────────────────────────────────────────────────────
    if rs.get("top_cves") is None and (rs.get("vulnerabilities_found") or 0) > 0:
        vulns = _vulns()
        if vulns:
            sev_count: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for v in vulns:
                sev = (v.severity or "medium").lower()
                if sev in sev_count:
                    sev_count[sev] += 1
            vuln_total = sum(sev_count.values())
            rs["top_cves"] = [
                {
                    "cve": v.cve,
                    "cvss": round(v.cvss_score or 0.0, 1),
                    "severity": (v.severity or "medium").lower(),
                    "host": v.asset_raw_id or "",
                    "name": v.name or "",
                }
                for v in vulns if v.cve
            ]
            if not rs.get("vulnerabilities"):
                rs["vulnerabilities"] = {**sev_count, "total": vuln_total}

    # ── Connections (Neo4j) ───────────────────────────────────────────────────
    _conn_parsers = {"cisco_meraki", "fortigate", "sonicwall", "ubiquiti_unifi",
                     "vpc_flow", "azure_nsg_flow", "carbon_black_network", "cortex_xdr_network"}
    _is_conn_scan = (scan.config or {}).get("parser") in _conn_parsers
    if rs.get("connections_found") is None and _is_conn_scan:
        rows = neo4j.run(
            """
            MATCH (a:Asset {tenant_id: $tid})-[r:CAN_REACH]->(b:Asset {tenant_id: $tid})
            RETURN r.protocol AS protocol, count(r) AS cnt
            """,
            tid=member.tenant_id,
        )
        proto_breakdown: dict[str, int] = {}
        for row in rows:
            proto = row["protocol"] or "other"
            proto_breakdown[proto] = proto_breakdown.get(proto, 0) + int(row["cnt"])
        total_conns = sum(proto_breakdown.values())
        # Store even if 0 — prevents repeated backfill attempts
        rs["connections_found"] = total_conns if total_conns > 0 else None
        rs["protocol_breakdown"] = proto_breakdown if total_conns > 0 else None

    # ── Alerts ────────────────────────────────────────────────────────────────
    # Check alerts_found OR parser slug (old scans predate alerts_found field)
    _alert_parsers = {"defender_alerts", "crowdstrike_detections", "sentinel", "splunk", "cortex_xdr_alerts"}
    _is_alert_scan = (scan.config or {}).get("parser") in _alert_parsers
    if rs.get("top_alerts") is None and ((rs.get("alerts_found") or 0) > 0 or _is_alert_scan):
        alerts = _alerts()
        if alerts:
            alert_sev: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for al in alerts:
                sev = (al.severity or "medium").lower()
                if sev in alert_sev:
                    alert_sev[sev] += 1
            alerts_total = sum(alert_sev.values())
            rs["top_alerts"] = [
                {
                    "technique": al.mitre_technique,
                    "category": al.category or "",
                    "asset": al.asset_raw_id or "",
                    "ip": al.asset_ip or "",
                    "severity": (al.severity or "medium").lower(),
                    "confidence": round(al.confidence or 1.0, 2),
                }
                for al in alerts
            ]
            rs["alert_severity_breakdown"] = {**alert_sev, "total": alerts_total}

    scan.result_summary = rs
    db.commit()
    db.refresh(scan)
    return scan
