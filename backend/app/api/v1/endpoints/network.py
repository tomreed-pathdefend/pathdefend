from fastapi import APIRouter, Depends, Query
from typing import Optional
from neo4j import Session as Neo4jSession
from sqlalchemy.orm import Session
from app.core.neo4j import get_neo4j
from app.core.auth import require_analyst
from app.core.database import get_db

router = APIRouter()


@router.get("/available-dates")
def get_network_available_dates(
    member=Depends(require_analyst()),
    db: Session = Depends(get_db),
):
    from app.models.daily_snapshot import DailySnapshot
    rows = (
        db.query(DailySnapshot.snapshot_date)
        .filter(
            DailySnapshot.tenant_id == member.tenant_id,
            DailySnapshot.edges_total > 0,
        )
        .order_by(DailySnapshot.snapshot_date)
        .all()
    )
    return [str(r[0]) for r in rows]


@router.get("/")
def list_network_edges(
    protocol: Optional[str] = Query(None),
    date_from: Optional[str] = Query(None),
    date_to: Optional[str] = Query(None),
    member=Depends(require_analyst()),
    neo4j: Neo4jSession = Depends(get_neo4j),
    db: Session = Depends(get_db),
):
    """Return all CAN_REACH edges in the tenant's graph."""
    records = neo4j.run(
        """
        MATCH (src:Asset {tenant_id: $tid})-[r:CAN_REACH]->(tgt:Asset {tenant_id: $tid})
        RETURN
            src.id            AS src_id,
            src.name          AS src_name,
            src.type          AS src_type,
            src.ip_address    AS src_ip,
            src.internet_facing AS src_facing,
            tgt.id            AS tgt_id,
            tgt.name          AS tgt_name,
            tgt.type          AS tgt_type,
            tgt.ip_address    AS tgt_ip,
            tgt.critical      AS tgt_critical,
            r.protocol        AS protocol,
            r.port            AS port,
            r.first_seen_at   AS first_seen_at,
            r.last_seen_at    AS last_seen_at
        ORDER BY src.name, tgt.name
        LIMIT 1000
        """,
        tid=member.tenant_id,
    )

    edges = []
    protocol_counts: dict[str, int] = {}

    for rec in records:
        proto = rec["protocol"] or ""
        port = rec["port"]
        port_str = str(port) if port else ""

        if protocol and proto.lower() != protocol.lower():
            continue

        # Neo4j returns DateTime objects for datetime properties — convert to
        # ISO string first so [:10] slicing works reliably.
        last_seen = str(rec["last_seen_at"]) if rec["last_seen_at"] is not None else ""
        first_seen = str(rec["first_seen_at"]) if rec["first_seen_at"] is not None else ""
        edge_last_date = last_seen[:10]
        edge_first_date = first_seen[:10]
        # "Active on date X" semantics: first_seen <= date_to AND last_seen >= date_from
        if date_from and edge_last_date and edge_last_date < date_from:
            continue
        if date_to and edge_first_date and edge_first_date > date_to:
            continue

        protocol_counts[proto] = protocol_counts.get(proto, 0) + 1
        edges.append({
            "src_id":       rec["src_id"] or "",
            "src_name":     rec["src_name"] or "",
            "src_type":     rec["src_type"] or "Asset",
            "src_ip":       rec["src_ip"] or "",
            "src_facing":   bool(rec["src_facing"]),
            "tgt_id":       rec["tgt_id"] or "",
            "tgt_name":     rec["tgt_name"] or "",
            "tgt_type":     rec["tgt_type"] or "Asset",
            "tgt_ip":       rec["tgt_ip"] or "",
            "tgt_critical": bool(rec["tgt_critical"]),
            "protocol":     proto,
            "port":         port_str,
            "first_seen_at": first_seen,
            "last_seen_at":  last_seen,
        })

    return {
        "total": len(edges),
        "protocol_breakdown": protocol_counts,
        "edges": edges,
    }
