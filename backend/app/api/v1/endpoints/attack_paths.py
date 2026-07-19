from fastapi import APIRouter, Depends
from neo4j import Session as Neo4jSession
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.neo4j import get_neo4j
from app.core.auth import require_analyst
from app.utils.attack_path_runner import (
    run_attack_paths,
    serialize_node,
    ip_subnet,
    is_ip_address,
    assign_k12_pattern_id,
    _K12_NAMES,
    _K12_TECHNIQUES,
)
from app.utils.template_coverage import get_tenant_coverage

router = APIRouter()


@router.get("/")
def list_attack_paths(
    member=Depends(require_analyst()),
    neo4j: Neo4jSession = Depends(get_neo4j),
    db: Session = Depends(get_db),
):
    """
    Return all attack paths found via live Neo4j graph traversal for this tenant.

    Response shape:
      {
        "paths": [...],
        "topology_confidence": "observed" | "partial" | "inferred"
      }

    When topology_confidence is "inferred", no real network telemetry has been
    uploaded. All CAN_REACH edges are derived from /24 subnet co-membership.
    Attack paths exist but carry no real signal until Meraki/FortiGate/Panorama
    data is uploaded.
    """
    coverage = get_tenant_coverage(db, member.tenant_id)
    return run_attack_paths(member.tenant_id, neo4j, db=db, coverage=coverage)


@router.get("/{scan_id}")
def get_attack_paths(
    scan_id: str,
    member=Depends(require_analyst()),
    neo4j: Neo4jSession = Depends(get_neo4j),
):
    """Return attack paths for a scan as a node+edge graph via live Neo4j traversal."""
    nodes_map: dict[str, dict] = {}
    edges_map: dict[tuple, dict] = {}
    paths_out: list[dict] = []
    seen_patterns: set[tuple] = set()

    def _collect_path(p, cves: list[str] | None = None):
        raw_nodes: list[tuple[str, dict]] = []
        for node in p.nodes:
            props = dict(node)
            nid = props.get("id", str(node.element_id))
            raw_nodes.append((nid, serialize_node(node)))
        if not raw_nodes:
            return

        first_nid, first_data = raw_nodes[0]
        last_nid = raw_nodes[-1][0]
        entry_snap = nodes_map.get(first_nid, first_data)
        pattern_key = (
            entry_snap.get("type", ""),
            entry_snap.get("internet_facing", False),
            ip_subnet(entry_snap.get("ip_address", "")),
            last_nid,
        )
        if pattern_key in seen_patterns:
            return
        seen_patterns.add(pattern_key)

        path_node_ids = []
        for nid, data in raw_nodes:
            if nid not in nodes_map:
                nodes_map[nid] = data
            path_node_ids.append(nid)
        for rel in p.relationships:
            src = dict(rel.start_node).get("id", str(rel.start_node.element_id))
            tgt = dict(rel.end_node).get("id", str(rel.end_node.element_id))
            key = (src, tgt, rel.type)
            rel_props = dict(rel)
            proto = rel_props.get("protocol", "")
            port_val = str(rel_props.get("port", ""))
            proto_label = f"{proto}:{port_val}" if port_val and port_val not in ("", "0") else proto
            if key not in edges_map:
                edges_map[key] = {
                    "source": src, "target": tgt, "type": rel.type,
                    "protocols": [proto_label] if proto_label else [],
                }
            elif proto_label and proto_label not in edges_map[key]["protocols"]:
                edges_map[key]["protocols"].append(proto_label)
        sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        path_severity = max(
            (nodes_map[nid]["severity"] for nid in path_node_ids if nid in nodes_map),
            key=lambda s: sev_order.get(s, 0), default="low",
        )
        paths_out.append({
            "node_ids": path_node_ids,
            "severity": path_severity,
            "techniques": [],
            "cves": cves or [],
            "entry": nodes_map[path_node_ids[0]]["name"] if path_node_ids else "",
            "target": nodes_map[path_node_ids[-1]]["name"] if path_node_ids else "",
        })

    # Pattern 1: internet-facing → critical
    for record in neo4j.run(
        """
        MATCH path = (entry:Asset {tenant_id: $tenant_id, internet_facing: true})
              -[:CAN_REACH*1..6]->
              (target:Asset {tenant_id: $tenant_id, critical: true})
        WHERE entry <> target
        RETURN path ORDER BY length(path) DESC LIMIT 20
        """,
        tenant_id=member.tenant_id,
    ):
        _collect_path(record["path"])

    # Pattern 2: endpoint → critical
    for record in neo4j.run(
        """
        MATCH path = (entry:Asset {tenant_id: $tenant_id, type: 'Endpoint'})
              -[:CAN_REACH*1..4]->
              (target:Asset {tenant_id: $tenant_id, critical: true})
        WHERE NOT entry.internet_facing AND NOT entry.critical AND entry <> target
        RETURN path ORDER BY length(path) DESC LIMIT 20
        """,
        tenant_id=member.tenant_id,
    ):
        _collect_path(record["path"])

    # Pattern 3: internet-facing + KEV → critical
    for record in neo4j.run(
        """
        MATCH (entry:Asset {tenant_id: $tenant_id, internet_facing: true})
              -[:HAS_VULNERABILITY]->(v:Vulnerability {is_kev: true})
        MATCH path = (entry)-[:CAN_REACH*1..4]->(target:Asset {tenant_id: $tenant_id, critical: true})
        WHERE entry <> target
        RETURN path, collect(v.cve) as cves LIMIT 10
        """,
        tenant_id=member.tenant_id,
    ):
        _collect_path(record["path"], cves=list(record.get("cves", [])))

    # Pattern 4: high-CVSS (≥9.0) → critical
    for record in neo4j.run(
        """
        MATCH (entry:Asset {tenant_id: $tenant_id})-[:HAS_VULNERABILITY]->(v:Vulnerability)
        WHERE v.cvss_score >= 9.0 AND NOT entry.critical
        MATCH path = (entry)-[:CAN_REACH*1..4]->(target:Asset {tenant_id: $tenant_id, critical: true})
        WHERE entry <> target
        RETURN path, collect(v.cve) as cves LIMIT 10
        """,
        tenant_id=member.tenant_id,
    ):
        _collect_path(record["path"], cves=list(record.get("cves", [])))

    # Batch-enrich nodes with CVEs and alerts
    node_ids = list(nodes_map.keys())
    if node_ids:
        for rec in neo4j.run(
            """
            MATCH (a:Asset {tenant_id: $tid})-[:HAS_VULNERABILITY]->(v:Vulnerability)
            WHERE a.id IN $ids
            RETURN a.id AS aid,
                   collect(v.cve) AS cves,
                   collect(v.cvss_score) AS scores,
                   collect(v.name) AS names
            """,
            tid=member.tenant_id, ids=node_ids,
        ):
            nid = rec["aid"]
            if nid in nodes_map:
                nodes_map[nid]["cves"] = [
                    {"cve": c, "cvss": s, "name": n}
                    for c, s, n in zip(rec["cves"], rec["scores"], rec["names"])
                    if c
                ]

        for rec in neo4j.run(
            """
            MATCH (a:Asset {tenant_id: $tid})-[:TRIGGERED_ALERT]->(al:Alert)
            WHERE a.id IN $ids
            RETURN a.id AS aid,
                   collect(al.technique) AS techniques,
                   collect(al.category) AS categories,
                   collect(al.severity) AS severities
            """,
            tid=member.tenant_id, ids=node_ids,
        ):
            nid = rec["aid"]
            if nid in nodes_map:
                nodes_map[nid]["alerts"] = [
                    {"technique": t, "category": c, "severity": s}
                    for t, c, s in zip(rec["techniques"], rec["categories"], rec["severities"])
                    if t
                ]

    return {
        "scan_id": scan_id,
        "nodes": list(nodes_map.values()),
        "edges": list(edges_map.values()),
        "paths": paths_out,
    }


@router.get("/blast-radius/{node_id}")
def get_blast_radius(
    node_id: str,
    member=Depends(require_analyst()),
    neo4j: Neo4jSession = Depends(get_neo4j),
):
    """Return all assets reachable from a compromised node."""
    result = neo4j.run(
        """
        MATCH (start:Asset {id: $node_id, tenant_id: $tenant_id})
        MATCH (start)-[:CAN_REACH|HAS_ROLE|EXPOSES|TRIGGERS*1..]->(reachable:Asset)
        RETURN DISTINCT reachable
        """,
        node_id=node_id,
        tenant_id=member.tenant_id,
    )
    nodes = [serialize_node(r["reachable"]) for r in result]
    return {"node_id": node_id, "reachable_count": len(nodes), "nodes": nodes}
