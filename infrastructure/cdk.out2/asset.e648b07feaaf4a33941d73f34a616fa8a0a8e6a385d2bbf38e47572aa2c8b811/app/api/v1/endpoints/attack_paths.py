from fastapi import APIRouter, Depends, HTTPException
from neo4j import Session as Neo4jSession
from app.core.neo4j import get_neo4j
from app.core.auth import get_tenant_id

router = APIRouter()


@router.get("/{scan_id}")
def get_attack_paths(
    scan_id: str,
    tenant_id: str = Depends(get_tenant_id),
    neo4j: Neo4jSession = Depends(get_neo4j),
):
    """Return all attack paths discovered in a scan as a graph."""
    result = neo4j.run(
        """
        MATCH path = (entry:Asset {scan_id: $scan_id, tenant_id: $tenant_id, entry_point: true})
              -[:CAN_REACH*1..10]->
              (target:Asset {critical: true})
        RETURN path
        LIMIT 50
        """,
        scan_id=scan_id,
        tenant_id=tenant_id,
    )
    paths = []
    for record in result:
        p = record["path"]
        paths.append({
            "nodes": [dict(n) for n in p.nodes],
            "relationships": [{"type": r.type, "from": r.start_node.id, "to": r.end_node.id} for r in p.relationships],
        })
    return {"scan_id": scan_id, "paths": paths}


@router.get("/blast-radius/{node_id}")
def get_blast_radius(
    node_id: str,
    tenant_id: str = Depends(get_tenant_id),
    neo4j: Neo4jSession = Depends(get_neo4j),
):
    """Return all assets reachable from a compromised node."""
    result = neo4j.run(
        """
        MATCH (start:Asset {id: $node_id, tenant_id: $tenant_id})
        MATCH (start)-[:CAN_REACH*1..]->(reachable:Asset)
        RETURN reachable, count(reachable) as total
        """,
        node_id=node_id,
        tenant_id=tenant_id,
    )
    nodes = [{"asset": dict(r["reachable"]), "total": r["total"]} for r in result]
    return {"node_id": node_id, "blast_radius": nodes}
