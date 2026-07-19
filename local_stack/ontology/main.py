"""
PathDefend Local Stack — Ontology Builder
------------------------------------------
Reads canonical (pseudonymized) assets, vulns, alerts, and connections
from Postgres and builds the ontology graph in local Neo4j.

Graph schema:
  Nodes: (:Asset {pd_id, node_type, platform, technology_stack,
                   is_internet_facing, criticality, vuln_count,
                   max_cvss, has_kev, alert_techniques})
  Edges: [:CONNECTS {edge_type, is_bidirectional}]
"""

from __future__ import annotations
import os
import sys

import psycopg2
import psycopg2.extras
from neo4j import GraphDatabase

DB_DSN     = os.environ.get("DATABASE_URL",  "postgresql://pathdefend:pathdefend@postgres:5432/pathdefend_local")
NEO4J_URI  = os.environ.get("NEO4J_URI",     "bolt://neo4j:7687")
NEO4J_USER = os.environ.get("NEO4J_USER",    "neo4j")
NEO4J_PASS = os.environ.get("NEO4J_PASSWORD","PathDefend!")


def pg_conn():
    return psycopg2.connect(DB_DSN)


def run():
    print("[ontology] Starting ontology build...")

    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASS))
    pg = pg_conn()

    with driver.session() as neo:
        # Clear previous run's graph
        neo.run("MATCH (n:Asset) DETACH DELETE n")
        print("[ontology] Cleared previous graph")

        # ── Load assets ──────────────────────────────────────────────────────
        with pg.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
            cur.execute("""
                SELECT
                    a.pd_id,
                    a.asset_type,
                    a.platform,
                    a.technology_stack,
                    a.is_internet_facing,
                    a.criticality,
                    COUNT(DISTINCT v.id)                        AS vuln_count,
                    COALESCE(MAX(v.cvss), 0.0)                 AS max_cvss,
                    BOOL_OR(COALESCE(v.is_kev, FALSE))         AS has_kev,
                    ARRAY_AGG(DISTINCT al.mitre_technique)
                        FILTER (WHERE al.mitre_technique IS NOT NULL) AS alert_techniques
                FROM canonical_assets a
                LEFT JOIN canonical_vulns   v  ON v.pd_asset_id  = a.pd_id
                LEFT JOIN canonical_alerts  al ON al.pd_asset_id = a.pd_id
                GROUP BY a.pd_id, a.asset_type, a.platform,
                         a.technology_stack, a.is_internet_facing, a.criticality
            """)
            assets = cur.fetchall()

        node_count = 0
        for asset in assets:
            neo.run("""
                MERGE (a:Asset {pd_id: $pd_id})
                SET a.node_type          = $node_type,
                    a.platform           = $platform,
                    a.technology_stack   = $technology_stack,
                    a.is_internet_facing = $is_internet_facing,
                    a.criticality        = $criticality,
                    a.vuln_count         = $vuln_count,
                    a.max_cvss           = $max_cvss,
                    a.has_kev            = $has_kev,
                    a.alert_techniques   = $alert_techniques
            """, {
                "pd_id":              asset["pd_id"],
                "node_type":          asset["asset_type"],
                "platform":           asset["platform"],
                "technology_stack":   asset["technology_stack"] or [],
                "is_internet_facing": asset["is_internet_facing"],
                "criticality":        asset["criticality"],
                "vuln_count":         asset["vuln_count"],
                "max_cvss":           float(asset["max_cvss"]),
                "has_kev":            bool(asset["has_kev"]),
                "alert_techniques":   [t for t in (asset["alert_techniques"] or []) if t],
            })
            node_count += 1

        print(f"[ontology] Created {node_count} asset nodes")

        # ── Load connections (edges) ──────────────────────────────────────────
        with pg.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
            cur.execute("SELECT source_pd_id, target_pd_id, edge_type, is_bidirectional FROM canonical_connections")
            connections = cur.fetchall()

        edge_count = 0
        for conn in connections:
            neo.run("""
                MATCH (src:Asset {pd_id: $src_id})
                MATCH (dst:Asset {pd_id: $dst_id})
                MERGE (src)-[r:CONNECTS {edge_type: $edge_type}]->(dst)
                SET r.is_bidirectional = $is_bidirectional
            """, {
                "src_id":           conn["source_pd_id"],
                "dst_id":           conn["target_pd_id"],
                "edge_type":        conn["edge_type"],
                "is_bidirectional": conn["is_bidirectional"],
            })
            # Add reverse edge for bidirectional connections
            if conn["is_bidirectional"]:
                neo.run("""
                    MATCH (src:Asset {pd_id: $dst_id})
                    MATCH (dst:Asset {pd_id: $src_id})
                    MERGE (src)-[r:CONNECTS {edge_type: $edge_type}]->(dst)
                    SET r.is_bidirectional = true
                """, {
                    "src_id":    conn["source_pd_id"],
                    "dst_id":    conn["target_pd_id"],
                    "edge_type": conn["edge_type"],
                })
            edge_count += 1

        print(f"[ontology] Created {edge_count} edges")

        # ── Compute ontology stats ────────────────────────────────────────────
        result = neo.run("""
            MATCH (n:Asset)
            RETURN
                count(n) AS node_count,
                sum(n.is_internet_facing) AS internet_facing_count
        """).single()

        edge_result = neo.run("MATCH ()-[r:CONNECTS]->() RETURN count(r) AS edge_count").single()

        node_type_dist = {}
        for row in neo.run("MATCH (n:Asset) RETURN n.node_type AS t, count(*) AS c"):
            node_type_dist[row["t"]] = row["c"]

        edge_type_dist = {}
        for row in neo.run("MATCH ()-[r:CONNECTS]->() RETURN r.edge_type AS t, count(*) AS c"):
            edge_type_dist[row["t"]] = row["c"]

        stats = {
            "node_count":            result["node_count"],
            "edge_count":            edge_result["edge_count"],
            "internet_facing_count": int(result["internet_facing_count"] or 0),
            "node_type_distribution": node_type_dist,
            "edge_type_distribution": edge_type_dist,
        }
        print(f"[ontology] Stats: {stats}")

    pg.close()
    driver.close()
    print("[ontology] Done")
    return stats


if __name__ == "__main__":
    run()
