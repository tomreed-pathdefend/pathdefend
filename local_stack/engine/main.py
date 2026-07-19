"""
PathDefend Local Stack — Attack Path Engine
--------------------------------------------
Finds attack paths in the ontology graph using Cypher (graph traversal)
+ Python (scoring, MITRE matching, ranking).

Strategy:
1. Find all internet-facing entry points (Cypher)
2. From each entry point, find reachable high-value targets (Cypher, max 6 hops)
3. Score each path in Python using CVE/CVSS, KEV status, alert presence, hop count
4. Write scored paths to Postgres for the Pattern Miner to consume
"""

from __future__ import annotations
import os
import sys
import uuid
import json
from dataclasses import dataclass, field

import psycopg2
import psycopg2.extras
from neo4j import GraphDatabase

sys.path.insert(0, "/app")

DB_DSN     = os.environ.get("DATABASE_URL",  "postgresql://pathdefend:pathdefend@postgres:5432/pathdefend_local")
NEO4J_URI  = os.environ.get("NEO4J_URI",     "bolt://neo4j:7687")
NEO4J_USER = os.environ.get("NEO4J_USER",    "neo4j")
NEO4J_PASS = os.environ.get("NEO4J_PASSWORD","PathDefend!")
MAX_HOPS   = int(os.environ.get("MAX_HOPS", "6"))
MAX_PATHS  = int(os.environ.get("MAX_PATHS", "5000"))  # cap before mining


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

# Weight of each factor in the 0–10 risk score
_W_CVSS        = 0.35
_W_KEV         = 0.25
_W_ALERTS      = 0.20
_W_HOPS        = 0.10   # fewer hops = higher risk
_W_CRITICALITY = 0.10

_CRITICALITY_SCORE = {"Critical": 10, "High": 8, "Medium": 5, "Low": 2, "Info": 0}


def score_path(steps: list[dict]) -> float:
    """Score a path 0–10. Higher = more dangerous."""
    if not steps:
        return 0.0

    max_cvss   = max((s.get("max_cvss", 0.0) for s in steps), default=0.0)
    has_kev    = any(s.get("has_kev", False) for s in steps)
    alert_count = sum(len(s.get("alert_techniques", [])) for s in steps)
    hop_count  = len(steps)
    target     = steps[-1]
    crit_score = _CRITICALITY_SCORE.get(target.get("criticality", "Medium"), 5)

    cvss_norm  = max_cvss / 10.0
    kev_score  = 1.0 if has_kev else 0.0
    alert_norm = min(alert_count / 5.0, 1.0)          # cap at 5 alerts
    hop_norm   = max(0, (MAX_HOPS - hop_count)) / MAX_HOPS   # shorter = riskier
    crit_norm  = crit_score / 10.0

    score = (
        _W_CVSS        * cvss_norm  +
        _W_KEV         * kev_score  +
        _W_ALERTS      * alert_norm +
        _W_HOPS        * hop_norm   +
        _W_CRITICALITY * crit_norm
    ) * 10.0

    return round(score, 2)


# ---------------------------------------------------------------------------
# Main engine
# ---------------------------------------------------------------------------

def run():
    print("[engine] Starting attack path engine...")

    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASS))
    pg = psycopg2.connect(DB_DSN)

    # Ensure output table exists
    with pg.cursor() as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS attack_paths (
                path_id TEXT PRIMARY KEY,
                entry_point_type TEXT,
                target_type TEXT,
                target_criticality TEXT,
                steps JSONB,
                hop_count INT,
                risk_score FLOAT,
                mitre_techniques JSONB,
                cves_involved JSONB,
                technology_stack JSONB,
                created_at TIMESTAMPTZ DEFAULT NOW()
            );
            TRUNCATE attack_paths;
        """)
    pg.commit()

    paths_found = 0

    with driver.session() as neo:
        # ── Step 1: Find entry points ─────────────────────────────────────────
        entry_points = neo.run("""
            MATCH (n:Asset)
            WHERE n.is_internet_facing = true
            RETURN n.pd_id AS pd_id, n.node_type AS node_type
        """).data()

        print(f"[engine] Found {len(entry_points)} internet-facing entry points")

        # ── Step 2: Find high-value targets ──────────────────────────────────
        # Targets = Database, Identity, high-criticality servers
        targets = neo.run("""
            MATCH (n:Asset)
            WHERE n.node_type IN ['Database', 'Identity'] OR n.criticality IN ['Critical', 'High']
            RETURN n.pd_id AS pd_id, n.node_type AS node_type, n.criticality AS criticality
        """).data()

        target_ids = {t["pd_id"] for t in targets}
        print(f"[engine] Found {len(targets)} high-value targets")

        # ── Step 3: Find paths from each entry point ──────────────────────────
        for entry in entry_points:
            if paths_found >= MAX_PATHS:
                break

            result = neo.run("""
                MATCH path = (entry:Asset {pd_id: $entry_id})-[:CONNECTS*1..$max_hops]->(target:Asset)
                WHERE target.pd_id IN $target_ids
                  AND entry.pd_id <> target.pd_id
                RETURN
                    [node IN nodes(path) | {
                        pd_id:             node.pd_id,
                        node_type:         node.node_type,
                        criticality:       node.criticality,
                        max_cvss:          node.max_cvss,
                        has_kev:           node.has_kev,
                        alert_techniques:  node.alert_techniques,
                        technology_stack:  node.technology_stack
                    }] AS steps,
                    [rel IN relationships(path) | rel.edge_type] AS edge_types,
                    target.node_type AS target_type,
                    target.criticality AS target_criticality
                LIMIT 100
            """, {
                "entry_id":   entry["pd_id"],
                "max_hops":   MAX_HOPS,
                "target_ids": list(target_ids),
            })

            for row in result:
                steps       = row["steps"]
                edge_types  = row["edge_types"]
                risk_score  = score_path(steps)

                # Collect all MITRE techniques and CVEs across the path
                mitre = list({t for s in steps for t in (s.get("alert_techniques") or []) if t})
                cves  = []   # CVEs are in Postgres canonical_vulns, not in Neo4j nodes directly
                tech  = list({t for s in steps for t in (s.get("technology_stack") or []) if t})

                # Enrich CVEs from Postgres for nodes in this path
                node_ids = [s["pd_id"] for s in steps]
                with pg.cursor() as cur:
                    cur.execute(
                        "SELECT DISTINCT cve FROM canonical_vulns WHERE pd_asset_id = ANY(%s) AND cve != ''",
                        (node_ids,)
                    )
                    cves = [r[0] for r in cur.fetchall()]

                path_id = str(uuid.uuid4())
                with pg.cursor() as cur:
                    cur.execute("""
                        INSERT INTO attack_paths
                            (path_id, entry_point_type, target_type, target_criticality,
                             steps, hop_count, risk_score, mitre_techniques, cves_involved, technology_stack)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """, (
                        path_id,
                        entry["node_type"],
                        row["target_type"],
                        row["target_criticality"],
                        psycopg2.extras.Json(steps),
                        len(steps) - 1,  # hops = edges = nodes - 1
                        risk_score,
                        psycopg2.extras.Json(mitre),
                        psycopg2.extras.Json(cves),
                        psycopg2.extras.Json(tech),
                    ))
                pg.commit()
                paths_found += 1

                if paths_found >= MAX_PATHS:
                    break

    driver.close()
    pg.close()
    print(f"[engine] Done — {paths_found} attack paths written")
    return {"paths_found": paths_found}


if __name__ == "__main__":
    run()
