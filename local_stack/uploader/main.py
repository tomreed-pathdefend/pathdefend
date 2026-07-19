"""
PathDefend Local Stack — Knowledge Package Generator + Uploader
----------------------------------------------------------------
Reads attack_patterns and canonical stats from Postgres.
Assembles an anonymized KnowledgePackage.
Uploads to PathDefend Cloud via HTTPS with API key auth.

Runs after the Pattern Miner completes.
"""

from __future__ import annotations
import json
import os
import sys
import uuid
from datetime import datetime, timezone

import httpx
import psycopg2
import psycopg2.extras

sys.path.insert(0, "/app")

from shared.schema import (
    KnowledgePackage, OntologyStats, AttackPattern,
    NodeType, EdgeType, Severity,
)

DB_DSN       = os.environ.get("DATABASE_URL",   "postgresql://pathdefend:pathdefend@postgres:5432/pathdefend_local")
CLOUD_URL    = os.environ.get("CLOUD_URL",       "http://backend:8000")
API_KEY      = os.environ.get("PATHDEFEND_API_KEY", "")
TENANT_ID    = os.environ.get("PATHDEFEND_TENANT_ID", "")
INDUSTRY     = os.environ.get("CUSTOMER_INDUSTRY", "unknown")
ORG_SIZE     = os.environ.get("CUSTOMER_SIZE",    "unknown")   # small|medium|large|enterprise


def get_conn():
    return psycopg2.connect(DB_DSN)


def build_package() -> KnowledgePackage:
    pg = get_conn()

    # ── Ontology stats ────────────────────────────────────────────────────────
    with pg.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
        cur.execute("SELECT COUNT(*) AS n FROM canonical_assets")
        node_count = cur.fetchone()["n"]

        cur.execute("SELECT COUNT(*) AS n FROM canonical_connections")
        edge_count = cur.fetchone()["n"]

        cur.execute("SELECT COUNT(*) AS n FROM canonical_assets WHERE is_internet_facing = TRUE")
        internet_facing = cur.fetchone()["n"]

        cur.execute("SELECT asset_type, COUNT(*) AS c FROM canonical_assets GROUP BY asset_type")
        node_dist = {row["asset_type"]: row["c"] for row in cur.fetchall()}

        cur.execute("SELECT edge_type, COUNT(*) AS c FROM canonical_connections GROUP BY edge_type")
        edge_dist = {row["edge_type"]: row["c"] for row in cur.fetchall()}

    ontology_stats = OntologyStats(
        node_count=node_count,
        edge_count=edge_count,
        internet_facing_count=internet_facing,
        node_type_distribution=node_dist,
        edge_type_distribution=edge_dist,
    )

    # ── Attack patterns ───────────────────────────────────────────────────────
    with pg.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
        cur.execute("""
            SELECT pattern_id, frequency, risk_score, entry_point_type, target_type,
                   target_criticality, hop_count_avg, mitre_techniques, cves,
                   technology_stack, edge_sequence
            FROM attack_patterns
            ORDER BY risk_score DESC
        """)
        rows = cur.fetchall()

    attack_patterns = []
    for row in rows:
        edge_seq = []
        for e in (row["edge_sequence"] or []):
            # edge_sequence stored as "NodeType→NodeType" strings; map to EdgeType if possible
            try:
                edge_seq.append(EdgeType(e))
            except ValueError:
                pass  # skip abstract node→node labels

        try:
            pattern = AttackPattern(
                pattern_id=row["pattern_id"],
                frequency=row["frequency"],
                risk_score=row["risk_score"],
                entry_point_type=NodeType(row["entry_point_type"]),
                target_type=NodeType(row["target_type"]),
                hop_count_avg=row["hop_count_avg"],
                mitre_techniques=row["mitre_techniques"] or [],
                cves=row["cves"] or [],
                technology_stack=row["technology_stack"] or [],
                edge_sequence=edge_seq,
            )
            attack_patterns.append(pattern)
        except Exception as e:
            print(f"[uploader] Skipping pattern {row['pattern_id']}: {e}")

    # ── Aggregate intelligence ────────────────────────────────────────────────
    all_mitre = list({t for p in attack_patterns for t in p.mitre_techniques})
    all_cves  = list({c for p in attack_patterns for c in p.cves})
    all_tech  = list({t for p in attack_patterns for t in p.technology_stack})

    # Risk features
    risk_scores = [p.risk_score for p in attack_patterns]
    risk_features = {
        "avg_risk":        round(sum(risk_scores) / len(risk_scores), 2) if risk_scores else 0.0,
        "max_risk":        max(risk_scores, default=0.0),
        "pattern_count":   float(len(attack_patterns)),
        "internet_facing_ratio": round(internet_facing / max(node_count, 1), 3),
    }

    pg.close()

    return KnowledgePackage(
        package_id=str(uuid.uuid4()),
        tenant_id=TENANT_ID,
        generated_at=datetime.now(timezone.utc),
        local_stack_version="1.0.0",
        ontology_stats=ontology_stats,
        attack_patterns=attack_patterns,
        mitre_techniques=all_mitre,
        cves=all_cves,
        technology_stack=all_tech,
        risk_features=risk_features,
        derived_context={
            "industry": INDUSTRY,
            "org_size": ORG_SIZE,
        },
    )


def upload(package: KnowledgePackage):
    if not API_KEY or not TENANT_ID:
        print("[uploader] PATHDEFEND_API_KEY or PATHDEFEND_TENANT_ID not set — skipping upload")
        return

    url = f"{CLOUD_URL}/api/agent/v1/knowledge-package"
    payload = package.model_dump(mode="json")

    print(f"[uploader] Uploading package {package.package_id} to {url}...")
    with httpx.Client(timeout=60) as client:
        response = client.post(
            url,
            json=payload,
            headers={
                "X-API-Key": API_KEY,
                "Content-Type": "application/json",
            },
        )

    if response.status_code in (200, 201):
        print(f"[uploader] Upload successful — {response.json()}")
    else:
        print(f"[uploader] Upload failed: {response.status_code} {response.text}")
        raise RuntimeError(f"Upload failed: {response.status_code}")


def run():
    print("[uploader] Building knowledge package...")
    package = build_package()
    print(f"[uploader] Package built — {len(package.attack_patterns)} patterns, "
          f"{len(package.mitre_techniques)} MITRE techniques, "
          f"{len(package.cves)} CVEs")

    # Always write a local copy for audit / debugging
    out_path = "/app/output/knowledge_package.json"
    os.makedirs("/app/output", exist_ok=True)
    with open(out_path, "w") as f:
        f.write(package.model_dump_json(indent=2))
    print(f"[uploader] Saved local copy to {out_path}")

    upload(package)
    return package.package_id


if __name__ == "__main__":
    run()
