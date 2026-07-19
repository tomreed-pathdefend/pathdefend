"""
PathDefend Local Stack — Normalizer Service
--------------------------------------------
Reads raw data from Postgres (written by Collector).
Normalizes → pseudonymizes → writes canonical records back to Postgres.
Runs as a batch job triggered by the pipeline orchestrator.
"""

from __future__ import annotations
import json
import os
import sys

import psycopg2
import psycopg2.extras

sys.path.insert(0, "/app")

from normalizer import (
    normalize_asset, normalize_vuln, normalize_alert, normalize_connection,
)
from pseudonymizer import pseudonymize_and_store, init_vault

DB_DSN = os.environ.get("DATABASE_URL", "postgresql://pathdefend:pathdefend@postgres:5432/pathdefend_local")


def get_conn():
    return psycopg2.connect(DB_DSN)


def init_canonical_tables(conn):
    with conn.cursor() as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS canonical_assets (
                pd_id TEXT PRIMARY KEY,
                asset_type TEXT,
                platform TEXT,
                os_version TEXT,
                technology_stack JSONB DEFAULT '[]',
                is_internet_facing BOOLEAN DEFAULT FALSE,
                criticality TEXT,
                processed_at TIMESTAMPTZ DEFAULT NOW()
            );
            CREATE TABLE IF NOT EXISTS canonical_vulns (
                id SERIAL PRIMARY KEY,
                pd_asset_id TEXT,
                cve TEXT,
                cvss FLOAT,
                exploitability FLOAT,
                is_kev BOOLEAN DEFAULT FALSE,
                processed_at TIMESTAMPTZ DEFAULT NOW()
            );
            CREATE TABLE IF NOT EXISTS canonical_alerts (
                id SERIAL PRIMARY KEY,
                pd_asset_id TEXT,
                mitre_technique TEXT,
                category TEXT,
                severity TEXT,
                confidence FLOAT,
                processed_at TIMESTAMPTZ DEFAULT NOW()
            );
            CREATE TABLE IF NOT EXISTS canonical_connections (
                id SERIAL PRIMARY KEY,
                source_pd_id TEXT,
                target_pd_id TEXT,
                edge_type TEXT,
                is_bidirectional BOOLEAN DEFAULT FALSE,
                processed_at TIMESTAMPTZ DEFAULT NOW()
            );
        """)
    conn.commit()


def run():
    print("[normalizer] Starting normalization run...")
    init_vault()

    conn = get_conn()
    init_canonical_tables(conn)

    # --- Assets ---
    with conn.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
        cur.execute("SELECT source, data FROM raw_assets")
        rows = cur.fetchall()

    asset_count = 0
    for row in rows:
        try:
            canonical = normalize_asset(row["source"], row["data"])
            pd_id = pseudonymize_and_store(canonical.raw_id, canonical.asset_type.value)
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO canonical_assets
                        (pd_id, asset_type, platform, os_version, technology_stack, is_internet_facing, criticality)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (pd_id) DO UPDATE SET
                        asset_type = EXCLUDED.asset_type,
                        platform = EXCLUDED.platform,
                        os_version = EXCLUDED.os_version,
                        technology_stack = EXCLUDED.technology_stack,
                        is_internet_facing = EXCLUDED.is_internet_facing,
                        criticality = EXCLUDED.criticality,
                        processed_at = NOW()
                """, (
                    pd_id, canonical.asset_type.value, canonical.platform.value,
                    canonical.os_version,
                    psycopg2.extras.Json(canonical.technology_stack),
                    canonical.is_internet_facing, canonical.criticality.value,
                ))
            conn.commit()
            asset_count += 1
        except Exception as e:
            print(f"[normalizer] Asset error: {e}")

    # --- Vulns ---
    with conn.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
        cur.execute("SELECT source, data FROM raw_vulns")
        rows = cur.fetchall()

    vuln_count = 0
    for row in rows:
        try:
            canonical = normalize_vuln(row["source"], row["data"])
            if not canonical:
                continue
            pd_id = pseudonymize_and_store(canonical.raw_asset_id)
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO canonical_vulns (pd_asset_id, cve, cvss, exploitability, is_kev)
                    VALUES (%s, %s, %s, %s, %s)
                """, (pd_id, canonical.cve, canonical.cvss, canonical.exploitability, canonical.is_kev))
            conn.commit()
            vuln_count += 1
        except Exception as e:
            print(f"[normalizer] Vuln error: {e}")

    # --- Alerts ---
    with conn.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
        cur.execute("SELECT source, data FROM raw_alerts")
        rows = cur.fetchall()

    alert_count = 0
    for row in rows:
        try:
            canonical = normalize_alert(row["source"], row["data"])
            if not canonical:
                continue
            pd_id = pseudonymize_and_store(canonical.raw_asset_id)
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO canonical_alerts (pd_asset_id, mitre_technique, category, severity, confidence)
                    VALUES (%s, %s, %s, %s, %s)
                """, (pd_id, canonical.mitre_technique, canonical.category,
                      canonical.severity.value, canonical.confidence))
            conn.commit()
            alert_count += 1
        except Exception as e:
            print(f"[normalizer] Alert error: {e}")

    # --- Connections ---
    with conn.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
        cur.execute("SELECT source, data FROM raw_connections")
        rows = cur.fetchall()

    conn_count = 0
    for row in rows:
        try:
            canonical = normalize_connection(row["source"], row["data"])
            if not canonical:
                continue
            src_pd = pseudonymize_and_store(canonical.source_raw_id)
            dst_pd = pseudonymize_and_store(canonical.target_raw_id)
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO canonical_connections (source_pd_id, target_pd_id, edge_type, is_bidirectional)
                    VALUES (%s, %s, %s, %s)
                """, (src_pd, dst_pd, canonical.edge_type.value, canonical.is_bidirectional))
            conn.commit()
            conn_count += 1
        except Exception as e:
            print(f"[normalizer] Connection error: {e}")

    conn.close()
    print(f"[normalizer] Done — assets={asset_count} vulns={vuln_count} alerts={alert_count} connections={conn_count}")
    return {"assets": asset_count, "vulns": vuln_count, "alerts": alert_count, "connections": conn_count}


if __name__ == "__main__":
    run()
