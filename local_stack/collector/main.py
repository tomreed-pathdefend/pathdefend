"""
PathDefend Local Stack — Collector API
---------------------------------------
Receives raw security data from customer tools via REST or CSV upload.
Stores everything in local Postgres (raw_assets, raw_vulns, raw_alerts, raw_connections).
No normalization or pseudonymization happens here — raw data stays raw.
"""

import csv
import io
import json
import os
import uuid
from datetime import datetime

import psycopg2
import psycopg2.extras
from fastapi import FastAPI, File, HTTPException, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional

app = FastAPI(title="PathDefend Collector", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_DSN = os.environ.get("DATABASE_URL", "postgresql://pathdefend:pathdefend@postgres:5432/pathdefend_local")


def get_conn():
    return psycopg2.connect(DB_DSN)


# ---------------------------------------------------------------------------
# Startup — create raw tables if they don't exist
# ---------------------------------------------------------------------------

@app.on_event("startup")
def init_db():
    conn = get_conn()
    with conn.cursor() as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS raw_assets (
                id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                data JSONB NOT NULL,
                ingested_at TIMESTAMPTZ DEFAULT NOW()
            );
            CREATE TABLE IF NOT EXISTS raw_vulns (
                id TEXT PRIMARY KEY,
                asset_id TEXT,
                source TEXT NOT NULL,
                data JSONB NOT NULL,
                ingested_at TIMESTAMPTZ DEFAULT NOW()
            );
            CREATE TABLE IF NOT EXISTS raw_alerts (
                id TEXT PRIMARY KEY,
                asset_id TEXT,
                source TEXT NOT NULL,
                data JSONB NOT NULL,
                ingested_at TIMESTAMPTZ DEFAULT NOW()
            );
            CREATE TABLE IF NOT EXISTS raw_connections (
                id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                data JSONB NOT NULL,
                ingested_at TIMESTAMPTZ DEFAULT NOW()
            );
            CREATE TABLE IF NOT EXISTS ingest_runs (
                id TEXT PRIMARY KEY,
                started_at TIMESTAMPTZ DEFAULT NOW(),
                completed_at TIMESTAMPTZ,
                asset_count INT DEFAULT 0,
                vuln_count INT DEFAULT 0,
                alert_count INT DEFAULT 0,
                connection_count INT DEFAULT 0,
                status TEXT DEFAULT 'running'
            );
        """)
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# REST ingestion endpoints
# ---------------------------------------------------------------------------

class AssetPayload(BaseModel):
    source: str                 # e.g. "crowdstrike", "defender", "cmdb"
    assets: list[dict]


class VulnPayload(BaseModel):
    source: str                 # e.g. "qualys", "tenable", "rapid7"
    vulnerabilities: list[dict]


class AlertPayload(BaseModel):
    source: str                 # e.g. "sentinel", "splunk", "cortex"
    alerts: list[dict]


class ConnectionPayload(BaseModel):
    source: str                 # e.g. "firewall", "flow_logs"
    connections: list[dict]


@app.post("/api/v1/assets", status_code=status.HTTP_201_CREATED)
def ingest_assets(payload: AssetPayload):
    conn = get_conn()
    count = 0
    with conn.cursor() as cur:
        for asset in payload.assets:
            cur.execute(
                "INSERT INTO raw_assets (id, source, data) VALUES (%s, %s, %s) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data",
                (asset.get("id", str(uuid.uuid4())), payload.source, psycopg2.extras.Json(asset))
            )
            count += 1
    conn.commit()
    conn.close()
    return {"ingested": count, "source": payload.source}


@app.post("/api/v1/vulnerabilities", status_code=status.HTTP_201_CREATED)
def ingest_vulns(payload: VulnPayload):
    conn = get_conn()
    count = 0
    with conn.cursor() as cur:
        for vuln in payload.vulnerabilities:
            cur.execute(
                "INSERT INTO raw_vulns (id, asset_id, source, data) VALUES (%s, %s, %s, %s) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data",
                (vuln.get("id", str(uuid.uuid4())), vuln.get("asset_id"), payload.source, psycopg2.extras.Json(vuln))
            )
            count += 1
    conn.commit()
    conn.close()
    return {"ingested": count, "source": payload.source}


@app.post("/api/v1/alerts", status_code=status.HTTP_201_CREATED)
def ingest_alerts(payload: AlertPayload):
    conn = get_conn()
    count = 0
    with conn.cursor() as cur:
        for alert in payload.alerts:
            cur.execute(
                "INSERT INTO raw_alerts (id, asset_id, source, data) VALUES (%s, %s, %s, %s) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data",
                (alert.get("id", str(uuid.uuid4())), alert.get("asset_id"), payload.source, psycopg2.extras.Json(alert))
            )
            count += 1
    conn.commit()
    conn.close()
    return {"ingested": count, "source": payload.source}


@app.post("/api/v1/connections", status_code=status.HTTP_201_CREATED)
def ingest_connections(payload: ConnectionPayload):
    conn = get_conn()
    count = 0
    with conn.cursor() as cur:
        for conn_rec in payload.connections:
            cur.execute(
                "INSERT INTO raw_connections (id, source, data) VALUES (%s, %s, %s) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data",
                (conn_rec.get("id", str(uuid.uuid4())), payload.source, psycopg2.extras.Json(conn_rec))
            )
            count += 1
    conn.commit()
    conn.close()
    return {"ingested": count, "source": payload.source}


# ---------------------------------------------------------------------------
# Batch CSV upload  —  POST /api/v1/import
# ---------------------------------------------------------------------------

@app.post("/api/v1/import")
async def batch_import(
    data_type: str,          # "assets" | "vulns" | "alerts" | "connections"
    source: str,
    file: UploadFile = File(...),
):
    if data_type not in ("assets", "vulns", "alerts", "connections"):
        raise HTTPException(status_code=400, detail="data_type must be assets|vulns|alerts|connections")

    content = await file.read()
    reader = csv.DictReader(io.StringIO(content.decode("utf-8")))
    rows = list(reader)

    table_map = {
        "assets": "raw_assets",
        "vulns": "raw_vulns",
        "alerts": "raw_alerts",
        "connections": "raw_connections",
    }
    table = table_map[data_type]

    conn = get_conn()
    count = 0
    with conn.cursor() as cur:
        for row in rows:
            rec_id = row.get("id", str(uuid.uuid4()))
            asset_id = row.get("asset_id")
            if data_type in ("vulns", "alerts"):
                cur.execute(
                    f"INSERT INTO {table} (id, asset_id, source, data) VALUES (%s, %s, %s, %s) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data",
                    (rec_id, asset_id, source, psycopg2.extras.Json(row))
                )
            else:
                cur.execute(
                    f"INSERT INTO {table} (id, source, data) VALUES (%s, %s, %s) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data",
                    (rec_id, source, psycopg2.extras.Json(row))
                )
            count += 1
    conn.commit()
    conn.close()
    return {"ingested": count, "data_type": data_type, "source": source}


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    return {"status": "ok", "service": "pathdefend-collector"}


@app.get("/api/v1/stats")
def stats():
    conn = get_conn()
    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM raw_assets")
        assets = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM raw_vulns")
        vulns = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM raw_alerts")
        alerts = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM raw_connections")
        connections = cur.fetchone()[0]
    conn.close()
    return {"assets": assets, "vulns": vulns, "alerts": alerts, "connections": connections}
