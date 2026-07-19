"""
PathDefend Local Stack — Pseudonymizer + Mapping Vault
-------------------------------------------------------
Converts real asset identifiers to deterministic pseudonymous IDs.

Algorithm: HMAC-SHA256(raw_identifier, tenant_secret) → truncated hex → PD_ASSET_XXXXXX

The Mapping Vault stores PD_ID ↔ real_identifier in local Postgres.
The vault is NEVER transmitted to PathDefend Cloud.
"""

from __future__ import annotations
import hashlib
import hmac
import os

import psycopg2
import psycopg2.extras

DB_DSN = os.environ.get("DATABASE_URL", "postgresql://pathdefend:pathdefend@postgres:5432/pathdefend_local")
TENANT_SECRET = os.environ.get("TENANT_SECRET", "change-me-in-production")


def get_conn():
    return psycopg2.connect(DB_DSN)


def init_vault():
    """Create mapping vault table if not exists."""
    conn = get_conn()
    with conn.cursor() as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS mapping_vault (
                pd_id TEXT PRIMARY KEY,
                raw_id TEXT NOT NULL,
                asset_type TEXT,
                created_at TIMESTAMPTZ DEFAULT NOW()
            );
            CREATE INDEX IF NOT EXISTS idx_vault_raw_id ON mapping_vault(raw_id);
        """)
    conn.commit()
    conn.close()


def pseudonymize(raw_id: str, asset_type: str = "") -> str:
    """
    Generate a deterministic pseudonymous ID for a raw asset identifier.
    Same raw_id + same tenant_secret always produces the same PD_ASSET_*.
    """
    digest = hmac.new(
        TENANT_SECRET.encode("utf-8"),
        raw_id.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    short = digest[:6].upper()
    return f"PD_ASSET_{short}"


def store_mapping(pd_id: str, raw_id: str, asset_type: str = ""):
    """Persist the mapping in the local vault."""
    conn = get_conn()
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO mapping_vault (pd_id, raw_id, asset_type)
            VALUES (%s, %s, %s)
            ON CONFLICT (pd_id) DO NOTHING
            """,
            (pd_id, raw_id, asset_type),
        )
    conn.commit()
    conn.close()


def resolve(pd_id: str) -> str | None:
    """Reverse lookup: PD_ASSET_* → original raw identifier. Local only."""
    conn = get_conn()
    with conn.cursor() as cur:
        cur.execute("SELECT raw_id FROM mapping_vault WHERE pd_id = %s", (pd_id,))
        row = cur.fetchone()
    conn.close()
    return row[0] if row else None


def pseudonymize_and_store(raw_id: str, asset_type: str = "") -> str:
    """Pseudonymize and persist in one call."""
    pd_id = pseudonymize(raw_id, asset_type)
    store_mapping(pd_id, raw_id, asset_type)
    return pd_id
