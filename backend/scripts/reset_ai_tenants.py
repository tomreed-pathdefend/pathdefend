"""
Reset AI tenant scan + snapshot history.

Deletes all scans and daily_snapshots for the specified AI tenant IDs so
the advance replay starts from a clean slate.

Usage:
    python scripts/reset_ai_tenants.py
"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app.core.config import settings
from app.models.scan import Scan, ScanStatus
from app.models.daily_snapshot import DailySnapshot

# AI tenant IDs — must match what was provisioned
AI_TENANT_IDS = [
    "0ccc1f1b-f5df-4287-a2a1-fff4dc7b0b37",  # lakewood
    "e7df02f3-281e-4bcb-95d2-a6abae094a50",  # westridge
]

engine = create_engine(settings.database_url)
SessionLocal = sessionmaker(bind=engine)


def reset():
    db = SessionLocal()
    try:
        for tid in AI_TENANT_IDS:
            scans_deleted = db.query(Scan).filter(Scan.tenant_id == tid).delete()
            snaps_deleted = db.query(DailySnapshot).filter(DailySnapshot.tenant_id == tid).delete()
            print(f"Tenant {tid}: deleted {scans_deleted} scans, {snaps_deleted} snapshots")
        db.commit()
        print("Done.")
    finally:
        db.close()


if __name__ == "__main__":
    reset()
