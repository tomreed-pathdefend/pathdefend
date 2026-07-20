"""
One-time S3 key migration for Cedar Falls USD.

Old key format:  scans/{tenant_id}/{scan_id}/{filename}
New key format:  {slug}_{tenant_id}/{YYYY_MM_DD}/{stem}_{YYYY_MM_DD}.{ext}

What this script does:
  1. Finds all Cedar Falls scans where config["s3_key"] starts with "scans/"
  2. For each: copies the S3 object to the new key, deletes the old key,
     and updates scan.config["s3_key"] in Postgres.
  3. Skips scans with no s3_key (uploaded before S3 storage was configured).
  4. Dry-run by default — pass --apply to actually make changes.

Usage:
    cd backend
    python scripts/migrate_s3_keys_cedarfalls.py          # dry run
    python scripts/migrate_s3_keys_cedarfalls.py --apply  # make changes
"""
import sys
import os
import json
import argparse
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.core.config import settings
from app.core.database import SessionLocal
from app.models.scan import Scan
import app.models.tenant        # noqa: F401 — needed for SQLAlchemy FK resolution
import app.models.member        # noqa: F401
import boto3
import botocore

CEDARFALLS_TENANT_ID = "ce1f05ce-81cb-44c5-9942-67a2945e6707"
CEDARFALLS_SLUG = "cedarfalls"


def new_key(old_key: str, scan_date: date | None, filename: str) -> str:
    """Compute the new S3 key from the old key components."""
    d = scan_date or date.today()
    date_str = d.isoformat().replace("-", "_")
    stem, _, ext = filename.rpartition(".")
    dated_filename = f"{stem}_{date_str}.{ext}" if stem else f"{filename}_{date_str}"
    return f"{CEDARFALLS_SLUG}_{CEDARFALLS_TENANT_ID}/{date_str}/{dated_filename}"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="Actually make changes (default is dry run)")
    args = parser.parse_args()
    dry_run = not args.apply

    if dry_run:
        print("DRY RUN — pass --apply to make changes\n")

    bucket = settings.scan_storage_s3_bucket
    if not bucket:
        print("ERROR: SCAN_STORAGE_S3_BUCKET not set — nothing to migrate")
        sys.exit(1)

    s3 = boto3.client("s3", region_name="us-west-2")
    db = SessionLocal()

    try:
        scans = db.query(Scan).filter(Scan.tenant_id == CEDARFALLS_TENANT_ID).all()
        print(f"Found {len(scans)} Cedar Falls scans total")

        to_migrate = []
        for scan in scans:
            cfg = scan.config or {}
            old = cfg.get("s3_key")
            if not old:
                continue
            if not old.startswith("scans/"):
                print(f"  SKIP (already new format): {old}")
                continue
            filename = cfg.get("filename", old.rsplit("/", 1)[-1])
            nk = new_key(old, scan.scan_date, filename)
            to_migrate.append((scan, old, nk, filename))

        print(f"Found {len(to_migrate)} scans to migrate\n")

        migrated = 0
        errors = 0
        for scan, old, nk, filename in to_migrate:
            print(f"  [{scan.scan_date}] {filename}")
            print(f"    OLD: {old}")
            print(f"    NEW: {nk}")

            if dry_run:
                print("    (dry run — skipped)")
                continue

            # Copy to new key
            try:
                s3.copy_object(
                    Bucket=bucket,
                    CopySource={"Bucket": bucket, "Key": old},
                    Key=nk,
                )
            except botocore.exceptions.ClientError as e:
                code = e.response["Error"]["Code"]
                if code in ("NoSuchKey", "404"):
                    print(f"    WARNING: old key not found in S3 (skipping copy+delete): {old}")
                    # Still update DB so it points to the new location
                else:
                    print(f"    ERROR copying: {e}")
                    errors += 1
                    continue

            # Delete old key (best-effort)
            try:
                s3.delete_object(Bucket=bucket, Key=old)
            except botocore.exceptions.ClientError as e:
                print(f"    WARNING: could not delete old key: {e}")

            # Update DB
            new_config = dict(scan.config or {})
            new_config["s3_key"] = nk
            scan.config = new_config
            migrated += 1
            print(f"    OK")

        if not dry_run:
            db.commit()
            print(f"\nMigrated {migrated} scans, {errors} errors")
        else:
            print(f"\nDry run complete — {len(to_migrate)} would be migrated")

    finally:
        db.close()


if __name__ == "__main__":
    main()
