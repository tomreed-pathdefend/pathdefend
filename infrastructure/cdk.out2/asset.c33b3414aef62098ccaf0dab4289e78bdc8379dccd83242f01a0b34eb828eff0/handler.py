"""
PathDefend Scan Worker Lambda
Triggered by SQS. Connects to RDS, runs (or simulates) a cloud scan,
and writes results back to the scans table.
"""
import json
import os
import random
import time
from datetime import datetime

import boto3
import psycopg2
from psycopg2.extras import Json


# ── DB connection ─────────────────────────────────────────────────────────────

def _get_db_conn():
    secret_arn = os.environ["DB_SECRET_ARN"]
    region = os.environ.get("AWS_DEFAULT_REGION", "us-west-2")

    sm = boto3.client("secretsmanager", region_name=region)
    secret = json.loads(sm.get_secret_value(SecretId=secret_arn)["SecretString"])

    return psycopg2.connect(
        host=secret["host"],
        port=int(secret["port"]),
        dbname=secret["dbname"],
        user=secret["username"],
        password=secret["password"],
        connect_timeout=10,
    )


# ── Scan simulation ───────────────────────────────────────────────────────────

_ASSET_PROFILES = {
    "aws": {
        "EC2 Instances":      (10, 80),
        "RDS Instances":       (2, 15),
        "S3 Buckets":         (5, 40),
        "Lambda Functions":   (10, 60),
        "IAM Roles":          (20, 100),
        "Security Groups":    (15, 60),
        "Load Balancers":      (2, 10),
    },
    "azure": {
        "Virtual Machines":   (5, 60),
        "SQL Databases":       (1, 10),
        "Storage Accounts":    (3, 25),
        "Function Apps":       (5, 40),
        "Managed Identities": (10, 50),
        "VNets":               (2, 12),
        "Key Vaults":          (1, 8),
    },
    "gcp": {
        "Compute Instances":   (5, 50),
        "Cloud SQL":            (1, 8),
        "GCS Buckets":          (3, 20),
        "Cloud Functions":      (5, 30),
        "Service Accounts":    (10, 60),
        "VPCs":                 (1, 6),
        "Cloud Run Services":   (2, 15),
    },
}

_ATTACK_PATH_TEMPLATES = {
    "aws": [
        {"name": "Public S3 → Data Exfiltration",          "severity": "critical", "techniques": ["T1530", "T1005"]},
        {"name": "Over-privileged IAM Role → Escalation",  "severity": "critical", "techniques": ["T1098", "T1078"]},
        {"name": "Public EC2 → Lateral Movement",          "severity": "high",     "techniques": ["T1190", "T1021"]},
        {"name": "Unencrypted RDS → Data Access",          "severity": "high",     "techniques": ["T1005"]},
        {"name": "Lambda Env Vars → Secret Exposure",      "severity": "medium",   "techniques": ["T1552.001"]},
    ],
    "azure": [
        {"name": "Public Blob Storage → Data Exfiltration","severity": "critical", "techniques": ["T1530", "T1005"]},
        {"name": "Service Principal Abuse → Escalation",   "severity": "critical", "techniques": ["T1098", "T1078"]},
        {"name": "Exposed VM → Lateral Movement",          "severity": "high",     "techniques": ["T1190", "T1021"]},
        {"name": "Key Vault Access Policy Misconfiguration","severity": "high",    "techniques": ["T1552"]},
        {"name": "Managed Identity Overprivilege",         "severity": "medium",   "techniques": ["T1078"]},
    ],
    "gcp": [
        {"name": "Public GCS Bucket → Data Exfiltration",  "severity": "critical", "techniques": ["T1530", "T1005"]},
        {"name": "Default Service Account Abuse",           "severity": "critical", "techniques": ["T1078", "T1098"]},
        {"name": "Compute Instance Metadata API Abuse",     "severity": "high",     "techniques": ["T1552.005"]},
        {"name": "Cloud Function Injection",                "severity": "high",     "techniques": ["T1059"]},
        {"name": "BigQuery Public Dataset Exposure",        "severity": "medium",   "techniques": ["T1005"]},
    ],
}


def _simulate_scan(provider: str) -> dict:
    """Produce a realistic mock scan result."""
    time.sleep(random.uniform(3, 8))  # Simulate I/O-bound scan work

    profile = _ASSET_PROFILES.get(provider, _ASSET_PROFILES["aws"])
    asset_breakdown = {k: random.randint(*v) for k, v in profile.items()}
    total_assets = sum(asset_breakdown.values())

    vuln_total = random.randint(max(1, total_assets // 10), total_assets // 3)
    critical = random.randint(1, max(1, vuln_total // 6))
    high = random.randint(2, max(2, vuln_total // 4))
    medium = vuln_total - critical - high

    templates = _ATTACK_PATH_TEMPLATES.get(provider, _ATTACK_PATH_TEMPLATES["aws"])
    path_count = random.randint(2, min(len(templates), 4))
    attack_paths = random.sample(templates, path_count)

    risk_score = round(min(10.0, (critical * 2.0 + high * 0.8) / max(1, total_assets) * 20), 1)

    return {
        "assets_discovered": total_assets,
        "asset_breakdown": asset_breakdown,
        "vulnerabilities": {
            "total": vuln_total,
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": 0,
        },
        "attack_paths": attack_paths,
        "attack_paths_found": len(attack_paths),
        "risk_score": risk_score,
        "scan_duration_seconds": random.randint(30, 180),
        "scanned_at": datetime.utcnow().isoformat(),
    }


# ── DB helpers ────────────────────────────────────────────────────────────────

def _set_running(conn, scan_id: str, started_at: datetime):
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE scans SET status='running'::scanstatus, started_at=%s WHERE id=%s",
            (started_at, scan_id),
        )
    conn.commit()


def _set_completed(conn, scan_id: str, result: dict, completed_at: datetime):
    with conn.cursor() as cur:
        cur.execute(
            """UPDATE scans
               SET status='completed'::scanstatus,
                   result_summary=%s,
                   completed_at=%s
               WHERE id=%s""",
            (Json(result), completed_at, scan_id),
        )
    conn.commit()


def _set_failed(conn, scan_id: str):
    try:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE scans SET status='failed'::scanstatus WHERE id=%s",
                (scan_id,),
            )
        conn.commit()
    except Exception:
        pass


# ── Handler ───────────────────────────────────────────────────────────────────

def lambda_handler(event, context):
    for record in event["Records"]:
        body = json.loads(record["body"])
        scan_id = body["scan_id"]
        provider = body.get("provider", "aws")

        print(f"[scan_worker] Starting scan {scan_id} (provider={provider})")

        conn = None
        try:
            conn = _get_db_conn()
            started_at = datetime.utcnow()
            _set_running(conn, scan_id, started_at)

            result = _simulate_scan(provider)

            _set_completed(conn, scan_id, result, datetime.utcnow())
            print(f"[scan_worker] Completed scan {scan_id}: "
                  f"{result['assets_discovered']} assets, "
                  f"risk={result['risk_score']}")

        except Exception as exc:
            print(f"[scan_worker] Scan {scan_id} failed: {exc}")
            if conn:
                _set_failed(conn, scan_id)
            raise  # Let SQS retry / send to DLQ

        finally:
            if conn:
                conn.close()
