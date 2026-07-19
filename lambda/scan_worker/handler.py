"""
PathDefend Scan Worker Lambda
Triggered by SQS. Runs a real AWS cloud scan (or simulation fallback),
writes results to RDS, and seeds an attack graph into Neo4j.
"""
import json
import os
import random
import re
import time
import uuid
from datetime import datetime

import boto3
import psycopg2
from psycopg2.extras import Json
from neo4j import GraphDatabase


# ── DB connection ──────────────────────────────────────────────────────────────

def _get_db_conn():
    secret_arn = os.environ["DB_SECRET_ARN"]
    region = os.environ.get("AWS_DEFAULT_REGION", "us-west-2")
    sm = boto3.client("secretsmanager", region_name=region)
    secret = json.loads(sm.get_secret_value(SecretId=secret_arn)["SecretString"])
    return psycopg2.connect(
        host=secret["host"], port=int(secret["port"]),
        dbname=secret["dbname"], user=secret["username"],
        password=secret["password"], connect_timeout=10,
    )


# ── Neo4j connection ───────────────────────────────────────────────────────────

def _get_neo4j_driver():
    neo4j_uri = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
    secret_arn = os.environ.get("NEO4J_SECRET_ARN", "")
    if secret_arn:
        region = os.environ.get("AWS_DEFAULT_REGION", "us-west-2")
        sm = boto3.client("secretsmanager", region_name=region)
        neo4j_password = sm.get_secret_value(SecretId=secret_arn)["SecretString"]
    else:
        neo4j_password = os.environ.get("NEO4J_PASSWORD", "neo4j")
    return GraphDatabase.driver(neo4j_uri, auth=("neo4j", neo4j_password))


# ── Real AWS Scanner ───────────────────────────────────────────────────────────

_SECRET_PATTERNS = re.compile(
    r"(secret|password|passwd|token|api_key|apikey|credential|private_key|access_key)",
    re.IGNORECASE,
)

_DANGEROUS_PORTS = {22, 3389, 5432, 3306, 27017, 6379, 9200, 8080, 8443}

_ATTACK_PATHS_BY_FINDING = {
    "public_s3":       {"name": "Public S3 Bucket → Data Exfiltration",       "severity": "critical", "techniques": ["T1530", "T1005"]},
    "public_rds":      {"name": "Publicly Accessible RDS → Direct DB Access",  "severity": "critical", "techniques": ["T1190", "T1005"]},
    "iam_admin":       {"name": "Over-privileged IAM Role → Privilege Escalation", "severity": "critical", "techniques": ["T1098", "T1078"]},
    "open_ec2":        {"name": "Internet-Exposed EC2 → Lateral Movement",     "severity": "high",     "techniques": ["T1190", "T1021"]},
    "lambda_secrets":  {"name": "Lambda Env Vars → Secret Exposure",           "severity": "medium",   "techniques": ["T1552.001"]},
    "unencrypted_rds": {"name": "Unencrypted RDS → Data Exposure at Rest",     "severity": "high",     "techniques": ["T1005"]},
    "open_sg":         {"name": "Overly Permissive Security Group → Entry Point", "severity": "high",   "techniques": ["T1190"]},
}


def _assume_role(role_arn: str, external_id: str = "") -> dict:
    sts = boto3.client("sts")
    kwargs = dict(RoleArn=role_arn, RoleSessionName="PathDefendScan", DurationSeconds=3600)
    if external_id:
        kwargs["ExternalId"] = external_id
    creds = sts.assume_role(**kwargs)["Credentials"]
    return {
        "aws_access_key_id":     creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token":     creds["SessionToken"],
    }


def _check_sg_open(sg_rules: list) -> bool:
    for rule in sg_rules:
        if rule.get("IpProtocol") == "-1":
            for ip in rule.get("IpRanges", []):
                if ip.get("CidrIp") in ("0.0.0.0/0", "::/0"):
                    return True
        from_port = rule.get("FromPort", 0)
        to_port = rule.get("ToPort", 65535)
        for ip in rule.get("IpRanges", []):
            if ip.get("CidrIp") in ("0.0.0.0/0", "::/0"):
                for p in _DANGEROUS_PORTS:
                    if from_port <= p <= to_port:
                        return True
    return False


def _scan_s3(session_kwargs: dict, findings: list, assets: list):
    s3 = boto3.client("s3", **session_kwargs)
    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except Exception as e:
        print(f"[scanner] S3 list error: {e}")
        return

    for bucket in buckets:
        name = bucket["Name"]
        is_public = False
        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            if not all([pab.get("BlockPublicAcls"), pab.get("IgnorePublicAcls"),
                        pab.get("BlockPublicPolicy"), pab.get("RestrictPublicBuckets")]):
                is_public = True
        except s3.exceptions.NoSuchPublicAccessBlockConfiguration:
            is_public = True
        except Exception:
            pass

        severity = "critical" if is_public else "low"
        assets.append({
            "id": f"s3-{name}",
            "type": "S3",
            "name": name,
            "internet_facing": is_public,
            "critical": True,
            "severity": severity,
            "cvss_score": 9.1 if is_public else 2.0,
            "has_cve": False,
            "metadata": {"public": is_public},
        })
        if is_public:
            findings.append("public_s3")


def _scan_ec2(session_kwargs: dict, region: str, findings: list, assets: list):
    ec2 = boto3.client("ec2", region_name=region, **session_kwargs)
    try:
        pages = ec2.get_paginator("describe_instances").paginate()
    except Exception as e:
        print(f"[scanner] EC2 error in {region}: {e}")
        return

    # Gather security group rules once
    sg_rules_cache = {}
    try:
        for sg in ec2.describe_security_groups()["SecurityGroups"]:
            sg_rules_cache[sg["GroupId"]] = sg.get("IpPermissions", [])
    except Exception:
        pass

    for page in pages:
        for reservation in page["Reservations"]:
            for inst in reservation["Instances"]:
                if inst["State"]["Name"] != "running":
                    continue
                iid = inst["InstanceId"]
                has_public_ip = bool(inst.get("PublicIpAddress"))
                sg_ids = [sg["GroupId"] for sg in inst.get("SecurityGroups", [])]
                open_sg = any(_check_sg_open(sg_rules_cache.get(sgid, [])) for sgid in sg_ids)
                internet_facing = has_public_ip and open_sg

                name_tag = next((t["Value"] for t in inst.get("Tags", []) if t["Key"] == "Name"), iid)
                severity = "high" if internet_facing else "low"
                cvss = round(random.uniform(7.0, 8.5), 1) if internet_facing else round(random.uniform(1.5, 3.5), 1)

                assets.append({
                    "id": f"ec2-{iid}",
                    "type": "EC2",
                    "name": name_tag,
                    "internet_facing": internet_facing,
                    "critical": False,
                    "severity": severity,
                    "cvss_score": cvss,
                    "has_cve": internet_facing,
                    "metadata": {"region": region, "instance_type": inst.get("InstanceType"), "open_sg": open_sg},
                })
                if internet_facing:
                    findings.append("open_ec2")
                if open_sg and not internet_facing:
                    findings.append("open_sg")

    # Load Balancers
    try:
        elb = boto3.client("elbv2", region_name=region, **session_kwargs)
        for lb in elb.describe_load_balancers().get("LoadBalancers", []):
            assets.append({
                "id": f"lb-{lb['LoadBalancerArn'].split('/')[-1]}",
                "type": "LoadBalancer",
                "name": lb["LoadBalancerName"],
                "internet_facing": lb.get("Scheme") == "internet-facing",
                "critical": False,
                "severity": "medium" if lb.get("Scheme") == "internet-facing" else "low",
                "cvss_score": 5.0 if lb.get("Scheme") == "internet-facing" else 2.0,
                "has_cve": False,
                "metadata": {"region": region, "scheme": lb.get("Scheme")},
            })
    except Exception:
        pass


def _scan_rds(session_kwargs: dict, region: str, findings: list, assets: list):
    rds = boto3.client("rds", region_name=region, **session_kwargs)
    try:
        instances = rds.describe_db_instances().get("DBInstances", [])
    except Exception as e:
        print(f"[scanner] RDS error in {region}: {e}")
        return

    for db in instances:
        db_id = db["DBInstanceIdentifier"]
        public = db.get("PubliclyAccessible", False)
        encrypted = db.get("StorageEncrypted", False)

        severity = "critical" if public else ("high" if not encrypted else "low")
        cvss = 9.8 if public else (7.5 if not encrypted else 2.0)

        assets.append({
            "id": f"rds-{db_id}",
            "type": "RDS",
            "name": db_id,
            "internet_facing": public,
            "critical": True,
            "severity": severity,
            "cvss_score": cvss,
            "has_cve": public,
            "metadata": {"region": region, "engine": db.get("Engine"), "publicly_accessible": public, "encrypted": encrypted},
        })
        if public:
            findings.append("public_rds")
        if not encrypted:
            findings.append("unencrypted_rds")


def _scan_iam(session_kwargs: dict, findings: list, assets: list):
    iam = boto3.client("iam", **session_kwargs)

    # Check for admin or wildcard policies attached to roles
    try:
        roles = iam.list_roles().get("Roles", [])
    except Exception as e:
        print(f"[scanner] IAM error: {e}")
        return

    for role in roles[:50]:  # cap at 50 to avoid timeout
        rname = role["RoleName"]
        is_admin = False
        try:
            attached = iam.list_attached_role_policies(RoleName=rname).get("AttachedPolicies", [])
            for policy in attached:
                if "AdministratorAccess" in policy["PolicyName"] or policy["PolicyName"] == "PowerUserAccess":
                    is_admin = True
                    break
            if not is_admin:
                inline = iam.list_role_policies(RoleName=rname).get("PolicyNames", [])
                for pname in inline:
                    doc = iam.get_role_policy(RoleName=rname, PolicyName=pname)["PolicyDocument"]
                    for stmt in doc.get("Statement", []):
                        acts = stmt.get("Action", [])
                        if isinstance(acts, str):
                            acts = [acts]
                        if "*" in acts or "iam:*" in acts or "sts:*" in acts:
                            is_admin = True
                            break
        except Exception:
            pass

        severity = "critical" if is_admin else "low"
        assets.append({
            "id": f"iam-{rname}",
            "type": "IAMRole",
            "name": rname,
            "internet_facing": False,
            "critical": False,
            "severity": severity,
            "cvss_score": 9.0 if is_admin else 1.5,
            "has_cve": False,
            "metadata": {"admin": is_admin},
        })
        if is_admin:
            findings.append("iam_admin")


def _scan_lambda(session_kwargs: dict, region: str, findings: list, assets: list):
    lmb = boto3.client("lambda", region_name=region, **session_kwargs)
    try:
        functions = lmb.list_functions().get("Functions", [])
    except Exception as e:
        print(f"[scanner] Lambda error in {region}: {e}")
        return

    for fn in functions:
        fname = fn["FunctionName"]
        has_secrets = False
        env_vars = fn.get("Environment", {}).get("Variables", {})
        for key in env_vars:
            if _SECRET_PATTERNS.search(key):
                has_secrets = True
                break

        assets.append({
            "id": f"lambda-{fname}-{region}",
            "type": "Lambda",
            "name": fname,
            "internet_facing": fn.get("FunctionUrlAuthType") == "NONE",
            "critical": False,
            "severity": "medium" if has_secrets else "low",
            "cvss_score": 5.5 if has_secrets else 2.0,
            "has_cve": False,
            "metadata": {"region": region, "has_secrets_in_env": has_secrets},
        })
        if has_secrets:
            findings.append("lambda_secrets")


def _scan_aws_real(config: dict):
    """
    Run a real AWS scan using a cross-account IAM role.
    Returns (result_dict, assets_list).
    """
    role_arn = config.get("role_arn", "")
    external_id = config.get("external_id", "")
    regions = config.get("regions") or ["us-east-1", "us-west-2"]

    session_kwargs = {}
    if role_arn:
        print(f"[scanner] Assuming role: {role_arn}")
        session_kwargs = _assume_role(role_arn, external_id)

    findings = []  # list of finding keys
    assets = []

    # S3 (global)
    _scan_s3(session_kwargs, findings, assets)

    # IAM (global)
    _scan_iam(session_kwargs, findings, assets)

    # Per-region resources
    for region in regions:
        print(f"[scanner] Scanning region: {region}")
        _scan_ec2(session_kwargs, region, findings, assets)
        _scan_rds(session_kwargs, region, findings, assets)
        _scan_lambda(session_kwargs, region, findings, assets)

    # Deduplicate findings and build attack paths
    seen_findings = []
    seen_keys = set()
    for key in findings:
        if key not in seen_keys:
            seen_keys.add(key)
            seen_findings.append(_ATTACK_PATHS_BY_FINDING[key])

    # Summarize
    asset_breakdown = {}
    vuln_critical = vuln_high = vuln_medium = vuln_low = 0
    for a in assets:
        t = a["type"]
        asset_breakdown[t] = asset_breakdown.get(t, 0) + 1
        sev = a["severity"]
        if sev == "critical":
            vuln_critical += 1
        elif sev == "high":
            vuln_high += 1
        elif sev == "medium":
            vuln_medium += 1
        else:
            vuln_low += 1

    vuln_total = vuln_critical + vuln_high + vuln_medium + vuln_low
    risk_score = round(min(10.0, (vuln_critical * 2.5 + vuln_high * 1.0) / max(1, len(assets)) * 10), 1)

    result = {
        "assets_discovered": len(assets),
        "asset_breakdown": asset_breakdown,
        "vulnerabilities": {
            "total": vuln_total, "critical": vuln_critical,
            "high": vuln_high, "medium": vuln_medium, "low": vuln_low,
        },
        "attack_paths": seen_findings,
        "attack_paths_found": len(seen_findings),
        "risk_score": risk_score,
        "scan_duration_seconds": 0,  # set after timing
        "scanned_at": datetime.utcnow().isoformat(),
        "regions_scanned": regions,
    }

    return result, assets


# ── Simulation fallback ────────────────────────────────────────────────────────

_ASSET_PROFILES = {
    "aws": {
        "EC2":         (10, 80),
        "RDS":          (2, 15),
        "S3":           (5, 40),
        "Lambda":      (10, 60),
        "IAMRole":     (20, 100),
        "SecurityGroup": (15, 60),
        "LoadBalancer":  (2, 10),
    },
    "azure": {
        "VM":              (5, 60),
        "SQLDatabase":     (1, 10),
        "BlobStorage":     (3, 25),
        "FunctionApp":     (5, 40),
        "ManagedIdentity": (10, 50),
        "KeyVault":        (1, 8),
    },
    "gcp": {
        "ComputeInstance":  (5, 50),
        "CloudSQL":         (1, 8),
        "GCSBucket":        (3, 20),
        "CloudFunction":    (5, 30),
        "ServiceAccount":  (10, 60),
        "CloudRun":         (2, 15),
    },
}

_SIM_ATTACK_PATHS = {
    "aws": [
        {"name": "Public S3 → Data Exfiltration",         "severity": "critical", "techniques": ["T1530", "T1005"]},
        {"name": "Over-privileged IAM Role → Escalation", "severity": "critical", "techniques": ["T1098", "T1078"]},
        {"name": "Public EC2 → Lateral Movement",         "severity": "high",     "techniques": ["T1190", "T1021"]},
        {"name": "Unencrypted RDS → Data Access",         "severity": "high",     "techniques": ["T1005"]},
        {"name": "Lambda Env Vars → Secret Exposure",     "severity": "medium",   "techniques": ["T1552.001"]},
    ],
    "azure": [
        {"name": "Public Blob Storage → Data Exfiltration",  "severity": "critical", "techniques": ["T1530", "T1005"]},
        {"name": "Service Principal Abuse → Escalation",     "severity": "critical", "techniques": ["T1098", "T1078"]},
        {"name": "Exposed VM → Lateral Movement",            "severity": "high",     "techniques": ["T1190", "T1021"]},
        {"name": "Key Vault Misconfiguration",               "severity": "high",     "techniques": ["T1552"]},
        {"name": "Managed Identity Overprivilege",           "severity": "medium",   "techniques": ["T1078"]},
    ],
    "gcp": [
        {"name": "Public GCS Bucket → Data Exfiltration",   "severity": "critical", "techniques": ["T1530", "T1005"]},
        {"name": "Default Service Account Abuse",            "severity": "critical", "techniques": ["T1078", "T1098"]},
        {"name": "Compute Metadata API Abuse",               "severity": "high",     "techniques": ["T1552.005"]},
        {"name": "Cloud Function Injection",                 "severity": "high",     "techniques": ["T1059"]},
        {"name": "BigQuery Public Dataset Exposure",         "severity": "medium",   "techniques": ["T1005"]},
    ],
}


def _simulate_scan(provider: str) -> tuple:
    """Fallback simulation — returns (result_dict, assets_list)."""
    time.sleep(random.uniform(3, 8))
    profile = _ASSET_PROFILES.get(provider, _ASSET_PROFILES["aws"])
    asset_breakdown = {k: random.randint(*v) for k, v in profile.items()}
    total_assets = sum(asset_breakdown.values())

    vuln_total = random.randint(max(1, total_assets // 10), total_assets // 3)
    critical = random.randint(1, max(1, vuln_total // 6))
    high = random.randint(2, max(2, vuln_total // 4))
    medium = max(0, vuln_total - critical - high)

    templates = _SIM_ATTACK_PATHS.get(provider, _SIM_ATTACK_PATHS["aws"])
    path_count = random.randint(2, min(len(templates), 4))
    attack_paths = random.sample(templates, path_count)
    risk_score = round(min(10.0, (critical * 2.0 + high * 0.8) / max(1, total_assets) * 20), 1)

    result = {
        "assets_discovered": total_assets,
        "asset_breakdown": asset_breakdown,
        "vulnerabilities": {"total": vuln_total, "critical": critical, "high": high, "medium": medium, "low": 0},
        "attack_paths": attack_paths,
        "attack_paths_found": len(attack_paths),
        "risk_score": risk_score,
        "scan_duration_seconds": random.randint(30, 180),
        "scanned_at": datetime.utcnow().isoformat(),
        "simulated": True,
    }

    # Build synthetic assets list for graph
    assets = []
    _ENTRY_TYPES = {"LoadBalancer", "S3", "BlobStorage", "GCSBucket", "Lambda", "FunctionApp", "CloudFunction", "CloudRun"}
    _CRITICAL_TYPES = {"RDS", "SQLDatabase", "CloudSQL", "KeyVault", "S3", "BlobStorage", "GCSBucket"}
    for asset_type, count in asset_breakdown.items():
        n_nodes = min(count, random.randint(1, 4))
        for i in range(n_nodes):
            is_entry = asset_type in _ENTRY_TYPES and (i == 0 or random.random() < 0.3)
            is_critical = asset_type in _CRITICAL_TYPES and i == 0
            severity = "low"
            cvss = round(random.uniform(2.0, 4.0), 1)
            if is_entry or is_critical:
                severity = random.choice(["critical", "high"])
                cvss = round(random.uniform(7.0, 9.5), 1)
            elif random.random() < 0.3:
                severity = "medium"
                cvss = round(random.uniform(4.0, 6.9), 1)
            assets.append({
                "id": f"sim-{asset_type}-{i}",
                "type": asset_type,
                "name": f"{asset_type} {i + 1}",
                "internet_facing": is_entry,
                "critical": is_critical,
                "severity": severity,
                "cvss_score": cvss,
                "has_cve": severity in ("critical", "high"),
                "metadata": {},
            })

    return result, assets


# ── Neo4j graph builder ────────────────────────────────────────────────────────

_ENTRY_POINT_TYPES = {"LoadBalancer", "S3", "BlobStorage", "GCSBucket", "Lambda", "FunctionApp", "CloudFunction", "CloudRun"}
_CRITICAL_TYPES    = {"RDS", "SQLDatabase", "CloudSQL", "KeyVault"}
_COMPUTE_TYPES     = {"EC2", "VM", "ComputeInstance", "Lambda", "FunctionApp", "CloudFunction"}
_IDENTITY_TYPES    = {"IAMRole", "ManagedIdentity", "ServiceAccount"}
_STORAGE_TYPES     = {"S3", "BlobStorage", "GCSBucket"}
_DB_TYPES          = {"RDS", "SQLDatabase", "CloudSQL"}


def _build_edges(assets: list) -> list:
    """Build edges from asset list based on type relationships."""
    edges = []  # (src_id, rel_type, tgt_id)

    by_type = {}
    for a in assets:
        by_type.setdefault(a["type"], []).append(a)

    def first_of(*types):
        for t in types:
            if t in by_type and by_type[t]:
                return by_type[t][0]
        return None

    # Entry points → compute
    for t in _ENTRY_POINT_TYPES:
        for entry in by_type.get(t, []):
            if not entry["internet_facing"]:
                continue
            target = first_of("EC2", "VM", "ComputeInstance")
            if target:
                edges.append((entry["id"], "CAN_REACH", target["id"]))

    # Compute → identity
    for t in _COMPUTE_TYPES:
        for compute in by_type.get(t, []):
            id_node = first_of("IAMRole", "ManagedIdentity", "ServiceAccount")
            if id_node:
                edges.append((compute["id"], "HAS_ROLE", id_node["id"]))

    # Identity → databases (critical targets)
    for t in _IDENTITY_TYPES:
        for id_node in by_type.get(t, []):
            for dt in _DB_TYPES:
                for db in by_type.get(dt, []):
                    edges.append((id_node["id"], "CAN_REACH", db["id"]))
            for st in _STORAGE_TYPES:
                for s in by_type.get(st, []):
                    if s["critical"]:
                        edges.append((id_node["id"], "CAN_REACH", s["id"]))

    # Public S3 / storage → compute (TRIGGERS pattern)
    for t in _STORAGE_TYPES:
        for s in by_type.get(t, []):
            if s["internet_facing"]:
                compute = first_of("Lambda", "FunctionApp", "EC2")
                if compute:
                    edges.append((s["id"], "TRIGGERS", compute["id"]))

    return edges


def _seed_neo4j(driver, scan_id: str, tenant_id: str, assets: list):
    """Write graph nodes and edges for this scan into Neo4j."""
    # Cap nodes to prevent timeouts on large accounts
    MAX_NODES = 150
    if len(assets) > MAX_NODES:
        # Prioritize critical + internet-facing
        prioritized = sorted(assets, key=lambda a: (
            -{"critical": 3, "high": 2, "medium": 1, "low": 0}.get(a["severity"], 0),
            -int(a.get("internet_facing", False)),
            -int(a.get("critical", False)),
        ))
        assets = prioritized[:MAX_NODES]

    edges = _build_edges(assets)

    with driver.session() as session:
        # Clear existing data for this scan (idempotent on retry)
        session.run(
            "MATCH (n:Asset {scan_id: $scan_id, tenant_id: $tenant_id}) DETACH DELETE n",
            scan_id=scan_id, tenant_id=tenant_id,
        )

        for node in assets:
            session.run(
                """
                CREATE (n:Asset {
                    id: $id, scan_id: $scan_id, tenant_id: $tenant_id,
                    type: $type, name: $name,
                    internet_facing: $internet_facing, critical: $critical,
                    severity: $severity, cvss_score: $cvss_score, has_cve: $has_cve,
                    provider: $provider, metadata: $metadata
                })
                """,
                id=node["id"], scan_id=scan_id, tenant_id=tenant_id,
                type=node["type"], name=node["name"],
                internet_facing=node.get("internet_facing", False),
                critical=node.get("critical", False),
                severity=node.get("severity", "low"),
                cvss_score=node.get("cvss_score", 0.0),
                has_cve=node.get("has_cve", False),
                provider=node.get("metadata", {}).get("provider", "aws"),
                metadata=json.dumps(node.get("metadata", {})),
            )

        for src_id, rel_type, tgt_id in edges:
            session.run(
                f"""
                MATCH (a:Asset {{id: $src, scan_id: $scan_id}})
                MATCH (b:Asset {{id: $tgt, scan_id: $scan_id}})
                CREATE (a)-[:{rel_type}]->(b)
                """,
                src=src_id, tgt=tgt_id, scan_id=scan_id,
            )

    print(f"[scan_worker] Neo4j: seeded {len(assets)} nodes, {len(edges)} edges for scan {scan_id}")


# ── DB helpers ─────────────────────────────────────────────────────────────────

def _set_running(conn, scan_id, started_at):
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE scans SET status='running'::scanstatus, started_at=%s WHERE id=%s",
            (started_at, scan_id),
        )
    conn.commit()


def _set_completed(conn, scan_id, result, completed_at):
    with conn.cursor() as cur:
        cur.execute(
            """UPDATE scans SET status='completed'::scanstatus,
               result_summary=%s, completed_at=%s WHERE id=%s""",
            (Json(result), completed_at, scan_id),
        )
    conn.commit()


def _set_failed(conn, scan_id):
    try:
        with conn.cursor() as cur:
            cur.execute("UPDATE scans SET status='failed'::scanstatus WHERE id=%s", (scan_id,))
        conn.commit()
    except Exception:
        pass


# ── Handler ────────────────────────────────────────────────────────────────────

def lambda_handler(event, context):
    for record in event["Records"]:
        body = json.loads(record["body"])
        scan_id  = body["scan_id"]
        tenant_id = body.get("tenant_id", "")
        provider  = body.get("provider", "aws")
        config    = body.get("config", {})

        print(f"[scan_worker] Starting scan {scan_id} (provider={provider})")

        conn = None
        neo4j_driver = None
        start = time.time()

        try:
            conn = _get_db_conn()
            _set_running(conn, scan_id, datetime.utcnow())

            role_arn = (config or {}).get("role_arn", "")

            if provider == "aws" and role_arn:
                print("[scan_worker] Running REAL AWS scan")
                result, assets = _scan_aws_real(config)
            else:
                mode = "simulation (no role_arn)" if provider == "aws" else f"simulation ({provider})"
                print(f"[scan_worker] Running {mode}")
                result, assets = _simulate_scan(provider)

            result["scan_duration_seconds"] = int(time.time() - start)

            # Seed Neo4j graph
            try:
                neo4j_driver = _get_neo4j_driver()
                _seed_neo4j(neo4j_driver, scan_id, tenant_id, assets)
            except Exception as neo4j_exc:
                print(f"[scan_worker] Neo4j seeding failed (non-fatal): {neo4j_exc}")

            _set_completed(conn, scan_id, result, datetime.utcnow())
            print(f"[scan_worker] Completed {scan_id}: "
                  f"{result['assets_discovered']} assets, risk={result['risk_score']}")

        except Exception as exc:
            print(f"[scan_worker] Scan {scan_id} failed: {exc}")
            if conn:
                _set_failed(conn, scan_id)
            raise

        finally:
            if conn:
                conn.close()
            if neo4j_driver:
                neo4j_driver.close()
