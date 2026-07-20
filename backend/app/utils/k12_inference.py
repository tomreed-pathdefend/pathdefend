"""
K-12 attack path inference from uploaded asset inventory.

Pure functions — no FastAPI, SQLAlchemy, or Neo4j dependencies.
Works on CanonicalAsset objects (or any duck-typed equivalent with
`asset_type.value` and `is_internet_facing` attributes).

Two tiers of inference:
  Heuristic (001–010): fire inline during upload from parse result data.
    Immediate feedback; no Neo4j required.
  Graph-verified (attack_path_runner.py): Cypher traversal confirms paths with
    actual observed edges. Runs after upload in _upsert_daily_snapshot.

W-007 — Authoritative Pattern Definitions
==========================================
Parse-time uses heuristic proxies because it runs on a single scan's data with
no graph or edge information. The definitions below are authoritative; parse-time
conditions are documented as approximations alongside the graph-time ground truth.

Pattern   | Authoritative definition                                    | Parse-time proxy
----------|-------------------------------------------------------------|-------------------
AP-K12-001| Staff managed endpoint (hostname) → domain controller       | has_endpoint AND has_server
AP-K12-002| Internet-facing endpoint → critical server (VPN/RDP entry)  | has_internet_facing AND has_server (internet-facing + server coexist)
AP-K12-003| Any KEV-CVE node → critical target                          | CVSS≥7 CVE on server (KEV not available at parse-time)
AP-K12-004| Student Chromebook → admin network server pivot              | chromebook in scan AND has_server (student device type distinguishes from AP-K12-001)
AP-K12-005| Leaked staff credential → high-value server via Kerberos     | has_identity AND has_server
AP-K12-007| Disabled AD account still generating network traffic         | has_disabled_asset AND has_network_data
AP-K12-008| Observed cross-VLAN traffic (student → server)               | has_network_data AND has_endpoint AND has_server
AP-K12-009| Direct SQL-port connection to critical server                | has_sql_connection AND has_server
AP-K12-010| Domain admin workstation exposed to internet                 | has_admin_identity AND has_internet_facing
"""

# K-12 attack paths catalogue.
# Each tuple: (id, name, severity, techniques, condition_fn)
# condition_fn(ctx: dict) -> bool
# ctx keys (heuristic tier):
#   type_values            set[str]  — all asset types present (lowercased)
#   has_internet_facing    bool      — any internet-facing asset
#   has_endpoint           bool      — any endpoint/chromebook asset present
#   has_chromebook         bool      — specifically Chromebook assets present (student devices)
#   has_server             bool      — any server/dc asset present
#   has_database           bool      — any database asset present
#   has_identity           bool      — any identity asset present
#   cve_on_server          bool      — CVSS ≥ 7 CVE found on a server or database asset
#   cve_on_internet_facing bool      — CVSS ≥ 7 CVE found on an internet-facing asset
#   has_network_data       bool      — any observed connections in this scan (FortiGate/Meraki)
#   has_sql_connection     bool      — at least one SQL-port connection observed
#   has_disabled_asset     bool      — any asset with criticality=info (disabled AD account/computer)
#   has_admin_identity     bool      — any Identity asset with admin group in technology_stack
_K12_PATHS = [
    (
        "AP-K12-001",
        "Staff Phishing → AD → FERPA Data Breach",
        "critical",
        ["T1566.001", "T1204.002", "T1003.001", "T1021.001", "T1005"],
        # Graph-time: hostname entry node (non-IP name) → critical target.
        # Parse-time proxy: staff endpoints AND a server to pivot to (AD/DC).
        lambda ctx: ctx["has_endpoint"] and ctx["has_server"],
    ),
    (
        "AP-K12-002",
        "Vendor VPN → Ransomware (PowerSchool-style)",
        "critical",
        ["T1133", "T1078", "T1190", "T1486"],
        # Graph-time: internet-facing non-server endpoint → critical server (VPN/RDP entry).
        # Parse-time proxy: internet-facing assets coexist with a server in the same inventory.
        # Note: graph-time is stricter (requires the entry to be an endpoint, not a server).
        lambda ctx: ctx["has_internet_facing"] and ctx["has_server"],
    ),
    (
        "AP-K12-003",
        "Unpatched SIS → Direct Database Dump",
        "critical",
        ["T1190", "T1059.004", "T1005"],
        # Graph-time: any node with a KEV CVE → critical target (W-004 fix).
        # Parse-time proxy: CVSS ≥ 7 CVE on a server or database asset.
        # CVSS ≥ 7 is used because KEV data is not available at parse-time;
        # background enrichment (enrichment.py) fills in is_kev after upload.
        lambda ctx: ctx["cve_on_server"],
    ),
    (
        "AP-K12-004",
        "Student Device → Administrative Network Pivot",
        "high",
        ["T1566", "T1078", "T1021", "T1083"],
        # Graph-time: non-internet-facing endpoint (bare IP) → critical server.
        # Parse-time proxy: Chromebook devices specifically present AND a server exists.
        # Chromebook type distinguishes student devices from staff managed endpoints.
        # Uses has_chromebook instead of has_internet_facing — graph-time Pattern 2
        # fires for NOT internet_facing, not for internet-facing (W-007 alignment fix).
        lambda ctx: ctx["has_chromebook"] and ctx["has_server"],
    ),
    (
        "AP-K12-005",
        "Compromised Staff Credential → High-Value Server",
        "critical",
        ["T1078", "T1558", "T1003.001", "T1550.003"],
        # Graph-time: Identity asset → critical via HAS_ACCESS (Kerberos).
        # Parse-time proxy: identity assets AND a server present.
        lambda ctx: ctx["has_identity"] and ctx["has_server"],
    ),
    # ── Observation-based paths (require network data or cross-scan context) ──
    # These fire heuristically here; graph-verified versions run in attack_path_runner.py.
    (
        "AP-K12-007",
        "Ghost Account Active on Network",
        "high",
        ["T1078", "T1098", "T1531"],
        # Graph-time: disabled (severity=info) asset with observed non-inferred edge.
        # Parse-time proxy: disabled AD asset AND observed network traffic in same scan.
        lambda ctx: ctx["has_disabled_asset"] and ctx["has_network_data"],
    ),
    (
        "AP-K12-008",
        "Student VLAN → Server VLAN (Observed Traffic)",
        "critical",
        ["T1021.002", "T1570", "T1005"],
        # Graph-time: observed non-inferred endpoint→critical edge.
        # Parse-time proxy: real network connections observed + endpoint + server coexist.
        lambda ctx: ctx["has_network_data"] and ctx["has_endpoint"] and ctx["has_server"],
    ),
    (
        "AP-K12-009",
        "Direct Database Port Access to SIS",
        "critical",
        ["T1190", "T1005", "T1213"],
        # Graph-time: SQL-port (1433/3306/5432/1521) observed connection to critical server.
        # Parse-time proxy: SQL-type edge AND server asset present in same scan.
        lambda ctx: ctx["has_sql_connection"] and ctx["has_server"],
    ),
    (
        "AP-K12-010",
        "Domain Admin Workstation Internet Exposure",
        "critical",
        ["T1566", "T1078.002", "T1003.001", "T1021.001"],
        # Graph-time: no direct equivalent — this is a configuration risk pattern.
        # Parse-time: domain admin Identity asset AND any internet-facing asset coexist.
        lambda ctx: ctx["has_admin_identity"] and ctx["has_internet_facing"],
    ),
    (
        "AP-K12-016",
        "RDP Brute Force \u2192 Remote Desktop Gateway",
        "high",
        ["T1110", "T1021.001", "T1078"],
        # Graph-time: observed (non-inferred) RDP (port 3389) connection to critical server.
        # Parse-time proxy: RDP-type connection in scan AND a server target present.
        lambda ctx: ctx["has_rdp_connection"] and ctx["has_server"],
    ),
    (
        "AP-K12-017",
        "Over-Permissioned Service Account \u2192 Critical Server",
        "critical",
        ["T1078.003", "T1098", "T1003.001"],
        # Graph-time: Identity node with svc.*/svc-* name prefix with HAS_ACCESS to critical server.
        # Parse-time proxy: service account found in an admin group in the same scan.
        lambda ctx: ctx["has_service_account_admin"],
    ),
]

_SERVER_TYPES = {"server", "database", "domaincontroller"}
_ENDPOINT_TYPES = {"endpoint", "chromebook"}
_SQL_EDGE_TYPES = {"sql"}
_RDP_EDGE_TYPES = {"rdp"}
_ADMIN_GROUPS = {"domain admins", "administrators", "enterprise admins", "schema admins"}
_SVC_ACCOUNT_PREFIXES = ("svc.", "svc-")


def infer_k12_attack_paths(assets, vuln_index: dict, connections=None, enabled_template_ids: set | None = None) -> list[dict]:
    """Return K-12 attack paths applicable to the uploaded asset inventory.

    Args:
        assets:      Iterable of CanonicalAsset (or duck-typed objects with
                     .asset_type.value and .is_internet_facing).
        vuln_index:  dict mapping raw_asset_id → (max_cvss: float, has_cve: bool).
        connections: Optional iterable of CanonicalConnection from the same parse
                     result. Used to detect observed network traffic (SQL ports,
                     cross-VLAN flows). Defaults to empty list.

    Returns:
        List of dicts with keys: id, name, severity, techniques.
    """
    asset_list = list(assets)
    conn_list = list(connections) if connections else []

    # Build per-asset type lookup so we can check CVE context against asset types
    asset_type_by_id: dict[str, str] = {}
    asset_criticality_by_id: dict[str, str] = {}
    for a in asset_list:
        if a.asset_type:
            asset_type_by_id[a.raw_id] = a.asset_type.value.lower()
        if hasattr(a, "criticality") and a.criticality:
            asset_criticality_by_id[a.raw_id] = a.criticality.value.lower()

    type_values = set(asset_type_by_id.values())
    has_internet_facing = any(a.is_internet_facing for a in asset_list)

    # CVE on server/database: only counts if the asset carrying that CVE is a server/db type
    cve_on_server = False
    cve_on_internet_facing = False
    internet_facing_ids = {a.raw_id for a in asset_list if a.is_internet_facing}
    for raw_id, (cvss, has_cve) in vuln_index.items():
        if cvss >= 7.0 and has_cve:
            asset_type = asset_type_by_id.get(raw_id, "")
            if asset_type in _SERVER_TYPES:
                cve_on_server = True
            if raw_id in internet_facing_ids:
                cve_on_internet_facing = True

    # Disabled assets: AD accounts/computers with criticality=info (Enabled=False in AD export)
    has_disabled_asset = any(
        crit == "info"
        for crit in asset_criticality_by_id.values()
    )

    # Admin identities: Identity assets whose technology_stack contains an admin group name
    has_admin_identity = False
    for a in asset_list:
        if asset_type_by_id.get(a.raw_id) == "identity":
            tech = getattr(a, "technology_stack", []) or []
            if any(g.lower() in _ADMIN_GROUPS for g in tech):
                has_admin_identity = True
                break

    # Connection-based context (from FortiGate/Meraki scans)
    has_network_data = bool(conn_list)
    has_sql_connection = any(
        getattr(c, "edge_type", None) and c.edge_type.value.lower() in _SQL_EDGE_TYPES
        for c in conn_list
    )
    has_rdp_connection = any(
        getattr(c, "edge_type", None) and c.edge_type.value.lower() in _RDP_EDGE_TYPES
        for c in conn_list
    )

    # Service account with admin-group membership: Identity asset whose name follows
    # the svc.*/svc-* naming convention AND is a member of an admin group.
    has_service_account_admin = False
    for a in asset_list:
        if asset_type_by_id.get(a.raw_id) == "identity":
            raw_name = a.raw_id.lower()
            if raw_name.startswith(_SVC_ACCOUNT_PREFIXES):
                tech = getattr(a, "technology_stack", []) or []
                if any(g.lower() in _ADMIN_GROUPS for g in tech):
                    has_service_account_admin = True
                    break

    ctx = {
        "type_values": type_values,
        "has_internet_facing": has_internet_facing,
        "has_endpoint": bool(type_values & _ENDPOINT_TYPES),
        "has_chromebook": "chromebook" in type_values,
        "has_server": bool(type_values & _SERVER_TYPES),
        "has_database": "database" in type_values,
        "has_identity": "identity" in type_values,
        "cve_on_server": cve_on_server,
        "cve_on_internet_facing": cve_on_internet_facing,
        "has_network_data": has_network_data,
        "has_sql_connection": has_sql_connection,
        "has_rdp_connection": has_rdp_connection,
        "has_disabled_asset": has_disabled_asset,
        "has_admin_identity": has_admin_identity,
        "has_service_account_admin": has_service_account_admin,
    }

    return [
        {"id": pid, "name": name, "severity": sev, "techniques": techniques}
        for pid, name, sev, techniques, cond in _K12_PATHS
        if cond(ctx) and (enabled_template_ids is None or pid in enabled_template_ids)
    ]


def risk_score_from_paths(paths: list[dict]) -> float:
    """Derive a 0–10 risk score from inferred path severities."""
    if not paths:
        return 2.0
    weights = {"critical": 2.5, "high": 1.5, "medium": 0.8, "low": 0.3}
    raw = sum(weights.get(p["severity"], 0) for p in paths)
    return round(min(raw + 1.0, 10.0), 1)
