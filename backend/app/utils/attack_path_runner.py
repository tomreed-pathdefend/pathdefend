"""
Shared utility: run the K-12 attack path Cypher patterns against the live Neo4j graph.

Used by:
  - attack_paths.py  (GET /api/v1/attack-paths/)
  - scans.py         (_upsert_daily_snapshot — called after each scan upload)

Returns a dict:
    {
        "paths": [...],
        "topology_confidence": "observed" | "partial" | "inferred",
    }

topology_confidence:
  - "observed"  — all CAN_REACH edges come from real network telemetry (FortiGate/Meraki/Panorama)
  - "partial"   — mix of real telemetry and subnet-inferred edges
  - "inferred"  — no network telemetry uploaded; all edges are /24 subnet inference

When topology_confidence is "inferred", attack paths carry no real network signal.
The UI should display a prominent "topology unknown" warning.

When a SQLAlchemy `db` session is passed to run_attack_paths(), the runner
queries the `attack_patterns` table to determine which cypher_variants to
execute and uses DB-stored names. Falls back to hardcoded defaults if db=None.
"""
from __future__ import annotations

from collections import defaultdict


# ── K-12 catalogue (fallback — overridden by DB when db session is provided) ──

_K12_NAMES = {
    "AP-K12-001": "Staff Phishing → AD → FERPA Data Breach",
    "AP-K12-002": "Vendor VPN → Ransomware (PowerSchool-style)",
    "AP-K12-003": "Unpatched SIS → Direct Database Dump",
    "AP-K12-004": "Student Device → Administrative Network Pivot",
    "AP-K12-005": "Compromised Staff Credential → High-Value Server",
    "AP-K12-006": "Two-Stage Compromise Chain (Pivot → Secondary Target)",
    "AP-K12-007": "Ghost Account Active on Network",
    "AP-K12-008": "Student VLAN → Server VLAN (Observed Traffic)",
    "AP-K12-009": "Direct Database Port Access to SIS",
    "AP-K12-016": "RDP Brute Force \u2192 Remote Desktop Gateway",
    "AP-K12-017": "Over-Permissioned Service Account \u2192 Critical Server",
}

_K12_TECHNIQUES = {
    "AP-K12-001": ["T1566.001", "T1204.002", "T1003.001", "T1021.001", "T1005"],
    "AP-K12-002": ["T1133", "T1078", "T1190", "T1486"],
    "AP-K12-003": ["T1190", "T1059.004", "T1005"],
    "AP-K12-004": ["T1566", "T1078", "T1021", "T1083"],
    "AP-K12-005": ["T1078", "T1558", "T1003.001", "T1550.003"],
    "AP-K12-006": ["T1021", "T1078", "T1003.001", "T1570", "T1005"],
    "AP-K12-007": ["T1078", "T1098", "T1531"],
    "AP-K12-008": ["T1021.002", "T1570", "T1005"],
    "AP-K12-009": ["T1190", "T1005", "T1213"],
    "AP-K12-016": ["T1110", "T1021.001", "T1078"],
    "AP-K12-017": ["T1078.003", "T1098", "T1003.001"],
}

# ── Per-path remediation recommendations ──────────────────────────────────────
# Each entry: (entry_title, entry_action, path_title, path_action,
#              target_title, target_action, grant_note | None)
# entry_title may contain the placeholder "{cves}" which is replaced at runtime
# with the detected CVE IDs when cves are present.

_K12_RECOMMENDATIONS: dict[str, tuple] = {
    "AP-K12-001": (
        "Enable MFA on all staff accounts",
        "Require MFA for Office 365 and AD authentication. Deploy quarterly phishing simulation training.",
        "Restrict Kerberos from workstations",
        "Block ports 88/389 from the staff workstation VLAN to domain controllers except via jump server. Enable Entra ID Conditional Access.",
        "Protect Domain Admin credentials",
        "Add all Domain Admin accounts to the Protected Users security group. Enable Windows Defender Credential Guard on domain controllers.",
        None,
    ),
    "AP-K12-002": (
        "Require MFA for all vendor VPN access",
        "Mandate MFA + certificate for every vendor VPN connection. Rotate all shared vendor credentials immediately.",
        "Isolate vendor VPN in a DMZ VLAN",
        "Terminate vendor VPN sessions in a DMZ VLAN with explicit firewall rules — no default-allow to internal servers.",
        "Remove SIS from direct internet access",
        "Place the SIS server behind a WAF. Enable application allow-listing (Windows Defender Application Control) on the SIS server.",
        "Eligible for SLCGP/E-Rate funding",
    ),
    "AP-K12-003": (
        "Patch {cves} on this server immediately",
        "Apply the security update for the affected service. If patching is not possible, disable the vulnerable component and block its exposed port at the perimeter.",
        "Block the vulnerable port from untrusted networks",
        "Add a firewall rule to block inbound connections to the CVE-affected port from all VLANs except the required application tier.",
        "Restrict database access to the app tier only",
        "Allow database connections (ports 1433/3306/5432) only from the designated application server IP. Enable SQL audit logging.",
        None,
    ),
    "AP-K12-004": (
        "Block outbound student device traffic to server VLANs",
        "Configure Chrome Management policies to restrict student devices to internet-only access. Isolate students to a dedicated SSID.",
        "Add one Meraki ACL rule",
        "Deny traffic from the student VLAN to the server VLAN on ports 445, 389, 88, 3389. This single rule also eliminates AP-K12-008.",
        "Restrict server VLAN access to staff VLAN only",
        "Enable Meraki anomaly alerting on any student-to-server traffic. Server VLAN ACL should default-deny from student subnets.",
        "Eligible for SLCGP/E-Rate funding",
    ),
    "AP-K12-005": (
        "Enable MFA for all staff AD logins",
        "Enforce MFA via Microsoft Entra ID Conditional Access. Block authentication from unmanaged or unknown devices.",
        "Restrict AD authentication to managed devices",
        "Block ports 389/88 from any IP outside the staff or server VLAN. Require device compliance policy before granting AD tokens.",
        "Implement tiered administration for DCs",
        "Domain controllers should only accept admin connections from a jump server. Enable Defender for Identity to alert on unusual Kerberos requests.",
        None,
    ),
    "AP-K12-006": (
        "Fix the upstream path that reaches the pivot server",
        "The pivot server became reachable via AP-K12-001, AP-K12-002, or AP-K12-003. Fix that path first to break this chain.",
        "Segment the server VLAN internally",
        "Domain controllers should not have direct SMB or SQL access to SIS/database servers. Apply Windows Firewall host-based rules on every server.",
        "Remove excess service account permissions",
        "Service accounts should have database-only access — never Domain Admin. Audit and remove all unnecessary memberships in privileged groups.",
        None,
    ),
    "AP-K12-007": (
        "Automate the employee separation workflow",
        "Disable AD accounts within 24h of separation; delete after 90 days. Tie the process to HR system triggers.",
        "Enable 802.1X port-based authentication",
        "Disabled accounts should be unable to obtain a Kerberos ticket or DHCP lease. 802.1X ensures only active, enrolled devices join the network.",
        "Alert on any disabled account generating traffic",
        "Enable Defender for Identity: 'Suspicious activity from disabled account.' Review all disabled accounts with network activity in the last 30 days.",
        None,
    ),
    "AP-K12-008": (
        "Restrict student device access to internet-only",
        "Deploy a dedicated student SSID with no access to any internal IP. Apply Chrome Management policies to block local network browsing.",
        "Apply the same Meraki ACL as AP-K12-004",
        "One ACL rule — deny student VLAN to server VLAN on port 445 — eliminates both AP-K12-004 and AP-K12-008. Verify L3 firewall rule order.",
        "Enable Meraki IDS on the student VLAN",
        "Any SMB connection attempt from a student IP to a server IP should trigger an intrusion detection alert.",
        None,
    ),
    "AP-K12-009": (
        "Remove direct database port access from non-app hosts",
        "Only the designated application server IP should be allowed to connect to the database port. All other hosts should be blocked.",
        "Block SQL ports at both VLAN and host level",
        "Add a Meraki ACL to block ports 1433/3306/5432/1521 from all VLANs except the app server subnet. Apply Windows Firewall rules on the DB server itself.",
        "Enable SQL audit logging",
        "Enable SQL Server audit to detect unexpected connections. Rotate the SA/admin password. Disable SQL Server Browser service if not required.",
        None,
    ),
    "AP-K12-016": (
        "Block RDP port 3389 at the perimeter firewall",
        "No RDP should be directly internet-accessible. Require VPN authentication before RDP is reachable. Enable Account Lockout: 5 failures / 15-minute window.",
        "Disable RDP on all servers except the RD Gateway",
        "Move all remote access through a single Remote Desktop Gateway with MFA. Disable RDP on all other servers.",
        "Enable NLA and brute-force alerting",
        "Require Network Level Authentication on all RDP-enabled servers. Enable Defender for Endpoint alert on T1110 (Brute Force).",
        None,
    ),
    "AP-K12-017": (
        "Remove service accounts from Domain Admins",
        "Audit with Get-ADGroupMember 'Domain Admins' and remove any 'svc.' accounts. Migrate to Group Managed Service Accounts (gMSA) for auto-rotating passwords.",
        "Restrict service account access to required resources only",
        "Service accounts should have access only to the specific server and service they need — never to all domain resources.",
        "Alert on service account access to DCs",
        "Enable Defender for Identity: any service account authenticating to a domain controller outside business hours should trigger an alert.",
        "Eligible for SLCGP/E-Rate funding",
    ),
}


def _get_path_recommendations(pattern_id: str, cves: list[str]) -> list[dict]:
    """Return the three remediation cards for a given attack pattern.

    The Fix Entry title supports a {cves} placeholder that is replaced with the
    detected CVE IDs when present, producing specific guidance instead of generic text.
    """
    row = _K12_RECOMMENDATIONS.get(pattern_id)
    if not row:
        return []
    entry_title, entry_action, path_title, path_action, target_title, target_action, grant_note = row

    if "{cves}" in entry_title and cves:
        entry_title = entry_title.replace("{cves}", ", ".join(cves[:2]))
    elif "{cves}" in entry_title:
        entry_title = entry_title.replace("{cves}", "the CVE")

    recs = [
        {"category": "entry",  "title": entry_title,  "action": entry_action},
        {"category": "path",   "title": path_title,   "action": path_action,
         **({"grant_note": grant_note} if grant_note else {})},
        {"category": "target", "title": target_title, "action": target_action},
    ]
    return recs


# ── Node helpers ──────────────────────────────────────────────────────────────

def serialize_node(node) -> dict:
    props = dict(node)
    return {
        "id": props.get("id", ""),
        "name": props.get("name", ""),
        "type": props.get("type", "Asset"),
        "fqdn": props.get("fqdn", ""),
        "ip_address": props.get("ip_address", ""),
        "internet_facing": props.get("internet_facing", False),
        "critical": props.get("critical", False),
        "high_value_target": props.get("high_value_target", False),
        "severity": props.get("severity", "low"),
        "cvss_score": props.get("cvss_score", 0.0),
        "has_cve": props.get("has_cve", False),
        "provider": props.get("provider", ""),
        "metadata": props.get("metadata", {}),
    }


def ip_subnet(ip: str) -> str:
    """First two octets — used for VLAN-level dedup ('10.1' from '10.1.2.3')."""
    parts = ip.split(".")
    return ".".join(parts[:2]) if len(parts) >= 2 else ip


def is_ip_address(s: str) -> bool:
    parts = s.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def assign_k12_pattern_id(path: dict, nodes_map: dict) -> str:
    """Classify a traversal path into a K-12 attack pattern.

    Identity entry                    → AP-K12-005  (credential/identity path)
    internet_facing + Server entry    → AP-K12-003  (SIS direct DB access)
    critical entry (non-internet-facing pivot) → AP-K12-006 (two-stage chain)
    internet_facing (non-Server)      → AP-K12-002
    hostname entry                    → AP-K12-001  (staff managed device)
    bare-IP entry                     → AP-K12-004  (student / Meraki stub)

    Note: internet_facing+Server is checked BEFORE critical because all servers
    are marked critical (scans.py: asset_type_val in _server_types → is_critical).
    Without this ordering, internet-facing SIS servers always get AP-K12-006 instead
    of AP-K12-003. AP-K12-006 fires when a non-internet-facing critical server (e.g.
    DC) is used as a pivot in a two-stage chain.
    """
    entry_nid = path["node_ids"][0] if path["node_ids"] else ""
    entry = nodes_map.get(entry_nid, {})
    if entry.get("type") == "Identity":
        return "AP-K12-005"
    if entry.get("internet_facing") and entry.get("type") == "Server":
        return "AP-K12-003"
    if entry.get("critical"):
        return "AP-K12-006"
    if entry.get("internet_facing"):
        return "AP-K12-002"
    if not is_ip_address(entry.get("name", "")):
        return "AP-K12-001"
    return "AP-K12-004"


# ── Path risk scoring ─────────────────────────────────────────────────────────

_PORT_RISK: dict[int, float] = {
    445: 90, 3389: 85, 389: 80, 636: 80,
    5985: 75, 5986: 75, 1433: 75,
    22: 70, 3306: 70, 5432: 70,
    8443: 50, 8080: 50, 443: 45, 80: 40,
}
_DEFAULT_PORT_RISK = 40


def _edge_score(port: int, dst_node: dict) -> float:
    proto_risk = _PORT_RISK.get(port, _DEFAULT_PORT_RISK)
    dst_cvss = float(dst_node.get("cvss_score") or 0.0)
    critical_bonus = 20.0 if dst_node.get("critical") else 0.0
    hvt_bonus = 10.0 if dst_node.get("high_value_target") else 0.0
    return min(proto_risk * 0.35 + dst_cvss * 4.5 + critical_bonus + hvt_bonus, 100.0)


def _path_risk_score(node_ids: list, path_edges: list, nodes_map: dict) -> float:
    if not path_edges:
        return 0.0
    scores = [
        _edge_score(
            path_edges[i]["port"],
            nodes_map.get(node_ids[i + 1], {}) if i + 1 < len(node_ids) else {},
        )
        for i in range(len(path_edges))
    ]
    return round(sum(scores) / len(scores), 2)


# ── MITRE technique derivation ────────────────────────────────────────────────

_PORT_TECHNIQUES: dict[int, str] = {
    445: "T1021.002", 3389: "T1021.001", 22: "T1021.004",
    5985: "T1021.006", 5986: "T1021.006", 88: "T1558",
    389: "T1003.001", 636: "T1003.001",
    1433: "T1005", 3306: "T1005", 5432: "T1005",
}
_PROTOCOL_TECHNIQUES: dict[str, str] = {
    "SMB": "T1021.002", "smb": "T1021.002",
    "RDP": "T1021.001", "rdp": "T1021.001",
    "SSH": "T1021.004", "ssh": "T1021.004",
    "Kerberos": "T1558",  "kerberos": "T1558",
    "LDAP": "T1003.001",  "ldap": "T1003.001",
    "WinRM": "T1021.006", "winrm": "T1021.006",
}
# W-009: node-type techniques used when edge protocol is 'inferred'
# These are accurate because destination type is always known; fewer but real.
_NODE_TYPE_TECHNIQUES: dict[str, str] = {
    "DomainController": "T1003.001",
    "Database":         "T1005",
    "EmailServer":      "T1114",
    "Server":           "T1005",       # generic server → data from information stores
}


def _derive_techniques(
    node_ids: list, path_edges: list, nodes_map: dict,
    pattern_id: str, cves: list | None = None,
) -> list[str]:
    """Derive MITRE ATT&CK techniques from the actual path traversal.

    W-009: When all edges are inferred (protocol='inferred'), skip protocol/port
    lookup — those mappings return nothing for 'inferred'. Instead derive from
    destination node types, which are always known. This produces fewer techniques
    but they are accurate rather than falling through to the static K-12 list.

    Falls back to the static K-12 list only if nothing at all can be derived.
    """
    techniques: set[str] = set()

    # Check if all edges are inferred (no real protocol/port data)
    all_inferred = (
        all(e.get("protocol") == "inferred" for e in path_edges)
        if path_edges else True
    )

    # Initial access technique from entry node properties
    if node_ids:
        entry = nodes_map.get(node_ids[0], {})
        if entry.get("internet_facing"):
            # Server with public IP → exploitation of public-facing app
            # Endpoint/stub → external remote services (VPN, RDP gateway)
            techniques.add("T1190" if entry.get("type") == "Server" else "T1133")

    if not all_inferred:
        # Lateral movement from edge protocol / port (only when real data exists)
        for edge in path_edges:
            t = _PROTOCOL_TECHNIQUES.get(edge.get("protocol", ""))
            if t:
                techniques.add(t)
            t = _PORT_TECHNIQUES.get(edge.get("port", 0))
            if t:
                techniques.add(t)

    # Data access / collection from destination node types
    # Always run — node type is known regardless of edge source
    for nid in (node_ids[1:] if len(node_ids) > 1 else []):
        node = nodes_map.get(nid, {})
        t = _NODE_TYPE_TECHNIQUES.get(node.get("type", ""))
        if t:
            techniques.add(t)

    # Known-exploited vulnerability in path → exploitation technique
    if cves:
        techniques.add("T1190")

    return sorted(techniques) if techniques else _K12_TECHNIQUES.get(pattern_id, [])


# ── Core runner ───────────────────────────────────────────────────────────────

def run_attack_paths(tenant_id: str, neo4j, db=None, coverage: set | None = None) -> dict:
    """
    Run all K-12 Cypher patterns for a tenant against the live Neo4j graph.

    Returns:
        {
            "paths": [
                {
                    "id":                  "AP-K12-004",
                    "pattern_id":          "AP-K12-004",
                    "slug":                "AP-K12-004",
                    "name":                "Student Device → Administrative Network Pivot",
                    "severity":            "critical",
                    "entry":               "10.2.1.27",
                    "target":              "db01.lusd.local",
                    "techniques":          [...],
                    "cves":                [],
                    "risk_score":          7.5,
                    "target_blast_radius": 3,
                    "entry_count":         47,
                    "composite_score":     6.2,
                }
            ],
            "topology_confidence": "observed" | "partial" | "inferred",
        }

    topology_confidence:
      "inferred"  — all edges are /24 subnet inference; no real network telemetry
      "partial"   — mix of real telemetry and inferred edges
      "observed"  — all edges from real network telemetry (FortiGate/Meraki/Panorama)

    Deduplication: one path per (entry_type, entry_internet_facing,
    entry_subnet, target_node_id) — highest-severity representative survives.

    W-006: blast radius is computed BEFORE sort; composite_score = risk_score * 0.6
           + normalized_blast_radius * 0.4 is used as the primary sort key.
    W-005: entry_count added — how many endpoints in the same dedup bucket can reach target.
    W-008: observed-edge patterns (7, 8, 9) filter out edges not seen in the last 30 days.
    W-009: technique derivation falls back to node types for inferred edges (not static list).
    W-004: Pattern 3 & 4 now traverse from any CVE-carrying node, not just internet-facing.
           All path nodes are batch-enriched with their CVEs for full context.
    W-001: topology_confidence computed from inferred vs observed edge ratio.
    """
    # ── Load enabled patterns from coverage + DB ──────────────────────────────
    from app.utils.template_coverage import get_enabled_cypher_variants

    _names = dict(_K12_NAMES)  # may be overridden by DB

    # Coverage-driven variant filtering: only run patterns whose data requirements
    # are satisfied by the parsers this tenant has uploaded.
    # When coverage is None/empty, all variants run (backwards-compatible fallback).
    enabled_variants: set[int] = get_enabled_cypher_variants(coverage or set())

    if db is not None:
        try:
            from app.models.attack_pattern import AttackPattern
            patterns = db.query(AttackPattern).filter(
                AttackPattern.industry == "k12",
                AttackPattern.enabled.is_(True),
            ).all()
            if patterns:
                # Intersect: DB-enabled AND coverage-satisfied
                db_variants = {p.cypher_variant for p in patterns}
                db_variants.add(6)  # always include two-stage chain
                if enabled_variants:
                    enabled_variants &= db_variants
                else:
                    enabled_variants = db_variants
                for p in patterns:
                    _names[p.pattern_id] = p.name
        except Exception:
            pass  # DB unavailable — use coverage-derived variants only

    nodes_map: dict[str, dict] = {}
    raw_candidates: list[dict] = []  # all paths before dedup — sorted by severity first

    sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}

    def _collect(p, cves: list[str] | None = None, forced_pid: str | None = None):
        raw_nodes: list[tuple[str, dict]] = []
        for node in p.nodes:
            props = dict(node)
            nid = props.get("id", str(node.element_id))
            raw_nodes.append((nid, serialize_node(node)))
        if not raw_nodes:
            return

        raw_edges: list[dict] = []
        for rel in p.relationships:
            raw_edges.append({
                "port": int(rel.get("port", 0) or 0),
                "protocol": str(rel.get("protocol", "unknown") or "unknown"),
            })

        # Populate nodes_map eagerly so severity can be computed now
        for nid, data in raw_nodes:
            if nid not in nodes_map:
                nodes_map[nid] = data

        first_nid = raw_nodes[0][0]
        last_nid = raw_nodes[-1][0]
        path_node_ids = [nid for nid, _ in raw_nodes]

        # Reject paths with repeated nodes (Neo4j prevents relationship cycles
        # but not node cycles — e.g. A→B→C→B→D is possible and invalid)
        if len(path_node_ids) != len(set(path_node_ids)):
            return

        path_severity = max(
            (nodes_map[nid]["severity"] for nid in path_node_ids if nid in nodes_map),
            key=lambda s: sev_order.get(s, 0),
            default="low",
        )
        # Bump severity based on target criticality — a path reaching a critical
        # server should never be lower than high; internet-facing entry or CVSS ≥ 9
        # on any hop makes it critical.
        target_node = nodes_map.get(last_nid, {})
        entry_node = nodes_map.get(first_nid, {})
        if target_node.get("critical"):
            max_cvss = max(
                (float(nodes_map[nid].get("cvss_score") or 0.0) for nid in path_node_ids if nid in nodes_map),
                default=0.0,
            )
            if entry_node.get("internet_facing") or max_cvss >= 9.0:
                path_severity = "critical"
            elif sev_order.get(path_severity, 0) < sev_order["high"]:
                path_severity = "high"
        # Store without dedup — dedup happens after sorting by severity
        raw_candidates.append({
            "node_ids": path_node_ids,
            "path_edges": raw_edges,
            "severity": path_severity,
            "cves": cves or [],
            "entry": nodes_map[first_nid]["name"] if first_nid in nodes_map else "",
            "target": nodes_map[last_nid]["name"] if last_nid in nodes_map else "",
            "_first_nid": first_nid,
            "_last_nid": last_nid,
            "_forced_pid": forced_pid,
        })

    # W-008: staleness filter for observed-edge patterns.
    # Non-inferred edges that haven't been refreshed in 30 days are excluded.
    # Subnet-inferred edges never have last_seen_at and always pass this filter.
    _STALE_FILTER = "AND (r.last_seen_at IS NULL OR r.last_seen_at > datetime() - duration({days: 30}))"

    # Pattern 7: Ghost account — disabled computer/endpoint with observed (non-inferred)
    # network connections. A disabled AD node (severity='info') that still appears
    # as a source in real traffic indicates a deprovisioned device still on the wire.
    if 7 in enabled_variants:
        for record in neo4j.run(
            f"""
            MATCH path = (ghost:Asset {{tenant_id: $tid, severity: 'info'}})
                  -[r:CAN_REACH]->(any:Asset {{tenant_id: $tid}})
            WHERE ghost.type IN ['Endpoint', 'Server']
              AND ghost.ip_address IS NOT NULL AND ghost.ip_address <> ''
              AND NOT coalesce(r.inferred, false)
              AND ghost <> any
              {_STALE_FILTER}
            RETURN path LIMIT 100
            """,
            tid=tenant_id,
        ):
            _collect(record["path"], forced_pid="AP-K12-007")

    # Pattern 8: Observed student-VLAN endpoint → critical server.
    # Distinguishes from Pattern 2 (AP-K12-004) by ONLY running when network:traffic
    # coverage is present (Meraki/FortiGate uploaded). Runs before Pattern 2 so it
    # wins the dedup key for student→server paths, labelling them AP-K12-008
    # ("Observed Traffic") instead of AP-K12-004 ("Inferred Reachability").
    # src.name = src.ip_address: only matches IP-stub nodes (created by Meraki when the
    # src IP has no existing hostname node). This excludes managed staff endpoints
    # (which have hostnames like WIN-STAFF-001 from Defender/AD) so they continue to
    # be classified as AP-K12-001 by Pattern 2 and assign_k12_pattern_id().
    if 8 in enabled_variants:
        for record in neo4j.run(
            """
            MATCH path = (src:Asset {tenant_id: $tid, type: 'Endpoint'})
                  -[r:CAN_REACH]->(dst:Asset {tenant_id: $tid, critical: true})
            WHERE NOT src.internet_facing
              AND src <> dst
              AND src.ip_address IS NOT NULL
              AND src.ip_address <> ''
              AND src.name = src.ip_address
            RETURN path LIMIT 200
            """,
            tid=tenant_id,
        ):
            _collect(record["path"], forced_pid="AP-K12-008")

    # Pattern 9: Observed SQL-port connection to a critical server/database.
    # Ports 1433 (MSSQL), 3306 (MySQL), 5432 (PostgreSQL), 1521 (Oracle).
    # Direct database port access from a non-critical host bypasses all
    # application-layer controls and logging (e.g. PowerSchool web tier).
    if 9 in enabled_variants:
        for record in neo4j.run(
            f"""
            MATCH path = (src:Asset {{tenant_id: $tid}})-[r:CAN_REACH]->(dst:Asset {{tenant_id: $tid}})
            WHERE r.port IN [1433, 3306, 5432, 1521]
              AND NOT coalesce(r.inferred, false)
              AND dst.type IN ['Server', 'Database']
              AND dst.critical
              AND NOT src.critical
              AND src <> dst
              {_STALE_FILTER}
            RETURN path LIMIT 100
            """,
            tid=tenant_id,
        ):
            _collect(record["path"], forced_pid="AP-K12-009")

    # Pattern 10: Observed RDP connection to a critical server.
    # Fires when Meraki/FortiGate logs show port-3389 traffic to a Domain Controller
    # or SIS server — indicates brute-force / credential-stuffing attack surface.
    # Runs BEFORE Pattern 1 so that RDP paths are labelled AP-K12-016 rather than
    # being classified as generic internet-facing entries by assign_k12_pattern_id().
    if 10 in enabled_variants:
        for record in neo4j.run(
            f"""
            MATCH path = (src:Asset {{tenant_id: $tid}})-[r:CAN_REACH]->(dst:Asset {{tenant_id: $tid}})
            WHERE r.port = 3389
              AND NOT coalesce(r.inferred, false)
              AND dst.critical
              AND src <> dst
              {_STALE_FILTER}
            RETURN path LIMIT 100
            """,
            tid=tenant_id,
        ):
            _collect(record["path"], forced_pid="AP-K12-016")

    # Pattern 11: Service account with admin-level access to critical servers.
    # Matches Identity nodes whose name starts with 'svc.' or 'svc-' (service account
    # naming convention) and that hold HAS_ACCESS edges to critical nodes — implying
    # Domain Admin or equivalent group membership. Common K-12 misconfiguration:
    # backup service accounts placed in Domain Admins.
    # Runs BEFORE Pattern 5 so service-account paths get the specific AP-K12-017 label
    # instead of the generic AP-K12-005 (compromised staff credential) label.
    if 11 in enabled_variants:
        for record in neo4j.run(
            """
            MATCH path = (svc:Asset {tenant_id: $tid, type: 'Identity'})
                          -[:HAS_ACCESS*1..3]->
                          (target:Asset {tenant_id: $tid, critical: true})
            WHERE svc <> target
              AND (toLower(svc.name) STARTS WITH 'svc.'
                   OR toLower(svc.name) STARTS WITH 'svc-')
            RETURN path LIMIT 100
            """,
            tid=tenant_id,
        ):
            _collect(record["path"], forced_pid="AP-K12-017")

    # Pattern 1: internet-facing → critical
    # LIMIT 500: tenants with many internet-facing endpoints (3% of endpoints get public IPs)
    # generate 20+ 2-hop paths that fill LIMIT 20 before the shorter internet-facing Server
    # paths (e.g. SIS → DB, 1 hop) are reached. Python dedup collapses to O(subnets × targets).
    if 1 in enabled_variants:
        for record in neo4j.run(
            """
            MATCH path = (entry:Asset {tenant_id: $tid, internet_facing: true})
                  -[:CAN_REACH*1..6]->
                  (target:Asset {tenant_id: $tid, critical: true})
            WHERE entry <> target
            RETURN path ORDER BY length(path) DESC LIMIT 500
            """,
            tid=tenant_id,
        ):
            _collect(record["path"])

    # Pattern 2: endpoint → critical (flat-network staff/student pivot)
    # LIMIT 500: the graph accumulates many staff endpoint→DC paths over time.
    # Python dedup (seen_patterns) collapses them to O(subnets × targets) ≈ 50.
    # A limit of 20 would fill up with staff paths and miss student stubs.
    if 2 in enabled_variants:
        for record in neo4j.run(
            """
            MATCH path = (entry:Asset {tenant_id: $tid, type: 'Endpoint'})
                  -[:CAN_REACH*1..4]->
                  (target:Asset {tenant_id: $tid, critical: true})
            WHERE NOT entry.internet_facing AND NOT entry.critical AND entry <> target
            RETURN path ORDER BY length(path) DESC LIMIT 500
            """,
            tid=tenant_id,
        ):
            _collect(record["path"])

    # W-004: Pattern 3 — any KEV-vulnerable node → critical (not just internet-facing).
    # Previously only internet-facing entry nodes were checked for KEV CVEs.
    # A mid-path or internal node with a KEV CVE (e.g. unpatched SIS server not
    # directly internet-facing) was silently labelled as a generic flat-network path.
    if 3 in enabled_variants:
        for record in neo4j.run(
            """
            MATCH (entry:Asset {tenant_id: $tid})-[:HAS_VULNERABILITY]->(v:Vulnerability {is_kev: true})
            WHERE NOT entry.critical
            MATCH path = (entry)-[:CAN_REACH*1..4]->(target:Asset {tenant_id: $tid, critical: true})
            WHERE entry <> target
            RETURN path, collect(v.cve) as cves LIMIT 500
            """,
            tid=tenant_id,
        ):
            _collect(record["path"], cves=list(record.get("cves", [])))

    # W-004: Pattern 4 — high-CVSS (≥9.0) → critical (unchanged condition).
    if 4 in enabled_variants:
        for record in neo4j.run(
            """
            MATCH (entry:Asset {tenant_id: $tid})-[:HAS_VULNERABILITY]->(v:Vulnerability)
            WHERE v.cvss_score >= 9.0 AND NOT entry.critical
            MATCH path = (entry)-[:CAN_REACH*1..4]->(target:Asset {tenant_id: $tid, critical: true})
            WHERE entry <> target
            RETURN path, collect(v.cve) as cves LIMIT 500
            """,
            tid=tenant_id,
        ):
            _collect(record["path"], cves=list(record.get("cves", [])))

    # Pattern 5: Identity (staff credential) → critical via HAS_ACCESS
    # Models phished/leaked AD credential enabling Kerberos authentication to DCs.
    # HAS_ACCESS edges are written by scans.py section 6f when Identity nodes are present.
    if 5 in enabled_variants:
        for record in neo4j.run(
            """
            MATCH path = (entry:Asset {tenant_id: $tid, type: 'Identity'})
                  -[:HAS_ACCESS*1..3]->
                  (target:Asset {tenant_id: $tid, critical: true})
            WHERE NOT entry.critical
            RETURN path LIMIT 500
            """,
            tid=tenant_id,
        ):
            _collect(record["path"])

    # Pattern 6: Two-stage compromise chain (internet-facing → pivot → secondary critical)
    # Models multi-hop breaches where an initial critical node is used as a launch pad
    # to reach secondary critical nodes (e.g. DC → SIS → student DB).
    # Only the second-stage path is collected so the pivot becomes visible as entry.
    # pivot must NOT be internet_facing — internet_facing Servers (like the SIS server)
    # are correctly classified as AP-K12-003 entry points, not AP-K12-006 pivots.
    # Without NOT pivot.internet_facing, LIMIT 200 fills up with sis-server paths
    # before any dc01→db01 paths are returned.
    if 6 in enabled_variants:
        for record in neo4j.run(
            """
            MATCH (entry:Asset {tenant_id: $tid, internet_facing: true})
                  -[:CAN_REACH*1..4]->(pivot:Asset {tenant_id: $tid, critical: true})
            WHERE entry <> pivot AND NOT pivot.internet_facing
            MATCH path = (pivot)-[:CAN_REACH*1..4]->(final:Asset {tenant_id: $tid, critical: true})
            WHERE pivot <> final
            RETURN path LIMIT 200
            """,
            tid=tenant_id,
        ):
            _collect(record["path"])

    # Sort by severity descending — highest-risk path in each subnet bucket survives dedup
    raw_candidates.sort(key=lambda p: sev_order.get(p["severity"], 0), reverse=True)

    # Dedup: one path per (entry_type, entry_internet_facing, entry_subnet, target_id)
    # For Identity entries, subnet is always empty (no IP), so we split on whether the
    # account is a service account (svc.*) vs staff. This allows AP-K12-017 (service
    # account paths) and AP-K12-005 (staff credential paths) to coexist for the same
    # target node instead of service-account paths consuming all dedup slots first.
    seen_patterns: set[tuple] = set()
    paths_out: list[dict] = []
    paths_keys: list[tuple] = []   # parallel to paths_out — stores pattern_key for each survivor
    bucket_assets: dict[tuple, list[dict]] = defaultdict(list)
    bucket_seen_ids: dict[tuple, set[str]] = defaultdict(set)
    for candidate in raw_candidates:
        entry_snap = nodes_map.get(candidate["_first_nid"], {})
        entry_name = entry_snap.get("name", "").lower()
        is_svc = entry_snap.get("type", "") == "Identity" and (
            entry_name.startswith("svc.") or entry_name.startswith("svc-")
        )
        entry_bucket = ip_subnet(entry_snap.get("ip_address", "")) or ("svc" if is_svc else "staff")
        pattern_key = (
            entry_snap.get("type", ""),
            entry_snap.get("internet_facing", False),
            entry_bucket,
            candidate["_last_nid"],
        )
        # Accumulate all entry assets for this bucket (before dedup check)
        entry_id = entry_snap.get("id", candidate["_first_nid"])
        if entry_id not in bucket_seen_ids[pattern_key]:
            bucket_seen_ids[pattern_key].add(entry_id)
            bucket_assets[pattern_key].append({
                "id": entry_id,
                "name": entry_snap.get("name", ""),
                "type": entry_snap.get("type", ""),
                "ip_address": entry_snap.get("ip_address"),
            })
        if pattern_key in seen_patterns:
            continue
        seen_patterns.add(pattern_key)
        paths_out.append({k: v for k, v in candidate.items() if k not in ("_first_nid", "_last_nid")})
        paths_keys.append(pattern_key)

    # W-005 (entry_count): computed during dedup — see bucket_assets accumulation above.
    # entry_count = total_entry_count = len(bucket_assets[pattern_key]).
    # Note: bounded by Cypher LIMIT on each pattern query; accurate for all K-12 district sizes.
    _MAX_ENTRY_ASSETS = 50
    for i, p in enumerate(paths_out):
        key = paths_keys[i]
        all_assets = sorted(bucket_assets[key], key=lambda a: a["name"])
        p["entry_assets"] = all_assets[:_MAX_ENTRY_ASSETS]
        p["total_entry_count"] = len(all_assets)
        p["entry_count"] = len(all_assets)

    # Assign K-12 pattern IDs and compute risk scores
    result = []
    for p in paths_out:
        pid = p.get("_forced_pid") or assign_k12_pattern_id(p, nodes_map)
        all_nids = p["node_ids"]
        intermediate_nodes = [
            nodes_map[nid]["name"]
            for nid in all_nids[1:-1]
            if nid in nodes_map
        ]
        result.append({
            "id": pid,
            "pattern_id": pid,
            "slug": pid,
            "name": _names.get(pid, _K12_NAMES.get(pid, "")),
            "severity": p["severity"],
            "entry": p.get("entry", ""),
            "target": p.get("target", ""),
            "intermediate_nodes": intermediate_nodes,
            "techniques": _derive_techniques(p["node_ids"], p.get("path_edges", []), nodes_map, pid, p.get("cves")),
            "cves": p.get("cves", []),
            "recommendations": _get_path_recommendations(pid, p.get("cves", [])),
            "risk_score": _path_risk_score(p["node_ids"], p.get("path_edges", []), nodes_map),
            "entry_assets": p.get("entry_assets", []),
            "total_entry_count": p.get("total_entry_count", 0),
            "entry_count": p.get("entry_count", 0),
            # Retained for blast radius lookup; stripped before final return
            "_last_nid": all_nids[-1] if all_nids else "",
            "_entry_subnet": ip_subnet(nodes_map.get(all_nids[0], {}).get("ip_address", "") if all_nids else ""),
            "_entry_type": nodes_map.get(all_nids[0], {}).get("type", "") if all_nids else "",
        })

    # ── W-006: Phase A — Blast radius per target node (computed BEFORE sort) ──
    # For each unique target node, compute how many other critical nodes become
    # reachable if it is compromised. Used in the composite sort key.
    target_nids = list({r["_last_nid"] for r in result if r.get("_last_nid")})
    blast_radius_map: dict[str, int] = {}
    if target_nids:
        for row in neo4j.run(
            """
            UNWIND $nids AS nid
            MATCH (pivot:Asset {tenant_id: $tid, id: nid})
            OPTIONAL MATCH (pivot)-[:CAN_REACH*1..4]->(downstream:Asset {tenant_id: $tid, critical: true})
            WHERE pivot <> downstream
            RETURN nid, count(DISTINCT downstream) AS br
            """,
            tid=tenant_id, nids=target_nids,
        ):
            blast_radius_map[row["nid"]] = row["br"] or 0

    # Attach blast radius to each result entry
    max_br = max(blast_radius_map.values(), default=1) or 1
    for r in result:
        br = blast_radius_map.get(r["_last_nid"], 0)
        r["target_blast_radius"] = br
        # W-006: composite sort score — risk_score weighted 60%, blast radius 40%
        r["composite_score"] = round(
            min(r["risk_score"] * 0.6 + (br / max_br) * 0.4 * 100.0, 100.0), 1
        )

    # W-006: Sort by composite_score (blast-radius-aware) instead of risk_score alone
    result.sort(key=lambda x: x.get("composite_score", 0.0), reverse=True)

    # W-004: Phase C — Batch-enrich all path nodes with their CVEs ─────────────
    # Attach per-node CVE context so the UI can show which hop is the vulnerable one.
    # Previously only the entry node's CVEs were surfaced; mid-path CVEs were invisible.
    all_path_nids = list({nid for r in result for nid in r.get("node_ids", [])})
    node_cve_map: dict[str, list[str]] = {}
    if all_path_nids:
        for row in neo4j.run(
            """
            UNWIND $nids AS nid
            MATCH (a:Asset {tenant_id: $tid, id: nid})-[:HAS_VULNERABILITY]->(v:Vulnerability)
            WHERE v.is_kev = true OR v.cvss_score >= 9.0
            RETURN nid, collect(v.cve) AS cves
            """,
            tid=tenant_id, nids=all_path_nids,
        ):
            node_cve_map[row["nid"]] = list(row["cves"] or [])

    for r in result:
        # Build per-node CVE map for this path; only include nodes that have high-signal CVEs
        path_node_cves = {
            nid: node_cve_map[nid]
            for nid in r.get("node_ids", [])
            if nid in node_cve_map and node_cve_map[nid]
        }
        if path_node_cves:
            r["node_cves"] = path_node_cves
        # Merge mid-path CVEs into the path-level cves list (union, deduped)
        all_path_cves = set(r.get("cves", []))
        for cves in path_node_cves.values():
            all_path_cves.update(cves)
        r["cves"] = sorted(all_path_cves)

    # Strip internal tracking fields
    for r in result:
        r.pop("_last_nid", None)
        r.pop("_entry_subnet", None)
        r.pop("_entry_type", None)

    # ── W-001: Topology confidence ─────────────────────────────────────────────
    # Check ratio of inferred vs observed CAN_REACH edges for this tenant.
    # "inferred" → all edges from /24 subnet grouping; no real network telemetry.
    # "partial"  → mix of telemetry and inferred edges.
    # "observed" → all edges from real network data.
    topology_confidence = "observed"
    try:
        topo_row = neo4j.run(
            """
            MATCH (a:Asset {tenant_id: $tid})-[r:CAN_REACH]->()
            RETURN count(r) AS total,
                   sum(CASE WHEN coalesce(r.inferred, false) THEN 1 ELSE 0 END) AS inferred_count
            """,
            tid=tenant_id,
        ).single()
        if topo_row:
            total = topo_row["total"] or 0
            inferred = topo_row["inferred_count"] or 0
            if total == 0 or inferred == total:
                topology_confidence = "inferred"
            elif inferred > 0:
                topology_confidence = "partial"
            else:
                topology_confidence = "observed"
    except Exception:
        topology_confidence = "unknown"

    from app.utils.template_coverage import get_template_coverage
    return {
        "paths": result,
        "topology_confidence": topology_confidence,
        "template_coverage": get_template_coverage(coverage or set()),
    }
