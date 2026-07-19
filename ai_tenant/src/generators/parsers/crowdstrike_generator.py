"""
Generate CrowdStrike Falcon host management CSV from district state.

Output headers match CrowdStrikeParser.DETECT_HEADERS:
  device_id, hostname, platform_name, external_ip, machine_domain

Additional columns used by parser:
  os_version, status, tags, groups

CRITICAL: Must include:
  - Servers with platform_name containing "Windows Server" → NodeType.server
  - admin-portal (SIS role) with non-empty external_ip → is_internet_facing=True
    → triggers AP-K12-002 (internet-facing server)
  - Sufficient endpoints (>50) → triggers AP-K12-001, AP-K12-004
"""
from src.generators.district_state import DistrictState
from src.generators.base_generator import to_csv, seeded_rng


def generate(state: DistrictState) -> str:
    """Return CrowdStrike host CSV with servers + endpoints."""
    rng = seeded_rng(state.sim_date, "crowdstrike")
    headers = [
        "device_id", "hostname", "platform_name", "os_version",
        "external_ip", "local_ip", "machine_domain", "status", "tags", "groups",
    ]
    rows = []

    # ── Servers (always present — permanent fixtures) ───────────────────────
    for srv in state.all_servers:
        # Use the server's own OS name — must contain "server" for parser to flag NodeType.server
        platform = srv.get("os", "Windows Server 2019 Standard")
        rows.append([
            srv["id"],
            srv["name"].upper(),
            platform,                          # "server" in value → asset_type=server
            srv.get("os_version", "10.0 (20348)"),
            srv.get("public_ip", ""),          # non-empty → is_internet_facing=True
            srv.get("internal_ip", ""),        # local_ip → ip_address in Neo4j
            srv.get("fqdn", ""),
            "normal",
            f"Role:{srv.get('role', 'Server')}",
            "Servers",
        ])

    # ── Windows endpoints ────────────────────────────────────────────────────
    for ep in state.all_endpoints:
        ext_ip = ep.get("public_ip", "")
        tags = "|".join(filter(None, [ep.get("group", ""), ep.get("tags", "")]))
        rows.append([
            ep["id"],
            ep["name"],
            "Windows",                         # no "server" → NodeType.endpoint
            ep.get("os_version", "10.0.19044.2486"),
            ext_ip,
            ep.get("internal_ip", ""),         # local_ip → ip_address in Neo4j
            ep.get("fqdn", ""),
            "contained" if ep.get("risk") == "Critical" else "normal",
            tags,
            ep.get("group", "Staff-Laptops"),
        ])

    return to_csv(headers, rows)
