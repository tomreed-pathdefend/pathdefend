"""
Generate Cisco Meraki traffic flow CSV from district state.

Output headers match CiscoMerakiParser.DETECT_HEADERS:
  timestamp, src_ip, src_mac, dst_ip, dst_port, protocol, disposition, ssid

CRITICAL: Must include student VLAN → server VLAN traffic on port 445 (SMB).
This is the "flat network" condition that triggers attack path AP-K12-004:
  "Student endpoint can reach Server VLAN" (flat network, no segmentation).

Server IPs are derived dynamically from state.all_servers using role-based
lookup so this generator works for any tenant (Lakewood, Westridge, etc.).

Permanent fixtures guaranteed in every export:
  - ~20 student Chromebook IPs → SIS server (public IP) on port 443 (PowerSchool access)
  - ~5 student IPs → DC server (internal IP) on port 445 (SMB — flat network violation)
  - ~3 staff endpoints → DC on port 88 (Kerberos)
  - ~2 staff endpoints → file server on port 445 (normal file access)
  - vendor.sis source → SIS server on port 3389 (RDP vendor access — permanent risk)
"""
from src.generators.district_state import DistrictState
from src.generators.base_generator import (
    to_csv, seeded_rng, school_day_timestamp, student_ip, mac_address,
)


def generate(state: DistrictState) -> str:
    """Return Meraki traffic CSV with realistic + permanently risky flows."""
    rng = seeded_rng(state.sim_date, "meraki")
    headers = [
        "timestamp", "src_ip", "src_mac", "dst_ip", "dst_port",
        "protocol", "disposition", "ssid",
    ]
    rows = []

    # ── Resolve server IPs from state (multi-tenant safe) ──────────────────
    sis_server = _find_server(state.all_servers, "sis") or _find_server(state.all_servers, "admin")
    dc_server  = _find_server(state.all_servers, "domain controller")
    db_server  = _find_server(state.all_servers, "database")
    fs_server  = _find_server(state.all_servers, "file")

    sis_public_ip   = sis_server["public_ip"]   if sis_server else ""
    sis_internal_ip = sis_server["internal_ip"] if sis_server else ""
    dc_internal_ip  = dc_server["internal_ip"]  if dc_server  else ""
    db_internal_ip  = db_server["internal_ip"]  if db_server  else ""
    fs_internal_ip  = fs_server["internal_ip"]  if fs_server  else ""

    # ── Permanent risky flows (always present) ─────────────────────────────

    # 1. Student → SIS server (PowerSchool web) — expected, but internet-facing
    if sis_public_ip:
        for cb_n in range(1, 21):
            rows.append([
                school_day_timestamp(state.sim_date, rng),
                student_ip(cb_n * 7),          # spread across student VLAN
                _student_mac(cb_n),
                sis_public_ip,                 # SIS public IP
                "443",
                "tcp",
                "allow",
                "Students",
            ])

    # 2. Student VLAN → Server VLAN on port 445 (SMB) — flat network violation
    #    This is the critical finding: student traffic reaching server VLAN
    if dc_internal_ip:
        for cb_n in range(1, 6):
            rows.append([
                school_day_timestamp(state.sim_date, rng),
                student_ip(cb_n * 13),
                _student_mac(cb_n + 100),
                dc_internal_ip,                # DC internal IP
                "445",
                "tcp",
                "allow",                       # NOT blocked — flat network proof
                "Students",
            ])

    # 3. Vendor RDP to SIS server (vendor.sis remote access)
    if sis_internal_ip:
        rows.append([
            school_day_timestamp(state.sim_date, rng),
            "198.51.100.50",                   # SIS vendor IP (external)
            "",
            sis_internal_ip,                   # SIS internal IP
            "3389",
            "tcp",
            "allow",
            "",
        ])

    # ── Server-to-server replication / admin traffic (creates multi-hop paths) ──
    # DC → SIS: AD auth for admin portal (DC also pushes GPO and WMI traffic).
    # This edge is what makes student→DC→SIS a 2-hop attack path.
    if dc_internal_ip and sis_internal_ip:
        rows.append([
            school_day_timestamp(state.sim_date, rng),
            dc_internal_ip,            # DC internal IP
            "",
            sis_internal_ip,           # SIS internal IP
            "445",                     # SMB — admin share / GPO push
            "tcp",
            "allow",
            "",
        ])
    if dc_internal_ip and db_internal_ip:
        rows.append([
            school_day_timestamp(state.sim_date, rng),
            dc_internal_ip,            # DC internal IP
            "",
            db_internal_ip,            # DB server internal IP
            "1433",                    # SQL
            "tcp",
            "allow",
            "",
        ])
    # SIS → DB: SIS application backend reads/writes student records database.
    # This creates the CAN_REACH edge needed for AP-K12-003 (Unpatched SIS → DB dump):
    # internet-facing SIS server has CVE-2023-46604 (CVSS 9.8) and can reach the
    # student records DB directly — a critical 1-hop path from outside to FERPA data.
    if sis_internal_ip and db_internal_ip:
        rows.append([
            school_day_timestamp(state.sim_date, rng),
            sis_internal_ip,           # SIS server (internet-facing) — entry point
            "",
            db_internal_ip,            # Student records database — critical target
            "1433",                    # MSSQL — SIS backend DB queries
            "tcp",
            "allow",
            "",
        ])

    # ── Normal staff traffic ────────────────────────────────────────────────

    # Staff → DC Kerberos (normal auth)
    for ep in state.all_endpoints[:50]:
        if dc_internal_ip and rng.random() < 0.06:  # ~3 endpoints
            rows.append([
                school_day_timestamp(state.sim_date, rng),
                ep["internal_ip"],
                ep.get("mac", ""),
                dc_internal_ip,
                "88",
                "tcp",
                "allow",
                "Staff",
            ])

    # Staff → file server SMB (normal file access)
    if fs_internal_ip:
        for ep in state.all_endpoints[:100]:
            if rng.random() < 0.02:  # ~2 endpoints
                rows.append([
                    school_day_timestamp(state.sim_date, rng),
                    ep["internal_ip"],
                    ep.get("mac", ""),
                    fs_internal_ip,
                    "445",
                    "tcp",
                    "allow",
                    "Staff",
                ])

    # IT staff → servers (admin traffic, various ports)
    admin_targets = [
        (dc_internal_ip, "3389"),
        (db_internal_ip, "1433"),
    ]
    admin_targets = [(ip, port) for ip, port in admin_targets if ip]
    for ep in state.all_endpoints[:15]:    # IT-Staff group
        for srv_ip, port in admin_targets:
            if rng.random() < 0.3:
                rows.append([
                    school_day_timestamp(state.sim_date, rng),
                    ep["internal_ip"],
                    ep.get("mac", ""),
                    srv_ip,
                    port,
                    "tcp",
                    "allow",
                    "Staff",
                ])

    # Random internet traffic (HTTPS browsing)
    for _ in range(30):
        n = rng.randint(1, len(state.all_endpoints))
        ep = state.all_endpoints[n - 1] if n <= len(state.all_endpoints) else None
        if ep:
            rows.append([
                school_day_timestamp(state.sim_date, rng),
                ep["internal_ip"],
                ep.get("mac", ""),
                f"52.{rng.randint(1,254)}.{rng.randint(1,254)}.{rng.randint(1,254)}",
                "443",
                "tcp",
                "allow",
                "Staff",
            ])

    return to_csv(headers, rows)


def _find_server(servers: list, role_keyword: str) -> dict | None:
    """Return first server whose role contains role_keyword (case-insensitive)."""
    kw = role_keyword.lower()
    for s in servers:
        if kw in s.get("role", "").lower():
            return s
    return None


def _student_mac(n: int) -> str:
    """Chromebook-style MAC (prefix AA:BB:CC)."""
    return f"AA:BB:CC:{(n>>8)&0xFF:02X}:{(n>>4)&0xFF:02X}:{n&0xFF:02X}"
