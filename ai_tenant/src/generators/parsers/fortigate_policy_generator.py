"""
Generate FortiGate Firewall Policy CSV from district state.

Output headers match FortiGatePolicyParser.DETECT_HEADERS:
  policyid, name, srcaddr, dstaddr, service, action, status

Generates permit rules covering inter-zone traffic:
  - DMZ → Server VLAN (critical for AP-K12-006: SIS pivot → DC → DB chain)
  - Staff VLAN → Server VLAN (AP-K12-001 complement)
  - Student VLAN → Server VLAN (AP-K12-004 complement)

CIDRs are derived dynamically from state so this generator works for any
tenant whose server IPs follow the standard zone layout.

The CIDR-based connections are processed by scans.py via STARTS WITH matching
against existing Asset nodes — no new stub nodes are created.
"""
from __future__ import annotations
from typing import TYPE_CHECKING
from src.generators.district_state import DistrictState
from src.generators.base_generator import to_csv

if TYPE_CHECKING:
    from src.config import TenantConfig


def generate(state: DistrictState, config: "TenantConfig | None" = None) -> str:
    """Return FortiGate policy CSV with inter-zone permit rules."""
    zones = _get_zone_cidrs(state, config)
    headers = ["policyid", "name", "srcaddr", "dstaddr", "service", "action", "status"]
    rows = []

    policyid = 1

    if zones.get("dmz") and zones.get("server"):
        # DMZ → Server VLAN (the key rules that create sis-server→DC edges for AP-K12-006)
        for service in ("SSH", "HTTPS", "LDAP", "Kerberos"):
            rows.append([policyid, f"DMZ-to-Server-{service}", zones["dmz"], zones["server"], service, "accept", "enable"])
            policyid += 1

    if zones.get("staff") and zones.get("server"):
        # Staff → Server VLAN (reinforces Meraki-based staff→DC edges)
        for service in ("SSH", "RDP", "HTTPS", "LDAP", "Kerberos", "MSSQL"):
            rows.append([policyid, f"Staff-to-Server-{service}", zones["staff"], zones["server"], service, "accept", "enable"])
            policyid += 1

    if zones.get("student") and zones.get("server"):
        # Student → Server VLAN (flat network — AP-K12-004 evidence at policy layer)
        rows.append([policyid, "Student-to-Server-SMB", zones["student"], zones["server"], "SMB", "accept", "enable"])
        policyid += 1

    # Deny-all catch-all (excluded by parser: action=deny)
    rows.append([policyid, "Deny-All", "all", "all", "ALL", "deny", "enable"])

    return to_csv(headers, rows)


def _get_zone_cidrs(state: DistrictState, config=None) -> dict:
    """Derive /24 (server/DMZ) and /16 (staff/student) CIDRs from state + config."""
    zones: dict = {}

    # Server zone: derived from DC internal IP (e.g. 10.4.0.10 → 10.4.0.0/24)
    dc = _find_server(state.all_servers, "domain controller")
    if dc:
        ip = dc["internal_ip"]
        p = ip.split(".")
        zones["server"] = f"{p[0]}.{p[1]}.{p[2]}.0/24"

    # DMZ zone: derived from internet-facing SIS server (e.g. 10.3.0.10 → 10.3.0.0/24)
    sis = next((s for s in state.all_servers if s.get("public_ip")), None)
    if sis:
        ip = sis["internal_ip"]
        p = ip.split(".")
        zones["dmz"] = f"{p[0]}.{p[1]}.{p[2]}.0/24"

    # Staff zone: from endpoint IP or config prefix (e.g. "10.1" → 10.1.0.0/16)
    if state.all_endpoints:
        ip = state.all_endpoints[0]["internal_ip"]
        p = ip.split(".")
        zones["staff"] = f"{p[0]}.{p[1]}.0.0/16"
    elif config and getattr(config, "zone_staff", None):
        zones["staff"] = f"{config.zone_staff}.0.0/16"

    # Student zone: chromebooks have no IP — use config prefix (e.g. "10.2" → 10.2.0.0/16)
    if config and getattr(config, "zone_student", None):
        zones["student"] = f"{config.zone_student}.0.0/16"

    return zones


def _find_server(servers: list, role_keyword: str) -> dict | None:
    kw = role_keyword.lower()
    for s in servers:
        if kw in s.get("role", "").lower():
            return s
    return None
