"""
Generate Palo Alto Networks Security Policy CSV from district state.

Output headers match PaloAltoPolicyParser.DETECT_HEADERS:
  Name, Source Address, Destination Address, Application, Service, Action, Disabled

Generates permit rules covering inter-zone traffic:
  - DMZ → Server VLAN (critical for AP-K12-006: SIS pivot → DC → DB chain)
  - Staff VLAN → Server VLAN (AP-K12-001 complement)
  - Student VLAN → Server VLAN (AP-K12-004 complement — flat network evidence)

CIDRs are derived dynamically from state so this generator works for any tenant.
"""
from __future__ import annotations
from typing import TYPE_CHECKING
from src.generators.district_state import DistrictState
from src.generators.base_generator import to_csv

if TYPE_CHECKING:
    from src.config import TenantConfig


def generate(state: DistrictState, config: "TenantConfig | None" = None) -> str:
    """Return Palo Alto security policy CSV with inter-zone permit rules."""
    zones = _get_zone_cidrs(state, config)
    headers = ["Name", "Source Address", "Destination Address", "Application", "Service", "Action", "Disabled"]
    rows = []

    if zones.get("dmz") and zones.get("server"):
        # DMZ → Server VLAN (creates sis-server→DC edges for AP-K12-006)
        for app, svc in [("ssh", "application-default"), ("ssl", "tcp/443"),
                         ("ldap", "application-default"), ("kerberos", "application-default")]:
            rows.append([f"DMZ-to-Server-{app.upper()}", zones["dmz"], zones["server"], app, svc, "allow", "no"])

    if zones.get("staff") and zones.get("server"):
        # Staff → Server VLAN
        for app, svc in [("ssh", "application-default"), ("rdp", "application-default"),
                         ("ldap", "application-default"), ("kerberos", "application-default"),
                         ("mssql", "application-default"), ("ssl", "tcp/443")]:
            rows.append([f"Staff-to-Server-{app.upper()}", zones["staff"], zones["server"], app, svc, "allow", "no"])

    if zones.get("student") and zones.get("server"):
        # Student → Server VLAN (flat network evidence)
        rows.append(["Student-to-Server-SMB", zones["student"], zones["server"], "smb", "application-default", "allow", "no"])

    # Deny all (excluded by parser: action=deny)
    rows.append(["Deny-Internet-Outbound", "any", "any", "any", "any", "deny", "no"])

    # Disabled example rule (must not create edges — parser skips disabled=yes)
    rows.append(["Old-Dev-SSH", zones.get("staff", "any"), zones.get("server", "any"), "ssh", "application-default", "allow", "yes"])

    return to_csv(headers, rows)


def _get_zone_cidrs(state: DistrictState, config=None) -> dict:
    """Derive /24 (server/DMZ) and /16 (staff/student) CIDRs from state + config."""
    zones: dict = {}

    dc = _find_server(state.all_servers, "domain controller")
    if dc:
        ip = dc["internal_ip"]
        p = ip.split(".")
        zones["server"] = f"{p[0]}.{p[1]}.{p[2]}.0/24"

    sis = next((s for s in state.all_servers if s.get("public_ip")), None)
    if sis:
        ip = sis["internal_ip"]
        p = ip.split(".")
        zones["dmz"] = f"{p[0]}.{p[1]}.{p[2]}.0/24"

    if state.all_endpoints:
        ip = state.all_endpoints[0]["internal_ip"]
        p = ip.split(".")
        zones["staff"] = f"{p[0]}.{p[1]}.0.0/16"
    elif config and getattr(config, "zone_staff", None):
        zones["staff"] = f"{config.zone_staff}.0.0/16"

    # Student zone: chromebooks have no IP — use config prefix
    if config and getattr(config, "zone_student", None):
        zones["student"] = f"{config.zone_student}.0.0/16"

    return zones


def _find_server(servers: list, role_keyword: str) -> dict | None:
    kw = role_keyword.lower()
    for s in servers:
        if kw in s.get("role", "").lower():
            return s
    return None
