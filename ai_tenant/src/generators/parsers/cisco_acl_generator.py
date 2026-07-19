"""
Generate Cisco IOS/ASA ACL text from district state.

Output matches CiscoAclParser text format (IOS `show access-lists` style):
  Extended IP access list <NAME>
    10 permit tcp <src_ip> <src_wildcard> <dst_ip> <dst_wildcard> eq <port>
    ...

Generates permit rules covering inter-zone traffic:
  - DMZ → Server VLAN (critical for AP-K12-006: SIS pivot → DC → DB chain)
  - Staff VLAN → Server VLAN (AP-K12-001 complement)
  - Student VLAN → Server VLAN (AP-K12-004 flat network evidence)

Wildcard masks: /16 zones → 0.0.255.255, /24 zones → 0.0.0.255

CIDRs derived dynamically from state for multi-tenant compatibility.
"""
from __future__ import annotations
from typing import TYPE_CHECKING
from src.generators.district_state import DistrictState

if TYPE_CHECKING:
    from src.config import TenantConfig


def generate(state: DistrictState, config: "TenantConfig | None" = None) -> str:
    """Return Cisco ACL text with inter-zone permit rules."""
    zones = _get_zone_info(state, config)
    lines = ["Extended IP access list DISTRICT_POLICY"]

    seq = 10
    port_rules = [
        (22,   "tcp", "Staff-SSH"),
        (3389, "tcp", "Staff-RDP"),
        (445,  "tcp", "Staff-SMB"),
        (389,  "tcp", "Staff-LDAP"),
        (88,   "tcp", "Staff-Kerberos"),
        (1433, "tcp", "Staff-MSSQL"),
        (443,  "tcp", "Staff-HTTPS"),
    ]

    if zones.get("dmz_ip") and zones.get("dmz_wild") and zones.get("server_ip") and zones.get("server_wild"):
        # DMZ → Server VLAN (creates sis-server→DC edges for AP-K12-006)
        for port, proto, _ in [(22, "tcp", ""), (389, "tcp", ""), (88, "tcp", ""), (443, "tcp", "")]:
            lines.append(f"  {seq} permit {proto} {zones['dmz_ip']} {zones['dmz_wild']} {zones['server_ip']} {zones['server_wild']} eq {port}")
            seq += 10

    if zones.get("staff_ip") and zones.get("staff_wild") and zones.get("server_ip") and zones.get("server_wild"):
        # Staff → Server VLAN
        for port, proto, _ in port_rules:
            lines.append(f"  {seq} permit {proto} {zones['staff_ip']} {zones['staff_wild']} {zones['server_ip']} {zones['server_wild']} eq {port}")
            seq += 10

    if zones.get("student_ip") and zones.get("student_wild") and zones.get("server_ip") and zones.get("server_wild"):
        # Student → Server VLAN (flat network)
        lines.append(f"  {seq} permit tcp {zones['student_ip']} {zones['student_wild']} {zones['server_ip']} {zones['server_wild']} eq 445")
        seq += 10

    # Explicit deny (excluded by parser: action=deny)
    lines.append(f"  {seq} deny ip any any")

    return "\n".join(lines) + "\n"


def _get_zone_info(state: DistrictState, config=None) -> dict:
    """Return ip+wildcard pairs for each zone derived from state + config."""
    info: dict = {}

    dc = _find_server(state.all_servers, "domain controller")
    if dc:
        ip = dc["internal_ip"]
        p = ip.split(".")
        # /24: first 3 octets fixed → wildcard 0.0.0.255
        info["server_ip"]   = f"{p[0]}.{p[1]}.{p[2]}.0"
        info["server_wild"] = "0.0.0.255"

    sis = next((s for s in state.all_servers if s.get("public_ip")), None)
    if sis:
        ip = sis["internal_ip"]
        p = ip.split(".")
        info["dmz_ip"]   = f"{p[0]}.{p[1]}.{p[2]}.0"
        info["dmz_wild"] = "0.0.0.255"

    if state.all_endpoints:
        ip = state.all_endpoints[0]["internal_ip"]
        p = ip.split(".")
        # /16: first 2 octets fixed → wildcard 0.0.255.255
        info["staff_ip"]   = f"{p[0]}.{p[1]}.0.0"
        info["staff_wild"] = "0.0.255.255"
    elif config and getattr(config, "zone_staff", None):
        info["staff_ip"]   = f"{config.zone_staff}.0.0"
        info["staff_wild"] = "0.0.255.255"

    # Student zone: chromebooks have no IP — use config prefix
    if config and getattr(config, "zone_student", None):
        info["student_ip"]   = f"{config.zone_student}.0.0"
        info["student_wild"] = "0.0.255.255"

    return info


def _find_server(servers: list, role_keyword: str) -> dict | None:
    kw = role_keyword.lower()
    for s in servers:
        if kw in s.get("role", "").lower():
            return s
    return None
