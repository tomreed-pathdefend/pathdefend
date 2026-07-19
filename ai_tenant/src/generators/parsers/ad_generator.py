"""
Generate Active Directory CSV exports from district state.

Two functions:
  generate_computers() — AD computer objects (servers + Windows endpoints)
  generate_users()     — AD user objects (staff + permanent users)

Computers headers (ActiveDirectoryParser computer branch):
  Name, DNSHostName, OperatingSystem, OperatingSystemVersion, Enabled, LastLogonDate

Users headers (ActiveDirectoryParser user branch):
  SamAccountName, DisplayName, EmailAddress, Enabled, MemberOf
"""
from src.generators.district_state import DistrictState
from src.generators.base_generator import to_csv, recent_logon, seeded_rng


def generate_computers(state: DistrictState) -> str:
    """Return AD computers CSV (servers + Windows endpoints)."""
    rng = seeded_rng(state.sim_date, "ad_computers")
    headers = [
        "Name", "DNSHostName", "OperatingSystem", "OperatingSystemVersion",
        "Enabled", "LastLogonDate", "IPv4Address",
    ]
    rows = []

    for srv in state.all_servers:
        rows.append([
            srv["name"].upper(),
            srv["fqdn"],
            srv.get("os", "Windows Server 2019 Standard"),
            srv.get("os_version", "10.0 (17763)"),
            "True" if srv.get("enabled", True) else "False",
            recent_logon(state.sim_date, 1, rng),  # servers seen daily
            srv.get("internal_ip", ""),
        ])

    for ep in state.all_endpoints:
        rows.append([
            ep["name"],
            ep["fqdn"],
            "Windows 10 Enterprise",
            ep.get("os_version", "10.0.19044.2486"),
            "True" if ep.get("enabled", True) else "False",
            ep.get("last_seen", recent_logon(state.sim_date, 7, rng)),
            ep.get("internal_ip", ""),
        ])

    return to_csv(headers, rows)


def generate_users(state: DistrictState) -> str:
    """Return AD users CSV (permanent + active staff, plus disabled users)."""
    headers = [
        "SamAccountName", "DisplayName", "EmailAddress", "Enabled", "MemberOf",
    ]
    rows = []

    for user in state.all_staff_users:
        rows.append([
            user["sam"],
            user["display"],
            user.get("email", ""),
            "True" if user.get("enabled", True) else "False",
            ";".join(user.get("groups", [])),
        ])

    for user in state.disabled_users:
        rows.append([
            user["sam"],
            user["display"],
            user.get("email", ""),
            "False",
            ";".join(user.get("groups", [])),
        ])

    return to_csv(headers, rows)
