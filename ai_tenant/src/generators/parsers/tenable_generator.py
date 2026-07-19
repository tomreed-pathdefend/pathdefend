"""
Generate Tenable (Nessus) vulnerability CSV from district state.

Output headers match TenableParser.DETECT_HEADERS:
  Plugin ID, CVE, CVSS v3.0 Base Score, CVSS v2.0 Base Score, Risk,
  Host, Port, Name, Plugin Output

One row per CVE per asset. Permanent vulns always present. Active vulns included.
"""
from src.generators.district_state import DistrictState
from src.generators.base_generator import to_csv


def generate(state: DistrictState) -> str:
    """Return Tenable CSV string representing all active vulnerabilities."""
    headers = [
        "Plugin ID", "CVE", "CVSS v3.0 Base Score", "CVSS v2.0 Base Score",
        "Risk", "Host", "Port", "Name", "Plugin Output", "IPAddress",
    ]
    rows = []

    # Build a lookup: fqdn -> internal_ip from all servers and endpoints
    ip_by_fqdn: dict[str, str] = {}
    for srv in state.all_servers:
        fqdn = srv.get("fqdn", "")
        ip = srv.get("internal_ip", "")
        if fqdn and ip:
            ip_by_fqdn[fqdn] = ip
    for ep in state.all_endpoints:
        fqdn = ep.get("fqdn", "")
        ip = ep.get("internal_ip", "")
        if fqdn and ip:
            ip_by_fqdn[fqdn] = ip

    for vuln in state.all_active_vulns:
        cve = vuln.get("cve", "")
        if not cve:
            continue

        cvss = vuln.get("cvss", 0.0)
        risk = _cvss_to_risk(cvss)
        host = vuln.get("asset_fqdn", "")
        port = vuln.get("port", 443)
        name = vuln.get("name", "")
        plugin_id = vuln.get("plugin_id", 0)
        ip_address = ip_by_fqdn.get(host, "")

        rows.append([
            str(plugin_id),
            cve,
            str(cvss),   # CVSS v3
            "",          # CVSS v2 — leave blank, parser prefers v3
            risk,
            host,
            str(port),
            name,
            "",          # Plugin Output — no KEV markers for now
            ip_address,  # IPAddress — enables cross-scan correlation by IP
        ])

    return to_csv(headers, rows)


def _cvss_to_risk(cvss: float) -> str:
    if cvss >= 9.0:
        return "Critical"
    if cvss >= 7.0:
        return "High"
    if cvss >= 4.0:
        return "Medium"
    if cvss > 0:
        return "Low"
    return "Info"
