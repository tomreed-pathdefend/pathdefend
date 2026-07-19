"""
Generate Qualys VM vulnerability CSV from district state.

Output headers match QualysParser.DETECT_HEADERS:
  IP, QID, Title, Severity, CVE ID, CVSS, Category

Optional additional column:
  DNS — parser prefers DNS over IP as raw_asset_id when present.

CRITICAL: Must include at least one vuln with CVSS >= 7.0 to trigger AP-K12-003.
Permanent vulnerabilities guarantee this (CVE-2024-1709, CVSS 10.0).

Qualys severity scale (1–5):
  5 = Critical (CVSS >= 9.0)
  4 = High     (CVSS 7.0–8.9)
  3 = Medium   (CVSS 4.0–6.9)
  2 = Low      (CVSS 1.0–3.9)
  1 = Info
"""
from src.generators.district_state import DistrictState
from src.generators.base_generator import to_csv


_QID_COUNTER = 100000  # base QID for synthetic entries


def generate(state: DistrictState) -> str:
    """Return Qualys VM CSV with all active vulnerabilities."""
    headers = ["IP", "DNS", "QID", "Title", "Severity", "CVE ID", "CVSS", "Category"]
    rows = []

    # Build IP lookup: fqdn → internal_ip from all servers and endpoints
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

    for i, vuln in enumerate(state.all_active_vulns):
        cve = vuln.get("cve", "")
        if not cve:
            continue

        cvss = vuln.get("cvss", 0.0)
        host_fqdn = vuln.get("asset_fqdn", "")
        ip = ip_by_fqdn.get(host_fqdn, host_fqdn)  # prefer IP; fall back to fqdn
        dns = host_fqdn if host_fqdn != ip else ""
        qid = str(_QID_COUNTER + i)
        title = vuln.get("name", cve)
        severity = _cvss_to_qualys_severity(cvss)
        category = _cvss_to_category(cvss)

        rows.append([
            ip,
            dns,
            qid,
            title,
            severity,
            cve,
            str(cvss),
            category,
        ])

    return to_csv(headers, rows)


def _cvss_to_qualys_severity(cvss: float) -> str:
    """Map CVSS score to Qualys 1–5 severity string."""
    if cvss >= 9.0:
        return "5"
    if cvss >= 7.0:
        return "4"
    if cvss >= 4.0:
        return "3"
    if cvss > 0:
        return "2"
    return "1"


def _cvss_to_category(cvss: float) -> str:
    if cvss >= 9.0:
        return "Remote Code Execution"
    if cvss >= 7.0:
        return "Privilege Escalation"
    if cvss >= 4.0:
        return "Information Disclosure"
    return "Denial of Service"
