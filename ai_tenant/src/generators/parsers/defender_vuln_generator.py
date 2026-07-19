"""
Generate Microsoft Defender Vulnerability Management CSV from district state.

Output headers match DefenderVulnParser.DETECT_HEADERS:
  DeviceId, DeviceName, CveId, CvssScore, VulnerabilitySeverityLevel

DeviceId values match the defender_endpoint export exactly (ep["id"] / srv["id"])
so the backend can correlate vulns to assets within the same tenant graph.

One row per CVE per device. Permanent vulns always present. Active vulns included.
"""
from src.generators.district_state import DistrictState
from src.generators.base_generator import to_csv


def generate(state: DistrictState) -> str:
    """Return Defender Vulnerability Management CSV string for all active vulns."""
    headers = [
        "DeviceId", "DeviceName", "CveId", "CvssScore",
        "VulnerabilitySeverityLevel",
    ]
    rows = []

    # Build fqdn → (device_id, device_name) lookup from servers and endpoints
    device_by_fqdn: dict[str, tuple[str, str]] = {}
    for srv in state.all_servers:
        fqdn = srv.get("fqdn", "")
        if fqdn:
            device_by_fqdn[fqdn] = (srv["id"], srv.get("name", ""))
    for ep in state.all_endpoints:
        fqdn = ep.get("fqdn", "")
        if fqdn:
            device_by_fqdn[fqdn] = (ep["id"], ep.get("name", ""))

    for vuln in state.all_active_vulns:
        cve = vuln.get("cve", "").strip()
        if not cve or not cve.upper().startswith("CVE-"):
            continue

        asset_fqdn = vuln.get("asset_fqdn", "")
        device = device_by_fqdn.get(asset_fqdn)
        if not device:
            continue

        device_id, device_name = device
        cvss = vuln.get("cvss", 0.0)

        rows.append([
            device_id,
            device_name,
            cve,
            str(cvss),
            _cvss_to_severity(cvss),
        ])

    return to_csv(headers, rows)


def _cvss_to_severity(cvss: float) -> str:
    if cvss >= 9.0:
        return "Critical"
    if cvss >= 7.0:
        return "High"
    if cvss >= 4.0:
        return "Medium"
    if cvss > 0:
        return "Low"
    return "Low"
