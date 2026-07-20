"""
Generate Microsoft Intune All Devices CSV from district state.

Output headers match IntuneParser.DETECT_HEADERS (lowercased):
  device name, managed by, ownership, compliance, os version,
  last check-in, primary user upn, serial number, device id

All Windows endpoints and servers enrolled in Intune are included.
Compliance is "Not compliant" for devices with active High/Critical vulns.
"""
import hashlib

from src.generators.district_state import DistrictState
from src.generators.base_generator import to_csv, seeded_rng, recent_logon, staff_email


def _device_guid(device_id: str) -> str:
    """Generate a deterministic GUID from a device id string."""
    h = hashlib.md5(device_id.encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def _serial(device_id: str) -> str:
    """Generate a realistic HP/Dell-style serial from device id."""
    h = hashlib.md5((device_id + "serial").encode()).hexdigest().upper()
    return f"5CF{h[:7]}"


def generate(state: DistrictState) -> str:
    """Return Intune All Devices CSV for current district state."""
    rng = seeded_rng(state.sim_date, "intune")

    headers = [
        "Device Name", "Managed by", "Ownership", "Compliance",
        "OS", "OS version", "Last check-in",
        "Primary user UPN", "Serial number", "Device ID",
    ]
    rows = []

    # Build set of hostnames with active High/Critical vulns → "Not compliant"
    vuln_hostnames: set[str] = set()
    for v in state.all_active_vulns:
        if v.get("risk") in ("Critical", "High"):
            host = v.get("asset_fqdn", "")
            vuln_hostnames.add(host.lower())
            vuln_hostnames.add(host.split(".")[0].lower())

    def _compliance(hostname: str) -> str:
        if hostname.lower() in vuln_hostnames:
            return "Not compliant"
        # ~8% of devices fail compliance organically (stale policies, pending restarts)
        h = int(hashlib.md5((hostname + state.sim_date).encode()).hexdigest(), 16)
        return "Not compliant" if h % 100 < 8 else "Compliant"

    # Windows endpoints
    for ep in state.all_endpoints:
        name = ep["name"]
        os_ver = ep.get("os_version", "10.0.19044.2486")
        os_display = "Windows 11" if "22621" in os_ver or "22000" in os_ver else "Windows 10"
        # Derive primary user from device number (devices are 1-indexed in init)
        try:
            dev_num = int(ep["id"].split("-")[-1])
        except (IndexError, ValueError):
            dev_num = 1
        upn = staff_email(dev_num)
        last_checkin = recent_logon(state.sim_date, 3, rng)

        rows.append([
            name,
            "Intune",
            "Corporate",
            _compliance(name),
            os_display,
            os_ver,
            last_checkin,
            upn,
            _serial(ep["id"]),
            _device_guid(ep["id"]),
        ])

    # Servers (Intune-managed for patch compliance tracking)
    for srv in state.all_servers:
        name = srv["name"]
        os_ver = srv.get("os_version", "10.0.17763.5329")
        last_checkin = recent_logon(state.sim_date, 7, rng)

        rows.append([
            name,
            "Intune",
            "Corporate",
            _compliance(name),
            "Windows Server",
            os_ver,
            last_checkin,
            "",   # servers have no primary user
            _serial(srv["id"]),
            _device_guid(srv["id"]),
        ])

    return to_csv(headers, rows)
