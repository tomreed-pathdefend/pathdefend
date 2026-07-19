"""
Generate Microsoft Defender for Endpoint CSV from district state.

Output headers match DefenderEndpointParser.DETECT_HEADERS:
  DeviceId, DeviceName, OSPlatform, OSVersion, RiskScore, ExposureLevel,
  PublicIP, MachineGroup, Tags

Servers are included with OSPlatform="Windows Server".
"""
from src.generators.district_state import DistrictState
from src.generators.base_generator import to_csv, seeded_rng


def generate(state: DistrictState) -> str:
    """Return Defender endpoint CSV string representing the current state."""
    rng = seeded_rng(state.sim_date, "defender")

    headers = [
        "DeviceId", "DeviceName", "OSPlatform", "OSVersion",
        "RiskScore", "ExposureLevel", "PublicIP", "InternalIP", "MachineGroup", "Tags",
    ]
    rows = []

    # Windows endpoints
    for ep in state.all_endpoints:
        if not ep.get("enabled", True):
            continue
        rows.append([
            ep["id"],
            ep["name"],
            "Windows",
            ep.get("os_version", "10.0.19044.2486"),
            _risk_to_defender(ep.get("risk", "Medium")),
            _risk_to_defender(ep.get("exposure", "Medium")),
            ep.get("public_ip", ""),
            ep.get("internal_ip", ""),
            ep.get("group", "Staff-Laptops"),
            ep.get("tags", ""),
        ])

    # Servers (show as Windows Server so parser classifies them correctly)
    for srv in state.all_servers:
        if not srv.get("enabled", True):
            continue
        os_platform = "Windows Server" if "Windows Server" in srv.get("os", "") else "Windows Server"
        rows.append([
            srv["id"],
            srv["name"],
            os_platform,
            srv.get("os_version", "10.0.17763"),
            _risk_to_defender(srv.get("risk", "High")),
            _risk_to_defender(srv.get("risk", "High")),
            srv.get("public_ip", ""),
            srv.get("internal_ip", ""),
            srv.get("role", "Server"),
            "",
        ])

    return to_csv(headers, rows)


def _risk_to_defender(risk: str) -> str:
    """Map internal risk string to Defender RiskScore/ExposureLevel values."""
    mapping = {
        "Critical": "High",
        "High": "High",
        "Medium": "Medium",
        "Low": "Low",
        "Info": "Low",
    }
    return mapping.get(risk, "Medium")
