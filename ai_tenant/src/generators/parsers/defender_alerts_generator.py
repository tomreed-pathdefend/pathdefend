"""
Generate Microsoft Defender Alerts JSON from district state.

Output format matches DefenderAlertsParser JSON path:
  [{ alertId, title, severity, machineId, mitreTechniques, category, device_ip }, ...]

Generates 3–7 alerts per weekly cycle from high-risk endpoints and servers.
Permanent alerts on the SIS server (CVE-2023-46604 exploitation attempts) are
always included to ensure T1190 appears in the graph every week.

MITRE techniques used:
  T1190  — Exploit Public-Facing Application (SIS server, permanent)
  T1078  — Valid Accounts (compromised staff credentials)
  T1566.001 — Spearphishing Attachment (staff endpoints)
  T1021.001 — Remote Services: RDP (lateral movement)
  T1059.001 — Command and Scripting: PowerShell (execution)
"""
import json
from src.generators.district_state import DistrictState
from src.generators.base_generator import seeded_rng


# Permanent alert always present — T1190 on the SIS server
_PERMANENT_ALERTS = [
    {
        "technique": "T1190",
        "title": "Exploit Public-Facing Application Attempt",
        "category": "Exploitation",
        "severity": "High",
        "server_role": "SIS",   # matched to state.all_servers by role
    },
]

# Organic alert pool — sampled weekly based on rng
_ORGANIC_ALERTS = [
    {"technique": "T1078",      "title": "Suspicious Account Usage",              "category": "CredentialAccess", "severity": "High"},
    {"technique": "T1566.001",  "title": "Malicious Attachment Opened",           "category": "InitialAccess",    "severity": "High"},
    {"technique": "T1021.001",  "title": "RDP Connection from Unusual Source",    "category": "LateralMovement",  "severity": "Medium"},
    {"technique": "T1059.001",  "title": "Suspicious PowerShell Execution",       "category": "Execution",        "severity": "High"},
    {"technique": "T1003.001",  "title": "Credential Dumping Detected",           "category": "CredentialAccess", "severity": "High"},
    {"technique": "T1486",      "title": "Data Encrypted for Impact",             "category": "Impact",           "severity": "High"},
    {"technique": "T1083",      "title": "File and Directory Discovery",          "category": "Discovery",        "severity": "Medium"},
]


def generate(state: DistrictState) -> str:
    """Return Defender Alerts JSON string for the current sim_date."""
    rng = seeded_rng(state.sim_date, "defender_alerts")
    alerts = []

    # Build server lookup by role
    server_by_role = {srv["role"]: srv for srv in state.all_servers if "role" in srv}

    # Permanent alerts — always present
    for perm in _PERMANENT_ALERTS:
        srv = server_by_role.get(perm["server_role"])
        if not srv:
            continue
        alerts.append({
            "alertId": f"perm-{perm['technique']}-{srv['id']}",
            "title": perm["title"],
            "severity": perm["severity"],
            "machineId": srv["id"],
            "mitreTechniques": [perm["technique"]],
            "category": perm["category"],
            "device_ip": srv.get("internal_ip", ""),
        })

    # Sample 2–4 organic alerts from high-risk endpoints
    high_risk_eps = [ep for ep in state.all_endpoints if ep.get("risk") in ("High", "Critical")]
    sample_pool = high_risk_eps if high_risk_eps else state.all_endpoints[:20]
    n_organic = rng.randint(2, min(4, len(sample_pool)))
    chosen_eps = rng.sample(sample_pool, n_organic)
    chosen_alert_types = rng.sample(_ORGANIC_ALERTS, min(n_organic, len(_ORGANIC_ALERTS)))

    for ep, alert_type in zip(chosen_eps, chosen_alert_types):
        alerts.append({
            "alertId": f"org-{alert_type['technique']}-{ep['id']}-{state.sim_date}",
            "title": alert_type["title"],
            "severity": alert_type["severity"],
            "machineId": ep["id"],
            "mitreTechniques": [alert_type["technique"]],
            "category": alert_type["category"],
            "device_ip": ep.get("internal_ip", ""),
        })

    return json.dumps(alerts, indent=2)
