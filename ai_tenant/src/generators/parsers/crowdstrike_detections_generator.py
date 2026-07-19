"""
Generate CrowdStrike Falcon Detections CSV from district state.

Output headers match CrowdStrikeDetectionsParser.DETECT_HEADERS:
  detection_id, device_id, hostname, tactic, technique, technique_id, severity

Optional column used by parser for asset correlation:
  local_ip

Generates 3–6 detections per weekly cycle from high-risk endpoints and servers.
A permanent detection on the SIS server (T1190 exploitation attempt) is always
included to ensure Exploitation technique appears in the graph every week.
"""
from src.generators.district_state import DistrictState
from src.generators.base_generator import to_csv, seeded_rng

# Permanent detection — always present every week
_PERMANENT_DETECTIONS = [
    {
        "tactic":      "Exploitation",
        "technique":   "Exploit Public-Facing Application",
        "technique_id": "T1190",
        "severity":    "Critical",
        "server_role": "SIS",
    },
]

# Organic detection pool — sampled weekly
_ORGANIC_DETECTIONS = [
    {"tactic": "CredentialAccess",  "technique": "OS Credential Dumping",           "technique_id": "T1003.001", "severity": "High"},
    {"tactic": "InitialAccess",     "technique": "Spearphishing Attachment",         "technique_id": "T1566.001", "severity": "High"},
    {"tactic": "LateralMovement",   "technique": "Remote Services: RDP",             "technique_id": "T1021.001", "severity": "Medium"},
    {"tactic": "Execution",         "technique": "Command and Scripting: PowerShell","technique_id": "T1059.001", "severity": "High"},
    {"tactic": "CredentialAccess",  "technique": "Valid Accounts",                   "technique_id": "T1078",     "severity": "High"},
    {"tactic": "Discovery",         "technique": "File and Directory Discovery",     "technique_id": "T1083",     "severity": "Medium"},
    {"tactic": "Impact",            "technique": "Data Encrypted for Impact",        "technique_id": "T1486",     "severity": "Critical"},
]


def generate(state: DistrictState) -> str:
    """Return CrowdStrike Detections CSV string for the current sim_date."""
    rng = seeded_rng(state.sim_date, "crowdstrike_detections")

    headers = [
        "detection_id", "device_id", "hostname",
        "tactic", "technique", "technique_id", "severity", "local_ip",
    ]
    rows = []

    server_by_role = {srv["role"]: srv for srv in state.all_servers if "role" in srv}

    # Permanent detections — always present
    for perm in _PERMANENT_DETECTIONS:
        srv = server_by_role.get(perm["server_role"])
        if not srv:
            continue
        rows.append([
            f"perm-{perm['technique_id']}-{srv['id']}",
            srv["id"],
            srv["name"].upper(),
            perm["tactic"],
            perm["technique"],
            perm["technique_id"],
            perm["severity"],
            srv.get("internal_ip", ""),
        ])

    # Sample 2–4 organic detections from high-risk endpoints
    high_risk_eps = [ep for ep in state.all_endpoints if ep.get("risk") in ("High", "Critical")]
    sample_pool = high_risk_eps if high_risk_eps else state.all_endpoints[:20]
    n_organic = rng.randint(2, min(4, len(sample_pool)))
    chosen_eps = rng.sample(sample_pool, n_organic)
    chosen_types = rng.sample(_ORGANIC_DETECTIONS, min(n_organic, len(_ORGANIC_DETECTIONS)))

    for ep, det in zip(chosen_eps, chosen_types):
        rows.append([
            f"org-{det['technique_id']}-{ep['id']}-{state.sim_date}",
            ep["id"],
            ep["name"],
            det["tactic"],
            det["technique"],
            det["technique_id"],
            det["severity"],
            ep.get("internal_ip", ""),
        ])

    return to_csv(headers, rows)
