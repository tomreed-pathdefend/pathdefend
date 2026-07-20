"""
Generate Microsoft Sentinel incidents JSON from district state.

Output format matches SentinelParser.DETECT_HEADERS:
  id, displayName, severity, status, tactics, techniques, entities

Permanent fixture: The C2 beacon alert from profile.json["permanent_alert"]
fires every school day (Mon–Fri). This drives AP-K12-005 and AP-K12-001.

Organic alerts: 1-3 per run, selected from a pool of realistic K-12 incidents,
keyed to the seeded RNG so the same sim_date always produces the same alerts.
"""
import hashlib
import json
from datetime import date

from src.generators.district_state import DistrictState
from src.generators.base_generator import seeded_rng, school_day_timestamp


# Organic alert pool — varied MITRE techniques seen in K-12 environments
_ORGANIC_POOL = [
    {
        "title": "Multiple failed login attempts detected",
        "tactics": ["CredentialAccess"],
        "techniques": ["T1110"],
        "severity": "Medium",
    },
    {
        "title": "Suspicious PowerShell execution on endpoint",
        "tactics": ["Execution"],
        "techniques": ["T1059.001"],
        "severity": "Medium",
    },
    {
        "title": "SMB lateral movement attempt",
        "tactics": ["LateralMovement"],
        "techniques": ["T1021.002"],
        "severity": "High",
    },
    {
        "title": "New local administrator account created",
        "tactics": ["Persistence"],
        "techniques": ["T1136"],
        "severity": "Low",
    },
    {
        "title": "Credential dumping tool signature detected",
        "tactics": ["CredentialAccess"],
        "techniques": ["T1003"],
        "severity": "High",
    },
    {
        "title": "Encoded command execution detected",
        "tactics": ["Execution", "DefenseEvasion"],
        "techniques": ["T1059.001", "T1027"],
        "severity": "Medium",
    },
]


def _incident_id(seed: str) -> str:
    h = hashlib.md5(seed.encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def _host_entity(hostname: str) -> dict:
    return {"kind": "Host", "properties": {"hostName": hostname}}


def _ip_entity(ip: str) -> dict:
    return {"kind": "IP", "properties": {"address": ip}}


def generate(state: DistrictState, config=None) -> str:
    """Return Sentinel incidents JSON array for the current sim_date."""
    rng = seeded_rng(state.sim_date, "sentinel")
    sim_date = state.sim_date
    incidents: list[dict] = []

    # ── Permanent C2 beacon alert (fires every school day / weekday) ───────────
    perm = config._data.get("permanent_alert") if config else None
    if perm:
        d = date.fromisoformat(sim_date)
        is_school_day = d.weekday() < 5  # Mon=0 … Fri=4

        if is_school_day:
            device = perm.get("device", "WIN-STAFF-050")
            # Find IP for this device from state
            device_ip = ""
            for ep in state.all_endpoints:
                if ep.get("name", "").upper() == device.upper():
                    device_ip = ep.get("internal_ip", "")
                    break

            incidents.append({
                "id": _incident_id(f"{sim_date}-{device}-c2"),
                "displayName": perm.get("alert_title", "Suspicious outbound C2 connection"),
                "severity": perm.get("severity", "Medium"),
                "status": "New",
                "tactics": ["CommandAndControl"],
                "techniques": [perm.get("mitre_technique", "T1071")],
                "entities": [
                    _host_entity(device),
                    *([_ip_entity(device_ip)] if device_ip else []),
                ],
                "createdTimeUtc": school_day_timestamp(sim_date, rng),
            })

    # ── Organic alerts (1–2 per run, seeded deterministic) ─────────────────────
    n_organic = rng.randint(1, 2)
    endpoints = state.all_endpoints
    ep_pool = endpoints[:min(100, len(endpoints))]  # sample from first 100 endpoints

    for i in range(n_organic):
        template = _ORGANIC_POOL[rng.randint(0, len(_ORGANIC_POOL) - 1)]
        ep = ep_pool[rng.randint(0, len(ep_pool) - 1)] if ep_pool else None
        hostname = ep["name"] if ep else "WIN-STAFF-001"
        ip = ep.get("internal_ip", "") if ep else ""

        incidents.append({
            "id": _incident_id(f"{sim_date}-organic-{i}"),
            "displayName": template["title"],
            "severity": template["severity"],
            "status": "New",
            "tactics": template["tactics"],
            "techniques": template["techniques"],
            "entities": [
                _host_entity(hostname),
                *([_ip_entity(ip)] if ip else []),
            ],
            "createdTimeUtc": school_day_timestamp(sim_date, rng),
        })

    return json.dumps(incidents, indent=2)
