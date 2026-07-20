"""
Daily scan generator — produces scan files from district state.

The set of scans generated is driven by config.tool_stack so each tenant
can run a different parser combination without any Python changes.

Called by the IT Admin agent every day (or on demand for accelerated mode).
"""
from dataclasses import dataclass
from typing import TYPE_CHECKING

from src.generators.district_state import DistrictState
from src.generators.parsers import (
    defender_generator,
    defender_alerts_generator,
    defender_vuln_generator,
    tenable_generator,
    ad_generator,
    meraki_generator,
    crowdstrike_generator,
    crowdstrike_detections_generator,
    qualys_generator,
    okta_generator,
    jamf_generator,
    chrome_management_generator,
    fortigate_policy_generator,
    palo_alto_policy_generator,
    cisco_acl_generator,
    intune_generator,
    sentinel_generator,
    azure_ad_generator,
)

if TYPE_CHECKING:
    from src.config import TenantConfig


@dataclass
class ScanSpec:
    name: str
    parser_slug: str
    file_content: str
    filename: str
    content_type: str = "csv"   # "csv" or "json"


# Maps parser slug → (generator_fn, filename_template, content_type)
# generator_fn receives (state) and returns file content string.
_GENERATOR_MAP: dict = {
    "defender_endpoint": (
        lambda state: defender_generator.generate(state),
        "defender_endpoints_{date}.csv",
        "csv",
        "Defender Endpoint Export",
    ),
    "tenable": (
        lambda state: tenable_generator.generate(state),
        "tenable_vulns_{date}.csv",
        "csv",
        "Tenable Vulnerability Scan",
    ),
    "active_directory_computers": (
        lambda state: ad_generator.generate_computers(state),
        "ad_computers_{date}.csv",
        "csv",
        "AD Computers Export",
    ),
    "active_directory_users": (
        lambda state: ad_generator.generate_users(state),
        "ad_users_{date}.csv",
        "csv",
        "AD Users Export",
    ),
    "cisco_meraki": (
        lambda state: meraki_generator.generate(state),
        "meraki_traffic_{date}.csv",
        "csv",
        "Meraki Network Traffic",
    ),
    "defender_vuln": (
        lambda state: defender_vuln_generator.generate(state),
        "defender_vuln_{date}.csv",
        "csv",
        "Defender Vulnerability Management",
    ),
    "defender_alerts": (
        lambda state: defender_alerts_generator.generate(state),
        "defender_alerts_{date}.json",
        "json",
        "Defender Alerts",
    ),
    "crowdstrike": (
        lambda state: crowdstrike_generator.generate(state),
        "crowdstrike_hosts_{date}.csv",
        "csv",
        "CrowdStrike Falcon Host Export",
    ),
    "crowdstrike_detections": (
        lambda state: crowdstrike_detections_generator.generate(state),
        "crowdstrike_detections_{date}.csv",
        "csv",
        "CrowdStrike Falcon Detections",
    ),
    "qualys": (
        lambda state: qualys_generator.generate(state),
        "qualys_vulns_{date}.csv",
        "csv",
        "Qualys VM Scan",
    ),
    "okta": (
        lambda state: okta_generator.generate(state),
        "okta_users_{date}.csv",
        "csv",
        "Okta Identity Export",
    ),
    "jamf": (
        lambda state: jamf_generator.generate(state),
        "jamf_computers_{date}.csv",
        "csv",
        "Jamf Pro Computer Inventory",
    ),
    "chrome_management": (
        lambda state: chrome_management_generator.generate(state),
        "chrome_devices_{date}.csv",
        "csv",
        "Google Chrome Management",
    ),
    "fortigate_policy": (
        lambda state, config=None: fortigate_policy_generator.generate(state, config),
        "fortigate_policy_{date}.csv",
        "csv",
        "FortiGate Firewall Policy",
    ),
    "palo_alto_policy": (
        lambda state, config=None: palo_alto_policy_generator.generate(state, config),
        "palo_alto_policy_{date}.csv",
        "csv",
        "Palo Alto Security Policy",
    ),
    "cisco_acl": (
        lambda state, config=None: cisco_acl_generator.generate(state, config),
        "cisco_acl_{date}.txt",
        "txt",
        "Cisco ACL Export",
    ),
    "intune": (
        lambda state: intune_generator.generate(state),
        "intune_devices_{date}.csv",
        "csv",
        "Microsoft Intune Device Export",
    ),
    "sentinel": (
        lambda state, config=None: sentinel_generator.generate(state, config),
        "sentinel_incidents_{date}.json",
        "json",
        "Microsoft Sentinel Incidents",
    ),
    "azure_ad": (
        lambda state: azure_ad_generator.generate(state),
        "azure_ad_users_{date}.csv",
        "csv",
        "Azure AD User Export",
    ),
}

# active_directory expands into two scans (computers + users)
_AD_EXPANSION = ["active_directory_computers", "active_directory_users"]


def generate_daily_scans(state: DistrictState, config: "TenantConfig") -> list[ScanSpec]:
    """
    Generate scan files for the current sim_date.
    The set of scans is determined by config.tool_stack.
    """
    sim_date = state.sim_date
    specs: list[ScanSpec] = []

    for slug in config.tool_stack:
        # active_directory expands to two separate uploads
        expanded = _AD_EXPANSION if slug == "active_directory" else [slug]

        for key in expanded:
            if key not in _GENERATOR_MAP:
                continue
            gen_fn, filename_tmpl, content_type, label = _GENERATOR_MAP[key]
            import inspect
            sig = inspect.signature(gen_fn)
            file_content = gen_fn(state, config) if len(sig.parameters) > 1 else gen_fn(state)
            specs.append(ScanSpec(
                name=f"{label} — {sim_date}",
                parser_slug="active_directory" if key.startswith("active_directory") else key,
                file_content=file_content,
                filename=filename_tmpl.replace("{date}", sim_date),
                content_type=content_type,
            ))

    return specs

# Backward-compat alias
generate_weekly_scans = generate_daily_scans
