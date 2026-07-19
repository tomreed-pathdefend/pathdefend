"""
Parser registry — maps product slugs to parser classes and provides auto-detection.
"""

from __future__ import annotations
from .base import BaseParser

# Assets
from .assets.defender_endpoint import DefenderEndpointParser
from .assets.crowdstrike import CrowdStrikeParser
from .assets.sentinelone import SentinelOneParser
from .assets.carbon_black import CarbonBlackParser
from .assets.sophos import SophosParser
from .assets.aws_security_hub import AwsSecurityHubParser
from .assets.cortex_xdr import CortexXDRParser
from .assets.prisma_cloud import PrismaCloudParser
from .assets.panw_iot import PanwIotParser
from .assets.jamf import JamfParser
from .assets.intune import IntuneParser
from .assets.chrome_management import ChromeManagementParser

# Network
from .network.panorama import PanoramaParser
from .network.fortigate import FortiGateParser
from .network.cisco_meraki import CiscoMerakiParser
from .network.sonicwall import SonicWallParser
from .network.ubiquiti_unifi import UbiquitiUniFiParser
from .network.vpc_flow import VpcFlowParser
from .network.azure_nsg_flow import AzureNsgFlowParser
from .network.gcp_vpc_flow import GcpVpcFlowParser
from .network.defender_network import DefenderNetworkParser
from .network.crowdstrike_network import CrowdStrikeNetworkParser
from .network.sentinelone_network import SentinelOneNetworkParser
from .network.carbon_black_network import CarbonBlackNetworkParser
from .network.cortex_xdr_network import CortexXDRNetworkParser
from .network.windows_event_logon import WindowsEventLogonParser
from .network.okta_syslog import OktaSyslogParser
from .network.palo_alto_policy import PaloAltoPolicyParser
from .network.fortigate_policy import FortiGatePolicyParser
from .network.cisco_acl import CiscoAclParser

# Vulns
from .vulns.qualys import QualysParser
from .vulns.tenable import TenableParser
from .vulns.rapid7 import Rapid7Parser
from .vulns.defender_vuln import DefenderVulnParser

# Alerts
from .alerts.defender_alerts import DefenderAlertsParser
from .alerts.crowdstrike_detections import CrowdStrikeDetectionsParser
from .alerts.sentinel import SentinelParser
from .alerts.splunk import SplunkParser
from .alerts.cortex_xdr_alerts import CortexXDRAlertsParser

# Identity
from .identity.active_directory import ActiveDirectoryParser
from .identity.azure_ad import AzureADParser
from .identity.okta import OktaParser
from .identity.cisco_ise import CiscoIseParser
from .identity.google_workspace import GoogleWorkspaceParser


PARSER_REGISTRY: dict[str, type[BaseParser]] = {
    # assets
    "defender_endpoint":      DefenderEndpointParser,
    "crowdstrike":            CrowdStrikeParser,
    "sentinelone":            SentinelOneParser,
    "carbon_black":           CarbonBlackParser,
    "sophos":                 SophosParser,
    "aws_security_hub":       AwsSecurityHubParser,
    "cortex_xdr":             CortexXDRParser,
    "prisma_cloud":           PrismaCloudParser,
    "panw_iot":               PanwIotParser,
    "jamf":                   JamfParser,
    "intune":                 IntuneParser,
    "chrome_management":      ChromeManagementParser,
    "panorama":               PanoramaParser,
    "fortigate":              FortiGateParser,
    "cisco_meraki":           CiscoMerakiParser,
    "sonicwall":              SonicWallParser,
    "ubiquiti_unifi":         UbiquitiUniFiParser,
    "vpc_flow":               VpcFlowParser,
    "azure_nsg_flow":         AzureNsgFlowParser,
    "gcp_vpc_flow":           GcpVpcFlowParser,
    "defender_network":       DefenderNetworkParser,
    "crowdstrike_network":    CrowdStrikeNetworkParser,
    "sentinelone_network":    SentinelOneNetworkParser,
    "carbon_black_network":   CarbonBlackNetworkParser,
    "cortex_xdr_network":     CortexXDRNetworkParser,
    "windows_event_logon":    WindowsEventLogonParser,
    "okta_syslog":            OktaSyslogParser,
    "palo_alto_policy":       PaloAltoPolicyParser,
    "fortigate_policy":       FortiGatePolicyParser,
    "cisco_acl":              CiscoAclParser,
    # vulns
    "qualys":                 QualysParser,
    "tenable":                TenableParser,
    "rapid7":                 Rapid7Parser,
    "defender_vuln":          DefenderVulnParser,
    # alerts
    "defender_alerts":        DefenderAlertsParser,
    "crowdstrike_detections": CrowdStrikeDetectionsParser,
    "sentinel":               SentinelParser,
    "splunk":                 SplunkParser,
    "cortex_xdr_alerts":      CortexXDRAlertsParser,
    # identity
    "active_directory":       ActiveDirectoryParser,
    "azure_ad":               AzureADParser,
    "okta":                   OktaParser,
    "cisco_ise":              CiscoIseParser,
    "google_workspace":       GoogleWorkspaceParser,
}


def get_parser(slug: str) -> BaseParser:
    """Return a parser instance by product slug."""
    cls = PARSER_REGISTRY.get(slug)
    if cls is None:
        raise ValueError(f"Unknown parser slug: {slug!r}. Available: {list(PARSER_REGISTRY)}")
    return cls()


AUTO_DETECT_THRESHOLD = 0.5


def auto_detect(content: str, fmt: str) -> BaseParser | None:
    """
    Score all parsers against the file content and return the best match.
    Returns None if no parser exceeds AUTO_DETECT_THRESHOLD.
    """
    best_score = 0.0
    best_cls: type[BaseParser] | None = None

    for cls in PARSER_REGISTRY.values():
        score = cls.detect(content, fmt)
        if score > best_score:
            best_score = score
            best_cls = cls

    if best_score >= AUTO_DETECT_THRESHOLD and best_cls is not None:
        return best_cls()
    return None
