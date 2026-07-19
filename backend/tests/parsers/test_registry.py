"""
Tests for the parser registry and auto_detect function.
"""
import pytest
from app.parsers import get_parser, auto_detect, PARSER_REGISTRY
from app.parsers.base import BaseParser
from .conftest import load_fixture, FIXTURES_DIR
import os


ALL_SLUGS = [
    "defender_endpoint", "crowdstrike", "sentinelone", "carbon_black",
    "sophos", "aws_security_hub", "cortex_xdr", "prisma_cloud", "panw_iot",
    "jamf", "intune", "chrome_management",
    "qualys", "tenable", "rapid7", "defender_vuln",
    "defender_alerts", "crowdstrike_detections", "sentinel", "splunk",
    "cortex_xdr_alerts",
    "active_directory", "azure_ad", "okta",
    "panorama", "fortigate", "cisco_meraki", "sonicwall", "ubiquiti_unifi",
    "vpc_flow", "azure_nsg_flow", "gcp_vpc_flow",
    "defender_network", "crowdstrike_network", "sentinelone_network",
    "carbon_black_network", "cortex_xdr_network",
    "windows_event_logon", "okta_syslog",
    "palo_alto_policy", "fortigate_policy", "cisco_acl",
    "cisco_ise", "google_workspace",
]

SLUG_TO_FIXTURE = {
    "defender_endpoint":      ("defender_endpoint",      "devices.csv",      "csv"),
    "crowdstrike":            ("crowdstrike",             "hosts.csv",        "csv"),
    "sentinelone":            ("sentinelone",             "endpoints.csv",    "csv"),
    "carbon_black":           ("carbon_black",            "endpoints.csv",    "csv"),
    "sophos":                 ("sophos",                  "devices.csv",      "csv"),
    "aws_security_hub":       ("aws_security_hub",        "findings.json",    "json"),
    "cortex_xdr":             ("cortex_xdr",              "endpoints.csv",    "csv"),
    "prisma_cloud":           ("prisma_cloud",            "findings.json",    "json"),
    "panw_iot":               ("panw_iot",                "devices.csv",      "csv"),
    "jamf":                   ("jamf",                    "computers.csv",    "csv"),
    "intune":                 ("intune",                  "devices.csv",      "csv"),
    "chrome_management":      ("chrome_management",       "devices.csv",      "csv"),
    "panorama":               ("panorama",                "traffic.csv",      "csv"),
    "cisco_meraki":           ("cisco_meraki",            "traffic.csv",      "csv"),
    "sonicwall":              ("sonicwall",               "traffic.csv",      "csv"),
    "ubiquiti_unifi":         ("ubiquiti_unifi",          "traffic.csv",      "csv"),
    "fortigate":              ("fortigate",               "traffic.csv",      "csv"),
    "qualys":                 ("qualys",                  "scan.csv",         "csv"),
    "tenable":                ("tenable",                 "vulns.csv",        "csv"),
    "rapid7":                 ("rapid7",                  "vulns.csv",        "csv"),
    "defender_vuln":          ("defender_vuln",           "vulns.csv",        "csv"),
    "defender_alerts":        ("defender_alerts",         "alerts.json",      "json"),
    "crowdstrike_detections": ("crowdstrike_detections",  "detections.csv",   "csv"),
    "sentinel":               ("sentinel",                "incidents.json",   "json"),
    "splunk":                 ("splunk",                  "alerts.csv",       "csv"),
    "cortex_xdr_alerts":      ("cortex_xdr",              "alerts.csv",       "csv"),
    "active_directory":       ("active_directory",        "computers.csv",    "csv"),
    "azure_ad":               ("azure_ad",                "users.csv",        "csv"),
    "okta":                   ("okta",                    "users.csv",        "csv"),
    "vpc_flow":               ("vpc_flow",                "traffic.csv",      "csv"),
    "azure_nsg_flow":         ("azure_nsg_flow",          "flows.json",       "json"),
    "gcp_vpc_flow":           ("gcp_vpc_flow",            "flows.json",       "json"),
    "defender_network":       ("defender_network",        "network_events.csv", "csv"),
    "crowdstrike_network":    ("crowdstrike_network",     "network_events.csv", "csv"),
    "sentinelone_network":    ("sentinelone_network",     "network_activity.csv", "csv"),
    "carbon_black_network":   ("carbon_black_network",   "network_connections.csv", "csv"),
    "cortex_xdr_network":     ("cortex_xdr_network",     "network_events.csv", "csv"),
    "windows_event_logon":    ("windows_event_logon",    "events.csv",        "csv"),
    "okta_syslog":            ("okta_syslog",             "events.json",       "json"),
    "cisco_ise":              ("cisco_ise",               "auth_log.csv",      "csv"),
    "google_workspace":       ("google_workspace",        "login_audit.csv",   "csv"),
    "palo_alto_policy":       ("palo_alto_policy",        "policy.csv",        "csv"),
    "fortigate_policy":       ("fortigate_policy",        "policy.csv",        "csv"),
    "cisco_acl":              ("cisco_acl",               "acl.txt",           "txt"),
}


class TestRegistry:
    def test_all_slugs_registered(self):
        for slug in ALL_SLUGS:
            assert slug in PARSER_REGISTRY, f"{slug} missing from registry"

    def test_get_parser_returns_instance(self):
        for slug in ALL_SLUGS:
            p = get_parser(slug)
            assert isinstance(p, BaseParser)

    def test_get_parser_unknown_slug_raises(self):
        with pytest.raises(ValueError, match="Unknown parser slug"):
            get_parser("nonexistent_tool")

    def test_each_parser_has_required_attributes(self):
        for slug, cls in PARSER_REGISTRY.items():
            assert hasattr(cls, "PRODUCT_NAME"), f"{slug} missing PRODUCT_NAME"
            assert hasattr(cls, "PRODUCT_SLUG"), f"{slug} missing PRODUCT_SLUG"
            assert hasattr(cls, "DATA_TYPES"),   f"{slug} missing DATA_TYPES"
            assert hasattr(cls, "FORMATS"),      f"{slug} missing FORMATS"
            assert cls.PRODUCT_SLUG == slug,     f"{slug} slug mismatch"

    def test_registry_count(self):
        assert len(PARSER_REGISTRY) == 44


class TestAutoDetect:
    @pytest.mark.parametrize("slug", ALL_SLUGS)
    def test_auto_detect_identifies_own_fixture(self, slug):
        vendor_dir, filename, fmt = SLUG_TO_FIXTURE[slug]
        content = load_fixture(vendor_dir, filename)
        parser = auto_detect(content, fmt)
        assert parser is not None, f"auto_detect returned None for {slug}"
        assert parser.PRODUCT_SLUG == slug, (
            f"Expected {slug}, got {parser.PRODUCT_SLUG}"
        )

    @pytest.mark.parametrize("slug", ALL_SLUGS)
    def test_detect_score_above_threshold_for_own_fixture(self, slug):
        vendor_dir, filename, fmt = SLUG_TO_FIXTURE[slug]
        content = load_fixture(vendor_dir, filename)
        cls = PARSER_REGISTRY[slug]
        score = cls.detect(content, fmt)
        assert score >= 0.5, f"{slug} scored {score:.2f} on its own fixture"

    def test_auto_detect_returns_none_for_empty_content(self):
        result = auto_detect("", "csv")
        assert result is None

    def test_auto_detect_returns_none_for_garbage(self):
        result = auto_detect("aaaa,bbbb,cccc\n1,2,3", "csv")
        assert result is None
