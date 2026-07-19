"""
PathDefend Local Stack — Normalizer
-------------------------------------
Converts vendor-specific raw records into PathDefend Canonical Schema.
Runs after Collector, before Pseudonymizer.

Supported sources:
  Assets   : crowdstrike, defender, cmdb, servicenow, tanium, generic
  Vulns    : qualys, tenable, rapid7, nessus, generic
  Alerts   : sentinel, splunk, cortex, defender, crowdstrike, generic
  Conns    : firewall, flow_logs, generic
"""

from __future__ import annotations
import re
from typing import Optional

from shared.schema import (
    CanonicalAsset, CanonicalVuln, CanonicalAlert, CanonicalConnection,
    NodeType, Platform, Severity, EdgeType,
)


# ---------------------------------------------------------------------------
# Platform detection helper
# ---------------------------------------------------------------------------

_PLATFORM_PATTERNS = {
    Platform.windows: re.compile(r"windows|win\d+|win_server", re.I),
    Platform.linux:   re.compile(r"linux|ubuntu|centos|rhel|debian|amazon.?linux", re.I),
    Platform.macos:   re.compile(r"macos|mac.?os|darwin", re.I),
    Platform.network: re.compile(r"cisco|juniper|palo.?alto|fortinet|switch|router|firewall", re.I),
    Platform.cloud:   re.compile(r"aws|azure|gcp|lambda|fargate|s3|ec2", re.I),
}

def _detect_platform(text: str) -> Platform:
    for platform, pattern in _PLATFORM_PATTERNS.items():
        if pattern.search(text or ""):
            return platform
    return Platform.unknown


_NODE_TYPE_PATTERNS = {
    NodeType.database:    re.compile(r"db|database|sql|postgres|mysql|mongo|redis|oracle|rds|dynamo", re.I),
    NodeType.application: re.compile(r"app|application|web|iis|apache|nginx|tomcat|api", re.I),
    NodeType.identity:    re.compile(r"dc|domain.?controller|ad|ldap|idp|okta|identity", re.I),
    NodeType.container:   re.compile(r"container|docker|pod", re.I),
    NodeType.kubernetes:  re.compile(r"kubernetes|k8s|eks|aks|gke", re.I),
    NodeType.cloud:       re.compile(r"aws|azure|gcp|lambda|s3|ec2|cloud", re.I),
    NodeType.ot:          re.compile(r"plc|scada|ot|ics|hmi|modbus", re.I),
    NodeType.server:      re.compile(r"server|srv|host", re.I),
    NodeType.internet:    re.compile(r"internet|public|external|gateway|dmz", re.I),
}

def _detect_node_type(text: str, tags: list[str] = []) -> NodeType:
    combined = " ".join([text or ""] + (tags or []))
    for node_type, pattern in _NODE_TYPE_PATTERNS.items():
        if pattern.search(combined):
            return node_type
    return NodeType.endpoint


_SEVERITY_MAP = {
    "critical": Severity.critical,
    "high": Severity.high,
    "medium": Severity.medium,
    "moderate": Severity.medium,
    "low": Severity.low,
    "info": Severity.info,
    "informational": Severity.info,
}

def _normalize_severity(val: str) -> Severity:
    return _SEVERITY_MAP.get((val or "").lower(), Severity.medium)


_EDGE_TYPE_PATTERNS = {
    EdgeType.rdp:      re.compile(r"rdp|3389", re.I),
    EdgeType.smb:      re.compile(r"smb|445|cifs", re.I),
    EdgeType.ssh:      re.compile(r"ssh|22\b", re.I),
    EdgeType.ldap:     re.compile(r"ldap|389|636", re.I),
    EdgeType.kerberos: re.compile(r"kerberos|88\b", re.I),
    EdgeType.https:    re.compile(r"https|443\b|tls|ssl", re.I),
    EdgeType.sql:      re.compile(r"sql|1433|3306|5432|1521", re.I),
    EdgeType.trust:    re.compile(r"trust|domain.?trust", re.I),
    EdgeType.http:     re.compile(r"http\b|80\b", re.I),
}

def _detect_edge_type(text: str) -> EdgeType:
    for edge_type, pattern in _EDGE_TYPE_PATTERNS.items():
        if pattern.search(text or ""):
            return edge_type
    return EdgeType.api


# ---------------------------------------------------------------------------
# Asset normalizers per source
# ---------------------------------------------------------------------------

def _normalize_asset_crowdstrike(raw: dict) -> CanonicalAsset:
    os_str = raw.get("os_version", raw.get("platform_name", ""))
    tags = raw.get("tags", [])
    return CanonicalAsset(
        raw_id=raw.get("device_id", raw.get("id", "")),
        asset_type=_detect_node_type(os_str, tags),
        platform=_detect_platform(os_str),
        os_version=os_str or None,
        technology_stack=tags if isinstance(tags, list) else [],
        is_internet_facing=raw.get("external_ip") is not None,
        criticality=_normalize_severity(raw.get("priority", "medium")),
    )


def _normalize_asset_defender(raw: dict) -> CanonicalAsset:
    os_str = raw.get("osPlatform", raw.get("os", ""))
    return CanonicalAsset(
        raw_id=raw.get("id", raw.get("machineId", "")),
        asset_type=_detect_node_type(raw.get("deviceName", ""), [os_str]),
        platform=_detect_platform(os_str),
        os_version=raw.get("osVersion") or None,
        technology_stack=raw.get("softwareVendors", []),
        is_internet_facing=raw.get("isInternetFacing", False),
        criticality=_normalize_severity(raw.get("riskScore", "medium")),
    )


def _normalize_asset_generic(raw: dict) -> CanonicalAsset:
    name = raw.get("name", raw.get("hostname", raw.get("device_name", "")))
    os_str = raw.get("os", raw.get("operating_system", raw.get("platform", "")))
    return CanonicalAsset(
        raw_id=raw.get("id", name),
        asset_type=_detect_node_type(name, [os_str, raw.get("type", "")]),
        platform=_detect_platform(os_str),
        os_version=os_str or None,
        technology_stack=raw.get("technology_stack", raw.get("software", [])),
        is_internet_facing=raw.get("internet_facing", raw.get("is_internet_facing", False)),
        criticality=_normalize_severity(raw.get("criticality", raw.get("priority", "medium"))),
    )


_ASSET_NORMALIZERS = {
    "crowdstrike": _normalize_asset_crowdstrike,
    "defender":    _normalize_asset_defender,
}


def normalize_asset(source: str, raw: dict) -> CanonicalAsset:
    fn = _ASSET_NORMALIZERS.get(source, _normalize_asset_generic)
    return fn(raw)


# ---------------------------------------------------------------------------
# Vuln normalizers
# ---------------------------------------------------------------------------

def _normalize_vuln_qualys(raw: dict) -> CanonicalVuln:
    return CanonicalVuln(
        raw_asset_id=raw.get("host_id", raw.get("asset_id", "")),
        cve=raw.get("cve_id", raw.get("CVE", "")),
        cvss=float(raw.get("cvss3_base", raw.get("cvss_base", 0.0))),
        exploitability=float(raw.get("cvss3_exploitability", 0.0)),
        is_kev=bool(raw.get("is_kev", raw.get("known_exploited", False))),
    )


def _normalize_vuln_tenable(raw: dict) -> CanonicalVuln:
    return CanonicalVuln(
        raw_asset_id=raw.get("asset_id", raw.get("device_id", "")),
        cve=raw.get("cve", ""),
        cvss=float(raw.get("cvss3_base_score", raw.get("cvss_base_score", 0.0))),
        exploitability=float(raw.get("exploit_available", 0.0)),
        is_kev=bool(raw.get("vpr_score", 0) > 8),
    )


def _normalize_vuln_generic(raw: dict) -> CanonicalVuln:
    cve = raw.get("cve", raw.get("cve_id", raw.get("CVE", "")))
    return CanonicalVuln(
        raw_asset_id=raw.get("asset_id", raw.get("host_id", raw.get("device_id", ""))),
        cve=cve,
        cvss=float(raw.get("cvss", raw.get("cvss_score", raw.get("score", 0.0)))),
        exploitability=float(raw.get("exploitability", 0.0)),
        is_kev=bool(raw.get("is_kev", raw.get("known_exploited", False))),
    )


_VULN_NORMALIZERS = {
    "qualys":  _normalize_vuln_qualys,
    "tenable": _normalize_vuln_tenable,
}


def normalize_vuln(source: str, raw: dict) -> Optional[CanonicalVuln]:
    fn = _VULN_NORMALIZERS.get(source, _normalize_vuln_generic)
    try:
        v = fn(raw)
        if not v.cve or not v.raw_asset_id:
            return None
        return v
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Alert normalizers
# ---------------------------------------------------------------------------

_MITRE_RE = re.compile(r"T\d{4}(?:\.\d{3})?")

def _extract_mitre(text: str) -> str:
    match = _MITRE_RE.search(text or "")
    return match.group(0) if match else ""


def _normalize_alert_generic(raw: dict) -> Optional[CanonicalAlert]:
    technique = (
        raw.get("mitre_technique")
        or raw.get("mitreTechnique")
        or _extract_mitre(raw.get("description", ""))
        or _extract_mitre(raw.get("title", ""))
        or _extract_mitre(raw.get("category", ""))
    )
    if not technique:
        return None
    return CanonicalAlert(
        raw_asset_id=raw.get("asset_id", raw.get("host_id", raw.get("device_id", ""))),
        mitre_technique=technique,
        category=raw.get("category", raw.get("alert_type", "Unknown")),
        severity=_normalize_severity(raw.get("severity", raw.get("risk", "medium"))),
        confidence=float(raw.get("confidence", raw.get("confidence_score", 1.0))),
    )


def normalize_alert(source: str, raw: dict) -> Optional[CanonicalAlert]:
    return _normalize_alert_generic(raw)


# ---------------------------------------------------------------------------
# Connection normalizers
# ---------------------------------------------------------------------------

def normalize_connection(source: str, raw: dict) -> Optional[CanonicalConnection]:
    src = raw.get("source", raw.get("src", raw.get("source_id", "")))
    dst = raw.get("destination", raw.get("dst", raw.get("target_id", raw.get("dest", ""))))
    if not src or not dst:
        return None
    protocol = raw.get("protocol", raw.get("service", raw.get("port", "")))
    return CanonicalConnection(
        source_raw_id=str(src),
        target_raw_id=str(dst),
        edge_type=_detect_edge_type(str(protocol)),
        is_bidirectional=bool(raw.get("bidirectional", False)),
    )
