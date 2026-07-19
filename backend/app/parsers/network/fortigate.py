"""
Fortinet FortiGate — firewall log export parser.

Handles two log types exported from FortiAnalyzer or FortiGate web UI
(Log & Report → Log Browsing → Export to CSV):

  Traffic logs  (type=traffic, subtype=forward)
    → CanonicalConnection  (allowed flows only, deduped by src+dst+edge)

  UTM / IPS logs (type=utm, subtype=ips or subtype=anomaly)
    → CanonicalAlert       (one per threat event)

FortiGate also exports logs in syslog key=value format. This parser
handles the CSV format produced by FortiAnalyzer bulk export, which is
the standard for integration workflows.

Auto-detection: traffic logs have 'sentbyte'/'rcvdbyte'; UTM logs have 'attack'.
"""

from __future__ import annotations
import csv
import io
import re

from ..base import BaseParser, ParseResult
from app.parsers.schema import (
    CanonicalConnection,
    CanonicalAlert,
    EdgeType,
    Severity,
)


# ---------------------------------------------------------------------------
# Service / application name → EdgeType
# FortiGate uses both port-based service names (SSH, RDP) and app signatures.
# ---------------------------------------------------------------------------
_SERVICE_TO_EDGE: list[tuple[str, EdgeType]] = [
    ("ssh",           EdgeType.ssh),
    ("sftp",          EdgeType.ssh),
    ("rdp",           EdgeType.rdp),
    ("terminal",      EdgeType.rdp),
    ("smb",           EdgeType.smb),
    ("netbios",       EdgeType.smb),
    ("cifs",          EdgeType.smb),
    ("msrpc",         EdgeType.smb),
    ("ldap",          EdgeType.ldap),
    ("kerberos",      EdgeType.kerberos),
    ("mssql",         EdgeType.sql),
    ("mysql",         EdgeType.sql),
    ("oracle",        EdgeType.sql),
    ("postgresql",    EdgeType.sql),
    ("https",         EdgeType.https),
    ("ssl",           EdgeType.https),
    ("http",          EdgeType.http),
    ("web",           EdgeType.http),
    ("api",           EdgeType.api),
]

# FortiGate UTM severity labels
_SEVERITY_MAP: dict[str, Severity] = {
    "critical":  Severity.critical,
    "high":      Severity.high,
    "medium":    Severity.medium,
    "low":       Severity.low,
    "info":      Severity.info,
    "warning":   Severity.medium,
}

# FortiGate attack category hints → MITRE technique
_CATEGORY_TO_MITRE: dict[str, str] = {
    "brute-force":          "T1110",
    "bruteforce":           "T1110",
    "exploit":              "T1190",
    "buffer-overflow":      "T1203",
    "command-and-control":  "T1071",
    "botnet":               "T1071",
    "backdoor":             "T1543",
    "trojan":               "T1543",
    "scan":                 "T1046",
    "recon":                "T1046",
    "dos":                  "T1498",
    "ddos":                 "T1498",
    "data-leak":            "T1041",
    "exfiltration":         "T1041",
    "phishing":             "T1566",
    "malware":              "T1204",
    "ransomware":           "T1486",
    "lateral-movement":     "T1021",
    "credential":           "T1110",
}

_TECHNIQUE_RE = re.compile(r"T\d{4}(?:\.\d{3})?")

_ALLOW_ACTIONS = {"accept", "allow", "allowed", "pass", "passthrough"}
_DENY_ACTIONS  = {"deny", "drop", "dropped", "block", "blocked", "reset", "close"}

# Columns unique to each log type
_TRAFFIC_UNIQUE_COLS = {"sentbyte", "rcvdbyte", "duration", "sentpkt", "rcvdpkt"}
_UTM_UNIQUE_COLS     = {"attack", "msg", "ref"}


def _edge_type(service: str, app: str = "") -> EdgeType:
    """Resolve EdgeType from FortiGate service or app field."""
    for source in (service, app):
        low = source.strip().lower()
        for fragment, edge in _SERVICE_TO_EDGE:
            if fragment in low:
                return edge
    return EdgeType.https


def _normalise_headers(headers: list[str]) -> set[str]:
    """Strip whitespace and lowercase for header matching."""
    return {h.strip().lower() for h in headers}


def _is_traffic_export(norm_headers: set[str]) -> bool:
    return bool({c.lower() for c in _TRAFFIC_UNIQUE_COLS} & norm_headers)


def _is_utm_export(norm_headers: set[str]) -> bool:
    return bool({c.lower() for c in _UTM_UNIQUE_COLS} & norm_headers)


def _get(row: dict, *keys: str) -> str:
    """Case-insensitive dict lookup — FortiAnalyzer exports vary in header case."""
    for k in keys:
        for rk, rv in row.items():
            if rk.strip().lower() == k.lower():
                return rv.strip()
    return ""


class FortiGateParser(BaseParser):
    PRODUCT_NAME = "Fortinet FortiGate"
    PRODUCT_SLUG = "fortigate"
    DATA_TYPES   = ["alerts", "connections"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "srcip", "dstip", "srcintf", "dstintf", "action", "policyid",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        rows = list(reader)
        if not rows:
            return result

        norm = _normalise_headers(list(rows[0].keys()))

        if _is_traffic_export(norm):
            self._parse_traffic(rows, result)
        elif _is_utm_export(norm):
            self._parse_utm(rows, result)
        else:
            result.errors.append(
                "Could not determine log type from headers; "
                "expected 'sentbyte' (traffic) or 'attack' (UTM/IPS)"
            )
        return result

    # -------------------------------------------------------------------------
    # Traffic logs → CanonicalConnection
    # -------------------------------------------------------------------------

    def _parse_traffic(self, rows: list[dict], result: ParseResult) -> None:
        seen: set[tuple[str, str, EdgeType]] = set()

        for i, row in enumerate(rows):
            try:
                action = _get(row, "action").lower()
                if action in _DENY_ACTIONS:
                    continue

                src = _get(row, "srcip")
                dst = _get(row, "dstip")
                if not src or not dst:
                    result.errors.append(f"Row {i}: missing srcip/dstip, skipping")
                    continue

                service = _get(row, "service")
                app     = _get(row, "app", "appcat")
                edge    = _edge_type(service, app)

                key = (src, dst, edge)
                if key in seen:
                    continue
                seen.add(key)

                result.connections.append(CanonicalConnection(
                    source_raw_id=src,
                    target_raw_id=dst,
                    edge_type=edge,
                    is_bidirectional=False,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")

    # -------------------------------------------------------------------------
    # UTM / IPS logs → CanonicalAlert
    # -------------------------------------------------------------------------

    def _parse_utm(self, rows: list[dict], result: ParseResult) -> None:
        for i, row in enumerate(rows):
            try:
                # Victim is the destination; use dstip, fall back to srcip
                raw_asset_id = _get(row, "dstip") or _get(row, "srcip")
                if not raw_asset_id:
                    result.errors.append(f"Row {i}: no dstip/srcip, skipping")
                    continue

                attack   = _get(row, "attack")
                category = _get(row, "catdesc", "cat", "appcat").lower()
                msg      = _get(row, "msg")

                # MITRE: scan attack name for T#### first, then category map
                label = attack or msg
                m = _TECHNIQUE_RE.search(label)
                if m:
                    mitre_technique = m.group(0)
                else:
                    mitre_technique = _CATEGORY_TO_MITRE.get(category, "T0000")

                severity_raw = _get(row, "severity", "level").lower()
                severity = _SEVERITY_MAP.get(severity_raw, Severity.medium)

                result.alerts.append(CanonicalAlert(
                    raw_asset_id=raw_asset_id,
                    mitre_technique=mitre_technique,
                    category=attack or category,
                    severity=severity,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")
