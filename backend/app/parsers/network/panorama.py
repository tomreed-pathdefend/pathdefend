"""
Palo Alto Networks Panorama / NGFW — firewall log export parser.

Handles two log types exported from Panorama Monitor or NGFW web UI:

  Traffic logs  (Monitor → Logs → Traffic → Export to CSV)
    → CanonicalConnection  (one per allowed flow, deduped by src+dst+edge)

  Threat logs   (Monitor → Logs → Threat → Export to CSV)
    → CanonicalAlert       (one per threat event)

The parser auto-detects log type from the presence of distinctive columns.
Denied traffic is discarded — only allowed flows build the connection graph.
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
# Application name → EdgeType
# Priority-ordered: more specific matches first.
# ---------------------------------------------------------------------------
_APP_TO_EDGE: list[tuple[str, EdgeType]] = [
    ("ssh",           EdgeType.ssh),
    ("sftp",          EdgeType.ssh),
    ("rdp",           EdgeType.rdp),
    ("msrdp",         EdgeType.rdp),
    ("smb",           EdgeType.smb),
    ("msrpc",         EdgeType.smb),
    ("netbios",       EdgeType.smb),
    ("ldap",          EdgeType.ldap),
    ("kerberos",      EdgeType.kerberos),
    ("mssql",         EdgeType.sql),
    ("oracle",        EdgeType.sql),
    ("mysql",         EdgeType.sql),
    ("postgres",      EdgeType.sql),
    ("ssl",           EdgeType.https),
    ("https",         EdgeType.https),
    ("http",          EdgeType.http),
    ("web-browsing",  EdgeType.http),
    ("api",           EdgeType.api),
    ("rest",          EdgeType.api),
]

# Threat log severity column uses PAN-OS labels
_THREAT_SEVERITY: dict[str, Severity] = {
    "critical":      Severity.critical,
    "high":          Severity.high,
    "medium":        Severity.medium,
    "low":           Severity.low,
    "informational": Severity.info,
    "info":          Severity.info,
}

# MITRE technique hints from PAN-OS threat categories
_CATEGORY_TO_MITRE: dict[str, str] = {
    "brute-force":          "T1110",
    "command-and-control":  "T1071",
    "exploit":              "T1190",
    "spyware":              "T1573",
    "vulnerability":        "T1190",
    "scan":                 "T1046",
    "flood":                "T1498",
    "dns":                  "T1568",
    "backdoor":             "T1543",
    "data-theft":           "T1041",
    "exfiltration":         "T1041",
}

_TECHNIQUE_RE = re.compile(r"T\d{4}(?:\.\d{3})?")

# Columns unique to each log type — used for auto-detection
_TRAFFIC_UNIQUE_COLS = {"Session ID", "Bytes Sent", "Bytes Received", "Elapsed Time", "Packets"}
_THREAT_UNIQUE_COLS  = {"Threat/Content Name", "Direction", "Attacker", "Victim", "Threat ID"}

_ALLOW_ACTIONS = {"allow", "allowed"}
_DENY_ACTIONS  = {"deny", "denied", "drop", "dropped", "reset-both", "reset-client", "reset-server"}


def _edge_type(app: str) -> EdgeType:
    low = app.strip().lower()
    for fragment, edge in _APP_TO_EDGE:
        if fragment in low:
            return edge
    return EdgeType.https  # default — encrypted traffic is most common unknown


def _is_traffic_export(headers: set[str]) -> bool:
    return bool(_TRAFFIC_UNIQUE_COLS & headers)


def _is_threat_export(headers: set[str]) -> bool:
    return bool(_THREAT_UNIQUE_COLS & headers)


class PanoramaParser(BaseParser):
    PRODUCT_NAME = "Palo Alto Networks Panorama / NGFW"
    PRODUCT_SLUG = "panorama"
    DATA_TYPES   = ["alerts", "connections"]
    FORMATS      = ["csv"]
    # Two distinct header sets — traffic logs vs threat logs.
    # detect() uses the best-matching set so both log types score correctly.
    _TRAFFIC_HEADERS = ["Source address", "Destination address", "Application",
                        "Source Zone", "Destination Zone", "Action", "Rule"]
    _THREAT_HEADERS  = ["Source address", "Destination address", "Application",
                        "Threat/Content Name", "Serial #", "Action", "Category"]
    DETECT_HEADERS   = _TRAFFIC_HEADERS  # satisfies registry attribute check

    @classmethod
    def detect(cls, content: str, fmt: str) -> float:
        if fmt != "csv":
            return 0.0
        chunk = content[:4096].lower()
        traffic_score = sum(1 for h in cls._TRAFFIC_HEADERS if h.lower() in chunk) / len(cls._TRAFFIC_HEADERS)
        threat_score  = sum(1 for h in cls._THREAT_HEADERS  if h.lower() in chunk) / len(cls._THREAT_HEADERS)
        return max(traffic_score, threat_score)

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        rows = list(reader)
        if not rows:
            return result

        headers = set(rows[0].keys())

        if _is_traffic_export(headers):
            self._parse_traffic(rows, result)
        elif _is_threat_export(headers):
            self._parse_threat(rows, result)
        else:
            # Ambiguous — try both based on content
            result.errors.append(
                "Could not determine log type from headers; "
                "expected 'Session ID' (traffic) or 'Threat/Content Name' (threat)"
            )
        return result

    # -------------------------------------------------------------------------
    # Traffic logs → CanonicalConnection
    # -------------------------------------------------------------------------

    def _parse_traffic(self, rows: list[dict], result: ParseResult) -> None:
        seen: set[tuple[str, str, EdgeType, bool]] = set()

        for i, row in enumerate(rows):
            try:
                action = row.get("Action", "").strip().lower()
                if action in _DENY_ACTIONS:
                    continue  # discard denied flows

                src = row.get("Source address", "").strip()
                dst = row.get("Destination address", "").strip()
                if not src or not dst:
                    result.errors.append(f"Row {i}: missing src/dst address, skipping")
                    continue

                app = row.get("Application", "").strip()
                edge = _edge_type(app)

                # Internet-facing inference from zones
                src_zone = row.get("Source Zone", "").strip().lower()
                dst_zone = row.get("Destination Zone", "").strip().lower()
                is_bidir = False  # Panorama logs are directional

                # Deduplicate: same src+dst+edge seen before → skip
                key = (src, dst, edge, is_bidir)
                if key in seen:
                    continue
                seen.add(key)

                result.connections.append(CanonicalConnection(
                    source_raw_id=src,
                    target_raw_id=dst,
                    edge_type=edge,
                    is_bidirectional=is_bidir,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")

    # -------------------------------------------------------------------------
    # Threat logs → CanonicalAlert
    # -------------------------------------------------------------------------

    def _parse_threat(self, rows: list[dict], result: ParseResult) -> None:
        for i, row in enumerate(rows):
            try:
                # Victim is the defender-side asset; fall back to Destination address
                raw_asset_id = (
                    row.get("Victim", "").strip() or
                    row.get("Destination address", "").strip() or
                    row.get("Source address", "").strip()
                )
                if not raw_asset_id:
                    result.errors.append(f"Row {i}: no victim/destination address, skipping")
                    continue

                threat_name = row.get("Threat/Content Name", "").strip()
                category_raw = row.get("Category", "").strip().lower()

                # MITRE technique: scan threat name first, then category map
                m = _TECHNIQUE_RE.search(threat_name)
                if m:
                    mitre_technique = m.group(0)
                else:
                    mitre_technique = _CATEGORY_TO_MITRE.get(category_raw, "T0000")

                severity_raw = row.get("Severity", "").strip().lower()
                severity = _THREAT_SEVERITY.get(severity_raw, Severity.medium)

                result.alerts.append(CanonicalAlert(
                    raw_asset_id=raw_asset_id,
                    mitre_technique=mitre_technique,
                    category=threat_name or category_raw,
                    severity=severity,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")
