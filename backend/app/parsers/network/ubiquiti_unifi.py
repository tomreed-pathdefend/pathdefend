"""
Ubiquiti UniFi — firewall/traffic log CSV parser.

Export path in UniFi Network Application:
  Settings → System → Backup → Support File (contains logs)
  OR
  UniFi controller CLI: grep from /var/log/messages or via syslog forwarding.

The most common export format for integration is the UniFi syslog CSV,
forwarded to a SIEM or exported from UniFi Site Manager.

Typical headers (UniFi gateway traffic log):
  timestamp, src_ip, src_port, dst_ip, dst_port, proto,
  action, rule_id, interface, bytes, network

Also handles UniFi Threat Management (IDS/IPS) alert exports:
  timestamp, src_ip, dst_ip, signature, category, severity, action, network
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalConnection, CanonicalAlert, EdgeType, Severity


_PORT_TO_EDGE: dict[int, EdgeType] = {
    22:   EdgeType.ssh,
    3389: EdgeType.rdp,
    445:  EdgeType.smb,
    139:  EdgeType.smb,
    389:  EdgeType.ldap,
    636:  EdgeType.ldap,
    88:   EdgeType.kerberos,
    443:  EdgeType.https,
    8443: EdgeType.https,
    80:   EdgeType.http,
    8080: EdgeType.http,
    1433: EdgeType.sql,
    3306: EdgeType.sql,
    5432: EdgeType.sql,
    1521: EdgeType.sql,
}

_DENY_ACTIONS = {"drop", "dropped", "block", "blocked", "reject", "rejected", "deny", "denied"}

_SEVERITY_MAP: dict[str, Severity] = {
    "critical":  Severity.critical,
    "high":      Severity.high,
    "medium":    Severity.medium,
    "low":       Severity.low,
    "info":      Severity.info,
}

# Columns that distinguish traffic logs from IDS/IPS alert logs
_TRAFFIC_COLS = {"src_port", "dst_port", "proto", "bytes"}
_IDS_COLS     = {"signature", "category"}


def _port_to_edge(port_str: str) -> EdgeType:
    try:
        return _PORT_TO_EDGE.get(int(port_str.strip()), EdgeType.api)
    except (ValueError, AttributeError):
        return EdgeType.api


class UbiquitiUniFiParser(BaseParser):
    PRODUCT_NAME = "Ubiquiti UniFi"
    PRODUCT_SLUG = "ubiquiti_unifi"
    DATA_TYPES   = ["connections", "alerts"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "src_ip", "dst_ip", "dst_port", "proto", "action", "rule_id", "network",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        rows = list(reader)
        if not rows:
            return result

        norm_headers = {k.strip().lower() for k in rows[0].keys()}

        if _IDS_COLS & norm_headers:
            self._parse_ids(rows, result)
        else:
            self._parse_traffic(rows, result)

        return result

    # ------------------------------------------------------------------
    # Traffic log → CanonicalConnection
    # ------------------------------------------------------------------

    def _parse_traffic(self, rows: list[dict], result: ParseResult) -> None:
        seen: set[tuple[str, str, EdgeType]] = set()

        for i, row in enumerate(rows):
            norm = {k.strip().lower(): v.strip() for k, v in row.items()}
            try:
                action = (norm.get("action") or "").lower()
                if action in _DENY_ACTIONS:
                    continue

                src = norm.get("src_ip") or norm.get("srcip") or ""
                dst = norm.get("dst_ip") or norm.get("dstip") or ""
                if not src or not dst:
                    continue
                if dst.startswith("127.") or dst.startswith("169.254."):
                    continue

                edge = _port_to_edge(norm.get("dst_port") or norm.get("dstport") or "")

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

    # ------------------------------------------------------------------
    # IDS/IPS threat log → CanonicalAlert
    # ------------------------------------------------------------------

    def _parse_ids(self, rows: list[dict], result: ParseResult) -> None:
        for i, row in enumerate(rows):
            norm = {k.strip().lower(): v.strip() for k, v in row.items()}
            try:
                # Target is the destination; source is the attacker
                raw_asset_id = norm.get("dst_ip") or norm.get("src_ip") or ""
                if not raw_asset_id:
                    continue

                signature = norm.get("signature") or norm.get("msg") or ""
                category  = norm.get("category") or ""
                severity_raw = norm.get("severity", "medium").lower()
                severity = _SEVERITY_MAP.get(severity_raw, Severity.medium)

                result.alerts.append(CanonicalAlert(
                    raw_asset_id=raw_asset_id,
                    mitre_technique="T0000",   # UniFi IDS doesn't map to MITRE natively
                    category=signature or category,
                    severity=severity,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")
