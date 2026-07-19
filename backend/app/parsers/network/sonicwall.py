"""
SonicWall — firewall traffic log CSV parser.

Export path in SonicOS:
  Log → Log Monitor → select Traffic category → Export to CSV

SonicWall syslog can also be forwarded to a SIEM and re-exported.
This parser handles the standard CSV export format from SonicOS 7.x / 6.5.x.

Typical headers:
  Time, Firewall Name, Priority, Category, Action, fw_action,
  src_ip, src_port, dst_ip, dst_port, ip_protocol, src_zone, dst_zone,
  bytes_sent, bytes_received, Application, rule_name
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalConnection, EdgeType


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

_DENY_ACTIONS = {"dropped", "drop", "blocked", "block", "rejected", "reject", "deny", "denied"}


def _port_to_edge(port_str: str) -> EdgeType:
    try:
        return _PORT_TO_EDGE.get(int(port_str.strip()), EdgeType.api)
    except (ValueError, AttributeError):
        return EdgeType.api


class SonicWallParser(BaseParser):
    PRODUCT_NAME = "SonicWall"
    PRODUCT_SLUG = "sonicwall"
    DATA_TYPES   = ["connections"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "fw_action", "src_ip", "dst_ip", "src_zone", "dst_zone",
        "ip_protocol", "firewall name",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        # Normalise headers once
        seen: set[tuple[str, str, EdgeType]] = set()

        for i, row in enumerate(reader):
            norm = {k.strip().lower(): v.strip() for k, v in row.items()}
            try:
                # Filter denied/dropped flows
                action = (norm.get("fw_action") or norm.get("action") or "").lower()
                if action in _DENY_ACTIONS:
                    continue

                src = norm.get("src_ip") or norm.get("srcip") or ""
                dst = norm.get("dst_ip") or norm.get("dstip") or ""
                if not src or not dst:
                    continue
                if dst.startswith("127."):
                    continue

                port_str = norm.get("dst_port") or norm.get("dstport") or ""
                edge = _port_to_edge(port_str)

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

        return result
