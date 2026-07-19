"""
Cisco Meraki — syslog/event log CSV export parser.

Each row represents a flow event. Allowed flows are collected as
CanonicalConnection objects; blocked/denied flows and rows with empty or
loopback destination IPs are silently discarded.  Results are deduplicated
on (src_ip, dst_ip, edge_type).
"""

from __future__ import annotations

import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalConnection, EdgeType


# ---------------------------------------------------------------------------
# Port → EdgeType
# ---------------------------------------------------------------------------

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


def _port_to_edge(port: int) -> EdgeType:
    return _PORT_TO_EDGE.get(port, EdgeType.api)


class CiscoMerakiParser(BaseParser):
    PRODUCT_NAME = "Cisco Meraki"
    PRODUCT_SLUG = "cisco_meraki"
    DATA_TYPES   = ["connections"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "src_ip", "dst_ip", "dst_port", "protocol",
        "src_mac", "disposition", "ssid",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        seen: set[tuple[str, str, EdgeType]] = set()

        reader = csv.DictReader(io.StringIO(content))

        for i, row in enumerate(reader):
            try:
                # Filter blocked / denied flows
                disposition = (row.get("disposition") or "").strip().lower()
                if disposition in ("block", "deny"):
                    continue

                dst_ip = (row.get("dst_ip") or "").strip()

                # Skip rows with empty dst_ip
                if not dst_ip:
                    continue

                # Skip loopback destinations
                if dst_ip.startswith("127."):
                    continue

                # Prefer src_ip; fall back to src_mac if src_ip is empty
                src_ip = (row.get("src_ip") or "").strip()
                if not src_ip:
                    src_ip = (row.get("src_mac") or "").strip()
                if not src_ip:
                    result.errors.append(f"Row {i}: no src_ip or src_mac, skipping")
                    continue

                try:
                    dst_port = int((row.get("dst_port") or "0").strip())
                except ValueError:
                    dst_port = 0

                edge = _port_to_edge(dst_port)
                key = (src_ip, dst_ip, edge)
                if key in seen:
                    continue
                seen.add(key)

                session_time = (row.get("timestamp") or "").strip() or None

                result.connections.append(CanonicalConnection(
                    source_raw_id=src_ip,
                    target_raw_id=dst_ip,
                    edge_type=edge,
                    port=dst_port,
                    is_bidirectional=False,
                    session_time=session_time,
                ))

            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")

        return result
