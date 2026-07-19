"""
SentinelOne — Network Activity parser.

Ingests CSV exports from SentinelOne Deep Visibility or Network Activity export.
Emits CanonicalConnection objects for each unique
(Endpoint ID, Destination IP, edge_type) triple.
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


class SentinelOneNetworkParser(BaseParser):
    PRODUCT_NAME = "SentinelOne — Network Activity"
    PRODUCT_SLUG = "sentinelone_network"
    DATA_TYPES   = ["connections"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "Endpoint Name",
        "Endpoint ID",
        "Source IP",
        "Destination IP",
        "Destination Port",
        "Direction",
        "Process Name",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        seen: set[tuple[str, str, EdgeType]] = set()

        reader = csv.DictReader(io.StringIO(content))

        for i, row in enumerate(reader):
            try:
                dest_ip = (row.get("Destination IP") or "").strip()
                if not dest_ip:
                    continue
                if dest_ip.startswith("127."):
                    continue

                endpoint_id   = (row.get("Endpoint ID")   or "").strip()
                endpoint_name = (row.get("Endpoint Name") or "").strip()
                source_raw_id = endpoint_id if endpoint_id else endpoint_name
                if not source_raw_id:
                    result.errors.append(f"Row {i}: no Endpoint ID or Endpoint Name, skipping")
                    continue

                try:
                    dest_port = int((row.get("Destination Port") or "0").strip())
                except ValueError:
                    dest_port = 0

                edge = _port_to_edge(dest_port)
                key = (source_raw_id, dest_ip, edge)
                if key in seen:
                    continue
                seen.add(key)

                result.connections.append(CanonicalConnection(
                    source_raw_id=source_raw_id,
                    target_raw_id=dest_ip,
                    edge_type=edge,
                    is_bidirectional=False,
                ))

            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")

        return result
