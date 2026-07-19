"""
VMware Carbon Black — Network Connections parser.

Ingests CSV exports from Carbon Black Cloud / Response network events.
Direction determines source/target: outbound → device is source;
inbound → remote IP is source.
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


class CarbonBlackNetworkParser(BaseParser):
    PRODUCT_NAME = "VMware Carbon Black — Network Connections"
    PRODUCT_SLUG = "carbon_black_network"
    DATA_TYPES   = ["connections"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "device_id",
        "device_name",
        "remote_ip",
        "remote_port",
        "local_ip",
        "proto",
        "direction",
        "process_name",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        seen: set[tuple[str, str, EdgeType]] = set()

        reader = csv.DictReader(io.StringIO(content))

        for i, row in enumerate(reader):
            try:
                remote_ip = (row.get("remote_ip") or "").strip()
                if not remote_ip or remote_ip == "0.0.0.0":
                    continue

                device_id = (row.get("device_id") or "").strip()
                if not device_id:
                    result.errors.append(f"Row {i}: empty device_id, skipping")
                    continue

                try:
                    remote_port = int((row.get("remote_port") or "0").strip())
                except ValueError:
                    remote_port = 0

                direction = (row.get("direction") or "").strip().lower()

                if direction == "inbound":
                    source_raw_id = remote_ip
                    target_raw_id = device_id
                else:
                    # outbound or empty → device initiates
                    source_raw_id = device_id
                    target_raw_id = remote_ip

                edge = _port_to_edge(remote_port)
                # Dedup key anchored to device_id + remote_ip + edge
                key = (source_raw_id, remote_ip, edge)
                if key in seen:
                    continue
                seen.add(key)

                result.connections.append(CanonicalConnection(
                    source_raw_id=source_raw_id,
                    target_raw_id=target_raw_id,
                    edge_type=edge,
                    is_bidirectional=False,
                ))

            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")

        return result
