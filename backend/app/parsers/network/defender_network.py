"""
Microsoft Defender for Endpoint — DeviceNetworkEvents parser.

Ingests CSV exports from Defender Advanced Hunting (DeviceNetworkEvents table).
Emits CanonicalConnection objects for successful/accepted network connections.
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

_KEEP_ACTIONS = {"ConnectionSuccess", "InboundConnectionAccepted"}


def _port_to_edge(port: int) -> EdgeType:
    return _PORT_TO_EDGE.get(port, EdgeType.api)


class DefenderNetworkParser(BaseParser):
    PRODUCT_NAME = "Microsoft Defender for Endpoint — Network Events"
    PRODUCT_SLUG = "defender_network"
    DATA_TYPES   = ["connections"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "DeviceId",
        "DeviceName",
        "RemoteIP",
        "RemotePort",
        "ActionType",
        "InitiatingProcessFileName",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        seen: set[tuple[str, str, EdgeType]] = set()

        reader = csv.DictReader(io.StringIO(content))

        for i, row in enumerate(reader):
            try:
                action = (row.get("ActionType") or "").strip()
                if action not in _KEEP_ACTIONS:
                    continue

                remote_ip = (row.get("RemoteIP") or "").strip()
                if not remote_ip:
                    continue
                if remote_ip.startswith("127.") or remote_ip == "::1":
                    continue

                device_id   = (row.get("DeviceId")   or "").strip()
                device_name = (row.get("DeviceName")  or "").strip()
                source_raw_id = device_id if device_id else device_name
                if not source_raw_id:
                    result.errors.append(f"Row {i}: no DeviceId or DeviceName, skipping")
                    continue

                try:
                    remote_port = int((row.get("RemotePort") or "0").strip())
                except ValueError:
                    remote_port = 0

                edge = _port_to_edge(remote_port)
                key = (source_raw_id, remote_ip, edge)
                if key in seen:
                    continue
                seen.add(key)

                result.connections.append(CanonicalConnection(
                    source_raw_id=source_raw_id,
                    target_raw_id=remote_ip,
                    edge_type=edge,
                    is_bidirectional=False,
                ))

            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")

        return result
