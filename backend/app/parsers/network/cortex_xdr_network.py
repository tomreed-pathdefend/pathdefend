"""
Palo Alto Cortex XDR — Network Events parser.

Ingests CSV exports from Cortex XDR → Investigation → Network Events.
Keeps rows with action in {NETWORK_CONNECTION_ESTABLISHED, NETWORK_ACCEPT,
CONN_OPEN, ""}.  Emits one CanonicalConnection per unique
(agent_id, remote_ip, edge_type) triple.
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

_KEEP_ACTIONS = {"NETWORK_CONNECTION_ESTABLISHED", "NETWORK_ACCEPT", "CONN_OPEN", ""}


def _port_to_edge(port: int) -> EdgeType:
    return _PORT_TO_EDGE.get(port, EdgeType.api)


class CortexXDRNetworkParser(BaseParser):
    PRODUCT_NAME = "Palo Alto Cortex XDR — Network Events"
    PRODUCT_SLUG = "cortex_xdr_network"
    DATA_TYPES   = ["connections"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "agent_id",
        "endpoint_name",
        "local_ip",
        "remote_ip",
        "remote_port",
        "action",
        "process_name",
        "event_timestamp",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        seen: set[tuple[str, str, EdgeType]] = set()

        reader = csv.DictReader(io.StringIO(content))

        for i, row in enumerate(reader):
            try:
                action = (row.get("action") or "").strip()
                if action not in _KEEP_ACTIONS:
                    continue

                remote_ip = (row.get("remote_ip") or "").strip()
                if not remote_ip:
                    continue
                if remote_ip.startswith("127."):
                    continue

                agent_id      = (row.get("agent_id")       or "").strip()
                endpoint_name = (row.get("endpoint_name")  or "").strip()
                source_raw_id = agent_id if agent_id else endpoint_name
                if not source_raw_id:
                    result.errors.append(f"Row {i}: no agent_id or endpoint_name, skipping")
                    continue

                try:
                    remote_port = int((row.get("remote_port") or "0").strip())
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
