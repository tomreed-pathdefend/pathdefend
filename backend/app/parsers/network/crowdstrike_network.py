"""
CrowdStrike Falcon — Network Events parser.

Ingests CSV exports from CrowdStrike Falcon Event Search / Data Replicator.
Emits CanonicalConnection objects for NetworkConnectIP4 and
NetworkReceiveAcceptIP4 events.  DnsRequest rows are skipped (no RemotePort).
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

_KEEP_EVENTS = {"NetworkConnectIP4", "NetworkReceiveAcceptIP4"}

# ConnectionDirection: "1" = outbound, "2" = inbound
_DIR_OUTBOUND = "1"
_DIR_INBOUND  = "2"


def _port_to_edge(port: int) -> EdgeType:
    return _PORT_TO_EDGE.get(port, EdgeType.api)


class CrowdStrikeNetworkParser(BaseParser):
    PRODUCT_NAME = "CrowdStrike Falcon — Network Events"
    PRODUCT_SLUG = "crowdstrike_network"
    DATA_TYPES   = ["connections"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "aid",
        "event_simpleName",
        "LocalAddressIP4",
        "RemoteAddressIP4",
        "RemotePort",
        "ConnectionDirection",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        seen: set[tuple[str, str, EdgeType]] = set()

        reader = csv.DictReader(io.StringIO(content))

        for i, row in enumerate(reader):
            try:
                event = (row.get("event_simpleName") or "").strip()
                if event not in _KEEP_EVENTS:
                    continue

                remote_ip = (row.get("RemoteAddressIP4") or "").strip()
                if not remote_ip or remote_ip == "0.0.0.0":
                    continue

                aid = (row.get("aid") or "").strip()
                if not aid:
                    result.errors.append(f"Row {i}: empty aid, skipping")
                    continue

                try:
                    remote_port = int((row.get("RemotePort") or "0").strip())
                except ValueError:
                    remote_port = 0

                direction = (row.get("ConnectionDirection") or "").strip()

                if direction == _DIR_INBOUND:
                    # inbound: traffic arrives from remote → device
                    source_raw_id = remote_ip
                    target_raw_id = aid
                else:
                    # outbound (default): device initiates connection to remote
                    source_raw_id = aid
                    target_raw_id = remote_ip

                edge = _port_to_edge(remote_port)
                # Dedup key always anchored to aid + remote_ip + edge
                key = (aid, remote_ip, edge)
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
