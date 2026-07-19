"""
GCP VPC Flow Logs parser.

Consumes a JSON array of Stackdriver / Cloud Logging log entries where each
entry carries a ``jsonPayload.connection`` object:

  [{
    "jsonPayload": {
      "connection": {
        "src_ip":   "10.0.0.1",
        "dest_ip":  "10.0.0.2",
        "src_port": 54321,
        "dest_port": 443,
        "protocol": 6
      },
      "reporter":    "SRC",
      "disposition": "ALLOWED"
    }
  }]

Only ALLOWED entries are emitted (case-insensitive).  Each unique
(src_ip, dest_ip, edge_type) triple is emitted once as a CanonicalConnection.
"""

from __future__ import annotations

import json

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


class GcpVpcFlowParser(BaseParser):
    PRODUCT_NAME = "GCP VPC Flow Logs"
    PRODUCT_SLUG = "gcp_vpc_flow"
    DATA_TYPES   = ["connections"]
    FORMATS      = ["json"]
    DETECT_HEADERS = [
        "jsonPayload", "connection", "src_ip", "dest_ip", "dest_port", "disposition",
    ]

    @classmethod
    def detect(cls, content: str, fmt: str) -> float:
        if fmt != "json":
            return 0.0
        first_chunk = content[:4096].lower()
        matched = sum(1 for h in cls.DETECT_HEADERS if h.lower() in first_chunk)
        return matched / len(cls.DETECT_HEADERS)

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        seen: set[tuple[str, str, EdgeType]] = set()

        try:
            entries = json.loads(content)
        except json.JSONDecodeError as exc:
            result.errors.append(f"JSON parse error: {exc}")
            return result

        if not isinstance(entries, list):
            result.errors.append("Expected a JSON array at the top level")
            return result

        for i, entry in enumerate(entries):
            try:
                payload    = entry.get("jsonPayload", {})
                disposition = (payload.get("disposition") or "").strip().upper()
                if disposition != "ALLOWED":
                    continue

                conn = payload.get("connection", {})
                src_ip  = (conn.get("src_ip")  or "").strip()
                dest_ip = (conn.get("dest_ip") or "").strip()

                if not src_ip or not dest_ip:
                    result.errors.append(f"Entry {i}: missing src_ip/dest_ip, skipping")
                    continue

                try:
                    dest_port = int(conn.get("dest_port", 0))
                except (ValueError, TypeError):
                    dest_port = 0

                edge = _port_to_edge(dest_port)
                key  = (src_ip, dest_ip, edge)
                if key in seen:
                    continue
                seen.add(key)

                result.connections.append(CanonicalConnection(
                    source_raw_id=src_ip,
                    target_raw_id=dest_ip,
                    edge_type=edge,
                    is_bidirectional=False,
                ))

            except Exception as exc:
                result.errors.append(f"Entry {i}: {exc}")

        return result
