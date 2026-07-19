"""
Azure NSG Flow Logs parser.

Consumes the JSON format written by Network Watcher to a Storage Account:

  {
    "records": [{
      "properties": {
        "flows": [{
          "flows": [{
            "flowTuples": [
              "timestamp,srcIP,dstIP,srcPort,dstPort,protocol,direction,decision,..."
            ]
          }]
        }]
      }
    }]
  }

flowTuple field order (comma-separated):
  0  timestamp
  1  srcIP
  2  dstIP
  3  srcPort
  4  dstPort
  5  protocol   (T=TCP, U=UDP)
  6  direction  (I=Inbound, O=Outbound)
  7  decision   (A=Allow, D=Deny)
  8+ optional traffic-state / byte counters

Only Allow (A) tuples are emitted.  Each unique (srcIP, dstIP, edge_type)
triple is emitted once as a CanonicalConnection.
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


class AzureNsgFlowParser(BaseParser):
    PRODUCT_NAME = "Azure NSG Flow Logs"
    PRODUCT_SLUG = "azure_nsg_flow"
    DATA_TYPES   = ["connections"]
    FORMATS      = ["json"]
    DETECT_HEADERS = ["records", "properties", "flows", "flowTuples"]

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
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            result.errors.append(f"JSON parse error: {exc}")
            return result

        records = data.get("records", [])
        if not isinstance(records, list):
            result.errors.append("'records' is not a list")
            return result

        for rec_idx, record in enumerate(records):
            try:
                properties = record.get("properties", {})
                outer_flows = properties.get("flows", [])

                for flow_group in outer_flows:
                    inner_flows = flow_group.get("flows", [])
                    for flow in inner_flows:
                        tuples = flow.get("flowTuples", [])
                        for raw_tuple in tuples:
                            self._process_tuple(
                                raw_tuple, rec_idx, result, seen
                            )
            except Exception as exc:
                result.errors.append(f"Record {rec_idx}: {exc}")

        return result

    # -------------------------------------------------------------------------
    # Internal helpers
    # -------------------------------------------------------------------------

    @staticmethod
    def _process_tuple(
        raw: str,
        rec_idx: int,
        result: ParseResult,
        seen: set[tuple[str, str, EdgeType]],
    ) -> None:
        parts = raw.split(",")
        if len(parts) < 8:
            result.errors.append(
                f"Record {rec_idx}: malformed flowTuple (< 8 fields): {raw!r}"
            )
            return

        # field indices: 0=ts, 1=src, 2=dst, 3=srcPort, 4=dstPort,
        #                5=proto, 6=direction, 7=decision
        decision = parts[7].strip().upper()
        if decision == "D":
            return

        src_ip  = parts[1].strip()
        dst_ip  = parts[2].strip()
        dst_port_str = parts[4].strip()

        if not src_ip or not dst_ip:
            result.errors.append(
                f"Record {rec_idx}: missing src/dst IP in tuple: {raw!r}"
            )
            return

        try:
            dst_port = int(dst_port_str)
        except ValueError:
            dst_port = 0

        edge = _port_to_edge(dst_port)
        key  = (src_ip, dst_ip, edge)
        if key in seen:
            return
        seen.add(key)

        result.connections.append(CanonicalConnection(
            source_raw_id=src_ip,
            target_raw_id=dst_ip,
            edge_type=edge,
            is_bidirectional=False,
        ))
