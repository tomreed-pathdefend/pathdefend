"""
AWS VPC Flow Logs parser.

Ingests space-separated CSV exports of VPC Flow Logs (v2 default format):
  version account-id interface-id srcaddr dstaddr srcport dstport protocol
  packets bytes start end action log-status

Only ACCEPT rows with log-status OK and non-link-local addresses are
processed.  Each unique (srcaddr, dstaddr, edge_type) triple is emitted
once as a CanonicalConnection.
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


class VpcFlowParser(BaseParser):
    PRODUCT_NAME = "AWS VPC Flow Logs"
    PRODUCT_SLUG = "vpc_flow"
    DATA_TYPES   = ["connections"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "srcaddr", "dstaddr", "srcport", "dstport", "protocol", "action", "log-status",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        seen: set[tuple[str, str, EdgeType]] = set()

        reader = csv.DictReader(io.StringIO(content), delimiter=" ")

        for i, row in enumerate(reader):
            try:
                # Filter on action and log-status
                action     = (row.get("action") or "").strip().upper()
                log_status = (row.get("log-status") or "").strip()

                if action != "ACCEPT":
                    continue
                if log_status != "OK":
                    continue

                srcaddr = (row.get("srcaddr") or "").strip()
                dstaddr = (row.get("dstaddr") or "").strip()

                if not srcaddr or not dstaddr:
                    result.errors.append(f"Row {i}: missing srcaddr/dstaddr, skipping")
                    continue

                # Skip link-local addresses
                if "169.254." in srcaddr or "169.254." in dstaddr:
                    continue

                try:
                    dstport = int((row.get("dstport") or "0").strip())
                except ValueError:
                    dstport = 0

                edge = _port_to_edge(dstport)
                key = (srcaddr, dstaddr, edge)
                if key in seen:
                    continue
                seen.add(key)

                result.connections.append(CanonicalConnection(
                    source_raw_id=srcaddr,
                    target_raw_id=dstaddr,
                    edge_type=edge,
                    is_bidirectional=False,
                ))

            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")

        return result
