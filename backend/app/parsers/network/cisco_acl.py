"""
Cisco IOS / ASA — Extended Access Control List parser.

Handles two input formats:

1. Text  — output of `show access-lists` or `show ip access-lists` (IOS/ASA)
   Example lines:
     Extended IP access list OUTSIDE_IN
       10 permit tcp 10.1.0.0 0.0.0.255 10.2.0.0 0.0.0.255 eq 22
       20 permit udp 10.1.0.0 0.0.0.255 host 10.2.0.50 eq 53
       30 deny   ip any any

2. CSV   — exported from Cisco ASDM (Cisco ASA) or other management platforms
   Columns: Name/ACL Name, Action, Protocol, Source, Source Wildcard (or Mask),
            Destination, Destination Wildcard (or Mask), Port / Eq

Note on wildcard masks (Cisco ACL notation):
  Wildcard 0.0.0.255 = subnet mask 255.255.255.0 = /24
  Wildcard 0.0.255.255 = /16, 0.255.255.255 = /8, 0.0.0.0 = /32 (host)
  The parser converts wildcards to CIDR before emitting connections.

Auto-detection:
  Text: file contains "permit" or "access-list" keywords
  CSV:  headers include "source wildcard" or "destination wildcard" or
        ("acl name" / "access list" with "action")
"""

from __future__ import annotations
import csv
import io
import re

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalConnection, EdgeType


# ---------------------------------------------------------------------------
# Port → (EdgeType, canonical port)
# ---------------------------------------------------------------------------
_PORT_TO_EDGE: dict[int, tuple[EdgeType, int]] = {
    22:   (EdgeType.ssh,      22),
    3389: (EdgeType.rdp,      3389),
    445:  (EdgeType.smb,      445),
    139:  (EdgeType.smb,      139),
    389:  (EdgeType.ldap,     389),
    636:  (EdgeType.ldap,     636),
    88:   (EdgeType.kerberos, 88),
    1433: (EdgeType.sql,      1433),
    3306: (EdgeType.sql,      3306),
    5432: (EdgeType.sql,      5432),
    1521: (EdgeType.sql,      1521),
    443:  (EdgeType.https,    443),
    8443: (EdgeType.https,    8443),
    80:   (EdgeType.http,     80),
    8080: (EdgeType.http,     8080),
}

# Named ports used in Cisco ACL syntax (eq <name>)
_NAMED_PORT: dict[str, int] = {
    "ssh": 22, "ftp": 21, "telnet": 23, "smtp": 25,
    "domain": 53, "http": 80, "https": 443, "pop3": 110,
    "imap": 143, "ldap": 389, "ldaps": 636,
    "kerberos": 88, "ms-sql-s": 1433, "mysql": 3306,
    "rdp": 3389, "ms-sql-m": 1434,
}

# Regex for a text-format IOS/ASA permit line
# Groups: action, protocol, src_ip, src_wild, dst_ip, dst_wild, eq_port
_PERMIT_RE = re.compile(
    r"^\s*(?:\d+\s+)?"                            # optional seq num
    r"(permit|deny)\s+"                            # action
    r"(tcp|udp|ip|icmp)\s+"                       # protocol
    r"(any|host\s+\S+|\d+\.\d+\.\d+\.\d+)\s*"   # source
    r"(0\.\d+\.\d+\.\d+)?\s*"                    # src wildcard (optional if 'any'/'host')
    r"(any|host\s+\S+|\d+\.\d+\.\d+\.\d+)\s*"   # destination
    r"(0\.\d+\.\d+\.\d+)?\s*"                    # dst wildcard
    r"(?:eq\s+(\S+))?",                           # optional eq <port>
    re.IGNORECASE,
)


def _wildcard_to_cidr(ip: str, wildcard: str) -> str:
    """Convert Cisco wildcard mask to CIDR notation."""
    wild_parts = [int(x) for x in wildcard.split(".")]
    # Count trailing 1s in each octet to determine prefix length
    # Wildcard 0.0.0.255 → 24 bits of network, /24
    prefix_bits = 0
    for octet in wild_parts:
        if octet == 0:
            prefix_bits += 8
        else:
            # Count leading zeros
            for bit in range(7, -1, -1):
                if not (octet >> bit & 1):
                    prefix_bits += 1
                else:
                    break
            break
    return f"{ip}/{prefix_bits}"


def _parse_addr(ip_token: str, wild_token: str | None) -> str | None:
    """Return CIDR string or None if addr is 'any' or invalid."""
    ip = ip_token.strip().lower()
    if ip == "any":
        return None
    if ip.startswith("host "):
        return ip[5:].strip()  # exact /32 — return as plain IP
    if wild_token:
        try:
            return _wildcard_to_cidr(ip_token.strip(), wild_token.strip())
        except Exception:
            return ip_token.strip()
    return ip_token.strip()


def _port_from_token(token: str) -> tuple[EdgeType, int]:
    try:
        port = int(token)
    except ValueError:
        port = _NAMED_PORT.get(token.lower(), 0)
    if port in _PORT_TO_EDGE:
        return _PORT_TO_EDGE[port]
    return EdgeType.api, port


def _get(row: dict, *keys: str) -> str:
    for k in keys:
        for rk, rv in row.items():
            if rk.strip().lower() == k.lower():
                return (rv or "").strip()
    return ""


class CiscoAclParser(BaseParser):
    PRODUCT_NAME = "Cisco IOS/ASA Access Control List"
    PRODUCT_SLUG = "cisco_acl"
    DATA_TYPES   = ["connections"]
    FORMATS      = ["txt", "csv"]
    DETECT_HEADERS = [
        "access-list", "permit", "extended", "eq",
    ]

    @classmethod
    def detect(cls, content: str, fmt: str) -> float:
        first = content[:4096].lower()
        # Text format detection
        if fmt in ("txt", "text", ""):
            score = 0.0
            if "access-list" in first or "access list" in first:
                score += 0.4
            if "permit" in first:
                score += 0.3
            if "deny" in first:
                score += 0.2
            if re.search(r"\d+\.\d+\.\d+\.\d+\s+0\.\d+\.\d+\.\d+", first):
                score += 0.3  # wildcard mask pattern
            return min(score, 1.0)
        # CSV format detection
        if fmt == "csv":
            has_wildcard = "wildcard" in first
            has_acl = "acl name" in first or "access list" in first or "access-list" in first
            has_action = "action" in first or "permit" in first
            if has_wildcard and has_acl:
                return 0.8
            if has_acl and has_action:
                return 0.5
        return 0.0

    def parse(self, content: str, fmt: str) -> ParseResult:
        if fmt == "csv":
            return self._parse_csv(content)
        return self._parse_text(content)

    # -------------------------------------------------------------------------
    # Text format (IOS/ASA `show access-lists` output)
    # -------------------------------------------------------------------------

    def _parse_text(self, content: str) -> ParseResult:
        result = ParseResult()
        seen: set[tuple[str, str, EdgeType]] = set()

        for line in content.splitlines():
            m = _PERMIT_RE.match(line)
            if not m:
                continue
            action, _proto, src_ip, src_wild, dst_ip, dst_wild, port_token = m.groups()
            if action.lower() != "permit":
                continue

            src = _parse_addr(src_ip, src_wild)
            dst = _parse_addr(dst_ip, dst_wild)
            if not src or not dst:
                continue

            edge, port = _port_from_token(port_token or "")

            key = (src, dst, edge)
            if key in seen:
                continue
            seen.add(key)

            result.connections.append(CanonicalConnection(
                source_raw_id=src,
                target_raw_id=dst,
                edge_type=edge,
                port=port,
                is_bidirectional=False,
            ))

        return result

    # -------------------------------------------------------------------------
    # CSV format (ASDM export)
    # -------------------------------------------------------------------------

    def _parse_csv(self, content: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        rows = list(reader)
        if not rows:
            return result

        seen: set[tuple[str, str, EdgeType]] = set()

        for i, row in enumerate(rows):
            try:
                action = _get(row, "action", "permit/deny").lower()
                if action != "permit":
                    continue

                src_ip   = _get(row, "source", "source ip", "source address")
                src_wild = _get(row, "source wildcard", "source mask", "src wildcard")
                dst_ip   = _get(row, "destination", "destination ip", "destination address")
                dst_wild = _get(row, "destination wildcard", "destination mask", "dst wildcard")
                port_tok = _get(row, "port", "eq", "destination port", "service")

                src = _parse_addr(src_ip, src_wild or None)
                dst = _parse_addr(dst_ip, dst_wild or None)
                if not src or not dst:
                    continue

                edge, port = _port_from_token(port_tok) if port_tok else (EdgeType.https, 0)

                key = (src, dst, edge)
                if key in seen:
                    continue
                seen.add(key)

                result.connections.append(CanonicalConnection(
                    source_raw_id=src,
                    target_raw_id=dst,
                    edge_type=edge,
                    port=port,
                    is_bidirectional=False,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")

        return result
