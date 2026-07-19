"""
Palo Alto Networks NGFW / Panorama — Security Policy (rule base) export parser.

Handles the CSV exported from Panorama or local NGFW:
  Panorama: Policies → Security → ⋮ → Export Rule Base
  NGFW:     Policies → Security → Export

Each row is one security rule. The parser extracts PERMIT rules and emits
CanonicalConnection entries using CIDR notation in source_raw_id / target_raw_id
so that scans.py can create CAN_REACH edges between matching Asset nodes via
subnet prefix matching rather than exact IP merge.

Key columns (case-insensitive):
  Name / Rule Name       — rule display name (informational)
  Source Address         — single IP, CIDR, or address-object name
  Destination Address    — single IP, CIDR, or address-object name
  Application            — app-id name (ssh, rdp, web-browsing, …) or "any"
  Service                — "application-default", "tcp/22", "any", …
  Action                 — "allow" / "deny"
  Disabled               — "no" = enabled, "yes" = disabled (skipped)

Auto-detection: looks for "Source Address" and "Destination Address" and "Action"
alongside the absence of FortiGate/Meraki-specific columns (srcip, dstip, ssid).
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalConnection, EdgeType


# ---------------------------------------------------------------------------
# Application-ID → EdgeType
# ---------------------------------------------------------------------------
_APP_TO_EDGE: list[tuple[str, EdgeType]] = [
    ("ssh",               EdgeType.ssh),
    ("sftp",              EdgeType.ssh),
    ("scp",               EdgeType.ssh),
    ("rdp",               EdgeType.rdp),
    ("remote-desktop",    EdgeType.rdp),
    ("smb",               EdgeType.smb),
    ("netbios",           EdgeType.smb),
    ("cifs",              EdgeType.smb),
    ("msrpc",             EdgeType.smb),
    ("ldap",              EdgeType.ldap),
    ("kerberos",          EdgeType.kerberos),
    ("ms-ds-replication", EdgeType.ldap),
    ("mssql",             EdgeType.sql),
    ("mysql",             EdgeType.sql),
    ("oracle",            EdgeType.sql),
    ("postgresql",        EdgeType.sql),
    ("ssl",               EdgeType.https),
    ("https",             EdgeType.https),
    ("web-browsing",      EdgeType.http),
    ("http",              EdgeType.http),
]

# Explicit service override: "tcp/22" → (EdgeType.ssh, 22)
_SERVICE_PORT_MAP: dict[int, tuple[EdgeType, int]] = {
    22:   (EdgeType.ssh,   22),
    3389: (EdgeType.rdp,   3389),
    445:  (EdgeType.smb,   445),
    139:  (EdgeType.smb,   139),
    389:  (EdgeType.ldap,  389),
    636:  (EdgeType.ldap,  636),
    88:   (EdgeType.kerberos, 88),
    1433: (EdgeType.sql,   1433),
    3306: (EdgeType.sql,   3306),
    5432: (EdgeType.sql,   5432),
    443:  (EdgeType.https, 443),
    8443: (EdgeType.https, 8443),
    80:   (EdgeType.http,  80),
    8080: (EdgeType.http,  8080),
}

_ALLOW_ACTIONS = {"allow", "permit", "accept"}
_DENY_ACTIONS  = {"deny", "drop", "discard", "reject"}


def _get(row: dict, *keys: str) -> str:
    for k in keys:
        for rk, rv in row.items():
            if rk.strip().lower() == k.lower():
                return (rv or "").strip()
    return ""


def _resolve_service(service: str, application: str) -> tuple[EdgeType, int]:
    """Return (EdgeType, port) from Palo Alto service + application fields."""
    svc = service.strip().lower()
    # Explicit tcp/port or udp/port override
    if svc.startswith(("tcp/", "udp/")):
        try:
            port = int(svc.split("/", 1)[1])
            if port in _SERVICE_PORT_MAP:
                return _SERVICE_PORT_MAP[port]
            return EdgeType.api, port
        except ValueError:
            pass
    # application-default → resolve from App-ID
    app = application.strip().lower()
    for fragment, edge in _APP_TO_EDGE:
        if fragment in app:
            return edge, 0
    return EdgeType.https, 0


def _is_routable(addr: str) -> bool:
    """Reject non-routable addresses we can't match against Asset nodes."""
    a = addr.strip().lower()
    return bool(a) and a not in ("any", "0.0.0.0/0", "", "none")


class PaloAltoPolicyParser(BaseParser):
    PRODUCT_NAME = "Palo Alto Networks Security Policy"
    PRODUCT_SLUG = "palo_alto_policy"
    DATA_TYPES   = ["connections"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "source address", "destination address", "application", "service", "action",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        rows = list(reader)
        if not rows:
            return result

        seen: set[tuple[str, str, EdgeType]] = set()

        for i, row in enumerate(rows):
            try:
                # Skip disabled rules
                disabled = _get(row, "disabled", "enabled").lower()
                if disabled == "yes":
                    continue

                action = _get(row, "action").lower()
                if action in _DENY_ACTIONS:
                    continue
                if action and action not in _ALLOW_ACTIONS:
                    continue  # Unknown action — skip

                src = _get(row, "source address", "source", "src address", "src")
                dst = _get(row, "destination address", "destination", "dst address", "dst")

                if not _is_routable(src) or not _is_routable(dst):
                    continue

                application = _get(row, "application", "app-id", "app")
                service     = _get(row, "service")
                edge, port  = _resolve_service(service, application)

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
