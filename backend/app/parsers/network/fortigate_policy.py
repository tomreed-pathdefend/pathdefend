"""
Fortinet FortiGate — Firewall Policy (rule base) export parser.

Handles the CSV exported from FortiGate GUI:
  Policy & Objects → Firewall Policy → right-click column header → Export

This is distinct from fortigate.py (which parses traffic *logs*). This parser
reads the firewall *policy configuration* — the rules that define what is
permitted, regardless of whether traffic has been observed.

Key columns (case-insensitive):
  policyid   — rule number
  name       — policy display name
  srcaddr    — source address/group (IP, CIDR, or object name)
  dstaddr    — destination address/group
  service    — service object name (SSH, RDP, HTTPS, ALL, …)
  action     — accept / deny
  status     — enable / disable (disabled rules skipped)

Auto-detection: looks for "policyid" and "srcaddr" and "dstaddr" and "service",
which are FortiGate-specific columns not found in traffic log exports.
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalConnection, EdgeType


# ---------------------------------------------------------------------------
# Service object name → (EdgeType, port)
# FortiGate uses service *objects* (e.g. "SSH", "RDP", "HTTPS") in policy.
# ---------------------------------------------------------------------------
_SERVICE_TO_EDGE: list[tuple[str, EdgeType, int]] = [
    ("ssh",         EdgeType.ssh,      22),
    ("sftp",        EdgeType.ssh,      22),
    ("rdp",         EdgeType.rdp,      3389),
    ("terminal",    EdgeType.rdp,      3389),
    ("smb",         EdgeType.smb,      445),
    ("netbios",     EdgeType.smb,      445),
    ("cifs",        EdgeType.smb,      445),
    ("msrpc",       EdgeType.smb,      135),
    ("ldap",        EdgeType.ldap,     389),
    ("kerberos",    EdgeType.kerberos, 88),
    ("mssql",       EdgeType.sql,      1433),
    ("mysql",       EdgeType.sql,      3306),
    ("oracle",      EdgeType.sql,      1521),
    ("postgresql",  EdgeType.sql,      5432),
    ("https",       EdgeType.https,    443),
    ("ssl",         EdgeType.https,    443),
    ("http",        EdgeType.http,     80),
    ("web",         EdgeType.http,     80),
]

_ALLOW_ACTIONS = {"accept", "allow", "permit"}
_DENY_ACTIONS  = {"deny", "drop", "block", "reject"}


def _get(row: dict, *keys: str) -> str:
    for k in keys:
        for rk, rv in row.items():
            if rk.strip().lower() == k.lower():
                return (rv or "").strip()
    return ""


def _resolve_service(service: str) -> tuple[EdgeType, int]:
    svc = service.strip().lower()
    if svc in ("all", "any", ""):
        return EdgeType.https, 0
    for fragment, edge, port in _SERVICE_TO_EDGE:
        if fragment in svc:
            return edge, port
    return EdgeType.https, 0


def _is_routable(addr: str) -> bool:
    a = addr.strip().lower()
    return bool(a) and a not in ("all", "any", "0.0.0.0/0", "", "none")


class FortiGatePolicyParser(BaseParser):
    PRODUCT_NAME = "Fortinet FortiGate Firewall Policy"
    PRODUCT_SLUG = "fortigate_policy"
    DATA_TYPES   = ["connections"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "policyid", "srcaddr", "dstaddr", "service", "action", "status",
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
                # Skip disabled policies
                status = _get(row, "status").lower()
                if status in ("disable", "disabled"):
                    continue

                action = _get(row, "action").lower()
                if action in _DENY_ACTIONS:
                    continue
                if action and action not in _ALLOW_ACTIONS:
                    continue

                src = _get(row, "srcaddr", "src_addr", "source")
                dst = _get(row, "dstaddr", "dst_addr", "destination")

                if not _is_routable(src) or not _is_routable(dst):
                    continue

                service       = _get(row, "service")
                edge, port    = _resolve_service(service)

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
