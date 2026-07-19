"""
Windows Security Event Log — Logon Events (4624 / 4648) parser.

Ingests a CSV export of Windows Security events (from a SIEM or direct
Windows Event Log export).  Only successful network and RDP logon events
are processed:

  Event ID 4624 / 4648 — successful logon
    LogonType 3  (Network)           → EdgeType.kerberos
    LogonType 10 (RemoteInteractive) → EdgeType.rdp

Each unique (source_raw_id, target_raw_id, edge_type) triple is emitted
once as a CanonicalConnection.  Self-logons (source == target) and rows
with no identifiable source are skipped.
"""

from __future__ import annotations

import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, CanonicalConnection, EdgeType


# ---------------------------------------------------------------------------
# LogonType → EdgeType
# ---------------------------------------------------------------------------

_LOGON_TYPE_TO_EDGE: dict[str, EdgeType] = {
    "3":  EdgeType.kerberos,   # Network logon — most commonly Kerberos
    "10": EdgeType.rdp,        # RemoteInteractive — RDP session
}

# EventIds we care about
_KEEP_EVENT_IDS = {"4624", "4648"}

# IP address values that mean "no IP available"
_EMPTY_IP_VALUES = {"", "-", "::1", "127.0.0.1"}


def _clean(value: str | None) -> str:
    """Strip whitespace and leading backslashes."""
    if value is None:
        return ""
    return value.strip().lstrip("\\").strip()


class WindowsEventLogonParser(BaseParser):
    PRODUCT_NAME = "Windows Security Event Log — Logon Events (4624/4648)"
    PRODUCT_SLUG = "windows_event_logon"
    DATA_TYPES   = ["assets", "connections"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "TimeCreated",
        "EventId",
        "SubjectUserName",
        "TargetUserName",
        "IpAddress",
        "WorkstationName",
        "LogonType",
        "AuthenticationPackage",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        seen: set[tuple[str, str, EdgeType]] = set()
        seen_assets: set[str] = set()

        reader = csv.DictReader(io.StringIO(content))

        for i, row in enumerate(reader):
            try:
                event_id   = _clean(row.get("EventId"))
                logon_type = _clean(row.get("LogonType"))

                # Keep only target event IDs
                if event_id not in _KEEP_EVENT_IDS:
                    continue

                # Keep only relevant logon types
                edge_type = _LOGON_TYPE_TO_EDGE.get(logon_type)
                if edge_type is None:
                    continue

                ip_address       = _clean(row.get("IpAddress"))
                workstation_name = _clean(row.get("WorkstationName"))
                computer_name    = _clean(row.get("ComputerName"))

                # Determine source: prefer IpAddress, fall back to WorkstationName
                if ip_address and ip_address not in _EMPTY_IP_VALUES:
                    source_raw_id = ip_address
                elif workstation_name and workstation_name not in _EMPTY_IP_VALUES:
                    source_raw_id = workstation_name
                else:
                    # No identifiable source — skip
                    continue

                target_raw_id = computer_name
                if not target_raw_id:
                    continue

                # Skip self-logons
                if source_raw_id == target_raw_id:
                    continue

                # Emit target computer as an asset (infer server vs endpoint from name)
                if target_raw_id not in seen_assets:
                    seen_assets.add(target_raw_id)
                    result.assets.append(CanonicalAsset(
                        raw_id=target_raw_id,
                        asset_type=self._infer_node_type(target_raw_id),
                        display_name=target_raw_id,
                    ))

                # Emit source workstation as an endpoint asset (if it's a hostname, not an IP)
                if workstation_name and workstation_name not in _EMPTY_IP_VALUES and workstation_name not in seen_assets:
                    seen_assets.add(workstation_name)
                    result.assets.append(CanonicalAsset(
                        raw_id=workstation_name,
                        asset_type=self._infer_node_type(workstation_name),
                        display_name=workstation_name,
                    ))

                # Deduplicate
                key = (source_raw_id, target_raw_id, edge_type)
                if key in seen:
                    continue
                seen.add(key)

                result.connections.append(CanonicalConnection(
                    source_raw_id=source_raw_id,
                    target_raw_id=target_raw_id,
                    edge_type=edge_type,
                    is_bidirectional=False,
                ))

            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")

        return result
