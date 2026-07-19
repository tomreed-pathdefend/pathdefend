"""
Cisco Identity Services Engine (ISE) — RADIUS authentication log CSV export.

Each row records an endpoint authentication event against a network device.
Only rows with authentication_status == "AuthenticationPassed" are kept.
The source identity is derived from framed_ip_address when available, with
calling_station_id (MAC address) used as a fallback.  Results are
deduplicated on (source_raw_id, target_raw_id).
"""

from __future__ import annotations

import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, CanonicalConnection, EdgeType, NodeType


class CiscoIseParser(BaseParser):
    PRODUCT_NAME = "Cisco Identity Services Engine"
    PRODUCT_SLUG = "cisco_ise"
    DATA_TYPES   = ["assets", "connections"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "username",
        "nas_ip_address",
        "framed_ip_address",
        "calling_station_id",
        "authentication_policy",
        "authorization_policy",
        "network_device_name",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        seen: set[tuple[str, str]] = set()
        seen_assets: set[str] = set()

        reader = csv.DictReader(io.StringIO(content))

        for i, row in enumerate(reader):
            try:
                # Only keep successful authentications
                status = (row.get("authentication_status") or "").strip()
                if status != "AuthenticationPassed":
                    continue

                nas_ip = (row.get("nas_ip_address") or "").strip()
                if not nas_ip:
                    result.errors.append(f"Row {i}: missing nas_ip_address, skipping")
                    continue

                # Prefer framed_ip_address; fall back to calling_station_id (MAC)
                source = (row.get("framed_ip_address") or "").strip()
                if not source:
                    source = (row.get("calling_station_id") or "").strip()
                if not source:
                    result.errors.append(
                        f"Row {i}: missing framed_ip_address and calling_station_id, skipping"
                    )
                    continue

                # Emit NAS device as a server asset
                if nas_ip not in seen_assets:
                    seen_assets.add(nas_ip)
                    nas_device_name = (row.get("network_device_name") or "").strip()
                    result.assets.append(CanonicalAsset(
                        raw_id=nas_ip,
                        asset_type=NodeType.server,
                        ip_address=nas_ip,
                        display_name=nas_device_name or None,
                    ))

                # Emit source endpoint (only if it looks like an IP, not a MAC)
                if source not in seen_assets and "." in source:
                    seen_assets.add(source)
                    result.assets.append(CanonicalAsset(
                        raw_id=source,
                        asset_type=NodeType.endpoint,
                        ip_address=source,
                    ))

                key = (source, nas_ip)
                if key in seen:
                    continue
                seen.add(key)

                result.connections.append(CanonicalConnection(
                    source_raw_id=source,
                    target_raw_id=nas_ip,
                    edge_type=EdgeType.kerberos,
                    is_bidirectional=False,
                ))

            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")

        return result
