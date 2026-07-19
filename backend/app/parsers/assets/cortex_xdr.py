"""
Palo Alto Networks Cortex XDR — CSV endpoint export parser.

Export path in XDR console:
  Endpoints → select all → Actions → Export to CSV
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, NodeType, Platform, Severity


# endpoint_type values
_ENDPOINT_TYPE_MAP: dict[str, NodeType] = {
    "server":   NodeType.server,
    "workstation": NodeType.endpoint,
    "laptop":   NodeType.endpoint,
    "desktop":  NodeType.endpoint,
    "mobile":   NodeType.endpoint,
}

# os_type values
_OS_MAP: dict[str, Platform] = {
    "agent_os_type_windows": Platform.windows,
    "agent_os_type_linux":   Platform.linux,
    "agent_os_type_macos":   Platform.macos,
    # short-form variants also seen in exports
    "windows": Platform.windows,
    "linux":   Platform.linux,
    "macos":   Platform.macos,
    "mac":     Platform.macos,
}

# isolated endpoints are actively responding to an incident — Critical
_ISOLATED_VALUES = {"isolated", "true", "1", "yes"}


class CortexXDRParser(BaseParser):
    PRODUCT_NAME = "Palo Alto Networks Cortex XDR"
    PRODUCT_SLUG = "cortex_xdr"
    DATA_TYPES   = ["assets"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "endpoint_id", "endpoint_name", "endpoint_type",
        "os_type", "public_ip", "isolated", "group_name",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        for i, row in enumerate(reader):
            try:
                raw_id = row.get("endpoint_id", "").strip()
                if not raw_id:
                    result.errors.append(f"Row {i}: missing endpoint_id, skipping")
                    continue

                # Platform
                os_raw = row.get("os_type", "").strip().lower()
                platform = _OS_MAP.get(os_raw, Platform.unknown)
                if platform == Platform.unknown:
                    # fallback: scan for keyword
                    platform = self._platform(os_raw)

                os_version = row.get("os_sub_type", "").strip() or None

                # Asset type
                endpoint_type_raw = row.get("endpoint_type", "").strip().lower()
                asset_type = _ENDPOINT_TYPE_MAP.get(endpoint_type_raw, NodeType.endpoint)
                # server keyword anywhere bumps to Server
                if "server" in os_raw or "server" in endpoint_type_raw:
                    asset_type = NodeType.server

                # Internet-facing: public_ip present
                is_internet_facing = self._bool_internet_facing(row.get("public_ip", ""))

                # Criticality: isolated → Critical; endpoint_status → proxy
                isolated_raw = row.get("isolated", "").strip().lower()
                if isolated_raw in _ISOLATED_VALUES:
                    criticality = Severity.critical
                else:
                    status_raw = row.get("endpoint_status", "").strip().lower()
                    criticality = {
                        "lost":         Severity.high,
                        "disconnected": Severity.medium,
                        "connected":    Severity.medium,
                        "uninstalled":  Severity.low,
                    }.get(status_raw, Severity.medium)

                # Technology stack: group_name + active_directory domain
                tech: list[str] = []
                group = row.get("group_name", "").strip()
                if group:
                    tech.extend(g.strip() for g in group.split(",") if g.strip())
                domain = row.get("domain", "").strip()
                if domain:
                    tech.append(domain)

                result.assets.append(CanonicalAsset(
                    raw_id=raw_id,
                    asset_type=asset_type,
                    platform=platform,
                    os_version=os_version,
                    technology_stack=tech,
                    is_internet_facing=is_internet_facing,
                    criticality=criticality,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")
        return result
