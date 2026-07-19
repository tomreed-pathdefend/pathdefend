"""
Microsoft Defender for Endpoint — CSV device export parser.
Supports Devices tab export and Advanced Hunting exports.
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, NodeType, Platform, Severity


class DefenderEndpointParser(BaseParser):
    PRODUCT_NAME = "Microsoft Defender for Endpoint"
    PRODUCT_SLUG = "defender_endpoint"
    DATA_TYPES   = ["assets"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = ["DeviceId", "DeviceName", "OSPlatform", "RiskScore", "ExposureLevel"]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        for i, row in enumerate(reader):
            try:
                raw_id = row.get("DeviceId", "").strip()
                if not raw_id:
                    result.errors.append(f"Row {i}: missing DeviceId, skipping")
                    continue
                display_name = row.get("DeviceName", "").strip() or None

                platform = self._platform(row.get("OSPlatform", ""))
                os_version = row.get("OSVersion", "").strip() or None

                # asset_type: "Server" in OSPlatform → Server, else Endpoint
                os_platform_raw = row.get("OSPlatform", "").lower()
                asset_type = NodeType.server if "server" in os_platform_raw else NodeType.endpoint

                # criticality: RiskScore preferred, ExposureLevel as fallback
                risk_raw = row.get("RiskScore", "").strip()
                exposure_raw = row.get("ExposureLevel", "").strip()
                crit_raw = risk_raw if risk_raw else exposure_raw
                criticality = self._severity(crit_raw) if crit_raw else Severity.medium

                is_internet_facing = self._bool_internet_facing(row.get("PublicIP", ""))

                # technology_stack: MachineGroup + Tags (comma-split)
                tech: list[str] = []
                group = row.get("MachineGroup", "").strip()
                if group:
                    tech.append(group)
                tags = row.get("Tags", "").strip()
                if tags:
                    tech.extend(t.strip() for t in tags.split(",") if t.strip())

                # InternalIP — optional column, used for cross-scan graph correlation
                internal_ip = row.get("InternalIP", "").strip() or None

                result.assets.append(CanonicalAsset(
                    raw_id=raw_id,
                    display_name=display_name,
                    asset_type=asset_type,
                    platform=platform,
                    os_version=os_version,
                    technology_stack=tech,
                    is_internet_facing=is_internet_facing,
                    criticality=criticality,
                    ip_address=internal_ip,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")
        return result
