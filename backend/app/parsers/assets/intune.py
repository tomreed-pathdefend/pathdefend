"""
Microsoft Intune — All Devices CSV export parser.

Ingests the CSV produced via Intune portal:
  Devices → All devices → Export

Device compliance maps directly to criticality:
- Compliant        → Severity.low
- Not compliant    → Severity.high
- In grace period  → Severity.medium
- (any other)      → Severity.medium

Primary User UPN is intentionally not stored (PII).
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, NodeType, Platform, Severity


_COMPLIANCE_MAP: dict[str, Severity] = {
    "compliant":        Severity.low,
    "not compliant":    Severity.high,
    "in grace period":  Severity.medium,
}


def _intune_platform(os_str: str) -> Platform:
    v = os_str.lower()
    if "windows" in v:
        return Platform.windows
    if "mac" in v or "macos" in v or "os x" in v:
        return Platform.macos
    if "linux" in v:
        return Platform.linux
    if "ios" in v or "ipados" in v or "android" in v:
        # Mobile platforms — closest available is unknown; use unknown
        return Platform.unknown
    return Platform.unknown


def _intune_node_type(os_str: str, os_version: str) -> NodeType:
    os_lower = os_str.lower()
    ver_lower = os_version.lower()
    if "android" in os_lower or "ios" in os_lower or "ipados" in os_lower:
        return NodeType.endpoint
    if "server" in ver_lower or "server" in os_lower:
        return NodeType.server
    return NodeType.endpoint


class IntuneParser(BaseParser):
    PRODUCT_NAME = "Microsoft Intune"
    PRODUCT_SLUG = "intune"
    DATA_TYPES   = ["assets"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "device name", "managed by", "ownership", "compliance",
        "os version", "last check-in", "primary user upn",
        "serial number", "device id",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        seen: set[str] = set()

        for i, raw_row in enumerate(reader):
            # Normalize headers: strip whitespace, lowercase, spaces→underscores
            row = {k.strip().lower().replace(" ", "_"): (v.strip() if isinstance(v, str) else str(v) if v is not None else "") for k, v in raw_row.items()}
            try:
                raw_id = row.get("device_id") or ""
                if not raw_id:
                    result.errors.append(f"Row {i}: missing Device ID, skipping")
                    continue

                if raw_id in seen:
                    continue
                seen.add(raw_id)

                os_str = row.get("os") or ""
                os_version = row.get("os_version") or ""

                platform = _intune_platform(os_str)
                asset_type = _intune_node_type(os_str, os_version)

                compliance_raw = (row.get("compliance") or "").lower()
                criticality = _COMPLIANCE_MAP.get(compliance_raw, Severity.medium)

                tech: list[str] = []
                ownership = row.get("ownership") or ""
                managed_by = row.get("managed_by") or ""
                if ownership:
                    tech.append(ownership)
                if managed_by:
                    tech.append(managed_by)

                result.assets.append(CanonicalAsset(
                    raw_id=raw_id,
                    asset_type=asset_type,
                    platform=platform,
                    os_version=os_version or None,
                    technology_stack=tech,
                    is_internet_facing=False,
                    criticality=criticality,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")

        return result
