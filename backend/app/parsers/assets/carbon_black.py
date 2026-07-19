"""
VMware Carbon Black — CSV endpoints export parser.
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, NodeType, Severity


class CarbonBlackParser(BaseParser):
    PRODUCT_NAME = "VMware Carbon Black"
    PRODUCT_SLUG = "carbon_black"
    DATA_TYPES   = ["assets"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = ["id", "name", "os", "os_version", "last_internal_ip_addresses", "policy_name"]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        for i, row in enumerate(reader):
            try:
                raw_id = row.get("id", "").strip()
                if not raw_id:
                    result.errors.append(f"Row {i}: missing id, skipping")
                    continue

                platform = self._platform(row.get("os", ""))
                os_version = row.get("os_version", "").strip() or None

                os_raw = row.get("os", "").lower()
                asset_type = NodeType.server if "server" in os_raw else NodeType.endpoint

                is_internet_facing = self._bool_internet_facing(
                    row.get("last_external_ip_addresses", "")
                )

                # quarantined → Critical
                quarantined = row.get("quarantined", "").strip().lower()
                criticality = Severity.critical if quarantined in ("true", "1", "yes") else Severity.medium

                tech: list[str] = []
                for col in ("groups", "policy_name"):
                    val = row.get(col, "").strip()
                    if val:
                        tech.extend(v.strip() for v in val.split(",") if v.strip())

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
