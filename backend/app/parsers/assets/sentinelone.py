"""
SentinelOne — CSV endpoints export parser.
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, NodeType, Severity


class SentinelOneParser(BaseParser):
    PRODUCT_NAME = "SentinelOne"
    PRODUCT_SLUG = "sentinelone"
    DATA_TYPES   = ["assets"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = ["ID", "Computer Name", "OS Name", "Agent Version", "Site", "Group", "External IP"]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        for i, row in enumerate(reader):
            try:
                raw_id = row.get("ID", "").strip()
                if not raw_id:
                    result.errors.append(f"Row {i}: missing ID, skipping")
                    continue

                platform = self._platform(row.get("OS Name", ""))
                os_version = row.get("OS Version", "").strip() or None

                os_raw = row.get("OS Name", "").lower()
                asset_type = NodeType.server if "server" in os_raw else NodeType.endpoint

                is_internet_facing = self._bool_internet_facing(row.get("External IP", ""))

                # Criticality: presence of Threat Name bumps to High
                threat = row.get("Threat Name", "").strip()
                criticality = Severity.high if threat else Severity.medium

                tech: list[str] = []
                for col in ("Site", "Group", "Tags"):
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
