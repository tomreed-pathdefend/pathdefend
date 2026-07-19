"""
Sophos Central — CSV devices export parser.
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, NodeType, Severity


_HEALTH_MAP: dict[str, Severity] = {
    "bad":      Severity.high,
    "poor":     Severity.high,
    "fair":     Severity.medium,
    "good":     Severity.low,
    "unknown":  Severity.medium,
}


class SophosParser(BaseParser):
    PRODUCT_NAME = "Sophos Central"
    PRODUCT_SLUG = "sophos"
    DATA_TYPES   = ["assets"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = ["ID", "Hostname", "OS", "OS Version", "Group", "Health", "Last Active"]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        for i, row in enumerate(reader):
            try:
                raw_id = row.get("ID", "").strip()
                if not raw_id:
                    result.errors.append(f"Row {i}: missing ID, skipping")
                    continue

                platform = self._platform(row.get("OS", ""))
                os_version = row.get("OS Version", "").strip() or None

                os_raw = row.get("OS", "").lower()
                asset_type = NodeType.server if "server" in os_raw else NodeType.endpoint

                health_raw = row.get("Health", "").strip().lower()
                criticality = _HEALTH_MAP.get(health_raw, Severity.medium)

                tech: list[str] = []
                group = row.get("Group", "").strip()
                if group:
                    tech.append(group)

                result.assets.append(CanonicalAsset(
                    raw_id=raw_id,
                    asset_type=asset_type,
                    platform=platform,
                    os_version=os_version,
                    technology_stack=tech,
                    is_internet_facing=False,
                    criticality=criticality,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")
        return result
