"""
CrowdStrike Falcon — CSV host management export parser.
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, NodeType, Severity


class CrowdStrikeParser(BaseParser):
    PRODUCT_NAME = "CrowdStrike Falcon"
    PRODUCT_SLUG = "crowdstrike"
    DATA_TYPES   = ["assets"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = ["device_id", "hostname", "platform_name", "external_ip", "machine_domain"]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        for i, row in enumerate(reader):
            try:
                raw_id = row.get("device_id", "").strip()
                if not raw_id:
                    result.errors.append(f"Row {i}: missing device_id, skipping")
                    continue

                display_name = row.get("hostname", "").strip() or None
                platform = self._platform(row.get("platform_name", ""))
                os_version = row.get("os_version", "").strip() or None

                # asset_type: server if "server" in platform or OS
                platform_raw = row.get("platform_name", "").lower()
                os_raw = (row.get("os_version", "") or "").lower()
                asset_type = NodeType.server if ("server" in platform_raw or "server" in os_raw) else NodeType.endpoint

                is_internet_facing = self._bool_internet_facing(row.get("external_ip", ""))

                # internal IP — used for Neo4j merge and Meraki edge correlation
                ip_address = row.get("local_ip", "").strip() or None

                # criticality: "contained" → Critical
                status = row.get("status", "").strip().lower()
                if status == "contained":
                    criticality = Severity.critical
                else:
                    criticality = Severity.medium

                # technology_stack: tags (pipe-split) + groups
                tech: list[str] = []
                tags = row.get("tags", "").strip()
                if tags:
                    tech.extend(t.strip() for t in tags.split("|") if t.strip())
                groups = row.get("groups", "").strip()
                if groups:
                    tech.extend(g.strip() for g in groups.split(",") if g.strip())

                result.assets.append(CanonicalAsset(
                    raw_id=raw_id,
                    display_name=display_name,
                    asset_type=asset_type,
                    platform=platform,
                    os_version=os_version,
                    ip_address=ip_address,
                    technology_stack=tech,
                    is_internet_facing=is_internet_facing,
                    criticality=criticality,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")
        return result
