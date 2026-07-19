"""
Microsoft Defender Vulnerability Management — CSV export parser.
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, CanonicalVuln


class DefenderVulnParser(BaseParser):
    PRODUCT_NAME = "Microsoft Defender Vulnerability Management"
    PRODUCT_SLUG = "defender_vuln"
    DATA_TYPES   = ["assets", "vulns"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "DeviceId", "DeviceName", "CveId", "CvssScore",
        "VulnerabilitySeverityLevel",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        seen_assets: set[str] = set()
        reader = csv.DictReader(io.StringIO(content))
        for i, row in enumerate(reader):
            try:
                cve = row.get("CveId", "").strip()
                if not cve or not cve.upper().startswith("CVE-"):
                    continue

                raw_asset_id = row.get("DeviceId", "").strip()
                if not raw_asset_id:
                    result.errors.append(f"Row {i}: missing DeviceId, skipping")
                    continue

                device_name = row.get("DeviceName", "").strip()
                if raw_asset_id not in seen_assets:
                    seen_assets.add(raw_asset_id)
                    name_for_type = device_name or raw_asset_id
                    result.assets.append(CanonicalAsset(
                        raw_id=raw_asset_id,
                        asset_type=self._infer_node_type(name_for_type),
                        display_name=device_name or None,
                    ))

                try:
                    cvss = float(row.get("CvssScore", "0") or "0")
                except ValueError:
                    cvss = 0.0

                severity_raw = row.get("VulnerabilitySeverityLevel", "").strip().lower()
                exploitability = {
                    "critical": 1.0,
                    "high":     0.8,
                    "medium":   0.5,
                    "low":      0.2,
                }.get(severity_raw, 0.25)

                result.vulns.append(CanonicalVuln(
                    raw_asset_id=raw_asset_id,
                    cve=cve,
                    cvss=cvss,
                    exploitability=exploitability,
                    is_kev=False,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")
        return result
