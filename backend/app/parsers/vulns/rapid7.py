"""
Rapid7 InsightVM — CSV asset vulnerability export parser.
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, CanonicalVuln


class Rapid7Parser(BaseParser):
    PRODUCT_NAME = "Rapid7 InsightVM"
    PRODUCT_SLUG = "rapid7"
    DATA_TYPES   = ["assets", "vulns"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "Asset IP Address", "Asset Hostname", "Vulnerability Title",
        "CVE IDs", "CVSS Score", "Severity",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        seen_assets: set[str] = set()
        reader = csv.DictReader(io.StringIO(content))
        for i, row in enumerate(reader):
            try:
                cve_raw = row.get("CVE IDs", "").strip()
                if not cve_raw or cve_raw.upper() in ("N/A", ""):
                    continue

                # prefer hostname over IP
                hostname = row.get("Asset Hostname", "").strip()
                asset_ip_str = row.get("Asset IP Address", "").strip()
                raw_asset_id = hostname or asset_ip_str
                if not raw_asset_id:
                    result.errors.append(f"Row {i}: no hostname or IP, skipping")
                    continue

                if raw_asset_id not in seen_assets:
                    seen_assets.add(raw_asset_id)
                    result.assets.append(CanonicalAsset(
                        raw_id=raw_asset_id,
                        asset_type=self._infer_node_type(raw_asset_id),
                        ip_address=asset_ip_str or None,
                        display_name=hostname or None,
                    ))

                try:
                    cvss = float(row.get("CVSS Score", "0") or "0")
                except ValueError:
                    cvss = 0.0

                try:
                    exploit_count = int(row.get("Exploit Count", "0") or "0")
                except ValueError:
                    exploit_count = 0
                exploitability = 0.8 if exploit_count > 0 else 0.25

                severity_raw = row.get("Severity", "").strip().lower()
                # is_kev: not directly available, mark false
                is_kev = False

                cve_ids = [c.strip() for c in cve_raw.split(",") if c.strip().upper().startswith("CVE-")]

                for cve in cve_ids:
                    result.vulns.append(CanonicalVuln(
                        raw_asset_id=raw_asset_id,
                        cve=cve,
                        cvss=cvss,
                        exploitability=exploitability,
                        is_kev=is_kev,
                    ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")
        return result
