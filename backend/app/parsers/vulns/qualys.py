"""
Qualys VM — CSV vulnerability scan export parser.
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, CanonicalVuln


_SEVERITY_EXPLOITABILITY: dict[str, float] = {
    "5": 1.0,
    "4": 0.75,
    "3": 0.5,
    "2": 0.25,
    "1": 0.1,
}

_KEV_KEYWORDS = ("actively exploited", "ransomware", "in the wild", "kev")


class QualysParser(BaseParser):
    PRODUCT_NAME = "Qualys VM"
    PRODUCT_SLUG = "qualys"
    DATA_TYPES   = ["assets", "vulns"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = ["IP", "QID", "Title", "Severity", "CVE ID", "CVSS", "Category"]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        seen_assets: set[str] = set()
        reader = csv.DictReader(io.StringIO(content))
        for i, row in enumerate(reader):
            try:
                cve_raw = row.get("CVE ID", "").strip()
                if not cve_raw or cve_raw.upper() in ("N/A", "NONE", ""):
                    continue  # no CVE — not useful for attack path analysis

                # asset id: prefer DNS over IP
                dns = row.get("DNS", "").strip()
                ip = row.get("IP", "").strip()
                raw_asset_id = (dns or ip)
                if not raw_asset_id:
                    result.errors.append(f"Row {i}: no IP or DNS, skipping")
                    continue

                if raw_asset_id not in seen_assets:
                    seen_assets.add(raw_asset_id)
                    result.assets.append(CanonicalAsset(
                        raw_id=raw_asset_id,
                        asset_type=self._infer_node_type(raw_asset_id),
                        ip_address=ip or None,
                        display_name=dns or None,
                    ))

                try:
                    cvss = float(row.get("CVSS", "0") or "0")
                except ValueError:
                    cvss = 0.0

                severity_raw = row.get("Severity", "").strip()
                exploitability = _SEVERITY_EXPLOITABILITY.get(severity_raw, 0.25)

                # Check for KEV signals in any text field
                combined_text = " ".join(row.values()).lower()
                is_kev = any(kw in combined_text for kw in _KEV_KEYWORDS)

                # Handle comma-separated CVE IDs in a single cell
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
