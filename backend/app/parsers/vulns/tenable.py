"""
Tenable (Nessus / Tenable.io) — CSV vulnerability export parser.
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, CanonicalVuln


# Rough KEV signal at parse time (before enrichment background thread runs).
# The real is_kev flag is corrected by enrich_vulns_background() after upload.
_KEV_KEYWORDS = ("actively exploited", "ransomware", "known exploited", "cisa kev")


class TenableParser(BaseParser):
    PRODUCT_NAME = "Tenable"
    PRODUCT_SLUG = "tenable"
    DATA_TYPES   = ["assets", "vulns"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = ["Plugin ID", "CVE", "CVSS v3.0 Base Score", "Risk", "Host", "Port", "Name"]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        seen_assets: set[str] = set()
        reader = csv.DictReader(io.StringIO(content))
        for i, row in enumerate(reader):
            try:
                cve_raw = row.get("CVE", "").strip()
                if not cve_raw or cve_raw.upper() in ("N/A", ""):
                    continue

                raw_asset_id = row.get("Host", "").strip()
                if not raw_asset_id:
                    result.errors.append(f"Row {i}: missing Host, skipping")
                    continue

                asset_ip = row.get("IPAddress", "").strip() or None
                if raw_asset_id not in seen_assets:
                    seen_assets.add(raw_asset_id)
                    result.assets.append(CanonicalAsset(
                        raw_id=raw_asset_id,
                        asset_type=self._infer_node_type(raw_asset_id),
                        ip_address=asset_ip,
                        display_name=raw_asset_id,
                    ))

                # Prefer v3 CVSS, fall back to v2
                cvss_v3 = row.get("CVSS v3.0 Base Score", "").strip()
                cvss_v2 = row.get("CVSS v2.0 Base Score", "").strip()
                try:
                    cvss = float(cvss_v3 if cvss_v3 else cvss_v2 or "0")
                except ValueError:
                    cvss = 0.0

                # exploitability proxy from Risk column
                risk_raw = row.get("Risk", "").strip().lower()
                exploitability = {"critical": 1.0, "high": 0.8, "medium": 0.5, "low": 0.2}.get(risk_raw, 0.25)

                # KEV check in plugin output
                plugin_output = row.get("Plugin Output", "").lower()
                is_kev = any(kw in plugin_output for kw in _KEV_KEYWORDS)

                # Additional fields
                name = row.get("Name", "").strip()
                port_raw = row.get("Port", "0").strip()
                try:
                    port = int(port_raw) if port_raw else 0
                except ValueError:
                    port = 0
                plugin_id = row.get("Plugin ID", "").strip()
                severity = risk_raw if risk_raw in ("critical", "high", "medium", "low", "info") else "medium"

                # One row may contain comma-separated CVEs
                cve_ids = [c.strip() for c in cve_raw.split(",") if c.strip().upper().startswith("CVE-")]

                for cve in cve_ids:
                    result.vulns.append(CanonicalVuln(
                        raw_asset_id=raw_asset_id,
                        asset_ip=asset_ip,
                        cve=cve,
                        cvss=cvss,
                        severity=severity,
                        exploitability=exploitability,
                        is_kev=is_kev,
                        name=name,
                        port=port,
                        plugin_id=plugin_id,
                    ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")
        return result
