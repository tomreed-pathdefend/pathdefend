"""
Splunk — CSV search export parser.
Variable headers; uses heuristic column matching.
"""

from __future__ import annotations
import csv
import io
import re

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAlert, CanonicalAsset


_TECHNIQUE_RE = re.compile(r"T\d{4}(?:\.\d{3})?")


def _find_col(row: dict, candidates: list[str]) -> str:
    """Return value of the first candidate column found in the row."""
    for c in candidates:
        val = row.get(c, "").strip()
        if val:
            return val
    return ""


class SplunkParser(BaseParser):
    PRODUCT_NAME = "Splunk"
    PRODUCT_SLUG = "splunk"
    DATA_TYPES   = ["assets", "alerts"]
    FORMATS      = ["csv"]
    # Fingerprint uses OR logic — only need a few to match
    DETECT_HEADERS = ["src", "dest", "signature", "severity", "urgency"]

    @classmethod
    def detect(cls, content: str, fmt: str) -> float:
        if fmt != "csv":
            return 0.0
        first_line = content.split("\n")[0].lower()
        matched = sum(1 for h in cls.DETECT_HEADERS if h in first_line)
        # Splunk exports may only have 3 of these; lower threshold
        return min(matched / 3, 1.0)

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        seen_assets: set[str] = set()
        reader = csv.DictReader(io.StringIO(content))
        for i, row in enumerate(reader):
            try:
                # dest preferred over src for raw_asset_id
                raw_asset_id = _find_col(row, ["dest", "src", "dvc", "host"])
                if not raw_asset_id:
                    result.errors.append(f"Row {i}: no dest/src/host column, skipping")
                    continue

                asset_ip = _find_col(row, ["dest_ip", "src_ip", "dvc_ip"]) or None
                if raw_asset_id not in seen_assets:
                    seen_assets.add(raw_asset_id)
                    result.assets.append(CanonicalAsset(
                        raw_id=raw_asset_id,
                        asset_type=self._infer_node_type(raw_asset_id),
                        ip_address=asset_ip,
                        display_name=raw_asset_id,
                    ))

                title = _find_col(row, ["signature", "rule", "alert_name", "name"]) or None
                category = _find_col(row, ["category", "tactic", "type"]) or title or ""

                # MITRE technique: check dedicated columns first, then regex scan
                mitre_raw = _find_col(row, ["mitre_technique", "technique", "mitre_attack"])
                if mitre_raw:
                    m = _TECHNIQUE_RE.search(mitre_raw)
                    mitre_technique = m.group(0) if m else mitre_raw
                else:
                    # Scan entire row for T#### pattern
                    row_text = " ".join(row.values())
                    m = _TECHNIQUE_RE.search(row_text)
                    mitre_technique = m.group(0) if m else "T0000"

                severity_raw = _find_col(row, ["severity", "urgency", "priority"])
                severity = self._severity(severity_raw)

                # Collect all T#### patterns from the row for multi-technique support
                row_text = " ".join(row.values())
                all_techniques = list(dict.fromkeys(_TECHNIQUE_RE.findall(row_text)))  # deduped, ordered
                if mitre_technique != "T0000" and mitre_technique not in all_techniques:
                    all_techniques.insert(0, mitre_technique)

                source_alert_id = _find_col(row, ["event_id", "sid", "search_id"]) or None
                detected_at = _find_col(row, ["_time", "timestamp", "detection_time"]) or None

                result.alerts.append(CanonicalAlert(
                    raw_asset_id=raw_asset_id,
                    asset_ip=asset_ip,
                    mitre_technique=mitre_technique,
                    mitre_techniques=all_techniques,
                    title=title,
                    category=category,
                    severity=severity,
                    source_alert_id=source_alert_id,
                    detected_at=detected_at,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")
        return result
