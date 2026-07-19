"""
CrowdStrike Falcon Detections — CSV export parser.
"""

from __future__ import annotations
import csv
import io

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAlert, CanonicalAsset


class CrowdStrikeDetectionsParser(BaseParser):
    PRODUCT_NAME = "CrowdStrike Falcon Detections"
    PRODUCT_SLUG = "crowdstrike_detections"
    DATA_TYPES   = ["assets", "alerts"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "detection_id", "device_id", "hostname",
        "tactic", "technique", "technique_id", "severity",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        seen_assets: set[str] = set()
        reader = csv.DictReader(io.StringIO(content))
        for i, row in enumerate(reader):
            try:
                raw_asset_id = row.get("device_id", "").strip()
                if not raw_asset_id:
                    result.errors.append(f"Row {i}: missing device_id, skipping")
                    continue

                asset_ip = (row.get("local_ip") or row.get("device_ip") or "").strip() or None
                hostname = row.get("hostname", "").strip() or None
                if raw_asset_id not in seen_assets:
                    seen_assets.add(raw_asset_id)
                    name_for_type = hostname or raw_asset_id
                    result.assets.append(CanonicalAsset(
                        raw_id=raw_asset_id,
                        asset_type=self._infer_node_type(name_for_type),
                        ip_address=asset_ip,
                        display_name=hostname,
                    ))

                # technique_id is MITRE-style (e.g. T1003); technique_ids is comma-sep list
                technique_ids_raw = row.get("technique_ids", row.get("technique_id", "")).strip()
                techniques = [t.strip() for t in technique_ids_raw.split(",") if t.strip()] if technique_ids_raw else []
                mitre_technique = techniques[0] if techniques else "T0000"

                title = (row.get("display_name") or row.get("description") or row.get("technique") or "").strip() or None
                category = row.get("tactic", "").strip()
                severity = self._severity(row.get("severity", ""))
                source_alert_id = row.get("detection_id", "").strip() or None
                detected_at = (row.get("start_time") or row.get("created_timestamp") or "").strip() or None

                result.alerts.append(CanonicalAlert(
                    raw_asset_id=raw_asset_id,
                    asset_ip=asset_ip,
                    mitre_technique=mitre_technique,
                    mitre_techniques=techniques,
                    title=title,
                    category=category,
                    severity=severity,
                    source_alert_id=source_alert_id,
                    detected_at=detected_at,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")
        return result
