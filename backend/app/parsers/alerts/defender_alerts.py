"""
Microsoft Defender Alerts — JSON or CSV export parser.
"""

from __future__ import annotations
import csv
import io
import json

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAlert, CanonicalAsset, Severity


class DefenderAlertsParser(BaseParser):
    PRODUCT_NAME = "Microsoft Defender Alerts"
    PRODUCT_SLUG = "defender_alerts"
    DATA_TYPES   = ["assets", "alerts"]
    FORMATS      = ["json", "csv"]
    DETECT_HEADERS = ["alertId", "title", "severity", "machineId", "mitreTechniques", "category"]

    @classmethod
    def detect(cls, content: str, fmt: str) -> float:
        if fmt == "json":
            try:
                data = json.loads(content)
                alerts = data if isinstance(data, list) else data.get("value", [data])
                if not alerts:
                    return 0.0
                first = alerts[0]
                matched = sum(1 for k in cls.DETECT_HEADERS if k in first)
                return matched / len(cls.DETECT_HEADERS)
            except Exception:
                return 0.0
        # CSV fallback
        return super().detect(content, fmt)

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        if fmt == "json":
            self._parse_json(content, result)
        else:
            self._parse_csv(content, result)
        return result

    def _parse_json(self, content: str, result: ParseResult) -> None:
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            result.errors.append(f"JSON parse error: {exc}")
            return

        seen_assets: set[str] = set()
        alerts = data if isinstance(data, list) else data.get("value", [data])
        for i, alert in enumerate(alerts):
            try:
                raw_asset_id = alert.get("machineId", "").strip()
                if not raw_asset_id:
                    result.errors.append(f"Alert {i}: missing machineId, skipping")
                    continue

                asset_ip = (alert.get("device_ip") or alert.get("machineIpAddress") or "").strip() or None
                dns_name = (alert.get("computerDnsName") or alert.get("machineName") or "").strip() or None
                if raw_asset_id not in seen_assets:
                    seen_assets.add(raw_asset_id)
                    name_for_type = dns_name or raw_asset_id
                    result.assets.append(CanonicalAsset(
                        raw_id=raw_asset_id,
                        asset_type=self._infer_node_type(name_for_type),
                        ip_address=asset_ip,
                        display_name=dns_name,
                    ))

                techniques = [t.strip() for t in (alert.get("mitreTechniques", []) or []) if t.strip()]
                mitre_technique = techniques[0] if techniques else "T0000"

                title = alert.get("title", "").strip() or None
                category = (alert.get("category") or "").strip() or (title or "")
                severity = self._severity(alert.get("severity", ""))
                source_alert_id = alert.get("alertId", "").strip() or None
                detected_at = (alert.get("alertCreationTime") or alert.get("firstEventTime") or "").strip() or None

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
                result.errors.append(f"Alert {i}: {exc}")

    def _parse_csv(self, content: str, result: ParseResult) -> None:
        seen_assets: set[str] = set()
        reader = csv.DictReader(io.StringIO(content))
        for i, row in enumerate(reader):
            try:
                raw_asset_id = row.get("machineId", "").strip()
                if not raw_asset_id:
                    result.errors.append(f"Row {i}: missing machineId, skipping")
                    continue

                asset_ip = (row.get("device_ip") or row.get("machineIpAddress") or "").strip() or None
                dns_name = (row.get("computerDnsName") or row.get("machineName") or "").strip() or None
                if raw_asset_id not in seen_assets:
                    seen_assets.add(raw_asset_id)
                    name_for_type = dns_name or raw_asset_id
                    result.assets.append(CanonicalAsset(
                        raw_id=raw_asset_id,
                        asset_type=self._infer_node_type(name_for_type),
                        ip_address=asset_ip,
                        display_name=dns_name,
                    ))

                techniques_raw = row.get("mitreTechniques", "").strip()
                techniques = [t.strip() for t in techniques_raw.split(",") if t.strip()] if techniques_raw else []
                mitre_technique = techniques[0] if techniques else "T0000"

                title = row.get("title", "").strip() or None
                category = (row.get("category") or "").strip() or (title or "")
                source_alert_id = row.get("alertId", "").strip() or None
                detected_at = (row.get("alertCreationTime") or row.get("firstEventTime") or "").strip() or None
                result.alerts.append(CanonicalAlert(
                    raw_asset_id=raw_asset_id,
                    asset_ip=asset_ip,
                    mitre_technique=mitre_technique,
                    mitre_techniques=techniques,
                    title=title,
                    category=category,
                    severity=self._severity(row.get("severity", "")),
                    source_alert_id=source_alert_id,
                    detected_at=detected_at,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")
