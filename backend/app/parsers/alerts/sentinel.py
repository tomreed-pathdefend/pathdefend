"""
Microsoft Sentinel — JSON incident/alert export parser.
"""

from __future__ import annotations
import json
import re

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAlert, CanonicalAsset


_TECHNIQUE_RE = re.compile(r"T\d{4}(?:\.\d{3})?")


class SentinelParser(BaseParser):
    PRODUCT_NAME = "Microsoft Sentinel"
    PRODUCT_SLUG = "sentinel"
    DATA_TYPES   = ["assets", "alerts"]
    FORMATS      = ["json"]
    DETECT_HEADERS = ["id", "displayName", "severity", "status", "tactics", "techniques", "entities"]

    @classmethod
    def detect(cls, content: str, fmt: str) -> float:
        if fmt != "json":
            return 0.0
        try:
            data = json.loads(content)
            items = data if isinstance(data, list) else data.get("value", [data])
            if not items:
                return 0.0
            first = items[0]
            matched = sum(1 for k in cls.DETECT_HEADERS if k in first)
            return matched / len(cls.DETECT_HEADERS)
        except Exception:
            return 0.0

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            result.errors.append(f"JSON parse error: {exc}")
            return result

        incidents = data if isinstance(data, list) else data.get("value", [data])
        seen_assets: set[str] = set()

        for i, incident in enumerate(incidents):
            try:
                # Extract asset id from entities
                raw_asset_id = self._extract_asset_id(incident.get("entities", []))
                if not raw_asset_id:
                    # Fall back to incident id itself as a synthetic identifier
                    raw_asset_id = incident.get("id", "").strip()
                if not raw_asset_id:
                    result.errors.append(f"Incident {i}: no entity or id, skipping")
                    continue

                # Extract IP from entities if available
                asset_ip = self._extract_ip(incident.get("entities", [])) or None

                if raw_asset_id not in seen_assets:
                    seen_assets.add(raw_asset_id)
                    result.assets.append(CanonicalAsset(
                        raw_id=raw_asset_id,
                        asset_type=self._infer_node_type(raw_asset_id),
                        ip_address=asset_ip,
                        display_name=raw_asset_id,
                    ))

                techniques = [t.strip() for t in (incident.get("techniques", []) or []) if t.strip()]
                # Also scan raw text for T#### patterns if list is empty
                if not techniques:
                    raw_text = json.dumps(incident)
                    techniques = _TECHNIQUE_RE.findall(raw_text)

                mitre_technique = techniques[0] if techniques else "T0000"

                title = incident.get("displayName", "").strip() or None
                tactics = incident.get("tactics", []) or []
                category = tactics[0] if tactics else ""

                severity = self._severity(incident.get("severity", ""))
                source_alert_id = incident.get("id", "").strip() or incident.get("incidentId", "").strip() or None
                detected_at = (incident.get("createdTimeUtc") or incident.get("startTimeUtc") or "").strip() or None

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
                result.errors.append(f"Incident {i}: {exc}")
        return result

    @staticmethod
    def _extract_asset_id(entities: list) -> str:
        """Prefer Host entities, then IP entities."""
        for entity in entities:
            if entity.get("kind", "").lower() == "host":
                name = entity.get("properties", {}).get("hostName", "").strip()
                if name:
                    return name
        for entity in entities:
            if entity.get("kind", "").lower() == "ip":
                addr = entity.get("properties", {}).get("address", "").strip()
                if addr:
                    return addr
        return ""

    @staticmethod
    def _extract_ip(entities: list) -> str:
        """Extract IP address from IP entities."""
        for entity in entities:
            if entity.get("kind", "").lower() == "ip":
                addr = entity.get("properties", {}).get("address", "").strip()
                if addr:
                    return addr
        return ""
