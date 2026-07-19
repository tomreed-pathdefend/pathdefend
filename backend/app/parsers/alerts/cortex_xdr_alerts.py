"""
Palo Alto Networks Cortex XDR — Alerts and Incidents export parser.

Supports two export formats from the XDR console:
  - Alerts CSV:    Investigation → Alerts → Export
  - Incidents CSV: Investigation → Incidents → Export

Both share the same parser; field presence determines which path is taken.
"""

from __future__ import annotations
import csv
import io
import re

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAlert, CanonicalAsset, Severity


_TECHNIQUE_RE = re.compile(r"T\d{4}(?:\.\d{3})?")

_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.critical,
    "high":     Severity.high,
    "medium":   Severity.medium,
    "med":      Severity.medium,
    "low":      Severity.low,
    "info":     Severity.info,
    "informational": Severity.info,
    "unknown":  Severity.medium,
}


def _all_techniques(value: str) -> list[str]:
    """Extract all T#### patterns from a comma/semicolon-separated string, deduped."""
    if not value:
        return []
    return list(dict.fromkeys(_TECHNIQUE_RE.findall(value)))


def _first_technique(value: str) -> str:
    """Extract the first T#### pattern from a comma/semicolon-separated string."""
    techniques = _all_techniques(value)
    return techniques[0] if techniques else "T0000"


def _is_alerts_export(headers: list[str]) -> bool:
    """True if the CSV looks like an Alerts export (has alert_id or mitre_technique_id)."""
    h = set(h.lower() for h in headers)
    return "alert_id" in h or "mitre_technique_id" in h


class CortexXDRAlertsParser(BaseParser):
    PRODUCT_NAME = "Palo Alto Networks Cortex XDR Alerts"
    PRODUCT_SLUG = "cortex_xdr_alerts"
    DATA_TYPES   = ["assets", "alerts"]
    FORMATS      = ["csv"]
    DETECT_HEADERS = [
        "alert_id", "endpoint_id", "severity",
        "category", "mitre_technique_id", "mitre_tactic_name",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        rows = list(reader)
        if not rows:
            return result

        headers = list(rows[0].keys())
        if _is_alerts_export(headers):
            self._parse_alerts(rows, result)
        else:
            self._parse_incidents(rows, result)
        return result

    def _parse_alerts(self, rows: list[dict], result: ParseResult) -> None:
        seen_assets: set[str] = set()
        for i, row in enumerate(rows):
            try:
                raw_asset_id = row.get("endpoint_id", "").strip()
                if not raw_asset_id:
                    # Fall back to endpoint_name
                    raw_asset_id = row.get("endpoint_name", "").strip()
                if not raw_asset_id:
                    result.errors.append(f"Row {i}: no endpoint_id or endpoint_name, skipping")
                    continue

                asset_ip = (row.get("endpoint_ip") or row.get("local_ip") or "").strip() or None
                endpoint_name = row.get("endpoint_name", "").strip() or None
                if raw_asset_id not in seen_assets:
                    seen_assets.add(raw_asset_id)
                    name_for_type = endpoint_name or raw_asset_id
                    result.assets.append(CanonicalAsset(
                        raw_id=raw_asset_id,
                        asset_type=self._infer_node_type(name_for_type),
                        ip_address=asset_ip,
                        display_name=endpoint_name,
                    ))

                technique_raw = row.get("mitre_technique_id", "").strip()
                techniques = _all_techniques(technique_raw)
                mitre_technique = techniques[0] if techniques else "T0000"

                title = (row.get("alert_name") or row.get("description") or "").strip() or None
                category = (
                    row.get("mitre_tactic_name") or
                    row.get("category") or ""
                ).strip()

                severity = _SEVERITY_MAP.get(
                    row.get("severity", "").strip().lower(), Severity.medium
                )

                source_alert_id = row.get("alert_id", "").strip() or None
                detected_at = (row.get("detection_timestamp") or row.get("creation_time") or "").strip() or None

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

    def _parse_incidents(self, rows: list[dict], result: ParseResult) -> None:
        """
        Incidents export: one row per incident, may reference multiple hosts.
        `hosts` column is comma-separated endpoint names/IDs.
        Emits one CanonicalAlert per host referenced in the incident.
        """
        seen_assets: set[str] = set()
        for i, row in enumerate(rows):
            try:
                hosts_raw = row.get("hosts", "").strip()
                hosts = [h.strip() for h in hosts_raw.split(",") if h.strip()]
                if not hosts:
                    # No host context — use incident_id as synthetic asset id
                    incident_id = row.get("incident_id", "").strip()
                    if not incident_id:
                        result.errors.append(f"Row {i}: no hosts or incident_id, skipping")
                        continue
                    hosts = [incident_id]

                technique_raw = row.get("mitre_techniques_ids", "").strip()
                techniques = _all_techniques(technique_raw)
                mitre_technique = techniques[0] if techniques else "T0000"

                tactic_raw = row.get("mitre_tactics_ids", "").strip()
                title = (row.get("incident_name") or row.get("description") or "").strip() or None
                # Prefer human-readable incident name for category; fall back to tactic ID
                category = title or tactic_raw or ""

                severity = _SEVERITY_MAP.get(
                    row.get("severity", "").strip().lower(), Severity.medium
                )

                source_alert_id = row.get("incident_id", "").strip() or None
                detected_at = (row.get("creation_time") or row.get("modification_time") or "").strip() or None

                for host in hosts:
                    if host not in seen_assets:
                        seen_assets.add(host)
                        result.assets.append(CanonicalAsset(
                            raw_id=host,
                            asset_type=self._infer_node_type(host),
                            display_name=host,
                        ))
                    result.alerts.append(CanonicalAlert(
                        raw_asset_id=host,
                        mitre_technique=mitre_technique,
                        mitre_techniques=techniques,
                        title=title,
                        category=category,
                        severity=severity,
                        source_alert_id=source_alert_id,
                        detected_at=detected_at,
                    ))  # No IP available in incidents export — asset_ip stays None
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")
