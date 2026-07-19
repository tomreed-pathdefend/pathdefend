"""
Jamf Pro — Computer and Mobile Device inventory export parser.

Accepts two formats:
- CSV: Jamf Pro Computers or Mobile Devices report export
- JSON: Jamf API response {"computers": [...]} or {"mobile_devices": [...]}

UDID is preferred as the canonical raw_id; Serial Number is used as fallback.
Unmanaged devices (Managed == "false" or "No") are treated as high criticality
because they represent an elevated risk — they are outside MDM control.
"""

from __future__ import annotations
import csv
import io
import json

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, NodeType, Platform, Severity


def _jamf_platform(os_str: str) -> Platform:
    """Map Jamf OS strings to Platform enum."""
    v = os_str.lower()
    if "windows" in v:
        return Platform.windows
    if "mac" in v or "macos" in v or "os x" in v:
        return Platform.macos
    if "ios" in v or "ipad" in v or "ipados" in v:
        return Platform.macos  # iOS/iPadOS — closest to macos family
    return Platform.unknown


def _jamf_node_type(os_str: str) -> NodeType:
    """Derive NodeType from OS string. All Jamf-managed devices are endpoints."""
    v = os_str.lower()
    # Mobile Apple devices
    if "ipad" in v or "iphone" in v or "ios" in v or "ipados" in v:
        return NodeType.endpoint
    # Macs
    if "mac" in v or "macos" in v or "os x" in v:
        return NodeType.endpoint
    # Windows — could be server but Jamf primarily manages endpoints
    if "windows" in v:
        return NodeType.endpoint
    return NodeType.endpoint


def _jamf_criticality(managed_str: str) -> Severity:
    """Unmanaged devices are higher risk than managed ones."""
    v = managed_str.strip().lower()
    if v in ("false", "no", "0", ""):
        return Severity.high
    return Severity.low


def _norm_row(row: dict) -> dict[str, str]:
    """Normalize a row dict — strip keys and values."""
    return {k.strip(): (v.strip() if isinstance(v, str) else str(v) if v is not None else "") for k, v in row.items()}


class JamfParser(BaseParser):
    PRODUCT_NAME = "Jamf Pro"
    PRODUCT_SLUG = "jamf"
    DATA_TYPES   = ["assets"]
    FORMATS      = ["csv", "json"]
    DETECT_HEADERS = [
        "udid", "serial number", "computer name", "device name",
        "model", "os version", "last check-in", "managed",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        if fmt == "json":
            return self._parse_json(content)
        return self._parse_csv(content)

    # ------------------------------------------------------------------
    # CSV
    # ------------------------------------------------------------------

    def _parse_csv(self, content: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        seen: set[str] = set()

        for i, raw_row in enumerate(reader):
            row = _norm_row(raw_row)
            try:
                raw_id = row.get("UDID") or row.get("udid") or row.get("Serial Number") or row.get("serial_number") or ""
                if not raw_id:
                    result.errors.append(f"Row {i}: missing UDID and Serial Number, skipping")
                    continue

                if raw_id in seen:
                    continue
                seen.add(raw_id)

                result.assets.append(self._build_asset(raw_id, row))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")

        return result

    # ------------------------------------------------------------------
    # JSON
    # ------------------------------------------------------------------

    def _parse_json(self, content: str) -> ParseResult:
        result = ParseResult()
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            result.errors.append(f"JSON parse error: {exc}")
            return result

        # Accept {"computers": [...]} or {"mobile_devices": [...]} or bare list
        if isinstance(data, list):
            devices = data
        elif isinstance(data, dict):
            devices = data.get("computers") or data.get("mobile_devices") or []
        else:
            result.errors.append("Unexpected JSON structure: expected object or array")
            return result

        seen: set[str] = set()

        for i, dev in enumerate(devices):
            if not isinstance(dev, dict):
                continue
            try:
                row = {k.strip(): (str(v).strip() if v is not None else "") for k, v in dev.items()}
                raw_id = (
                    row.get("udid") or row.get("UDID") or
                    row.get("serial_number") or row.get("Serial Number") or ""
                )
                if not raw_id or raw_id in seen:
                    continue
                seen.add(raw_id)
                result.assets.append(self._build_asset(raw_id, row))
            except Exception as exc:
                result.errors.append(f"Device {i}: {exc}")

        return result

    # ------------------------------------------------------------------
    # Shared field extraction
    # ------------------------------------------------------------------

    def _build_asset(self, raw_id: str, row: dict[str, str]) -> CanonicalAsset:
        os_str = (
            row.get("Operating System") or row.get("operating_system") or
            row.get("OS") or row.get("os") or ""
        )
        os_version = (
            row.get("OS Version") or row.get("os_version") or ""
        ) or None

        platform = _jamf_platform(os_str)
        asset_type = _jamf_node_type(os_str)

        managed_str = (
            row.get("Managed") or row.get("managed") or "true"
        )
        criticality = _jamf_criticality(managed_str)

        tech: list[str] = []
        for col in ("Department", "department", "Building", "building", "Site", "site"):
            val = row.get(col, "").strip()
            if val:
                tech.append(val)
        # Deduplicate while preserving order
        seen_tech: set[str] = set()
        deduped: list[str] = []
        for t in tech:
            if t not in seen_tech:
                seen_tech.add(t)
                deduped.append(t)

        return CanonicalAsset(
            raw_id=raw_id,
            asset_type=asset_type,
            platform=platform,
            os_version=os_version,
            technology_stack=deduped,
            is_internet_facing=False,
            criticality=criticality,
        )
