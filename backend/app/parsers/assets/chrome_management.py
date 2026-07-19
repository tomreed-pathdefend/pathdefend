"""
Google Chrome Management Console — CSV device export parser.

Export path in Google Admin console:
  Devices → Chrome → Devices → select all → Download (CSV)

Also accepts JSON from the Chrome Device Management API
(GET /admin/directory/v1/customer/{customerId}/devices/chromeos).

Each row/object is a managed Chromebook or ChromeOS device enrolled in
the district's Google Workspace domain.
"""

from __future__ import annotations
import csv
import io
import json

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, NodeType, Platform, Severity


# Device status → criticality
_STATUS_MAP: dict[str, Severity] = {
    "active":         Severity.low,
    "deprovisioned":  Severity.high,   # removed from management — unknown state
    "disabled":       Severity.high,
    "pre_provisioned": Severity.medium,
}


class ChromeManagementParser(BaseParser):
    PRODUCT_NAME = "Google Chrome Management"
    PRODUCT_SLUG = "chrome_management"
    DATA_TYPES   = ["assets"]
    FORMATS      = ["csv", "json"]
    DETECT_HEADERS = [
        "device id", "serial number", "status", "last sync",
        "chrome os version", "annotated user", "org unit path",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        if fmt == "json":
            return self._parse_json(content)
        return self._parse_csv(content)

    # ------------------------------------------------------------------
    # CSV (Admin console export)
    # ------------------------------------------------------------------

    def _parse_csv(self, content: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        seen: set[str] = set()

        for i, row in enumerate(reader):
            norm = {k.strip().lower(): v.strip() for k, v in row.items()}
            try:
                raw_id = (
                    norm.get("device id") or
                    norm.get("deviceid") or
                    norm.get("serial number") or
                    norm.get("serialnumber") or ""
                )
                if not raw_id or raw_id in seen:
                    continue
                seen.add(raw_id)
                result.assets.append(self._build(raw_id, norm))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")

        return result

    # ------------------------------------------------------------------
    # JSON (Admin SDK: {"chromeosdevices": [...]} or bare array)
    # ------------------------------------------------------------------

    def _parse_json(self, content: str) -> ParseResult:
        result = ParseResult()
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            result.errors.append(f"JSON parse error: {exc}")
            return result

        devices = (
            data if isinstance(data, list)
            else data.get("chromeosdevices", data.get("devices", []))
        )
        seen: set[str] = set()

        for i, dev in enumerate(devices):
            if not isinstance(dev, dict):
                continue
            try:
                # Admin SDK uses camelCase
                norm = {k.strip().lower(): str(v).strip() if v is not None else ""
                        for k, v in dev.items()}
                raw_id = (
                    norm.get("deviceid") or
                    norm.get("serial_number") or
                    norm.get("serialnumber") or ""
                )
                if not raw_id or raw_id in seen:
                    continue
                seen.add(raw_id)
                result.assets.append(self._build(raw_id, norm))
            except Exception as exc:
                result.errors.append(f"Device {i}: {exc}")

        return result

    # ------------------------------------------------------------------
    # Shared field extraction
    # ------------------------------------------------------------------

    def _build(self, raw_id: str, norm: dict[str, str]) -> CanonicalAsset:
        os_version = (
            norm.get("chrome os version") or
            norm.get("chromeosversion") or
            norm.get("osversion") or ""
        ) or None

        status_raw = (norm.get("status") or "active").strip().lower()
        criticality = _STATUS_MAP.get(status_raw, Severity.medium)

        tech: list[str] = []
        for field in ("org unit path", "orgunitpath", "annotated location",
                      "annotatedlocation", "annotated asset id"):
            val = norm.get(field, "").strip()
            if val:
                tech.append(val)
                break  # one location tag is enough

        return CanonicalAsset(
            raw_id=raw_id,
            asset_type=NodeType.endpoint,   # Chromebooks are always endpoints
            platform=Platform.unknown,      # ChromeOS not in Platform enum
            os_version=os_version,
            technology_stack=tech,
            is_internet_facing=False,       # MDM-managed, internal
            criticality=criticality,
        )

    @classmethod
    def detect(cls, content: str, fmt: str) -> float:
        first_chunk = content[:4096].lower()
        if fmt == "json":
            # Admin SDK JSON envelope is unambiguous
            if "chromeosdevices" in first_chunk:
                return 1.0
            if "chromeosversion" in first_chunk or "annotateduser" in first_chunk:
                return 0.8
            return 0.0
        matched = sum(1 for h in cls.DETECT_HEADERS if h in first_chunk)
        return matched / len(cls.DETECT_HEADERS)
