"""
Palo Alto Networks IoT Security (formerly Zingbox) — CSV device export parser.

Export path in IoT Security portal:
  Devices → select all → Export → CSV

Also accepts JSON exports from the IoT Security API
(/pub/v4.0/device/list response).
"""

from __future__ import annotations
import csv
import io
import json

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, NodeType, Platform, Severity


# category → NodeType
# IoT Security uses broad category names; OT devices get NodeType.ot,
# everything else falls back to NodeType.endpoint.
_CATEGORY_TO_TYPE: dict[str, NodeType] = {
    # OT / ICS
    "ot":                    NodeType.ot,
    "ics":                   NodeType.ot,
    "scada":                 NodeType.ot,
    "plc":                   NodeType.ot,
    "hmi":                   NodeType.ot,
    "industrial":            NodeType.ot,
    # Network infrastructure
    "network":               NodeType.server,
    "router":                NodeType.server,
    "switch":                NodeType.server,
    "firewall":              NodeType.server,
    "access point":          NodeType.server,
    # Servers / cloud
    "server":                NodeType.server,
    # IoT / misc stay as Endpoint
    "iot":                   NodeType.endpoint,
    "camera":                NodeType.endpoint,
    "printer":               NodeType.endpoint,
    "medical":               NodeType.endpoint,
    "building":              NodeType.endpoint,
    "voip":                  NodeType.endpoint,
}

# risk_score 0–100 → Severity
def _risk_to_severity(score: float) -> Severity:
    if score >= 75:
        return Severity.critical
    if score >= 50:
        return Severity.high
    if score >= 25:
        return Severity.medium
    return Severity.low


class PanwIotParser(BaseParser):
    PRODUCT_NAME = "Palo Alto Networks IoT Security"
    PRODUCT_SLUG = "panw_iot"
    DATA_TYPES   = ["assets"]
    FORMATS      = ["csv", "json"]
    DETECT_HEADERS = [
        "deviceid", "device_id", "mac_address", "mac address",
        "risk_score", "risk score", "profile", "zone",
    ]

    def parse(self, content: str, fmt: str) -> ParseResult:
        if fmt == "json":
            return self._parse_json(content)
        return self._parse_csv(content)

    # ------------------------------------------------------------------
    # CSV (portal export)
    # ------------------------------------------------------------------

    def _parse_csv(self, content: str) -> ParseResult:
        result = ParseResult()
        reader = csv.DictReader(io.StringIO(content))
        # Normalise headers: strip, lowercase, spaces→underscores
        seen: set[str] = set()

        for i, row in enumerate(reader):
            norm = {k.strip().lower().replace(" ", "_"): v for k, v in row.items()}
            try:
                raw_id = (
                    norm.get("deviceid") or norm.get("device_id") or
                    norm.get("mac_address") or norm.get("ip_address") or ""
                ).strip()
                if not raw_id:
                    result.errors.append(f"Row {i}: no usable device ID, skipping")
                    continue

                if raw_id in seen:
                    continue
                seen.add(raw_id)

                asset = self._build_asset(raw_id, norm)
                result.assets.append(asset)
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")

        return result

    # ------------------------------------------------------------------
    # JSON (API response: {"devices": [...]} or bare array)
    # ------------------------------------------------------------------

    def _parse_json(self, content: str) -> ParseResult:
        result = ParseResult()
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            result.errors.append(f"JSON parse error: {exc}")
            return result

        devices = data if isinstance(data, list) else data.get("devices", [])
        seen: set[str] = set()

        for i, dev in enumerate(devices):
            if not isinstance(dev, dict):
                continue
            try:
                norm = {k.strip().lower().replace(" ", "_"): str(v) if v is not None else "" for k, v in dev.items()}
                raw_id = (
                    norm.get("deviceid") or norm.get("device_id") or
                    norm.get("mac_address") or norm.get("ip_address") or ""
                ).strip()
                if not raw_id or raw_id in seen:
                    continue
                seen.add(raw_id)
                result.assets.append(self._build_asset(raw_id, norm))
            except Exception as exc:
                result.errors.append(f"Device {i}: {exc}")

        return result

    # ------------------------------------------------------------------
    # Shared field extraction
    # ------------------------------------------------------------------

    def _build_asset(self, raw_id: str, norm: dict[str, str]) -> CanonicalAsset:
        # Asset type from category field
        category_raw = (norm.get("category") or norm.get("device_type") or "").strip().lower()
        asset_type = NodeType.endpoint  # default
        for key, node_type in _CATEGORY_TO_TYPE.items():
            if key in category_raw:
                asset_type = node_type
                break

        # Platform: IoT/OT devices often report OS as firmware string
        os_raw = (norm.get("os") or norm.get("os_type") or norm.get("firmware") or "").strip().lower()
        platform = self._platform(os_raw)
        # Network devices with no recognisable OS → Platform.network
        if platform == Platform.unknown and asset_type == NodeType.server:
            platform = Platform.network

        os_version = (norm.get("os_version") or norm.get("firmware_version") or "").strip() or None

        # Internet-facing: has a routable IP (non-RFC1918) or explicit flag
        ip = (norm.get("ip_address") or "").strip()
        internet_facing = self._bool_internet_facing(ip) and not _is_private(ip)

        # Risk score 0–100 → criticality
        try:
            risk_score = float(norm.get("risk_score") or norm.get("risk") or 0)
        except ValueError:
            risk_score = 0.0
        criticality = _risk_to_severity(risk_score)

        # Technology stack: profile + vendor + zone
        tech: list[str] = []
        for field in ("profile", "vendor", "zone", "site", "subnet"):
            val = (norm.get(field) or "").strip()
            if val:
                tech.append(val)

        return CanonicalAsset(
            raw_id=raw_id,
            asset_type=asset_type,
            platform=platform,
            os_version=os_version,
            technology_stack=tech,
            is_internet_facing=internet_facing,
            criticality=criticality,
        )

    @classmethod
    def detect(cls, content: str, fmt: str) -> float:
        first_chunk = content[:4096].lower()
        matched = sum(1 for h in cls.DETECT_HEADERS if h in first_chunk)
        score = matched / len(cls.DETECT_HEADERS)
        # JSON exports must contain "devices" or "deviceid" key
        if fmt == "json":
            if '"devices"' not in content[:4096] and '"deviceid"' not in content[:4096]:
                score *= 0.4
        return score


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_private(ip: str) -> bool:
    """Return True for RFC-1918 / link-local addresses."""
    return (
        ip.startswith("10.") or
        ip.startswith("192.168.") or
        ip.startswith("169.254.") or
        (ip.startswith("172.") and _is_172_private(ip))
    )


def _is_172_private(ip: str) -> bool:
    try:
        second_octet = int(ip.split(".")[1])
        return 16 <= second_octet <= 31
    except (IndexError, ValueError):
        return False
