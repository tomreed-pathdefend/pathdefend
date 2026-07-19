"""
Google Workspace Admin — Login Audit Log parser.

Accepts two formats:
- CSV: Admin console Reports → Login audit export
- JSON: Google Admin SDK Reports API response
        {"items": [{"actor": {"email": "..."}, "events": [...]}]}

Only "login_success" events are kept; "login_failure" and "logout" are
discarded.  Rows where IP Address is empty are also skipped.

Results are deduplicated on (actor_email, ip_address).
All connections use EdgeType.https because Google Workspace authentication
is always HTTPS-based regardless of the underlying login_type.

source_raw_id = actor email address
target_raw_id = IP address the actor authenticated from
"""

from __future__ import annotations
import csv
import io
import json

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, CanonicalConnection, EdgeType, NodeType


class GoogleWorkspaceParser(BaseParser):
    PRODUCT_NAME = "Google Workspace"
    PRODUCT_SLUG = "google_workspace"
    DATA_TYPES   = ["assets", "connections"]
    FORMATS      = ["csv", "json"]
    DETECT_HEADERS = [
        "actor email", "event name", "ip address",
        "login type", "is suspicious", "login_success",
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
        seen: set[tuple[str, str]] = set()
        seen_assets: set[str] = set()

        for i, raw_row in enumerate(reader):
            row = {k.strip(): (v.strip() if isinstance(v, str) else str(v) if v is not None else "") for k, v in raw_row.items()}
            try:
                event_name = (
                    row.get("Event Name") or row.get("event_name") or ""
                ).strip().lower()

                if event_name != "login_success":
                    continue

                actor_email = (
                    row.get("Actor Email") or row.get("actor_email") or ""
                ).strip()
                ip_address = (
                    row.get("IP Address") or row.get("ip_address") or ""
                ).strip()

                if not actor_email or not ip_address:
                    continue

                # Emit endpoint asset for each unique source IP
                if ip_address not in seen_assets:
                    seen_assets.add(ip_address)
                    result.assets.append(CanonicalAsset(
                        raw_id=ip_address,
                        asset_type=NodeType.endpoint,
                        ip_address=ip_address,
                    ))

                key = (actor_email, ip_address)
                if key in seen:
                    continue
                seen.add(key)

                result.connections.append(CanonicalConnection(
                    source_raw_id=actor_email,
                    target_raw_id=ip_address,
                    edge_type=EdgeType.https,
                    is_bidirectional=False,
                ))
            except Exception as exc:
                result.errors.append(f"Row {i}: {exc}")

        return result

    # ------------------------------------------------------------------
    # JSON (Google Admin SDK Reports API)
    # ------------------------------------------------------------------

    def _parse_json(self, content: str) -> ParseResult:
        result = ParseResult()
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            result.errors.append(f"JSON parse error: {exc}")
            return result

        # Accept {"items": [...]} wrapper or bare list
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            items = data.get("items") or []
        else:
            result.errors.append("Unexpected JSON structure: expected object or array")
            return result

        seen: set[tuple[str, str]] = set()
        seen_assets: set[str] = set()

        for i, item in enumerate(items):
            if not isinstance(item, dict):
                continue
            try:
                actor = item.get("actor") or {}
                actor_email = (actor.get("email") or "").strip()
                if not actor_email:
                    continue

                events = item.get("events") or []
                for event in events:
                    if not isinstance(event, dict):
                        continue

                    event_name = (event.get("name") or "").strip().lower()
                    if event_name != "login_success":
                        continue

                    # Extract ip_address from parameters list
                    ip_address = ""
                    parameters = event.get("parameters") or []
                    for param in parameters:
                        if not isinstance(param, dict):
                            continue
                        if (param.get("name") or "").strip().lower() == "ip_address":
                            ip_address = (param.get("value") or "").strip()
                            break

                    if not ip_address:
                        continue

                    # Emit endpoint asset for each unique source IP
                    if ip_address not in seen_assets:
                        seen_assets.add(ip_address)
                        result.assets.append(CanonicalAsset(
                            raw_id=ip_address,
                            asset_type=NodeType.endpoint,
                            ip_address=ip_address,
                        ))

                    key = (actor_email, ip_address)
                    if key in seen:
                        continue
                    seen.add(key)

                    result.connections.append(CanonicalConnection(
                        source_raw_id=actor_email,
                        target_raw_id=ip_address,
                        edge_type=EdgeType.https,
                        is_bidirectional=False,
                    ))
            except Exception as exc:
                result.errors.append(f"Item {i}: {exc}")

        return result
