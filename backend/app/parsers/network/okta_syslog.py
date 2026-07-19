"""
Okta System Log — Authentication Events parser.

Ingests a JSON array export from the Okta System Log API.  Only successful
user authentication and session events are processed:

  user.session.start               → EdgeType.https
  user.authentication.sso          → EdgeType.https
  user.authentication.auth_via_AD  → EdgeType.ldap
  user.authentication.auth_via_radius → EdgeType.api
  user.authentication.*            → EdgeType.https  (catch-all)

source_raw_id = client.ipAddress  (non-empty), else actor.id
target_raw_id = target[0].id       (if target list non-empty), else actor.id + "_session"

Each unique (source_raw_id, target_raw_id, edge_type) triple is emitted
once as a CanonicalConnection.
"""

from __future__ import annotations

import json

from ..base import BaseParser, ParseResult
from app.parsers.schema import CanonicalAsset, CanonicalConnection, EdgeType, NodeType


# ---------------------------------------------------------------------------
# eventType → EdgeType
# ---------------------------------------------------------------------------

_EXACT_EVENT_TYPE_MAP: dict[str, EdgeType] = {
    "user.session.start":                    EdgeType.https,
    "user.authentication.sso":               EdgeType.https,
    "user.authentication.auth_via_ad":       EdgeType.ldap,
    "user.authentication.auth_via_radius":   EdgeType.api,
}

_AUTH_PREFIX = "user.authentication."
_SESSION_PREFIX = "user.session."


def _edge_for_event_type(event_type: str) -> EdgeType | None:
    """
    Return an EdgeType for a supported event type, or None to skip.
    Matching is case-insensitive for the exact map lookup.
    """
    et = event_type.strip().lower()

    exact = _EXACT_EVENT_TYPE_MAP.get(et)
    if exact is not None:
        return exact

    # Any other user.authentication.* falls back to https
    if et.startswith(_AUTH_PREFIX):
        return EdgeType.https

    # user.session.start is already in the exact map; other session events skipped
    return None


class OktaSyslogParser(BaseParser):
    PRODUCT_NAME = "Okta System Log — Authentication Events"
    PRODUCT_SLUG = "okta_syslog"
    DATA_TYPES   = ["assets", "connections"]
    FORMATS      = ["json"]
    DETECT_HEADERS = [
        "eventType",
        "actor",
        "target",
        "client",
        "outcome",
        "published",
    ]

    @classmethod
    def detect(cls, content: str, fmt: str) -> float:
        if fmt != "json":
            return 0.0
        first_chunk = content[:4096].lower()
        matched = sum(1 for h in cls.DETECT_HEADERS if h.lower() in first_chunk)
        return matched / len(cls.DETECT_HEADERS)

    def parse(self, content: str, fmt: str) -> ParseResult:
        result = ParseResult()

        try:
            events = json.loads(content)
        except json.JSONDecodeError as exc:
            result.errors.append(f"JSON parse error: {exc}")
            return result

        if not isinstance(events, list):
            result.errors.append("Expected a JSON array at the top level")
            return result

        seen: set[tuple[str, str, EdgeType]] = set()
        seen_assets: set[str] = set()

        for i, event in enumerate(events):
            try:
                if not isinstance(event, dict):
                    continue

                # Filter on outcome.result == SUCCESS (case-insensitive)
                outcome = event.get("outcome") or {}
                result_val = (outcome.get("result") or "").strip().upper()
                if result_val != "SUCCESS":
                    continue

                event_type = (event.get("eventType") or "").strip()
                edge_type = _edge_for_event_type(event_type)
                if edge_type is None:
                    continue

                # source: client.ipAddress else actor.id
                client = event.get("client") or {}
                client_ip = (client.get("ipAddress") or "").strip()
                actor = event.get("actor") or {}
                actor_id = (actor.get("id") or "").strip()

                source_raw_id = client_ip if client_ip else actor_id
                if not source_raw_id:
                    continue

                # Emit endpoint asset for each unique client IP
                if client_ip and client_ip not in seen_assets:
                    seen_assets.add(client_ip)
                    result.assets.append(CanonicalAsset(
                        raw_id=client_ip,
                        asset_type=NodeType.endpoint,
                        ip_address=client_ip,
                    ))

                # target: target[0].id else actor.id + "_session"
                targets = event.get("target") or []
                if targets and isinstance(targets, list) and isinstance(targets[0], dict):
                    target_raw_id = (targets[0].get("id") or "").strip()
                else:
                    target_raw_id = ""

                if not target_raw_id:
                    target_raw_id = actor_id + "_session"

                if not target_raw_id:
                    continue

                # Deduplicate
                key = (source_raw_id, target_raw_id, edge_type)
                if key in seen:
                    continue
                seen.add(key)

                result.connections.append(CanonicalConnection(
                    source_raw_id=source_raw_id,
                    target_raw_id=target_raw_id,
                    edge_type=edge_type,
                    is_bidirectional=False,
                ))

            except Exception as exc:
                result.errors.append(f"Event {i}: {exc}")

        return result
