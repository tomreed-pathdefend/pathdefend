"""
Cisco Meraki Dashboard — collector tool.

Auth: X-Cisco-Meraki-API-Key header.
Fetches appliance traffic events for the configured network.

Output columns match CiscoMerakiParser.DETECT_HEADERS:
  timestamp, src_ip, src_mac, dst_ip, dst_port, protocol, disposition, ssid
"""

from __future__ import annotations
import csv
import io
import logging

import requests

from .base import BaseTool, CollectionResult, ToolError

logger = logging.getLogger("pathdefend.collector.cisco_meraki")

_BASE_URL = "https://api.meraki.com/api/v1"
_PAGE_SIZE = 1000
_DEFAULT_MAX_ROWS = 5000


def _headers(api_key: str) -> dict:
    return {"X-Cisco-Meraki-API-Key": api_key}


def _fetch_events(
    api_key: str, network_id: str, max_rows: int
) -> list[dict]:
    """Fetch appliance firewall events, following Link header pagination."""
    hdrs = _headers(api_key)
    url = (
        f"{_BASE_URL}/networks/{network_id}/events"
        f"?productType=appliance&perPage={_PAGE_SIZE}"
    )
    events: list[dict] = []

    while url and len(events) < max_rows:
        resp = requests.get(url, headers=hdrs, timeout=60)
        if resp.status_code == 404:
            raise ToolError(
                f"Network ID '{network_id}' not found — check cisco_meraki.network_id"
            )
        if resp.status_code != 200:
            raise ToolError(
                f"Meraki API HTTP {resp.status_code}: {resp.text[:300]}"
            )

        body = resp.json()
        page_events = body.get("events", [])
        events.extend(page_events)

        # Follow Link: <url>; rel=next
        link = resp.headers.get("Link", "")
        next_url = None
        for part in link.split(","):
            part = part.strip()
            if 'rel="next"' in part:
                next_url = part.split(";")[0].strip().strip("<>")
                break
        url = next_url

    return events[:max_rows]


def _events_to_csv(events: list[dict]) -> str:
    fieldnames = [
        "timestamp", "src_ip", "src_mac", "dst_ip",
        "dst_port", "protocol", "disposition", "ssid",
    ]
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=fieldnames)
    writer.writeheader()

    for ev in events:
        data = ev.get("eventData", {})
        writer.writerow({
            "timestamp":   ev.get("occurredAt", ""),
            "src_ip":      data.get("src_ip", ""),
            "src_mac":     data.get("src_mac", ""),
            "dst_ip":      data.get("dst_ip", ""),
            "dst_port":    data.get("dst_port", ""),
            "protocol":    data.get("protocol", ""),
            "disposition": data.get("disposition", ""),
            "ssid":        data.get("ssid", ""),
        })

    return out.getvalue()


class CiscoMerakiTool(BaseTool):
    SLUG = "cisco_meraki"

    def _cfg(self):
        return (
            self.config["api_key"],
            self.config["network_id"],
            int(self.config.get("max_rows", _DEFAULT_MAX_ROWS)),
        )

    def test(self) -> tuple[bool, str]:
        try:
            api_key, network_id, _ = self._cfg()
            hdrs = _headers(api_key)
            resp = requests.get(
                f"{_BASE_URL}/networks/{network_id}/events"
                f"?productType=appliance&perPage=1",
                headers=hdrs,
                timeout=15,
            )
            if resp.status_code == 200:
                events = resp.json().get("events", [])
                return True, f"connected ({len(events)} events on first page)"
            elif resp.status_code == 404:
                return False, f"network_id '{network_id}' not found"
            return False, f"HTTP {resp.status_code}: {resp.text[:200]}"
        except ToolError as exc:
            return False, str(exc)
        except Exception as exc:
            return False, str(exc)

    def collect(self) -> list[CollectionResult]:
        try:
            api_key, network_id, max_rows = self._cfg()
            logger.info(f"[cisco_meraki] Fetching events (max {max_rows})...")
            events = _fetch_events(api_key, network_id, max_rows)
            csv_content = _events_to_csv(events)
            logger.info(f"[cisco_meraki] Collected {len(events)} events")
            return [CollectionResult(
                tool_slug=self.SLUG,
                parser_slug="cisco_meraki",
                content=csv_content,
                content_type="text/csv",
                upload_name="Cisco Meraki Network Events",
                row_count=len(events),
            )]
        except ToolError:
            raise
        except Exception as exc:
            raise ToolError(f"cisco_meraki collection failed: {exc}") from exc
