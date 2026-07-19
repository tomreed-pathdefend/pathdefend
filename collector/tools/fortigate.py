"""
Fortinet FortiGate — collector tool.

Auth: REST API token (Bearer header).
The Collector machine must be able to reach the FortiGate management IP.

log_type options:
  "traffic" — forward traffic logs → CanonicalConnection in PathDefend
  "utm"     — IPS/UTM alert logs → CanonicalAlert in PathDefend
  "both"    — two separate uploads (traffic first, then utm)

Output columns match FortiGateParser.DETECT_HEADERS:
  srcip, dstip, srcintf, dstintf, action, policyid
  (plus additional traffic/UTM fields detected at parse time)
"""

from __future__ import annotations
import csv
import io
import logging
from datetime import datetime, timedelta, timezone

import requests

from .base import BaseTool, CollectionResult, ToolError

logger = logging.getLogger("pathdefend.collector.fortigate")

_DEFAULT_MAX_ROWS = 5000

# Traffic log columns (backend parser checks for sentbyte/rcvdbyte)
_TRAFFIC_FIELDS = [
    "date", "time", "srcip", "srcport", "srcintf",
    "dstip", "dstport", "dstintf", "action", "policyid",
    "service", "app", "sentbyte", "rcvdbyte", "duration",
]

# UTM/IPS log columns (backend parser checks for attack/msg)
_UTM_FIELDS = [
    "date", "time", "srcip", "srcport", "srcintf",
    "dstip", "dstport", "dstintf", "action", "policyid",
    "attack", "msg", "severity", "catdesc", "ref",
]


def _headers(api_token: str) -> dict:
    return {"Authorization": f"Bearer {api_token}"}


def _fetch_logs(
    host: str,
    api_token: str,
    log_path: str,
    max_rows: int,
    verify_ssl: bool,
) -> list[dict]:
    """
    Fetch logs from the FortiGate REST API.
    Returns a list of log entry dicts.
    """
    url = f"https://{host}/api/v2/log/{log_path}"
    hdrs = _headers(api_token)

    rows: list[dict] = []
    rows_per_page = min(max_rows, 1000)
    start = 0

    while len(rows) < max_rows:
        try:
            resp = requests.get(
                url,
                headers=hdrs,
                params={"rows": rows_per_page, "start": start},
                verify=verify_ssl,
                timeout=60,
            )
        except requests.exceptions.SSLError:
            raise ToolError(
                f"SSL error connecting to FortiGate at {host}. "
                "Set fortigate.verify_ssl: false if using a self-signed cert."
            )
        except requests.exceptions.ConnectionError:
            raise ToolError(
                f"Cannot connect to FortiGate at {host}:443. "
                "Check that the Collector machine's IP is in the Trusted Hosts list."
            )

        if resp.status_code == 401:
            raise ToolError(
                "FortiGate returned 401 Unauthorized. "
                "Check fortigate.api_token and Trusted Hosts."
            )
        if resp.status_code != 200:
            raise ToolError(
                f"FortiGate API HTTP {resp.status_code}: {resp.text[:300]}"
            )

        body = resp.json()
        results = body.get("results", [])
        if not results:
            break

        rows.extend(results)
        start += len(results)

        if len(results) < rows_per_page:
            break  # last page

    return rows[:max_rows]


def _traffic_to_csv(rows: list[dict]) -> str:
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=_TRAFFIC_FIELDS, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({f: row.get(f, "") for f in _TRAFFIC_FIELDS})
    return out.getvalue()


def _utm_to_csv(rows: list[dict]) -> str:
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=_UTM_FIELDS, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({f: row.get(f, "") for f in _UTM_FIELDS})
    return out.getvalue()


class FortiGateTool(BaseTool):
    SLUG = "fortigate"

    def _cfg(self):
        return (
            self.config["host"],
            self.config["api_token"],
            self.config.get("verify_ssl", False),
            self.config.get("log_type", "traffic"),
            int(self.config.get("max_rows", _DEFAULT_MAX_ROWS)),
        )

    def test(self) -> tuple[bool, str]:
        try:
            host, api_token, verify_ssl, _, _ = self._cfg()
            hdrs = _headers(api_token)
            resp = requests.get(
                f"https://{host}/api/v2/log/traffic/forward",
                headers=hdrs,
                params={"rows": 1},
                verify=verify_ssl,
                timeout=15,
            )
            if resp.status_code == 200:
                count = len(resp.json().get("results", []))
                return True, f"connected ({count} entries on first page)"
            elif resp.status_code == 401:
                return False, "401 Unauthorized — check api_token and Trusted Hosts"
            return False, f"HTTP {resp.status_code}: {resp.text[:200]}"
        except requests.exceptions.SSLError:
            return False, "SSL error — try setting verify_ssl: false"
        except requests.exceptions.ConnectionError:
            return False, f"connection refused — check host IP and Trusted Hosts"
        except ToolError as exc:
            return False, str(exc)
        except Exception as exc:
            return False, str(exc)

    def collect(self) -> list[CollectionResult]:
        try:
            host, api_token, verify_ssl, log_type, max_rows = self._cfg()
            results: list[CollectionResult] = []

            if log_type in ("traffic", "both"):
                logger.info(f"[fortigate] Fetching traffic logs (max {max_rows})...")
                rows = _fetch_logs(
                    host, api_token,
                    "traffic/forward", max_rows, verify_ssl,
                )
                csv_content = _traffic_to_csv(rows)
                logger.info(f"[fortigate] Collected {len(rows)} traffic log entries")
                results.append(CollectionResult(
                    tool_slug=self.SLUG,
                    parser_slug="fortigate",
                    content=csv_content,
                    content_type="text/csv",
                    upload_name="FortiGate Traffic Logs",
                    row_count=len(rows),
                ))

            if log_type in ("utm", "both"):
                logger.info(f"[fortigate] Fetching UTM/IPS logs (max {max_rows})...")
                rows = _fetch_logs(
                    host, api_token,
                    "utm/ips", max_rows, verify_ssl,
                )
                csv_content = _utm_to_csv(rows)
                logger.info(f"[fortigate] Collected {len(rows)} UTM/IPS entries")
                results.append(CollectionResult(
                    tool_slug=self.SLUG,
                    parser_slug="fortigate",
                    content=csv_content,
                    content_type="text/csv",
                    upload_name="FortiGate UTM/IPS Logs",
                    row_count=len(rows),
                ))

            return results

        except ToolError:
            raise
        except Exception as exc:
            raise ToolError(f"fortigate collection failed: {exc}") from exc
