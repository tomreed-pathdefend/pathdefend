"""
Qualys VM — collector tool.

Auth: HTTP Basic authentication.
Fetches the most recently completed vulnerability scan as CSV.

Output columns match QualysParser.DETECT_HEADERS:
  IP, QID, Title, Severity, CVE ID, CVSS, Category
  (plus DNS column used by parser for hostname)
"""

from __future__ import annotations
import logging
import time

import requests
from requests.auth import HTTPBasicAuth

from .base import BaseTool, CollectionResult, ToolError

logger = logging.getLogger("pathdefend.collector.qualys")

_SCANS_ENDPOINT = "/api/2.0/fo/scan/"
_EXPORT_POLL_RETRIES = 30
_EXPORT_POLL_WAIT = 5  # seconds between status checks


def _auth(username: str, password: str) -> HTTPBasicAuth:
    return HTTPBasicAuth(username, password)


def _qualys_headers() -> dict:
    return {
        "X-Requested-With": "PathDefend Collector",
        "Content-Type": "application/x-www-form-urlencoded",
    }


def _list_scans(base_url: str, auth: HTTPBasicAuth) -> list[dict]:
    """List all Qualys scans. Returns list of scan dicts."""
    resp = requests.post(
        f"{base_url}{_SCANS_ENDPOINT}",
        auth=auth,
        headers=_qualys_headers(),
        data={"action": "list", "state": "Finished"},
        timeout=30,
    )
    if resp.status_code == 401:
        raise ToolError(
            "Qualys 401 Unauthorized — check qualys.username and qualys.password"
        )
    if resp.status_code != 200:
        raise ToolError(
            f"Qualys scans list HTTP {resp.status_code}: {resp.text[:300]}"
        )

    # Qualys returns XML — parse for scan references
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(resp.text)
    except ET.ParseError as exc:
        raise ToolError(f"Failed to parse Qualys XML response: {exc}")

    scans = []
    for scan in root.iter("SCAN"):
        ref = scan.findtext("REF", "")
        status = scan.findtext("STATUS/STATE", "")
        launch_date = scan.findtext("LAUNCH_DATETIME", "")
        title = scan.findtext("TITLE", "")
        if ref:
            scans.append({
                "ref": ref,
                "status": status,
                "launch_date": launch_date,
                "title": title,
            })

    return scans


def _fetch_csv_export(
    base_url: str, auth: HTTPBasicAuth, scan_ref: str
) -> str:
    """Fetch scan results as CSV v2 format."""
    # Request export
    resp = requests.post(
        f"{base_url}{_SCANS_ENDPOINT}",
        auth=auth,
        headers=_qualys_headers(),
        data={
            "action": "fetch",
            "scan_ref": scan_ref,
            "output_format": "csv_v2",
            "mode": "extended",
        },
        timeout=120,
    )
    if resp.status_code != 200:
        raise ToolError(
            f"Qualys scan fetch HTTP {resp.status_code}: {resp.text[:300]}"
        )

    # If response is CSV already, return it
    content_type = resp.headers.get("Content-Type", "")
    if "text/csv" in content_type or resp.text.startswith('"IP"') or resp.text.startswith("IP,"):
        return resp.text

    # If XML (async export), poll for completion
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(resp.text)
        # Check for async export ID
        export_id = root.findtext(".//EXPORT_SCAN_ID") or root.findtext(".//ID")
    except ET.ParseError:
        # Treat as direct CSV
        return resp.text

    if export_id:
        # Poll for completion
        for _ in range(_EXPORT_POLL_RETRIES):
            time.sleep(_EXPORT_POLL_WAIT)
            poll_resp = requests.post(
                f"{base_url}/api/2.0/fo/scan/export/",
                auth=auth,
                headers=_qualys_headers(),
                data={"action": "fetch", "id": export_id},
                timeout=60,
            )
            if "text/csv" in poll_resp.headers.get("Content-Type", ""):
                return poll_resp.text
        raise ToolError(
            f"Qualys export {export_id} did not complete after "
            f"{_EXPORT_POLL_RETRIES * _EXPORT_POLL_WAIT}s"
        )

    return resp.text


class QualysTool(BaseTool):
    SLUG = "qualys"

    def _cfg(self):
        return (
            self.config.get("url", "https://qualysapi.qualys.com").rstrip("/"),
            self.config["username"],
            self.config["password"],
        )

    def test(self) -> tuple[bool, str]:
        try:
            base_url, username, password = self._cfg()
            auth = _auth(username, password)
            scans = _list_scans(base_url, auth)
            finished = [s for s in scans if s["status"] in ("Finished", "Completed")]
            return True, f"{len(finished)} completed scans found"
        except ToolError as exc:
            return False, str(exc)
        except Exception as exc:
            return False, str(exc)

    def collect(self) -> list[CollectionResult]:
        try:
            base_url, username, password = self._cfg()
            auth = _auth(username, password)

            logger.info("[qualys] Listing scans...")
            scans = _list_scans(base_url, auth)

            finished = [
                s for s in scans
                if s["status"] in ("Finished", "Completed")
            ]
            if not finished:
                raise ToolError("No completed Qualys scans found")

            # Use most recently launched
            latest = sorted(
                finished,
                key=lambda s: s.get("launch_date", ""),
                reverse=True,
            )[0]
            logger.info(
                f"[qualys] Fetching CSV for scan '{latest['title']}' "
                f"({latest['ref']})..."
            )

            csv_content = _fetch_csv_export(base_url, auth, latest["ref"])
            row_count = max(0, csv_content.count("\n") - 1)
            logger.info(f"[qualys] Collected {row_count} vulnerability records")

            return [CollectionResult(
                tool_slug=self.SLUG,
                parser_slug="qualys",
                content=csv_content,
                content_type="text/csv",
                upload_name="Qualys VM Vulnerabilities",
                row_count=row_count,
            )]

        except ToolError:
            raise
        except Exception as exc:
            raise ToolError(f"qualys collection failed: {exc}") from exc
