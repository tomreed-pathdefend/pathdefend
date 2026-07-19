"""
Tenable.io / on-premise Nessus — collector tool.

Auth: X-ApiKeys header (accessKey + secretKey).
Works against both Tenable.io (cloud.tenable.com) and on-prem Nessus.

Output columns match TenableParser.DETECT_HEADERS (note: spaces in names):
  Plugin ID, CVE, CVSS v3.0 Base Score, CVSS v2.0 Base Score, Risk,
  Host, Port, Name, Plugin Output, IPAddress
"""

from __future__ import annotations
import csv
import io
import logging

import requests

from .base import BaseTool, CollectionResult, ToolError

logger = logging.getLogger("pathdefend.collector.tenable")


def _headers(access_key: str, secret_key: str) -> dict:
    return {"X-ApiKeys": f"accessKey={access_key};secretKey={secret_key}"}


def _is_cloud(url: str) -> bool:
    return "cloud.tenable.com" in url.lower()


# ---------------------------------------------------------------------------
# Tenable.io cloud path
# ---------------------------------------------------------------------------

def _fetch_cloud(base_url: str, hdrs: dict) -> list[dict]:
    """
    Fetch all asset vulnerabilities from Tenable.io.
    Returns a flat list of vuln dicts with asset context included.
    """
    vulns: list[dict] = []
    chunk_size = 5000
    params = {
        "num_assets": chunk_size,
        "date_range": 90,  # last 90 days
    }

    resp = requests.get(
        f"{base_url}/workbenches/assets/vulnerabilities",
        headers=hdrs,
        params=params,
        timeout=120,
    )
    if resp.status_code != 200:
        raise ToolError(
            f"Tenable API HTTP {resp.status_code}: {resp.text[:300]}"
        )

    for asset in resp.json().get("assets", []):
        host = asset.get("hostname") or asset.get("fqdn") or ""
        ip = asset.get("ipv4") or ""
        if isinstance(ip, list):
            ip = ip[0] if ip else ""
        if isinstance(host, list):
            host = host[0] if host else ""

        for vuln in asset.get("vulnerabilities", []):
            vulns.append({
                "host": host,
                "ip": ip,
                "plugin_id": str(vuln.get("plugin_id", "")),
                "plugin_name": vuln.get("plugin_name", ""),
                "severity": vuln.get("severity", ""),
                "cvss_v3": "",
                "cvss_v2": "",
                "cve": "",
                "port": str(vuln.get("port", "")),
                "plugin_output": "",
            })

    return vulns


def _fetch_cloud_vuln_details(
    base_url: str, hdrs: dict, plugin_ids: list[str]
) -> dict[str, dict]:
    """Fetch CVE and CVSS details for a batch of plugin IDs."""
    if not plugin_ids:
        return {}
    # Fetch plugin details in batches of 100
    details: dict[str, dict] = {}
    batch_size = 100
    for i in range(0, len(plugin_ids), batch_size):
        batch = plugin_ids[i : i + batch_size]
        try:
            resp = requests.post(
                f"{base_url}/workbenches/vulnerabilities/info",
                headers=hdrs,
                json={"plugin_ids": [int(p) for p in batch if p.isdigit()]},
                timeout=60,
            )
            if resp.status_code == 200:
                for item in resp.json().get("info", []):
                    pid = str(item.get("plugin_id", ""))
                    attrs = item.get("attributes", {})
                    cves = attrs.get("cve", [])
                    details[pid] = {
                        "cve": ",".join(cves) if isinstance(cves, list) else str(cves),
                        "cvss_v3": str(attrs.get("cvss3_base_score", "")),
                        "cvss_v2": str(attrs.get("cvss_base_score", "")),
                    }
        except Exception:
            pass  # details are best-effort
    return details


# ---------------------------------------------------------------------------
# On-prem Nessus path
# ---------------------------------------------------------------------------

def _fetch_nessus(base_url: str, hdrs: dict) -> str:
    """
    Fetch vulnerability data from on-prem Nessus.
    Returns raw CSV content from the most recent completed scan.
    """
    resp = requests.get(
        f"{base_url}/scans",
        headers=hdrs,
        verify=False,  # on-prem appliances often have self-signed certs
        timeout=30,
    )
    if resp.status_code != 200:
        raise ToolError(
            f"Nessus scans list HTTP {resp.status_code}: {resp.text[:300]}"
        )

    scans = resp.json().get("scans") or []
    completed = [s for s in scans if s.get("status") == "completed"]
    if not completed:
        raise ToolError("No completed Nessus scans found")

    # Use the most recently completed scan
    latest = sorted(completed, key=lambda s: s.get("last_modification_date", 0))[-1]
    scan_id = latest["id"]

    # Request CSV export
    export_resp = requests.post(
        f"{base_url}/scans/{scan_id}/export",
        headers=hdrs,
        json={"format": "csv"},
        verify=False,
        timeout=30,
    )
    if export_resp.status_code not in (200, 201):
        raise ToolError(
            f"Nessus export request HTTP {export_resp.status_code}"
        )

    file_id = export_resp.json().get("file")
    if not file_id:
        raise ToolError("Nessus export did not return a file ID")

    # Poll until ready
    import time
    for _ in range(30):
        status_resp = requests.get(
            f"{base_url}/scans/{scan_id}/export/{file_id}/status",
            headers=hdrs,
            verify=False,
            timeout=10,
        )
        if status_resp.json().get("status") == "ready":
            break
        time.sleep(3)
    else:
        raise ToolError("Nessus export timed out waiting for ready status")

    download_resp = requests.get(
        f"{base_url}/scans/{scan_id}/export/{file_id}/download",
        headers=hdrs,
        verify=False,
        timeout=120,
    )
    return download_resp.text


# ---------------------------------------------------------------------------
# CSV builder
# ---------------------------------------------------------------------------

_SEVERITY_MAP = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "None",
    "informational": "None",
    "4": "Critical",
    "3": "High",
    "2": "Medium",
    "1": "Low",
    "0": "None",
}

_HEADERS = [
    "Plugin ID", "CVE", "CVSS v3.0 Base Score", "CVSS v2.0 Base Score",
    "Risk", "Host", "Port", "Name", "Plugin Output", "IPAddress",
]


def _vulns_to_csv(vulns: list[dict], details: dict[str, dict]) -> str:
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=_HEADERS)
    writer.writeheader()

    for v in vulns:
        pid = v.get("plugin_id", "")
        d = details.get(pid, {})
        sev_raw = str(v.get("severity", "")).lower()
        writer.writerow({
            "Plugin ID":             pid,
            "CVE":                   d.get("cve") or v.get("cve", ""),
            "CVSS v3.0 Base Score":  d.get("cvss_v3") or v.get("cvss_v3", ""),
            "CVSS v2.0 Base Score":  d.get("cvss_v2") or v.get("cvss_v2", ""),
            "Risk":                  _SEVERITY_MAP.get(sev_raw, "Medium"),
            "Host":                  v.get("host", ""),
            "Port":                  v.get("port", ""),
            "Name":                  v.get("plugin_name", ""),
            "Plugin Output":         v.get("plugin_output", ""),
            "IPAddress":             v.get("ip", ""),
        })

    return out.getvalue()


class TenableTool(BaseTool):
    SLUG = "tenable"

    def _cfg(self):
        return (
            self.config["access_key"],
            self.config["secret_key"],
            self.config.get("url", "https://cloud.tenable.com").rstrip("/"),
        )

    def test(self) -> tuple[bool, str]:
        try:
            access_key, secret_key, base_url = self._cfg()
            hdrs = _headers(access_key, secret_key)
            verify = _is_cloud(base_url)
            endpoint = f"{base_url}/assets" if _is_cloud(base_url) else f"{base_url}/scans"
            resp = requests.get(
                endpoint, headers=hdrs, verify=verify, timeout=15
            )
            if resp.status_code == 200:
                if _is_cloud(base_url):
                    count = resp.json().get("total", "?")
                    return True, f"{count} assets found"
                else:
                    scans = resp.json().get("scans") or []
                    return True, f"{len(scans)} scans found"
            return False, f"HTTP {resp.status_code}: {resp.text[:200]}"
        except ToolError as exc:
            return False, str(exc)
        except Exception as exc:
            return False, str(exc)

    def collect(self) -> list[CollectionResult]:
        try:
            access_key, secret_key, base_url = self._cfg()
            hdrs = _headers(access_key, secret_key)

            if _is_cloud(base_url):
                logger.info("[tenable] Fetching cloud vulnerabilities...")
                vulns = _fetch_cloud(base_url, hdrs)
                plugin_ids = list({v["plugin_id"] for v in vulns if v["plugin_id"]})
                logger.info(f"[tenable] Fetching details for {len(plugin_ids)} plugins...")
                details = _fetch_cloud_vuln_details(base_url, hdrs, plugin_ids)
                csv_content = _vulns_to_csv(vulns, details)
            else:
                logger.info("[tenable] Fetching on-prem Nessus CSV...")
                csv_content = _fetch_nessus(base_url, hdrs)
                details = {}
                vulns = []

            row_count = max(0, csv_content.count("\n") - 1)
            logger.info(f"[tenable] Collected {row_count} vulnerability records")

            return [CollectionResult(
                tool_slug=self.SLUG,
                parser_slug="tenable",
                content=csv_content,
                content_type="text/csv",
                upload_name="Tenable Vulnerabilities",
                row_count=row_count,
            )]

        except ToolError:
            raise
        except Exception as exc:
            raise ToolError(f"tenable collection failed: {exc}") from exc
