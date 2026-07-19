"""
Microsoft Defender for Endpoint — collector tool.

Auth: Azure AD app registration, OAuth2 client credentials flow.
Required permission: Machine.Read.All (Application).

Output columns match DefenderEndpointParser.DETECT_HEADERS:
  DeviceId, DeviceName, OSPlatform, OSVersion, RiskScore, ExposureLevel,
  PublicIP, MachineGroup, Tags, InternalIP
"""

from __future__ import annotations
import csv
import io
import logging

import requests

from .base import BaseTool, CollectionResult, ToolError

logger = logging.getLogger("pathdefend.collector.defender_endpoint")

_TOKEN_URL = "https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
_MACHINES_URL = "https://api.securitycenter.microsoft.com/api/machines"
_SCOPE = "https://api.securitycenter.microsoft.com/.default"
_PAGE_SIZE = 500


def _get_token(tenant_id: str, client_id: str, client_secret: str) -> str:
    url = _TOKEN_URL.format(tenant_id=tenant_id)
    resp = requests.post(
        url,
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
            "scope": _SCOPE,
        },
        timeout=30,
    )
    if resp.status_code != 200:
        raise ToolError(
            f"Token request failed HTTP {resp.status_code}: {resp.text[:300]}"
        )
    return resp.json()["access_token"]


def _fetch_machines(token: str) -> list[dict]:
    machines: list[dict] = []
    url = f"{_MACHINES_URL}?$top={_PAGE_SIZE}"
    headers = {"Authorization": f"Bearer {token}"}

    while url:
        resp = requests.get(url, headers=headers, timeout=60)
        if resp.status_code != 200:
            raise ToolError(
                f"Machines API HTTP {resp.status_code}: {resp.text[:300]}"
            )
        body = resp.json()
        machines.extend(body.get("value", []))
        url = body.get("@odata.nextLink")

    return machines


def _machines_to_csv(machines: list[dict]) -> str:
    headers = [
        "DeviceId", "DeviceName", "OSPlatform", "OSVersion",
        "RiskScore", "ExposureLevel", "PublicIP", "MachineGroup",
        "Tags", "InternalIP",
    ]
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=headers)
    writer.writeheader()

    for m in machines:
        tags = m.get("machineTags") or []
        writer.writerow({
            "DeviceId":      m.get("id", ""),
            "DeviceName":    m.get("computerDnsName", ""),
            "OSPlatform":    m.get("osPlatform", ""),
            "OSVersion":     m.get("version", ""),
            "RiskScore":     m.get("riskScore", ""),
            "ExposureLevel": m.get("exposureLevel", ""),
            "PublicIP":      m.get("publicIp", "") or "",
            "MachineGroup":  m.get("rbacGroupName", "") or "",
            "Tags":          ",".join(tags),
            "InternalIP":    m.get("lastIpAddress", "") or "",
        })

    return out.getvalue()


class DefenderEndpointTool(BaseTool):
    SLUG = "defender_endpoint"

    def _creds(self):
        cfg = self.config
        return cfg["tenant_id"], cfg["client_id"], cfg["client_secret"]

    def test(self) -> tuple[bool, str]:
        try:
            tenant_id, client_id, client_secret = self._creds()
            token = _get_token(tenant_id, client_id, client_secret)
            resp = requests.get(
                f"{_MACHINES_URL}?$top=1",
                headers={"Authorization": f"Bearer {token}"},
                timeout=30,
            )
            if resp.status_code != 200:
                return False, f"HTTP {resp.status_code}: {resp.text[:200]}"
            count = resp.json().get("@odata.count")
            label = f"{count} devices found" if count is not None else "connected"
            return True, label
        except ToolError as exc:
            return False, str(exc)
        except Exception as exc:
            return False, str(exc)

    def collect(self) -> list[CollectionResult]:
        try:
            tenant_id, client_id, client_secret = self._creds()
            logger.info("[defender_endpoint] Authenticating...")
            token = _get_token(tenant_id, client_id, client_secret)
            logger.info("[defender_endpoint] Fetching machines...")
            machines = _fetch_machines(token)
            csv_content = _machines_to_csv(machines)
            logger.info(f"[defender_endpoint] Collected {len(machines)} devices")
            return [CollectionResult(
                tool_slug=self.SLUG,
                parser_slug="defender_endpoint",
                content=csv_content,
                content_type="text/csv",
                upload_name=f"Defender Endpoint",
                row_count=len(machines),
            )]
        except ToolError:
            raise
        except Exception as exc:
            raise ToolError(f"defender_endpoint collection failed: {exc}") from exc
