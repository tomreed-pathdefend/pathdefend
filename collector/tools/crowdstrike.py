"""
CrowdStrike Falcon — collector tool.

Auth: OAuth2 client credentials (client_id + client_secret).
Two API calls: device query (IDs) then device entity batch (details).

Output columns match CrowdStrikeParser.DETECT_HEADERS:
  device_id, hostname, platform_name, external_ip, machine_domain,
  os_version, local_ip, status, tags, groups
"""

from __future__ import annotations
import csv
import io
import logging

import requests

from .base import BaseTool, CollectionResult, ToolError

logger = logging.getLogger("pathdefend.collector.crowdstrike")

_QUERY_LIMIT = 500
_ENTITY_BATCH = 100


def _get_token(base_url: str, client_id: str, client_secret: str) -> str:
    resp = requests.post(
        f"{base_url}/oauth2/token",
        data={"client_id": client_id, "client_secret": client_secret},
        timeout=30,
    )
    if resp.status_code not in (200, 201):
        raise ToolError(
            f"CrowdStrike OAuth failed HTTP {resp.status_code}: {resp.text[:300]}"
        )
    return resp.json()["access_token"]


def _fetch_device_ids(base_url: str, token: str) -> list[str]:
    ids: list[str] = []
    offset = 0
    hdrs = {"Authorization": f"Bearer {token}"}

    while True:
        resp = requests.get(
            f"{base_url}/devices/queries/devices/v1",
            headers=hdrs,
            params={"limit": _QUERY_LIMIT, "offset": offset},
            timeout=60,
        )
        if resp.status_code != 200:
            raise ToolError(
                f"Device query HTTP {resp.status_code}: {resp.text[:300]}"
            )
        body = resp.json()
        resources = body.get("resources", [])
        ids.extend(resources)

        meta = body.get("meta", {}).get("pagination", {})
        total = meta.get("total", 0)
        offset += len(resources)
        if offset >= total or not resources:
            break

    return ids


def _fetch_device_entities(
    base_url: str, token: str, ids: list[str]
) -> list[dict]:
    devices: list[dict] = []
    hdrs = {"Authorization": f"Bearer {token}"}

    for i in range(0, len(ids), _ENTITY_BATCH):
        batch = ids[i : i + _ENTITY_BATCH]
        resp = requests.post(
            f"{base_url}/devices/entities/devices/v2",
            headers=hdrs,
            json={"ids": batch},
            timeout=60,
        )
        if resp.status_code not in (200, 207):
            raise ToolError(
                f"Device entities HTTP {resp.status_code}: {resp.text[:300]}"
            )
        devices.extend(resp.json().get("resources", []))

    return devices


def _devices_to_csv(devices: list[dict]) -> str:
    fieldnames = [
        "device_id", "hostname", "platform_name", "external_ip",
        "machine_domain", "os_version", "local_ip", "status",
        "tags", "groups",
    ]
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=fieldnames)
    writer.writeheader()

    for d in devices:
        tags = d.get("tags") or []
        groups = d.get("groups") or []
        # groups may be list of dicts or list of strings
        group_names = []
        for g in groups:
            if isinstance(g, dict):
                group_names.append(g.get("name", ""))
            else:
                group_names.append(str(g))

        writer.writerow({
            "device_id":     d.get("device_id", ""),
            "hostname":      d.get("hostname", ""),
            "platform_name": d.get("platform_name", ""),
            "external_ip":   d.get("external_ip", ""),
            "machine_domain": d.get("machine_domain", ""),
            "os_version":    d.get("os_version", ""),
            "local_ip":      d.get("local_ip", ""),
            "status":        d.get("status", ""),
            "tags":          "|".join(tags),
            "groups":        ",".join(group_names),
        })

    return out.getvalue()


class CrowdStrikeTool(BaseTool):
    SLUG = "crowdstrike"

    def _cfg(self):
        return (
            self.config["client_id"],
            self.config["client_secret"],
            self.config.get("base_url", "https://api.crowdstrike.com").rstrip("/"),
        )

    def test(self) -> tuple[bool, str]:
        try:
            client_id, client_secret, base_url = self._cfg()
            token = _get_token(base_url, client_id, client_secret)
            resp = requests.get(
                f"{base_url}/devices/queries/devices/v1",
                headers={"Authorization": f"Bearer {token}"},
                params={"limit": 1},
                timeout=15,
            )
            if resp.status_code == 200:
                total = resp.json().get("meta", {}).get("pagination", {}).get("total", "?")
                return True, f"{total} devices found"
            return False, f"HTTP {resp.status_code}: {resp.text[:200]}"
        except ToolError as exc:
            return False, str(exc)
        except Exception as exc:
            return False, str(exc)

    def collect(self) -> list[CollectionResult]:
        try:
            client_id, client_secret, base_url = self._cfg()
            logger.info("[crowdstrike] Authenticating...")
            token = _get_token(base_url, client_id, client_secret)

            logger.info("[crowdstrike] Fetching device IDs...")
            ids = _fetch_device_ids(base_url, token)
            logger.info(f"[crowdstrike] Fetching details for {len(ids)} devices...")
            devices = _fetch_device_entities(base_url, token, ids)

            csv_content = _devices_to_csv(devices)
            logger.info(f"[crowdstrike] Collected {len(devices)} devices")

            return [CollectionResult(
                tool_slug=self.SLUG,
                parser_slug="crowdstrike",
                content=csv_content,
                content_type="text/csv",
                upload_name="CrowdStrike Falcon Endpoints",
                row_count=len(devices),
            )]

        except ToolError:
            raise
        except Exception as exc:
            raise ToolError(f"crowdstrike collection failed: {exc}") from exc
