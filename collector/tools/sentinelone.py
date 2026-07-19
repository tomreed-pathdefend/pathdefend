"""
SentinelOne — collector tool.

Auth: API token (Authorization: ApiToken {token}).
Fetches all agents via the Management API with cursor pagination.

Output columns match SentinelOneParser.DETECT_HEADERS:
  ID, Computer Name, OS Name, Agent Version, Site, Group, External IP,
  Threat Name, Tags, OS Version
"""

from __future__ import annotations
import csv
import io
import logging

import requests

from .base import BaseTool, CollectionResult, ToolError

logger = logging.getLogger("pathdefend.collector.sentinelone")

_PAGE_LIMIT = 1000


def _headers(api_token: str) -> dict:
    return {"Authorization": f"ApiToken {api_token}"}


def _fetch_agents(base_url: str, api_token: str) -> list[dict]:
    """Fetch all agents with cursor-based pagination."""
    agents: list[dict] = []
    hdrs = _headers(api_token)
    cursor = None

    while True:
        params: dict = {"limit": _PAGE_LIMIT}
        if cursor:
            params["cursor"] = cursor

        resp = requests.get(
            f"{base_url}/web/api/v2.1/agents",
            headers=hdrs,
            params=params,
            timeout=60,
        )
        if resp.status_code == 401:
            raise ToolError(
                "SentinelOne 401 Unauthorized — check sentinelone.api_token"
            )
        if resp.status_code != 200:
            raise ToolError(
                f"SentinelOne API HTTP {resp.status_code}: {resp.text[:300]}"
            )

        body = resp.json()
        agents.extend(body.get("data", []))

        pagination = body.get("pagination", {})
        cursor = pagination.get("nextCursor")
        if not cursor:
            break

    return agents


def _agents_to_csv(agents: list[dict]) -> str:
    fieldnames = [
        "ID", "Computer Name", "OS Name", "Agent Version",
        "Site", "Group", "External IP", "Threat Name", "Tags", "OS Version",
    ]
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=fieldnames)
    writer.writeheader()

    for a in agents:
        # Threat name from active threats (best-effort)
        threats = a.get("threats") or []
        threat_name = ""
        if threats and isinstance(threats[0], dict):
            threat_info = threats[0].get("threatInfo", {})
            threat_name = threat_info.get("threatName", "")

        tags = a.get("tags") or []
        if isinstance(tags, list):
            tags_str = ",".join(str(t) for t in tags)
        else:
            tags_str = str(tags)

        writer.writerow({
            "ID":            a.get("id", ""),
            "Computer Name": a.get("computerName", ""),
            "OS Name":       a.get("osName", ""),
            "Agent Version": a.get("agentVersion", ""),
            "Site":          a.get("siteName", ""),
            "Group":         a.get("groupName", ""),
            "External IP":   a.get("externalIp", ""),
            "Threat Name":   threat_name,
            "Tags":          tags_str,
            "OS Version":    a.get("osRevision", ""),
        })

    return out.getvalue()


class SentinelOneTool(BaseTool):
    SLUG = "sentinelone"

    def _cfg(self):
        return (
            self.config.get("url", "").rstrip("/"),
            self.config["api_token"],
        )

    def test(self) -> tuple[bool, str]:
        try:
            base_url, api_token = self._cfg()
            hdrs = _headers(api_token)
            resp = requests.get(
                f"{base_url}/web/api/v2.1/agents",
                headers=hdrs,
                params={"limit": 1},
                timeout=15,
            )
            if resp.status_code == 200:
                total = resp.json().get("pagination", {}).get("totalItems", "?")
                return True, f"{total} agents found"
            elif resp.status_code == 401:
                return False, "401 Unauthorized — check api_token"
            return False, f"HTTP {resp.status_code}: {resp.text[:200]}"
        except ToolError as exc:
            return False, str(exc)
        except Exception as exc:
            return False, str(exc)

    def collect(self) -> list[CollectionResult]:
        try:
            base_url, api_token = self._cfg()
            logger.info("[sentinelone] Fetching agents...")
            agents = _fetch_agents(base_url, api_token)
            csv_content = _agents_to_csv(agents)
            logger.info(f"[sentinelone] Collected {len(agents)} agents")

            return [CollectionResult(
                tool_slug=self.SLUG,
                parser_slug="sentinelone",
                content=csv_content,
                content_type="text/csv",
                upload_name="SentinelOne Endpoints",
                row_count=len(agents),
            )]

        except ToolError:
            raise
        except Exception as exc:
            raise ToolError(f"sentinelone collection failed: {exc}") from exc
