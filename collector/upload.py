"""
PathDefend upload client.

Uploads a single CollectionResult to POST /api/v1/scans/upload using the
agent API key (X-API-Key header). Same auth mechanism as the AI tenant.
"""

from __future__ import annotations
import logging
import time
from datetime import date
from pathlib import Path

import requests

logger = logging.getLogger("pathdefend.upload")


class UploadError(Exception):
    pass


def upload_one(
    api_url: str,
    api_key: str,
    name: str,
    parser_slug: str,
    content: str,
    content_type: str,
    timeout: int = 300,
    failed_dir: Path = Path("failed"),
) -> str:
    """
    Upload a single file to PathDefend.
    Returns scan_id on success.
    Raises UploadError on permanent failure (after retries).
    """
    today = date.today().isoformat()
    ext = "json" if "json" in content_type else "csv"
    filename = f"{parser_slug}.{ext}"
    endpoint = f"{api_url}/api/v1/scans/upload"

    backoff_waits = [0, 5, 15, 45]
    for attempt, wait in enumerate(backoff_waits):
        if wait:
            logger.info(f"[upload] {parser_slug} retry in {wait}s (attempt {attempt + 1})")
            time.sleep(wait)
        try:
            resp = requests.post(
                endpoint,
                headers={"X-API-Key": api_key},
                files={"file": (filename, content.encode("utf-8"), content_type)},
                data={"name": name, "parser_slug": parser_slug},
                timeout=timeout,
            )
            if resp.status_code == 200:
                scan_id = resp.json().get("id", "unknown")
                logger.info(
                    f"[upload] {parser_slug} → scan_id={scan_id} "
                    f"(attempt {attempt + 1})"
                )
                return scan_id
            elif resp.status_code == 429:
                logger.warning(f"[upload] {parser_slug} rate limited — waiting 60s")
                time.sleep(60)
                continue
            else:
                body = resp.text[:300]
                logger.error(
                    f"[upload] {parser_slug} HTTP {resp.status_code}: {body}"
                )
                if attempt == len(backoff_waits) - 1:
                    break
        except requests.exceptions.Timeout:
            logger.warning(
                f"[upload] {parser_slug} timeout (attempt {attempt + 1})"
            )
        except requests.exceptions.ConnectionError as exc:
            logger.warning(
                f"[upload] {parser_slug} connection error: {exc} "
                f"(attempt {attempt + 1})"
            )

    # All retries failed — save to failed queue for manual re-upload
    fail_path = failed_dir / today
    fail_path.mkdir(parents=True, exist_ok=True)
    dest = fail_path / filename
    dest.write_text(content, encoding="utf-8")
    raise UploadError(
        f"Upload failed after {len(backoff_waits)} attempts — "
        f"saved to {dest}"
    )


def test_api(api_url: str, api_key: str, timeout: int = 10) -> tuple[bool, str]:
    """
    Verify PathDefend API is reachable and the API key is valid.
    Returns (ok, message).
    """
    endpoint = f"{api_url}/api/v1/auth/me"
    try:
        resp = requests.get(
            endpoint,
            headers={"X-API-Key": api_key},
            timeout=timeout,
        )
        if resp.status_code == 200:
            return True, "reachable, API key valid"
        elif resp.status_code == 401:
            return False, "API key invalid or revoked"
        else:
            return False, f"HTTP {resp.status_code}"
    except requests.exceptions.ConnectionError:
        return False, "connection refused — check pathdefend.url in config"
    except requests.exceptions.Timeout:
        return False, "connection timed out"
