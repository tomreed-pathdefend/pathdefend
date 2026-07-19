"""
Google Workspace / Chrome Device Management — collector tool.

Auth: Service account JSON with domain-wide delegation.
Required scope: https://www.googleapis.com/auth/admin.directory.device.chromeos.readonly

Output: JSON in the Admin SDK chromeosdevices envelope format.
The ChromeManagementParser accepts this directly (fmt="json").

Upload content_type: application/json
Upload parser_slug:  chrome_management
"""

from __future__ import annotations
import json
import logging

from .base import BaseTool, CollectionResult, ToolError

logger = logging.getLogger("pathdefend.collector.google_workspace")

_SCOPES = ["https://www.googleapis.com/auth/admin.directory.device.chromeos.readonly"]
_MAX_RESULTS = 500  # Google API max per page


def _build_service(service_account_json: str, admin_email: str):
    """Build a Google Admin SDK service with domain-wide delegation."""
    try:
        from google.oauth2 import service_account
        from googleapiclient.discovery import build
    except ImportError:
        raise ToolError(
            "Google API libraries not installed. Run: "
            "pip install google-auth google-auth-httplib2 google-api-python-client"
        )

    try:
        creds = service_account.Credentials.from_service_account_file(
            service_account_json,
            scopes=_SCOPES,
        ).with_subject(admin_email)
    except FileNotFoundError:
        raise ToolError(
            f"Service account JSON file not found: {service_account_json}. "
            "Check google_workspace.service_account_json in config."
        )
    except Exception as exc:
        raise ToolError(f"Failed to load service account credentials: {exc}")

    try:
        service = build("admin", "directory_v1", credentials=creds, cache_discovery=False)
        return service
    except Exception as exc:
        raise ToolError(f"Failed to build Admin SDK service: {exc}")


def _fetch_chromeos_devices(
    service, customer_id: str
) -> list[dict]:
    """Fetch all ChromeOS devices via Admin SDK, following nextPageToken."""
    devices: list[dict] = []
    page_token = None

    while True:
        kwargs = {
            "customerId": customer_id,
            "maxResults": _MAX_RESULTS,
            "projection": "FULL",
        }
        if page_token:
            kwargs["pageToken"] = page_token

        try:
            result = (
                service.chromeosdevices()
                .list(**kwargs)
                .execute()
            )
        except Exception as exc:
            raise ToolError(f"Chrome Management API error: {exc}")

        devices.extend(result.get("chromeosdevices", []))
        page_token = result.get("nextPageToken")
        if not page_token:
            break

    return devices


class GoogleWorkspaceTool(BaseTool):
    SLUG = "google_workspace"

    def _cfg(self):
        return (
            self.config["service_account_json"],
            self.config["admin_email"],
            self.config.get("customer_id", "my_customer"),
        )

    def test(self) -> tuple[bool, str]:
        try:
            sa_json, admin_email, customer_id = self._cfg()
            service = _build_service(sa_json, admin_email)
            result = (
                service.chromeosdevices()
                .list(customerId=customer_id, maxResults=1, projection="BASIC")
                .execute()
            )
            kind = result.get("kind", "")
            if "chromeosdevices" in kind or "chromeosdevices" in result:
                return True, "connected"
            return True, "connected (no devices returned)"
        except ToolError as exc:
            return False, str(exc)
        except Exception as exc:
            return False, str(exc)

    def collect(self) -> list[CollectionResult]:
        try:
            sa_json, admin_email, customer_id = self._cfg()
            logger.info("[google_workspace] Building Admin SDK service...")
            service = _build_service(sa_json, admin_email)

            logger.info("[google_workspace] Fetching ChromeOS devices...")
            devices = _fetch_chromeos_devices(service, customer_id)
            logger.info(f"[google_workspace] Collected {len(devices)} Chromebooks")

            # Wrap in the Admin SDK envelope the parser expects
            payload = json.dumps({"chromeosdevices": devices}, default=str)

            return [CollectionResult(
                tool_slug=self.SLUG,
                parser_slug="chrome_management",
                content=payload,
                content_type="application/json",
                upload_name="Google Workspace Chrome Devices",
                row_count=len(devices),
            )]

        except ToolError:
            raise
        except Exception as exc:
            raise ToolError(f"google_workspace collection failed: {exc}") from exc
