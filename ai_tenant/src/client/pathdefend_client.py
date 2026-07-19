"""
HTTP client for the PathDefend API.
Authenticates via Cognito USER_PASSWORD_AUTH and caches the ID token.
"""
import json
import time
import httpx
import boto3
from src.config import (
    BACKEND_URL, COGNITO_REGION, COGNITO_CLIENT_ID, UPLOAD_TIMEOUT_SECONDS
)


class AuthError(Exception):
    pass


class PathDefendClient:
    def __init__(self, email: str, password: str):
        self._email = email
        self._password = password
        self._token: str = ""
        self._token_expiry: float = 0.0
        self._http = httpx.Client(base_url=BACKEND_URL, timeout=UPLOAD_TIMEOUT_SECONDS)

    # ── Auth ──────────────────────────────────────────────────────────────────

    def _ensure_token(self):
        """Refresh the ID token if missing or within 5 minutes of expiry."""
        if self._token and time.time() < self._token_expiry - 300:
            return
        self._token, self._token_expiry = self._login()

    def _login(self) -> tuple[str, float]:
        """Authenticate via Cognito USER_PASSWORD_AUTH, return (id_token, expiry_ts)."""
        try:
            cognito = boto3.client("cognito-idp", region_name=COGNITO_REGION)
            response = cognito.initiate_auth(
                AuthFlow="USER_PASSWORD_AUTH",
                AuthParameters={
                    "USERNAME": self._email,
                    "PASSWORD": self._password,
                },
                ClientId=COGNITO_CLIENT_ID,
            )
        except Exception as exc:
            raise AuthError(f"Cognito auth failed for {self._email}: {exc}") from exc

        result = response.get("AuthenticationResult", {})
        id_token = result.get("IdToken", "")
        expires_in = result.get("ExpiresIn", 3600)

        if not id_token:
            raise AuthError(f"No IdToken in Cognito response for {self._email}")

        return id_token, time.time() + expires_in

    def _headers(self) -> dict:
        self._ensure_token()
        return {"Authorization": f"Bearer {self._token}"}

    # ── Scans ─────────────────────────────────────────────────────────────────

    def upload_scan(
        self,
        name: str,
        parser_slug: str,
        file_content: str,
        filename: str,
        scan_date: str | None = None,
    ) -> dict:
        """
        POST /api/v1/scans/upload
        scan_date: YYYY-MM-DD sim date; omit for real tenants (backend uses real clock).
        Returns the created scan record dict.
        """
        self._ensure_token()
        data = {"name": name, "parser_slug": parser_slug}
        if scan_date:
            data["scan_date"] = scan_date
        response = self._http.post(
            "/api/v1/scans/upload",
            headers=self._headers(),
            data=data,
            files={"file": (filename, file_content.encode("utf-8"), "text/csv")},
            timeout=UPLOAD_TIMEOUT_SECONDS,
        )
        response.raise_for_status()
        return response.json()

    def upload_scan_json(
        self,
        name: str,
        parser_slug: str,
        file_content: str,
        filename: str,
        scan_date: str | None = None,
    ) -> dict:
        """Upload a JSON file (for defender_alerts, sentinel, etc.)"""
        self._ensure_token()
        data = {"name": name, "parser_slug": parser_slug}
        if scan_date:
            data["scan_date"] = scan_date
        response = self._http.post(
            "/api/v1/scans/upload",
            headers=self._headers(),
            data=data,
            files={"file": (filename, file_content.encode("utf-8"), "application/json")},
            timeout=UPLOAD_TIMEOUT_SECONDS,
        )
        response.raise_for_status()
        return response.json()

    def get_scan(self, scan_id: str) -> dict:
        """GET /api/v1/scans/{scan_id}"""
        response = self._http.get(
            f"/api/v1/scans/{scan_id}",
            headers=self._headers(),
        )
        response.raise_for_status()
        return response.json()

    def list_scans(self) -> list[dict]:
        """GET /api/v1/scans/ — returns all scans for this tenant."""
        response = self._http.get(
            "/api/v1/scans/",
            headers=self._headers(),
        )
        response.raise_for_status()
        return response.json()

    def wait_for_completion(
        self, scan_id: str, timeout: int = UPLOAD_TIMEOUT_SECONDS
    ) -> dict:
        """
        Poll GET /api/v1/scans/{id} until status=completed or failed.
        Raises TimeoutError if not done within timeout seconds.
        """
        deadline = time.time() + timeout
        poll_interval = 2.0

        while time.time() < deadline:
            scan = self.get_scan(scan_id)
            status = scan.get("status", "")
            if status == "completed":
                return scan
            if status == "failed":
                raise RuntimeError(f"Scan {scan_id} failed: {scan}")
            time.sleep(poll_interval)
            poll_interval = min(poll_interval * 1.5, 10.0)

        raise TimeoutError(
            f"Scan {scan_id} did not complete within {timeout}s"
        )

    def get_attack_paths(self) -> list[dict]:
        """GET /api/v1/attack-paths/ — live graph traversal."""
        response = self._http.get(
            "/api/v1/attack-paths/",
            headers=self._headers(),
        )
        response.raise_for_status()
        return response.json()

    def get_scan_graph(self, scan_id: str) -> dict:
        """GET /api/v1/attack-paths/{scan_id} — node+edge graph for a scan."""
        response = self._http.get(
            f"/api/v1/attack-paths/{scan_id}",
            headers=self._headers(),
        )
        response.raise_for_status()
        return response.json()

    # ── Chat ──────────────────────────────────────────────────────────────────

    def send_message_stream(
        self,
        conversation_id: str,
        content: str,
        timeout: float = 90.0,
    ) -> dict:
        """
        POST /api/v1/chat/{conversation_id}/messages (SSE streaming).

        Pass conversation_id="new" to start a new conversation — the real
        conversation_id is returned in the result.

        Returns:
            {
                "content": str,           # full assistant response text
                "conversation_id": str,   # real UUID (may differ from input if "new")
            }
        """
        self._ensure_token()
        headers = {
            **self._headers(),
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
        }

        full_content = ""
        real_conv_id = conversation_id

        with self._http.stream(
            "POST",
            f"/api/v1/chat/{conversation_id}/messages",
            headers=headers,
            content=json.dumps({"content": content}).encode(),
            timeout=timeout,
        ) as response:
            response.raise_for_status()
            for line in response.iter_lines():
                if not line.startswith("data: "):
                    continue
                try:
                    event = json.loads(line[6:])
                except (json.JSONDecodeError, ValueError):
                    continue

                event_type = event.get("type", "")
                if event_type == "conversation_id":
                    real_conv_id = event.get("id", real_conv_id)
                elif event_type == "text":
                    full_content += event.get("text", "")
                elif event_type == "done":
                    break
                # evidence_thinking / evidence events are silently ignored here
                # (scoring is done separately by CSATScorer)

        return {"content": full_content, "conversation_id": real_conv_id}

    def wipe_graph(self) -> dict:
        """DELETE /api/v1/admin/graph — wipe all Neo4j + Postgres data for this tenant."""
        response = self._http.delete(
            "/api/v1/admin/graph",
            headers=self._headers(),
        )
        response.raise_for_status()
        return response.json()

    def delete_conversation(self, conversation_id: str) -> None:
        """DELETE /api/v1/chat/{conversation_id} — clean up after session."""
        response = self._http.delete(
            f"/api/v1/chat/{conversation_id}",
            headers=self._headers(),
        )
        # 204 or 404 both acceptable — not a fatal error
        if response.status_code not in (200, 204, 404):
            response.raise_for_status()

    def close(self):
        self._http.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
