"""
Daily state engine — advances the district one simulated day.

Generates realistic organic events:
  - New device enrollments
  - CVE discoveries
  - User account changes (new hires, leavers, stale accounts)
  - Occasional chaos (device removal, vendor access, suspicious login)

Each run appends to a JSONL changelog file and saves updated state.
"""
import json
import random
from datetime import datetime, date, timedelta
from pathlib import Path
from typing import Any

from typing import TYPE_CHECKING

from src.generators.district_state import DistrictState, load_state, save_state
from src.generators.base_generator import (
    seeded_rng, win_endpoint_hostname, win_endpoint_fqdn,
    staff_ip, mac_address, staff_username, staff_displayname, staff_email,
    recent_logon,
)

if TYPE_CHECKING:
    from src.config import TenantConfig


# CVEs that can organically appear (added/patched over time)
_ORGANIC_CVES = [
    ("CVE-2024-21334", 9.8, "Critical", "Windows OLE Remote Code Execution", 190823, 445),
    ("CVE-2024-26169", 7.8, "High", "Windows Error Reporting Elevation of Privilege", 193229, 0),
    ("CVE-2024-30080", 9.8, "Critical", "Windows MSMQ Remote Code Execution", 197456, 1801),
    ("CVE-2023-44487", 7.5, "High", "HTTP/2 Rapid Reset Attack", 180784, 443),
    ("CVE-2024-1709",  10.0, "Critical", "ConnectWise ScreenConnect Auth Bypass", 191652, 8080),
    ("CVE-2024-3400", 10.0, "Critical", "PAN-OS Command Injection", 193600, 443),
    ("CVE-2024-21412", 8.1, "High", "Windows SmartScreen Bypass", 190563, 0),
    ("CVE-2024-38021", 8.8, "High", "Microsoft Outlook RCE", 202714, 443),
]


class DailyEngine:
    def __init__(self, config: "TenantConfig"):
        self._config = config
        self._state: DistrictState | None = None

    def run(self, sim_date: str | None = None) -> list[dict]:
        """
        Advance the district one day.

        If sim_date is provided, use it as the new sim_date (accelerated mode).
        Otherwise advance by 1 day from current state.

        Returns list of events generated.
        """
        self._state = load_state(self._config)
        current = self._state.sim_date

        if sim_date:
            new_date = sim_date
        else:
            new_date = (
                datetime.fromisoformat(current) + timedelta(days=1)
            ).date().isoformat()

        rng = seeded_rng(new_date, "daily")
        events: list[dict] = []

        # ── Organic daily events ─────────────────────────────────────────────

        # 1. New device enrollment (~2% chance per day = ~1-2 devices/week)
        if rng.random() < 0.15:
            events.extend(self._enroll_device(new_date, rng))

        # 2. CVE discovery (~30% chance of new CVE per day across all servers)
        if rng.random() < 0.30:
            events.extend(self._discover_cve(new_date, rng))

        # 3. CVE patched (~20% chance — IT team remediation)
        if rng.random() < 0.20:
            events.extend(self._patch_cve(new_date, rng))

        # 4. New staff user (~5% chance — onboarding)
        if rng.random() < 0.05:
            events.extend(self._onboard_user(new_date, rng))

        # 5. User disabled (~3% chance — offboarding)
        if rng.random() < 0.03:
            events.extend(self._disable_user(new_date, rng))

        # 6. Suspicious login attempt (~10% chance)
        if rng.random() < 0.10:
            events.extend(self._suspicious_login(new_date, rng))

        # ── Advance date and persist ─────────────────────────────────────────
        self._state.advance_date(new_date)
        save_state(self._state, self._config)

        # ── Write changelog ──────────────────────────────────────────────────
        if events:
            self._write_changelog(new_date, events)

        return events

    # ── Event generators ──────────────────────────────────────────────────────

    def _enroll_device(self, sim_date: str, rng: random.Random) -> list[dict]:
        # Find next available device ID
        existing_ids = {ep["id"] for ep in self._state.all_endpoints}
        n = len(self._state.all_endpoints) + 581  # continue numbering past initial 580
        while f"dev-{n:04d}" in existing_ids:
            n += 1

        device: dict[str, Any] = {
            "id": f"dev-{n:04d}",
            "name": win_endpoint_hostname(n),
            "fqdn": win_endpoint_fqdn(n),
            "os": "Windows",
            "os_platform": "Windows",
            "os_version": rng.choice(["10.0.19044.2486", "10.0.22621.2715"]),
            "public_ip": "",
            "internal_ip": staff_ip(n),
            "mac": mac_address(n),
            "group": "Staff-Laptops",
            "tags": "new-enrollment",
            "risk": "Medium",
            "exposure": "Medium",
            "enabled": True,
            "is_server": False,
            "last_seen": sim_date,
        }
        self._state.add_device(device)

        return [{
            "type": "DEVICE_ENROLLED",
            "sim_date": sim_date,
            "device_id": device["id"],
            "device_name": device["name"],
            "fqdn": device["fqdn"],
        }]

    def _discover_cve(self, sim_date: str, rng: random.Random) -> list[dict]:
        if not _ORGANIC_CVES:
            return []

        cve_data = rng.choice(_ORGANIC_CVES)
        cve, cvss, risk, name, plugin_id, port = cve_data

        # Pick a server to affect
        servers = self._state.all_servers
        if not servers:
            return []
        target = rng.choice(servers)

        # Check not already present
        existing = {(v["cve"], v["asset_fqdn"]) for v in self._state.all_active_vulns}
        key = (cve, target["fqdn"])
        if key in existing:
            return []

        vuln: dict[str, Any] = {
            "cve": cve,
            "cvss": cvss,
            "risk": risk,
            "asset_fqdn": target["fqdn"],
            "port": port,
            "name": name,
            "plugin_id": plugin_id,
            "permanent": False,
            "discovered_date": sim_date,
        }
        self._state.add_vulnerability(vuln)

        return [{
            "type": "CVE_PUBLISHED",
            "sim_date": sim_date,
            "cve": cve,
            "cvss": cvss,
            "asset_fqdn": target["fqdn"],
            "name": name,
        }]

    def _patch_cve(self, sim_date: str, rng: random.Random) -> list[dict]:
        # Only patch non-permanent vulns
        patchable = [
            v for v in self._state.all_active_vulns
            if not v.get("permanent", False)
        ]
        if not patchable:
            return []

        target = rng.choice(patchable)
        self._state.remove_vulnerability(target["cve"], target["asset_fqdn"])

        return [{
            "type": "CVE_PATCHED",
            "sim_date": sim_date,
            "cve": target["cve"],
            "asset_fqdn": target["asset_fqdn"],
        }]

    def _onboard_user(self, sim_date: str, rng: random.Random) -> list[dict]:
        existing_sams = {u["sam"] for u in self._state.all_staff_users}
        n = len(self._state.all_staff_users) + 430
        sam = staff_username(n)
        if sam in existing_sams:
            return []

        user: dict[str, Any] = {
            "sam": sam,
            "display": staff_displayname(n),
            "email": staff_email(n),
            "enabled": True,
            "groups": ["Domain Users", "Staff"],
            "last_logon": sim_date,
            "permanent": False,
        }
        self._state.add_user(user)

        return [{
            "type": "USER_ONBOARDED",
            "sim_date": sim_date,
            "sam": sam,
            "display": user["display"],
        }]

    def _disable_user(self, sim_date: str, rng: random.Random) -> list[dict]:
        # Only disable non-permanent staff
        candidates = [
            u for u in self._state.all_staff_users
            if not u.get("permanent", False) and u.get("enabled", True)
        ]
        if not candidates:
            return []

        target = rng.choice(candidates)
        self._state.disable_user(target["sam"])

        return [{
            "type": "USER_DISABLED",
            "sim_date": sim_date,
            "sam": target["sam"],
            "display": target["display"],
            "reason": "offboarding",
        }]

    def _suspicious_login(self, sim_date: str, rng: random.Random) -> list[dict]:
        users = self._state.all_staff_users
        if not users:
            return []
        target = rng.choice(users)
        src_country = rng.choice(["RU", "CN", "KP", "IR", "BR"])
        return [{
            "type": "LOGIN_SUSPICIOUS",
            "sim_date": sim_date,
            "sam": target["sam"],
            "src_country": src_country,
            "result": "failed",
        }]

    # ── Changelog ─────────────────────────────────────────────────────────────

    def _write_changelog(self, sim_date: str, events: list[dict]) -> None:
        self._config.changelog_dir.mkdir(parents=True, exist_ok=True)
        log_file = self._config.changelog_dir / f"{sim_date}.jsonl"
        with open(log_file, "a") as f:
            for event in events:
                f.write(json.dumps(event) + "\n")
