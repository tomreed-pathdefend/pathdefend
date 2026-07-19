"""
District state management.
Loads/saves current.json and initializes a fresh state if none exists.
All path and permanent-fixture data comes from TenantConfig.
"""
import json
from datetime import datetime, date
from pathlib import Path
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:
    from src.config import TenantConfig


# ── State class ────────────────────────────────────────────────────────────────

class DistrictState:
    def __init__(self, data: dict):
        self._data = data

    # ── Accessors ──────────────────────────────────────────────────────────────

    @property
    def sim_date(self) -> str:
        return self._data["sim_date"]

    @property
    def devices(self) -> dict:
        return self._data["devices"]

    @property
    def vulnerabilities(self) -> dict:
        return self._data["vulnerabilities"]

    @property
    def users(self) -> dict:
        return self._data["users"]

    @property
    def all_servers(self) -> list[dict]:
        return self._data["devices"]["servers"]

    @property
    def all_endpoints(self) -> list[dict]:
        return self._data["devices"]["windows_endpoints"]

    @property
    def all_chromebooks(self) -> list[dict]:
        return self._data["devices"].get("chromebooks", [])

    @property
    def all_active_vulns(self) -> list[dict]:
        return (
            self._data["vulnerabilities"]["permanent"]
            + self._data["vulnerabilities"]["active"]
        )

    @property
    def all_staff_users(self) -> list[dict]:
        return self._data["users"]["permanent"] + self._data["users"]["staff"]

    @property
    def disabled_users(self) -> list[dict]:
        return self._data["users"]["disabled"]

    # ── Mutation (called by DailyEngine) ──────────────────────────────────────

    def add_device(self, device: dict):
        category = "servers" if device.get("is_server") else "windows_endpoints"
        self._data["devices"][category].append(device)

    def remove_device(self, device_id: str):
        for category in ("windows_endpoints", "servers"):
            self._data["devices"][category] = [
                d for d in self._data["devices"][category]
                if d["id"] != device_id
            ]

    def add_vulnerability(self, vuln: dict):
        self._data["vulnerabilities"]["active"].append(vuln)

    def remove_vulnerability(self, cve: str, asset_fqdn: str):
        self._data["vulnerabilities"]["active"] = [
            v for v in self._data["vulnerabilities"]["active"]
            if not (v["cve"] == cve and v["asset_fqdn"] == asset_fqdn)
        ]

    def add_user(self, user: dict):
        self._data["users"]["staff"].append(user)

    def disable_user(self, sam: str):
        for user in self._data["users"]["staff"]:
            if user["sam"] == sam:
                user["enabled"] = False
                self._data["users"]["disabled"].append(user)
                self._data["users"]["staff"] = [
                    u for u in self._data["users"]["staff"] if u["sam"] != sam
                ]
                return

    def advance_date(self, new_date: str):
        self._data["sim_date"] = new_date

    def raw(self) -> dict:
        return self._data


# ── Load / Save / Initialize ──────────────────────────────────────────────────

def load_state(config: "TenantConfig", start_date: str | None = None) -> DistrictState:
    """Load state from current.json, initializing fresh if it doesn't exist."""
    if not config.state_file.exists():
        return _initialize_fresh_state(config, start_date=start_date)
    with open(config.state_file) as f:
        return DistrictState(json.load(f))


def save_state(state: DistrictState, config: "TenantConfig"):
    """Save state to current.json atomically."""
    config.state_dir.mkdir(parents=True, exist_ok=True)
    tmp = config.state_file.with_suffix(".tmp")
    with open(tmp, "w") as f:
        json.dump(state.raw(), f, indent=2)
    tmp.replace(config.state_file)


def _initialize_fresh_state(config: "TenantConfig", start_date: str | None = None) -> DistrictState:
    """
    Build the initial district state from permanent fixtures + generated population.
    Called only if current.json does not exist.
    """
    import random as _random
    from src.generators.base_generator import (
        win_endpoint_fqdn, staff_ip,
        staff_username, staff_displayname, staff_email,
        recent_logon, seeded_rng, mac_address,
        win_endpoint_hostname,
    )

    counts = config.initial_counts
    n_endpoints = counts.get("windows_endpoints", 580)
    n_chromebooks = counts.get("chromebooks", 1400)
    n_staff = counts.get("staff_users", 420)

    today = start_date or date.today().isoformat()
    rng = seeded_rng(today, "init")

    # Generate Windows staff endpoints
    endpoints = []
    for n in range(1, n_endpoints + 1):
        risk_roll = rng.random()
        risk = "High" if risk_roll < 0.05 else ("Medium" if risk_roll < 0.30 else "Low")
        exposure = risk
        public_ip = ""
        if rng.random() < 0.03:
            public_ip = f"203.0.113.{rng.randint(20, 250)}"

        groups = ["Staff-Laptops"]
        if n <= 15:
            groups = ["IT-Staff"]
        elif n <= 60:
            groups = ["Admin-Workstations"]
        elif n <= 75:
            groups = ["Finance"]

        endpoints.append({
            "id": f"dev-{n:04d}",
            "name": win_endpoint_hostname(n),
            "fqdn": win_endpoint_fqdn(n),
            "os": "Windows",
            "os_platform": "Windows",
            "os_version": rng.choice(["10.0.19044.2486", "10.0.19045.3803", "10.0.22621.2715"]),
            "public_ip": public_ip,
            "internal_ip": staff_ip(n),
            "mac": mac_address(n),
            "group": groups[0],
            "tags": "",
            "risk": risk,
            "exposure": exposure,
            "enabled": True,
            "is_server": False,
            "last_seen": recent_logon(today, 3, rng),
        })

    # Generate staff user accounts
    staff_users = []
    stale_threshold = n_staff - 20
    for n in range(0, n_staff):
        is_stale = n >= stale_threshold
        last_logon = (
            _stale_date(today, rng) if is_stale
            else recent_logon(today, 7, rng)
        )
        groups = ["Domain Users", "Staff"]
        if n < 40:
            groups = ["Domain Users", "Staff", "School-Admins"]
        elif n < 55:
            groups = ["Domain Users", "Staff", "Finance"]
        staff_users.append({
            "sam": staff_username(n + 10),
            "display": staff_displayname(n + 10),
            "email": staff_email(n + 10),
            "enabled": not is_stale,
            "groups": groups,
            "last_logon": last_logon,
            "permanent": False,
        })

    state_data: dict[str, Any] = {
        "version": 1,
        "initialized_at": datetime.utcnow().isoformat() + "Z",
        "sim_date": today,
        "devices": {
            "servers": config.permanent_servers,
            "windows_endpoints": endpoints,
            "chromebooks": _generate_chromebooks(rng, today, n_chromebooks),
            "macs": [],
            "ios_devices": [],
        },
        "vulnerabilities": {
            "permanent": config.permanent_vulnerabilities,
            "active": _generate_initial_vulns(rng, today, config),
        },
        "users": {
            "permanent": config.permanent_users,
            "staff": staff_users,
            "disabled": [],
        },
        "network": {
            "flat_network": True,
        },
        "events_total": 0,
    }

    state = DistrictState(state_data)
    save_state(state, config)
    return state


def _generate_chromebooks(rng, sim_date: str, count: int) -> list[dict]:
    from src.generators.base_generator import chromebook_device_id, chromebook_serial
    chromebooks = []
    for n in range(1, count + 1):
        grade = (n % 12) + 1
        chromebooks.append({
            "id": chromebook_device_id(n),
            "serial": chromebook_serial(n),
            "status": "Active",
            "os_version": f"108.0.{5359 + (n % 100)}.{128 + (n % 50)}",
            "user": f"student{n:04d}@{rng.choice(['lusd.edu'])}",
            "asset_id": f"CB-{n:04d}",
            "org_unit": f"/Students/Grade-{grade}",
            "location": f"Campus-{(n % 12) + 1}",
            "model": rng.choice(["Acer Chromebook 314", "HP Chromebook 11 G9", "Lenovo 100e Chromebook"]),
            "mac": f"AA:BB:CC:{(n>>8)&0xFF:02X}:{(n>>4)&0xFF:02X}:{n&0xFF:02X}",
        })
    return chromebooks


def _generate_initial_vulns(rng, sim_date: str, config: "TenantConfig") -> list[dict]:
    """Generate initial non-permanent vulnerabilities from the district's server list."""
    server_fqdns = [s["fqdn"] for s in config.permanent_servers if not s.get("public_ip")]
    initial_cves = [
        ("CVE-2023-36884", 7.5, "High", "Windows HTML Remote Code Execution", 174713),
        ("CVE-2023-38831", 7.8, "High", "WinRAR Code Execution", 175089),
        ("CVE-2022-41082", 8.8, "High", "Microsoft Exchange Server RCE", 166301),
    ]
    vulns = []
    for i, (cve, cvss, risk, name, plugin_id) in enumerate(initial_cves):
        if not server_fqdns:
            break
        vulns.append({
            "cve": cve,
            "cvss": cvss,
            "risk": risk,
            "asset_fqdn": server_fqdns[i % len(server_fqdns)],
            "port": 443,
            "name": name,
            "plugin_id": plugin_id,
            "permanent": False,
            "discovered_date": sim_date,
        })
    return vulns


def _stale_date(sim_date: str, rng) -> str:
    from datetime import datetime, timedelta
    base = datetime.fromisoformat(sim_date)
    delta = timedelta(days=rng.randint(91, 365))
    return (base - delta).strftime("%Y-%m-%d %H:%M:%S")
