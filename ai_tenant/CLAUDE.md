# AI Tenant — CLAUDE.md

Engineer and agent reference for the PathDefend AI Tenant. Covers coding details, data schemas, API contracts, and extension patterns. Read `README.md` first for architecture overview.

---

## Table of Contents

1. [What This Is](#what-this-is)
2. [Key Design Decisions](#key-design-decisions)
3. [Module Reference](#module-reference)
4. [Data Schemas](#data-schemas)
5. [API Integration](#api-integration)
6. [CSV Format Specifications](#csv-format-specifications)
7. [Attack Path Trigger Logic](#attack-path-trigger-logic)
8. [State Machine — First Run vs Subsequent](#state-machine)
9. [Adding a New Generator (Phase 2 Pattern)](#adding-a-new-generator)
10. [Error Handling Patterns](#error-handling-patterns)
11. [Planning Document Index](#planning-document-index)

---

## What This Is

A standalone Python process that simulates one or more K-12 school districts, each running as a real PathDefend tenant. It calls the same REST APIs, uses the same Cognito auth, and is evaluated by the same attack path logic as any real tenant.

**Primary use:** Catch product bugs before a paying customer does. Secondary use: build a 90-day operation history as a sales asset. Each new tenant profile also validates a different tool-stack combination.

**Location in repo:** `pathdefend/ai_tenant/`
**Entry point:** `python -m src.runner`
**Phase 1 status:** Complete. Multi-tenant architecture in place. Lakewood active.

---

## Multi-Tenant Architecture

Each tenant is defined entirely by a `profile.json` file. No Python changes are needed to add a new district.

```
ai_tenant/
├── src/                    ← shared code (generators, agents, client)
├── tenants/
│   ├── lakewood/           ← Lakewood Unified (active)
│   │   ├── profile.json    ← district definition
│   │   ├── district_state/ ← live state + changelogs
│   │   └── logs/           ← audit + upload logs
│   └── westridge/          ← (planned) Westridge Unified
│       ├── profile.json
│       ├── district_state/
│       └── logs/
└── .env                    ← credentials per tenant (AI_TENANT_{SLUG}_*)
```

### Tenant CLI commands

```bash
python -m src.runner weekly --tenant lakewood     # run one tenant
python -m src.runner weekly --all                 # run all registered tenants
python -m src.runner status --all                 # status table for all tenants
python -m src.runner advance 30 --tenant lakewood # accelerated mode
python setup/seed_tenant.py --tenant westridge    # one-time setup for new tenant
```

### `TenantConfig` — how config flows

`runner.py` creates `TenantConfig(slug)`, calls `config.activate()` (sets module-level globals + reconfigures `base_generator`), then passes `config` to all agents:

```
TenantConfig(slug).activate()
  → DailyEngine(config)
  → ITAdminAgent(config) → load_state(config), generate_weekly_scans(state, config)
  → AuditorAgent(config) → config.expected_attack_paths, config.passes_file
```

### `profile.json` fields that drive behaviour

| Field | Effect |
|-------|--------|
| `domain` | All server FQDNs — `sis-server.lusd.local` vs `sis-server.wusd.local` |
| `network_zones` | IP prefixes for all VLANs — different subnets per tenant |
| `tool_stack` | Which parsers run — drives `weekly_generator.py` |
| `expected_attack_paths` | Auditor validates exactly these paths are present |
| `permanent_servers/vulns/users` | Fixtures that never change — guarantee attack paths fire |

See [`tenants/README.md`](tenants/README.md) for the full schema and step-by-step guide to adding a new tenant.

---

## Key Design Decisions

### Seeded deterministic RNG
Every generator uses `seeded_rng(sim_date, salt)` from `base_generator.py`. Same sim_date + salt always produces the same data. This makes generated CSVs reproducible and diffable. Do not use `random.random()` directly.

```python
from src.generators.base_generator import seeded_rng
rng = seeded_rng("2026-07-07", "defender")  # always same sequence
```

### State is a JSON file, not a database
`tenants/{slug}/district_state/current.json` is the single source of truth for each tenant's district state. It is read at the start of every cycle and written atomically at the end. No database, no Redis — just a JSON file with atomic rename via `.tmp`. This keeps the AI tenant zero-dependency at runtime.

### Generators are pure functions: state → string
Every generator function takes `DistrictState` and returns a CSV string. No side effects, no API calls. This makes them testable in isolation.

```python
csv_string = defender_generator.generate(state)  # pure, no side effects
```

### Permanent fixtures live in `profile.json`, not Python code
`permanent_servers`, `permanent_vulnerabilities`, and `permanent_users` are defined in each tenant's `profile.json` and loaded by `TenantConfig`. They are seeded into `current.json` on first run and protected from removal by the daily engine. This guarantees attack paths fire every week — and makes them different per tenant without any Python changes.

### The auditor reads from the API, not from local state
The Auditor does not check whether the CSVs were generated correctly — it checks whether PathDefend processed them correctly. It calls `GET /api/v1/attack-paths/` and validates the backend's output. This is the real product validation.

---

## Module Reference

### `src/config.py`

Provides `TenantConfig(slug)` and `list_tenants()`. Also exposes module-level legacy globals (for backward-compatible imports) that are overwritten by `config.activate()`.

```python
from src.config import TenantConfig, list_tenants

config = TenantConfig("lakewood")  # loads tenants/lakewood/profile.json
config.activate()                  # sets module-level globals + configures base_generator

# Key properties
config.tenant_id        # "tenant-ai-lakewood"
config.domain           # "lusd.local"
config.zone_staff       # "10.1"
config.state_file       # Path("tenants/lakewood/district_state/current.json")
config.logs_dir         # Path("tenants/lakewood/logs")
config.passes_file      # Path("tenants/lakewood/logs/consecutive_passes.json")
config.tool_stack       # ["defender_endpoint", "tenable", ...]
config.expected_attack_paths  # ["AP-K12-001", ...]
config.permanent_servers      # list of server dicts from profile.json
config.it_admin_email   # from AI_TENANT_LAKEWOOD_IT_ADMIN_EMAIL env var
config.it_admin_password

list_tenants()          # ["lakewood", "westridge", ...]
```

**Shared (non-tenant) settings** — `BACKEND_URL`, `COGNITO_*`, `PROVISION_SECRET` — are read directly from env vars at module load time and are not per-tenant.

---

### `src/client/pathdefend_client.py`

All HTTP communication with the PathDefend backend. Token management, upload, polling.

```python
class PathDefendClient:
    # Context manager — use with `with PathDefendClient(...) as client:`
    # Token auto-refreshes if within 5 minutes of expiry

    def upload_scan(name, parser_slug, file_content, filename) -> dict
    # POST /api/v1/scans/upload (CSV)
    # Returns: { "id": "...", "status": "pending", ... }

    def upload_scan_json(name, parser_slug, file_content, filename) -> dict
    # POST /api/v1/scans/upload (JSON) — for defender_alerts, sentinel, etc.

    def wait_for_completion(scan_id, timeout=120) -> dict
    # Polls GET /api/v1/scans/{id} every 2s (backoff to 10s)
    # Returns full scan record when status="completed"
    # Raises RuntimeError if status="failed"
    # Raises TimeoutError if not done within timeout seconds

    def get_attack_paths() -> list[dict]
    # GET /api/v1/attack-paths/
    # Returns list of attack path records for this tenant
```

**Token caching:** The ID token (JWT) is cached in `_token` / `_token_expiry`. It is refreshed on every call if within 5 minutes of expiry. Never stored to disk.

**Thread safety:** Not thread-safe. Use one client per thread in multi-threaded contexts.

---

### `src/generators/base_generator.py`

Shared pure functions used by all generators. No state, no side effects.

```python
# Seeded RNG — always call this, never raw random
seeded_rng(sim_date: str, salt: str) -> random.Random

# IP helpers — deterministic from device number n
staff_ip(n)    # 10.1.x.x — staff VLAN
student_ip(n)  # 10.2.x.x — student VLAN
server_ip(n)   # 10.4.0.x — server VLAN
dmz_ip(n)      # 10.3.0.x — DMZ

# MAC address — stable per device number, VMware OUI prefix
mac_address(n) -> str   # "00:50:56:XX:XX:XX"

# Hostnames
win_endpoint_hostname(n) -> str   # "WIN-STAFF-001"
win_endpoint_fqdn(n) -> str       # "win-staff-001.lusd.local"

# User names — deterministic from pools of 104 first names + 80 last names
staff_name(n) -> tuple[str, str]      # ("James", "Smith")
staff_username(n) -> str              # "jsmith"
staff_email(n) -> str                 # "jsmith@lusd.edu"
staff_displayname(n) -> str           # "James Smith"

# Timestamps
school_day_timestamp(sim_date, rng) -> str  # ISO format, 7am–5pm
recent_logon(sim_date, days_back, rng) -> str  # random within N days back

# CSV output
to_csv(headers: list[str], rows: list[list]) -> str
# Includes proper CSV escaping (quotes around values containing commas)
```

---

### `src/generators/district_state.py`

The core data model. Read this carefully before touching anything state-related.

```python
# Permanent fixtures — baked into initial state, never removed
PERMANENT_SERVERS: list[dict]          # 6 servers
PERMANENT_VULNERABILITIES: list[dict]  # 3 CVEs (always in Tenable output)
PERMANENT_USERS: list[dict]            # 6 key accounts

class DistrictState:
    # Read-only properties (return from _data dict)
    sim_date: str              # "2026-07-07"
    all_servers: list[dict]    # all server records
    all_endpoints: list[dict]  # all Windows endpoints
    all_active_vulns: list[dict]  # permanent + active CVEs combined
    all_staff_users: list[dict]   # permanent + staff users combined
    disabled_users: list[dict]

    # Mutations (called by DailyEngine only)
    add_device(device: dict)
    remove_device(device_id: str)
    add_vulnerability(vuln: dict)
    remove_vulnerability(cve: str, asset_fqdn: str)  # only removes non-permanent
    add_user(user: dict)
    disable_user(sam: str)  # moves from staff to disabled list
    advance_date(new_date: str)

    raw() -> dict  # for JSON serialization

# Load/save functions — both require TenantConfig
load_state(config: TenantConfig) -> DistrictState
# Loads tenants/{slug}/district_state/current.json.
# If file doesn't exist, calls _initialize_fresh_state(config).

save_state(state: DistrictState, config: TenantConfig)
# Atomic write: writes to current.json.tmp, then renames to current.json.
```

**Never call `save_state` from generators.** Only `DailyEngine` and the initialization function write to state. Generators are read-only.

---

### `src/generators/district_state.py` — Fresh Initialization

When `current.json` doesn't exist, `_initialize_fresh_state()` generates:

| Category | Count | Method |
|----------|-------|--------|
| Windows endpoints | 580 | Loop n=1..580, seeded RNG |
| Chromebooks | 1,400 | Loop n=1..1400 |
| Staff users | 420 | Loop n=0..419, last 20 are stale |
| Permanent servers | 6 | From `PERMANENT_SERVERS` constant |
| Permanent vulns | 3 | From `PERMANENT_VULNERABILITIES` constant |
| Permanent users | 6 | From `PERMANENT_USERS` constant |
| Initial active vulns | 3 | From `_generate_initial_vulns()` |

The RNG seed is `seeded_rng(today, "init")` — so the same district is generated every time you delete and recreate `current.json` on the same day. Different calendar days produce slightly different initial states (intended — prevents stale fixture behavior).

---

### `src/generators/weekly_generator.py`

```python
@dataclass
class ScanSpec:
    name: str           # human-readable scan name
    parser_slug: str    # must match backend PARSER_REGISTRY key exactly
    file_content: str   # CSV or JSON string
    filename: str       # filename sent in multipart upload
    content_type: str   # "csv" or "json" — controls upload method

def generate_weekly_scans(state: DistrictState, config: TenantConfig) -> list[ScanSpec]
# Returns ScanSpec objects driven by config.tool_stack.
# active_directory expands to 2 uploads (computers + users).
# Add a new entry to _GENERATOR_MAP to support a new parser slug.
```

---

### `src/state_engine/daily_engine.py`

```python
class DailyEngine:
    def run(sim_date: str | None = None) -> list[dict]
    # Loads state, generates events, saves state, writes changelog.
    # If sim_date is None, advances by 1 day from current state.
    # If sim_date is provided, jumps to that date (accelerated mode).
    # Returns list of event dicts generated this run.
```

**Event probabilities per day:**

| Event | Probability | Condition |
|-------|-------------|-----------|
| `DEVICE_ENROLLED` | 15% | Always possible |
| `CVE_PUBLISHED` | 30% | Must not be duplicate (same CVE on same asset) |
| `CVE_PATCHED` | 20% | Only patches non-permanent vulns |
| `USER_ONBOARDED` | 5% | SAM must not already exist |
| `USER_DISABLED` | 3% | Only disables non-permanent staff |
| `LOGIN_SUSPICIOUS` | 10% | Always possible — informational only |

**Organic CVE pool** (`_ORGANIC_CVES` in daily_engine.py): 8 real CVEs from 2024, randomly assigned to servers. These cycle through and some get patched, keeping the vuln count realistic.

---

### `src/agents/it_admin.py`

```python
class ITAdminAgent:
    def run_weekly_upload() -> dict
    # Runs the full upload cycle.
    # Returns upload_summary dict (passed directly to AuditorAgent.run_audit())

# upload_summary structure:
{
    "sim_date": "2026-07-07",
    "uploaded_at": "2026-07-07T09:12:34Z",
    "scans": [
        {
            "parser_slug": "defender_endpoint",
            "scan_id": "abc123",
            "status": "completed",
            "assets_discovered": 592,
            "attack_paths": ["AP-K12-001", ...],
            "risk_score": 10.0,
            "parse_errors": 0
        },
        ...
    ],
    "total_uploaded": 8,
    "total_errors": 0,
    "errors": []
}
```

Upload log written to `logs/upload_log.jsonl` — one JSON record per weekly run.

---

### `src/agents/auditor.py`

```python
class AuditorAgent:
    def run_audit(upload_summary: dict) -> dict
    # Validates upload_summary + calls GET /api/v1/attack-paths/.
    # Returns audit_record dict.

# audit_record structure:
{
    "sim_date": "2026-07-07",
    "audited_at": "2026-07-07T09:15:01Z",
    "result": "PASS",               # or "FAIL"
    "checks": [
        {
            "name": "all_scans_uploaded",
            "layer": 1,
            "result": "PASS",
            "detail": "8/8 scans completed successfully"
        },
        ...
    ],
    "failing_checks": [],           # list of check names that failed
    "consecutive_passes": 4
}
```

**Check names** (Layer 1–3, Phase 1):
- `all_scans_uploaded`
- `no_parse_errors`
- `sufficient_assets_discovered`
- `defender_produced_assets`
- `tenable_scan_completed`
- `defender_vuln_scan_completed`
- `chrome_management_scan_completed`
- `all_k12_attack_paths_present`
- `attack_path_AP-K12-001`
- `attack_path_AP-K12-002`
- `attack_path_AP-K12-003`
- `attack_path_AP-K12-004`

---

### `src/runner.py`

CLI entry point. Commands:

```python
cmd_weekly()              # upload + audit
cmd_daily(sim_date=None)  # advance state one day
cmd_advance(days)         # advance N days, weekly upload every 7th
cmd_status()              # print state summary
cmd_schedule()            # start APScheduler (blocking)
```

Scheduled jobs (APScheduler):
- `daily_engine` — cron `hour=0, minute=1`
- `weekly_cycle` — cron `day_of_week="mon", hour=9, minute=0`
- Timezone: `America/Los_Angeles`

---

## Data Schemas

### `district_state/current.json`

Full structure:

```json
{
  "version": 1,
  "initialized_at": "2026-06-28T12:00:00Z",
  "sim_date": "2026-07-07",
  "devices": {
    "servers": [
      {
        "id": "dev-srv-001",
        "name": "sis-server",
        "fqdn": "sis-server.lusd.local",
        "os": "Windows Server 2019 Standard",
        "os_version": "10.0 (17763)",
        "role": "SIS",
        "public_ip": "203.0.113.10",
        "internal_ip": "10.3.0.10",
        "zone": "DMZ",
        "risk": "High",
        "enabled": true,
        "is_server": true
      }
    ],
    "windows_endpoints": [
      {
        "id": "dev-0001",
        "name": "WIN-STAFF-001",
        "fqdn": "win-staff-001.lusd.local",
        "os": "Windows",
        "os_platform": "Windows",
        "os_version": "10.0.19044.2486",
        "public_ip": "",
        "internal_ip": "10.1.1.1",
        "mac": "00:50:56:00:00:01",
        "group": "Staff-Laptops",
        "tags": "",
        "risk": "Medium",
        "exposure": "Medium",
        "enabled": true,
        "is_server": false,
        "last_seen": "2026-07-06 14:22:01"
      }
    ],
    "chromebooks": [ ... ],   // 1,400 entries
    "macs": [],
    "ios_devices": []
  },
  "vulnerabilities": {
    "permanent": [
      {
        "cve": "CVE-2023-46604",
        "cvss": 9.8,
        "risk": "Critical",
        "asset_fqdn": "sis-server.lusd.local",
        "port": 61616,
        "name": "Apache ActiveMQ Remote Code Execution",
        "plugin_id": 184720,
        "permanent": true
      }
    ],
    "active": [
      {
        "cve": "CVE-2023-36884",
        "cvss": 7.5,
        "risk": "High",
        "asset_fqdn": "dc01.lusd.local",
        "port": 443,
        "name": "Windows HTML RCE",
        "plugin_id": 174713,
        "permanent": false,
        "discovered_date": "2026-06-28"
      }
    ]
  },
  "users": {
    "permanent": [ ... ],   // 6 seeded accounts
    "staff": [ ... ],       // 420 generated + any added by daily engine
    "disabled": [ ... ]     // accounts disabled by daily engine
  },
  "network": {
    "flat_network": true
  },
  "events_total": 0
}
```

### Device record fields

| Field | Type | Notes |
|-------|------|-------|
| `id` | str | `"dev-NNNN"` for endpoints, `"dev-srv-NNN"` for servers |
| `name` | str | Hostname without domain |
| `fqdn` | str | Full qualified domain name |
| `os` | str | OS string (used in Defender `OSPlatform` column) |
| `os_version` | str | |
| `public_ip` | str | Non-empty = internet-facing |
| `internal_ip` | str | Private IP |
| `mac` | str | MAC address |
| `group` | str | AD group / Defender MachineGroup |
| `risk` | str | `"Critical"`, `"High"`, `"Medium"`, `"Low"` |
| `is_server` | bool | Routes to `devices.servers` vs `devices.windows_endpoints` |

### Vulnerability record fields

| Field | Type | Notes |
|-------|------|-------|
| `cve` | str | CVE-YYYY-NNNNN format |
| `cvss` | float | 0.0–10.0 |
| `risk` | str | `"Critical"`, `"High"`, `"Medium"`, `"Low"` |
| `asset_fqdn` | str | Matches `fqdn` of a server or endpoint name |
| `port` | int | Affected port |
| `permanent` | bool | If `true`, never removed by daily engine |

### User record fields

| Field | Type | Notes |
|-------|------|-------|
| `sam` | str | SAM account name (AD username) |
| `display` | str | Full display name |
| `email` | str | |
| `enabled` | bool | |
| `groups` | list[str] | AD group memberships |
| `permanent` | bool | If `true`, never modified by daily engine |

---

## API Integration

### Upload endpoint

```
POST /api/v1/scans/upload
Authorization: Bearer <cognito-id-token>
Content-Type: multipart/form-data

Fields:
  name          (string) Human-readable scan name
  parser_slug   (string) Must match a key in backend PARSER_REGISTRY

File:
  file          (binary) CSV or JSON content
                Content-Type: text/csv OR application/json
```

Response (201 Created):
```json
{
  "id": "scan-uuid",
  "status": "pending",
  "name": "Defender Endpoint Export — 2026-07-07",
  "parser_slug": "defender_endpoint",
  "created_at": "2026-07-07T09:12:00Z"
}
```

### Scan status polling

```
GET /api/v1/scans/{scan_id}
Authorization: Bearer <cognito-id-token>
```

Response when complete:
```json
{
  "id": "scan-uuid",
  "status": "completed",
  "result_summary": {
    "assets_discovered": 592,
    "attack_paths": ["AP-K12-001", "AP-K12-002", "AP-K12-003", "AP-K12-004"],
    "risk_score": 10.0,
    "parse_errors": 0
  }
}
```

Status values: `pending` → `running` → `completed` | `failed`

### Attack paths endpoint

```
GET /api/v1/attack-paths/
Authorization: Bearer <cognito-id-token>
```

Response:
```json
[
  {
    "id": "ap-uuid",
    "pattern_id": "AP-K12-001",
    "slug": "AP-K12-001",
    "severity": "critical",
    "description": "Staff endpoint with unpatched CVE can reach Domain Controller"
  },
  ...
]
```

The Auditor matches on `pattern_id`, `slug`, or `id` fields — it checks all three.

### Provision endpoint (setup only)

```
POST /auth/provision
x-provision-secret: <secret>
Content-Type: application/json

{
  "sub": "<cognito-user-sub>",
  "email": "jsmith@lusd.local",
  "company_name": "Lakewood Unified School District",
  "username": "jsmith",
  "user_pool_id": "us-west-2_XXXXXXXXX"
}
```

Response:
```json
{ "tenant_id": "tenant-uuid" }
```

Idempotent — if called again for the same `sub`, returns existing tenant.

---

## CSV Format Specifications

These are the exact headers required by each backend parser. The generator output must match these precisely (case-sensitive).

### `defender_endpoint`

```
DeviceId,DeviceName,OSPlatform,OSVersion,RiskScore,ExposureLevel,PublicIP,MachineGroup,Tags
```

- `OSPlatform`: `"Windows"` → endpoint, `"Windows Server"` → server (parser uses `"server" in os_platform_raw.lower()`)
- `RiskScore`: `"High"`, `"Medium"`, `"Low"` — not `"Critical"`, not numeric
- `PublicIP`: non-empty string → `is_internet_facing=True`

### `tenable`

```
Plugin ID,CVE,CVSS v3.0 Base Score,CVSS v2.0 Base Score,Risk,Host,Port,Name,Plugin Output
```

- `CVE`: skip row if empty or `"N/A"`
- `Host`: used as `raw_asset_id` — should be FQDN or IP
- `CVSS v3.0 Base Score`: preferred; `CVSS v2.0 Base Score` used as fallback
- `Risk`: `"Critical"`, `"High"`, `"Medium"`, `"Low"` (maps to exploitability)
- `Plugin Output`: checked for KEV keywords (`"actively exploited"`, `"ransomware"`, etc.)
- One CVE per row (comma-separated CVEs in one field → split into multiple `CanonicalVuln` records by parser)

### `active_directory` (computers)

Auto-detected by presence of `DNSHostName` + `OperatingSystem` + `LastLogonDate` headers:

```
Name,DNSHostName,OperatingSystem,OperatingSystemVersion,Enabled,LastLogonDate
```

- `DNSHostName` preferred as `raw_id`; falls back to `Name`
- `OperatingSystem` containing `"server"` → `NodeType.server`
- `Enabled`: `"False"`, `"0"`, `"no"` → `Severity.info`
- `LastLogonDate` > 90 days ago → `Severity.low` (stale machine)

### `active_directory` (users)

Auto-detected by presence of `SamAccountName` + `DisplayName` + `EmailAddress` + `MemberOf` headers:

```
SamAccountName,DisplayName,EmailAddress,Enabled,MemberOf
```

- `SamAccountName` = `raw_id`
- `MemberOf`: semicolon-separated group names → `technology_stack`
- `Enabled`: `"False"` → `Severity.info`

### `cisco_meraki`

```
timestamp,src_ip,src_mac,dst_ip,dst_port,protocol,disposition,ssid
```

- `disposition`: `"block"` or `"deny"` rows are discarded by parser
- `dst_ip` empty or `127.x.x.x` → discarded
- `src_ip` preferred; falls back to `src_mac` if empty
- Deduplication on `(src_ip, dst_ip, edge_type)` — duplicates silently dropped
- Port → EdgeType mapping: 445→SMB, 389→LDAP, 88→Kerberos, 3389→RDP, 22→SSH, 443→HTTPS

---

## Attack Path Trigger Logic

The backend's attack path engine runs Neo4j graph traversal after each scan batch. Understanding what triggers each path is critical for ensuring generators produce the right data.

### AP-K12-001 — Staff Endpoint → Domain Controller

**Required data inputs:**
1. `defender_endpoint`: endpoint with `RiskScore=High`
2. `tenable`: CVE with `Host` matching an endpoint, `Risk=Critical` or `High`
3. `active_directory` (computers): server with `OperatingSystem` containing `"Domain Controller"`
4. `cisco_meraki`: connection from staff VLAN → server VLAN

**What the generator guarantees:**
- 580 endpoints uploaded (5% are High risk)
- CVE-2023-23397 (CVSS 9.8) on representative endpoint `WIN-STAFF-042` in permanent vulns
- DC01 always in AD computers export
- Meraki includes staff → DC01 flows on port 88 (Kerberos)

### AP-K12-002 — Internet-Facing Server → Internal Pivot

**Required data inputs:**
1. `defender_endpoint`: server with non-empty `PublicIP`
2. `tenable`: CVE on that same server (FQDN must match)
3. Internal server also present in AD computers export

**What the generator guarantees:**
- `sis-server` always has `PublicIP=203.0.113.10` in Defender export
- CVE-2023-46604 always has `asset_fqdn=sis-server.lusd.local` in Tenable export
- DC01, DB01 always present in AD computers export
- Meraki includes vendor RDP flow to SIS server internal IP

### AP-K12-003 — Unpatched Critical CVE on Server

**Required data inputs:**
1. `tenable`: CVE with `Risk=Critical` or `CVSS v3.0 Base Score >= 9.0`

**What the generator guarantees:**
- CVE-2023-46604 (CVSS 9.8, Risk=Critical) always in Tenable output
- CVE-2023-23397 (CVSS 9.8, Risk=Critical) on endpoint

### AP-K12-004 — Student VLAN Reaches Server VLAN

**Required data inputs:**
1. `cisco_meraki`: flow with `src_ip` in `10.2.x.x`, `dst_ip` in `10.4.x.x`, `disposition=allow`

**What the generator guarantees:**
- `meraki_generator.py` hardcodes 5 such flows in every export
- `src_ip` = `10.2.1.x` (student VLAN), `dst_ip` = `10.4.0.10` (DC01), `dst_port=445`, `disposition=allow`
- These are never removed or conditional

**If AP-K12-004 is missing:** Check that `disposition` is `"allow"` not `"block"` and that `dst_ip` starts with `10.4.` not `10.1.`. If data is correct, check the Neo4j LIMIT issue described in "Known Bugs and Postmortems" — Pattern 2 needs `LIMIT 500` to avoid staff paths saturating the result set.

**If AP-K12-003 is missing:** Check that the SIS/admin-portal server has `is_internet_facing=True` and `type='Server'` in Neo4j (use `GET /api/v1/network/` to confirm `src_facing=true, src_type=Server`). If data is correct, check the Neo4j LIMIT issue — Pattern 1 needs `LIMIT 500` to avoid internet-facing endpoint 2-hop paths saturating the result set before the server 1-hop path is returned.

---

## State Machine

### First run (no `current.json`)

```
python -m src.runner status (or weekly)
    │
    └── load_state()
          │
          current.json does not exist
          │
          └── _initialize_fresh_state()
                │
                ├── Generate 580 Windows endpoints (loop n=1..580)
                ├── Generate 1,400 Chromebooks
                ├── Generate 420 staff users (last 20 are stale)
                ├── Set permanent servers (6)
                ├── Set permanent vulns (3 CVEs)
                ├── Set permanent users (6 accounts)
                ├── Generate 3 initial active vulns
                │
                └── save_state() → writes current.json
```

The RNG seed is `seeded_rng(date.today().isoformat(), "init")`. Same calendar day = same initial district. Different calendar day = slightly different devices and users (by design — prevents "always the same data" stale behavior).

### Subsequent runs

```
python -m src.runner weekly
    │
    ├── load_state()  ← reads current.json
    │
    ├── generate_weekly_scans(state)  ← pure CSV generation, no mutations
    │
    ├── ITAdminAgent.run_weekly_upload()
    │     └── upload each ScanSpec, wait for completion
    │
    └── AuditorAgent.run_audit(upload_summary)
          └── Layer 1: check upload counts
          └── Layer 2: check asset counts
          └── Layer 3: GET /attack-paths/, check all 4 K-12 paths present
          └── update consecutive_passes.json
```

State is only mutated by `DailyEngine.run()`. Weekly cycle reads state but does not write it.

### Accelerated mode

```
python -m src.runner advance 90
    │
    ├── for i in range(90):
    │     new_date = current_date + i+1 days
    │     DailyEngine.run(sim_date=new_date)
    │         └── mutates state, writes changelog
    │     if (i+1) % 7 == 0:
    │         run weekly upload silently
    │
    └── 90 days in ~15 hours (depending on backend processing speed)
```

---

## Adding a New Generator

Pattern for Phase 2 — adding a new parser generator.

### Step 1: Create the generator file

```python
# src/generators/parsers/qualys_generator.py
"""
Generate Qualys VM vulnerability CSV from district state.
Headers match QualysParser.DETECT_HEADERS: IP, QID, Title, Severity, CVE ID, CVSS, Category
"""
from src.generators.district_state import DistrictState
from src.generators.base_generator import to_csv


def generate(state: DistrictState) -> str:
    headers = ["IP", "QID", "Title", "Severity", "CVE ID", "CVSS", "Category"]
    rows = []
    for vuln in state.all_active_vulns:
        # ... map state fields to Qualys CSV columns
        rows.append([...])
    return to_csv(headers, rows)
```

**Rules:**
- Accept only `DistrictState`, return only `str`
- Use `seeded_rng(state.sim_date, "<tool_name>")` for any randomness
- Match the exact headers from the backend parser's `DETECT_HEADERS` attribute
- Never call `save_state()` or make API calls

### Step 2: Register in `weekly_generator.py`

Add an entry to `_GENERATOR_MAP`:

```python
from src.generators.parsers import qualys_generator

_GENERATOR_MAP["qualys"] = (
    lambda state: qualys_generator.generate(state),
    "qualys_vulns_{date}.csv",
    "csv",
    "Qualys VM Scan",
)
```

### Step 3: Add to the tenant's `profile.json`

```json
"tool_stack": ["defender_endpoint", "tenable", "active_directory", "qualys", ...]
```

No Python changes to the auditor needed — it automatically checks the tool_stack and verifies asset counts accordingly.

### Step 4: Update auditor expected ranges (optional)

If you want tool-specific checks in `src/agents/auditor.py`, add a block to `_check_parser_output`.

### Step 4: Verify parser slug

Check `backend/app/parsers/registry.py` — the `parser_slug` must be a key in `PARSER_REGISTRY`. The 41 registered slugs are:

```
Assets:     defender_endpoint, crowdstrike, sentinelone, carbon_black, sophos,
            aws_security_hub, intune, jamf, chrome_management, panw_iot,
            windows_event_logon
Vulns:      qualys, tenable, rapid7, defender_vuln
Alerts:     defender_alerts, crowdstrike_detections, sentinel, splunk
Identity:   active_directory, azure_ad, okta, cisco_ise, google_workspace,
            okta_syslog
Network:    cisco_meraki, fortigate, sonicwall, ubiquiti_unifi, cisco_panorama,
            vpc_flow, azure_nsg_flow, gcp_vpc_flow, defender_network,
            crowdstrike_network, sentinelone_network, carbon_black_network,
            cortex_xdr_network, prisma_cloud
```

---

## Error Handling Patterns

### Upload errors

When a scan upload fails, `ITAdminAgent._upload_one()` catches the exception and returns:
```python
{"parser_slug": "...", "scan_id": "", "status": "failed", "error": str(exc)}
```

The error is included in `upload_summary["errors"]`. The auditor's `all_scans_uploaded` check fails if `total_errors > 0`.

**Do not retry automatically.** Transient errors (backend restart, timeout) will self-correct on next weekly run. Persistent errors indicate a real bug — log them and investigate.

### Attack path API errors

If `GET /api/v1/attack-paths/` fails, the auditor records:
```python
{"name": "attack_path_api_reachable", "layer": 3, "result": "FAIL", "detail": "..."}
```

This fails the weekly audit (FAIL → consecutive passes reset). This is intentional — if the attack path API is down, the product is broken.

### State corruption

If `current.json` is corrupt (invalid JSON, missing keys), `load_state()` will raise a `json.JSONDecodeError` or `KeyError`. The fix is to delete `current.json` and let `_initialize_fresh_state()` regenerate it. This loses organic evolution history — acceptable because the permanent fixtures will immediately re-establish all attack path conditions.

---

## Known Bugs and Postmortems

### Systemic Issue: Neo4j Cypher LIMIT Applied Before Python Dedup

**Root cause (affects all 4 patterns):**

`run_attack_paths()` in `backend/app/utils/attack_path_runner.py` runs 4 Cypher queries. Each query has a `LIMIT N`. Neo4j applies that limit *before* the results reach the Python `_collect()` function, which deduplicates paths using a `seen_patterns` set keyed on `(entry_type, internet_facing, entry_subnet, target_node_id)`.

As the graph grows over weeks of uploads, some patterns generate many redundant paths (same subnet hitting the same target via slightly different intermediate nodes). These redundant paths exhaust the `LIMIT`, preventing important-but-rarer paths from ever being returned by Neo4j.

**The fix:** All 4 patterns now use `LIMIT 500`. Python dedup bounds the actual output to O(subnets × targets) ≈ 50 paths. The large limit is safe — Neo4j returns efficiently and the Python layer collapses the redundancy.

**Rule:** Never reduce these limits below 500. If a pattern seems to return too many results, the Python dedup will handle it. The bottleneck is Neo4j LIMIT, not Python memory.

---

### Postmortem: AP-K12-004 Missing After ~25 Weeks (Resolved 2026-07-08)

**Symptom:** Lakewood AP-K12-004 ("Student Device → Administrative Network Pivot") stopped appearing after ~25 weeks of weekly uploads.

**Root cause:** Pattern 2 Cypher (`Endpoint → critical, NOT internet_facing`) had `LIMIT 20`. As the graph accumulated staff endpoint→DC Kerberos edges from weekly Meraki uploads, all 20 slots filled with staff 1-hop paths (WIN-STAFF-xxx → dc01, one per endpoint seen that week). The 5 hardcoded student stub flows (`10.2.1.x → 10.4.0.10`) were never reached — Neo4j returned 20 staff paths ordered by DESC length before getting to student paths.

**How detected:** Lakewood audit log showed consistent `FAIL` with `"Missing: ['AP-K12-004']"` starting ~week 25 of operation.

**Fix:** Changed Pattern 2 `LIMIT 20` → `LIMIT 500`. Deployed to PathDefendCompute.

**File:** `backend/app/utils/attack_path_runner.py` Pattern 2 Cypher, comment added inline.

---

### Postmortem: AP-K12-003 Missing Consistently for Westridge (Resolved 2026-07-10)

**Symptom:** Westridge AP-K12-003 ("Unpatched SIS → Direct Database Dump") never appeared in Westridge audits despite `admin-portal` (SIS server) having `internet_facing=True` and a 1-hop edge to `wusd-db01`.

**Root cause:** Pattern 1 Cypher (`internet_facing → critical`) had `LIMIT 20` with `ORDER BY length(path) DESC`. Westridge has ~24 internet-facing staff endpoints (3% of 800 endpoints get `public_ip` set at initialization by `crowdstrike_generator.py`). Each of these endpoints has 2-hop paths (endpoint → DC → DB). With 24 endpoints × multiple 2-hop paths, all 20 LIMIT slots were filled with these longer staff endpoint paths. The 1-hop `admin-portal → wusd-db01` path (shorter, lower priority under DESC ordering) was never reached.

**Key insight:** `assign_k12_pattern_id()` returns `"AP-K12-003"` only when `entry.internet_facing=True AND entry.type=='Server'`. `admin-portal` meets both conditions (CrowdStrike uploads it as `NodeType.server` with `is_internet_facing=True`), but the path was never in Neo4j's return set.

**How detected:** Live debug using `GET /api/v1/network/` confirmed `admin-portal` had correct `src_facing=True, src_type=Server` in Neo4j. The path data was right — the query was cutting it off.

**Fix:** Changed Pattern 1 `LIMIT 20` → `LIMIT 500`. Deployed to PathDefendCompute.

**File:** `backend/app/utils/attack_path_runner.py` Pattern 1 Cypher, comment added inline.

**Lesson:** When a new tenant district is created, verify no more than ~5 internet-facing endpoints exist (only servers should have `public_ip`). If 3% of all Windows endpoints get public IPs, they will appear in Pattern 1 and can exhaust the limit for server-type entries. Review `crowdstrike_generator.py` to ensure only `is_server=True` devices get a `public_ip`.

---

## Planning Document Index

These documents define the product requirements and design decisions that the code implements. Read before making architectural changes.

| Document | What to read it for |
|----------|---------------------|
| [`overview.md`](overview.md) | Goals, principles, success criteria — "why" |
| [`district-profile.md`](district-profile.md) | Full device inventory, all 41 tools, user population details |
| [`organic-evolution.md`](organic-evolution.md) | All event types, time-aware probabilities, changelog format |
| [`scenarios.md`](scenarios.md) | Every attack scenario — what fires, what doesn't, boundary cases |
| [`validation.md`](validation.md) | All 6 validation layers, check thresholds, failure classification |
| [`agents.md`](agents.md) | All 6 agents (Phase 2 adds Attacker, Chaos, New Employee, CTO) |
| [`data.md`](data.md) | Data generation plan for all 41 parsers — field mappings |
| [`architecture.md`](architecture.md) | Technical design, component interactions |
| [`schedule.md`](schedule.md) | Weekly/monthly/quarterly schedule — what runs when |
| [`roadmap.md`](roadmap.md) | Phase 1–4 build order, what each phase adds |
