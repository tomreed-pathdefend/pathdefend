# PathDefend Collector

## Overview

PathDefend Collector is a lightweight open-source script that runs on any machine inside the district's network. It automatically downloads exports from each security tool the district uses and uploads them to PathDefend — replacing the manual CSV download/upload workflow entirely.

**The IT director installs it once (30 minutes). It runs every night. PathDefend always has fresh data.**

This is Phase 1.5 — the bridge between manual file upload (Phase 1) and full cloud API connectors (Phase 2). It requires zero backend changes, zero agent deployment on endpoints, and keeps all credentials on the customer's own infrastructure.

---

## Why Collector, Not Full API Connectors

| Dimension | Collector (Phase 1.5) | Full API Connectors (Phase 2) |
|-----------|----------------------|-------------------------------|
| Backend changes needed | None | Significant — scheduler, credential vault, per-tenant connector jobs |
| Build time | 2–4 weeks | 3–6 months |
| Runs on | IT director's server or workstation | PathDefend cloud |
| Credential storage | Customer's own machine | PathDefend stores credentials (SOC 2 required) |
| Works with on-prem tools | Yes — AD, on-prem Nessus, local FortiGate | No — cloud can't reach on-prem |
| Failure blast radius | One district's script fails, others unaffected | Bug affects all tenants using that connector |
| Works today | Yes | Requires Phase 2 infrastructure |

The credential storage point is the critical one. Storing Defender tenant IDs, Tenable API keys, and Meraki credentials in PathDefend's cloud creates a security liability that requires SOC 2 Type II before any serious district will accept it. The Collector keeps credentials on the customer's own infrastructure, sidestepping that requirement entirely in Phase 1.

---

## Architecture

```
collector/
├── collect.py              # Main orchestrator — runs all enabled tools, uploads results
├── config.yaml             # Tool credentials + PathDefend settings (customer fills this in)
├── tools/
│   ├── defender.py         # Microsoft Defender for Endpoint → CSV
│   ├── active_directory.py # Active Directory computers + users → CSV (runs PowerShell locally)
│   ├── tenable.py          # Tenable.io / Nessus → CSV
│   ├── meraki.py           # Cisco Meraki Dashboard API → CSV
│   ├── google_workspace.py # Google Workspace / Chrome Management → CSV
│   ├── crowdstrike.py      # CrowdStrike Falcon → CSV
│   ├── fortigate.py        # FortiGate REST API → CSV
│   └── ...                 # One file per tool (same pattern)
├── upload.py               # POSTs each CSV to PathDefend /api/v1/scans/upload
├── requirements.txt        # requests, pyyaml, pywin32 (Windows only)
└── install/
    ├── windows_task.ps1    # Registers Windows Task Scheduler job
    └── cron_install.sh     # Installs cron job (Linux/Mac)
```

---

## Config File

The IT director fills in `config.yaml` once during setup:

```yaml
pathdefend:
  api_key: "pd_live_xxxxxxxxxxxxxxxxxxxx"   # From PathDefend Settings → API Keys
  url: "https://api.pathdefend.com"
  upload_timeout: 300                        # seconds per file upload

schedule:
  hour: 2          # Run at 2:00 AM local time
  timezone: "America/Los_Angeles"

tools:
  defender_endpoint:
    enabled: true
    tenant_id: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
    client_id: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
    client_secret: "your-client-secret"

  active_directory:
    enabled: true
    # Runs locally via PowerShell — no credentials needed if run on a domain-joined machine
    # Or specify a remote DC:
    server: ""       # Leave blank to use the current machine's domain

  tenable:
    enabled: true
    access_key: "xxxxxxxxxxxxxxxxxxxx"
    secret_key: "xxxxxxxxxxxxxxxxxxxx"
    url: "https://cloud.tenable.com"    # Or your on-prem Nessus URL

  cisco_meraki:
    enabled: true
    api_key: "xxxxxxxxxxxxxxxxxxxx"
    network_id: "N_xxxxxxxxxxxx"        # From Meraki Dashboard URL

  google_workspace:
    enabled: false
    service_account_json: "/path/to/service-account.json"
    admin_email: "admin@district.edu"   # Delegated admin account

  crowdstrike:
    enabled: false
    client_id: "xxxxxxxxxxxxxxxxxxxx"
    client_secret: "xxxxxxxxxxxxxxxxxxxx"
    base_url: "https://api.crowdstrike.com"

  fortigate:
    enabled: false
    host: "192.168.1.1"
    api_token: "xxxxxxxxxxxxxxxxxxxx"
    verify_ssl: false   # Set true if FortiGate has a valid cert
```

---

## Per-Tool Collection Logic

### Microsoft Defender for Endpoint

Uses the Microsoft Graph API / Defender ATP API with an Azure AD app registration:

```
Required permissions: Machine.Read.All (application permission)
Endpoint: GET /api/machines
Output: defender_endpoint CSV matching DefenderEndpointParser.DETECT_HEADERS
```

The IT director creates an Azure AD app registration with `Machine.Read.All` and provides the `tenant_id`, `client_id`, `client_secret`. The script OAuth2s with client credentials flow (no user sign-in needed).

**Estimated collection time:** 30–60 seconds for 500–2,000 devices.

---

### Active Directory

Runs PowerShell locally on a domain-joined machine (or via WinRM to a remote DC):

```powershell
# Computers
Get-ADComputer -Filter * -Properties Name,DNSHostName,OperatingSystem,
  OperatingSystemVersion,Enabled,LastLogonDate | Export-Csv ad_computers.csv

# Users
Get-ADUser -Filter * -Properties SamAccountName,DisplayName,
  EmailAddress,Enabled,MemberOf | Export-Csv ad_users.csv
```

No credentials needed if the Collector runs on a domain-joined machine under a service account with AD read access. This is the easiest tool to automate — the export is a single PowerShell one-liner the IT director already knows.

**Estimated collection time:** 10–30 seconds.

---

### Tenable.io / Nessus

Uses the Tenable REST API:

```
Endpoint: GET /workbenches/assets/vulnerabilities (Tenable.io)
         Or local Nessus: GET /scans/{scan_id}/export
Output: tenable CSV matching TenableParser.DETECT_HEADERS
```

For on-premise Nessus, the Collector connects to the local appliance directly. For Tenable.io, it uses cloud API keys. The script handles pagination automatically.

**Estimated collection time:** 60–120 seconds for typical K-12 vuln data.

---

### Cisco Meraki

Uses the Meraki Dashboard API:

```
Endpoint: GET /networks/{networkId}/events?productType=appliance
Output: cisco_meraki CSV matching CiscoMerakiParser.DETECT_HEADERS
```

The API key is a single string from the Meraki Dashboard (Organization → Settings → API access). No OAuth required.

**Estimated collection time:** 30–60 seconds.

---

### Google Workspace / Chrome Management

Uses the Google Admin SDK with a service account and domain-wide delegation:

```
Endpoint: GET /admin/directory/v1/customer/my_customer/devices/chromeos
Output: chrome_management CSV matching ChromeManagementParser.DETECT_HEADERS
```

This is the most complex setup — requires creating a service account in Google Cloud Console, enabling domain-wide delegation, and granting the Admin SDK Chrome Management read scope. PathDefend provides a step-by-step guide in the integration documentation.

**Estimated collection time:** 60–180 seconds for 1,000–2,000 Chromebooks.

---

### CrowdStrike Falcon

Uses the CrowdStrike API with OAuth2 client credentials:

```
Endpoint: GET /devices/queries/devices/v1 + GET /devices/entities/devices/v2
Output: crowdstrike CSV matching CrowdStrikeParser.DETECT_HEADERS
```

**Estimated collection time:** 30–60 seconds.

---

### FortiGate

Uses the FortiGate REST API (local access only — not cloud):

```
Endpoint: GET /api/v2/log/traffic/forward
Output: fortigate CSV matching FortiGateParser.DETECT_HEADERS
```

The Collector must run on a machine that can reach the FortiGate management IP. API token is generated from the FortiGate admin UI.

**Estimated collection time:** 30–90 seconds depending on log volume.

---

## Upload Logic

After collection, `upload.py` POSTs each file to PathDefend:

```python
POST /api/v1/scans/upload
Headers: X-API-Key: pd_live_xxxx    # Agent API key (not Cognito)
Body: multipart/form-data
  name: "Defender Endpoint — 2025-11-09"
  parser_slug: "defender_endpoint"
  file: <csv content>
```

The agent API key (`X-API-Key` header) is already implemented in the backend — the same mechanism used by the AI tenant. No Cognito authentication needed. The IT director generates their API key from PathDefend Settings → API Keys.

Upload order matters — Collector uploads in dependency order:
1. `defender_endpoint` (assets — establishes the node base)
2. `active_directory` computers (enriches nodes with AD data)
3. `active_directory` users (identity layer)
4. `tenable` (vulnerability layer)
5. `cisco_meraki` / network tools (edge layer — triggers attack path computation)
6. `chrome_management` (Chromebook inventory)
7. Alert tools last (enrichment only)

---

## IT Director Experience

### One-Time Setup (~30 minutes)

```bash
# 1. Download and extract
curl -L https://pathdefend.com/collector/latest.zip -o collector.zip
unzip collector.zip && cd pathdefend-collector

# 2. Install dependencies
pip install -r requirements.txt

# 3. Fill in config
copy config.example.yaml config.yaml
notepad config.yaml   # Fill in API keys and tool credentials

# 4. Test each tool connection
python collect.py --test

# 5. Run once manually to verify
python collect.py --once

# 6. Install the scheduled task
# Windows:
powershell -File install/windows_task.ps1
# Linux/Mac:
bash install/cron_install.sh
```

`--test` output:
```
[OK]  defender_endpoint  — connected, 583 devices found
[OK]  active_directory   — connected, 421 users, 602 computers found
[OK]  tenable            — connected, 47 vulnerabilities found
[OK]  cisco_meraki       — connected, 1,247 events found
[SKIP] google_workspace  — disabled in config
[OK]  PathDefend API     — api.pathdefend.com reachable, api key valid

Ready. Run 'python collect.py --once' to upload now, or install the scheduler.
```

### Every Night After That

```
02:00 AM — Collector runs (all tools collect + upload in sequence)
02:07 AM — All uploads complete, attack graph updated
02:07 AM — DailySnapshot created in PathDefend
Morning   — IT director logs in, sees current state
```

**Zero daily effort. Data is always fresh.**

---

## Scheduling

### Windows Task Scheduler

`install/windows_task.ps1` registers a daily task:

```powershell
$action = New-ScheduledTaskAction -Execute "python" `
  -Argument "C:\pathdefend-collector\collect.py" `
  -WorkingDirectory "C:\pathdefend-collector"

$trigger = New-ScheduledTaskTrigger -Daily -At "2:00AM"

$settings = New-ScheduledTaskSettingsSet `
  -ExecutionTimeLimit (New-TimeSpan -Hours 1) `
  -RestartCount 2 `
  -RestartInterval (New-TimeSpan -Minutes 5)

Register-ScheduledTask -TaskName "PathDefend Collector" `
  -Action $action -Trigger $trigger -Settings $settings `
  -RunLevel Highest
```

### Linux / Mac (cron)

`install/cron_install.sh` adds to crontab:

```bash
0 2 * * * cd /opt/pathdefend-collector && python collect.py >> /var/log/pathdefend-collector.log 2>&1
```

---

## Error Handling

### Tool collection failure

If one tool fails to collect (API down, bad credentials, rate limit), the Collector:
1. Logs the error with full details
2. Skips that tool
3. Continues uploading other tools
4. Sends a failure notification to PathDefend (which surfaces in the UI as a warning)

A partial upload (5 of 6 tools) is better than no upload. PathDefend uses the most recent successful data for any missing tool.

### Upload failure

If an upload fails (network timeout, PathDefend API error), the Collector retries up to 3 times with exponential backoff. If all retries fail, the file is saved to `failed/YYYY-MM-DD/` for manual re-upload.

### Log output

All collector runs are logged to `logs/collector-YYYY-MM-DD.log`:

```
2025-11-09 02:00:01 INFO  Starting PathDefend Collector
2025-11-09 02:00:03 INFO  [defender_endpoint] Collected 583 devices in 2.1s
2025-11-09 02:00:12 INFO  [active_directory] Collected 421 users, 602 computers in 8.7s
2025-11-09 02:00:31 INFO  [tenable] Collected 47 vulnerabilities in 18.3s
2025-11-09 02:00:38 INFO  [cisco_meraki] Collected 1,247 events in 6.9s
2025-11-09 02:00:40 INFO  [upload] defender_endpoint → scan_id=abc123 (completed in 2.1s)
2025-11-09 02:00:43 INFO  [upload] active_directory computers → scan_id=def456 (completed in 2.8s)
2025-11-09 02:00:46 INFO  [upload] active_directory users → scan_id=ghi789 (completed in 2.6s)
2025-11-09 02:00:52 INFO  [upload] tenable → scan_id=jkl012 (completed in 6.4s)
2025-11-09 02:00:55 INFO  [upload] cisco_meraki → scan_id=mno345 (completed in 3.1s)
2025-11-09 02:00:55 INFO  Collector complete. 5/5 tools collected, 5/5 uploads succeeded.
2025-11-09 02:00:55 INFO  Total time: 54s
```

---

## Authentication

The Collector authenticates with PathDefend using an **agent API key** (`X-API-Key` header), not Cognito. This is the same mechanism used by the AI tenant:

- Generated from PathDefend Settings → API Keys → "Create Collector Key"
- Scoped to upload-only permissions (cannot read data, cannot manage members)
- Revocable — if a district's server is compromised, the key can be revoked without affecting the district's user accounts
- Stored in `config.yaml` on the district's own machine — PathDefend never sees the tool credentials

---

## Supported Tools — Phase 1.5

| Tool | Parser Slug | Auth Method | Complexity |
|------|------------|------------|------------|
| Microsoft Defender for Endpoint | `defender_endpoint` | Azure AD app (client credentials) | Low |
| Active Directory (computers) | `active_directory` | Local domain / WinRM | Very Low |
| Active Directory (users) | `active_directory` | Local domain / WinRM | Very Low |
| Tenable.io / Nessus | `tenable` | API key pair | Low |
| Cisco Meraki | `cisco_meraki` | Dashboard API key | Very Low |
| Google Workspace / Chrome Mgmt | `chrome_management` | Service account + delegation | Medium |
| CrowdStrike Falcon | `crowdstrike` | OAuth2 client credentials | Low |
| FortiGate | `fortigate` | REST API token | Low |
| SentinelOne | `sentinelone` | API token | Low |
| Qualys | `qualys` | Basic auth | Low |

These cover the tool stacks of ~80% of K-12 districts.

---

## Distribution

PathDefend Collector is published as:

1. **ZIP download** — from `pathdefend.com/collector` — no git required, IT director friendly
2. **GitHub repo** — open source (MIT license) — builds trust, allows community contributions, enables district IT teams to inspect what the script does with their credentials
3. **Chocolatey package** (Windows) — `choco install pathdefend-collector` — one command install for districts with a software management workflow

Being open source is a deliberate trust decision. K-12 IT directors are rightfully skeptical of running a script on their internal servers. Publishing the source code removes that objection.

---

## Connection to AI Tenant

The PathDefend Collector is structurally identical to the AI tenant's upload logic, adapted to pull from real tools instead of generating synthetic data:

| AI Tenant | Collector |
|-----------|-----------|
| `weekly_generator.py` generates CSV from district state | Tool scripts pull CSV from live tool APIs |
| `it_admin.py` uploads each ScanSpec | `upload.py` uploads each collected file |
| Uses `AGENT_API_KEY` env var | Uses `api_key` from `config.yaml` |
| Runs on `schedule --all` | Runs on Windows Task Scheduler / cron |

The upload path is identical. Only the data source changes.

---

## Roadmap

| Phase | Addition |
|-------|---------|
| **1.5 (now)** | Core tools: Defender, AD, Tenable, Meraki, Chrome Management |
| **1.5b** | Extended tools: CrowdStrike, FortiGate, SentinelOne, Qualys, Sophos |
| **2.0** | Cloud-side connectors replace Collector for cloud tools (Defender, Tenable.io, CrowdStrike). Collector retained for on-prem only tools (AD, FortiGate, on-prem Nessus) |
| **2.0b** | Collector auto-updates via PathDefend update channel — no manual ZIP download required |
