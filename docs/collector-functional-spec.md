# PathDefend Collector — Functional Specification

**Version:** 1.0
**Status:** Draft — pending review before build
**Phase:** 1.5 (bridge between manual file upload and full cloud API connectors)

---

## 1. Purpose and Scope

PathDefend Collector is a lightweight, open-source Python script that IT directors install once on any machine inside their district network. It automatically downloads exports from each security tool the district uses and uploads them to PathDefend every night — replacing the manual CSV download/upload workflow entirely.

**What it is:**
- A Python CLI script and package
- Open source (MIT license), published on GitHub and distributed as a ZIP download
- Runs on the IT director's own server or workstation
- Credentials stay on customer's machine — PathDefend never stores them

**What it is not:**
- An agent running on endpoints
- A cloud-side connector requiring SOC 2 credential storage
- A network appliance or sniffer

**This spec is the build contract.** Every detail below must be implemented exactly as written so the Collector uploads files that the existing PathDefend backend parsers accept without modification.

---

## 2. Package Structure

```
pathdefend-collector/
├── collect.py                  # Main CLI entry point
├── config.example.yaml         # Template config for IT director to copy
├── requirements.txt            # Python dependencies
├── README.md                   # IT director setup guide
├── tools/
│   ├── __init__.py
│   ├── base.py                 # BaseTool abstract class
│   ├── defender_endpoint.py    # Microsoft Defender for Endpoint
│   ├── active_directory.py     # Active Directory (computers + users)
│   ├── tenable.py              # Tenable.io / on-prem Nessus
│   ├── cisco_meraki.py         # Cisco Meraki Dashboard
│   ├── google_workspace.py     # Google Workspace / Chrome Management
│   ├── crowdstrike.py          # CrowdStrike Falcon
│   ├── fortigate.py            # FortiGate (traffic + UTM logs)
│   ├── sentinelone.py          # SentinelOne
│   └── qualys.py               # Qualys VM
├── upload.py                   # PathDefend upload client
├── logs/                       # Collector run logs (auto-created)
├── failed/                     # Failed upload queue (auto-created)
└── install/
    ├── windows_task.ps1        # Windows Task Scheduler registration
    └── cron_install.sh         # Linux/Mac cron installation
```

---

## 3. Configuration — `config.yaml`

The IT director copies `config.example.yaml` to `config.yaml` and fills in their credentials. This file must never leave their machine.

### 3.1 Full Schema

```yaml
pathdefend:
  api_key: "pd_live_xxxxxxxxxxxxxxxxxxxx"   # Required. From PathDefend Settings → API Keys
  url: "https://api.pathdefend.com"          # Required. PathDefend API base URL
  upload_timeout: 300                        # Optional. Seconds per upload. Default: 300

schedule:
  hour: 2                                    # Required. Hour to run (24h local time). Default: 2
  timezone: "America/Los_Angeles"            # Required. IANA timezone string

tools:
  defender_endpoint:
    enabled: true
    tenant_id: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
    client_id: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
    client_secret: "your-client-secret"

  active_directory:
    enabled: true
    server: ""          # Leave blank to use the current machine's domain
    # username/password only needed if running without domain context:
    username: ""
    password: ""

  tenable:
    enabled: true
    access_key: "xxxxxxxxxxxxxxxxxxxx"
    secret_key: "xxxxxxxxxxxxxxxxxxxx"
    url: "https://cloud.tenable.com"   # Or your on-prem Nessus URL

  cisco_meraki:
    enabled: true
    api_key: "xxxxxxxxxxxxxxxxxxxx"
    network_id: "N_xxxxxxxxxxxx"       # From Meraki Dashboard URL

  google_workspace:
    enabled: false
    service_account_json: "/path/to/service-account.json"
    admin_email: "admin@district.edu"  # Delegated admin account
    customer_id: "my_customer"         # Usually "my_customer"

  crowdstrike:
    enabled: false
    client_id: "xxxxxxxxxxxxxxxxxxxx"
    client_secret: "xxxxxxxxxxxxxxxxxxxx"
    base_url: "https://api.crowdstrike.com"

  fortigate:
    enabled: false
    host: "192.168.1.1"
    api_token: "xxxxxxxxxxxxxxxxxxxx"
    verify_ssl: false                  # Set true if FortiGate has a valid cert
    log_type: "traffic"               # "traffic" or "utm" or "both"
    max_rows: 5000                    # Max log rows to fetch per run

  sentinelone:
    enabled: false
    url: "https://your-tenant.sentinelone.net"
    api_token: "xxxxxxxxxxxxxxxxxxxx"

  qualys:
    enabled: false
    url: "https://qualysapi.qualys.com"
    username: "xxxxxxxxxxxxxxxxxxxx"
    password: "xxxxxxxxxxxxxxxxxxxx"
```

### 3.2 Validation Rules

The Collector validates config at startup before making any API calls:

| Field | Rule |
|-------|------|
| `pathdefend.api_key` | Required. Must start with `pd_live_` or `pd_test_` |
| `pathdefend.url` | Required. Must be a valid HTTPS URL |
| `schedule.hour` | Required. Integer 0–23 |
| `schedule.timezone` | Required. Must be a valid IANA timezone string |
| Each `tools.*.enabled: true` block | All required fields for that tool must be non-empty |

On validation failure: print a clear error message identifying the missing field, exit with code 1.

---

## 4. CLI Interface

### 4.1 Invocation

```bash
python collect.py [COMMAND] [OPTIONS]
```

### 4.2 Commands and Flags

| Command / Flag | Description |
|----------------|-------------|
| *(no args)* | Print help and exit |
| `--test` | Test all enabled tool connections. Print status for each. Do not upload. Exit 0 if all pass, 1 if any fail. |
| `--once` | Run once immediately: collect all enabled tools, upload to PathDefend. |
| `--tool <slug>` | Run only the specified tool (e.g. `--tool defender_endpoint`). Must be combined with `--once`. |
| `--dry-run` | Collect data from all tools but do not upload. Print what would be uploaded. |
| `--config <path>` | Use a config file at a non-default path. Default: `./config.yaml`. |
| `--version` | Print Collector version and exit. |

### 4.3 Exit Codes

| Code | Meaning |
|------|---------|
| 0 | All operations succeeded |
| 1 | One or more tool collections or uploads failed |
| 2 | Config validation failure |
| 3 | PathDefend API unreachable |

### 4.4 `--test` Output Format

```
PathDefend Collector v1.0.0 — Connection Test
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

[OK]   defender_endpoint  — connected, 583 devices found
[OK]   active_directory   — connected, 421 users, 602 computers found
[OK]   tenable            — connected, 47 vulnerabilities found
[OK]   cisco_meraki       — connected, 1,247 events found
[SKIP] google_workspace   — disabled in config
[SKIP] crowdstrike        — disabled in config
[FAIL] fortigate          — connection refused (192.168.1.1:443)

[OK]   PathDefend API     — api.pathdefend.com reachable, API key valid

Result: 4/5 tools connected. 1 failed. Fix failures before installing scheduler.
```

---

## 5. Per-Tool Collection Specification

Each tool module must produce a CSV (or JSON for Chrome Management) whose columns match exactly the `DETECT_HEADERS` of the corresponding backend parser. Headers must match case-sensitively unless noted.

### 5.1 Upload Mapping

| Tool module | `parser_slug` (sent to PathDefend) | Output format |
|-------------|-------------------------------------|---------------|
| `defender_endpoint` | `defender_endpoint` | CSV |
| `active_directory` (computers) | `active_directory` | CSV |
| `active_directory` (users) | `active_directory` | CSV |
| `tenable` | `tenable` | CSV |
| `cisco_meraki` | `cisco_meraki` | CSV |
| `google_workspace` | `chrome_management` | JSON |
| `crowdstrike` | `crowdstrike` | CSV |
| `fortigate` (traffic) | `fortigate` | CSV |
| `fortigate` (utm) | `fortigate` | CSV |
| `sentinelone` | `sentinelone` | CSV |
| `qualys` | `qualys` | CSV |

---

### 5.2 Microsoft Defender for Endpoint

**Auth:** Azure AD app registration, client credentials flow (no user sign-in required)
**Required Azure permission:** `Machine.Read.All` (Application)
**Token endpoint:** `https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token`

**Collection steps:**
1. POST to token endpoint with `client_id`, `client_secret`, scope `https://api.securitycenter.microsoft.com/.default`
2. GET `https://api.securitycenter.microsoft.com/api/machines` (paginate if `@odata.nextLink` present)
3. Map each machine object to CSV row

**Required CSV columns (must match exactly):**

| Column | Source field | Notes |
|--------|-------------|-------|
| `DeviceId` | `id` | |
| `DeviceName` | `computerDnsName` | |
| `OSPlatform` | `osPlatform` | |
| `OSVersion` | `version` | |
| `RiskScore` | `riskScore` | Values: `None`, `Low`, `Medium`, `High`, `Informational` |
| `ExposureLevel` | `exposureLevel` | |
| `PublicIP` | `publicIp` | Empty string if null |
| `MachineGroup` | `rbacGroupName` | |
| `Tags` | `machineTags` joined with `","` | |
| `InternalIP` | `lastIpAddress` | |

**Test mode check:** Fetch first page (25 results). If HTTP 200 and `value` array exists, report `[OK] {count} devices found`.

**Estimated collection time:** 30–60s for 500–2,000 devices.

---

### 5.3 Active Directory

**Auth:** Runs PowerShell on a domain-joined Windows machine (or via WinRM to a remote DC). No credentials needed if running on a domain-joined machine with a service account that has AD read access.

**Implementation:** The Python tool module shells out to `powershell.exe` (Windows) or `pwsh` (cross-platform). No direct LDAP required.

**Computer export — PowerShell command:**
```powershell
Get-ADComputer -Filter * -Properties Name,DNSHostName,OperatingSystem,OperatingSystemVersion,Enabled,LastLogonDate,IPv4Address | Select-Object Name,DNSHostName,OperatingSystem,OperatingSystemVersion,Enabled,LastLogonDate,IPv4Address | Export-Csv -NoTypeInformation -Encoding UTF8 -Path {output_path}
```

**Computer CSV columns (must match exactly):**

| Column | Notes |
|--------|-------|
| `Name` | Hostname (short name) |
| `DNSHostName` | FQDN |
| `OperatingSystem` | e.g. `Windows Server 2019 Standard` |
| `OperatingSystemVersion` | e.g. `10.0 (17763)` |
| `Enabled` | `True` or `False` |
| `LastLogonDate` | ISO date string or empty |
| `IPv4Address` | IP address or empty |

**User export — PowerShell command:**
```powershell
Get-ADUser -Filter * -Properties SamAccountName,DisplayName,EmailAddress,Enabled,MemberOf | Select-Object SamAccountName,DisplayName,EmailAddress,Enabled,@{Name='MemberOf';Expression={($_.MemberOf | Get-ADGroup | Select -ExpandProperty Name) -join ','}} | Export-Csv -NoTypeInformation -Encoding UTF8 -Path {output_path}
```

**User CSV columns (must match exactly):**

| Column | Notes |
|--------|-------|
| `SamAccountName` | Login name |
| `DisplayName` | Full name |
| `EmailAddress` | Email or empty |
| `Enabled` | `True` or `False` |
| `MemberOf` | Comma-separated group names |

**Upload:** Two separate uploads — computers CSV first (parser_slug `active_directory`), then users CSV (same parser_slug). The backend parser auto-detects which is which based on headers.

**Remote DC support:** If `config.active_directory.server` is non-empty, prepend `-Server {server}` to both PowerShell commands. If `username` and `password` are provided, use `New-PSSession` with credential object.

**Windows only:** This tool is a no-op on Linux/Mac if PowerShell is not installed. Log a clear warning and skip.

**Test mode check:** Run `Get-ADComputer -Filter * | Measure-Object | Select Count`. Report user count and computer count.

**Estimated collection time:** 10–30s.

---

### 5.4 Tenable.io / On-Premise Nessus

**Two backends depending on `config.tenable.url`:**

| URL pattern | Backend | Auth |
|-------------|---------|------|
| `cloud.tenable.com` | Tenable.io REST API | `X-ApiKeys: accessKey={key};secretKey={key}` header |
| Anything else | On-prem Nessus | Same header format against local appliance |

**Tenable.io collection:**
1. GET `{url}/workbenches/assets/vulnerabilities?num_assets=5000` with `X-ApiKeys` header
2. For each asset in `assets[]`: extract asset ID, IP, vulnerabilities
3. Flatten to one row per CVE per asset

**On-prem Nessus alternative:**
1. GET `{url}/scans` to list all scans
2. For each scan in `completed` status: GET `{url}/scans/{id}/export` (CSV format)
3. Parse returned CSV directly (Nessus exports in the Tenable format)

**Required CSV columns (must match exactly — note spaces in column names):**

| Column | Notes |
|--------|-------|
| `Plugin ID` | Nessus plugin ID |
| `CVE` | CVE ID(s), comma-separated if multiple |
| `CVSS v3.0 Base Score` | Float or empty |
| `CVSS v2.0 Base Score` | Float or empty |
| `Risk` | `Critical`, `High`, `Medium`, `Low`, or `None` |
| `Host` | Hostname |
| `Port` | Port number |
| `Name` | Vulnerability name |
| `Plugin Output` | Raw plugin output text (can be multi-line, quote properly) |
| `IPAddress` | IP address |

**Test mode check:** GET `/workbenches/assets` and count. Report `{n} assets with vulnerability data found`.

**Estimated collection time:** 60–120s.

---

### 5.5 Cisco Meraki

**Auth:** Single API key from Meraki Dashboard (Organization → Settings → API access). No OAuth.
**Header:** `X-Cisco-Meraki-API-Key: {api_key}`
**Base URL:** `https://api.meraki.com/api/v1`

**Collection steps:**
1. GET `{base}/networks/{network_id}/events?productType=appliance&perPage=1000`
2. Follow `Link` header pagination if present (up to `max_rows` total, default 5,000)
3. Filter to events where `type` is `fw_allow` or connection-related

**Required CSV columns (must match exactly):**

| Column | Source field | Notes |
|--------|-------------|-------|
| `timestamp` | `occurredAt` | ISO 8601 string |
| `src_ip` | `eventData.src_ip` | |
| `src_mac` | `eventData.src_mac` | Empty if not present |
| `dst_ip` | `eventData.dst_ip` | |
| `dst_port` | `eventData.dst_port` | |
| `protocol` | `eventData.protocol` | |
| `disposition` | `eventData.disposition` | `allow` or `deny` |
| `ssid` | `eventData.ssid` | WiFi network name if applicable |

**Test mode check:** GET first page of events. Report event count.

**Estimated collection time:** 30–60s.

---

### 5.6 Google Workspace / Chrome Management

**Auth:** Google service account JSON with domain-wide delegation
**Required scope:** `https://www.googleapis.com/auth/admin.directory.device.chromeos.readonly`

**Auth setup (one-time):**
1. Load service account from JSON file at `config.google_workspace.service_account_json`
2. Impersonate `config.google_workspace.admin_email` (delegated admin)
3. Build credentials with Google auth library

**Collection steps:**
1. GET `https://admin.googleapis.com/admin/directory/v1/customer/{customer_id}/devices/chromeos?maxResults=500`
2. Follow `nextPageToken` pagination until exhausted
3. Output JSON (not CSV — the parser accepts the Admin SDK JSON format directly)

**Output format:** JSON — the raw Admin SDK response envelope:

```json
{
  "chromeosdevices": [
    {
      "deviceId": "...",
      "serialNumber": "...",
      "status": "ACTIVE",
      "lastSync": "2025-11-09T02:00:00.000Z",
      "osVersion": "114.0.5735.350",
      "annotatedUser": "student@district.edu",
      "orgUnitPath": "/Elementary Schools/Lakewood"
    },
    ...
  ]
}
```

**Content type sent to PathDefend:** `application/json`
**parser_slug:** `chrome_management`

**Test mode check:** Fetch first page. Report device count.

**Estimated collection time:** 60–180s for 1,000–2,000 Chromebooks.

---

### 5.7 CrowdStrike Falcon

**Auth:** OAuth2 client credentials flow
**Token endpoint:** `{base_url}/oauth2/token`

**Collection steps:**
1. POST token request with `client_id` and `client_secret`
2. GET `{base_url}/devices/queries/devices/v1?limit=500` to get device IDs
3. POST `{base_url}/devices/entities/devices/v2` with body `{"ids": [...]}` (up to 100 per batch)
4. Repeat pagination until all IDs fetched

**Required CSV columns (must match exactly):**

| Column | Source field | Notes |
|--------|-------------|-------|
| `device_id` | `device_id` | |
| `hostname` | `hostname` | |
| `platform_name` | `platform_name` | e.g. `Windows`, `Mac`, `Linux` |
| `external_ip` | `external_ip` | |
| `machine_domain` | `machine_domain` | |
| `os_version` | `os_version` | |
| `local_ip` | `local_ip` | |
| `status` | `status` | e.g. `normal`, `contained` |
| `tags` | `tags` joined with `"\|"` (pipe) | |
| `groups` | `groups[*].name` joined with `","` | |

**Test mode check:** Fetch first page of device IDs. Report count.

**Estimated collection time:** 30–60s.

---

### 5.8 FortiGate

**Auth:** REST API token from FortiGate admin UI (System → Administrators → REST API Admin)
**Header:** `Authorization: Bearer {api_token}`
**Requires:** The Collector machine must have network access to the FortiGate management IP

**Log type selection (from `config.fortigate.log_type`):**

| `log_type` value | What is collected | parser effect |
|-----------------|-------------------|---------------|
| `traffic` | Traffic logs → connections | Creates `CanonicalConnection` records |
| `utm` | UTM/IPS logs → alerts | Creates `CanonicalAlert` records |
| `both` | Two uploads, one per type | Two separate PathDefend uploads |

**Traffic log collection:**
- GET `https://{host}/api/v2/log/traffic/forward?rows={max_rows}&format=csv`
- If `verify_ssl: false`, disable SSL certificate verification

**UTM log collection:**
- GET `https://{host}/api/v2/log/utm/ips?rows={max_rows}&format=csv`

**Required CSV columns for traffic logs:**

| Column | Notes |
|--------|-------|
| `srcip` | Source IP |
| `dstip` | Destination IP |
| `srcintf` | Source interface |
| `dstintf` | Destination interface |
| `action` | `accept` or `deny` |
| `policyid` | Policy ID |
| `service` | Service name (e.g. `SSH`, `RDP`) |
| `app` | Application name |
| `sentbyte` | Bytes sent |
| `rcvdbyte` | Bytes received |
| `duration` | Connection duration |

**Required CSV columns for UTM/IPS logs:**

| Column | Notes |
|--------|-------|
| `srcip` | Source IP |
| `dstip` | Destination IP |
| `srcintf` | Source interface |
| `dstintf` | Destination interface |
| `action` | Action taken |
| `policyid` | Policy ID |
| `attack` | Attack name |
| `msg` | Attack message |
| `severity` | `critical`, `high`, `medium`, `low` |
| `catdesc` | Category description |

**Test mode check:** GET a single log entry from the traffic endpoint. Report success/failure.

**Estimated collection time:** 30–90s depending on log volume.

---

### 5.9 SentinelOne

**Auth:** API token
**Header:** `Authorization: ApiToken {api_token}`

**Collection steps:**
1. GET `{url}/web/api/v2.1/agents?limit=1000`
2. Follow `cursor` pagination (`data.pagination.nextCursor`)
3. Map each agent to CSV row

**Required CSV columns (must match exactly):**

| Column | Source field | Notes |
|--------|-------------|-------|
| `ID` | `id` | |
| `Computer Name` | `computerName` | |
| `OS Name` | `osName` | e.g. `Windows 10 Enterprise` |
| `OS Version` | `osRevision` | |
| `Agent Version` | `agentVersion` | |
| `Site` | `siteName` | |
| `Group` | `groupName` | |
| `External IP` | `externalIp` | |
| `Threat Name` | First threat name from `threats[0].threatInfo.threatName` if any | Empty if no active threat |
| `Tags` | `tags` joined with `","` | |

**Test mode check:** Fetch first page. Report agent count.

**Estimated collection time:** 30–60s.

---

### 5.10 Qualys VM

**Auth:** HTTP Basic auth
**Base URL:** `config.qualys.url` (e.g. `https://qualysapi.qualys.com`)

**Collection steps:**
1. POST `{url}/api/2.0/fo/scan/?action=list` to get completed scan IDs
2. For the most recent completed scan: POST `{url}/api/2.0/fo/scan/?action=fetch&scan_ref={ref}&output_format=csv_v2`
3. Return the CSV directly

**Required CSV columns (must match exactly):**

| Column | Notes |
|--------|-------|
| `IP` | Asset IP address |
| `DNS` | Hostname (may be empty) |
| `QID` | Qualys vulnerability ID |
| `Title` | Vulnerability name |
| `Severity` | 1–5 (Qualys scale) |
| `CVE ID` | CVE ID(s), comma-separated |
| `CVSS` | CVSS base score |
| `Category` | Vulnerability category |

**Test mode check:** List scans. Report count of completed scans found.

**Estimated collection time:** 30–120s depending on scan size.

---

## 6. BaseTool Abstract Class

Every tool module implements this interface (`tools/base.py`):

```python
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class CollectionResult:
    tool_slug: str                          # e.g. "defender_endpoint"
    parser_slug: str                        # e.g. "defender_endpoint"
    content: str                            # file content (CSV or JSON string)
    content_type: str                       # "text/csv" or "application/json"
    upload_name: str                        # display name for PathDefend UI
    row_count: int = 0                      # number of rows/records collected
    errors: list[str] = field(default_factory=list)


class BaseTool(ABC):
    def __init__(self, config: dict):
        self.config = config

    @abstractmethod
    def test(self) -> tuple[bool, str]:
        """
        Test connectivity to the tool.
        Returns (success: bool, message: str).
        Message should be human-readable: "583 devices found" or "connection refused".
        """
        pass

    @abstractmethod
    def collect(self) -> list[CollectionResult]:
        """
        Collect data from the tool.
        Returns one or more CollectionResult objects.
        Active Directory returns two (computers + users).
        FortiGate with log_type="both" returns two (traffic + utm).
        All others return a list with exactly one item.
        Raises ToolError on unrecoverable failure.
        """
        pass


class ToolError(Exception):
    """Raised when a tool collection fails and should be skipped for this run."""
    pass
```

---

## 7. Upload Logic

### 7.1 Upload Order

The Collector uploads files in this fixed order (dependency order — assets before edges):

1. `defender_endpoint` — establishes the node base
2. `active_directory` computers — enriches nodes with AD data
3. `active_directory` users — identity layer
4. `tenable` — vulnerability layer
5. `cisco_meraki` — edge layer (triggers attack path computation)
6. `chrome_management` — Chromebook inventory
7. `crowdstrike` — additional asset layer
8. `fortigate` (traffic first, then utm if both enabled) — network edges + alerts
9. `sentinelone` — additional asset layer
10. `qualys` — additional vulnerability layer

Tools not enabled in config are skipped. Order is fixed regardless of which tools are enabled.

### 7.2 PathDefend Upload API

```
POST {pathdefend.url}/api/v1/scans/upload
Headers:
  X-API-Key: {pathdefend.api_key}
  (no Content-Type — multipart sets its own boundary)
Body: multipart/form-data
  name:        "{ToolName} — {YYYY-MM-DD}"   e.g. "Defender Endpoint — 2025-11-09"
  parser_slug: "{parser_slug}"               e.g. "defender_endpoint"
  file:        <file content>
```

**Authentication:** Agent API key (`X-API-Key` header), not Cognito Bearer token. This is the same mechanism the AI tenant uses.

**Response on success:** HTTP 200, JSON body `{"id": "...", "status": "completed", ...}`

**Error handling:**
- HTTP 4xx (except 429): log error, mark as failed, continue with next upload
- HTTP 429: back off 60s, retry once
- HTTP 5xx / network timeout: retry up to 3 times with exponential backoff (5s, 15s, 45s)
- If all retries fail: save file content to `failed/YYYY-MM-DD/{parser_slug}.{ext}` for manual re-upload

### 7.3 Upload Implementation (`upload.py`)

```python
import requests
import time
import logging
from pathlib import Path
from datetime import date

logger = logging.getLogger("pathdefend.upload")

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

    backoff = [5, 15, 45]
    for attempt, wait in enumerate([0] + backoff):
        if wait:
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
                logger.info(f"[upload] {parser_slug} → scan_id={scan_id} (attempt {attempt+1})")
                return scan_id
            elif resp.status_code == 429:
                logger.warning(f"[upload] {parser_slug} rate limited, waiting 60s")
                time.sleep(60)
                continue
            else:
                logger.error(f"[upload] {parser_slug} HTTP {resp.status_code}: {resp.text[:200]}")
                if attempt == len(backoff):
                    break
        except requests.exceptions.Timeout:
            logger.warning(f"[upload] {parser_slug} timeout (attempt {attempt+1})")
        except requests.exceptions.ConnectionError as e:
            logger.warning(f"[upload] {parser_slug} connection error: {e} (attempt {attempt+1})")

    # All retries failed — save to failed queue
    fail_path = failed_dir / today
    fail_path.mkdir(parents=True, exist_ok=True)
    (fail_path / filename).write_text(content, encoding="utf-8")
    raise UploadError(f"Upload failed after {len(backoff)+1} attempts — saved to {fail_path / filename}")


class UploadError(Exception):
    pass
```

---

## 8. Main Orchestrator (`collect.py`)

### 8.1 Flow

```
1. Parse CLI args
2. Load and validate config.yaml
3. Build list of enabled tools in upload order
4. If --test:
   a. For each enabled tool: call tool.test(), print result
   b. Test PathDefend API reachability (GET /api/v1/auth/me with api_key header)
   c. Exit
5. If --once (or called by scheduler):
   a. Start run log
   b. For each enabled tool (in order):
      i.  Call tool.collect() — on ToolError: log, skip, continue
      ii. For each CollectionResult: call upload.upload_one()
   c. Log run summary
   d. Exit with code 0 if all succeeded, 1 if any failed
```

### 8.2 Run Log Format

Every run writes to `logs/collector-YYYY-MM-DD.log`:

```
2025-11-09 02:00:01 INFO  Starting PathDefend Collector v1.0.0
2025-11-09 02:00:03 INFO  [defender_endpoint] Collected 583 devices in 2.1s
2025-11-09 02:00:12 INFO  [active_directory] Collected 421 users, 602 computers in 8.7s
2025-11-09 02:00:31 INFO  [tenable] Collected 47 vulnerabilities in 18.3s
2025-11-09 02:00:38 INFO  [cisco_meraki] Collected 1,247 events in 6.9s
2025-11-09 02:00:40 INFO  [upload] defender_endpoint → scan_id=abc123 (completed in 2.1s)
2025-11-09 02:00:43 INFO  [upload] active_directory computers → scan_id=def456 (completed in 2.8s)
2025-11-09 02:00:46 INFO  [upload] active_directory users → scan_id=ghi789 (completed in 2.6s)
2025-11-09 02:00:52 INFO  [upload] tenable → scan_id=jkl012 (completed in 6.4s)
2025-11-09 02:00:55 INFO  [upload] cisco_meraki → scan_id=mno345 (completed in 3.1s)
2025-11-09 02:00:55 INFO  Collector complete. 4/4 tools collected, 5/5 uploads succeeded.
2025-11-09 02:00:55 INFO  Total time: 54s
```

Logs are retained for 30 days. Files older than 30 days are deleted at the start of each run.

### 8.3 Partial Run Behavior

If one tool's collection fails, the Collector:
1. Logs the full error with traceback
2. Skips that tool
3. Continues collecting and uploading all other tools
4. Exits with code 1 after completing all other tools

A partial upload (3 of 4 tools) is better than no upload. PathDefend uses the most recent successful data for any missing tool.

---

## 9. Scheduling

### 9.1 Windows Task Scheduler (`install/windows_task.ps1`)

```powershell
param(
    [string]$CollectorPath = "C:\pathdefend-collector",
    [string]$PythonPath = "python",
    [int]$Hour = 2
)

$action = New-ScheduledTaskAction `
    -Execute $PythonPath `
    -Argument "collect.py --once" `
    -WorkingDirectory $CollectorPath

$trigger = New-ScheduledTaskTrigger -Daily -At "$($Hour):00AM"

$settings = New-ScheduledTaskSettingsSet `
    -ExecutionTimeLimit (New-TimeSpan -Hours 1) `
    -RestartCount 2 `
    -RestartInterval (New-TimeSpan -Minutes 5) `
    -StartWhenAvailable $true

Register-ScheduledTask `
    -TaskName "PathDefend Collector" `
    -Action $action `
    -Trigger $trigger `
    -Settings $settings `
    -RunLevel Highest `
    -Force

Write-Host "PathDefend Collector scheduled daily at $($Hour):00 AM"
Write-Host "Task registered in Windows Task Scheduler as 'PathDefend Collector'"
```

The `--once` flag ensures the scheduled task exits when done (scheduler manages the timing).

### 9.2 Linux / Mac cron (`install/cron_install.sh`)

```bash
#!/bin/bash
set -e

COLLECTOR_DIR="${1:-/opt/pathdefend-collector}"
HOUR="${2:-2}"
LOG_DIR="$COLLECTOR_DIR/logs"

# Read hour from config if not passed
if [ -f "$COLLECTOR_DIR/config.yaml" ]; then
    CONFIG_HOUR=$(grep "hour:" "$COLLECTOR_DIR/config.yaml" | awk '{print $2}' | head -1)
    if [ -n "$CONFIG_HOUR" ]; then
        HOUR=$CONFIG_HOUR
    fi
fi

CRON_LINE="0 $HOUR * * * cd $COLLECTOR_DIR && python collect.py --once >> $LOG_DIR/cron.log 2>&1"

# Remove any existing PathDefend cron entry
(crontab -l 2>/dev/null | grep -v "pathdefend-collector") | crontab - 2>/dev/null || true

# Add new entry
(crontab -l 2>/dev/null; echo "$CRON_LINE") | crontab -

echo "PathDefend Collector scheduled daily at $HOUR:00"
echo "Cron entry: $CRON_LINE"
```

---

## 10. Error Handling Summary

| Failure type | Behavior |
|-------------|----------|
| Config validation error | Print specific error, exit code 2, no API calls made |
| PathDefend API unreachable at startup | Exit code 3 with clear error |
| Tool collection failure (ToolError) | Log + traceback, skip tool, continue others |
| Upload HTTP 4xx | Log error, mark failed, continue |
| Upload HTTP 5xx / timeout | Retry 3× with backoff, save to `failed/` if all fail |
| Upload HTTP 429 | Wait 60s, retry once |
| Partial run (some tools fail) | Log summary showing N/M success, exit code 1 |

---

## 11. Security Model

### 11.1 API Key Scopes

The PathDefend agent API key used by the Collector has **upload-only scope**:
- Can POST to `/api/v1/scans/upload`
- Cannot read scan results, assets, vulnerabilities, or attack paths
- Cannot manage members or settings
- Revocable per-tenant without affecting user accounts

### 11.2 Config File Security

The `config.yaml` file contains credentials for multiple tools. The IT director is responsible for protecting it. The Collector:
- Warns if `config.yaml` is world-readable on Linux (`chmod 600` recommendation printed on first run)
- Never logs credential values (only redacted `pd_live_*...` prefixes)
- Never transmits credentials to PathDefend — only the collected CSV/JSON data

### 11.3 TLS

All HTTP connections use TLS:
- PathDefend API: always HTTPS, TLS verified
- Tool APIs: HTTPS required, TLS verified (except FortiGate when `verify_ssl: false`)
- FortiGate `verify_ssl: false` is required for appliances with self-signed certs; a warning is logged

---

## 12. Python Dependencies (`requirements.txt`)

```
requests>=2.31.0
pyyaml>=6.0
google-auth>=2.23.0
google-auth-httplib2>=0.1.1
google-api-python-client>=2.100.0
pywin32>=306; sys_platform=='win32'
```

**Python version:** 3.8+ required (3.10+ recommended)

**Install command:**
```bash
pip install -r requirements.txt
```

---

## 13. Distribution

| Channel | Details |
|---------|---------|
| **ZIP download** | `pathdefend.com/collector/latest.zip` — no git required |
| **GitHub repo** | Open source, MIT license — builds trust, allows IT directors to inspect the code |
| **Chocolatey** | `choco install pathdefend-collector` — for districts with software management |

The ZIP download is the primary distribution channel. GitHub is for trust and community.

---

## 14. IT Director Setup — Complete Flow

```bash
# 1. Download and extract
curl -L https://pathdefend.com/collector/latest.zip -o collector.zip
unzip collector.zip && cd pathdefend-collector

# 2. Install dependencies
pip install -r requirements.txt

# 3. Fill in config
copy config.example.yaml config.yaml    # Windows
# cp config.example.yaml config.yaml   # Linux/Mac
# Edit config.yaml — fill in API keys and tool credentials

# 4. Test each tool connection
python collect.py --test

# 5. Run once manually to verify uploads appear in PathDefend
python collect.py --once

# 6. Install the scheduled task
# Windows:
powershell -File install/windows_task.ps1

# Linux/Mac:
bash install/cron_install.sh
```

After step 6: every night at the configured hour, the Collector runs automatically. The IT director logs into PathDefend in the morning to see the updated attack graph.

---

## 15. Test Coverage Requirements

The following must be covered by automated tests before the Collector is considered buildable:

| Test | What is verified |
|------|-----------------|
| `test_defender_csv_columns` | Output CSV has all required columns, case-exact |
| `test_ad_computers_csv_columns` | Computer CSV has all required columns |
| `test_ad_users_csv_columns` | User CSV has all required columns |
| `test_tenable_csv_columns` | Tenable CSV has all required columns (including spaces) |
| `test_meraki_csv_columns` | Meraki CSV has all required columns |
| `test_chrome_json_envelope` | Chrome output is valid JSON with `chromeosdevices` key |
| `test_crowdstrike_csv_columns` | CrowdStrike CSV has all required columns |
| `test_fortigate_traffic_csv_columns` | FortiGate traffic CSV has required columns |
| `test_fortigate_utm_csv_columns` | FortiGate UTM CSV has required columns |
| `test_sentinelone_csv_columns` | SentinelOne CSV has all required columns |
| `test_qualys_csv_columns` | Qualys CSV has all required columns |
| `test_upload_order` | Files are uploaded in the correct dependency order |
| `test_upload_retry` | Upload retries on 5xx with exponential backoff |
| `test_upload_failed_queue` | Failed uploads are saved to `failed/YYYY-MM-DD/` |
| `test_partial_run_continues` | If one tool fails, others still run |
| `test_config_validation` | Missing required fields produce clear error messages |

Tests use mocked HTTP responses — no real tool APIs needed.

---

## 16. Open Questions (to resolve before build)

| Question | Owner | Default if unresolved |
|----------|-------|----------------------|
| Should the Collector phone home to PathDefend on `--test` to validate the API key before any collection? | Engineering | Yes — test API key validity as the last `--test` check |
| Active Directory on Linux: require PowerShell or support `ldap3` Python library as fallback? | Engineering | PowerShell only for 1.5; `ldap3` deferred to 1.5b |
| Qualys: export most-recent scan only, or configurable scan count? | Engineering | Most-recent only for 1.5 |
| FortiGate: `rows` limit default — 5,000 rows per collection? | Engineering | 5,000 default, configurable via `max_rows` |
| Should failed uploads be auto-retried on the next scheduled run? | Engineering | Yes — check `failed/YYYY-MM-DD/` at start of each run and attempt re-upload |

---

## 17. What Stays Unchanged in the Backend

The Collector is designed to require **zero backend changes**. Verification:

- Upload endpoint `POST /api/v1/scans/upload` — already exists, already accepts `X-API-Key`
- All parser slugs in this spec — already registered in `backend/app/parsers/registry.py`
- All CSV column formats in this spec — match existing parser `DETECT_HEADERS` and field mappings exactly
- Agent API key mechanism — already implemented for the AI tenant

The only backend concern: ensure the agent API key used by the Collector is generated with upload-only scope. The existing API key generation (Settings → API Keys) already provides this.
