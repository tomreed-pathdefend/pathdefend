# PathDefend Collector — IT Director Setup Guide

This guide walks you through installing the PathDefend Collector on your server and connecting it to each security tool in your district. Once configured, the Collector runs every night and keeps your PathDefend attack graph current automatically — no daily manual exports required.

**Time required:** About 30 minutes, most of it getting credentials from each tool.

**What you need before starting:**
- A machine inside your district network (Windows server, workstation, or Linux VM)
- Python 3.8 or later installed on that machine
- Admin access to the security tools you want to connect
- Your PathDefend account (owner or admin role)

---

## Part 1 — Install the Collector

### Step 1 — Download

Go to your PathDefend dashboard → **Settings → Collector** → **Download Collector**.

This downloads `pathdefend-collector-latest.zip`.

Alternatively, download directly:

```
https://pathdefend.com/collector/latest.zip
```

### Step 2 — Extract

**Windows (PowerShell):**
```powershell
Expand-Archive pathdefend-collector-latest.zip -DestinationPath C:\pathdefend-collector
cd C:\pathdefend-collector
```

**Linux / Mac:**
```bash
unzip pathdefend-collector-latest.zip -d /opt/pathdefend-collector
cd /opt/pathdefend-collector
```

### Step 3 — Install Python dependencies

```bash
pip install -r requirements.txt
```

If you get a `pip not found` error, use `pip3` instead. If Python itself is not installed, download it from [python.org](https://python.org) — choose Python 3.10 or later.

### Step 4 — Create your config file

**Windows:**
```powershell
copy config.example.yaml config.yaml
```

**Linux / Mac:**
```bash
cp config.example.yaml config.yaml
```

Open `config.yaml` in any text editor (Notepad, VS Code, nano). You will fill in credentials in the sections below.

---

## Part 2 — Get Your PathDefend API Key

The Collector authenticates with PathDefend using an API key — not your password.

1. Log in to PathDefend at [app.pathdefend.com](https://app.pathdefend.com)
2. Click **Settings** in the left sidebar
3. Click the **API Keys** tab
4. Click **Create Collector Key**
5. Name it something like `Nightly Collector - Main Server`
6. Copy the key — it starts with `pd_live_`

Paste it into `config.yaml`:

```yaml
pathdefend:
  api_key: "pd_live_xxxxxxxxxxxxxxxxxxxx"   # ← paste here
  url: "https://api.pathdefend.com"
```

> **Important:** Copy the key now. PathDefend only shows it once. If you lose it, delete it and create a new one.

---

## Part 3 — Set Your Schedule

In `config.yaml`, set the hour the Collector should run each night:

```yaml
schedule:
  hour: 2                              # Run at 2:00 AM
  timezone: "America/Los_Angeles"      # Your local timezone
```

Common timezone strings:

| Location | Timezone string |
|----------|----------------|
| Pacific | `America/Los_Angeles` |
| Mountain | `America/Denver` |
| Central | `America/Chicago` |
| Eastern | `America/New_York` |

Pick a time when your network is quiet — 2:00–4:00 AM is typical.

---

## Part 4 — Connect Your Tools

Work through the sections below for each tool your district uses. Skip sections for tools you don't have.

---

### Tool 1 — Microsoft Defender for Endpoint

**What this collects:** All Windows endpoints managed by Defender — hostnames, OS versions, risk scores, exposure levels, IP addresses.

**You need:** Access to the Azure portal (portal.azure.com) with Global Administrator or Application Administrator rights.

#### Step 1 — Create an App Registration

1. Go to [portal.azure.com](https://portal.azure.com)
2. In the search bar at the top, type **App registrations** and click it
3. Click **+ New registration**
4. Fill in:
   - **Name:** `PathDefend Collector`
   - **Supported account types:** Accounts in this organizational directory only
   - **Redirect URI:** Leave blank
5. Click **Register**

You are now on the app's overview page. Leave this tab open.

#### Step 2 — Copy your Tenant ID and Client ID

On the app overview page:
- **Application (client) ID** → this is your `client_id`
- **Directory (tenant) ID** → this is your `tenant_id`

Copy both values into `config.yaml`.

#### Step 3 — Create a Client Secret

1. In the left sidebar, click **Certificates & secrets**
2. Click **+ New client secret**
3. Description: `PathDefend Collector`
4. Expiry: **24 months** (you will need to renew it when it expires)
5. Click **Add**
6. Copy the **Value** column immediately — Azure will hide it after you leave this page

This is your `client_secret`. Paste it into `config.yaml`.

#### Step 4 — Grant API Permission

1. In the left sidebar, click **API permissions**
2. Click **+ Add a permission**
3. Click **APIs my organization uses** tab
4. In the search box, type `WindowsDefenderATP` and click it
5. Click **Application permissions** (not Delegated)
6. Expand **Machine** and check **Machine.Read.All**
7. Click **Add permissions**
8. Click **Grant admin consent for [your organization]** — click **Yes** to confirm

You should see a green checkmark next to Machine.Read.All.

#### Config section:

```yaml
tools:
  defender_endpoint:
    enabled: true
    tenant_id: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
    client_id: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
    client_secret: "your-client-secret-value"
```

---

### Tool 2 — Active Directory

**What this collects:** All computers and user accounts in your AD domain — hostnames, OS versions, enabled status, last logon dates, group memberships.

**Requirements:**
- The Collector must run on a **Windows machine that is domain-joined**
- The Windows account running the Collector (or the scheduled task) must have **read access to Active Directory** — a standard domain user account is sufficient; no admin rights needed

No credentials go in `config.yaml` — the Collector uses the Windows machine's existing domain context. Leave `server`, `username`, and `password` blank unless you need to query a remote domain controller.

#### Config section:

```yaml
tools:
  active_directory:
    enabled: true
    server: ""        # Leave blank — uses this machine's domain automatically
    username: ""      # Leave blank if machine is domain-joined
    password: ""      # Leave blank if machine is domain-joined
```

**If your Collector machine is not domain-joined** (e.g. a standalone Linux VM), you have two options:
- Move the Collector to a domain-joined Windows machine
- Set `server` to your domain controller's hostname and provide credentials for a read-only service account

#### Verify PowerShell is working:

Open a PowerShell window and run:
```powershell
Get-ADComputer -Filter * | Measure-Object | Select-Object Count
```

If this returns a count, Active Directory collection will work. If it returns an error like `The term 'Get-ADComputer' is not recognized`, you need to install the RSAT AD tools:

```powershell
Add-WindowsFeature RSAT-AD-PowerShell
```

---

### Tool 3 — Tenable.io

**What this collects:** Vulnerability scan results — CVEs, CVSS scores, affected hosts, ports, severity.

**You need:** A Tenable.io account with at least Standard user access.

#### Step 1 — Generate API Keys

1. Log in to [cloud.tenable.com](https://cloud.tenable.com)
2. Click your username in the top-right corner
3. Click **My Account**
4. Click the **API Keys** tab
5. Click **Generate** (or **Regenerate** if keys already exist)
6. Copy the **Access Key** and **Secret Key**

#### Config section:

```yaml
tools:
  tenable:
    enabled: true
    access_key: "xxxxxxxxxxxxxxxxxxxx"
    secret_key: "xxxxxxxxxxxxxxxxxxxx"
    url: "https://cloud.tenable.com"
```

**If you use on-premise Nessus** (not Tenable.io cloud), replace the URL with your Nessus appliance address:

```yaml
    url: "https://192.168.10.50:8834"    # Your Nessus IP and port
```

Nessus uses the same `access_key` / `secret_key` format — generate them in Nessus under **Settings → My Account → API Keys**.

---

### Tool 4 — Cisco Meraki

**What this collects:** Network traffic flows — source IPs, destination IPs, ports, protocols, disposition (allowed/denied). This is the data that reveals which devices can reach which servers.

**You need:** Meraki Dashboard access with Organization Administrator rights.

#### Step 1 — Enable the Dashboard API

1. Log in to [dashboard.meraki.com](https://dashboard.meraki.com)
2. Click **Organization** in the left sidebar
3. Click **Settings**
4. Scroll down to **Dashboard API access**
5. Check **Enable access to the Cisco Meraki Dashboard API**
6. Click **Save**

#### Step 2 — Generate your API Key

1. Click your profile icon in the top-right corner
2. Click **My profile**
3. Scroll down to **API access**
4. Click **Generate new API key**
5. Copy the key — you will not be able to see it again

#### Step 3 — Find your Network ID

The Network ID is in the URL of your Meraki Dashboard:

1. In the left sidebar, click on your network name (e.g., **Lakewood Unified**)
2. Look at the browser URL bar — it will look like:
   ```
   https://dashboard.meraki.com/o/AbCdEf/manage/usage/list/n/N_123456789012345/...
   ```
3. Copy the segment that starts with `N_` — that is your Network ID

Alternatively: **Network-wide → Configure → General** — the network ID is shown on this page.

#### Config section:

```yaml
tools:
  cisco_meraki:
    enabled: true
    api_key: "xxxxxxxxxxxxxxxxxxxx"
    network_id: "N_xxxxxxxxxxxx"
```

---

### Tool 5 — Google Workspace / Chrome Management

**What this collects:** All Chromebooks and ChromeOS devices enrolled in your domain — device IDs, serial numbers, OS versions, status, assigned users, org unit paths.

**This is the most involved setup** — it requires creating a service account in Google Cloud and granting it permission to read your Chromebook inventory.

**You need:** Super Admin access to Google Admin (admin.google.com) and access to Google Cloud Console (console.cloud.google.com).

#### Step 1 — Create a Google Cloud Project

1. Go to [console.cloud.google.com](https://console.cloud.google.com)
2. At the top, click the project dropdown (next to "Google Cloud")
3. Click **New Project**
4. Name: `PathDefend Collector`
5. Click **Create**
6. Wait for it to create, then select it from the dropdown

#### Step 2 — Enable the Admin SDK API

1. In the search bar at the top, type **Admin SDK API**
2. Click **Admin SDK API** in the results
3. Click **Enable**

#### Step 3 — Create a Service Account

1. In the search bar, type **Service accounts** and click it
2. Click **+ Create Service Account**
3. Name: `pathdefend-collector`
4. Description: `PathDefend Collector — Chrome device inventory`
5. Click **Create and Continue**
6. Skip the optional role and user access steps — click **Done**
7. Click on the service account you just created
8. Click the **Keys** tab
9. Click **Add Key → Create new key**
10. Select **JSON** and click **Create**
11. A JSON file downloads automatically — save it somewhere secure on the Collector machine (e.g., `C:\pathdefend-collector\google-service-account.json`)
12. Copy the **Unique ID** (long number) from the service account overview page — you need it in Step 4

#### Step 4 — Grant Domain-Wide Delegation

This allows the service account to read Chrome device data on behalf of your Google Admin account.

1. Go to [admin.google.com](https://admin.google.com)
2. Click **Security** in the left sidebar
3. Click **Access and data control → API controls**
4. Click **Manage Domain Wide Delegation**
5. Click **Add new**
6. **Client ID:** paste the Unique ID from Step 3
7. **OAuth Scopes:** paste exactly:
   ```
   https://www.googleapis.com/auth/admin.directory.device.chromeos.readonly
   ```
8. Click **Authorize**

#### Config section:

```yaml
tools:
  google_workspace:
    enabled: true
    service_account_json: "C:\\pathdefend-collector\\google-service-account.json"
    admin_email: "admin@yourdistrict.edu"   # Your Google Admin super admin email
    customer_id: "my_customer"              # Keep as "my_customer" — this works for all domains
```

On Linux, use forward slashes:
```yaml
    service_account_json: "/opt/pathdefend-collector/google-service-account.json"
```

---

### Tool 6 — CrowdStrike Falcon

**What this collects:** All endpoints managed by the Falcon sensor — hostnames, platform, IP addresses, containment status, tags, groups.

**You need:** CrowdStrike Falcon console access with the ability to create API clients (typically Falcon Administrator role).

#### Step 1 — Create an API Client

1. Log in to [falcon.crowdstrike.com](https://falcon.crowdstrike.com)
2. In the left sidebar, go to **Support and resources → API clients and keys**
3. Click **Add new API client**
4. Fill in:
   - **Client name:** `PathDefend Collector`
   - **Description:** `Nightly endpoint inventory export`
5. Under **API Scopes**, find **Hosts** and check **Read**
6. Click **Add**
7. Copy the **Client ID** and **Client Secret** from the confirmation dialog — the secret is shown only once

#### Config section:

```yaml
tools:
  crowdstrike:
    enabled: true
    client_id: "xxxxxxxxxxxxxxxxxxxx"
    client_secret: "xxxxxxxxxxxxxxxxxxxx"
    base_url: "https://api.crowdstrike.com"
```

**If your organization uses a non-US CrowdStrike cloud**, replace `base_url`:
- EU-1: `https://api.eu-1.crowdstrike.com`
- US-GOV-1: `https://api.laggar.gcw.crowdstrike.com`

---

### Tool 7 — FortiGate

**What this collects:** Network traffic logs (which devices talk to which servers) and IPS/UTM alert logs.

**You need:** FortiGate admin console access. The Collector machine must be able to reach the FortiGate management IP on port 443.

#### Step 1 — Create a REST API Admin

1. Log in to the FortiGate web UI (e.g., `https://192.168.1.1`)
2. Go to **System → Administrators**
3. Click **Create New → REST API Admin**
4. Fill in:
   - **Username:** `pathdefend-collector`
   - **Comments:** `PathDefend nightly log export`
   - **Administrator profile:** `super_admin` or a read-only profile (see note below)
   - **Trusted Hosts:** Enter the IP address of the machine running the Collector (e.g., `10.0.1.50/32`). **This is required** — FortiGate will reject API calls from unlisted IPs.
5. Click **OK**
6. A dialog shows your **API Token** — copy it now. It will not be shown again.

> **Read-only profile:** For least-privilege, create a custom admin profile (System → Admin Profiles → Create New) with only **Log & Report → Read** access. Assign this profile to the REST API admin instead of super_admin.

#### Config section:

```yaml
tools:
  fortigate:
    enabled: true
    host: "192.168.1.1"              # Your FortiGate management IP
    api_token: "xxxxxxxxxxxxxxxxxxxx"
    verify_ssl: false                 # false for self-signed cert (most on-prem FortiGates)
    log_type: "traffic"              # "traffic", "utm", or "both"
    max_rows: 5000                   # Max log rows per run
```

Set `verify_ssl: true` only if your FortiGate has a certificate from a trusted CA.

For `log_type`:
- **`traffic`** — firewall traffic logs showing which devices communicate with each other. Most useful for attack path mapping.
- **`utm`** — IPS and web filter alert logs showing detected threats
- **`both`** — uploads traffic and UTM logs as two separate scans

---

### Tool 8 — SentinelOne

**What this collects:** All endpoints with the SentinelOne agent — hostnames, OS, agent version, site, group, external IP, active threats.

**You need:** SentinelOne management console access.

#### Step 1 — Generate an API Token

1. Log in to your SentinelOne management console (URL varies by tenant, e.g., `https://yourdistrict.sentinelone.net`)
2. Click your username in the top-right corner
3. Click **My User**
4. Scroll down to **API Token**
5. Click **Generate** (or **Regenerate**)
6. Copy the token

#### Config section:

```yaml
tools:
  sentinelone:
    enabled: true
    url: "https://yourdistrict.sentinelone.net"
    api_token: "xxxxxxxxxxxxxxxxxxxx"
```

Replace the URL with your actual SentinelOne management console URL.

---

### Tool 9 — Qualys VM

**What this collects:** Vulnerability scan results — CVEs, CVSS scores, Qualys severity ratings, affected hosts.

**You need:** A Qualys account with access to the VM module and API access enabled.

No extra credential setup required — Qualys uses your standard username and password (or a dedicated API user account).

#### Finding your Qualys API URL

Your API URL depends on which Qualys platform your organization is on:

| Platform | API URL |
|----------|---------|
| US Platform 1 | `https://qualysapi.qualys.com` |
| US Platform 2 | `https://qualysapi.qg2.apps.qualys.com` |
| US Platform 3 | `https://qualysapi.qg3.apps.qualys.com` |
| EU Platform 1 | `https://qualysapi.qualys.eu` |
| India Platform 1 | `https://qualysapi.qg1.apps.qualys.in` |

Not sure which platform you're on? Check the URL of your Qualys login page — the subdomain (`qg1`, `qg2`, etc.) tells you the platform.

#### Config section:

```yaml
tools:
  qualys:
    enabled: true
    url: "https://qualysapi.qualys.com"
    username: "your-qualys-username"
    password: "your-qualys-password"
```

> **Recommendation:** Create a dedicated read-only Qualys API user (Qualys Admin → Users → Add User, set role to **Reader**) instead of using your personal account.

---

## Part 5 — Test Your Connections

Once you have filled in credentials for all your enabled tools, run the connection test:

```bash
python collect.py --test
```

You will see output like this:

```
PathDefend Collector v1.0.0 — Connection Test
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

[OK]   defender_endpoint  — connected, 583 devices found
[OK]   active_directory   — connected, 602 computers, 421 users found
[OK]   tenable            — connected, 47 vulnerabilities found
[OK]   cisco_meraki       — connected, 1,247 events found
[SKIP] google_workspace   — disabled in config
[FAIL] crowdstrike        — 403 Forbidden — check client_id and client_secret

[OK]   PathDefend API     — api.pathdefend.com reachable, API key valid

Result: 4/5 tools connected. 1 failed.
```

Fix any `[FAIL]` lines before proceeding. Common failures and fixes are in Part 7 (Troubleshooting) below.

Once all enabled tools show `[OK]`, run a manual upload to verify data appears in PathDefend:

```bash
python collect.py --once
```

This uploads data from all enabled tools immediately. Log in to PathDefend and check your dashboard — you should see updated asset counts and attack paths within a few minutes.

---

## Part 6 — Schedule the Nightly Run

### Windows — Task Scheduler

Run the installer script in PowerShell as Administrator:

```powershell
powershell -File install\windows_task.ps1
```

This registers a daily task called **PathDefend Collector** that runs at the hour you set in `config.yaml`.

To verify it was created:
1. Open **Task Scheduler** (search for it in the Start menu)
2. Look for **PathDefend Collector** in the task list
3. Right-click → **Run** to trigger it manually for a final test

To change the schedule later: right-click the task → **Properties → Triggers → Edit**.

### Linux / Mac — cron

Run the installer script:

```bash
bash install/cron_install.sh
```

Verify it was added:

```bash
crontab -l
```

You should see a line like:
```
0 2 * * * cd /opt/pathdefend-collector && python collect.py --once >> /opt/pathdefend-collector/logs/cron.log 2>&1
```

### Verify it runs

The next morning, check the logs directory:

```
pathdefend-collector/
└── logs/
    └── collector-2025-11-10.log    ← one file per day
```

A successful run ends with:
```
2025-11-10 02:00:55 INFO  Collector complete. 4/4 tools collected, 5/5 uploads succeeded.
2025-11-10 02:00:55 INFO  Total time: 54s
```

---

## Part 7 — Troubleshooting

### [FAIL] defender_endpoint — 401 Unauthorized

The client secret is wrong, expired, or the app registration was not saved correctly.

**Fix:**
1. Go back to portal.azure.com → App registrations → PathDefend Collector → Certificates & secrets
2. Delete the old secret and create a new one
3. Make sure you copied the **Value** column, not the Secret ID
4. Update `config.yaml` with the new secret

### [FAIL] defender_endpoint — 403 Forbidden

The app does not have the Machine.Read.All permission, or admin consent was not granted.

**Fix:**
1. Go to portal.azure.com → App registrations → PathDefend Collector → API permissions
2. Confirm Machine.Read.All is listed with type **Application**
3. Confirm the status shows a green checkmark (admin consent granted)
4. If the checkmark is missing, click **Grant admin consent for [your org]**

### [FAIL] active_directory — The term 'Get-ADComputer' is not recognized

The Active Directory PowerShell module is not installed.

**Fix (Windows Server):**
```powershell
Add-WindowsFeature RSAT-AD-PowerShell
```

**Fix (Windows 10/11):**
```powershell
Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
```

### [FAIL] active_directory — Access is denied

The account running the Collector does not have AD read access.

**Fix:** Either run the Collector under a domain user account (any standard domain user can read AD by default), or ask your domain admin to confirm that `Domain Users` have read access to the `Computers` and `Users` containers.

### [FAIL] tenable — 401 Unauthorized

API keys are wrong or have been regenerated since you set them.

**Fix:** Log in to Tenable → My Account → API Keys → Regenerate. Update `config.yaml` with the new keys.

### [FAIL] cisco_meraki — 404 Not Found

The network ID is wrong.

**Fix:** Log in to the Meraki Dashboard, navigate to your network, and re-read the network ID from the URL. It must start with `N_`. Make sure you have the right network selected (some districts have multiple networks).

### [FAIL] google_workspace — File not found

The path to the service account JSON file is wrong.

**Fix:** Check that the file exists at the exact path you specified in `config.yaml`. On Windows, use double backslashes in the path (`C:\\pathdefend-collector\\service-account.json`) or a forward-slash path (`C:/pathdefend-collector/service-account.json`).

### [FAIL] google_workspace — 403 access_denied

Domain-wide delegation was not set up, or the wrong scope was entered.

**Fix:**
1. Go to admin.google.com → Security → API controls → Manage Domain-Wide Delegation
2. Find the entry for your service account's client ID
3. Verify the scope is exactly:
   ```
   https://www.googleapis.com/auth/admin.directory.device.chromeos.readonly
   ```
   (no extra spaces, no trailing slash)
4. If there is no entry, add one following Step 4 of the Google Workspace setup

### [FAIL] fortigate — Connection refused / SSL error

The Collector cannot reach the FortiGate management interface.

**Fix:**
1. Confirm the Collector machine can ping the FortiGate IP
2. Confirm port 443 is open from the Collector machine to the FortiGate
3. Confirm the Collector machine's IP is listed in the **Trusted Hosts** field of the REST API Admin you created in FortiGate

### [FAIL] PathDefend API — 401 Unauthorized

The PathDefend API key is wrong or has been revoked.

**Fix:** Log in to PathDefend → Settings → API Keys. If the key is gone, create a new one and update `config.yaml`.

### Upload succeeded but no data in PathDefend

Check that the Collector is uploading to the right PathDefend URL. In `config.yaml`:

```yaml
pathdefend:
  url: "https://api.pathdefend.com"    # not app.pathdefend.com
```

Also check for parse errors in the collector log (`logs/collector-YYYY-MM-DD.log`) — a line like `[upload] defender_endpoint → HTTP 400` means the CSV format was rejected by the parser.

### Partial data — some tools missing

Check the `failed/` directory:

```
pathdefend-collector/
└── failed/
    └── 2025-11-10/
        └── cisco_meraki.csv    ← upload failed, saved here
```

To retry a failed upload manually:

```bash
python collect.py --tool cisco_meraki --once
```

---

## Part 8 — Day-to-Day Operation

### Morning check (optional)

Log in to PathDefend. The dashboard shows:
- **Last updated:** should show today's date
- **Assets discovered:** should match your device count
- **Attack paths:** updated based on last night's data

### If a night's run fails completely

Check the log file for that date. Common causes:
- The machine was off or sleeping
- A network outage prevented API calls
- A credential expired

Fix the issue and run manually:
```bash
python collect.py --once
```

### When credentials expire

| Tool | Expiry | What happens |
|------|--------|-------------|
| Defender client secret | 24 months (if you chose that) | `[FAIL] 401 Unauthorized` in test |
| Active Directory | Never (domain credential) | No expiry |
| Tenable API keys | Never (unless manually regenerated) | No expiry |
| Meraki API key | Never (unless manually regenerated) | No expiry |
| Google service account key | Never (unless manually rotated) | No expiry |
| CrowdStrike client secret | Never (unless manually regenerated) | No expiry |
| FortiGate API token | Configurable in FortiGate | `[FAIL] 401` |
| SentinelOne API token | Configurable (default: no expiry) | `[FAIL] 401` |
| Qualys password | Per your organization's password policy | `[FAIL] 401` |

### Renewing a credential

1. Generate the new credential in the tool's admin console
2. Open `config.yaml` in a text editor, update the value
3. Run `python collect.py --test` to confirm the new credential works
4. The next scheduled run picks up the new credential automatically

### Adding a new tool

1. Open `config.yaml`
2. Find the tool's section (e.g., `crowdstrike`)
3. Change `enabled: false` to `enabled: true`
4. Fill in the credentials for that tool (see Part 4 above)
5. Run `python collect.py --test` to verify
6. Run `python collect.py --once` to do an immediate upload

---

## Part 9 — Security Notes

**The `config.yaml` file contains sensitive credentials.** Treat it like a password file.

- **Windows:** The file is only readable by the account that created it. If others use the machine, set file permissions to restrict access.
- **Linux:** Run `chmod 600 config.yaml` to make it readable only by your user.

**PathDefend never sees your tool credentials.** The Collector pulls data from your tools and uploads only the resulting CSV/JSON files. The files contain device names and vulnerability data, but not passwords or API keys.

**The PathDefend API key has upload-only access.** Even if `config.yaml` were compromised, the attacker could only upload scan data — they could not read your existing data, view attack paths, or access any other tenant's data.

---

## Part 10 — Getting Help

If you are stuck on a setup step, email **support@pathdefend.com** with:
- The tool you are trying to connect
- The exact `[FAIL]` message from `python collect.py --test`
- The log file from your most recent run (`logs/collector-YYYY-MM-DD.log`)

For hands-on grant application support, email **grants@pathdefend.com**.
