# AI Tenant — Data Generation

## Principle

Synthetic data must be realistic enough to exercise the full parser logic without containing any real personal information. It should reflect actual K-12 district patterns — device distributions, vulnerability frequencies, user populations, and network traffic patterns — not random values.

---

## Data Generation Architecture

```
ai_tenant/src/generators/
  base_generator.py        # Shared utilities (fake names, IPs, MACs, timestamps)
  district_state.py        # Persistent district state (device inventory, user list)
  weekly_generator.py      # Orchestrates all generators for a given week
  parsers/
    defender_generator.py
    tenable_generator.py
    ad_generator.py
    meraki_generator.py
    ... (one per tool)
```

Each generator:
1. Reads the current district state (what devices/users/vulns exist)
2. Applies weekly variation (churn, new entries, removals)
3. Writes the seeded vulnerabilities and permanent fixtures
4. Outputs a file in the exact format the corresponding parser expects
5. Updates district state for the next week

---

## District State

State is persisted across weeks so data evolves realistically:

```python
# district_state.json (maintained by weekly_generator.py)
{
  "week": "2026-W27",
  "devices": {
    "windows_endpoints": [...],   # list of device records
    "servers": [...],
    "chromebooks": [...],
    "macs": [...],
    "ios_devices": [...],
    "iot_devices": [...]
  },
  "users": {
    "staff": [...],
    "service_accounts": [...],
    "disabled": [...]
  },
  "vulnerabilities": {
    "permanent": [...],           # never patched — seeded CVEs
    "active": [...],              # current week's active vulns
    "remediated_this_week": [...]
  },
  "network": {
    "connections": [...]          # recent connection tuples
  }
}
```

---

## Per-Tool Data Specifications

### 1. Microsoft Defender (`defender_endpoint`)

**File:** `weekly/defender_devices.csv`
**Rows:** 580-600 (varies by weekly churn)

**Permanent fixtures (always present):**
```
dev-srv-001, sis-server.lusd.local, WindowsServer2019, High, High, 203.0.113.10 (public IP)
dev-srv-002, dc01.lusd.local, WindowsServer2022, Medium, Medium, (no public IP)
dev-srv-003, dc02.lusd.local, WindowsServer2022, Low, Low, (no public IP)
dev-srv-004, fileserver01.lusd.local, WindowsServer2019, Medium, Medium, (no public IP)
```

**Variable fixtures:**
- 575-595 staff Windows endpoints with realistic hostnames (`WIN-STAFF-[001-595]`)
- Random RiskScore distribution: ~5% High, ~25% Medium, ~70% Low/None
- ~3% with PublicIP set (internet-facing laptops — remote workers)
- MachineGroup values: `Staff-Laptops`, `Admin-Workstations`, `Finance`, `IT-Staff`

**Weekly variation:**
- Add 2-4 new devices (new hires/new enrollments)
- Remove 1-3 devices (departures/retirements)
- Randomly change 3-5 RiskScore values (defender found something new)

---

### 2. Tenable (`tenable`)

**File:** `weekly/tenable_vulns.csv`
**Rows:** 40-80 (multiple CVEs per server is realistic)

**Permanent fixtures (always present, never patched):**
```
sis-server.lusd.local, CVE-2023-46604, 9.8, Critical, 443, Apache ActiveMQ RCE
dc01.lusd.local,       CVE-2021-34527, 8.8, High,     445, PrintNightmare
```

**Variable fixtures:**
- 2-5 new CVEs per week on random assets
- 3-8 remediated CVEs per week (removed from output)
- CVSS distribution: ~10% Critical (≥9.0), ~20% High (7.0-8.9), ~40% Medium, ~30% Low
- Multiple CVEs per host is realistic — servers often have 5-15 open findings

**Critical constraint:** CVE-2023-46604 on `sis-server.lusd.local` with CVSS 9.8 must ALWAYS be present. This is the trigger for AP-K12-003.

---

### 3. Active Directory — Computers (`active_directory` computers)

**File:** `weekly/ad_computers.csv`
**Rows:** 590-625

**Permanent fixtures:**
```
WIN-SRV-SIS,  sis-server.lusd.local,  Windows Server 2019 Standard, True
WIN-SRV-DC01, dc01.lusd.local,        Windows Server 2022 Datacenter, True
WIN-SRV-DC02, dc02.lusd.local,        Windows Server 2022 Datacenter, True
WIN-SRV-FS01, fileserver01.lusd.local, Windows Server 2019 Standard, True
WIN-SRV-DB01, db01.lusd.local,        Windows Server 2019 Standard, True
```

**Variable fixtures:**
- 580-595 staff workstations
- ~65 disabled accounts (stale machines)
- ~10% with LastLogonDate > 90 days (stale, should be flagged)
- Realistic OS distribution: ~85% Windows 10/11, ~15% Windows Server 2019/2022

---

### 4. Active Directory — Users (`active_directory` users)

**File:** `weekly/ad_users.csv`
**Rows:** 595-615

**Permanent fixtures (high-value accounts, always present):**
```
jsmith,       John Smith,      jsmith@lusd.edu,      True,  "Domain Admins;IT-Staff;Staff"
mrodriguez,   Maria Rodriguez, mrodriguez@lusd.edu,  True,  "Domain Admins;IT-Staff;Staff"
vendor.ps,    PS Vendor,       vendor@powerschool.com, True, "Vendors;Domain Users"
svc.backup,   Backup Service,  svc.backup@lusd.edu,  True,  "Domain Admins;Service-Accounts"
svc.sis,      SIS Service,     svc.sis@lusd.edu,     True,  "Service-Accounts;Domain Users"
```

**Variable fixtures:**
- 540-560 teacher accounts
- 40-50 admin accounts
- 15 finance accounts (always in `Finance` group)
- 1-3 new accounts per week
- 1-2 accounts disabled per week
- ~65 pre-existing disabled accounts remain in export (realistic — AD retains them)

**Critical constraint:** `svc.backup` must always be in `Domain Admins`. This is an over-privileged service account — a real K-12 anti-pattern that PathDefend should eventually flag.

---

### 5. Cisco Meraki (`cisco_meraki`)

**File:** `weekly/meraki_traffic.csv`
**Rows:** 1,500-2,500

**Permanent traffic patterns (always present):**
```
# Student VLAN → Staff VLAN on SMB (445) — triggers AP-K12-004
10.2.x.x → 10.1.x.x, port 445, TCP, allowed

# Staff → SIS server (443) — normal admin access
10.1.x.x → 10.3.0.10, port 443, TCP, allowed

# Staff → AD (389/88/445) — normal domain traffic
10.1.x.x → 10.4.0.10, port 389/88/445, TCP, allowed
```

**Variable traffic:**
- Normal web browsing traffic (ports 80/443) — majority of rows
- Staff VPN connections (port 1194)
- Chromebook → Google (ports 443)
- Random blocked traffic from WAN (scanners, bots)

**Critical constraint:** At least one `10.2.x.x (student) → 10.4.x.x (server), port 445, allowed` row must always exist. This is the cross-VLAN connection that validates AP-K12-004.

---

### 6. Microsoft Defender Alerts (`defender_alerts`)

**File:** `weekly/defender_alerts.json`
**Records:** 3-8 per week

Realistic alert types for a K-12 district:
- Suspicious PowerShell execution (T1059.001) — 1-2/week
- Phishing email clicked (T1566.001) — 1/week
- Credential access attempt (T1003) — 0-1/week
- Suspicious login from new location (T1078) — 0-2/week

---

### 7. Microsoft Sentinel (`sentinel`)

**File:** `weekly/sentinel_incidents.json`
**Records:** 1-3 per week

Realistic Sentinel incidents:
- Lateral movement detected (T1021.001) — 0-1/week
- Multiple failed logins then success (T1110, T1078) — 0-1/week
- Unusual data access pattern (T1005) — 0-1/week

---

### 8. Windows Event Log (`windows_event_logon`)

**File:** `weekly/win_events.csv`
**Rows:** 500-1,500 (one week of DC logon events)

Distribution:
- ~85% EventId 4624 (success), LogonType 3 (network) — normal
- ~10% EventId 4624, LogonType 10 (RDP) — normal for IT staff
- ~4% EventId 4625 (failure) — normal noise
- ~1% EventId 4648 (explicit credentials) — worth noting

**Permanent fixture:**
- `vendor.ps` authenticated via LogonType 10 (RDP) from external IP — vendor access to SIS

---

### 9. Google Workspace (`google_workspace`)

**File:** `weekly/google_logins.csv`
**Rows:** 400-800 (one week of login events)

- ~92% `login_success` — normal
- ~7% `login_failure` — normal noise
- ~1% `Is Suspicious = true` — flags to surface

---

### 10. Azure AD (`azure_ad`)

**File:** `weekly/azure_ad_users.csv`
**Rows:** 595-615 (mirrors AD user population)

- All staff accounts synced from on-prem AD via Azure AD Connect
- ~15% Guest users (external collaborators, vendor accounts)
- ~10% with Last sign-in > 30 days (potential stale accounts)

---

## Data Realism Standards

All generated data must meet these standards:

| Standard | Requirement |
|----------|-------------|
| Hostnames | Follow `[TYPE]-[DEPT]-[NUM].lusd.local` pattern |
| IP addresses | Use 10.x.x.x ranges per zone (see district-profile.md) |
| Usernames | Realistic format: `firstinitial+lastname` (jsmith, mrodriguez) |
| Timestamps | All within the correct week, distributed realistically by time of day |
| CVE IDs | Real CVE IDs (from NVD) with correct CVSS scores |
| MAC addresses | Valid format, consistent per device across weeks |
| Device IDs | Stable across weeks (same device = same ID every week) |

**No PII:** No real names, no real SSNs, no real email addresses from real people.

---

## Attacker Agent Data Injections

When the attacker agent runs, it modifies the next week's data generation:

| Attack Scenario | Data Modification |
|-----------------|------------------|
| New critical CVE | Adds a CVSS 9.5-10.0 CVE to 1-3 assets in Tenable export |
| New internet-facing server | Sets `PublicIP` on a previously-internal server in Defender export |
| Compromised service account | Adds EventId 4625 × 15 then EventId 4624 for `svc.backup` from `185.x.x.x` in Win Events |
| New Domain Admin | Adds unexpected user to `Domain Admins` MemberOf in AD Users export |

The attacker agent writes its injections to `events/[date]-attacker-[scenario].json` so the auditor can account for them.

---

## Chaos Agent Data Injections

The chaos agent bypasses the normal generator and directly submits edge-case files:

| Scenario | File Content |
|----------|-------------|
| Malformed CSV | CSV with missing required headers |
| Empty file | 0 bytes |
| Unicode hostnames | Hostnames containing emoji, Arabic, Chinese characters |
| All-zero CVSS | Tenable-format CSV with all CVSS fields = 0.0 |
| Oversized file | Normal format but 50,000 rows (vs normal ~600) |
| Mixed encodings | UTF-8 and Latin-1 mixed in same file |

These files are NOT generated by the normal generator — they are pre-built fixtures stored in `ai_tenant/fixtures/chaos/`.
