# PathDefend AI Tenant — Implementation Playbook

## *Lakewood Unified School District: From Zero to First Paying Customer*

---

## Purpose

This playbook is the single authoritative document for building, running, and advancing the PathDefend AI Tenant. It reads like a script — setting, characters, scenes, and stakes — because that is the clearest way to communicate what this system does and why every piece matters.

**The goal is simple:** Before PathDefend accepts its first paying K-12 customer, it must prove it can run correctly, continuously, without human intervention, for 13 consecutive weeks. This synthetic school district is that proof.

When a district CTO asks "How do we know this actually works?" — the answer is a 90-day log of documented, verified operation. No demos. No test tokens. The same API a real customer uses, running correctly, week after week.

---

## Part I — The Setting

### Lakewood Unified School District

A mid-size K-12 public school district in Colorado. Fictional, but every number is calibrated to a real district of this size.

| Attribute | Value |
|-----------|-------|
| Students | 8,500 |
| Staff | 600 employees |
| Schools | 12 (8 elementary, 3 middle, 1 high school) |
| Annual IT budget | ~$2.1M |
| Cybersecurity budget | ~$168K (8% of IT) |
| PathDefend tenant ID | `tenant-ai-lakewood` |

### Why This District

A mid-size district is the sweet spot. Large enough to have real infrastructure complexity (multiple server roles, on-prem AD, internet-facing vendor access), small enough that a real IT director could run this with one part-time admin. This is the customer PathDefend is built for.

---

## Part II — The Cast

### The Infrastructure (Permanent — Never Changes)

The core infrastructure is baked into the district permanently. These assets never leave, because they are what guarantee the 4 critical attack paths fire every single week.

#### Servers

| Hostname | IP | Role | Why It Matters |
|----------|-----|------|---------------|
| `sis-server.lusd.local` | 10.3.0.10 | PowerSchool SIS | **Internet-facing** (public IP 203.0.113.10). CVE-2023-46604 CVSS 9.8, never patched. The PowerSchool breach vector, exactly as it happened in December 2024. |
| `dc01.lusd.local` | 10.4.0.10 | Primary Domain Controller | The pivot target for AP-K12-001. Compromise this and you own the district. |
| `dc02.lusd.local` | 10.4.0.11 | Secondary DC | Redundant AD — also a target. |
| `fileserver01.lusd.local` | 10.4.0.20 | Staff file shares | Holds FERPA-protected student records. |
| `db01.lusd.local` | 10.4.0.30 | SQL Server (SIS database) | Student PII. Final target in the PowerSchool breach chain. |
| `mail.lusd.local` | 10.4.0.50 | Exchange (on-prem) | Source of phishing entry in AP-K12-001 chain. |

#### Network Zones

| Zone | CIDR | What Lives Here |
|------|------|-----------------|
| Staff-LAN | 10.1.0.0/16 | Staff Windows laptops |
| Student-LAN | 10.2.0.0/16 | Chromebooks, iPads |
| DMZ | 10.3.0.0/24 | SIS server (internet-facing) |
| Server-VLAN | 10.4.0.0/24 | AD, file server, DB, mail |
| IoT-VLAN | 10.5.0.0/24 | Cameras, HVAC, printers |

**The critical misconfiguration:** Student-LAN (10.2.x.x) can reach Server-VLAN (10.4.x.x) on port 445 (SMB). There is no firewall rule blocking it. This is intentional and permanent — it proves AP-K12-004 every week.

#### Device Inventory

| Category | Count | Managed By |
|----------|-------|------------|
| Staff Windows laptops | 580 | Microsoft Defender, Intune |
| Student Chromebooks | 1,400 | Google Chrome Management |
| Staff Macs | 120 | Jamf Pro |
| Student iPads | 240 | Jamf Pro |
| On-prem servers | 18 | Defender, Tenable |
| Network devices | 42 | Cisco Meraki |
| IoT devices | 85 | Palo Alto IoT |

### The Permanent Security Weaknesses

These are never patched. They exist to guarantee attack paths fire reliably every week.

| Weakness | Detail | Attack Path |
|----------|--------|-------------|
| CVE-2023-46604 (CVSS 9.8) | Apache ActiveMQ RCE on SIS server | AP-K12-001, AP-K12-003 |
| CVE-2023-23397 (CVSS 9.8) | Outlook NTLM relay — on 15 staff laptops | AP-K12-001 |
| CVE-2021-34527 (CVSS 8.8) | PrintNightmare on DC01 | AP-K12-001 secondary |
| Internet-facing SIS server | Public IP 203.0.113.10 open port 443 | AP-K12-002 |
| Flat network | Student VLAN → Server VLAN port 445, allowed | AP-K12-004 |
| Over-privileged service account | `svc.backup` is Domain Admin | AP-K12-001 escalation |
| Persistent vendor access | `vendor.ps` has permanent RDP to SIS | AP-K12-002 |

### The Key Personnel

| Username | Name | Role | Security Significance |
|----------|------|------|-----------------------|
| `jsmith` | John Smith | IT Director | Domain Admin. This is the account the IT Admin agent uses to upload scans. |
| `mrodriguez` | Maria Rodriguez | Network Admin | Domain Admin. Firewall access. |
| `msantos` | Dr. Maria Santos | Superintendent/CTO | Viewer role. The non-technical executive who reviews PathDefend monthly. |
| `svc.backup` | Backup Service Account | Service account | **Over-privileged: Domain Admin.** A backup process should never be a domain admin. This is a permanent finding. |
| `svc.sis` | SIS Service Account | Service account | Runs automated SIS sync tasks. Elevated access to SIS database. |
| `vendor.ps` | PowerSchool Vendor | External contractor | Has persistent RDP access to the SIS server. External identity with high-value access. |
| `principal.hs` | High School Principal | District leadership | District-Leadership AD group. Sensitive access to student data. |

---

## Part III — The Four Attack Paths (The Stakes)

These are what PathDefend must detect every single week. A single missing path is a FAIL. The consecutive pass counter resets to zero.

### AP-K12-001 — Staff Phishing → Domain Controller → FERPA Data Breach

**The story:** A teacher receives a meeting invite from what appears to be the district calendar. The Outlook NTLM relay vulnerability (CVE-2023-23397, CVSS 9.8) causes the laptop to automatically authenticate to an attacker-controlled server when the invite is previewed. The attacker captures and replays the NTLM hash to DC01, gaining domain admin. From there: file server, FERPA student records.

**What data makes it fire:**
- Defender export: 580+ Windows endpoints (staff laptops)
- Tenable export: CVE-2023-23397 on staff endpoints
- AD computers export: `dc01.lusd.local` present
- Meraki traffic: staff VLAN (10.1.x.x) → DC01 on port 88 (Kerberos), `disposition=allow`

**MITRE chain:** T1566.001 (Spearphishing) → T1204.002 (Malicious File) → T1003.001 (LSASS Dump) → T1021.001 (RDP) → T1005 (Data from Local System)

---

### AP-K12-002 — Vendor VPN → Ransomware (PowerSchool-Style)

**The story:** The PowerSchool SIS server has a public IP address for vendor remote support — the exact architecture that enabled the December 2024 PowerSchool breach. A threat actor obtains valid vendor credentials (`vendor.ps`) via a separate credential dump. They connect directly to the SIS server over the internet. CVE-2023-46604 gives them code execution. They pivot from the SIS server to the SQL database server and deploy ransomware encrypting FERPA student records.

**What data makes it fire:**
- Defender export: `sis-server.lusd.local` with `PublicIP=203.0.113.10`
- Tenable export: CVE-2023-46604 CVSS 9.8 on `sis-server.lusd.local`
- AD users export: `vendor.ps` in `Vendors` group, `SIS-Access` group
- AD computers export: `db01.lusd.local` present in Server-VLAN

**MITRE chain:** T1133 (External Remote Services) → T1078 (Valid Accounts) → T1190 (Exploit Public-Facing Application) → T1486 (Data Encrypted for Impact)

---

### AP-K12-003 — Unpatched Critical CVE → Direct Database Dump

**The story:** The SIS server has never been patched for CVE-2023-46604 (Apache ActiveMQ Remote Code Execution, CVSS 9.8). An attacker who can reach the server — via the public IP established in AP-K12-002, or from inside the network — sends a specially crafted message that causes the ActiveMQ broker to load a remote class file, achieving remote code execution. From there, the attacker has direct access to the SQL Server instance and can dump the entire student database.

**What data makes it fire:**
- Tenable export: CVE-2023-46604, CVSS v3.0 = 9.8, Risk = Critical, Host = `sis-server.lusd.local`

**MITRE chain:** T1190 (Exploit Public-Facing Application) → T1059.004 (Unix Shell) → T1005 (Data from Local System)

**This path fires on a single data point.** One permanent row in the Tenable CSV is enough. It never goes away.

---

### AP-K12-004 — Student Device → Administrative Network Pivot

**The story:** A student's Chromebook is compromised via a malicious Chrome extension downloaded from an unofficial source. The extension exfiltrates the student's Google credentials and begins scanning the local network. Because there is no firewall rule blocking the student VLAN from the server VLAN, the compromised Chromebook can reach the domain controller on port 445 (SMB). An SMB vulnerability on the DC (or pass-the-hash from the DC's NTLM challenge) allows lateral movement to administrative systems.

**What data makes it fire:**
- Chrome Management export: 1,400 student Chromebooks (source endpoints)
- AD computers export: `dc01.lusd.local` (target server)
- Meraki traffic: `src_ip=10.2.x.x` (student VLAN) → `dst_ip=10.4.0.10` (DC01), `dst_port=445`, `disposition=allow`

**MITRE chain:** T1566 (Phishing) → T1078 (Valid Accounts) → T1021 (Remote Services) → T1083 (File and Directory Discovery)

**The hardcoded Meraki rows:** The meraki generator permanently includes 5 student→server flows on port 445 with `disposition=allow`. These rows are never conditional. As long as the Meraki file uploads correctly, this path fires.

**Known failure mode (Cypher LIMIT exhaustion — fixed 2026-07-08):** AP-K12-004 stopped firing after ~25 weeks of Lakewood operation because the backend's Pattern 2 Cypher query used `LIMIT 20`. Staff endpoint→DC Kerberos edges accumulated over time and filled the 20 slots before student paths were reached. Fixed by raising to `LIMIT 500`. See `CLAUDE.md` "Known Bugs and Postmortems" for full details.

---

### AP-K12-003 — Unpatched Critical CVE → Direct Database Dump (addendum)

**Known failure mode (Cypher LIMIT exhaustion — fixed 2026-07-10):** AP-K12-003 never fired for Westridge despite `admin-portal` having correct `internet_facing=True` and a live SIS→DB edge in Neo4j. The Pattern 1 Cypher used `LIMIT 20` with `ORDER BY length DESC`. Westridge's ~24 internet-facing staff endpoints (3% of 800 Windows endpoints get a `public_ip` from CrowdStrike) each produced 2-hop paths that saturated the 20 slots. The 1-hop `admin-portal → wusd-db01` path was never returned. Fixed by raising Pattern 1 to `LIMIT 500`. See `CLAUDE.md` "Known Bugs and Postmortems" for full details.

---

## Part IV — The Security Tool Stack

The district runs 19 security tools (Phase 2 full coverage). Each produces a CSV or JSON export that the AI tenant generates synthetically, matching the exact format expected by the PathDefend parser.

### Phase 1 Tools (Core — 5 tools, running now)

| Tool | Parser Slug | Format | What It Captures |
|------|------------|--------|------------------|
| Microsoft Defender for Endpoint | `defender_endpoint` | CSV | All 580 staff laptops + 6 servers. RiskScore, ExposureLevel, PublicIP. |
| Tenable.io | `tenable` | CSV | All CVEs on servers. One row per CVE. Permanent CVEs always present. |
| Active Directory — Computers | `active_directory` | CSV | All domain-joined machines. Domain Controllers identified by OperatingSystem. |
| Active Directory — Users | `active_directory` | CSV | All accounts. `svc.backup` always shows Domain Admins in MemberOf. |
| Cisco Meraki | `cisco_meraki` | CSV | Network traffic logs. Hardcoded student→server flows on port 445. |

### Phase 2 Tools (Full Coverage — 14 additional tools)

**Endpoint & MDM:**

| Tool | Parser Slug | What It Adds |
|------|------------|--------------|
| Microsoft Intune | `intune` | 580 staff laptops with compliance status. Non-compliant → High risk nodes. |
| Jamf Pro | `jamf` | 120 staff Macs + 240 student iPads. Unmanaged → High criticality. |
| Google Chrome Management | `chrome_management` | 1,400 Chromebooks with status and Org Unit Path (school assignment). |
| Palo Alto IoT Security | `panw_iot` | 85 IoT devices. Cameras, HVAC, printers — frequently unmanaged. |
| AWS Security Hub | `aws_security_hub` | District AWS account (backup/DR). Cloud findings in JSON format. |

**Vulnerability Management:**

| Tool | Parser Slug | What It Adds |
|------|------------|--------------|
| Defender Vulnerability Management | `defender_vuln` | CVEs correlated by Defender device ID. Different view than Tenable. |

**Detection & Alerts:**

| Tool | Parser Slug | What It Adds |
|------|------------|--------------|
| Microsoft Defender Alerts | `defender_alerts` | JSON alerts with MITRE technique IDs. Links incidents to device IDs. |
| Microsoft Sentinel | `sentinel` | SIEM incidents. Correlated multi-source alerts with entity mapping. |

**Identity & Access:**

| Tool | Parser Slug | What It Adds |
|------|------------|--------------|
| Azure AD / Entra ID | `azure_ad` | Cloud identities for M365 accounts. Last sign-in dates. |
| Google Workspace | `google_workspace` | Student and staff Google login events. Login success only. |
| Windows Event Log | `windows_event_logon` | DC logon events (EventId 4624/4648). Lateral movement evidence. |

**Network Traffic:**

| Tool | Parser Slug | What It Adds |
|------|------------|--------------|
| FortiGate | `fortigate` | Perimeter firewall. Internet-boundary traffic. |
| AWS VPC Flow | `vpc_flow` | Cloud backup VPC. Traffic between cloud and on-prem. |
| Microsoft Defender Network | `defender_network` | Endpoint-level network events. Per-device connection logs. |

---

## Part V — The Data Generation Model

### How the District State Works

The district state lives in a single JSON file: `district_state/current.json`. This is the source of truth for everything. Every generator reads from it. The daily engine writes to it.

```
district_state/current.json
  └── devices
        ├── servers         (permanent 6 + any added by daily engine)
        ├── windows_endpoints (580 initially + organic churn)
        ├── chromebooks     (1,400 initially)
        └── macs            (Phase 2)
  └── vulnerabilities
        ├── permanent       (CVE-2023-46604, CVE-2023-23397 — never removed)
        └── active          (organic CVEs — added and patched by daily engine)
  └── users
        ├── permanent       (jsmith, svc.backup, vendor.ps — never changed)
        └── staff           (420 initially + organic onboarding/offboarding)
  └── network
        └── flat_network: true  (never changes)
```

### The Seeded RNG

Every generator uses a deterministic seeded random number generator:

```python
seeded_rng(sim_date="2026-07-07", salt="defender")
```

The same sim_date + salt combination always produces the same sequence. This means:
- Generated CSVs are reproducible and diffable
- If a bug is found, the exact state can be reconstructed
- Running `advance 90` produces the same 90 days of data every time

### How Data Evolves Day by Day

The `DailyEngine` runs once per simulated day and produces organic changes to the district. This models the reality that a school district is not static — devices are enrolled and retired, CVEs are discovered and patched, staff join and leave.

```
Every simulated day:
  15% chance — New staff laptop enrolled
               → new device added to windows_endpoints
               → appears in next Defender export

  30% chance — New CVE discovered on a server
               → drawn from organic CVE pool (8 real 2024 CVEs)
               → added to active vulnerabilities
               → appears in next Tenable export

  20% chance — Existing non-permanent CVE patched
               → removed from active vulnerabilities
               → disappears from Tenable export
               → (permanent CVEs are never removed)

  5%  chance — New staff member onboarded
               → new user added to staff accounts
               → appears in next AD users export

  3%  chance — Staff member offboarded
               → account marked disabled
               → appears as disabled=True in AD users export

  10% chance — Suspicious login event logged
               → informational only (no state change)
               → logged to changelog for audit trail
```

All events are written to `district_state/changelog/YYYY-MM-DD.jsonl` — one file per simulated day. The changelog is immutable and serves as the audit trail.

### What Never Changes

These are guaranteed every week regardless of organic evolution:

- `sis-server.lusd.local` always has `PublicIP=203.0.113.10` in Defender
- CVE-2023-46604 always appears in Tenable for `sis-server.lusd.local`
- CVE-2023-23397 always appears in Tenable for 15 staff endpoints
- `svc.backup` always has `Domain Admins` in AD users MemberOf
- `vendor.ps` always has `SIS-Access` in AD users MemberOf
- Meraki always includes 5 flows from student VLAN to DC01 on port 445 with `disposition=allow`

These guarantees are what make the consecutive pass counter meaningful. It is not luck that paths fire every week — it is by design, so that a FAIL is always a product bug, never a data coincidence.

---

## Part VI — The Agents

Six AI agents operate the district. They have no shared memory or coordination beyond the log files they write and read.

### Agent 1: IT Admin (Jamie Chen / `jsmith@lusd.local`)

The person responsible for weekly security operations. Has `analyst` role in PathDefend.

**Schedule:** Every Monday 9:00am

**What it does:**
1. Loads the current district state from `current.json`
2. Generates the week's CSV export files (one per tool)
3. Authenticates to PathDefend via Cognito USER_PASSWORD_AUTH
4. Uploads each file to `POST /api/v1/scans/upload`
5. Polls `GET /api/v1/scans/{id}` every 2 seconds until status = `completed` (120s timeout)
6. Logs results to `logs/upload_log.jsonl`

**Failure behavior:** If a single upload fails, it retries once after 30 seconds, then logs the failure and continues with remaining uploads. It does not abort the full run.

---

### Agent 2: Auditor

An independent validator. Has no login credentials of its own — it reads from the IT Admin's upload log and calls `GET /api/v1/attack-paths/` using the IT Admin token.

**Schedule:** Every Monday 10:30am (after IT Admin completes)

**Validation layers:**

```
Layer 1 — Upload Integrity
  ✓ All 5 scans uploaded without errors
  ✓ Zero parse errors across all scans

Layer 2 — Parser Output
  ✓ ≥ 50 total assets discovered
  ✓ Defender produced ≥ 10 assets (the 580 laptops)
  ✓ Tenable scan completed

Layer 3 — Attack Path Coverage
  ✓ AP-K12-001 present
  ✓ AP-K12-002 present
  ✓ AP-K12-003 present
  ✓ AP-K12-004 present
```

**Output:**
```
LUSD Weekly Audit Report — 2026-W27
  UPLOADS: 5/5 completed, 0 parse errors — PASS
  ATTACK PATHS: AP-K12-001 ✓  AP-K12-002 ✓  AP-K12-003 ✓  AP-K12-004 ✓ — PASS
  OVERALL: PASS
  Consecutive passing weeks: 7
```

**Pass/Fail rule:** All checks must pass for the week to be PASS. A single check failure is a FAIL. The consecutive pass counter resets to 0.

---

### Agent 3: CTO (Dr. Maria Santos / `msantos@lusd.local`)

The superintendent. Non-technical. Has `viewer` role — she can read dashboards but cannot upload scans or modify anything. Represents the audience for whom PathDefend's reporting must be understandable.

**Schedule:** First Monday of each month, 2:00pm

**What it does:**
1. Logs in as `msantos@lusd.local`
2. Calls the dashboard API, reads risk score and attack paths
3. Validates that the response makes sense to a non-technical reader
4. Logs observations about jargon, missing explanations, and unclear recommended actions
5. Checks that a viewer role gets appropriate responses (no 403 on dashboard endpoints)

**What this tests:** That the API works for a viewer role user. That risk scores and attack path names are expressed in plain English. That the product doesn't accidentally show technical errors to the executive audience.

---

### Agent 4: New Employee

A newly hired IT staff member joining the district. Tests the full onboarding and invitation flow end-to-end.

**Schedule:** Every other Wednesday

**What it does:**
1. IT Admin agent sends `POST /members/invite` for a new `newstaff+{timestamp}@lusd.local`
2. New Employee agent receives the invite (via Cognito AdminCreateUser flow)
3. Registers and confirms the account
4. Logs in, views the dashboard
5. Attempts a file upload (should succeed — analyst role)
6. Attempts to send an invite (should fail with 403 — only admins can invite)

**What this tests:** That the member invitation flow works end-to-end. That RBAC enforcement is correct. That a new user can get up and running without errors.

---

### Agent 5: Attacker

A threat actor targeting the district. Introduces realistic new vulnerabilities and incidents to test that PathDefend detects changes in the district's security posture within the same week.

**Schedule:** Random — 1 to 2 times per month. The IT Admin agent does not know when the attacker runs.

**5 rotation scenarios:**

| Scenario | What Changes in the Data | Expected PathDefend Response |
|----------|--------------------------|------------------------------|
| **New Critical CVE** | Injects CVSS 10.0 CVE on a previously-clean server into Tenable export | AP-K12-003 fires, risk score increases |
| **Exposed File Server** | Adds `PublicIP` to `fileserver01` in Defender — accidental internet exposure | AP-K12-002 also fires for fileserver01, new internet-facing flag |
| **Vendor Account Escalation** | Adds `vendor.ps` to `Domain Admins` in AD users export | Identity flag: external account with Domain Admin privilege |
| **Lateral Movement Detected** | Injects Sentinel incident with T1021.001 (RDP lateral movement) | Alert linked to affected endpoint asset |
| **Student LDAP Reach** | Adds Meraki flow from student VLAN to DC01 on port 389 (LDAP) | AP-K12-004 variant: student LDAP access to DC |

The attacker writes its scenario to `logs/events/YYYY-MM-DD-attacker-{scenario}.log`. The auditor reads this log and validates that PathDefend's output changed in the expected direction.

---

### Agent 6: Chaos

A clumsy user who makes mistakes. Submits bad data and edge-case API calls to verify PathDefend handles errors gracefully — no crashes, no silent failures, no data contamination.

**Schedule:** Random — unpredictable. At least twice per month.

**10 scenarios:**

| Scenario | What It Sends | Pass Condition |
|----------|--------------|----------------|
| Empty CSV | 0-byte file | HTTP 400 with clear message |
| Truncated CSV | File cut mid-row | HTTP 422, parse error returned |
| Wrong parser slug | Defender file with `parser_slug=qualys` | Scan completes with parse errors — no crash |
| Oversized file | 50MB CSV, 500K rows | Processes without timeout |
| Duplicate upload | Same file twice in 60 seconds | Both succeed as separate scans |
| Invalid auth | Expired JWT token | HTTP 401, not HTTP 500 |
| Unicode hostnames | Device names with emoji and null bytes | Parsed without crash |
| All-zero CVSSs | Vuln file with CVSS = 0.0 on all rows | AP-K12-003 does NOT fire |
| No assets | Parser returns empty list | Scan completes with 0 assets |
| Concurrent uploads | 5 simultaneous uploads | All complete, no race condition, no tenant data mixing |

**The critical rule:** Chaos scenarios must not corrupt the district's legitimate data. The permanent attack paths must still fire in the same week's legitimate upload even after a chaos scenario runs. If chaos corrupts the real data, it is a product bug.

---

## Part VII — The 13-Week Journey

### Week 0 — First Run (Setup Day)

**What happens:**

```bash
# Scene 1: Configure the environment
cd ai_tenant
cp .env.example .env
# Fill in: COGNITO_USER_POOL_ID, COGNITO_CLIENT_ID,
#          PROVISION_SECRET, IT_ADMIN_PASSWORD

# Scene 2: Create the district in PathDefend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python setup/seed_tenant.py
```

The `seed_tenant.py` script creates two Cognito users (`jsmith@lusd.local` owner, `msantos@lusd.local` viewer), calls `POST /api/v1/auth/provision` to create the tenant record in RDS, and creates the `TenantMember` rows. This is the only time this runs. Ever.

```bash
# Scene 3: Verify the district is alive
python -m src.runner status
```

Expected:
```
Lakewood Unified — AI Tenant Status
Sim date:           2026-07-07
Servers:            6
Windows endpoints:  580
Active vulns:       6
Staff users:        426
Consecutive passes: 0
Last result:        never run
```

```bash
# Scene 4: First weekly cycle
python -m src.runner weekly
```

This is the moment of truth. Five CSV files are generated. Five uploads to PathDefend. Neo4j is seeded with the attack graph. The Cypher traversal finds the 4 attack paths. The auditor validates them. If it all works: consecutive passes = 1.

---

### Weeks 1–4 — Phase 1: The Core Loop

**What the district looks like:**
5 tools uploading. 580 staff laptops. 6 servers. The 4 attack paths. Organic daily evolution in between.

**What happens each week:**
1. **Daily (Mon–Sun):** DailyEngine runs. A few devices enrolled or retired. Maybe a new CVE discovered. Maybe one patched. A user onboarded. State saved. Changelog written.
2. **Monday 9:00am:** IT Admin agent generates 5 CSV exports from current state and uploads them.
3. **Monday 10:30am:** Auditor validates all 4 attack paths present. PASS or FAIL.

**The rhythm of the CSV files (what changes week to week):**

- *Defender export:* Device count drifts ±5 devices (organic churn). Risk scores shift slightly for endpoints with newly discovered/patched CVEs. The SIS server always shows `PublicIP=203.0.113.10`.
- *Tenable export:* Active vulns come and go. But CVE-2023-46604 on `sis-server` is always row 1. CVE-2023-23397 on the 15 staff laptops is always present.
- *AD computers export:* Servers never change. Endpoint count drifts ±5. Domain Controller hostnames always present.
- *AD users export:* Staff count drifts ±3. `svc.backup` with `Domain Admins` always present. `vendor.ps` always present.
- *Meraki export:* Traffic volume varies. But 5 hardcoded rows of student VLAN → DC01 port 445 `allow` are always there.

**Phase 1 exit criteria:**
- 4 consecutive passing weeks
- All 4 K-12 attack paths detected every week
- No P0 failures (backend crash, auth failure, scans stuck)
- IT Admin and Auditor running without manual intervention

→ **Unlock: Begin Phase 2 code**

---

### Weeks 5–12 — Phase 2: Full Tool Coverage

**What the district looks like:**
19 tools uploading. 2,485 total devices across all categories. All device types in the attack graph. Chromebooks, Macs, IoT, cloud infrastructure.

**What's new:**

*Intune joins Defender:* Staff laptops now appear in two tools. Intune adds compliance status — non-compliant laptops get higher criticality nodes in the graph. The auditor checks that device counts are consistent between Defender and Intune (same laptops, different attributes).

*Jamf brings the Macs and iPads:* 120 staff Macs added to the graph. 240 student iPads. Unmanaged devices (Jamf `Managed = false`) are flagged as High criticality.

*Chrome Management shows the Chromebooks:* 1,400 student Chromebooks now have individual asset nodes. This enriches AP-K12-004 — not just "connections from student VLAN" but "specific Chromebook device X is the source."

*PANW IoT finds the cameras:* 85 IoT devices — cameras, HVAC controllers, printers — now in the graph. IoT-VLAN devices with no software patching process. New lateral movement surface.

*Defender Alerts and Sentinel:* The district now generates weekly alert telemetry. 3–8 low/medium Defender alerts per week (normal noise). The auditor validates that alerts are linked to the correct device assets.

*Azure AD and Google Workspace:* Cloud identity telemetry. Staff M365 logins. Student Google logins. Login events create identity → device connections in the graph.

*FortiGate adds perimeter visibility:* Internet-boundary traffic now visible. Inbound connections to the SIS server's public IP appear as network edges.

*Windows Event Log:* DC logon events (EventId 4624/4648) create explicit Kerberos and NTLM edges between endpoints and domain controllers. AP-K12-001 now has direct evidence, not just inferred graph topology.

**New agents in Phase 2:**

The CTO agent activates for its first monthly review. Dr. Santos logs in, reads the dashboard, and the system validates that the viewer role experience is clean, plain-English, and loads within 3 seconds.

The New Employee agent runs bi-weekly. A new IT staff member is invited, registers, and is validated end-to-end.

**Phase 2 exit criteria:**
- 8 consecutive passing weeks
- All 19 tools parsed correctly every week
- CTO agent completes monthly review without errors
- New Employee agent completes onboarding flow without errors

→ **Unlock: Begin Phase 3 code**

---

### Weeks 9–21 — Phase 3: Chaos and Adversarial Testing

**What the district looks like:**
All 19 tools. All 6 agents. Plus an attacker and a chaos agent injecting problems randomly.

**The attacker starts running:**

Once a month, the attacker scenario fires. The IT Admin does not know when. The district's data changes subtly — a new CVE, a newly exposed server, a vendor account with unexpected privilege escalation. PathDefend must detect the change. The auditor validates the response.

The 5 attacker scenarios rotate:
1. **New CVSS 10.0 CVE** on a previously-clean server
2. **File server accidentally exposed** to the internet
3. **Vendor account escalated** to Domain Admin
4. **Sentinel lateral movement alert** injected
5. **Student LDAP traffic** to Domain Controller

Each scenario is a real thing that happens in K-12 districts. PathDefend detecting it in the same week is the product working correctly.

**The chaos agent also runs:**

Twice a month, unpredictably. Malformed CSVs. Empty files. Wrong parser slugs. All 10 scenarios fire at random over Phase 3. The test is not whether PathDefend handles these inputs perfectly — it's whether it handles them without crashing, without corrupting legitimate data, and without producing silent wrong results.

**Phase 3 exit criteria:**
- 13 consecutive passing weeks (90 days)
- Every chaos scenario handled without silent failure
- Every attacker scenario detected in the same week it fires
- Zero P0/P1/P2 failures in the last 13 weeks

→ **The gate opens. First paying customer can be onboarded.**

---

### After Week 21 — Phase 4: Multi-District Scale

**Three districts, three profiles:**

| District | Profile | Purpose |
|----------|---------|---------|
| **Lakewood Unified** (existing) | Mid-size, Windows-heavy, all 4 paths | Core validation — unchanged |
| **Riverside Elementary** | Small, Chromebook-only, no on-prem servers | Edge case: AP-K12-001 and AP-K12-004 should NOT fire (no Windows endpoints, no servers to pivot to) |
| **Metro City USD** | Large (50K students), full tool stack, multi-campus | Scale: 50K-device exports, concurrent uploads, performance |

Riverside is the most important edge case. It is a district where the dangerous paths should NOT fire. The auditor for Riverside validates negative scenarios — if AP-K12-001 fires with no Windows endpoints, the inference logic has a false positive bug.

Metro City tests whether PathDefend can handle enterprise-scale data without timeouts, memory issues, or Neo4j query degradation.

---

## Part VIII — The Milestone Counter

```
consecutive_passes.json tracks the only number that matters.

Week 0  → First run  → consecutive = 1
Week 4  → Phase 1 ✓ → consecutive = 4  → Start Phase 2 code
Week 8  → Phase 2 ✓ → consecutive = 8  → Start Phase 3 code
Week 13 → Phase 3 ✓ → consecutive = 13 → FIRST PAYING CUSTOMER

Any single FAIL at any point → consecutive = 0 → restart the clock.
```

This is not a metric to optimize. It is a binary gate. 13 unbroken weeks means the product has operated correctly through every weekly cycle, every daily state mutation, every organic evolution, every edge case — without a single miss. That is the bar. A school district trusting you with their students' FERPA data deserves that bar.

---

## Part IX — File Structure and Operational Reference

### Repository Structure

```
ai_tenant/
│
├── playbook.md               ← this document
├── README.md                 ← setup guide + operational reference
├── CLAUDE.md                 ← engineer/agent coding reference
├── requirements.txt
├── .env.example
│
├── src/
│   ├── config.py             ← all constants, paths, network zones
│   ├── runner.py             ← CLI entry point + APScheduler
│   │
│   ├── client/
│   │   └── pathdefend_client.py   ← Cognito auth + all API calls
│   │
│   ├── generators/
│   │   ├── base_generator.py      ← seeded RNG, IP/MAC/hostname helpers
│   │   ├── district_state.py      ← DistrictState model, load/save
│   │   ├── weekly_generator.py    ← produces ScanSpec list per week
│   │   └── parsers/
│   │       ├── defender_generator.py   ← Phase 1
│   │       ├── tenable_generator.py    ← Phase 1
│   │       ├── ad_generator.py         ← Phase 1
│   │       ├── meraki_generator.py     ← Phase 1
│   │       ├── intune_generator.py     ← Phase 2
│   │       ├── jamf_generator.py       ← Phase 2
│   │       ├── chrome_generator.py     ← Phase 2
│   │       ├── panw_iot_generator.py   ← Phase 2
│   │       ├── aws_hub_generator.py    ← Phase 2
│   │       ├── defender_vuln_generator.py  ← Phase 2
│   │       ├── defender_alerts_generator.py  ← Phase 2
│   │       ├── sentinel_generator.py   ← Phase 2
│   │       ├── azure_ad_generator.py   ← Phase 2
│   │       ├── google_workspace_generator.py  ← Phase 2
│   │       ├── win_events_generator.py ← Phase 2
│   │       ├── fortigate_generator.py  ← Phase 2
│   │       ├── vpc_flow_generator.py   ← Phase 2
│   │       └── defender_network_generator.py  ← Phase 2
│   │
│   ├── state_engine/
│   │   └── daily_engine.py        ← organic daily events, changelog writer
│   │
│   └── agents/
│       ├── it_admin.py             ← Phase 1
│       ├── auditor.py              ← Phase 1
│       ├── cto.py                  ← Phase 2
│       ├── new_employee.py         ← Phase 2
│       ├── attacker.py             ← Phase 3
│       └── chaos.py                ← Phase 3
│
├── setup/
│   └── seed_tenant.py        ← one-time Cognito + tenant creation
│
├── district_state/
│   ├── current.json          ← living district state (auto-generated)
│   └── changelog/
│       └── YYYY-MM-DD.jsonl  ← immutable daily event log
│
└── logs/
    ├── consecutive_passes.json  ← the only number that matters
    ├── upload_log.jsonl         ← per-week upload results
    ├── audit_log.jsonl          ← per-week audit results
    ├── weekly/                  ← per-agent weekly logs (Phase 2+)
    ├── monthly/                 ← CTO monthly review logs (Phase 2+)
    └── events/                  ← attacker + chaos event logs (Phase 3+)
```

### CLI Reference

```bash
# Show current district status
python -m src.runner status

# Run a full weekly cycle (upload + audit)
python -m src.runner weekly

# Advance district state one day
python -m src.runner daily

# Advance to a specific date
python -m src.runner daily --sim-date 2026-09-01

# Simulate N days (weekly upload every 7th day automatically)
python -m src.runner advance 90

# Production mode: schedule daily + weekly automatically
python -m src.runner --schedule
```

### Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `AI_TENANT_COGNITO_USER_POOL_ID` | Yes | `us-west-2_l5TUKDy6P` |
| `AI_TENANT_COGNITO_CLIENT_ID` | Yes | `6i8586pad0o5p8f6vkdrt18m0j` |
| `AI_TENANT_IT_ADMIN_PASSWORD` | Yes | Password for `jsmith@lusd.local` |
| `AI_TENANT_PROVISION_SECRET` | Yes (setup only) | From SSM `/pathdefend/provision-secret` |
| `AI_TENANT_BACKEND_URL` | No | Default: `https://api.pathdefend.com` |
| `AI_TENANT_UPLOAD_TIMEOUT` | No | Default: `120` seconds |

---

## Part X — Current Status and Next Steps

### Phase Status

| Phase | Description | Status |
|-------|-------------|--------|
| Phase 0 — Planning | All 10 planning docs | ✅ Complete |
| Phase 1 — Core loop code | All files written | ✅ Written, never run |
| Phase 1 — First run | `seed_tenant.py` + first weekly cycle | ⬜ Not started |
| Phase 1 — 4 consecutive passes | Gate to Phase 2 | ⬜ Not started |
| Phase 2 — 14 additional generators | 14 generator files to write | ⬜ Not started |
| Phase 2 — CTO + New Employee agents | 2 agent files to write | ⬜ Not started |
| Phase 2 — 8 consecutive passes | Gate to Phase 3 | ⬜ Not started |
| Phase 3 — Attacker + Chaos agents | 2 agent files to write | ⬜ Not started |
| Phase 3 — 13 consecutive passes | Gate to first customer | ⬜ Not started |

### Consecutive Pass Counter

```json
{
  "consecutive": 0,
  "last_result": "never run",
  "last_updated": null
}
```

### The Immediate Next Action

```bash
cd /Users/owner/Claude/AWS-apps/pathdefend/ai_tenant
cp .env.example .env
# Fill in the 4 required values
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python setup/seed_tenant.py
python -m src.runner weekly
```

If that first `weekly` run returns PASS, the clock starts. Every Monday after that, it must pass again.

---

*This is not a test environment. It is not a staging environment. It is a real tenant — same Cognito, same API, same Neo4j, same attack path logic — running 24/7, watching for bugs before customers find them.*
