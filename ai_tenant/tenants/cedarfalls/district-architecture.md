# Cedar Falls Unified School District — District Architecture

**Tenant slug:** `cedarfalls`
**Simulation start date:** 2025-08-01 (first day of school year setup week)
**Location:** Cedar Falls, Iowa
**District enrollment:** 4,000 students, 380 staff
**IT team:** 2 people (IT Director + 1 technician)
**Security maturity:** Mid — tools are in place, but patching is delayed 2–3 weeks and IT bandwidth is limited

---

## Overview

Cedar Falls USD is a typical mid-size Midwest school district with 7 physical locations. They adopted Microsoft 365 for staff 3 years ago and moved student devices to Chromebooks 2 years ago. They have a real Active Directory on-premise, a PowerSchool SIS server, and a Cisco Meraki network spanning all 7 buildings. Microsoft Sentinel was added last year after a neighboring district got hit with ransomware.

Their security posture is reactive, not proactive. Patch Tuesday happens, but it takes 2–3 weeks for patches to roll out across all staff laptops. Servers get patched monthly during a maintenance window. The SIS server runs a legacy version of PowerSchool and the IT Director has been meaning to upgrade it "next quarter" for 18 months. With 2 IT staff supporting 7 buildings, security is always second to keeping things running.

---

## Schools & Facilities

| Site | Type | Grades | Students | Staff | Location |
|------|------|--------|----------|-------|----------|
| Cedar Falls High School | High School | 9–12 | 1,200 | 95 | 1801 Overman Ave |
| Cedar Falls Middle School | Middle School | 6–8 | 800 | 65 | 1235 W 1st St |
| Peet Junior High | Junior High | 7–8 | 620 | 55 | 1304 W 8th St |
| Hansen Elementary | Elementary | K–5 | 480 | 42 | 614 Clay St |
| Lincoln Elementary | Elementary | K–5 | 460 | 40 | 615 Lincoln Ave |
| Orchard Hill Elementary | Elementary | K–5 | 440 | 38 | 1002 Orchard Dr |
| District Office & Tech Center | Admin | — | — | 45 (admin, IT, finance, HR) |
| **Total** | | | **4,000** | **380** | |

**Key facts:**
- Servers live in the District Office tech closet — all 8 are at one location
- Each school building has its own Meraki network closet
- IT Director is at District Office; technician travels between buildings daily
- High school and middle school are the highest-risk buildings (older devices, more complex needs)

---

## 1. Inventory

### 1.1 Servers (8 total — all at District Office, permanent)

All servers are physically located in the District Office server room. They are permanent fixtures — never decommissioned during the simulation.

| Hostname | Role | OS | IP | Location | Notes |
|----------|----|----|----|----------|-------|
| `dc01.cedarfalls.k12.ia.us` | Primary Domain Controller (AD DS, DNS) | Windows Server 2019 | 10.1.1.10 | District Office | Never patched outside maintenance window |
| `dc02.cedarfalls.k12.ia.us` | Secondary Domain Controller | Windows Server 2019 | 10.1.1.11 | District Office | Replica of dc01 |
| `sis01.cedarfalls.k12.ia.us` | PowerSchool SIS | Windows Server 2016 | 10.1.1.20 | District Office | Internet-facing port 443. Legacy OS. All student FERPA data. |
| `fs01.cedarfalls.k12.ia.us` | File Server (staff shared drives) | Windows Server 2019 | 10.1.1.30 | District Office | SMB shares mapped to all 380 staff |
| `mail01.cedarfalls.k12.ia.us` | Exchange Online hybrid relay | Windows Server 2019 | 10.1.1.40 | District Office | On-prem connector to M365 Exchange Online |
| `backup01.cedarfalls.k12.ia.us` | Backup server (Veeam) | Windows Server 2022 | 10.1.1.50 | District Office | Backs up all 8 servers nightly. Not internet-facing. |
| `print01.cedarfalls.k12.ia.us` | Print server | Windows Server 2016 | 10.1.1.60 | District Office | Manages printers across all 7 buildings. Print Spooler — historically vulnerable. |
| `app01.cedarfalls.k12.ia.us` | Internal web apps (HR portal, IT ticketing) | Windows Server 2019 | 10.1.1.70 | District Office | Internal-only, no internet exposure |

**Permanent invariants:**
- All 8 servers present in every daily scan, no exceptions
- `sis01` always has CVE-2023-46604 (Apache ActiveMQ, CVSS 9.8) — never patched
- `CF-STAFF-042` always has CVE-2023-23397 (Outlook NTLM relay, CVSS 9.8) — never patched
- `print01` always has CVE-2021-1675 (PrintNightmare, CVSS 8.8) — never patched

### 1.2 Staff Windows Endpoints (320 total at simulation start)

Staff endpoints are distributed across all 7 sites. Each staff member has one assigned Windows laptop managed by Intune and Defender for Endpoint.

| Site | Staff Count | Device Range | Notes |
|------|-------------|-------------|-------|
| Cedar Falls High School | 95 | CF-STAFF-001 – CF-STAFF-095 | Teachers + admin |
| Cedar Falls Middle School | 65 | CF-STAFF-096 – CF-STAFF-160 | Teachers + admin |
| Peet Junior High | 55 | CF-STAFF-161 – CF-STAFF-215 | Teachers + admin |
| Hansen Elementary | 42 | CF-STAFF-216 – CF-STAFF-257 | Teachers + admin |
| Lincoln Elementary | 40 | CF-STAFF-258 – CF-STAFF-297 | Teachers + admin |
| Orchard Hill Elementary | 38 | CF-STAFF-298 – CF-STAFF-335 | Teachers + admin |
| District Office | 45 | CF-STAFF-336 – CF-STAFF-380 | Admin, IT, finance, HR |
| **Total** | **380** | **CF-STAFF-001 – CF-STAFF-380** | 320 enrolled at sim start; 60 added over year |

**Note:** 320 devices enrolled on 2025-08-01 (first day of year setup). Remaining 60 roll in during the year as devices are replaced or new staff hired. Growth rate: +5 per month.

- **OS:** Windows 11 22H2 (majority), Windows 10 21H2 (older devices, ~40 remaining — mostly elementary schools)
- **Managed by:** Microsoft Intune + Defender for Endpoint
- **Naming convention:** `CF-STAFF-{NNN}` — three-digit, zero-padded

**Permanent device fixtures:**
- `CF-STAFF-042` (Hansen Elementary teacher) — always has CVE-2023-23397, never patched
- `CF-STAFF-107` (Cedar Falls High School teacher) — always appears in Sentinel alerts as phishing target

### 1.3 Student Chromebooks (1,800 total — locked, no growth)

Chromebooks are distributed across schools for student use. They are shared devices (not individually assigned). ChromeOS auto-updates — no CVEs ever.

| Site | Chromebook Count | Device Range | Notes |
|------|-----------------|-------------|-------|
| Cedar Falls High School | 600 | CF-CB-0001 – CF-CB-0600 | 1:1 program (1 per student) |
| Cedar Falls Middle School | 400 | CF-CB-0601 – CF-CB-1000 | 1:1 program |
| Peet Junior High | 310 | CF-CB-1001 – CF-CB-1310 | 1:1 program |
| Hansen Elementary | 160 | CF-CB-1311 – CF-CB-1470 | Shared carts (1:3 ratio) |
| Lincoln Elementary | 160 | CF-CB-1471 – CF-CB-1630 | Shared carts |
| Orchard Hill Elementary | 170 | CF-CB-1631 – CF-CB-1800 | Shared carts |
| **Total** | **1,800** | **CF-CB-0001 – CF-CB-1800** | Locked — never changes |

### 1.4 Network Devices (49 Meraki devices — stable)

Each building has its own network closet with Meraki switches and APs. The District Office also houses the primary and secondary MX firewalls.

| Site | MX (Firewall) | MS (Switches) | MR (APs) | Total |
|------|--------------|--------------|---------|-------|
| District Office | 2 (primary + failover) | 3 | 4 | 9 |
| Cedar Falls High School | — | 4 | 8 | 12 |
| Cedar Falls Middle School | — | 3 | 6 | 9 |
| Peet Junior High | — | 2 | 5 | 7 |
| Hansen Elementary | — | 1 | 3 | 4 |
| Lincoln Elementary | — | 1 | 3 | 4 |
| Orchard Hill Elementary | — | 1 | 3 | 4 |
| **Total** | **2** | **15** | **32** | **49** |

- All 49 devices stable — no additions or removals during simulation
- Each building connects back to District Office via a dedicated WAN link (Meraki SD-WAN)
- **Critical misconfiguration (permanent):** Student VLAN has port 445 (SMB) open to Server VLAN — drives AP-K12-008

---

## 2. Network

### 2.1 VLANs

| VLAN | Subnet | Purpose | Who's on it |
|------|--------|---------|-------------|
| Server VLAN | 10.1.1.0/24 | District Office servers | All 8 servers |
| Staff VLAN | 10.1.0.0/16 | Staff Windows laptops | CF-STAFF-001 to CF-STAFF-380+ |
| Student VLAN | 10.2.0.0/16 | Student Chromebooks | CF-CB-0001 to CF-CB-1800 |
| Guest VLAN | 10.3.0.0/16 | Visitor WiFi | Isolated, no internal access |
| Management VLAN | 10.4.0.0/24 | Meraki management | Network devices only |

### 2.2 Topology

```
Internet
    │
    ├── Meraki MX Primary (District Office, 203.0.113.50)
    │   Meraki MX Failover (District Office, 203.0.113.51)
    │       │
    │       ├── Server VLAN (10.1.1.0/24) — District Office
    │       │       ├── dc01  10.1.1.10
    │       │       ├── dc02  10.1.1.11
    │       │       ├── sis01 10.1.1.20  ← internet-facing port 443
    │       │       ├── fs01  10.1.1.30
    │       │       ├── mail01 10.1.1.40
    │       │       ├── backup01 10.1.1.50
    │       │       ├── print01  10.1.1.60
    │       │       └── app01    10.1.1.70
    │       │
    │       ├── Staff VLAN (10.1.0.0/16) — all 7 buildings
    │       │       └── CF-STAFF-001 … CF-STAFF-380+
    │       │
    │       ├── Student VLAN (10.2.0.0/16) — all 7 buildings
    │       │       ← port 445 to Server VLAN OPEN (permanent misconfiguration)
    │       │       └── CF-CB-0001 … CF-CB-1800
    │       │
    │       └── Guest VLAN (10.3.0.0/16) — all 7 buildings
    │               └── Isolated, internet-only
    │
    ├── WAN link → Cedar Falls High School (Meraki SD-WAN)
    ├── WAN link → Cedar Falls Middle School
    ├── WAN link → Peet Junior High
    ├── WAN link → Hansen Elementary
    ├── WAN link → Lincoln Elementary
    └── WAN link → Orchard Hill Elementary
```

### 2.3 Daily Network Traffic (Meraki logs)

The following flows appear in Meraki traffic logs every day:

| Source | Destination | Port | Protocol | Volume | Purpose |
|--------|-------------|------|----------|--------|---------|
| Staff VLAN | dc01 / dc02 | 88, 389 | Kerberos, LDAP | High | Domain authentication |
| Staff VLAN | fs01 | 445 | SMB | High | Shared drive access |
| Staff VLAN | sis01 | 443 | HTTPS | Medium | Staff SIS access |
| Staff VLAN | mail01 | 25, 587 | SMTP | Medium | Email relay |
| Staff VLAN | print01 | 445 | SMB | Medium | Print jobs from all buildings |
| Student VLAN | sis01 | 443 | HTTPS | Medium | Student portal |
| **Student VLAN** | **Server VLAN** | **445** | **SMB** | **Low** | **Misconfiguration — flat network (permanent)** |
| Internet | sis01 | 443 | HTTPS | Medium | Parent/vendor PowerSchool access |
| backup01 | All servers | 445 | SMB | High | Nightly backup (11pm–3am) |

### 2.4 Network Change Cadence

- No topology changes during simulation — same VLANs, same buildings, same flows every day
- The Student→Server VLAN port 445 misconfiguration is never fixed — permanent finding
- Meraki daily logs show natural ±5% variance in connection counts (more traffic Mon–Fri, near-zero on weekends)
- High school generates 3× the traffic of an elementary school — reflected in connection counts

---

## 3. Vulnerabilities

### 3.1 Permanent CVEs (never patched — guaranteed every day)

| CVE | CVSS | Asset | Description | Attack Path |
|-----|------|-------|-------------|-------------|
| CVE-2023-46604 | 9.8 | `sis01.cedarfalls.k12.ia.us` | Apache ActiveMQ RCE — legacy SIS dependency | AP-K12-002, AP-K12-003 |
| CVE-2023-23397 | 9.8 | `CF-STAFF-042` | Outlook NTLM credential relay | AP-K12-001 |
| CVE-2021-1675 | 8.8 | `print01.cedarfalls.k12.ia.us` | PrintNightmare — Print Spooler RCE | AP-K12-005 |

These three CVEs appear in every Tenable scan for the entire simulation. The IT Director has deferred patching `sis01` because it requires a PowerSchool upgrade that was scheduled for "next quarter" 18 months ago. `CF-STAFF-042` belongs to a Hansen Elementary teacher who rarely connects to the network and has been missed by the Intune patch rollout. `print01` is a Windows Server 2016 box that predates the current IT Director and nobody wants to touch it.

### 3.2 Organic CVE Pool

Beyond permanent CVEs, the district has a slowly evolving vulnerability landscape:

**Change cadence — weekly, not daily:**
- New CVE discovered: **every Tuesday** (Patch Tuesday cadence) — 1 new CVE per week
- CVE patched: **every Friday** — 1 CVE remediated per week (IT processes tickets from the week)
- Minimum patch lag: **14 days** — no CVE is patched within 2 weeks of discovery
- Permanent CVEs: exempt from patching

**Organic CVE distribution at any time:**
- Servers (dc01, dc02, fs01, mail01, app01): ~5–6 active CVEs — medium/high severity, patched monthly
- Staff endpoints (scattered across buildings): ~7–8 active CVEs — mostly medium, spread across ~8 devices
- Chromebooks: **zero** — ChromeOS auto-updates, no CVEs ever

**Target band:** 12–18 total active CVEs at all times (3 permanent + 9–15 organic)

### 3.3 CVSS Distribution

| Severity | Count | Typical Assets |
|----------|-------|---------------|
| Critical (9.0–10.0) | 2–3 | sis01, CF-STAFF-042 (permanent) + occasional server |
| High (7.0–8.9) | 5–7 | Servers (dc01, fs01, mail01) + some endpoints |
| Medium (4.0–6.9) | 4–6 | Mixed — lower priority, longer patch lag |
| Low (0.1–3.9) | 1–2 | Informational, rarely patched |

### 3.4 Patch Cadence

| Asset Type | Patch Schedule | Lag |
|-----------|---------------|-----|
| Servers | First Saturday of month, midnight maintenance window | Monthly |
| Staff endpoints | Pushed via Intune after Patch Tuesday | 2–3 weeks |
| Permanent CVEs | Never | N/A |

---

## 4. Alerts

### 4.1 Microsoft Sentinel — Daily Alert Profile

Sentinel ingests logs from: Defender for Endpoint, Azure AD sign-in logs, mail01 SMTP logs. It generates a quiet, realistic alert stream — not a noisy SOC environment.

**Daily alert volume:**
- Monday–Friday (school days): 3–6 alerts
- Saturday–Sunday: 0–2 alerts (backup jobs, automated scans)
- Maximum any single day: 8 alerts

### 4.2 Permanent Daily Alert (always fires on school days)

| Alert | Source | MITRE | Severity | Drives |
|-------|--------|-------|----------|--------|
| Suspicious outbound C2 connection | `CF-STAFF-107` (CFHS teacher) | T1071 | Medium | AP-K12-001 |

`CF-STAFF-107` is a Cedar Falls High School teacher whose laptop was compromised via a phishing email in May 2025. The C2 beacon is low and slow — it doesn't trigger automated blocking. It fires every school day, ignored because Sentinel generates false positives and the IT team doesn't have time to investigate every medium-severity alert.

### 4.3 Organic Alert Pool (weekly patterns, not random daily noise)

| Alert Type | Frequency | MITRE | Severity | Typical Source |
|------------|-----------|-------|----------|---------------|
| Failed login spike | 2–3x per week | T1110 | Low | Staff VPN, Azure AD |
| Lateral SMB movement | 1–2x per week | T1021.002 | Medium | Staff VLAN → Server VLAN |
| Suspicious PowerShell | 1x per week | T1059.001 | Medium | Random staff endpoint |
| New privileged account | 1x per month | T1136 | High | DC01 |
| Credential dump attempt | 1x per month | T1003 | High | dc01 or fs01 |
| Ransomware behavior | 1–2x per quarter | T1486 | Critical | Random endpoint |

**Alert rules:**
- Alerts follow weekly calendar patterns — not random per-day coin flips
- Same alert type does not fire two days in a row (realistic deduplication)
- No alert storms — the district is quiet, not a high-activity threat environment
- Weekend alerts: only automated (backup job anomalies, Azure AD service account logins)

### 4.4 Alert-to-Attack-Path Mapping

| Alert | Attack Path |
|-------|------------|
| T1071 C2 on CF-STAFF-107 | AP-K12-001 (phishing → AD → FERPA breach) |
| T1021.002 SMB lateral movement | AP-K12-008 (flat network lateral movement to SIS) |
| T1003 Credential dump | AP-K12-005 (Kerberoasting → domain admin) |
| T1486 Ransomware behavior | AP-K12-002 (vendor VPN → ransomware / PowerSchool) |

---

## 5. Daily Scan Schedule

**Every day, all 8 scan types are generated and uploaded — no exceptions.**
Each file is a complete snapshot of that tool on that day, not a delta.

| # | Tool | Parser Slug | Format | What It Captures | Expected Records |
|---|------|-------------|--------|-----------------|-----------------|
| 1 | Microsoft Defender for Endpoint | `defender_endpoint` | CSV | All enrolled staff laptops + 8 servers | 320–380 endpoints + 8 servers |
| 2 | Tenable Nessus | `tenable` | CSV | All CVEs across all servers + enrolled endpoints | 12–18 CVE rows |
| 3 | Active Directory (computers) | `active_directory` | CSV | All domain-joined computers | 328–390 computers |
| 4 | Active Directory (users) | `active_directory` | CSV | All AD users | 385–395 users |
| 5 | Cisco Meraki | `cisco_meraki` | JSON | Network traffic flows for the day | 80–120 flow records |
| 6 | Microsoft Intune | `intune` | CSV | MDM enrollment + compliance state | 320–380 devices |
| 7 | Google Chrome Management | `chrome_management` | CSV | All Chromebooks | Exactly 1,800 |
| 8 | Microsoft Sentinel | `sentinel` | JSON | Security alerts for the day | 0–8 alerts |
| 9 | Azure AD | `azure_ad` | CSV | Sign-in logs | 50–200 sign-in events |

**Active Directory uploads as two files** (computers CSV + users CSV) — both use the `active_directory` parser slug. Total uploads per day: **9 files**.

---

## 6. Attack Paths (Guaranteed Every Day)

| Path ID | Name | Guaranteed By |
|---------|------|--------------|
| AP-K12-001 | Staff Phishing → AD → FERPA Breach | CVE-2023-23397 on CF-STAFF-042 + T1071 alert on CF-STAFF-107 |
| AP-K12-002 | Vendor VPN → Ransomware / PowerSchool | CVE-2023-46604 on sis01 (internet-facing, CVSS 9.8) |
| AP-K12-003 | Unpatched SIS → Direct Database Compromise | CVE-2023-46604 on sis01 (CVSS 9.8 ≥ threshold) |
| AP-K12-005 | Kerberoasting → Domain Admin → High-Value Server | CVE-2021-1675 on print01 + dc01 present in AD |
| AP-K12-008 | Flat Network → Lateral Movement to SIS | Student VLAN port 445 → Server VLAN (Meraki hardcoded flow) |

**5 attack paths present in every single daily snapshot.**

---

## 7. Risk Score

- **Baseline:** 9.4 / 10.0 (3 permanent CVEs, two at CVSS 9.8)
- **Floor:** Never drops below 8.5 (permanent CVEs always active)
- **Ceiling:** 10.0 if additional CVSS 9.8+ organic CVEs are active
- **Typical range:** 9.0–9.8, oscillating slowly as organic CVEs come and go

---

## 8. Simulation Invariants (Never Change)

1. All 8 servers always present in every scan
2. Exactly 1,800 Chromebooks in Chrome Management export every day
3. CVE-2023-46604 on `sis01` in every Tenable scan
4. CVE-2023-23397 on `CF-STAFF-042` in every Tenable scan
5. CVE-2021-1675 on `print01` in every Tenable scan
6. Student VLAN → Server VLAN port 445 always open in Meraki daily logs
7. Sentinel alert T1071 on `CF-STAFF-107` fires every school day (Mon–Fri)
8. `jdoe@cedarfalls.k12.ia.us` (IT Director) always in AD as Domain Admin
9. `svc.powerschool@cedarfalls.k12.ia.us` (service account) always in AD
10. 5 attack paths present in every snapshot

---

## 9. What Changes Day to Day

| Item | Change Cadence | Pattern |
|------|---------------|---------|
| Active CVE count | ±1 per week | 1 new CVE every Tuesday; 1 patched every Friday |
| Staff device count | +5 per month | New enrollments first week of each month |
| Staff user count | +1 per month | New hire onboarding via IT ticket |
| Alert count | 3–6 weekdays, 0–2 weekends | Weekly calendar-based pattern |
| Meraki connection counts | ±5% daily | Natural traffic variance — higher Mon–Fri, near-zero Sat–Sun |
| Tenable scan timestamp | Daily | Fresh scan timestamp per day, same findings |

---

## 10. Staff Directory (Key Accounts)

These accounts are permanent and always appear in the AD users export:

| SAM Account | Name | Role | Site | Notes |
|-------------|------|------|------|-------|
| `jdoe` | John Doe | IT Director | District Office | Domain Admin — primary admin account |
| `mwilson` | Mary Wilson | IT Technician | All sites | Domain Admin — secondary admin account |
| `svc.powerschool` | PowerSchool Service | Service Account | N/A | Runs SIS integration — high privilege |
| `svc.backup` | Veeam Backup Service | Service Account | N/A | Backup jobs — accesses all servers |
| `principal.cfhs` | David Kim | Principal | Cedar Falls High School | High-value target |
| `superintendent` | Susan Larsen | Superintendent | District Office | Highest-value target — FERPA authority |

---

## 11. Tenant Configuration

```json
{
  "tenant_slug": "cedarfalls",
  "tenant_name": "Cedar Falls Unified School District",
  "location": "Cedar Falls, Iowa",
  "sim_start_date": "2025-08-01",
  "schools": [
    { "name": "Cedar Falls High School", "type": "high_school", "students": 1200, "staff": 95 },
    { "name": "Cedar Falls Middle School", "type": "middle_school", "students": 800, "staff": 65 },
    { "name": "Peet Junior High", "type": "junior_high", "students": 620, "staff": 55 },
    { "name": "Hansen Elementary", "type": "elementary", "students": 480, "staff": 42 },
    { "name": "Lincoln Elementary", "type": "elementary", "students": 460, "staff": 40 },
    { "name": "Orchard Hill Elementary", "type": "elementary", "students": 440, "staff": 38 },
    { "name": "District Office", "type": "admin", "students": 0, "staff": 45 }
  ],
  "tool_stack": [
    "defender_endpoint",
    "tenable",
    "active_directory",
    "cisco_meraki",
    "intune",
    "chrome_management",
    "sentinel",
    "azure_ad"
  ],
  "inventory": {
    "servers": 8,
    "staff_endpoints_start": 320,
    "staff_endpoints_end_of_year": 380,
    "chromebooks": 1800,
    "network_devices": 49
  },
  "permanent_cves": [
    { "cve": "CVE-2023-46604", "cvss": 9.8, "asset": "sis01.cedarfalls.k12.ia.us" },
    { "cve": "CVE-2023-23397", "cvss": 9.8, "asset": "CF-STAFF-042" },
    { "cve": "CVE-2021-1675",  "cvss": 8.8, "asset": "print01.cedarfalls.k12.ia.us" }
  ],
  "guaranteed_attack_paths": [
    "AP-K12-001", "AP-K12-002", "AP-K12-003", "AP-K12-005", "AP-K12-008"
  ],
  "daily_uploads": 9,
  "all_scans_every_day": true
}
```

---

## 12. Crown Jewels

*What a school district must protect — and what attackers are actually after.*

These are the systems and data sets that Cedar Falls USD cannot afford to lose, expose, or have encrypted. Each one is described in terms a superintendent or board member understands, not just technical staff.

### 12.1 Student Information System — `sis01` (PowerSchool)

**What it holds:** FERPA-protected records for all 4,000 students. This includes legal names, addresses, dates of birth, emergency contacts, attendance history, grades, disciplinary records, IEP and 504 plans (disability documentation), free/reduced lunch eligibility (income data), and in some cases Social Security numbers collected during enrollment.

**Why attackers want it:** Student FERPA records sell for $300–$500 per record on dark web markets — significantly more than adult credit card records, because minors rarely check their credit and the fraud window is 10–18 years. The December 2024 PowerSchool breach exposed 62 million student records across North America. Cedar Falls runs a legacy version of PowerSchool.

**What a breach means:** Federal FERPA notification requirement, state Iowa AG notification, potential DOE enforcement, individual family notification letters, credit monitoring obligations for minors (expensive and legally complex), and severe reputational damage in the community.

**Current exposure:** `sis01` is internet-facing on port 443. Parents and vendors (PowerSchool support, third-party apps) connect directly. It runs Windows Server 2016 with a known Apache ActiveMQ RCE (CVE-2023-46604, CVSS 9.8) that has never been patched.

---

### 12.2 Active Directory — `dc01` / `dc02`

**What it holds:** The master authentication database for the entire district. Every staff account, service account, group membership, and computer trust relationship. Whoever controls Active Directory controls everything — all servers, all file shares, all email, all applications.

**Why attackers want it:** Ransomware operators target AD specifically. If they can add a new Domain Admin or extract the NTDS.dit hash database (via a technique called DCSync), they own the entire district in one step. The DomainAdmin account `jdoe` can log into every server in the district without any additional password.

**What a breach means:** Complete district-wide lockout, ransomware deployed to all 8 servers simultaneously, potential $500K–$2M ransom demand (average for K-12 districts in 2024), 2–4 weeks of operational disruption.

**Current exposure:** DC01 is reachable from the Staff VLAN (normal) and from the Student VLAN (misconfiguration). Staff laptops authenticated to AD include CFHS-LT-042, which has an active C2 beacon communicating outbound.

---

### 12.3 File Server — `fs01` (Staff Shared Drives)

**What it holds:** Every document staff have saved over years: IEP files, HR records (salary data, disciplinary actions, personal leave), grant applications, budget spreadsheets, curriculum materials, contracts, legal correspondence. Mapped to all 380 staff via `\\fs01\Staff\` and `\\fs01\Dept\`.

**Why attackers want it:** Primary ransomware encryption target. Encrypting `fs01` immediately halts all district operations — teachers cannot access lesson plans, HR cannot process payroll, admin cannot access contracts. It is also a goldmine for exfiltration-based extortion: "Pay us or we post your staff's salary data and student IEPs online."

**What a breach means:** Operational paralysis within hours. Recovery from Veeam backup takes 12–24 hours minimum; during that window the district may not be able to run payroll or open schools.

**Current exposure:** SMB port 445 accessible from all Staff VLAN subnets (normal). Also reachable from the Student VLAN via the flat network misconfiguration (AP-K12-008).

---

### 12.4 Microsoft 365 Tenant (Email + OneDrive + Teams)

**What it holds:** Staff email (including sensitive HR, legal, and financial communications), OneDrive cloud files, Teams chat history, SharePoint documents, and Azure AD identities that federate to on-premise AD.

**Why attackers want it:** Business Email Compromise (BEC) — attackers who compromise a superintendent's email account can wire-fraud the district by impersonating executives in financial transactions. In 2023–2024, K-12 BEC losses averaged $1.3M per incident. Email is also the primary phishing delivery channel for initial access.

**What a breach means:** Financial fraud, data exposure, reputational damage, and a foothold that can be used to re-enter the on-premise network via Azure AD token theft.

**Current exposure:** CFHS-LT-042 (Kevin Park) has an active C2 beacon. If the attacker pivots from that C2 to Outlook credential theft, they can harvest Kevin's M365 tokens without ever touching a server.

---

### 12.5 Backup Server — `backup01` (Veeam)

**What it holds:** Nightly backups of all 8 servers. This is the district's last line of defense against ransomware. If backups are intact, recovery is possible. If backups are encrypted or deleted, the district has no choice but to pay the ransom.

**Why attackers want it:** Professional ransomware groups always target backups first. The standard playbook is: (1) gain access, (2) identify and destroy or encrypt backups, (3) deploy ransomware to production servers, (4) demand payment. Destroying `backup01` removes the district's recovery option.

**What a breach means:** Without backups, the district faces a choice between paying millions in ransom or rebuilding all systems from scratch (months, not weeks).

**Current exposure:** `backup01` is on the Server VLAN alongside all production servers. A Domain Admin credential, once obtained, grants full access.

---

### 12.6 Summary — Crown Jewels Priority Matrix

| Asset | Data Sensitivity | Operational Impact if Lost | Breach Cost Estimate | Current Risk |
|-------|-----------------|---------------------------|----------------------|--------------|
| `sis01` — PowerSchool SIS | **Critical** (FERPA, 4,000 students) | High — SIS down = can't run school | $2M–$10M (notification + fines + legal) | **Critical** — internet-facing + unpatched CVE |
| `dc01/dc02` — Active Directory | **Critical** | **Catastrophic** — full district lockout | $500K–$2M (ransomware demand) | **High** — reachable from compromised endpoint |
| `fs01` — File Server | **High** (HR, IEP, legal docs) | **Catastrophic** — all operations halt | $200K–$1M (ransomware + recovery) | **High** — flat network exposure |
| Microsoft 365 tenant | **High** (email, Teams, OneDrive) | High — communication disruption | $500K–$1.5M (BEC fraud potential) | **High** — active C2 on staff device |
| `backup01` — Veeam | Low (copy of above) | **Catastrophic** — removes recovery option | Multiplies all above costs by 3–5× | **High** — same VLAN as production servers |
| `print01` — Print Server | Low | Low | $50K–$200K (remediation) | **High** — PrintNightmare unpatched |

---

## 13. Network Segmentation & Firewall Architecture

### 13.1 Current Segmentation State

Cedar Falls USD uses Cisco Meraki MX firewalls at the District Office as the district-wide perimeter. Each school building connects back to the District Office via a dedicated SD-WAN link. All inter-site traffic passes through the central MX pair.

**What IS segmented:**
- Internet ↔ Internal network (Meraki MX perimeter firewall — functions correctly)
- Guest WiFi (VLAN 50) is fully isolated — visitors get internet access only, no internal reach
- Management VLAN (VLAN 40) for Meraki devices is isolated from student and staff traffic
- Chromebook student traffic (VLAN 30) is in a separate VLAN from staff (VLAN 20) — *in theory*

**What is NOT segmented (critical gaps):**
- **Student VLAN → Server VLAN port 445 is OPEN** — a student Chromebook can reach `\\fs01` via SMB. This is the flat network misconfiguration. It exists because the Meraki ACL was never configured when VLANs were set up three years ago. The IT Director is aware but has not scheduled the change.
- **No east-west segmentation within the Server VLAN** — all 8 servers can reach each other freely. An attacker who compromises `sis01` (internet-facing) has an immediate path to `dc01`, `fs01`, and `backup01` with no firewall in between.
- **No network segmentation between buildings** — a compromised device at Hansen Elementary can attempt lateral movement to CFHS over the SD-WAN link. The Meraki SD-WAN treats all internal traffic as trusted once it's on a staff VLAN.

### 13.2 Segmentation Diagram

```
INTERNET
    │
    │ (public IP: 203.0.113.50/51)
    ▼
┌────────────────────────────────────────────────────────────────┐
│  Meraki MX68 — Primary + Failover (District Office)            │
│  Perimeter firewall — blocks inbound except:                   │
│    • port 443 inbound → sis01 (10.1.1.20)  ← INTERNET-FACING  │
│    • port 443 outbound → Microsoft 365, Meraki cloud           │
│    • SMTP outbound via mail01 (port 25/587)                    │
└────────────────────────────────────────────────────────────────┘
    │
    ├─── VLAN 10 — SERVER (10.1.1.0/24) ─────────────────────────
    │        dc01  10.1.1.10   ← no east-west firewall
    │        dc02  10.1.1.11   ← all servers can reach each other
    │        sis01 10.1.1.20   ← INTERNET-FACING
    │        fs01  10.1.1.30
    │        mail01 10.1.1.40
    │        backup01 10.1.1.50
    │        print01 10.1.1.60
    │        app01   10.1.1.70
    │
    ├─── VLAN 20 — STAFF (10.1.0.0/16) ──────────────────────────
    │        DO staff:   10.1.10.x
    │        CFHS staff: 10.1.20.x   ← CFHS-LT-042 (active C2!)
    │        CFMS staff: 10.1.30.x
    │        PJHS staff: 10.1.40.x
    │        HES staff:  10.1.50.x   ← HES-LT-042 (CVE-2023-23397)
    │        LES staff:  10.1.60.x
    │        OHES staff: 10.1.70.x
    │        │
    │        ▼ ACL ALLOWS: ports 88, 389, 445, 443, 25 → Server VLAN
    │        ▼ (normal — staff must reach DC, file server, SIS, email)
    │
    ├─── VLAN 30 — STUDENT (10.2.0.0/16) ────────────────────────
    │        CFHS CBs:  10.2.20.x–23.x
    │        CFMS CBs:  10.2.30.x–33.x
    │        PJHS CBs:  10.2.40.x–43.x
    │        HES CBs:   10.2.50.x
    │        LES CBs:   10.2.60.x
    │        OHES CBs:  10.2.70.x
    │        │
    │        ▼ SHOULD ONLY ALLOW: port 443 to internet (web browsing)
    │        ▼ ACTUAL: port 445 to Server VLAN OPEN ← ⚠ MISCONFIGURATION
    │        ▼         (Student Chromebook can reach \\fs01 via SMB)
    │
    ├─── VLAN 40 — MANAGEMENT (10.4.0.0/24) ─────────────────────
    │        All 49 Meraki devices — isolated, no endpoint access
    │
    └─── VLAN 50 — GUEST (10.3.0.0/16) ──────────────────────────
             Visitor WiFi — internet-only, isolated
             No access to any internal VLAN ← correctly configured
```

### 13.3 What Good Segmentation Would Look Like

The following changes would close the critical gaps (not yet implemented — future remediation):

| Change | Risk Eliminated | Complexity |
|--------|----------------|------------|
| Block Student VLAN → Server VLAN port 445 (Meraki ACL rule) | Eliminates AP-K12-008 flat network path | Low — 15-minute Meraki config change |
| Add Server VLAN micro-segmentation (sis01 isolated from dc01/fs01) | Eliminates east-west pivot from internet-facing server | Medium — requires planning maintenance window |
| Inter-building ACLs on SD-WAN (CFHS cannot reach HES) | Limits blast radius of building-level compromise | Medium — requires testing period |
| Separate backup network (backup01 on isolated VLAN) | Protects backups from ransomware lateral movement | Medium — requires cabling |

---

## 14. Internet Entry Points & Remote Access

Every path from the public internet into the Cedar Falls USD network. Each entry point is a potential attack surface.

### 14.1 Entry Point Inventory

| Entry Point | Protocol | Target | Who Uses It | Authentication | Notes |
|-------------|----------|--------|-------------|----------------|-------|
| PowerSchool portal | HTTPS (443) | `sis01` (10.1.1.20) | Parents, students, vendors, PowerSchool support | Username + password (PowerSchool local auth) | **Highest risk.** Internet-facing with CVE-2023-46604. No MFA. |
| Microsoft 365 / Outlook Web | HTTPS | Microsoft cloud (Azure) | All 380 staff — email from home | Azure AD username + password | MFA **not enforced** for most staff. Conditional Access policies minimal. |
| Azure AD (staff sign-in) | OAuth / SAML | Microsoft cloud → on-prem AD sync | Staff with M365 apps on personal devices | Password only for most accounts | Password spray target. Compromising this gives cloud + on-prem access. |
| Meraki Client VPN | IKEv2/IPSec | District network (all VLANs) | IT Director (John Doe), IT Technician (Mary Wilson) | Meraki cloud MFA + AD credentials | Only 2 users authorized. Correctly configured. |
| Meraki Dashboard | HTTPS | Meraki cloud (network config) | IT Director, IT Technician | Meraki account password + 2FA | Correctly secured with 2FA. |
| SMTP relay inbound | SMTP (25) | `mail01` (10.1.1.40) | External email senders (staff receive email) | SPF/DKIM/DMARC — partially configured | Phishing delivery vector. DMARC policy = `p=none` (monitoring only, not enforcing). |
| Third-party app integrations | HTTPS/API | `sis01` / M365 | Ed-tech vendors (Google Classroom sync, state reporting, assessment platforms) | API keys / OAuth tokens stored in PowerSchool | 14 active third-party integrations. Vendor security posture varies. |

### 14.2 Remote Work Access Pattern

Staff who work from home (common for district office and admin staff) use one of these paths:

```
Home computer / personal device
    │
    ├── Microsoft 365 apps (Outlook, Teams, OneDrive)
    │       → Azure AD sign-in (cloud only — no on-prem access)
    │       → No MFA enforced for most staff ← risk
    │
    ├── PowerSchool (for principals, counselors, admin)
    │       → Direct HTTPS to sis01 (internet-facing)
    │       → No MFA ← risk
    │
    └── IT staff only: Meraki Client VPN
            → Full tunnel to District Office network
            → Access to all 8 servers
            → MFA enforced via Meraki cloud
```

### 14.3 Third-Party Vendor Access

Fourteen third-party educational technology vendors have API access or direct integration with district systems. This is an understated risk — the PowerSchool breach in December 2024 was not a direct attack on districts; it was a breach of the PowerSchool SaaS environment that exposed data for tens of millions of students whose districts had API connections.

| Vendor Category | Examples | Integration Type | Data Accessed |
|-----------------|----------|-----------------|---------------|
| Assessment platforms | NWEA MAP, i-Ready | API → SIS | Student IDs, enrollment, grade levels |
| State reporting | Iowa state systems | Batch CSV export from SIS | All student demographics + program codes |
| Google Classroom sync | Google Workspace | API ↔ M365 | Rosters, staff/student accounts |
| Parent communication | ParentSquare, Remind | SIS webhook | Student enrollment, emergency contacts |
| Food service | Titan, MySchoolBucks | SIS API | Student names, free/reduced lunch status |
| Special education | Frontline (Eduphoria) | SIS sync | IEP records, disability classifications |

**Risk:** Any of these vendors being breached exposes Cedar Falls student data even without Cedar Falls itself being attacked. District has no technical controls over vendor security — only contractual DPA (Data Processing Agreement) language.

### 14.4 DNS and Public Presence

| Hostname | Public DNS | Points To | Purpose |
|----------|-----------|-----------|---------|
| `sis.cedarfalls.k12.ia.us` | A record | 203.0.113.20 (NAT → sis01 10.1.1.20) | PowerSchool parent/student portal |
| `mail.cedarfalls.k12.ia.us` | MX record | Microsoft 365 mail servers | Staff email (MX in M365 cloud) |
| `www.cedarfalls.k12.ia.us` | CNAME | Hosted externally (WordPress/hosted CMS) | District public website — not on district servers |

---

## 15. Security Tooling Summary

Current tools in place and what each covers. This section helps IT staff understand the detection gaps.

### 15.1 Tools Deployed

| Tool | Vendor | What It Covers | What It Misses |
|------|--------|---------------|----------------|
| Microsoft Defender for Endpoint | Microsoft | Malware detection, EDR on all 320–380 staff laptops + 8 servers | No coverage on Chromebooks. No network-layer visibility. |
| Microsoft Sentinel | Microsoft | SIEM — ingests Defender, Azure AD sign-in, mail01 SMTP logs | Alerts fire but are not investigated timely. 3–6 alerts/day often go unreviewed. |
| Microsoft Intune | Microsoft | MDM for staff Windows laptops — patch compliance, configuration policy | Cannot force-patch legacy devices. HES-LT-042 (Margaret Olson) regularly misses patch windows. |
| Cisco Meraki | Cisco | Network visibility — traffic flows, VLAN routing, SD-WAN, basic firewall | No deep packet inspection on MX68. No IDS/IPS subscription active. |
| Google Workspace Admin | Google | Chrome Management for all 1,800 Chromebooks — policy enforcement, OS updates | Chromebooks auto-update; no CVE exposure. Correctly managed. |
| Tenable Nessus | Tenable | Vulnerability scanning — servers + enrolled staff laptops | Scans run weekly (not real-time). Findings sit in queue 2–3 weeks before patching. |
| Azure AD (Microsoft Entra ID) | Microsoft | Cloud identity — federated with on-prem AD via AD Connect | No Conditional Access enforcement. No Identity Protection policies active. |

### 15.2 Coverage Gaps

| Gap | Risk | Remediation |
|-----|------|-------------|
| No MFA on PowerSchool (`sis01`) | Credential stuffing → FERPA breach | Enable PowerSchool SSO with Azure AD + MFA |
| No MFA on M365 for most staff | Account takeover → BEC fraud | Enforce Conditional Access MFA policy for all staff |
| No IDS/IPS on Meraki | Lateral movement undetected at network layer | Enable Meraki MX Advanced Security license (IDS/IPS) |
| DMARC policy = `p=none` | Phishing emails spoofing `@cedarfalls.k12.ia.us` delivered to staff | Change DMARC to `p=quarantine`, then `p=reject` |
| No east-west firewall on Server VLAN | Compromise of sis01 → immediate access to dc01/backup01 | Add Meraki or pfSense micro-segmentation for servers |
| Student VLAN → Server VLAN port 445 open | Student device → SMB pivot to file server (AP-K12-008) | Add Meraki ACL rule: deny VLAN 30 → VLAN 10 port 445 |
| Backup server on same VLAN as production | Ransomware encrypts backups and production simultaneously | Move backup01 to isolated VLAN with backup-only ACLs |

---

*Document maintained by: Cedar Falls USD IT Department / PathDefend simulation reference*
*Last updated: 2025-08-01 (simulation baseline)*
