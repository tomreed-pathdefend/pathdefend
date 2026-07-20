# Cedar Falls Unified School District — Complete Device Inventory

Authoritative device registry for the Cedar Falls USD simulation. Every hostname, IP, user assignment, and device role is fixed for the simulation baseline. Dynamic changes happen in `district_state/current.json` — this document is the static reference.

**Naming note:** Staff laptops use site-prefixed naming (`{SITE}-LT-{NNN}`) per `physical-layout.md`. This supersedes the legacy `CF-STAFF-NNN` scheme used in earlier docs. Permanent fixture cross-reference:
- Old `CF-STAFF-042` → **HES-LT-042** (Margaret Olson, CVE-2023-23397)
- Old `CF-STAFF-107` → **CFHS-LT-042** (Kevin Park, T1071 C2 alert)

---

## Section 1: Servers (8 devices)

All servers are in `DO-SERVER-ROOM`, 1800 Edgewood Dr. Permanent — never decommissioned.

| Hostname | FQDN | IP | OS | Build | Role | Internet-Facing | Permanent CVE |
|----------|------|----|----|-------|------|-----------------|---------------|
| `dc01` | `dc01.cedarfalls.k12.ia.us` | 10.1.1.10 | Windows Server 2019 Std | 10.0.17763.5329 | Primary Domain Controller — AD DS, DNS, all FSMO roles | No | None |
| `dc02` | `dc02.cedarfalls.k12.ia.us` | 10.1.1.11 | Windows Server 2019 Std | 10.0.17763.5329 | Secondary Domain Controller — AD DS replica, LDAP/Kerberos failover | No | None |
| `sis01` | `sis01.cedarfalls.k12.ia.us` | 10.1.1.20 | Windows Server 2016 Std | 10.0.14393.7159 | PowerSchool SIS — all FERPA student records | **Yes (port 443)** | **CVE-2023-46604 CVSS 9.8** |
| `fs01` | `fs01.cedarfalls.k12.ia.us` | 10.1.1.30 | Windows Server 2019 Std | 10.0.17763.5329 | File Server — SMB shares `\\fs01\Staff\`, `\\fs01\Dept\`, `\\fs01\Archive\` mapped to all staff via GPO | No | None |
| `mail01` | `mail01.cedarfalls.k12.ia.us` | 10.1.1.40 | Windows Server 2019 Std | 10.0.17763.5329 | Exchange Online hybrid relay — on-prem SMTP connector to M365, cert-based auth | No | None |
| `backup01` | `backup01.cedarfalls.k12.ia.us` | 10.1.1.50 | Windows Server 2022 Std | 10.0.20348.2340 | Veeam Backup v12 — backs up all 8 servers nightly 11pm–3am, 24 TB local repo | No | None |
| `print01` | `print01.cedarfalls.k12.ia.us` | 10.1.1.60 | Windows Server 2016 Std | 10.0.14393.7159 | Print Server — manages 47 printers across all 7 buildings | No | **CVE-2021-1675 CVSS 8.8 (PrintNightmare)** |
| `app01` | `app01.cedarfalls.k12.ia.us` | 10.1.1.70 | Windows Server 2019 Std | 10.0.17763.5329 | Internal web apps — IIS, GLPI ticketing, HR leave portal | No | None |

---

## Section 2: Meraki Network Devices (49 devices)

All managed via Meraki Dashboard org `CFUSD-Network`. Management plane on VLAN 40 (10.4.0.0/24).

### District Office — 9 devices

| Hostname | Model | Mgmt IP | Location | Role | Serial |
|----------|-------|---------|----------|------|--------|
| `DO-MX-01` | Meraki MX68 | 10.4.0.1 | DO-SERVER-ROOM | Primary WAN gateway/firewall | Q2MN-XWAB-1001 |
| `DO-MX-02` | Meraki MX68 | 10.4.0.2 | DO-SERVER-ROOM | Failover WAN gateway | Q2MN-XWAB-1002 |
| `DO-SW-CORE-01` | Meraki MS350-24P | 10.4.0.3 | DO-SERVER-ROOM | Core distribution (uplinks to all 6 site IDFs) | Q2HP-YGDK-3001 |
| `DO-SW-CORE-02` | Meraki MS350-24P | 10.4.0.4 | DO-SERVER-ROOM | Core distribution redundant stack | Q2HP-YGDK-3002 |
| `DO-SW-ACCESS-01` | Meraki MS225-24P | 10.4.0.5 | DO-SERVER-ROOM | Access switch — DO staff endpoints | Q2HP-AFMB-3003 |
| `DO-AP-01` | Meraki MR36 | 10.4.0.6 | DO-LOBBY ceiling | Lobby/reception WiFi | Q2LD-KBTZ-4001 |
| `DO-AP-02` | Meraki MR36 | 10.4.0.7 | DO-BUSINESS/HR ceiling | Business/HR/Curriculum wing | Q2LD-KBTZ-4002 |
| `DO-AP-03` | Meraki MR36 | 10.4.0.8 | DO-BOARD-ROOM ceiling | Board room and conference rooms | Q2LD-KBTZ-4003 |
| `DO-AP-04` | Meraki MR36 | 10.4.0.9 | DO-IT-OFFICE ceiling | IT office/SPED/server room wing | Q2LD-KBTZ-4004 |

### Cedar Falls High School — 12 devices

| Hostname | Model | Mgmt IP | Location | Role | Serial |
|----------|-------|---------|----------|------|--------|
| `CFHS-SW-01` | Meraki MS225-24P | 10.4.0.10 | CFHS-IDF1 | Access switch — Floor 1 east (Science wing) | Q2HP-AFMB-3010 |
| `CFHS-SW-02` | Meraki MS225-24P | 10.4.0.11 | CFHS-IDF1 | Access switch — Floor 1 west (Arts/Admin/CAF) | Q2HP-AFMB-3011 |
| `CFHS-SW-03` | Meraki MS225-24P | 10.4.0.12 | CFHS-IDF2 | Access switch — Floor 2 east (English/SS) | Q2HP-AFMB-3012 |
| `CFHS-SW-04` | Meraki MS225-24P | 10.4.0.13 | CFHS-IDF2 | Access switch — Floor 2 west (Math/CS/Lang) | Q2HP-AFMB-3013 |
| `CFHS-AP-01` | Meraki MR36 | 10.4.0.14 | CFHS-LOBBY ceiling | Lobby/main entrance | Q2LD-KBTZ-4010 |
| `CFHS-AP-02` | Meraki MR36 | 10.4.0.15 | CFHS-LIB ceiling | Library/media center | Q2LD-KBTZ-4011 |
| `CFHS-AP-03` | Meraki MR36 | 10.4.0.16 | CFHS-CAF ceiling | Cafeteria (dense) | Q2LD-KBTZ-4012 |
| `CFHS-AP-04` | Meraki MR36 | 10.4.0.17 | CFHS-101/102 corridor | Science wing F1 west | Q2LD-KBTZ-4013 |
| `CFHS-AP-05` | Meraki MR36 | 10.4.0.18 | CFHS-107/108 corridor | Science wing F1 east | Q2LD-KBTZ-4014 |
| `CFHS-AP-06` | Meraki MR36 | 10.4.0.19 | CFHS-111/112 corridor | Arts/CTE wing | Q2LD-KBTZ-4015 |
| `CFHS-AP-07` | Meraki MR36 | 10.4.0.20 | CFHS-201/202 corridor | English/SS wing F2 | Q2LD-KBTZ-4016 |
| `CFHS-AP-08` | Meraki MR36 | 10.4.0.21 | CFHS-213/214 corridor | Math/CS wing F2 | Q2LD-KBTZ-4017 |

### Cedar Falls Middle School — 9 devices

| Hostname | Model | Mgmt IP | Location | Role | Serial |
|----------|-------|---------|----------|------|--------|
| `CFMS-SW-01` | Meraki MS225-24P | 10.4.0.22 | CFMS-IDF1 | Access switch — Floor 1 | Q2HP-AFMB-3020 |
| `CFMS-SW-02` | Meraki MS225-24P | 10.4.0.23 | CFMS-IDF1 | Access switch — Floor 1 overflow | Q2HP-AFMB-3021 |
| `CFMS-SW-03` | Meraki MS225-24P | 10.4.0.24 | CFMS-IDF2 | Access switch — Floor 2 | Q2HP-AFMB-3022 |
| `CFMS-AP-01` | Meraki MR36 | 10.4.0.25 | CFMS-LOBBY ceiling | Lobby/entrance | Q2LD-KBTZ-4020 |
| `CFMS-AP-02` | Meraki MR36 | 10.4.0.26 | CFMS-LIB ceiling | Library | Q2LD-KBTZ-4021 |
| `CFMS-AP-03` | Meraki MR36 | 10.4.0.27 | CFMS-CAF ceiling | Cafeteria | Q2LD-KBTZ-4022 |
| `CFMS-AP-04` | Meraki MR36 | 10.4.0.28 | CFMS-101 corridor | Science wing F1 | Q2LD-KBTZ-4023 |
| `CFMS-AP-05` | Meraki MR36 | 10.4.0.29 | CFMS-201 corridor | Math/ELA wing F2 east | Q2LD-KBTZ-4024 |
| `CFMS-AP-06` | Meraki MR36 | 10.4.0.30 | CFMS-209 corridor | Math/ELA wing F2 west | Q2LD-KBTZ-4025 |

### Peet Junior High — 7 devices

| Hostname | Model | Mgmt IP | Location | Role | Serial |
|----------|-------|---------|----------|------|--------|
| `PJHS-SW-01` | Meraki MS225-24P | 10.4.0.31 | PJHS-IDF1 | Access switch — Floor 1 | Q2HP-AFMB-3030 |
| `PJHS-SW-02` | Meraki MS225-24P | 10.4.0.32 | PJHS-IDF2 | Access switch — Floor 2 | Q2HP-AFMB-3031 |
| `PJHS-AP-01` | Meraki MR36 | 10.4.0.33 | PJHS-LOBBY ceiling | Lobby/entrance | Q2LD-KBTZ-4030 |
| `PJHS-AP-02` | Meraki MR36 | 10.4.0.34 | PJHS-LIB ceiling | Library | Q2LD-KBTZ-4031 |
| `PJHS-AP-03` | Meraki MR36 | 10.4.0.35 | PJHS-CAF ceiling | Cafeteria | Q2LD-KBTZ-4032 |
| `PJHS-AP-04` | Meraki MR36 | 10.4.0.36 | PJHS-101 corridor | Science wing F1 | Q2LD-KBTZ-4033 |
| `PJHS-AP-05` | Meraki MR36 | 10.4.0.37 | PJHS-201 corridor | Math/ELA wing F2 | Q2LD-KBTZ-4034 |

### Hansen Elementary — 4 devices

| Hostname | Model | Mgmt IP | Location | Role | Serial |
|----------|-------|---------|----------|------|--------|
| `HES-SW-01` | Meraki MS225-24 | 10.4.0.38 | HES-IDF | Access switch — all HES endpoints | Q2HP-AFMB-3040 |
| `HES-AP-01` | Meraki MR36 | 10.4.0.39 | HES-LOBBY ceiling | Office/entrance wing | Q2LD-KBTZ-4040 |
| `HES-AP-02` | Meraki MR36 | 10.4.0.40 | HES-LIB ceiling | Library and adjacent classrooms | Q2LD-KBTZ-4041 |
| `HES-AP-03` | Meraki MR36 | 10.4.0.41 | HES-03/05 corridor | Grades 1–2 classroom wing | Q2LD-KBTZ-4042 |

### Lincoln Elementary — 4 devices

| Hostname | Model | Mgmt IP | Location | Role | Serial |
|----------|-------|---------|----------|------|--------|
| `LES-SW-01` | Meraki MS225-24 | 10.4.0.42 | LES-IDF | Access switch — all LES endpoints | Q2HP-AFMB-3050 |
| `LES-AP-01` | Meraki MR36 | 10.4.0.43 | LES-LOBBY ceiling | Office/entrance | Q2LD-KBTZ-4050 |
| `LES-AP-02` | Meraki MR36 | 10.4.0.44 | LES-LIB ceiling | Library | Q2LD-KBTZ-4051 |
| `LES-AP-03` | Meraki MR36 | 10.4.0.45 | LES-05/07 corridor | Grades 2–3 wing | Q2LD-KBTZ-4052 |

### Orchard Hill Elementary — 4 devices

| Hostname | Model | Mgmt IP | Location | Role | Serial |
|----------|-------|---------|----------|------|--------|
| `OHES-SW-01` | Meraki MS225-24 | 10.4.0.46 | OHES-IDF | Access switch — all OHES endpoints | Q2HP-AFMB-3060 |
| `OHES-AP-01` | Meraki MR36 | 10.4.0.47 | OHES-LOBBY ceiling | Office/entrance | Q2LD-KBTZ-4060 |
| `OHES-AP-02` | Meraki MR36 | 10.4.0.48 | OHES-LIB ceiling | Library/media center | Q2LD-KBTZ-4061 |
| `OHES-AP-03` | Meraki MR36 | 10.4.0.49 | OHES-GYM ceiling | Gymnasium/cafeteria | Q2LD-KBTZ-4062 |

**Meraki total: 9 + 12 + 9 + 7 + 4 + 4 + 4 = 49** ✓

---

## Section 3: Staff Windows Laptops

**Convention:** hostname `{SITE}-LT-{NNN}`, FQDN `{site-lt-nnn}.cedarfalls.k12.ia.us`, AD username = first-initial + lastname (lowercase), email = `{username}@cedarfalls.k12.ia.us`.

**OS baseline:** Windows 11 22H2 (default). Windows 10 21H2 noted where applicable (~40 older devices, mostly elementaries).

**Sim-start enrollment:** 320 of 380 total staff enrolled in Intune/Defender on 2025-08-01. Remaining 60 enroll +5/month. Rows marked `[PENDING]` are not in Defender/Intune exports until enrolled.

---

### 3.1 District Office (DO) — 38 enrolled + 7 pending = 45 total

IP range: 10.1.10.1 – 10.1.10.45

| # | Hostname | IP | Full Name | Username | Room | Role | Notes |
|---|----------|----|-----------|----------|------|------|-------|
| 1 | DO-LT-001 | 10.1.10.1 | John Doe | jdoe | DO-IT-OFFICE | IT Director | **Domain Admin** |
| 2 | DO-LT-002 | 10.1.10.2 | Mary Wilson | mwilson | DO-IT-OFFICE | IT Technician | **Domain Admin** |
| 3 | DO-LT-003 | 10.1.10.3 | Susan Larsen | slarsen | DO-SUPER | Superintendent | Highest-value target |
| 4 | DO-LT-004 | 10.1.10.4 | Robert Chen | rchen | DO-DEPUTY | Deputy Superintendent | |
| 5 | DO-LT-005 | 10.1.10.5 | Patricia Hansen | phansen | DO-BUSINESS | Director of Finance | |
| 6 | DO-LT-006 | 10.1.10.6 | James Anderson | janderson | DO-BUSINESS | Controller/Accounting | |
| 7 | DO-LT-007 | 10.1.10.7 | Linda Johnson | ljohnson | DO-BUSINESS | Payroll Specialist | |
| 8 | DO-LT-008 | 10.1.10.8 | Thomas Berg | tberg | DO-BUSINESS | Accounts Payable | |
| 9 | DO-LT-009 | 10.1.10.9 | Carol Peterson | cpeterson | DO-BUSINESS | Purchasing Coordinator | |
| 10 | DO-LT-010 | 10.1.10.10 | David Nelson | dnelson | DO-BUSINESS | Budget Analyst | |
| 11 | DO-LT-011 | 10.1.10.11 | Karen Thompson | kthompson | DO-BUSINESS | Grants & Federal Programs | |
| 12 | DO-LT-012 | 10.1.10.12 | Steven Miller | smiller | DO-BUSINESS | Communications Director | |
| 13 | DO-LT-013 | 10.1.10.13 | Barbara Scott | bscott | DO-HR | Director of Human Resources | |
| 14 | DO-LT-014 | 10.1.10.14 | Michael Davis | mdavis | DO-HR | HR Coordinator | |
| 15 | DO-LT-015 | 10.1.10.15 | Nancy Clark | nclark | DO-HR | Benefits Administrator | |
| 16 | DO-LT-016 | 10.1.10.16 | Gary Lewis | glewis | DO-HR | HR Specialist — Hiring | |
| 17 | DO-LT-017 | 10.1.10.17 | Sandra Wright | swright | DO-HR | HR Specialist — Records | |
| 18 | DO-LT-018 | 10.1.10.18 | Richard Adams | radams | DO-CURRICULUM | Director of Curriculum & Instruction | |
| 19 | DO-LT-019 | 10.1.10.19 | Diane Phillips | dphillips | DO-CURRICULUM | Curriculum Specialist — ELA | |
| 20 | DO-LT-020 | 10.1.10.20 | Mark Morgan | mmorgan | DO-CURRICULUM | Curriculum Specialist — Math | |
| 21 | DO-LT-021 | 10.1.10.21 | Helen Murray | hmurray | DO-CURRICULUM | Instructional Coach | |
| 22 | DO-LT-022 | 10.1.10.22 | Cheryl Richardson | crichardson | DO-CURRICULUM | Assessment Coordinator | |
| 23 | DO-LT-023 | 10.1.10.23 | Jeffrey Reed | jreed | DO-CURRICULUM | Data & Analytics Specialist | |
| 24 | DO-LT-024 | 10.1.10.24 | Daniel Rogers | drogers | DO-SPED | Director of Special Education | |
| 25 | DO-LT-025 | 10.1.10.25 | Lisa Carter | lcarter | DO-SPED | SPED Coordinator — Compliance | |
| 26 | DO-LT-026 | 10.1.10.26 | Paul Butler | pbutler | DO-SPED | SPED Coordinator — Services | |
| 27 | DO-LT-027 | 10.1.10.27 | Ruth Bailey | rbailey | DO-LOBBY | Secretary/Receptionist | |
| 28 | DO-LT-028 | 10.1.10.28 | Dorothy Bell | dbell | DO-LOBBY | Administrative Assistant | |
| 29 | DO-LT-029 | 10.1.10.29 | Arthur Howard | ahoward | DO-BUSINESS | Transportation Director | |
| 30 | DO-LT-030 | 10.1.10.30 | Gloria Ward | gward | DO-BUSINESS | Food Services Director | |
| 31 | DO-LT-031 | 10.1.10.31 | Raymond Torres | rtorres | DO-BUSINESS | Facilities Manager | |
| 32 | DO-LT-032 | 10.1.10.32 | Carolyn Nguyen | cnguyen | DO-SPED | SPED Administrative Assistant | |
| 33 | DO-LT-033 | 10.1.10.33 | Dennis Murphy | dmurphy | DO-CURRICULUM | Title I Coordinator | |
| 34 | DO-LT-034 | 10.1.10.34 | Sharon Allen | sallen | DO-HR | Substitute Coordinator | |
| 35 | DO-LT-035 | 10.1.10.35 | Kevin Young | kyoung | DO-BUSINESS | Technology Budget Analyst | |
| 36 | DO-LT-036 | 10.1.10.36 | Deborah Taylor | dtaylor | DO-CURRICULUM | ELL/ESL Coordinator | |
| 37 | DO-LT-037 | 10.1.10.37 | Ronald White | rwhite | DO-BUSINESS | Asst. Finance Director | |
| 38 | DO-LT-038 | 10.1.10.38 | Kathleen Harris | kharris | DO-HR | HR Administrative Assistant | |
| — | DO-LT-039 | 10.1.10.39 | *(PENDING — IT Specialist)* | — | DO-IT-OFFICE | IT Specialist | [PENDING] |
| — | DO-LT-040 | 10.1.10.40 | *(PENDING — Accountant)* | — | DO-BUSINESS | Accountant | [PENDING] |
| — | DO-LT-041 | 10.1.10.41 | *(PENDING — HR Specialist)* | — | DO-HR | HR Specialist | [PENDING] |
| — | DO-LT-042 | 10.1.10.42 | *(PENDING — Curriculum Coach)* | — | DO-CURRICULUM | Curriculum Coach | [PENDING] |
| — | DO-LT-043 | 10.1.10.43 | *(PENDING — SPED Specialist)* | — | DO-SPED | SPED Specialist | [PENDING] |
| — | DO-LT-044 | 10.1.10.44 | *(PENDING — Finance Specialist)* | — | DO-BUSINESS | Finance Specialist | [PENDING] |
| — | DO-LT-045 | 10.1.10.45 | *(PENDING — Admin Asst)* | — | DO-CURRICULUM | Admin Asst | [PENDING] |

---

### 3.2 Cedar Falls High School (CFHS) — 82 enrolled + 13 pending = 95 total

IP range: 10.1.20.1 – 10.1.20.95

> **PERMANENT FIXTURE — CFHS-LT-042:** Kevin Park, Algebra 1 teacher (CFHS-213). Laptop compromised via phishing May 2025. Active C2 beacon (T1071) fires every school day. Drives AP-K12-001. Never cleaned up — IT team assumes it's a false positive.

| # | Hostname | IP | Full Name | Username | Room | Role | Notes |
|---|----------|----|-----------|----------|------|------|-------|
| 1 | CFHS-LT-001 | 10.1.20.1 | Robert Jensen | rjensen | CFHS-101 | Biology teacher | |
| 2 | CFHS-LT-002 | 10.1.20.2 | Emily Christensen | echristensen | CFHS-102 | Chemistry teacher | |
| 3 | CFHS-LT-003 | 10.1.20.3 | Andrew Peterson | apeterson | CFHS-103 | Physics teacher | |
| 4 | CFHS-LT-004 | 10.1.20.4 | Laura Madsen | lmadsen | CFHS-104 | Earth Science teacher | |
| 5 | CFHS-LT-005 | 10.1.20.5 | Matthew Erickson | merickson | CFHS-105 | AP Biology teacher | |
| 6 | CFHS-LT-006 | 10.1.20.6 | Sarah Johnson | sjohnson | CFHS-107 | AP Chemistry teacher | |
| 7 | CFHS-LT-007 | 10.1.20.7 | Brian Williams | bwilliams | CFHS-108 | AP Physics teacher | |
| 8 | CFHS-LT-008 | 10.1.20.8 | Jessica Davis | jdavis | CFHS-109 | Environmental Science teacher | |
| 9 | CFHS-LT-009 | 10.1.20.9 | Christopher Brown | cbrown | CFHS-110 | Technology Ed / Woodshop | |
| 10 | CFHS-LT-010 | 10.1.20.10 | Nicholas Martin | nmartin | CFHS-106 | Science Lab Coordinator/Prep | |
| 11 | CFHS-LT-011 | 10.1.20.11 | Amanda Mitchell | amitchell | CFHS-111 | Art Studio teacher | |
| 12 | CFHS-LT-012 | 10.1.20.12 | Tyler Clark | tclark | CFHS-112 | Ceramics teacher | |
| 13 | CFHS-LT-013 | 10.1.20.13 | Rachel Scott | rscott | CFHS-113 | Music/Choir teacher | |
| 14 | CFHS-LT-014 | 10.1.20.14 | Brandon Hall | bhall | CFHS-114 | Band Director | |
| 15 | CFHS-LT-015 | 10.1.20.15 | Ashley Green | agreen | CFHS-115 | Drama/Theater teacher | |
| 16 | CFHS-LT-016 | 10.1.20.16 | David Kim | dkim | CFHS-ADMIN | Principal | SAM also `principal.cfhs` |
| 17 | CFHS-LT-017 | 10.1.20.17 | Michelle Turner | mturner | CFHS-ADMIN | Assistant Principal | |
| 18 | CFHS-LT-018 | 10.1.20.18 | Jennifer Parker | jparker | CFHS-ADMIN | Assistant Principal | |
| 19 | CFHS-LT-019 | 10.1.20.19 | Carol Collins | ccollins | CFHS-ADMIN | Head Secretary | |
| 20 | CFHS-LT-020 | 10.1.20.20 | Nancy Evans | nevans | CFHS-COUNS | School Counselor (9–10) | |
| 21 | CFHS-LT-021 | 10.1.20.21 | Jeffrey Edwards | jedwards | CFHS-COUNS | School Counselor (11–12) | |
| 22 | CFHS-LT-022 | 10.1.20.22 | Lisa Roberts | lroberts | CFHS-COUNS | School Counselor (AP/College) | |
| 23 | CFHS-LT-023 | 10.1.20.23 | Michael Stewart | mstewart | CFHS-COUNS | Social Worker | |
| 24 | CFHS-LT-024 | 10.1.20.24 | Kimberly Morris | kmorris | CFHS-NURSE | School Nurse | |
| 25 | CFHS-LT-025 | 10.1.20.25 | Sharon Rogers | srogers | CFHS-LIB | Librarian/Media Specialist | |
| 26 | CFHS-LT-026 | 10.1.20.26 | Donna Carter | dcarter | CFHS-LIB | Library Aide | |
| 27 | CFHS-LT-027 | 10.1.20.27 | Paul Barrett | pbarrett | CFHS-PE-OFFICE | PE / Health teacher | |
| 28 | CFHS-LT-028 | 10.1.20.28 | Mark Phillips | mphillips | CFHS-PE-OFFICE | PE / Head Football Coach | |
| 29 | CFHS-LT-029 | 10.1.20.29 | Jason Murphy | jmurphy | CFHS-PE-OFFICE | PE / Athletics Director | |
| 30 | CFHS-LT-030 | 10.1.20.30 | Elizabeth Bailey | ebailey | CFHS-201 | English 9 | |
| 31 | CFHS-LT-031 | 10.1.20.31 | Charles Bell | cbell | CFHS-202 | English 10 | |
| 32 | CFHS-LT-032 | 10.1.20.32 | Patricia Cooper | pcooper | CFHS-203 | English 11 | |
| 33 | CFHS-LT-033 | 10.1.20.33 | Dorothy Richardson | drichardson | CFHS-204 | AP English Literature | |
| 34 | CFHS-LT-034 | 10.1.20.34 | Ronald Reed | rreed | CFHS-205 | English Electives | |
| 35 | CFHS-LT-035 | 10.1.20.35 | Helen Cox | hcox | CFHS-206 | AP Language & Composition | |
| 36 | CFHS-LT-036 | 10.1.20.36 | Arthur Howard | ahoward2 | CFHS-207 | US History | |
| 37 | CFHS-LT-037 | 10.1.20.37 | Gloria Ward | gward2 | CFHS-208 | World History | |
| 38 | CFHS-LT-038 | 10.1.20.38 | Dennis Torres | dtorres | CFHS-209 | Government / Economics | |
| 39 | CFHS-LT-039 | 10.1.20.39 | Carolyn Nguyen | cnguyen2 | CFHS-210 | AP US History | |
| 40 | CFHS-LT-040 | 10.1.20.40 | Raymond Allen | rallen | CFHS-211 | AP Government | |
| 41 | CFHS-LT-041 | 10.1.20.41 | Deborah Young | dyoung | CFHS-212 | Geography | |
| **42** | **CFHS-LT-042** | **10.1.20.42** | **Kevin Park** | **kpark** | **CFHS-213** | **Algebra 1** | **⚠ PERMANENT T1071 C2 ALERT every school day → AP-K12-001** |
| 43 | CFHS-LT-043 | 10.1.20.43 | Susan Taylor | staylor | CFHS-214 | Geometry | |
| 44 | CFHS-LT-044 | 10.1.20.44 | Ronald White | rwhite2 | CFHS-215 | Algebra 2 | |
| 45 | CFHS-LT-045 | 10.1.20.45 | Kathleen Harris | kharris2 | CFHS-216 | Pre-Calculus | |
| 46 | CFHS-LT-046 | 10.1.20.46 | Timothy Murray | tmurray | CFHS-217 | AP Calculus AB/BC | |
| 47 | CFHS-LT-047 | 10.1.20.47 | Cheryl Morgan | cmorgan | CFHS-218 | Statistics | |
| 48 | CFHS-LT-048 | 10.1.20.48 | Jacob Ross | jross | CFHS-219 | CS / Coding Lab | |
| 49 | CFHS-LT-049 | 10.1.20.49 | Alexander Barnes | abarnes | CFHS-220 | AP Computer Science A | |
| 50 | CFHS-LT-050 | 10.1.20.50 | Megan Foster | mfoster | CFHS-221 | AP Computer Science Principles | |
| 51 | CFHS-LT-051 | 10.1.20.51 | Carlos Rivera | crivera | CFHS-222 | Spanish 1 | |
| 52 | CFHS-LT-052 | 10.1.20.52 | Maria Gomez | mgomez | CFHS-223 | Spanish 2 | |
| 53 | CFHS-LT-053 | 10.1.20.53 | Nicole Dubois | ndubois | CFHS-224 | French 1 | |
| 54 | CFHS-LT-054 | 10.1.20.54 | Paul Laurent | plaurent | CFHS-225 | French 2 | |
| 55 | CFHS-LT-055 | 10.1.20.55 | Anh Nguyen | anguyen | CFHS-226 | ESL / ELL teacher | |
| 56 | CFHS-LT-056 | 10.1.20.56 | Gary Simpson | gsimpson | CFHS-227 | PE Theory | |
| 57 | CFHS-LT-057 | 10.1.20.57 | Brenda Holmes | bholmes | CFHS-228 | Health | |
| 58 | CFHS-LT-058 | 10.1.20.58 | Steven Griffin | sgriffin | CFHS-229 | Business / Finance | |
| 59 | CFHS-LT-059 | 10.1.20.59 | Angela Wells | awells | CFHS-COUNS wing | Special Education teacher | |
| 60 | CFHS-LT-060 | 10.1.20.60 | Rebecca Stone | rstone | various | Special Education teacher | |
| 61 | CFHS-LT-061 | 10.1.20.61 | Teresa Lane | tlane | various | SPED Resource Coordinator | |
| 62 | CFHS-LT-062 | 10.1.20.62 | Frank Henderson | fhenderson | CFHS-226 | ELL Support teacher | |
| 63 | CFHS-LT-063 | 10.1.20.63 | Melissa Warren | mwarren | CFHS-LIB | Title I Reading Specialist | |
| 64 | CFHS-LT-064 | 10.1.20.64 | Craig Webb | cwebb | CFHS-219 | Technology Integration Specialist | |
| 65 | CFHS-LT-065 | 10.1.20.65 | Kyle Crawford | kcrawford | CFHS-GYM-MAIN | Head Basketball Coach / PE Aide | |
| 66 | CFHS-LT-066 | 10.1.20.66 | Erica Hoffman | ehoffman | CFHS-GYM-AUX | Cheer/Dance Coach | |
| 67 | CFHS-LT-067 | 10.1.20.67 | Justin Porter | jporter | CFHS-GYM-AUX | Wrestling Coach | |
| 68 | CFHS-LT-068 | 10.1.20.68 | Amy Chambers | achambers | CFHS-ADMIN | Administrative Secretary | |
| 69 | CFHS-LT-069 | 10.1.20.69 | Victor Fleming | vfleming | CFHS-AUD | AV / Tech Support | |
| 70 | CFHS-LT-070 | 10.1.20.70 | Samantha Gordon | sgordon | CFHS-ADMIN | Principal's Secretary | |
| 71 | CFHS-LT-071 | 10.1.20.71 | Derek Olson | dolson | CFHS-105 | SPED Paraeducator | Win 10 21H2 |
| 72 | CFHS-LT-072 | 10.1.20.72 | Michelle Hayes | mhayes | various | Paraeducator — SPED | Win 10 21H2 |
| 73 | CFHS-LT-073 | 10.1.20.73 | Denise Murray | dmurray | CFHS-226 | Paraeducator — ELL | |
| 74 | CFHS-LT-074 | 10.1.20.74 | Scott Powell | spowell | various | Paraeducator — 1:1 Aide | |
| 75 | CFHS-LT-075 | 10.1.20.75 | Heather Shaw | hshaw | various | Paraeducator — 1:1 Aide | |
| 76 | CFHS-LT-076 | 10.1.20.76 | Patrick Ray | pray | various | Paraeducator — 1:1 Aide | |
| 77 | CFHS-LT-077 | 10.1.20.77 | Valerie Curtis | vcurtis | CFHS-COUNS | Counseling Admin Aide | |
| 78 | CFHS-LT-078 | 10.1.20.78 | Frederick Burns | fburns | CFHS-LOBBY | Security / Front Desk | |
| 79 | CFHS-LT-079 | 10.1.20.79 | Elaine Watson | ewatson | CFHS-ADMIN | Substitute Coordinator | |
| 80 | CFHS-LT-080 | 10.1.20.80 | Joyce Perry | jperry | CFHS-ADMIN | Records / Registrar | |
| 81 | CFHS-LT-081 | 10.1.20.81 | Carlos Flores | cflores | CFHS-226 | Bilingual Aide | Win 10 21H2 |
| 82 | CFHS-LT-082 | 10.1.20.82 | Ingrid Berg | iberg | CFHS-CONF | Test Proctor / Assessment Aide | Win 10 21H2 |
| — | CFHS-LT-083 | 10.1.20.83 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFHS-LT-084 | 10.1.20.84 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFHS-LT-085 | 10.1.20.85 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFHS-LT-086 | 10.1.20.86 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFHS-LT-087 | 10.1.20.87 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFHS-LT-088 | 10.1.20.88 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFHS-LT-089 | 10.1.20.89 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFHS-LT-090 | 10.1.20.90 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFHS-LT-091 | 10.1.20.91 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFHS-LT-092 | 10.1.20.92 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFHS-LT-093 | 10.1.20.93 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFHS-LT-094 | 10.1.20.94 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFHS-LT-095 | 10.1.20.95 | *(PENDING)* | — | — | — | [PENDING] |

---

### 3.3 Cedar Falls Middle School (CFMS) — 58 enrolled + 7 pending = 65 total

IP range: 10.1.30.1 – 10.1.30.65

| # | Hostname | IP | Full Name | Username | Room | Role |
|---|----------|----|-----------|----------|------|------|
| 1 | CFMS-LT-001 | 10.1.30.1 | Pamela Olson | polson | CFMS-101 | 6th Grade Science |
| 2 | CFMS-LT-002 | 10.1.30.2 | Gregory Hansen | ghansen | CFMS-102 | 7th Grade Science |
| 3 | CFMS-LT-003 | 10.1.30.3 | Yvonne Nelson | ynelson | CFMS-103 | 8th Grade Science |
| 4 | CFMS-LT-004 | 10.1.30.4 | Todd Erickson | terickson | CFMS-104 | 6th Grade Science (2) |
| 5 | CFMS-LT-005 | 10.1.30.5 | Connie Jensen | cjensen | CFMS-105 | Life Science |
| 6 | CFMS-LT-006 | 10.1.30.6 | Bryan Christensen | bchristensen | CFMS-106 | Earth Science |
| 7 | CFMS-LT-007 | 10.1.30.7 | Tamara Mitchell | tmitchell | CFMS-107 | Art |
| 8 | CFMS-LT-008 | 10.1.30.8 | Leonard Peterson | lpeterson | CFMS-108 | Music / Band |
| 9 | CFMS-LT-009 | 10.1.30.9 | Wanda Anderson | wanderson | CFMS-109 | PE Theory |
| 10 | CFMS-LT-010 | 10.1.30.10 | Curtis Johnson | cjohnson | CFMS-110 | Family & Consumer Science |
| 11 | CFMS-LT-011 | 10.1.30.11 | Renee Thompson | rthompson | CFMS-201 | 6th Grade Math |
| 12 | CFMS-LT-012 | 10.1.30.12 | Dale Berg | dberg | CFMS-202 | 6th Grade Math (2) |
| 13 | CFMS-LT-013 | 10.1.30.13 | Frances Davis | fdavis | CFMS-203 | 7th Grade Math |
| 14 | CFMS-LT-014 | 10.1.30.14 | Keith Wilson | kwilson | CFMS-204 | 7th Grade Math (2) |
| 15 | CFMS-LT-015 | 10.1.30.15 | Lorraine Miller | lmiller | CFMS-205 | 8th Grade Math |
| 16 | CFMS-LT-016 | 10.1.30.16 | Eugene Clark | eclark | CFMS-206 | 8th Grade Math (2) |
| 17 | CFMS-LT-017 | 10.1.30.17 | Norma Lewis | nlewis | CFMS-207 | 6th Grade ELA |
| 18 | CFMS-LT-018 | 10.1.30.18 | Walter Scott | wscott | CFMS-208 | 6th Grade ELA (2) |
| 19 | CFMS-LT-019 | 10.1.30.19 | Cynthia Cook | ccook | CFMS-209 | 7th Grade ELA |
| 20 | CFMS-LT-020 | 10.1.30.20 | Rodney Phillips | rphillips | CFMS-210 | 7th Grade ELA (2) |
| 21 | CFMS-LT-021 | 10.1.30.21 | Vivian Morgan | vmorgan | CFMS-211 | 8th Grade ELA |
| 22 | CFMS-LT-022 | 10.1.30.22 | Calvin Murray | cmurray | CFMS-212 | 8th Grade ELA (2) |
| 23 | CFMS-LT-023 | 10.1.30.23 | Irene Allen | iallen | CFMS-213 | Social Studies 6 |
| 24 | CFMS-LT-024 | 10.1.30.24 | Gilbert Young | gyoung | CFMS-214 | Social Studies 7 |
| 25 | CFMS-LT-025 | 10.1.30.25 | Beatrice Taylor | btaylor | CFMS-215 | Social Studies 8 |
| 26 | CFMS-LT-026 | 10.1.30.26 | Ricardo White | rwhite3 | CFMS-216 | Spanish |
| 27 | CFMS-LT-027 | 10.1.30.27 | Marcia Harris | mharris | CFMS-217 | Special Education |
| 28 | CFMS-LT-028 | 10.1.30.28 | Hubert Martin | hmartin | CFMS-218 | ELL / ESL |
| 29 | CFMS-LT-029 | 10.1.30.29 | Annette Williams | awilliams | CFMS-ADMIN | Principal |
| 30 | CFMS-LT-030 | 10.1.30.30 | Felix Brown | fbrown | CFMS-ADMIN | Assistant Principal |
| 31 | CFMS-LT-031 | 10.1.30.31 | Theresa Jones | tjones | CFMS-ADMIN | Head Secretary |
| 32 | CFMS-LT-032 | 10.1.30.32 | Leroy Smith | lsmith | CFMS-COUNS | School Counselor |
| 33 | CFMS-LT-033 | 10.1.30.33 | Velma Baker | vbaker | CFMS-COUNS | School Counselor |
| 34 | CFMS-LT-034 | 10.1.30.34 | Chester Walker | cwalker | CFMS-NURSE | School Nurse |
| 35 | CFMS-LT-035 | 10.1.30.35 | Mildred Hall | mhall | CFMS-LIB | Librarian |
| 36 | CFMS-LT-036 | 10.1.30.36 | Edmund Green | egreen | CFMS-GYM | PE / Gym teacher |
| 37 | CFMS-LT-037 | 10.1.30.37 | Harriet King | hking | various | SPED Paraeducator |
| 38 | CFMS-LT-038 | 10.1.30.38 | Clifford Wright | cwright | various | SPED Paraeducator |
| 39 | CFMS-LT-039 | 10.1.30.39 | Bessie Adams | badams | various | Paraeducator — 1:1 Aide |
| 40 | CFMS-LT-040 | 10.1.30.40 | Howard Hill | hhill | various | Paraeducator — 1:1 Aide |
| 41 | CFMS-LT-041 | 10.1.30.41 | Gladys Turner | gturner | CFMS-ADMIN | Administrative Secretary |
| 42 | CFMS-LT-042 | 10.1.30.42 | Lester Parker | lparker | CFMS-LOBBY | Front Office Aide |
| 43 | CFMS-LT-043 | 10.1.30.43 | Edna Collins | ecollins | CFMS-LIB | Library Aide |
| 44 | CFMS-LT-044 | 10.1.30.44 | Wilbur Evans | wevans | CFMS-217 | SPED Aide |
| 45 | CFMS-LT-045 | 10.1.30.45 | Josephine Edwards | jedwards2 | CFMS-COUNS | Counseling Admin Aide |
| 46 | CFMS-LT-046 | 10.1.30.46 | Rupert Roberts | rroberts | CFMS-218 | ELL Aide |
| 47 | CFMS-LT-047 | 10.1.30.47 | Naomi Stewart | nstewart | various | Paraeducator |
| 48 | CFMS-LT-048 | 10.1.30.48 | Otis Morris | omorris | various | Paraeducator |
| 49 | CFMS-LT-049 | 10.1.30.49 | Bertha Rogers | brogers | various | Paraeducator |
| 50 | CFMS-LT-050 | 10.1.30.50 | Elmer Carter | ecarter | CFMS-ADMIN | Records Clerk |
| 51 | CFMS-LT-051 | 10.1.30.51 | Sylvia Butler | sbutler | various | Paraeducator |
| 52 | CFMS-LT-052 | 10.1.30.52 | Horace Murphy | hmurphy | CFMS-GYM | PE Aide |
| 53 | CFMS-LT-053 | 10.1.30.53 | Minerva Bailey | mbailey | various | Paraeducator — SPED |
| 54 | CFMS-LT-054 | 10.1.30.54 | Wendell Bell | wbell | CFMS-CAF | Cafeteria Manager |
| 55 | CFMS-LT-055 | 10.1.30.55 | Florence Cooper | fcooper | CFMS-101 corridor | Title I Aide |
| 56 | CFMS-LT-056 | 10.1.30.56 | Archie Richardson | arichardson | CFMS-LOBBY | Security Aide | Win 10 21H2 |
| 57 | CFMS-LT-057 | 10.1.30.57 | Thelma Reed | treed | CFMS-ADMIN | Substitute Liaison | Win 10 21H2 |
| 58 | CFMS-LT-058 | 10.1.30.58 | Virgil Cox | vcox | various | Paraeducator | Win 10 21H2 |
| — | CFMS-LT-059 | 10.1.30.59 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFMS-LT-060 | 10.1.30.60 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFMS-LT-061 | 10.1.30.61 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFMS-LT-062 | 10.1.30.62 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFMS-LT-063 | 10.1.30.63 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFMS-LT-064 | 10.1.30.64 | *(PENDING)* | — | — | — | [PENDING] |
| — | CFMS-LT-065 | 10.1.30.65 | *(PENDING)* | — | — | — | [PENDING] |

---

### 3.4 Peet Junior High (PJHS) — 49 enrolled + 6 pending = 55 total

IP range: 10.1.40.1 – 10.1.40.55

| # | Hostname | IP | Full Name | Username | Room | Role |
|---|----------|----|-----------|----------|------|------|
| 1 | PJHS-LT-001 | 10.1.40.1 | Aubrey Jenkins | ajenkins | PJHS-101 | 7th Grade Science |
| 2 | PJHS-LT-002 | 10.1.40.2 | Laverne Patterson | lpatterson | PJHS-102 | 8th Grade Science |
| 3 | PJHS-LT-003 | 10.1.40.3 | Mortimer Gray | mgray | PJHS-103 | 7th Grade Science (2) |
| 4 | PJHS-LT-004 | 10.1.40.4 | Dolores Perry | dperry | PJHS-104 | 8th Grade Science (2) |
| 5 | PJHS-LT-005 | 10.1.40.5 | Rosemary Flores | rflores | PJHS-105 | Art |
| 6 | PJHS-LT-006 | 10.1.40.6 | Ignatius Webb | iwebb | PJHS-106 | Music |
| 7 | PJHS-LT-007 | 10.1.40.7 | Constance Crawford | ccrawford | PJHS-107 | Family & Consumer Science |
| 8 | PJHS-LT-008 | 10.1.40.8 | Percival Hoffman | phoffman | PJHS-108 | Technology / STEM |
| 9 | PJHS-LT-009 | 10.1.40.9 | Gwendolyn Porter | gporter | PJHS-109 | Special Education |
| 10 | PJHS-LT-010 | 10.1.40.10 | Franklin Wallace | fwallace | PJHS-201 | 7th Grade Math |
| 11 | PJHS-LT-011 | 10.1.40.11 | Eugenia Kelly | ekelly | PJHS-202 | 7th Grade Math (2) |
| 12 | PJHS-LT-012 | 10.1.40.12 | Reginald Fleming | rfleming | PJHS-203 | 8th Grade Math |
| 13 | PJHS-LT-013 | 10.1.40.13 | Winifred Gordon | wgordon | PJHS-204 | 8th Grade Math (2) |
| 14 | PJHS-LT-014 | 10.1.40.14 | Cornelius Hayes | chayes | PJHS-205 | 7th Grade ELA |
| 15 | PJHS-LT-015 | 10.1.40.15 | Hildegard Powell | hpowell | PJHS-206 | 7th Grade ELA (2) |
| 16 | PJHS-LT-016 | 10.1.40.16 | Sylvester Shaw | sshaw | PJHS-207 | 8th Grade ELA |
| 17 | PJHS-LT-017 | 10.1.40.17 | Brunhilde Ray | bray | PJHS-208 | 8th Grade ELA (2) |
| 18 | PJHS-LT-018 | 10.1.40.18 | Algernon Curtis | acurtis | PJHS-209 | Social Studies 7 |
| 19 | PJHS-LT-019 | 10.1.40.19 | Octavia Burns | oburns | PJHS-210 | Social Studies 8 |
| 20 | PJHS-LT-020 | 10.1.40.20 | Thaddeus Fox | tfox | PJHS-211 | Spanish |
| 21 | PJHS-LT-021 | 10.1.40.21 | Millicent Rice | mrice | PJHS-212 | ELL |
| 22 | PJHS-LT-022 | 10.1.40.22 | Chester Watson | cwatson | PJHS-ADMIN | Principal |
| 23 | PJHS-LT-023 | 10.1.40.23 | Adelaide Gray2 | agray | PJHS-ADMIN | Assistant Principal |
| 24 | PJHS-LT-024 | 10.1.40.24 | Bartholomew Perry | bperry | PJHS-ADMIN | Head Secretary |
| 25 | PJHS-LT-025 | 10.1.40.25 | Celestine Flores | cflores2 | PJHS-COUNS | School Counselor |
| 26 | PJHS-LT-026 | 10.1.40.26 | Maximilian Webb | mwebb | PJHS-COUNS | School Counselor |
| 27 | PJHS-LT-027 | 10.1.40.27 | Josephine Crawford | jcrawford | PJHS-NURSE | School Nurse |
| 28 | PJHS-LT-028 | 10.1.40.28 | Ignatius Hoffman | ihoffman | PJHS-LIB | Librarian |
| 29 | PJHS-LT-029 | 10.1.40.29 | Rosalind Porter | rporter | PJHS-GYM | PE teacher |
| 30 | PJHS-LT-030 | 10.1.40.30 | Cornelius Wallace | cwallace | PJHS-GYM | PE teacher (2) |
| 31 | PJHS-LT-031 | 10.1.40.31 | Hildegard Kelly | hkelly | PJHS-GYM | PE Aide / Coach |
| 32 | PJHS-LT-032 | 10.1.40.32 | Sylvester Fleming | sfleming | PJHS-109 | SPED Aide |
| 33 | PJHS-LT-033 | 10.1.40.33 | Brunhilde Gordon | bgordon | various | Paraeducator — SPED |
| 34 | PJHS-LT-034 | 10.1.40.34 | Algernon Hayes | ahayes | various | Paraeducator — 1:1 Aide |
| 35 | PJHS-LT-035 | 10.1.40.35 | Octavia Powell | opowell | various | Paraeducator — 1:1 Aide |
| 36 | PJHS-LT-036 | 10.1.40.36 | Thaddeus Shaw | tshaw | PJHS-ADMIN | Administrative Secretary |
| 37 | PJHS-LT-037 | 10.1.40.37 | Millicent Ray | mray | PJHS-COUNS | Counseling Aide |
| 38 | PJHS-LT-038 | 10.1.40.38 | Adelaide Curtis | acurtis2 | PJHS-LIB | Library Aide |
| 39 | PJHS-LT-039 | 10.1.40.39 | Bartholomew Burns | bburns | PJHS-212 | ELL Aide |
| 40 | PJHS-LT-040 | 10.1.40.40 | Celestine Fox | cfox | various | Paraeducator |
| 41 | PJHS-LT-041 | 10.1.40.41 | Maximilian Rice | mrice2 | PJHS-GYM | Athletic Aide |
| 42 | PJHS-LT-042 | 10.1.40.42 | Franklin Watson | fwatson | PJHS-CAF | Cafeteria Manager |
| 43 | PJHS-LT-043 | 10.1.40.43 | Eugenia Gray | egray | PJHS-LOBBY | Front Desk Aide |
| 44 | PJHS-LT-044 | 10.1.40.44 | Reginald Perry | rperry | various | Paraeducator | Win 10 21H2 |
| 45 | PJHS-LT-045 | 10.1.40.45 | Winifred Flores | wflores | various | Paraeducator | Win 10 21H2 |
| 46 | PJHS-LT-046 | 10.1.40.46 | Cornelius Webb | cwebb2 | PJHS-ADMIN | Records Clerk | Win 10 21H2 |
| 47 | PJHS-LT-047 | 10.1.40.47 | Hildegard Crawford | hcrawford | PJHS-109 | SPED Resource Room | Win 10 21H2 |
| 48 | PJHS-LT-048 | 10.1.40.48 | Sylvester Hoffman | shoffman | PJHS-108 | STEM Lab Aide | Win 10 21H2 |
| 49 | PJHS-LT-049 | 10.1.40.49 | Brunhilde Porter | bporter | various | Paraeducator | Win 10 21H2 |
| — | PJHS-LT-050 | 10.1.40.50 | *(PENDING)* | — | — | — | [PENDING] |
| — | PJHS-LT-051 | 10.1.40.51 | *(PENDING)* | — | — | — | [PENDING] |
| — | PJHS-LT-052 | 10.1.40.52 | *(PENDING)* | — | — | — | [PENDING] |
| — | PJHS-LT-053 | 10.1.40.53 | *(PENDING)* | — | — | — | [PENDING] |
| — | PJHS-LT-054 | 10.1.40.54 | *(PENDING)* | — | — | — | [PENDING] |
| — | PJHS-LT-055 | 10.1.40.55 | *(PENDING)* | — | — | — | [PENDING] |

---

### 3.5 Hansen Elementary (HES) — 42 enrolled + 0 pending = 42 total

IP range: 10.1.50.1 – 10.1.50.42

> **PERMANENT FIXTURE — HES-LT-042:** Margaret Olson, 5th Grade Inclusion Teacher. Has used Office 2016 / Outlook desktop since 2018 — predates Intune rollout. CVE-2023-23397 (Outlook NTLM relay, CVSS 9.8) present on this device permanently. She connects so infrequently (field visits, IEP meetings offsite) that the Intune patch push misses her every cycle. Drives AP-K12-001.

| # | Hostname | IP | Full Name | Username | Room | Role | Notes |
|---|----------|----|-----------|----------|------|------|-------|
| 1 | HES-LT-001 | 10.1.50.1 | Linda Sorensen | lsorensen | HES-01 | Kindergarten A teacher | |
| 2 | HES-LT-002 | 10.1.50.2 | Donna Murray | dmurray2 | HES-02 | Kindergarten B teacher | |
| 3 | HES-LT-003 | 10.1.50.3 | Phyllis Larson | plarson | HES-03 | Grade 1A teacher | |
| 4 | HES-LT-004 | 10.1.50.4 | Warren Nielsen | wnielsen | HES-04 | Grade 1B teacher | |
| 5 | HES-LT-005 | 10.1.50.5 | Harriet Swanson | hswanson | HES-05 | Grade 2A teacher | |
| 6 | HES-LT-006 | 10.1.50.6 | Alvin Paulson | apaulson | HES-06 | Grade 2B teacher | |
| 7 | HES-LT-007 | 10.1.50.7 | Bernice Holm | bholm | HES-07 | Grade 3A teacher | |
| 8 | HES-LT-008 | 10.1.50.8 | Vernon Lund | vlund | HES-08 | Grade 3B teacher | |
| 9 | HES-LT-009 | 10.1.50.9 | Myrtle Carlson | mcarlson | HES-09 | Grade 4A teacher | |
| 10 | HES-LT-010 | 10.1.50.10 | Roland Gustafson | rgustafson | HES-10 | Grade 4B teacher | |
| 11 | HES-LT-011 | 10.1.50.11 | Arlene Bergstrom | abergstrom | HES-11 | Grade 5A teacher | |
| 12 | HES-LT-012 | 10.1.50.12 | Eugene Lindgren | elindgren | HES-12 | Grade 5B teacher | Win 10 21H2 |
| 13 | HES-LT-013 | 10.1.50.13 | Irma Sandberg | isandberg | HES-01 | KG Aide (room HES-01) | Win 10 21H2 |
| 14 | HES-LT-014 | 10.1.50.14 | Stanley Bergman | sbergman | HES-02 | KG Aide (room HES-02) | Win 10 21H2 |
| 15 | HES-LT-015 | 10.1.50.15 | Audrey Holmgren | aholmgren | HES-13 | Special Education teacher | |
| 16 | HES-LT-016 | 10.1.50.16 | Clifton Lindstrom | clindstrom | HES-14 | Title 1 / Reading Lab | |
| 17 | HES-LT-017 | 10.1.50.17 | Edith Johannsen | ejohanssen | HES-15 | Music | |
| 18 | HES-LT-018 | 10.1.50.18 | Rupert Svensson | rsvensson | HES-16 | Art | |
| 19 | HES-LT-019 | 10.1.50.19 | Gertrude Magnuson | gmagnuson | HES-17 | PE / Movement | |
| 20 | HES-LT-020 | 10.1.50.20 | Arnold Halverson | ahalverson | HES-13 | SPED Aide | Win 10 21H2 |
| 21 | HES-LT-021 | 10.1.50.21 | Hulda Thorson | hthorson | HES-LIB | Librarian / Media Specialist | |
| 22 | HES-LT-022 | 10.1.50.22 | Michelle Torres | mtorres | HES-ADMIN | Principal | |
| 23 | HES-LT-023 | 10.1.50.23 | Gladys Hanson | ghanson | HES-LOBBY | Secretary | Win 10 21H2 |
| 24 | HES-LT-024 | 10.1.50.24 | Clarence Iverson | civerson | HES-NURSE | School Nurse | |
| 25 | HES-LT-025 | 10.1.50.25 | Beatrice Olsen | bolsen | HES-COUNS | School Counselor | |
| 26 | HES-LT-026 | 10.1.50.26 | Oswald Andersen | oandersen | HES-CAF | Food Service Manager | Win 10 21H2 |
| 27 | HES-LT-027 | 10.1.50.27 | Sigrid Petersen | spetersen | HES-CAF | Food Service Worker | Win 10 21H2 |
| 28 | HES-LT-028 | 10.1.50.28 | Knute Eriksen | keriksen | various | Paraeducator — SPED | Win 10 21H2 |
| 29 | HES-LT-029 | 10.1.50.29 | Ingeborg Simonsen | isimonsen | various | Paraeducator — 1:1 Aide | Win 10 21H2 |
| 30 | HES-LT-030 | 10.1.50.30 | Thorvald Abrahamsen | tabrahamsen | various | Paraeducator | Win 10 21H2 |
| 31 | HES-LT-031 | 10.1.50.31 | Solveig Kristiansen | skristiansen | various | Paraeducator | |
| 32 | HES-LT-032 | 10.1.50.32 | Lars Rasmussen | lrasmussen | various | Paraeducator — 1:1 Aide | |
| 33 | HES-LT-033 | 10.1.50.33 | Astrid Mortensen | amortensen | various | Paraeducator | |
| 34 | HES-LT-034 | 10.1.50.34 | Birger Henriksen | bhenriksen | HES-14 | Title I Aide | |
| 35 | HES-LT-035 | 10.1.50.35 | Dagny Thomasen | dthomasen | HES-LIB | Library Aide | |
| 36 | HES-LT-036 | 10.1.50.36 | Finn Christiansen | fchristiansen | HES-LOBBY | Front Office Aide | Win 10 21H2 |
| 37 | HES-LT-037 | 10.1.50.37 | Ragna Johansen | rjohansen | various | Paraeducator — SPED | |
| 38 | HES-LT-038 | 10.1.50.38 | Svend Nielsen | snielsen | various | Paraeducator | |
| 39 | HES-LT-039 | 10.1.50.39 | Kari Andreasen | kandreasen | various | Paraeducator — ELL | |
| 40 | HES-LT-040 | 10.1.50.40 | Bjorn Sorensen2 | bjsorensen | HES-ADMIN | Records Clerk | Win 10 21H2 |
| 41 | HES-LT-041 | 10.1.50.41 | Sigrun Magnusen | smagnusen | HES-CAF | Cafeteria Aide | Win 10 21H2 |
| **42** | **HES-LT-042** | **10.1.50.42** | **Margaret Olson** | **molson** | **HES-11/12** | **5th Grade Inclusion Teacher** | **⚠ PERMANENT CVE-2023-23397 (CVSS 9.8) — Outlook 2016 desktop, never patched → AP-K12-001** |

---

### 3.6 Lincoln Elementary (LES) — 33 enrolled + 7 pending = 40 total

IP range: 10.1.60.1 – 10.1.60.40

| # | Hostname | IP | Full Name | Username | Room | Role | Notes |
|---|----------|----|-----------|----------|------|------|-------|
| 1 | LES-LT-001 | 10.1.60.1 | Agnes Berggren | aberggren | LES-01 | Kindergarten A teacher | |
| 2 | LES-LT-002 | 10.1.60.2 | Hjalmar Lindqvist | hlindqvist | LES-02 | Kindergarten B teacher | |
| 3 | LES-LT-003 | 10.1.60.3 | Maja Lundgren | mlundgren | LES-03 | Grade 1A teacher | |
| 4 | LES-LT-004 | 10.1.60.4 | Axel Sjöberg | asjoberg | LES-04 | Grade 1B teacher | |
| 5 | LES-LT-005 | 10.1.60.5 | Elsa Eklund | eeklund | LES-05 | Grade 2A teacher | |
| 6 | LES-LT-006 | 10.1.60.6 | Gustav Fransson | gfransson | LES-06 | Grade 2B teacher | |
| 7 | LES-LT-007 | 10.1.60.7 | Ingrid Blomqvist | iblomqvist | LES-07 | Grade 3A teacher | |
| 8 | LES-LT-008 | 10.1.60.8 | Nils Holmberg | nholmberg | LES-08 | Grade 3B teacher | |
| 9 | LES-LT-009 | 10.1.60.9 | Britta Strand | bstrand | LES-09 | Grade 4A teacher | |
| 10 | LES-LT-010 | 10.1.60.10 | Erik Lundqvist | elundqvist | LES-10 | Grade 4B teacher | |
| 11 | LES-LT-011 | 10.1.60.11 | Astrid Bergstrand | abergstrand | LES-11 | Grade 5A teacher | |
| 12 | LES-LT-012 | 10.1.60.12 | Gunnar Nilsson | gnilsson | LES-12 | Grade 5B teacher | Win 10 21H2 |
| 13 | LES-LT-013 | 10.1.60.13 | Birgit Hansson | bhansson | LES-01 | KG Aide (room LES-01) | Win 10 21H2 |
| 14 | LES-LT-014 | 10.1.60.14 | Sven Johansson | sjohansson | LES-02 | KG Aide (room LES-02) | Win 10 21H2 |
| 15 | LES-LT-015 | 10.1.60.15 | Kerstin Magnusson | kmagnusson | LES-13 | Special Education teacher | |
| 16 | LES-LT-016 | 10.1.60.16 | Bo Andersson | bandersson | LES-14 | Title 1 Reading Specialist | |
| 17 | LES-LT-017 | 10.1.60.17 | Rut Eriksson | reriksson | LES-15 | Music | |
| 18 | LES-LT-018 | 10.1.60.18 | Hilding Persson | hpersson | LES-16 | Art | |
| 19 | LES-LT-019 | 10.1.60.19 | Ulla Gustafsson | ugustafsson | LES-GYM | PE teacher | |
| 20 | LES-LT-020 | 10.1.60.20 | Folke Larsson | flarsson | LES-13 | SPED Aide | Win 10 21H2 |
| 21 | LES-LT-021 | 10.1.60.21 | Sigrid Pettersson | spettersson2 | LES-LIB | Librarian | |
| 22 | LES-LT-022 | 10.1.60.22 | James Park | jpark | LES-ADMIN | Principal | |
| 23 | LES-LT-023 | 10.1.60.23 | Viola Lindberg | vlindberg | LES-LOBBY | Secretary | Win 10 21H2 |
| 24 | LES-LT-024 | 10.1.60.24 | Alrik Bergman | abergman | LES-NURSE | School Nurse | |
| 25 | LES-LT-025 | 10.1.60.25 | Elvi Nordgren | enordgren | LES-COUNS | School Counselor | |
| 26 | LES-LT-026 | 10.1.60.26 | Torsten Engstrom | tengstrom | LES-CAF | Food Service Manager | Win 10 21H2 |
| 27 | LES-LT-027 | 10.1.60.27 | Hulda Sundstrom | hsundstrom | various | Paraeducator — SPED | |
| 28 | LES-LT-028 | 10.1.60.28 | Ivar Hallgren | ihallgren | various | Paraeducator — 1:1 Aide | |
| 29 | LES-LT-029 | 10.1.60.29 | Ester Wahlberg | ewahlberg | various | Paraeducator | Win 10 21H2 |
| 30 | LES-LT-030 | 10.1.60.30 | Per Hedlund | phedlund | LES-LIB | Library Aide | |
| 31 | LES-LT-031 | 10.1.60.31 | Gerda Linden | glinden | LES-LOBBY | Front Office Aide | Win 10 21H2 |
| 32 | LES-LT-032 | 10.1.60.32 | Ragnar Forsberg | rforsberg | LES-14 | Title I Aide | |
| 33 | LES-LT-033 | 10.1.60.33 | Ebba Ekman | eekman | various | Paraeducator — ELL | Win 10 21H2 |
| — | LES-LT-034 | 10.1.60.34 | *(PENDING)* | — | — | — | [PENDING] |
| — | LES-LT-035 | 10.1.60.35 | *(PENDING)* | — | — | — | [PENDING] |
| — | LES-LT-036 | 10.1.60.36 | *(PENDING)* | — | — | — | [PENDING] |
| — | LES-LT-037 | 10.1.60.37 | *(PENDING)* | — | — | — | [PENDING] |
| — | LES-LT-038 | 10.1.60.38 | *(PENDING)* | — | — | — | [PENDING] |
| — | LES-LT-039 | 10.1.60.39 | *(PENDING)* | — | — | — | [PENDING] |
| — | LES-LT-040 | 10.1.60.40 | *(PENDING)* | — | — | — | [PENDING] |

---

### 3.7 Orchard Hill Elementary (OHES) — 18 enrolled + 20 pending = 38 total

IP range: 10.1.70.1 – 10.1.70.38

*Note: OHES is the newest school (2005 construction). Several staff positions were posted late and are pending new-hire onboarding. The 18 enrolled staff are the core permanent teachers and admin in place on day 1.*

| # | Hostname | IP | Full Name | Username | Room | Role | Notes |
|---|----------|----|-----------|----------|------|------|-------|
| 1 | OHES-LT-001 | 10.1.70.1 | Helga Thorvaldsen | hthorvaldsen | OHES-01 | Kindergarten A teacher | |
| 2 | OHES-LT-002 | 10.1.70.2 | Olaf Christiansson | ochristiansson | OHES-02 | Kindergarten B teacher | |
| 3 | OHES-LT-003 | 10.1.70.3 | Sigrid Halvorsen | shalvorsen | OHES-03 | Grade 1A teacher | |
| 4 | OHES-LT-004 | 10.1.70.4 | Bjarne Mathiesen | bmathiesen | OHES-04 | Grade 1B teacher | |
| 5 | OHES-LT-005 | 10.1.70.5 | Ragnhild Clausen | rclausen | OHES-05 | Grade 2A teacher | |
| 6 | OHES-LT-006 | 10.1.70.6 | Torbjorn Hansen | thansen2 | OHES-06 | Grade 2B teacher | |
| 7 | OHES-LT-007 | 10.1.70.7 | Gudrun Pedersen | gpedersen | OHES-07 | Grade 3A teacher | |
| 8 | OHES-LT-008 | 10.1.70.8 | Asbjorn Nielsen | anielsen | OHES-08 | Grade 3B teacher | |
| 9 | OHES-LT-009 | 10.1.70.9 | Aud Andersen2 | aandersen2 | OHES-09 | Grade 4A teacher | |
| 10 | OHES-LT-010 | 10.1.70.10 | Gunhild Isaksen | gisaksen | OHES-10 | Grade 4B teacher | |
| 11 | OHES-LT-011 | 10.1.70.11 | Leif Kristoffersen | lkristoffersen | OHES-11 | Grade 5A teacher | |
| 12 | OHES-LT-012 | 10.1.70.12 | Borghild Jacobsen | bjacobsen | OHES-12 | Grade 5B teacher | |
| 13 | OHES-LT-013 | 10.1.70.13 | Trygve Eriksen2 | teriksen2 | OHES-13 | Special Education teacher | |
| 14 | OHES-LT-014 | 10.1.70.14 | Marit Larsen2 | mlarsen | OHES-14 | Title I teacher | |
| 15 | OHES-LT-015 | 10.1.70.15 | Halvard Olsen2 | holsen | OHES-LIB | Librarian | |
| 16 | OHES-LT-016 | 10.1.70.16 | Karen Nguyen | knguyen | OHES-ADMIN | Principal | |
| 17 | OHES-LT-017 | 10.1.70.17 | Ingeborg Dahl | idahl | OHES-LOBBY | Secretary | Win 10 21H2 |
| 18 | OHES-LT-018 | 10.1.70.18 | Rolf Aasen | raasen | OHES-NURSE | School Nurse | |
| — | OHES-LT-019 | 10.1.70.19 | *(PENDING — Counselor)* | — | OHES-COUNS | School Counselor | [PENDING] |
| — | OHES-LT-020 | 10.1.70.20 | *(PENDING — Music)* | — | OHES-15 | Music teacher | [PENDING] |
| — | OHES-LT-021 | 10.1.70.21 | *(PENDING — PE)* | — | OHES-GYM | PE teacher | [PENDING] |
| — | OHES-LT-022 | 10.1.70.22 | *(PENDING — KG Aide)* | — | OHES-01 | KG Aide | [PENDING] |
| — | OHES-LT-023 | 10.1.70.23 | *(PENDING — KG Aide)* | — | OHES-02 | KG Aide | [PENDING] |
| — | OHES-LT-024 | 10.1.70.24 | *(PENDING — SPED Aide)* | — | OHES-13 | SPED Aide | [PENDING] |
| — | OHES-LT-025 | 10.1.70.25 | *(PENDING)* | — | — | Paraeducator | [PENDING] |
| — | OHES-LT-026 | 10.1.70.26 | *(PENDING)* | — | — | Paraeducator | [PENDING] |
| — | OHES-LT-027 | 10.1.70.27 | *(PENDING)* | — | — | Paraeducator | [PENDING] |
| — | OHES-LT-028 | 10.1.70.28 | *(PENDING)* | — | — | Paraeducator | [PENDING] |
| — | OHES-LT-029 | 10.1.70.29 | *(PENDING)* | — | — | Paraeducator | [PENDING] |
| — | OHES-LT-030 | 10.1.70.30 | *(PENDING)* | — | — | Paraeducator | [PENDING] |
| — | OHES-LT-031 | 10.1.70.31 | *(PENDING)* | — | — | Paraeducator | [PENDING] |
| — | OHES-LT-032 | 10.1.70.32 | *(PENDING)* | — | — | Paraeducator — 1:1 | [PENDING] |
| — | OHES-LT-033 | 10.1.70.33 | *(PENDING)* | — | — | Paraeducator — 1:1 | [PENDING] |
| — | OHES-LT-034 | 10.1.70.34 | *(PENDING)* | — | — | Library Aide | [PENDING] |
| — | OHES-LT-035 | 10.1.70.35 | *(PENDING)* | — | — | Food Service | [PENDING] |
| — | OHES-LT-036 | 10.1.70.36 | *(PENDING)* | — | — | Food Service | [PENDING] |
| — | OHES-LT-037 | 10.1.70.37 | *(PENDING)* | — | — | Front Office Aide | [PENDING] |
| — | OHES-LT-038 | 10.1.70.38 | *(PENDING)* | — | — | Custodial Liaison | [PENDING] |

---

## Section 4: Student Chromebooks (1,800 devices)

**Convention:** `{SITE}-CB-{NNNN}` — site prefix + "CB" + 4-digit zero-padded number.
**Serial (simulated):** `CF{SITE}CB{NNNN}` (e.g., `CFCFHSCB0001`)
**IP:** Site student subnet, sequential (CFHS-CB-0001 = 10.2.20.1, etc.)
**OS:** ChromeOS — auto-updates, zero CVEs, never patched manually.
**Chrome Management:** All 1,800 tracked in Google Workspace Admin Console under OU `/Chromebooks/{Site}`.

Chromebook programs:
- **CFHS, CFMS, PJHS:** 1:1 program — each student assigned their own device, carries it to class. No physical carts; devices go home. Organized by grade cohort.
- **HES, LES, OHES:** Shared cart program — devices are numbered by cart assignment, stay at school overnight, rotate between classrooms.

---

### 4.1 Cedar Falls High School — 600 Chromebooks

`CFHS-CB-0001` – `CFHS-CB-0600` | IP: 10.2.20.1 – 10.2.20.254 + 10.2.21.1 – 10.2.21.90

| Grade | Cohort | Device Range | Count | Assignment |
|-------|--------|-------------|-------|------------|
| 9th Grade | Freshmen | CFHS-CB-0001 – CFHS-CB-0150 | 150 | 1:1 assigned to individual students; go home nightly |
| 10th Grade | Sophomores | CFHS-CB-0151 – CFHS-CB-0300 | 150 | 1:1 assigned |
| 11th Grade | Juniors | CFHS-CB-0301 – CFHS-CB-0450 | 150 | 1:1 assigned |
| 12th Grade | Seniors | CFHS-CB-0451 – CFHS-CB-0600 | 150 | 1:1 assigned |

*Library media stations (20 CBs from the pool) — CFHS-CB-0581 – CFHS-CB-0600 are designated library/media center loaners; kept onsite.*

---

### 4.2 Cedar Falls Middle School — 400 Chromebooks

`CFMS-CB-0001` – `CFMS-CB-0400` | IP: 10.2.30.1 – 10.2.30.254 + 10.2.31.1 – 10.2.31.146

| Grade | Cohort | Device Range | Count | Assignment |
|-------|--------|-------------|-------|------------|
| 6th Grade | | CFMS-CB-0001 – CFMS-CB-0133 | 133 | 1:1 assigned |
| 7th Grade | | CFMS-CB-0134 – CFMS-CB-0267 | 134 | 1:1 assigned |
| 8th Grade | | CFMS-CB-0268 – CFMS-CB-0400 | 133 | 1:1 assigned |

*Library stations: CFMS-CB-0389 – CFMS-CB-0400 (12 CBs) kept at CFMS-LIB.*

---

### 4.3 Peet Junior High — 310 Chromebooks

`PJHS-CB-0001` – `PJHS-CB-0310` | IP: 10.2.40.1 – 10.2.40.254 + 10.2.41.1 – 10.2.41.56

| Grade | Cohort | Device Range | Count | Assignment |
|-------|--------|-------------|-------|------------|
| 7th Grade | | PJHS-CB-0001 – PJHS-CB-0155 | 155 | 1:1 assigned |
| 8th Grade | | PJHS-CB-0156 – PJHS-CB-0310 | 155 | 1:1 assigned |

*Library stations: PJHS-CB-0301 – PJHS-CB-0310 (10 CBs) kept at PJHS-LIB.*

---

### 4.4 Hansen Elementary — 160 Chromebooks

`HES-CB-0001` – `HES-CB-0160` | IP: 10.2.50.1 – 10.2.50.160

Shared cart program — 8 carts of 20 Chromebooks each. One cart shared per two adjacent classrooms.

| Cart | Assigned Rooms | Device Range | Count | Cart Location |
|------|---------------|-------------|-------|---------------|
| HES-CART-01 | HES-01 (KG A) + HES-02 (KG B) | HES-CB-0001 – HES-CB-0020 | 20 | HES-01/02 corridor |
| HES-CART-02 | HES-03 (Gr1 A) + HES-04 (Gr1 B) | HES-CB-0021 – HES-CB-0040 | 20 | HES-03/04 corridor |
| HES-CART-03 | HES-05 (Gr2 A) + HES-06 (Gr2 B) | HES-CB-0041 – HES-CB-0060 | 20 | HES-05/06 corridor |
| HES-CART-04 | HES-07 (Gr3 A) + HES-08 (Gr3 B) | HES-CB-0061 – HES-CB-0080 | 20 | HES-07/08 corridor |
| HES-CART-05 | HES-09 (Gr4 A) + HES-10 (Gr4 B) | HES-CB-0081 – HES-CB-0100 | 20 | HES-09/10 corridor |
| HES-CART-06 | HES-11 (Gr5 A) + HES-12 (Gr5 B) | HES-CB-0101 – HES-CB-0120 | 20 | HES-11/12 corridor |
| HES-CART-07 | HES-LIB (library stations) | HES-CB-0121 – HES-CB-0140 | 20 | HES-LIB charging shelf |
| HES-CART-08 | Floating / Title I / SPED | HES-CB-0141 – HES-CB-0160 | 20 | HES-14 (Title I room) |

---

### 4.5 Lincoln Elementary — 160 Chromebooks

`LES-CB-0001` – `LES-CB-0160` | IP: 10.2.60.1 – 10.2.60.160

Shared cart program — same structure as HES, 8 carts of 20.

| Cart | Assigned Rooms | Device Range | Count | Cart Location |
|------|---------------|-------------|-------|---------------|
| LES-CART-01 | LES-01 (KG A) + LES-02 (KG B) | LES-CB-0001 – LES-CB-0020 | 20 | LES-01/02 corridor |
| LES-CART-02 | LES-03 (Gr1 A) + LES-04 (Gr1 B) | LES-CB-0021 – LES-CB-0040 | 20 | LES-03/04 corridor |
| LES-CART-03 | LES-05 (Gr2 A) + LES-06 (Gr2 B) | LES-CB-0041 – LES-CB-0060 | 20 | LES-05/06 corridor |
| LES-CART-04 | LES-07 (Gr3 A) + LES-08 (Gr3 B) | LES-CB-0061 – LES-CB-0080 | 20 | LES-07/08 corridor |
| LES-CART-05 | LES-09 (Gr4 A) + LES-10 (Gr4 B) | LES-CB-0081 – LES-CB-0100 | 20 | LES-09/10 corridor |
| LES-CART-06 | LES-11 (Gr5 A) + LES-12 (Gr5 B) | LES-CB-0101 – LES-CB-0120 | 20 | LES-11/12 corridor |
| LES-CART-07 | LES-LIB (library stations) | LES-CB-0121 – LES-CB-0140 | 20 | LES-LIB charging shelf |
| LES-CART-08 | Floating / Title I / SPED | LES-CB-0141 – LES-CB-0160 | 20 | LES-14 (Title I room) |

---

### 4.6 Orchard Hill Elementary — 170 Chromebooks

`OHES-CB-0001` – `OHES-CB-0170` | IP: 10.2.70.1 – 10.2.70.170

OHES is the newest school with better cart storage — slightly larger carts (28 CBs each).

| Cart | Assigned Rooms | Device Range | Count | Cart Location |
|------|---------------|-------------|-------|---------------|
| OHES-CART-01 | OHES-01 (KG A) + OHES-02 (KG B) | OHES-CB-0001 – OHES-CB-0028 | 28 | OHES-01/02 corridor |
| OHES-CART-02 | OHES-03 (Gr1 A) + OHES-04 (Gr1 B) | OHES-CB-0029 – OHES-CB-0056 | 28 | OHES-03/04 corridor |
| OHES-CART-03 | OHES-05 (Gr2 A) + OHES-06 (Gr2 B) | OHES-CB-0057 – OHES-CB-0084 | 28 | OHES-05/06 corridor |
| OHES-CART-04 | OHES-07 (Gr3 A) + OHES-08 (Gr3 B) | OHES-CB-0085 – OHES-CB-0112 | 28 | OHES-07/08 corridor |
| OHES-CART-05 | OHES-09 (Gr4 A) + OHES-10 (Gr4 B) | OHES-CB-0113 – OHES-CB-0140 | 28 | OHES-09/10 corridor |
| OHES-CART-06 | OHES-11 (Gr5 A) + OHES-12 (Gr5 B) | OHES-CB-0141 – OHES-CB-0148 | 8 | OHES-11/12 corridor |
| OHES-CART-07 | OHES-LIB (library stations) | OHES-CB-0149 – OHES-CB-0170 | 22 | OHES-LIB charging shelf |

---

## Section 5: Key Service Accounts (AD — always present)

These Active Directory accounts are permanent and appear in every AD users export. They do not have physical devices.

| SAM Account | Display Name | Role | Groups | Notes |
|-------------|-------------|------|--------|-------|
| `jdoe` | John Doe | IT Director | Domain Admins, Enterprise Admins, IT-Staff | DO-LT-001 |
| `mwilson` | Mary Wilson | IT Technician | Domain Admins, IT-Staff | DO-LT-002 |
| `superintendent` | Susan Larsen | Superintendent | District-Leadership, All-Staff | DO-LT-003; SAM = `superintendent` |
| `principal.cfhs` | David Kim | CFHS Principal | Building-Principals, All-Staff | CFHS-LT-016; also has SAM `dkim` |
| `svc.powerschool` | PowerSchool Service | Service Account | SIS-Admins, Domain Users | Runs SIS integration; high-privilege; no human user |
| `svc.backup` | Veeam Backup Service | Service Account | Backup-Operators, Domain Users | Backup jobs; accesses all servers nightly |

---

## Section 6: Summary Verification

| Category | Count | Verify |
|----------|-------|--------|
| Servers | 8 | dc01, dc02, sis01, fs01, mail01, backup01, print01, app01 |
| Meraki (MX) | 2 | DO-MX-01, DO-MX-02 |
| Meraki (Switches) | 15 | 3 DO + 4 CFHS + 3 CFMS + 2 PJHS + 1 HES + 1 LES + 1 OHES |
| Meraki (APs) | 32 | 4 DO + 8 CFHS + 6 CFMS + 5 PJHS + 3 HES + 3 LES + 3 OHES |
| **Total Meraki** | **49** | ✓ |
| Staff laptops — DO | 45 | 38 enrolled + 7 pending |
| Staff laptops — CFHS | 95 | 82 enrolled + 13 pending |
| Staff laptops — CFMS | 65 | 58 enrolled + 7 pending |
| Staff laptops — PJHS | 55 | 49 enrolled + 6 pending |
| Staff laptops — HES | 42 | 42 enrolled + 0 pending |
| Staff laptops — LES | 40 | 33 enrolled + 7 pending |
| Staff laptops — OHES | 38 | 18 enrolled + 20 pending |
| **Total staff laptops** | **380** | **320 enrolled on 2025-08-01; 60 pending** ✓ |
| Chromebooks — CFHS | 600 | CFHS-CB-0001 – CFHS-CB-0600 |
| Chromebooks — CFMS | 400 | CFMS-CB-0001 – CFMS-CB-0400 |
| Chromebooks — PJHS | 310 | PJHS-CB-0001 – PJHS-CB-0310 |
| Chromebooks — HES | 160 | HES-CB-0001 – HES-CB-0160 |
| Chromebooks — LES | 160 | LES-CB-0001 – LES-CB-0160 |
| Chromebooks — OHES | 170 | OHES-CB-0001 – OHES-CB-0170 |
| **Total Chromebooks** | **1,800** | ✓ |
| **TOTAL MANAGED DEVICES** | **2,137** | 8 servers + 49 Meraki + 380 laptops + 1,800 CBs |

---

## Section 7: Permanent Security Fixtures

These three combinations are hardcoded into every simulation cycle. They must appear in every daily scan output.

| Device | CVE / Alert | CVSS | Drives Attack Path | Why Never Patched |
|--------|-------------|------|--------------------|-------------------|
| `sis01.cedarfalls.k12.ia.us` | CVE-2023-46604 (Apache ActiveMQ RCE) | 9.8 | AP-K12-002, AP-K12-003 | PowerSchool upgrade deferred 18 months; IT Director afraid to break SIS during the year |
| `HES-LT-042` (Margaret Olson) | CVE-2023-23397 (Outlook NTLM relay) | 9.8 | AP-K12-001 | Rarely connects to network; Intune patch push misses her every cycle; uses Office 2016 desktop |
| `print01.cedarfalls.k12.ia.us` | CVE-2021-1675 (PrintNightmare) | 8.8 | AP-K12-005 | Legacy Windows Server 2016 box predating current IT Director; nobody willing to touch print services |
| `CFHS-LT-042` (Kevin Park) | T1071 C2 beacon (Sentinel alert) | — | AP-K12-001 | Active C2 beacon post-phishing May 2025; IT team treats it as a false positive; no incident response |
| Student VLAN → Server VLAN port 445 | Network misconfiguration | — | AP-K12-008 | Flat network; Meraki VLAN ACL was never configured; IT Director knows but hasn't scheduled the change |
