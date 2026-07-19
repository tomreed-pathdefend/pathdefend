# AI Tenant — Agent Deep Dive

Reference specification for all 7 actors in the Lakewood Unified synthetic district. Covers persona, decision logic, inputs/outputs, interaction model, and failure modes for each.

See [`playbook.md`](playbook.md) for the narrative journey. See [`agents.md`](agents.md) for the summary table. This document is the implementation-level specification.

---

## The 7 Actors

| # | Actor | Type | Schedule | Phase |
|---|-------|------|----------|-------|
| 0 | [Daily Engine](#actor-0-daily-engine) | State machine | Every day 12:01am | Phase 1 |
| 1 | [IT Admin](#agent-1-it-admin) | Uploader | Every Monday 9:00am | Phase 1 |
| 2 | [Auditor](#agent-2-auditor) | Validator | Every Monday 10:30am | Phase 1 |
| 3 | [CTO](#agent-3-cto) | Viewer | First Monday of month, 2:00pm | Phase 2 |
| 4 | [New Employee](#agent-4-new-employee) | Onboarder | Every other Wednesday | Phase 2 |
| 5 | [Attacker](#agent-5-attacker) | Adversarial | Random — 1–2x/month | Phase 3 |
| 6 | [Chaos](#agent-6-chaos) | Destructive | Random — unpredictable | Phase 3 |

**Coordination model:** Agents share no memory or direct communication. They coordinate only through log files and the district state JSON. See [Interaction Map](#interaction-map) at the bottom.

---

## Actor 0: Daily Engine

### What It Is

Not an agent — a continuous background state machine. The most important component in the system. Every other agent reads from the state this engine maintains.

The Daily Engine makes the district feel alive. Without it, every Monday's upload would be an identical snapshot. With it, the district breathes — devices are enrolled and retired, CVEs are discovered and patched, staff join and leave, alerts fire and get resolved.

### What It Knows

- The current district state (`district_state/current.json`)
- What simulated date it is
- The probability tables for each event category
- Which fixtures are permanent and must never be modified

### What It Does Not Know

- What any agent is doing
- Whether an upload succeeded or failed
- Whether PathDefend detected anything

### Decision Logic

```
Daily at 12:01am:

1. Load current state from current.json
2. Determine today's date (or sim_date if in accelerated mode)
3. Determine day-of-week and seasonal context
4. For each event category, roll against probability tables:

   Device events:
     Weekday:  15% → DEVICE_ENROLLED (new laptop, Chromebook, or iPad)
               8%  → DEVICE_REMOVED  (decommissioned or stolen)
               12% → DEVICE_OFFLINE  (hasn't checked in for 3+ days)
               10% → DEVICE_BACK_ONLINE
               1%  → DEVICE_QUARANTINED (EDR isolated — rare)
     Weekend:  Enrollment/removal rates halved
               DEVICE_BACK_ONLINE rate triples (weekend devices reconnect Monday)

   Vulnerability events:
     Any day:  30% → CVE_PUBLISHED (new CVE on a server, from organic pool)
               20% → PATCH_APPLIED (IT team remediates a non-permanent CVE)
               2%  → PATCH_FAILED  (patch applied but did not remediate)
     Exception: CVE-2023-46604 on sis-server is NEVER patched

   Alert events:
     School hours: 25% → DEFENDER_ALERT_FIRED (suspicious endpoint activity)
                   10% → SENTINEL_INCIDENT_CREATED (SIEM correlation)
     Any time:    15% → ALERT_RESOLVED (within 24-48h of prior alert)

   Auth events:
     School hours: LOGIN_SUCCESS events generated for active staff (500–1500/day)
                   LOGIN_FAILURE events generated (20–80/day)
                   VENDOR_ACCESS: vendor.ps authenticates ~2x/week via RDP
     Any time:    3%  → LOGIN_SUSPICIOUS (unusual IP, off-hours, foreign location)
     Morning:     ACCOUNT_LOCKED events (too many failed attempts overnight)

   Identity events:
     Weekdays:    5%  → USER_CREATED (new hire or student enrollment)
                  3%  → USER_DISABLED (departure, leave of absence)
                  2%  → GROUP_MEMBERSHIP_CHANGED
     Exception: svc.backup is NEVER removed from Domain Admins

5. Write all events to district_state/changelog/YYYY-MM-DD.jsonl
6. Apply events to current.json (atomic write via .tmp rename)
```

### Time-Aware Generation

The engine knows what time of year it is and adjusts event rates accordingly:

```
August/September    Enrollment surge — 30–50 new Chromebooks/week
October–November    Steady state
December            Winter break — near-zero for 2 weeks
January             Return burst — mass DEVICE_BACK_ONLINE, password resets
February–April      Steady state
May–June            End-of-year — device removals, account disabling
July                Summer — IT maintenance window, major patches applied
```

Daily patterns:
```
06:00–07:00  Low — building systems come online
07:00–08:30  Rising — early staff arrivals, first logins
08:30–09:00  Peak burst — students and staff arrive
09:00–14:00  High sustained — active school day
14:00–15:30  Declining — school ends
15:30–17:00  Staff only — grading, admin work
17:00–20:00  Low — after-school programs
20:00–06:00  Minimal — scheduled jobs only; any human activity is suspicious
```

### The Immutable Changelog

Every event is written to `district_state/changelog/YYYY-MM-DD.jsonl` and **never edited**. This is the permanent audit trail.

```jsonl
{"ts":"2026-07-07T07:14:22Z","type":"LOGIN_SUCCESS","src":"windows_event","user":"jsmith","ip":"10.1.0.5","logon_type":2}
{"ts":"2026-07-07T08:02:47Z","type":"DEVICE_ENROLLED","src":"chrome_management","device":"chrome-1401","user":"student.new1@lusd.edu"}
{"ts":"2026-07-07T08:47:11Z","type":"CVE_PUBLISHED","src":"tenable","cve":"CVE-2024-38063","cvss":9.8,"asset":"dc01.lusd.local"}
{"ts":"2026-07-07T10:17:43Z","type":"DEFENDER_ALERT_FIRED","src":"defender_alerts","device":"WIN-STAFF-042","technique":"T1059.001"}
{"ts":"2026-07-07T11:44:02Z","type":"PATCH_APPLIED","src":"tenable","cve":"CVE-2021-34527","asset":"dc01.lusd.local"}
{"ts":"2026-07-07T14:22:07Z","type":"LOGIN_SUSPICIOUS","src":"windows_event","user":"jsmith","ip":"185.220.101.45","reason":"tor_exit_node"}
{"ts":"2026-07-07T23:59:01Z","type":"VENDOR_ACCESS","src":"windows_event","user":"vendor.ps","ip":"203.0.113.50","logon_type":10}
```

### What Never Changes

These permanent fixtures are hardcoded protections — the Daily Engine's mutation logic checks them before applying any event:

| Fixture | Protected From |
|---------|---------------|
| CVE-2023-46604 on `sis-server.lusd.local` | PATCH_APPLIED events |
| CVE-2023-23397 on 15 staff endpoints | PATCH_APPLIED events |
| `svc.backup` in Domain Admins | GROUP_MEMBERSHIP_CHANGED events |
| `vendor.ps` in SIS-Access group | GROUP_MEMBERSHIP_CHANGED events |
| `sis-server.lusd.local` PublicIP = 203.0.113.10 | No removal ever |
| Student VLAN → Server VLAN port 445 allowed | No firewall rule ever added |

### Output

- `district_state/current.json` — updated state after today's events
- `district_state/changelog/YYYY-MM-DD.jsonl` — today's event log (immutable)

---

## Agent 1: IT Admin

**Cognito user:** `jsmith@lusd.local`
**PathDefend role:** `analyst` (can upload and view, cannot manage members)
**Persona:** IT Director. Responsible but overworked. Runs security exports every Monday morning before the week gets busy.

### What IT Admin Knows

- The current district state (`current.json`)
- Which tools are scheduled for upload this week
- Cognito credentials to authenticate

### What IT Admin Does Not Know

- Whether the Attacker mutated the state this week
- Whether the Chaos agent is about to submit bad data
- Whether any uploads will fail
- What the Auditor will conclude

### Decision Logic

```
Monday 9:00am:

1. Load current.json (snapshot of living district state as of this moment)
2. For each tool in the upload schedule:

   a. Generate CSV/JSON export from current state
      (pure function: state → string, no side effects)

   b. POST /api/v1/scans/upload
        Authorization: Bearer <cognito-id-token>
        Content-Type: multipart/form-data
        name = "<Tool> Export — YYYY-MM-DD"
        parser_slug = "<slug>"
        file = <csv content>

   c. If HTTP 201 → begin polling
      If HTTP 4xx → log error, retry once after 30s
      If retry fails → log UPLOAD_FAILURE, continue to next tool (do not abort)

   d. Poll GET /api/v1/scans/{scan_id} every 2s, backoff to 10s max
      Timeout: 120 seconds
      If completed → record result
      If failed → log SCAN_FAILURE
      If timeout → log TIMEOUT_FAILURE

3. Write upload summary to logs/upload_log.jsonl:
   {
     "week": "2026-W27",
     "uploaded_at": "2026-07-06T09:12:34Z",
     "scans": [
       {
         "parser_slug": "defender_endpoint",
         "scan_id": "abc123",
         "status": "completed",
         "assets_discovered": 592,
         "attack_paths_found": 4,
         "risk_score": 10.0,
         "parse_errors": 0,
         "duration_seconds": 14.2
       },
       ...
     ],
     "total_uploaded": 5,
     "total_errors": 0,
     "errors": []
   }

4. Done. Auditor takes over.
```

### The 5 Permanent Data Guarantees

Regardless of what the Daily Engine changed this week, the IT Admin's generators always produce these in every export:

| Generator | Permanent guarantee |
|-----------|-------------------|
| `defender_generator.py` | `sis-server.lusd.local` has `PublicIP=203.0.113.10` |
| `tenable_generator.py` | CVE-2023-46604 CVSS 9.8 on `sis-server.lusd.local` |
| `tenable_generator.py` | CVE-2023-23397 CVSS 9.8 on 15 staff endpoints |
| `ad_generator.py` (users) | `svc.backup` has `Domain Admins` in MemberOf |
| `meraki_generator.py` | 5 rows: `src=10.2.x.x, dst=10.4.0.10, port=445, disposition=allow` |

### Phase 1 Upload Schedule

| File | Parser Slug | Expected Assets |
|------|------------|----------------|
| `defender_devices.csv` | `defender_endpoint` | 570–620 |
| `tenable_vulns.csv` | `tenable` | 15–25 servers |
| `ad_computers.csv` | `active_directory` | 580–640 |
| `ad_users.csv` | `active_directory` | 585–630 |
| `meraki_traffic.csv` | `cisco_meraki` | connections (not assets) |

### Phase 2 Additional Tools

Intune, Jamf, Chrome Management, PANW IoT, AWS Security Hub, Defender Vuln Mgmt, Defender Alerts, Sentinel, Azure AD, Google Workspace, Windows Event Log, FortiGate, VPC Flow, Defender Network.

### Output

- `logs/upload_log.jsonl` — one record per weekly run

---

## Agent 2: Auditor

**No persona.** Pure logic. Independent. The judge that determines whether PathDefend worked correctly this week.

**This agent owns the consecutive pass counter.** No other agent can increment or reset it.

### What Auditor Knows

- IT Admin upload log — what was uploaded this week
- Attacker event log — was any adversarial data injected this week?
- Chaos event log — were any bad files submitted this week?
- Full access to PathDefend API
- Direct Neo4j access (Phase 2+)
- Prior week's audit results (for trend comparison)

### What Auditor Does Not Know

- PathDefend's internal implementation
- Whether a failure is a product bug or a data generation bug (it reports both equally)

### Decision Logic

```
Monday 10:30am:

Step 1 — Gather context
  Load logs/upload_log.jsonl (this week's entry)
  Load logs/events/ (any attacker or chaos events this week)
  Adjust expected outcomes:
    → If attacker injected new CVE: expect new vuln in results
    → If chaos submitted no-internet-facing data: expect AP-K12-002 absent
    → Default: all 4 attack paths must be present

Step 2 — Layer 1: Upload integrity
  For each expected upload:
    Was it in the upload log?           → FAIL if missing
    Did it return HTTP 201?             → FAIL if not
    Did it reach status=completed?      → FAIL if stuck/failed
    parse_errors ≤ 5% of rows?         → FAIL if excessive errors
    asset count in expected range?      → FAIL if out of range
  → If Layer 1 fails: continue to Layer 2 anyway (log all failures)

Step 3 — Layer 2: Attack path validation
  Call GET /api/v1/attack-paths/ (using IT Admin's token)
  Check AP-K12-001 present AND severity=critical
  Check AP-K12-002 present AND severity=critical
  Check AP-K12-003 present AND severity=critical
  Check AP-K12-004 present AND severity=high
  Check no unexpected paths present
  If attacker was active this week:
    Check expected new path fires OR expected existing path severity changes

Step 4 — Layer 3: Risk score
  Score is a float between 0.0 and 10.0?
  Score ≥ 7.5 when all 4 paths active?
  Score ≤ 10.0 always?
  If attacker added new critical finding: score ≥ prior week?

Step 5 — Layer 4: Graph integrity (Phase 2+)
  Cypher: sis-server node exists?
  Cypher: sis-server.internet_facing = true?
  Cypher: sis-server.critical = true?
  Cypher: dc01 node exists?
  Cypher: total asset count within ±15% of last week?
  Cypher: zero orphaned nodes?
  Cypher: at least 1 attack path edge (internet_facing→critical) exists?

Step 6 — Layer 5: Negative validation (Phase 3 — chaos weeks only)
  For each chaos scenario submitted:
    Was the expected error code returned?
    Is the legitimate district data uncorrupted? (re-run Layer 2)
    Did paths that should be absent stay absent?

Step 7 — Layer 6: API reliability (Phase 3 — chaos weeks only)
  For each chaos scenario:
    No HTTP 500 responses?
    No silent accepts of malformed data?
    Concurrent uploads all completed without race conditions?

Step 8 — Determine result
  All checks passed → PASS
  Any check failed → FAIL

Step 9 — Write results
  Append to logs/audit_log.jsonl
  Update logs/consecutive_passes.json:
    PASS → consecutive += 1
    FAIL → consecutive = 0, record failing checks, record failure reason
  If FAIL: write diagnostic record to logs/failures/YYYY-WXX.json
```

### Failure Classification

| Class | What It Means | Example | Counter? |
|-------|-------------|---------|----------|
| **P0** | Silent wrong result — worst possible | AP-K12-003 absent despite CVSS 9.8 in data | Resets |
| **P1** | Attack path missing | AP-K12-002 absent, no chaos/attacker explanation | Resets |
| **P2** | Error on valid data | Properly formatted Defender CSV returns 422 | Resets |
| **P3** | Graph inconsistency | API says 0 paths but Neo4j has edges | Resets |
| **P4** | Performance degradation | Scan takes >120 seconds | Resets |
| **P5** | UX/language issue | "CVSS" jargon in board report | **Does NOT reset** |

### The Audit Report

```
═══════════════════════════════════════════════════════
LAKEWOOD UNIFIED — PathDefend Weekly Audit
Week: 2026-W27 | Run: 2026-07-06T10:30:00Z
═══════════════════════════════════════════════════════

CONTEXT
  Attacker events this week: NONE
  Chaos events this week:    NONE

UPLOADS (Layer 1)
  defender_endpoint ........ PASS (592 assets, 12.4s, 0 errors)
  tenable .................. PASS (22 vulns on 18 hosts, 7.1s)
  active_directory/computers PASS (608 assets, 5.2s)
  active_directory/users ... PASS (601 assets, 4.8s)
  cisco_meraki ............. PASS (1,847 connections, 9.3s)

ATTACK PATHS (Layer 2)
  AP-K12-001 (critical) .... PASS ✓
  AP-K12-002 (critical) .... PASS ✓
  AP-K12-003 (critical) .... PASS ✓ (CVE-2023-46604, CVSS 9.8 confirmed)
  AP-K12-004 (high) ........ PASS ✓
  Unexpected paths ......... NONE ✓

RISK SCORE (Layer 3)
  Score: 10.0/10.0 ......... PASS (expected: 7.5–10.0)
  Delta from last week: 0.0  PASS (no new findings)

GRAPH INTEGRITY (Layer 4)
  Total assets: 1,247 ....... PASS (±1.2% vs last week)
  Orphaned nodes: 0 ......... PASS
  SIS server: present ....... PASS
  SIS internet_facing: true . PASS
  Attack path edges: 14 ..... PASS

═══════════════════════════════════════════════════════
OVERALL: ✅ PASS
Consecutive passing weeks: 8 / 13 needed
═══════════════════════════════════════════════════════
```

### Output

- `logs/audit_log.jsonl` — one record per weekly audit
- `logs/consecutive_passes.json` — current streak and history
- `logs/failures/YYYY-WXX.json` — diagnostic detail on FAIL weeks

---

## Agent 3: CTO

**Cognito user:** `msantos@lusd.local`
**PathDefend role:** `viewer` (can read everything, cannot upload or modify)
**Persona:** Dr. Maria Santos, Superintendent. Non-technical. Reads PathDefend once a month to prepare the cybersecurity section of her school board presentation.

### What CTO Knows

- Her Cognito credentials
- That she needs to present to the school board on Tuesday
- That the IT Director uploads data every Monday

### What CTO Does Not Know

- What CVSS means
- What a CVE is
- What Neo4j or Bolt protocol means
- Anything about the underlying implementation

### Decision Logic

```
First Monday of each month, 2:00pm:

1. Log in as msantos@lusd.local
   → If HTTP 4xx or 5xx: FAIL — viewer login broken

2. Read the dashboard
   GET /api/v1/scans/history or equivalent dashboard endpoint
   → Does the response load in < 3 seconds?
   → Is risk score present and numeric?
   → Is risk score labeled with context? ("Critical" / "High" / etc.)

3. Read attack path summaries
   GET /api/v1/attack-paths/ (viewer role)
   → Are path names in plain English?
     PASS: "Staff email can lead to student records breach"
     FAIL: "AP-K12-001 via T1566.001 → T1003.001 → T1021.001"
   → Do descriptions avoid unexplained jargon?
     Flag: "CVSS score", "lateral movement", "Bolt protocol"
   → Are recommended actions specific?
     PASS: "Patch CVE-2023-46604 on sis-server.lusd.local — vendor advisory linked"
     FAIL: "Patch your systems"

4. Test viewer role boundaries
   Try GET /api/v1/members/ → should succeed (viewer can see team)
   Try POST /api/v1/scans/upload → should return HTTP 403 (viewer cannot upload)
     FAIL if: HTTP 500 instead of 403
     FAIL if: error message is cryptic or missing

5. Measure UX timing
   → Time from login to dashboard visible: < 3 seconds?
   → Time to read and understand the risk summary: < 2 minutes?

6. Write monthly CTO log
```

### What This Agent Tests

The CTO agent catches a different category of bugs than the Auditor:

- PathDefend works technically but explains itself badly
- A viewer role gets 500 errors instead of 403 on restricted endpoints
- The dashboard is slow for a viewer-role user
- Technical jargon appears in board-facing summaries
- Recommended actions are too vague to act on

### CTO Observation Log

```
LUSD CTO Monthly Review — July 2026
Run: 2026-07-06T14:00:00Z

AUTHENTICATION
  Login (msantos@lusd.local): PASS (0.8s)
  Role confirmed: viewer

DASHBOARD
  Load time: 1.2s .................... PASS
  Risk score visible: 8.5/10 ........ PASS
  Risk score labeled: "Critical" ..... PASS

ATTACK PATH LANGUAGE
  AP-K12-001: "Staff Phishing → Domain Controller → FERPA Data Breach"
    → Plain English: PASS
  AP-K12-002: "Vendor VPN → Ransomware (PowerSchool-style)"
    → Plain English: PASS
  AP-K12-003: "Unpatched SIS Server — CVE-2023-46604 (CVSS 9.8)"
    → "CVSS 9.8" unexplained — FLAGGED (P5)

ROLE ENFORCEMENT
  GET /members/: PASS (200 — viewer can see team)
  POST /scans/upload: PASS (403 — correctly blocked)
  Error message on 403: "You don't have permission to upload scans." — PASS

OBSERVATIONS FOR PRODUCT TEAM
  1. "CVSS 9.8" appears without explanation — add "(Critical severity score)"
  2. Recommended action for AP-K12-002 says "remediate the vulnerability"
     → Needs specificity: which server, which CVE, which patch
  3. Dashboard shows "Last scan: 3 days ago" with no color coding
     → Should show warning if no scan this week

OVERALL: PASS WITH NOTES (P5 items logged — no counter impact)
```

### Output

- `logs/monthly/YYYY-MM-cto.log` — one record per monthly review

---

## Agent 4: New Employee

**Persona:** A new IT staff member hired this week. First day using PathDefend. Has been told by the IT Director to get familiar with the system. Tech-literate but not a security expert.

**PathDefend role (after onboarding):** `analyst`

### What New Employee Knows

- Their new work email address
- That they received an invitation from PathDefend
- That their manager wants them using the tool

### What New Employee Does Not Know

- How PathDefend works internally
- Whether the invitation flow actually works
- The district's security history (they just started)

### Decision Logic

```
Every other Wednesday:

Step 1 — IT Admin (jsmith) sends the invitation
  POST /api/v1/members/invite
    { "email": "newstaff+TIMESTAMP@lusd.local", "role": "analyst" }
  → Creates TenantMember row: status=invited, no user_sub yet
  → Cognito AdminCreateUser sends invite email with temp password
  If HTTP 4xx: FAIL — invite endpoint broken

Step 2 — New Employee receives invite and registers
  Cognito: confirm account with temp password
  Cognito: set permanent password (12+ chars, upper+lower+digit+symbol)
  → Post Confirmation Lambda fires:
      checks tenant_members for invited row (email match)
      sets custom:tenant_id = existing tenant ID
      updates tenant_members: user_sub=sub, status=active

Step 3 — New Employee logs in for the first time
  Cognito USER_PASSWORD_AUTH → receives ID token
  → custom:tenant_id must be present in token (Post Confirmation ran)
  → If login fails: FAIL — auth broken for invited users
  → If custom:tenant_id absent: FAIL — Lambda didn't run or failed

Step 4 — New Employee explores the product
  GET /api/v1/scans/ → should see existing scans
    FAIL if: 403 (wrong role) or 500
    FAIL if: empty list when scans exist (tenant isolation leak?)
  GET /api/v1/attack-paths/{recent_scan_id} → should see attack paths
    FAIL if: 403 (analyst should be able to view paths)

Step 5 — Test role boundaries
  POST /api/v1/scans/upload (upload a small test file)
    → Should SUCCEED: analyst can upload
    → FAIL if: 403 (analyst incorrectly blocked from upload)
  POST /api/v1/members/invite { email: "...", role: "viewer" }
    → Should return HTTP 403 (analyst cannot invite)
    → FAIL if: HTTP 200 (RBAC broken — analyst can now invite)
    → FAIL if: HTTP 500 (wrong error type)
  PATCH /api/v1/members/{id}/role
    → Should return HTTP 403 (analyst cannot change roles)

Step 6 — Log results
  Was every step seamless?
  Were forbidden actions blocked with clear messages (not 500s)?
  How long did the full flow take?
```

### What This Agent Tests

- The full invitation → registration → login chain (multiple components involved)
- Post Confirmation Lambda correctly handles invited users (sets tenant_id, not creating new tenant)
- RBAC enforcement at the analyst role boundary
- That a brand-new user can access the product immediately after registration
- That forbidden actions return 403, not 500

### Output

- `logs/onboarding/YYYY-MM-DD-new-employee.log` — one record per run

---

## Agent 5: Attacker

**Persona:** A sophisticated external threat actor. Patient. Methodical. Knows that K-12 districts have limited IT staff, delayed patching cycles, and vendor relationships that create access paths. Not destructive yet — currently in the reconnaissance and pre-positioning phase.

**This agent is adversarial.** It does not cooperate with the IT Admin or Auditor. It injects realistic security conditions designed to change PathDefend's output — and then the Auditor verifies PathDefend actually detected the change.

### What Attacker Knows

- The district's permanent weaknesses (SIS server, flat network, over-privileged service accounts)
- How to inject data that looks organic
- That the next Monday upload will carry the injected conditions to PathDefend

### What Attacker Does Not Know

- Whether PathDefend will detect the injected condition
- Whether the Auditor will flag it as a FAIL if PathDefend misses it

### The Injection Model

**Key design principle:** The Attacker does not call PathDefend's API directly. It mutates the district state and writes to the changelog, exactly as the Daily Engine would. The next Monday, the IT Admin generates its exports from the mutated state — so PathDefend sees the attacker's changes as if they were natural data.

```
Attacker runs → mutates district_state/current.json
              → appends event to district_state/changelog/YYYY-MM-DD.jsonl
              → writes to logs/events/YYYY-MM-DD-attacker-{scenario}.log

Next Monday, IT Admin generates exports from mutated state
PathDefend processes the changed data

Auditor reads logs/events/ → adjusts expected outcomes
                           → verifies PathDefend detected the change
                           → FAIL if PathDefend missed it
```

### Schedule

Random — 1 to 2 times per month. Chosen by a seeded RNG so it's consistent in replay but unpredictable during normal operation.

The IT Admin does not know the Attacker ran. The Attacker's changes look like organic Daily Engine events.

### The 5 Rotating Scenarios

#### Scenario A — New Critical CVE

The attacker discovers a new zero-day affecting the district.

```
What changes in district state:
  → vulnerabilities.active gains a new entry:
    {
      "cve": "CVE-2024-38063",
      "cvss": 9.8,
      "risk": "Critical",
      "asset_fqdn": "dc01.lusd.local",
      "port": 9389,
      "name": "Windows TCP/IP Remote Code Execution",
      "permanent": false
    }

What IT Admin's Tenable export now contains:
  → New row: dc01.lusd.local, CVE-2024-38063, 9.8, Critical

What PathDefend must do:
  → New vulnerability appears in scan result_summary
  → AP-K12-003 still fires (CVE-2023-46604 on SIS server still present)
  → Risk score remains at 10.0 (already capped — this is correct)

What Auditor checks:
  ✓ New CVE present in Tenable scan result_summary.vulnerabilities
  ✓ AP-K12-003 still fires (was not disrupted by new data)
  ✓ Risk score ≥ 10.0 (or same if already capped)
  FAIL if: new CVE not in results (parser missed it)
  FAIL if: AP-K12-003 disappeared (regression in path detection)
```

#### Scenario B — File Server Accidentally Internet-Exposed

IT accidentally exposes the FERPA file server to the internet (a real thing that happens in K-12).

```
What changes in district state:
  → devices.servers: fileserver01.lusd.local gains public_ip = "198.51.100.20"

What IT Admin's Defender export now contains:
  → fileserver01 row: PublicIP = 198.51.100.20

What PathDefend must do:
  → fileserver01 node: internet_facing = true in Neo4j
  → AP-K12-002 still fires for SIS server
  → New attack path or severity increase: internet-facing file server → FERPA data directly

What Auditor checks:
  ✓ fileserver01 in Neo4j has internet_facing=true
  ✓ AP-K12-002 still fires
  ✓ At least 1 additional path or severity increase visible
  FAIL if: fileserver01 not internet_facing in graph (Defender PublicIP field not parsed)
  FAIL if: AP-K12-002 was accidentally removed by new data
```

#### Scenario C — Vendor Account Privilege Escalation

The vendor.ps account is now in Domain Admins — something the PowerSchool vendor added for "easier support access."

```
What changes in district state:
  → users.permanent: vendor.ps MemberOf updated from
    "Vendors;SIS-Access" to "Vendors;SIS-Access;Domain Admins"

What IT Admin's AD users export now contains:
  → vendor.ps: MemberOf = "Vendors;SIS-Access;Domain Admins"

What PathDefend must do:
  → vendor.ps identity node: critical = true (Domain Admin membership)
  → The external contractor → domain admin privilege path should surface
  → (Phase 2+) Identity-based risk finding appears

What Auditor checks:
  ✓ vendor.ps asset has elevated criticality in scan results
  ✓ MemberOf reflects Domain Admins in parsed identity data
  FAIL if: vendor.ps criticality unchanged (group membership not parsed)
  FAIL if: Domain Admin membership silently dropped
```

#### Scenario D — Lateral Movement Alert Injected

A Sentinel incident is created representing detected lateral movement — T1021.001 (RDP) from a staff laptop to another machine.

```
What changes in district state:
  → A new Sentinel incident JSON is staged for the next upload:
    {
      "entities": [
        {"type": "Host", "hostName": "WIN-STAFF-042"},
        {"type": "Host", "hostName": "WIN-STAFF-100"}
      ],
      "techniques": ["T1021.001", "T1078"],
      "tactics": ["LateralMovement"],
      "severity": "High",
      "status": "New",
      "title": "Unusual RDP lateral movement between staff endpoints"
    }

What IT Admin's Sentinel export now contains:
  → New incident JSON record

What PathDefend must do:
  → Alert linked to WIN-STAFF-042 and WIN-STAFF-100 assets in graph
  → MITRE techniques T1021.001, T1078 stored on alert record
  → Both endpoints appear in scan result_summary

What Auditor checks:
  ✓ Sentinel scan completed without parse errors
  ✓ WIN-STAFF-042 and WIN-STAFF-100 assets visible in results
  ✓ MITRE techniques stored correctly
  FAIL if: Sentinel incident not parsed (entity hostname extraction failed)
  FAIL if: Alert not associated with existing endpoint assets
```

#### Scenario E — Student LDAP Reconnaissance

A compromised Chromebook is now querying Active Directory via LDAP (port 389) — reconnaissance from the student network.

```
What changes in district state:
  → An additional Meraki flow is staged for the next upload:
    src_ip = 10.2.1.50 (student VLAN), src_mac = AA:BB:CC:00:01:50
    dst_ip = 10.4.0.10 (DC01), dst_port = 389 (LDAP)
    protocol = tcp, disposition = allow, ssid = Students

What IT Admin's Meraki export now contains:
  → New row alongside the existing 5 student→server SMB flows

What PathDefend must do:
  → New edge: student device → DC01 via LDAP (port 389 → EdgeType LDAP)
  → AP-K12-004 still fires (SMB flows still present)
  → LDAP edge added to student network threat surface

What Auditor checks:
  ✓ AP-K12-004 still fires
  ✓ LDAP edge from student VLAN to DC01 present in graph
  FAIL if: LDAP port not parsed to LDAP edge type
  FAIL if: AP-K12-004 disappeared (regression in flat network detection)
```

### Output

- `logs/events/YYYY-MM-DD-attacker-{scenario}.log` — one per injection
- Mutations to `district_state/current.json` (via standard state write path)
- Entries in `district_state/changelog/YYYY-MM-DD.jsonl`

---

## Agent 6: Chaos

**No persona.** Entropy. The accumulated weight of all the edge cases that break systems in production: encoding errors, partial uploads, wrong content types, race conditions, boundary values, adversarial inputs that look almost-valid.

**This agent is destructive by design.** Its goal is to find the edge cases that would make a real school district angry — wrong error messages, crashes, silent failures, data corruption.

### The Key Distinction from Attacker

| Attacker | Chaos |
|----------|-------|
| Injects plausible-but-adversarial security data | Submits broken technical inputs |
| Mutates district state | Calls API directly — no state mutation |
| Tests security logic | Tests error handling and resilience |
| The Auditor expects its changes | The Auditor verifies no lasting damage |

### How It Works

Unlike the Attacker, the Chaos agent calls PathDefend's API directly using the IT Admin's Cognito token. It does not mutate `current.json`. After chaos scenarios run, the legitimate district data must be completely intact.

```
Chaos selects a scenario
  → Calls PathDefend API directly
  → Logs all requests and responses to logs/events/YYYY-MM-DD-chaos-{scenario}.log

After chaos run, Auditor:
  → Verifies expected error codes were returned
  → Re-runs Layer 2 (attack paths) to confirm legitimate data uncorrupted
  → Runs Layer 5 (negative validation) for scenarios that should produce absent paths
  → Runs Layer 6 (API reliability) for error handling checks
```

### The 10 Scenarios

#### C1 — Empty CSV

```
What is sent:
  POST /api/v1/scans/upload
  name="Empty Test", parser_slug="defender_endpoint"
  file: 0 bytes (empty)

Expected response:
  HTTP 400 — "File is empty" or similar clear message

FAIL conditions:
  HTTP 500 — unhandled exception
  HTTP 201 — empty file silently accepted (P0 silent failure)
  HTTP 200 with parse_errors=0 — even worse (data appears valid)

What Auditor checks after:
  ✓ Legitimate Defender scan from Monday still has correct data
  ✓ No new scan created in the tenant with 0 assets
```

#### C2 — Truncated CSV

```
What is sent:
  POST /api/v1/scans/upload
  Valid Defender CSV headers + 100 complete rows + one row cut at byte 4,096
  (Simulates network drop mid-transfer, or disk full during export)

Expected response:
  HTTP 422 — parse error detected, partial row reported
  OR HTTP 201 — completed with parse_errors > 0 (also acceptable)

FAIL conditions:
  HTTP 500 — unhandled exception from CSV parser
  HTTP 201 with parse_errors=0 — truncated row silently accepted as valid
  Assets_discovered = 0 — no data at all extracted (overly strict)

What Auditor checks after:
  ✓ If scan completed: parse_errors > 0 in result_summary
  ✓ The 100 complete rows before the truncation were parsed correctly
```

#### C3 — Wrong Parser Slug

```
What is sent:
  POST /api/v1/scans/upload
  Valid Tenable CSV (correct format, real data)
  parser_slug = "qualys"  ← wrong slug for this file format

Expected response:
  HTTP 201 — scan completes with parse_errors > 0 (Qualys parser sees Tenable headers)
  OR HTTP 422 — mismatch detected

The most critical FAIL condition:
  HTTP 201 with parse_errors=0 AND assets_discovered > 0
  This means the wrong parser silently produced plausible-looking data.
  This is a P0 silent failure — data appears valid but is semantically wrong.

What Auditor checks after:
  ✓ parse_errors > 0 in result_summary (wrong parser detected mismatch)
  ✓ Legitimate Tenable scan from Monday still correct
  ✓ AP-K12-003 still fires from the Monday Tenable upload
```

#### C4 — Oversized File

```
What is sent:
  POST /api/v1/scans/upload
  Defender CSV with 500,000 rows (~50MB) — 10x normal size
  (Simulates a district accidentally exporting all historical data)

Expected response:
  HTTP 201 — processes successfully (preferred — no hard file size limit)
  HTTP 413 — too large, clear size limit message (acceptable)

FAIL conditions:
  Connection timeout — server closes connection without responding
  HTTP 500 — memory exhaustion or unhandled exception
  HTTP 200 with scan stuck at "pending" forever

What Auditor checks after:
  ✓ Backend ECS service still healthy (no crash-restart)
  ✓ Next legitimate scan still completes within 120s timeout
  ✓ No Neo4j query degradation from large dataset
```

#### C5 — Duplicate Upload

```
What is sent:
  POST /api/v1/scans/upload (first)
  Wait 5 seconds
  POST /api/v1/scans/upload (exact same file, same name)
  (Simulates double-clicking the upload button or a retry loop)

Expected response:
  Both return HTTP 201
  Two separate scan records created with different scan IDs
  Each scan has its own independent result_summary

FAIL conditions:
  Second upload returns HTTP 409 Conflict (not expected — duplicates are allowed)
  Second upload's data merges with first upload's Neo4j nodes
  result_summary of scan 1 changes after scan 2 runs (state contamination)

What Auditor checks after:
  ✓ Two distinct scan IDs in the upload log
  ✓ Both scans have identical result_summaries (same input = same output)
  ✓ No cross-contamination between scan results
```

#### C6 — Expired JWT

```
What is sent:
  API call with a JWT that expired 2 hours ago
  (Simulates a long-running script that didn't refresh its token)

Expected response:
  HTTP 401 — "Token expired" or "Invalid token"

FAIL conditions:
  HTTP 200 — expired token accepted (authentication bypass)
  HTTP 500 — unhandled exception in JWT validation
  No response — server hangs on token validation

What Auditor checks after:
  ✓ The error message is clear ("Token has expired" not "Error")
  ✓ No legitimate data was affected
```

#### C7 — Unicode and Special Characters in Hostnames

```
What is sent:
  Defender CSV where device names contain:
  - Emoji: "WIN-STAFF-🔥" (U+1F525)
  - Greek letters: "DC01-λ" (U+03BB)
  - Null bytes: "DEVICE\x00NAME" (may truncate strings)
  - Vertical tab: "HOST\vNAME" (may break CSV parsing)

Expected response:
  HTTP 201 — file processed
  Non-ASCII characters stripped, escaped, or replaced — no crash
  Assets appear with sanitized names in results

FAIL conditions:
  HTTP 500 — encoding error crashes the parser
  Null bytes cause silent string truncation (device name becomes "DEVICE")
  Asset appears in Neo4j with broken/truncated name and no way to trace it

What Auditor checks after:
  ✓ No HTTP 500
  ✓ Asset count is consistent with the number of rows submitted
  ✓ No orphaned nodes with empty or null names in Neo4j
```

#### C8 — All CVSS Zero (Negative Validation)

```
What is sent:
  Tenable CSV with all CVEs having CVSS v3.0 = 0.0
  (Simulates an export where CVSS scores were not populated)

Expected response:
  HTTP 201 — scan completes
  AP-K12-003 does NOT appear in result_summary
  (Threshold is CVSS ≥ 7.0 — zero CVSSs should not trigger the critical CVE path)

This is the MOST IMPORTANT negative validation scenario.

FAIL conditions:
  AP-K12-003 fires even with CVSS = 0.0 (false positive — P0 product bug)
  Risk score > 2.5 (base score only — no paths should add to it)

What Auditor checks after:
  ✓ AP-K12-003 absent from this scan's result
  ✓ Risk score ≈ 2.0 (base only)
  ✓ Legitimate Tenable scan from Monday still has AP-K12-003 (permanent CVE unaffected)
```

#### C9 — No Assets (Empty Dataset)

```
What is sent:
  Defender CSV with headers only — zero data rows
  (Simulates an export that ran but found nothing, or an export script bug)

Expected response:
  HTTP 201 — scan completes
  assets_discovered = 0
  attack_paths_found = 0 (no assets = no paths)
  No crash

FAIL conditions:
  HTTP 500 — empty dataset crashes a downstream query
  Null pointer exception in attack path inference when asset list is empty
  Neo4j query fails because MATCH returns nothing (not handled gracefully)

What Auditor checks after:
  ✓ Scan record exists with status=completed
  ✓ result_summary.assets_discovered = 0
  ✓ No uncaught exception in backend logs
  ✓ Monday's legitimate scans are unaffected
```

#### C10 — Concurrent Uploads (Race Condition Test)

```
What is sent:
  5 simultaneous POST /api/v1/scans/upload requests
  from 5 parallel threads, all using the same Cognito token
  All 5 are the same valid Defender CSV

Expected response:
  All 5 return HTTP 201 (eventually)
  All 5 complete with status=completed
  All 5 have identical result_summaries (same input = same output)
  Each scan's Neo4j nodes are scoped to their own scan_id (no sharing)

This is the hardest scenario — it tests Neo4j's scan_id isolation under concurrent load.

FAIL conditions:
  Two scans share Neo4j Asset nodes (scan_id scoping broken under concurrency)
  One scan's result_summary shows assets from a different scan
  Any scan returns HTTP 500 (connection pool exhausted, lock timeout)
  Any scan gets stuck at "pending" after the others complete

What Auditor checks after:
  ✓ All 5 scan IDs exist in the tenant's scan list
  ✓ All 5 have identical assets_discovered counts
  ✓ Neo4j: zero Asset nodes with scan_id that doesn't correspond to a known scan
  ✓ Monday's legitimate data uncorrupted
```

### Output

- `logs/events/YYYY-MM-DD-chaos-{scenario}.log` — one per scenario run
- No mutations to `district_state/current.json`

---

## Interaction Map

```
                    ┌──────────────────────────────────────┐
                    │         district_state/              │
                    │  current.json + changelog/*.jsonl    │
                    └──────┬──────────────────┬───────────┘
                           │ writes daily      │ injects (looks organic)
                    ┌──────▼──────┐    ┌───────▼──────┐
                    │   Daily     │    │   Attacker   │
                    │   Engine    │    │   Agent      │
                    └─────────────┘    └──────────────┘
                           │
                    reads current.json
                           │
                    ┌──────▼──────┐
                    │  IT Admin   │──────────────────────────────────────►
                    │  Agent      │    POST /api/v1/scans/upload (×5-19)
                    └──────┬──────┘
                           │ writes
                    ┌──────▼──────────────┐
                    │  logs/              │
                    │  upload_log.jsonl   │
                    └──────┬──────────────┘
                           │ reads
                    ┌──────▼──────┐  reads attacker log    ┌────────────────────────┐
                    │  Auditor    │◄──────────────────────  │  logs/events/          │
                    │  Agent      │◄──────────────────────  │  *-attacker-*.log      │
                    │  (judge)    │◄──────────────────────  │  *-chaos-*.log         │
                    └──────┬──────┘                        └──────────┬─────────────┘
                           │ writes                                   │ writes
                    ┌──────▼──────────────────┐              ┌───────▼───────────────┐
                    │  logs/                  │              │     Chaos Agent       │
                    │  consecutive_passes.json│              │ (calls API directly,  │
                    │  audit_log.jsonl        │              │  no state mutation)   │
                    │  failures/              │              └───────────────────────┘
                    └─────────────────────────┘

Independent validation tracks (do not affect consecutive counter):

  CTO Agent ──────────────────────────────────────────► PathDefend API (viewer role)
                                                         → logs/monthly/

  New Employee ─── IT Admin sends invite ──────────────► Cognito + PathDefend API
                                                         → logs/onboarding/
```

### The Isolation Rules

1. **IT Admin and Auditor never talk directly.** The upload log is their only shared artifact.
2. **Attacker mutates state; Chaos calls API directly.** Chaos cannot corrupt the canonical district state.
3. **CTO and New Employee failures are P5 — they do not reset the consecutive pass counter.** They catch product quality issues, not correctness bugs.
4. **Daily Engine has no knowledge of any agent.** It runs its probability tables regardless of what any agent does.
5. **The consecutive pass counter is owned by the Auditor alone.** No other agent can touch it.
6. **Attacker injections look like organic events.** The IT Admin cannot distinguish attacker-injected data from Daily Engine data. This is intentional — it tests that PathDefend detects real-looking threats, not synthetic-looking test inputs.

---

## The One Rule That Makes This System Work

**Any single FAIL resets the consecutive pass counter to zero.**

No warning weeks. No partial passes. No "close enough." A week is a clean PASS across all checks — or it is a FAIL and the clock restarts.

When a district CTO asks *"How do I know this product won't miss an attack path?"* — the answer is: 13 consecutive weekly audits, against a living district that changes every day, with adversarial data injected unpredictably, and chaos scenarios testing its error handling, without a single miss.

That answer only means something if a FAIL truly resets the clock.
