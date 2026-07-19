# PathDefend AI Tenant

A synthetic K-12 school district that runs as a real PathDefend tenant — operated entirely by AI agents, zero human involvement.

---

## Table of Contents

1. [Why This Exists](#why-this-exists)
2. [What It Is (and Is Not)](#what-it-is-and-is-not)
3. [Architecture Overview](#architecture-overview)
4. [The Synthetic District](#the-synthetic-district)
5. [Prerequisites](#prerequisites)
6. [Setup Guide](#setup-guide)
7. [Daily Operations](#daily-operations)
8. [Weekly Cycle](#weekly-cycle)
9. [The 5 Scan Files](#the-5-scan-files)
10. [Attack Paths — What Fires and Why](#attack-paths--what-fires-and-why)
11. [Validation Layers](#validation-layers)
12. [Consecutive Passes Counter](#consecutive-passes-counter)
13. [Phase 1.5 — Operational Agents](#phase-15--operational-agents)
14. [Scheduler Setup (macOS)](#scheduler-setup-macos)
15. [File Structure](#file-structure)
16. [Environment Variables](#environment-variables)
17. [CLI Reference](#cli-reference)
18. [Logs and Observability](#logs-and-observability)
19. [Troubleshooting](#troubleshooting)
20. [Extending to Phase 2](#extending-to-phase-2)

---

## Why This Exists

PathDefend is a security product. A school district that signs up expects it to work on day one. But the backend — Cognito auth, scan upload, Neo4j graph traversal, attack path detection — has never been run end-to-end by a real tenant.

The AI tenant solves this by being a real tenant that runs continuously before any paying customer exists. It:

- Exercises every code path a real customer would hit
- Detects regressions the day they're introduced (not after a customer reports them)
- Accumulates an operation history that becomes a sales asset: *"13 consecutive weeks of perfect operation before our first customer"*
- Runs 100% autonomously — no human uploads, no human checks

**Success criterion:** 13 consecutive weekly PASSes (90 days) before accepting a paid customer.

---

## What It Is (and Is Not)

| It IS | It is NOT |
|-------|-----------|
| A standalone Python process | A microservice or web server |
| A real PathDefend tenant (same API, same auth) | A mock or stub of the backend |
| An end-to-end product validator | A unit test suite |
| Adversarial — finds real bugs | A demo environment |
| Running continuously forever | A one-time setup script |

The AI tenant uses **no back-doors, no test tokens, no special admin APIs**. It authenticates with a real Cognito user account, calls the same REST endpoints a real IT admin would call, and is evaluated by the same attack path logic that runs for every tenant.

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────┐
│                  AI Tenant (standalone Python)           │
│                                                          │
│  ┌──────────────┐    ┌──────────────┐                   │
│  │ Daily Engine │    │ Weekly Cycle │                    │
│  │ (local only) │    │ (API calls)  │                    │
│  └──────┬───────┘    └──────┬───────┘                   │
│         │                   │                            │
│  Mutates local state   Reads local state                 │
│  district_state/       → generates 5 CSV files           │
│  current.json          → uploads via API                 │
│         │              → polls for completion            │
│         │              → audits attack paths             │
│         ▼                   │                            │
│  changelog/            logs/                             │
│  YYYY-MM-DD.jsonl      audit_log.jsonl                   │
└─────────────────────────────┬───────────────────────────┘
                              │ HTTP (same API as real tenants)
                              ▼
┌─────────────────────────────────────────────────────────┐
│              PathDefend Backend (AWS)                    │
│                                                          │
│  POST /auth/provision      ← one-time setup only        │
│  POST /api/v1/scans/upload ← upload CSV scan files      │
│  GET  /api/v1/scans/{id}   ← poll for completion        │
│  GET  /api/v1/attack-paths/← verify K-12 paths fired    │
│                                                          │
│  ┌──────────────┐  ┌──────────────┐  ┌───────────────┐  │
│  │   FastAPI    │  │  PostgreSQL  │  │     Neo4j     │  │
│  │  (backend)   │  │  (scans/DB)  │  │ (attack graph)│  │
│  └──────────────┘  └──────────────┘  └───────────────┘  │
└─────────────────────────────────────────────────────────┘
```

### Authentication flow

The AI tenant authenticates exactly like a real user:

```
1. boto3 Cognito.initiate_auth(AuthFlow="USER_PASSWORD_AUTH")
   → returns IdToken (JWT, valid 1 hour)

2. Every API call includes:
   Authorization: Bearer <IdToken>

3. Token cached in memory, refreshed 5 minutes before expiry.
   No token stored to disk.
```

The backend verifies the token against Cognito's JWKS endpoint, extracts `custom:tenant_id` and `sub`, and looks up the `TenantMember` row. The AI tenant is completely indistinguishable from a real tenant at the API layer.

### Onboarding flow (one-time)

```
seed_tenant.py
  │
  ├── boto3 Cognito.admin_create_user(jsmith@lusd.local)
  │   admin_set_user_password()  ← skip FORCE_CHANGE_PASSWORD state
  │
  ├── boto3 Cognito.admin_create_user(msantos@lusd.local)
  │   admin_set_user_password()
  │
  ├── POST /auth/provision  (jsmith sub, email, company_name)
  │   → creates Tenant row in PostgreSQL
  │   → creates TenantMember row (role=owner, status=active)
  │   → returns { tenant_id: "..." }
  │
  └── POST /auth/provision  (msantos sub — joins existing tenant)
      → creates TenantMember row (role=viewer, status=active)
```

This mirrors exactly what happens when a real user signs up via Cognito and the post-confirmation Lambda fires.

---

## The Synthetic District

**Lakewood Unified School District (LUSD)** — fictional K-12 district in Colorado.

| Attribute | Value |
|-----------|-------|
| Students | 8,500 |
| Staff | 600 |
| Schools | 12 (8 elementary, 3 middle, 1 high school) |
| Windows laptops | 580 (staff) |
| Chromebooks | 1,400 (students) |
| Servers | 6 (on-prem in 3 zones) |
| Annual IT budget | ~$2.1M |
| Cybersecurity budget | ~$168K |

### Network zones

| Zone | CIDR | Purpose |
|------|------|---------|
| Staff-LAN | 10.1.0.0/16 | Staff Windows laptops |
| Student-LAN | 10.2.0.0/16 | Chromebooks, student devices |
| DMZ | 10.3.0.0/24 | SIS server (internet-facing) |
| Server-VLAN | 10.4.0.0/24 | AD, file server, database, mail |
| IoT-VLAN | 10.5.0.0/24 | Cameras, HVAC, printers |

### Key servers (permanent — never removed)

| Hostname | Internal IP | Public IP | Role |
|----------|-------------|-----------|------|
| `sis-server.lusd.local` | 10.3.0.10 | 203.0.113.10 | PowerSchool SIS — **internet-facing** |
| `dc01.lusd.local` | 10.4.0.10 | — | Primary Domain Controller |
| `dc02.lusd.local` | 10.4.0.11 | — | Secondary Domain Controller |
| `fileserver01.lusd.local` | 10.4.0.20 | — | Staff file shares (FERPA data) |
| `db01.lusd.local` | 10.4.0.30 | — | SQL Server (SIS database) |
| `mail.lusd.local` | 10.4.0.50 | — | Exchange (on-prem) |

### Permanent security weaknesses

These are baked into the district and **never patched**. They exist to guarantee attack paths fire reliably every week.

| Weakness | Detail | Attack Path |
|----------|--------|-------------|
| Unpatched CVE-2023-46604 (CVSS 9.8) | Apache ActiveMQ RCE on SIS server | AP-K12-001, AP-K12-003 |
| Internet-facing SIS server | Public IP 203.0.113.10 with open port 443 | AP-K12-002 |
| Flat network | Student VLAN can reach Server VLAN on port 445 (SMB) — no segmentation | AP-K12-004 |
| Over-privileged service account | `svc.backup` is Domain Admin (backup service should not be) | AP-K12-001 |
| Vendor RDP access | `vendor.ps` (PowerSchool vendor) has persistent RDP access to SIS server | AP-K12-002 |

### Key permanent users

| Username | Role | Why It Matters |
|----------|------|----------------|
| `jsmith` | IT Director | Domain Admin — used by IT Admin agent to upload scans |
| `mrodriguez` | Network Admin | Domain Admin |
| `vendor.ps` | PowerSchool vendor | External contractor, SIS access |
| `svc.backup` | Backup service account | **Over-privileged: Domain Admin** — permanent finding |
| `svc.sis` | SIS service account | Runs automated SIS tasks |
| `msantos` | CTO / Dr. Maria Santos | Viewer role — board-level access |

### Organic evolution

The district is not a static snapshot. Every simulated day the `DailyEngine` runs and makes realistic changes:

| Event type | Probability/day | Detail |
|------------|-----------------|--------|
| `DEVICE_ENROLLED` | 15% | New staff laptop enrolled |
| `CVE_PUBLISHED` | 30% | New CVE discovered on a server |
| `CVE_PATCHED` | 20% | IT team remediates a non-permanent CVE |
| `USER_ONBOARDED` | 5% | New staff hire added to AD |
| `USER_DISABLED` | 3% | Departing staff account disabled |
| `LOGIN_SUSPICIOUS` | 10% | Failed login from foreign IP |

All events are appended to `district_state/changelog/YYYY-MM-DD.jsonl`.

---

## Prerequisites

Before running setup, ensure:

1. **Python 3.11+** installed
2. **AWS credentials** configured with permissions to:
   - `cognito-idp:AdminCreateUser`
   - `cognito-idp:AdminSetUserPassword`
   - `cognito-idp:AdminGetUser`
3. **PathDefend backend running** and reachable (production or local dev)
4. **Cognito User Pool** exists with `ALLOW_USER_PASSWORD_AUTH` enabled on the app client
   - AWS Console → Cognito → User Pools → App clients → Edit → Auth flows → enable USER_PASSWORD_AUTH
5. **Provision secret** — copy from backend config (or SSM Parameter Store in production)

---

## Setup Guide

### Step 1 — Install

```bash
cd ai_tenant
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### Step 2 — Configure

```bash
cp .env.example .env
```

Edit `.env` and fill in:

```bash
# Where to find these values:
#
# COGNITO_USER_POOL_ID  → AWS Console → Cognito → User Pools → your pool → Pool ID
# COGNITO_CLIENT_ID     → AWS Console → Cognito → User Pools → App clients → Client ID
# PROVISION_SECRET      → backend/.env or AWS SSM Parameter Store
# IT_ADMIN_PASSWORD     → choose any strong password (min 8 chars, upper+lower+digit+symbol)

AI_TENANT_COGNITO_USER_POOL_ID=us-west-2_XXXXXXXXX
AI_TENANT_COGNITO_CLIENT_ID=XXXXXXXXXXXXXXXXXXXXXXXXXX
AI_TENANT_PROVISION_SECRET=<copy from backend>
AI_TENANT_IT_ADMIN_PASSWORD=YourSecurePassword123!
```

### Step 3 — One-time tenant setup

Run `seed_tenant.py` exactly once. Never again.

```bash
python setup/seed_tenant.py
```

Expected output:
```
Creating Cognito user: jsmith@lusd.local
  → sub: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
Creating Cognito user: msantos@lusd.local
  → sub: yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy
Provisioning tenant for jsmith@lusd.local
  → tenant_id: zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz
Adding msantos@lusd.local as viewer
  → added (will join existing tenant as active member)

============================================================
Setup complete. Add to your .env file:
============================================================
AI_TENANT_IT_ADMIN_EMAIL=jsmith@lusd.local
...
```

If you see `UsernameExistsException`, the user already exists — the script handles this gracefully and continues.

### Step 4 — Verify

```bash
python -m src.runner status
```

Expected output:
```
============================================================
Lakewood Unified — AI Tenant Status
============================================================
Sim date:           2026-06-28
Servers:            6
Windows endpoints:  580
Active vulns:       6
Staff users:        426
Disabled users:     20
Consecutive passes: 0
Last result:        never run
============================================================
```

If `district_state/current.json` doesn't exist yet, it is auto-generated on first `status` or `weekly` run from the permanent fixtures (580 endpoints, 6 servers, 1,400 Chromebooks, 420 staff users).

### Step 5 — First weekly cycle

```bash
python -m src.runner weekly
```

This runs the full cycle: generates 5 CSV files → uploads to PathDefend → audits results → prints PASS/FAIL. Takes 30–90 seconds depending on backend processing time.

---

## Daily Operations

The `DailyEngine` is the only component that runs without making API calls. It reads and writes `district_state/current.json` locally.

```bash
# Advance one day
python -m src.runner daily

# Advance one day to a specific date
python -m src.runner daily --sim-date 2026-09-01

# Advance 90 days at once (overnight simulation)
# Every 7th day triggers a weekly upload automatically
python -m src.runner advance 90
```

Events generated per day are appended to `district_state/changelog/YYYY-MM-DD.jsonl`:

```jsonl
{"type": "DEVICE_ENROLLED", "sim_date": "2026-07-01", "device_id": "dev-0581", "device_name": "WIN-STAFF-581", "fqdn": "win-staff-581.lusd.local"}
{"type": "CVE_PUBLISHED", "sim_date": "2026-07-01", "cve": "CVE-2024-30080", "cvss": 9.8, "asset_fqdn": "mail.lusd.local", "name": "Windows MSMQ Remote Code Execution"}
```

**The changelog is immutable.** Never edit it. It is the audit trail.

---

## Weekly Cycle

Every Monday (or on demand), the full cycle runs:

```
1. Load district state from current.json

2. WeeklyGenerator produces 5 ScanSpec objects:
   ┌──────────────────────────────────────────────────────────┐
   │ ScanSpec(                                                 │
   │   name="Defender Endpoint Export — 2026-07-07",          │
   │   parser_slug="defender_endpoint",                       │
   │   file_content="DeviceId,DeviceName,...\n...",            │
   │   filename="defender_endpoints_2026-07-07.csv",          │
   │ )                                                         │
   └──────────────────────────────────────────────────────────┘

3. ITAdminAgent uploads each scan:
   POST /api/v1/scans/upload
   Content-Type: multipart/form-data
   Authorization: Bearer <cognito-id-token>
   Body:
     name=<scan name>
     parser_slug=<slug>
     file=<csv content>

4. For each upload, poll until done:
   GET /api/v1/scans/{scan_id}
   Polls every 2s, backoff to 10s max, timeout 120s
   Returns: { status: "completed", result_summary: { ... } }

5. AuditorAgent validates (see Validation Layers below)

6. Result written to logs/audit_log.jsonl
   Consecutive pass counter updated in logs/consecutive_passes.json

── Phase 1.5 steps (run after every audit) ──────────────────

7. ChatSessionAgent sends 3–4 questions to the PathDefend chatbot
   (Marcus Webb persona — IT Director, Lakewood USD)
   Question set rotates weekly from a 7-set library
   Raw responses written to logs/csat/YYYY-MM-DD-raw.json
   Conversations kept in app (visible to admins under IT admin account)

8. CSATScorer evaluates each response using Claude Haiku
   Scores: Relevance (1–5) + Actionability (1–5) + Clarity (1–5)
   Session CSAT = average of all response scores
   Status: PASS (≥4.0) / WARN (3.0–3.9) / FAIL (<3.0)
   Written to logs/csat/YYYY-MM-DD.json + logs/csat/monthly-summary.json

9. CSAgent.run_weekly_check() checks escalation triggers
   Fires if: audit FAIL, zero attack paths, session_csat < 3.0,
   or 2 consecutive sessions with session_csat < 3.5
   Escalations appended to logs/cs/escalations.jsonl

10. CSAgent.run_monthly_checkin() runs on first Monday of each month
    Health score = consecutive_passes (40%) + avg_csat (40%) + pass_rate (20%)
    Status: green (≥85) / amber (65–84) / red (<65)
    Written to logs/cs/YYYY-MM.json

── Overall result ────────────────────────────────────────────

Overall = PASS only if: audit PASS AND session CSAT ≠ FAIL
Any FAIL resets the consecutive pass counter to 0.
```

---

## The 5 Scan Files

### 1. Defender Endpoint (`defender_endpoint`)

Generated from all Windows endpoints + servers in state. Servers use `OSPlatform="Windows Server"` so the parser classifies them as `NodeType.server`.

```csv
DeviceId,DeviceName,OSPlatform,OSVersion,RiskScore,ExposureLevel,PublicIP,MachineGroup,Tags
dev-0001,WIN-STAFF-001,Windows,10.0.19044.2486,Medium,Medium,,Staff-Laptops,
dev-srv-001,sis-server,Windows Server,10.0 (17763),High,High,203.0.113.10,SIS,
```

**RiskScore / ExposureLevel values:** `High`, `Medium`, `Low` (Defender's scale, not CVSS).

### 2. Tenable (`tenable`)

One row per CVE per asset. Permanent CVEs always present. CVSS ≥ 9.0 → Risk=Critical.

```csv
Plugin ID,CVE,CVSS v3.0 Base Score,CVSS v2.0 Base Score,Risk,Host,Port,Name,Plugin Output
184720,CVE-2023-46604,9.8,,Critical,sis-server.lusd.local,61616,Apache ActiveMQ RCE,
151327,CVE-2021-34527,8.8,,High,dc01.lusd.local,445,Windows PrintNightmare,
```

CVSS v2.0 is left blank — the parser prefers v3.

### 3. AD Computers (`active_directory`)

Computer export format — parser detects `DNSHostName` and `OperatingSystem` columns and takes the computer branch.

```csv
Name,DNSHostName,OperatingSystem,OperatingSystemVersion,Enabled,LastLogonDate
SIS-SERVER,sis-server.lusd.local,Windows Server 2019 Standard,10.0 (17763),True,2026-07-06 08:32:14
WIN-STAFF-001,win-staff-001.lusd.local,Windows 10 Enterprise,10.0.19044.2486,True,2026-07-05 14:22:01
```

### 4. AD Users (`active_directory`)

Same parser slug as AD Computers — the `active_directory` parser auto-detects the file type from column headers. User export has `SamAccountName` and `MemberOf`.

```csv
SamAccountName,DisplayName,EmailAddress,Enabled,MemberOf
jsmith,John Smith,jsmith@lusd.edu,True,Domain Admins;IT-Staff;Staff
svc.backup,Backup Service Account,svc.backup@lusd.local,True,Domain Admins;Service-Accounts
```

`MemberOf` is semicolon-separated AD group names. The parser maps these to `technology_stack`.

### 5. Meraki Traffic (`cisco_meraki`)

Network flow log. The critical rows are the student VLAN → server VLAN flows on port 445 — these prove the flat network condition and trigger AP-K12-004. They are hardcoded into every export.

```csv
timestamp,src_ip,src_mac,dst_ip,dst_port,protocol,disposition,ssid
2026-07-07T09:14:22Z,10.2.1.8,AA:BB:CC:00:00:08,10.4.0.10,445,tcp,allow,Students
2026-07-07T10:05:33Z,10.2.1.21,AA:BB:CC:00:00:21,10.4.0.10,445,tcp,allow,Students
```

`disposition=allow` is critical — blocked flows are filtered out by the parser. These flows must be `allow` to prove the firewall is not stopping them.

---

## Attack Paths — What Fires and Why

All 4 K-12 attack paths fire every week because the permanent district fixtures guarantee the conditions.

### AP-K12-001 — Staff Endpoint → Domain Controller

**Condition:** Staff endpoint + unpatched CVE + domain controller reachable
**Why it fires:** 580 staff laptops exist, CVE-2023-23397 (CVSS 9.8, Outlook NTLM relay) is permanent on representative endpoints, DC01 is always present and reachable from staff VLAN.

### AP-K12-002 — Internet-Facing Server → Internal Pivot

**Condition:** Server with public IP + CVE + internal server reachable
**Why it fires:** `sis-server.lusd.local` has `PublicIP=203.0.113.10` in Defender export + CVE-2023-46604 (CVSS 9.8) in Tenable export + DC/DB servers in Server-VLAN.

### AP-K12-003 — Unpatched Critical CVE on Server

**Condition:** Any server with CVE CVSS ≥ 9.0
**Why it fires:** CVE-2023-46604 (CVSS 9.8) on `sis-server.lusd.local` is permanent and always present in the Tenable export.

### AP-K12-004 — Student Network Reaches Server VLAN

**Condition:** Source IP in student VLAN (10.2.x.x) → destination in server VLAN (10.4.x.x) → allowed (not blocked)
**Why it fires:** Meraki generator hardcodes 5 flows from 10.2.x.x to 10.4.0.10 (DC01) on port 445 with `disposition=allow`.

---

## Validation Layers

The Auditor checks 3 layers after every weekly upload. (Layers 4–6 from the full validation spec are implemented in Phase 2.)

### Layer 1 — Upload Integrity

| Check | Pass condition |
|-------|---------------|
| All 5 scans uploaded | `total_errors == 0 AND total_uploaded == 5` |
| No parse errors | `sum(parse_errors) == 0` across all scans |

### Layer 2 — Parser Output

| Check | Pass condition |
|-------|---------------|
| Total assets discovered | ≥ 50 assets across all scans |
| Defender produced assets | ≥ 10 assets from defender_endpoint scan |
| Tenable scan completed | Tenable scan in completed status |

### Layer 3 — Attack Path Coverage

| Check | Pass condition |
|-------|---------------|
| AP-K12-001 present | Present in `GET /api/v1/attack-paths/` response |
| AP-K12-002 present | Present |
| AP-K12-003 present | Present |
| AP-K12-004 present | Present |

Attack path IDs are matched against `pattern_id`, `slug`, or `id` fields in the API response.

---

## Consecutive Passes Counter

The primary readiness metric. Stored in `logs/consecutive_passes.json`.

```json
{
  "consecutive": 7,
  "last_result": "PASS",
  "last_updated": "2026-07-07T09:45:12Z"
}
```

| Milestone | Consecutive passes |
|-----------|-------------------|
| Phase 1 complete | 4 weeks |
| Phase 2 complete | 8 weeks |
| **Ready for first paying customer** | **13 weeks** |

**Any single FAIL resets the counter to 0.** This is intentional. Reliability is not a trend — it is a requirement.

---

## Phase 1.5 — Operational Agents

Phase 1.5 adds three agents that run after every weekly audit. Together they simulate the full customer lifecycle: a district IT director using the product, an AI evaluator scoring the quality, and a CS manager monitoring account health.

### Agent 1 — ChatSessionAgent (`src/agents/chat_session.py`)

Simulates **Marcus Webb**, IT Director at Lakewood USD, asking the PathDefend chatbot questions after reviewing his weekly scan results.

- Selects 3–4 questions from a 7-set rotation library (indexed by ISO week `% 7`)
- Questions span 7 categories: Triage, Attack analysis, Remediation, Compliance, Grant funding, Board reporting, Incident response
- Sends each question to `POST /api/v1/chat/{conversation_id}/messages` (SSE streaming)
- Conversations are preserved in the PathDefend UI (visible when logged in as `jsmith@lusd.local`)
- Full question library: [`docs/ai-tenant-chat-scenarios.md`](../docs/ai-tenant-chat-scenarios.md)

### Agent 2 — CSATScorer (`src/agents/csat_scorer.py`)

Independently evaluates each chatbot response using **Claude Haiku** as a strict judge.

| Dimension | What it measures | Scale |
|-----------|-----------------|-------|
| Relevance | Did the chatbot answer the question asked? | 1–5 |
| Actionability | Does the IT director know what to do next? | 1–5 |
| Clarity | Could a non-technical superintendent understand? | 1–5 |

Session CSAT = average of all three scores across all questions.

**Goodhart's Law safeguard:** The scorer prompt is deliberately strict and must not be tuned to inflate scores. A score of 5 means genuinely excellent; most responses should score 3–4. The scorer reads only high-level district context (no specific CVE IDs) to evaluate *usefulness*, not to fact-check internal technical data.

Requires `ANTHROPIC_API_KEY` in `.env`. If missing, scorer records `WARN` and skips scoring without blocking the cycle.

### Agent 3 — CSAgent (`src/agents/cs_agent.py`)

Simulates **Jordan Kim**, CS Manager, monitoring Lakewood's account health.

**Weekly check** — escalation triggers:

| Trigger | Severity | Condition |
|---------|----------|-----------|
| `audit_fail` | high | Audit result = FAIL |
| `zero_attack_paths` | high | Attack paths count = 0 |
| `csat_below_3` | high | Session CSAT < 3.0 |
| `csat_below_3_5_streak` | medium | 2 consecutive sessions with CSAT < 3.5 |

**Monthly check-in** (first Monday of each calendar month):

```
Health score (0–100):
  Consecutive passes × 8  → capped at 40 pts
  (avg_csat / 5.0) × 40  → up to 40 pts
  pass_rate_4wk × 20      → up to 20 pts

Status: green (≥85) / amber (65–84) / red (<65)
```

---

## Scheduler Setup (macOS)

The AI tenant runs as a persistent macOS background service via **launchd**. This keeps it operational across reboots without any manual intervention.

### Service details

| Property | Value |
|----------|-------|
| Service name | `com.pathdefend.ai-tenant` |
| Plist location | `~/Library/LaunchAgents/com.pathdefend.ai-tenant.plist` |
| Daily engine | Every day at **00:01 AM** Pacific |
| Weekly cycle | Every **Monday at 09:00 AM** Pacific |
| Scheduler | APScheduler (wall clock, not sim clock) |
| Restart policy | Auto-restarts on crash (`KeepAlive true`) |
| Starts on login | Yes (`RunAtLoad true`) |

**Wall clock vs sim clock:** The scheduler fires on real calendar time (Monday 09:00 in `America/Los_Angeles`). The `sim_date` inside each run comes from `district_state/current.json` — this is the simulated school calendar date, which advances independently via the daily engine.

### Log files

| File | Contents |
|------|----------|
| `logs/scheduler.log` | stdout from the scheduler process (info-level logs from all runs) |
| `logs/scheduler-error.log` | stderr — Python tracebacks, uncaught errors |

To follow logs in real time:
```bash
tail -f /Users/owner/Claude/AWS-apps/pathdefend/ai_tenant/logs/scheduler.log
tail -f /Users/owner/Claude/AWS-apps/pathdefend/ai_tenant/logs/scheduler-error.log
```

### Management commands

```bash
# Check if the service is running (look for the PID)
launchctl list | grep pathdefend

# Stop the service
launchctl unload ~/Library/LaunchAgents/com.pathdefend.ai-tenant.plist

# Start (or restart) the service
launchctl load ~/Library/LaunchAgents/com.pathdefend.ai-tenant.plist

# View the plist
cat ~/Library/LaunchAgents/com.pathdefend.ai-tenant.plist
```

### Manual run (outside the scheduler)

The scheduler and CLI commands are fully independent. You can run the weekly cycle or any other command manually at any time without affecting the scheduler:

```bash
cd /Users/owner/Claude/AWS-apps/pathdefend/ai_tenant
source .venv/bin/activate
python -m src.runner weekly --tenant lakewood
```

### Reinstalling the scheduler

If you need to reinstall (e.g., after moving the repo):

```bash
# Update the plist with new paths if needed
nano ~/Library/LaunchAgents/com.pathdefend.ai-tenant.plist

# Reload
launchctl unload ~/Library/LaunchAgents/com.pathdefend.ai-tenant.plist
launchctl load   ~/Library/LaunchAgents/com.pathdefend.ai-tenant.plist
```

---

## File Structure

```
ai_tenant/
│
├── README.md                         ← you are here
├── CLAUDE.md                         ← engineer/agent reference (coding details)
├── requirements.txt                  ← Python dependencies
├── .env.example                      ← environment variable template
│
├── src/                              ← all implementation code
│   ├── __init__.py
│   ├── config.py                     ← env vars, paths, district constants
│   │
│   ├── client/
│   │   ├── __init__.py
│   │   └── pathdefend_client.py      ← Cognito auth + all API calls
│   │
│   ├── generators/
│   │   ├── __init__.py
│   │   ├── base_generator.py         ← seeded RNG, IP/hostname/user/CSV helpers
│   │   ├── district_state.py         ← DistrictState class, load/save, fresh init
│   │   ├── weekly_generator.py       ← produces 5 ScanSpec objects per week
│   │   └── parsers/
│   │       ├── __init__.py
│   │       ├── defender_generator.py ← → defender_endpoint CSV
│   │       ├── tenable_generator.py  ← → tenable CSV
│   │       ├── ad_generator.py       ← → AD computers CSV + AD users CSV
│   │       └── meraki_generator.py   ← → cisco_meraki CSV (incl. flat network flows)
│   │
│   ├── state_engine/
│   │   ├── __init__.py
│   │   └── daily_engine.py           ← organic daily events, changelog writer
│   │
│   ├── agents/
│   │   ├── __init__.py
│   │   ├── it_admin.py               ← uploads scans, logs results
│   │   ├── auditor.py                ← validates results, tracks passes
│   │   ├── chat_session.py           ← Phase 1.5: Marcus Webb chat simulation
│   │   ├── csat_scorer.py            ← Phase 1.5: Claude Haiku response evaluator
│   │   └── cs_agent.py               ← Phase 1.5: Jordan Kim CS escalations + health
│   │
│   └── runner.py                     ← CLI entry point + APScheduler
│
├── setup/
│   └── seed_tenant.py                ← one-time Cognito + backend tenant creation
│
├── district_state/                   ← living district state (git-ignored in production)
│   ├── current.json                  ← auto-generated on first run
│   └── changelog/
│       └── YYYY-MM-DD.jsonl          ← one file per simulated day (immutable)
│
├── logs/                             ← operation history
│   ├── consecutive_passes.json       ← pass streak counter
│   ├── upload_log.jsonl              ← one record per weekly upload run
│   ├── audit_log.jsonl               ← one record per weekly audit run
│   ├── scheduler.log                 ← APScheduler stdout (all run output)
│   ├── scheduler-error.log           ← APScheduler stderr (errors/tracebacks)
│   ├── csat/
│   │   ├── YYYY-MM-DD-raw.json       ← raw chat session responses
│   │   ├── YYYY-MM-DD.json           ← scored CSAT record for each session
│   │   └── monthly-summary.json      ← rolling 52-week CSAT summary
│   └── cs/
│       ├── YYYY-MM.json              ← monthly health report (Jordan Kim)
│       └── escalations.jsonl         ← append-only escalation log
│
└── fixtures/                         ← static test fixtures (Phase 2)
    └── chaos/
```

---

## Environment Variables

All variables are prefixed `AI_TENANT_` to avoid collisions with the main backend.

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `AI_TENANT_BACKEND_URL` | No | `https://api.pathdefend.com` | PathDefend API base URL |
| `AI_TENANT_COGNITO_REGION` | No | `us-west-2` | AWS region |
| `AI_TENANT_COGNITO_USER_POOL_ID` | **Yes** | — | Cognito User Pool ID (e.g. `us-west-2_AbCdEfGhI`) |
| `AI_TENANT_COGNITO_CLIENT_ID` | **Yes** | — | Cognito App Client ID |
| `AI_TENANT_IT_ADMIN_EMAIL` | No | `jsmith@lusd.local` | IT Admin login email |
| `AI_TENANT_IT_ADMIN_PASSWORD` | **Yes** | — | IT Admin Cognito password |
| `AI_TENANT_CTO_EMAIL` | No | `msantos@lusd.local` | CTO login email (viewer) |
| `AI_TENANT_CTO_PASSWORD` | No | — | CTO Cognito password |
| `AI_TENANT_PROVISION_SECRET` | **Yes** (setup only) | — | Backend provision secret |
| `AI_TENANT_UPLOAD_TIMEOUT` | No | `120` | Seconds to wait for scan completion |
| `AI_TENANT_NEO4J_URI` | No | `bolt://localhost:7687` | Neo4j URI (Phase 2 direct graph checks) |
| `AI_TENANT_NEO4J_USER` | No | `neo4j` | Neo4j username |
| `AI_TENANT_NEO4J_PASSWORD` | No | — | Neo4j password |
| `ANTHROPIC_API_KEY` | No* | — | Anthropic API key for CSAT scorer (Claude Haiku). If missing, CSAT scores are skipped and the session records WARN instead of a numeric score. |

*Required for CSAT scoring. Without it, chat sessions still run and responses are stored, but quality evaluation is disabled.

**How to find the values:**
- `COGNITO_USER_POOL_ID` — AWS Console → Cognito → User Pools → your pool → Pool ID
- `COGNITO_CLIENT_ID` — AWS Console → Cognito → User Pools → App clients → Client ID
- `PROVISION_SECRET` — `backend/.env` file or AWS SSM: `aws ssm get-parameter --name /pathdefend/provision_secret`

---

## CLI Reference

All commands run from the `ai_tenant/` directory with the venv active.

```bash
# Show district status (device counts, vuln count, pass streak)
python -m src.runner status

# Run one full weekly cycle (upload 5 scans + audit)
python -m src.runner weekly

# Advance district state one day (local only, no API calls)
python -m src.runner daily

# Advance to a specific date
python -m src.runner daily --sim-date 2026-09-01

# Simulate N days (every 7th day also runs a weekly upload)
python -m src.runner advance 90

# Production mode: daily engine at 00:01, weekly cycle Mon 09:00
python -m src.runner --schedule
```

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success / PASS |
| 1 | FAIL (audit failed) or error |

---

## Logs and Observability

### `logs/consecutive_passes.json`
The primary health metric. Check this first.
```json
{ "consecutive": 4, "last_result": "PASS", "last_updated": "2026-07-07T09:45:12Z" }
```

### `logs/audit_log.jsonl`
One JSON record per weekly audit. Each record contains:
- `sim_date` — what date the district was in
- `result` — `"PASS"` or `"FAIL"`
- `checks` — all individual check results (name, layer, result, detail)
- `failing_checks` — list of check names that failed
- `consecutive_passes` — streak at time of this audit

### `logs/upload_log.jsonl`
One JSON record per weekly upload run. Each record contains:
- `scans` — array of per-scan results with `scan_id`, `assets_discovered`, `attack_paths`, `parse_errors`
- `total_uploaded` / `total_errors`

### `logs/csat/YYYY-MM-DD-raw.json`
Raw chat session output — the chatbot's verbatim responses before scoring. Useful for debugging low CSAT scores.
```json
{
  "sim_date": "2026-07-07",
  "conversation_id": "conv-uuid",
  "questions_asked": 3,
  "responses": [
    { "question_id": "T4", "question": "Is anything on CISA's Known Exploited...", "response": "...", "ok": true }
  ]
}
```

### `logs/csat/YYYY-MM-DD.json`
Scored CSAT record. Each response has `relevance`, `actionability`, `clarity`, `overall`, and `notes` from Claude Haiku.
Session CSAT is the average across all scored responses; `csat_status` is `PASS` / `WARN` / `FAIL`.

### `logs/csat/monthly-summary.json`
Rolling 52-week summary. Key fields: `avg_csat_4wk`, `status_last_4wk` (pass/warn/fail counts).

### `logs/cs/YYYY-MM.json`
Monthly health report generated by Jordan Kim (CS Agent) on the first Monday of each month.
```json
{
  "month": "2026-07",
  "health_score": 91,
  "status": "green",
  "consecutive_passes": 6,
  "avg_csat_4wk": 4.4,
  "highlights": ["..."],
  "concerns": ["..."],
  "action": "No action required — product performing well"
}
```

### `logs/cs/escalations.jsonl`
Append-only escalation log. One JSON record per escalation:
```json
{"date": "2026-07-07", "trigger": "csat_below_3", "detail": "session_csat=2.8", "severity": "high"}
```

### `logs/scheduler.log` / `logs/scheduler-error.log`
Stdout and stderr from the launchd scheduler process. All weekly cycle and daily engine log output goes to `scheduler.log`. Python tracebacks and uncaught errors go to `scheduler-error.log`.

### `district_state/changelog/`
One `.jsonl` file per simulated day. Immutable event log. Useful for debugging why state is in a particular condition.

---

## Troubleshooting

### `AuthError: Cognito auth failed`
- Verify `AI_TENANT_IT_ADMIN_PASSWORD` is set correctly
- Verify `AI_TENANT_COGNITO_CLIENT_ID` matches your app client
- Verify the app client has `ALLOW_USER_PASSWORD_AUTH` enabled (see Prerequisites)

### `seed_tenant.py` fails with `AccessDeniedException`
- Your AWS credentials don't have `cognito-idp:AdminCreateUser` permission
- Add the permission to the IAM role/user you're using

### `weekly` fails with `HTTP 401`
- The tenant wasn't created — run `seed_tenant.py` first
- Or the token expired mid-run — the client auto-refreshes, but check for clock skew

### Scan stuck at `pending` / `TimeoutError`
- Backend ECS service may be down — check ECS task health in AWS Console
- Increase `AI_TENANT_UPLOAD_TIMEOUT` if files are large

### Attack paths missing (FAIL on Layer 3)
This is the most important failure class. It means PathDefend is not detecting a K-12 attack path it should detect. Check:
1. Did all 5 scans upload and complete? (check `logs/upload_log.jsonl`)
2. Are the permanent CVEs present in `district_state/current.json`?
3. Are the Meraki flat-network flows present in the generated CSV? (`python -c "from src.generators.district_state import load_state; from src.generators.parsers.meraki_generator import generate; print(generate(load_state())[:500])"`)
4. Check the backend ECS logs for graph traversal errors

### `current.json` is corrupt or missing
Delete it and re-run any command — it will be auto-regenerated from permanent fixtures.
```bash
rm district_state/current.json
python -m src.runner status   # regenerates
```

---

## Extending to Phase 2

Phase 1 covers 5 parsers and 2 agents. Phase 2 adds the remaining 36 parsers and 4 more agents. To add a new generator:

1. **Create** `src/generators/parsers/<tool>_generator.py`
   - Import `DistrictState` and `to_csv` from `base_generator`
   - Implement `generate(state: DistrictState) -> str`
   - Output CSV headers that match the backend parser's `DETECT_HEADERS`

2. **Add a `ScanSpec`** in `src/generators/weekly_generator.py`

3. **Update the auditor** in `src/agents/auditor.py` — add expected asset count range for the new parser

4. See `CLAUDE.md` for the exact data schemas, parser slug list, and coding patterns.
