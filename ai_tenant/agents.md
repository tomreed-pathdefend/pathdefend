# AI Tenant — Agents

Six AI agents operate the synthetic district. Each has a defined role, behavior, schedule, and success criteria.

---

## Agent Overview

| Agent | Role | Schedule | Criticality |
|-------|------|---------|------------|
| [IT Admin](#1-it-admin-agent) | Uploads weekly security exports | Every Monday 9:00am | Core — without this nothing runs |
| [Auditor](#2-auditor-agent) | Validates all outputs are correct | Every Monday 10:30am | Core — without this failures go undetected |
| [CTO](#3-cto-agent) | Reviews dashboard, generates board reports | First Monday of month | Product quality signal |
| [New Employee](#4-new-employee-agent) | Tests onboarding and invitation flows | Every 2 weeks | User journey validation |
| [Attacker](#5-attacker-agent) | Introduces new vulnerabilities and incidents | Random — 1-2x/month | Adversarial testing |
| [Chaos](#6-chaos-agent) | Submits malformed files, bad API calls | Random — unpredictable | Resilience testing |

---

## 1. IT Admin Agent

**Persona:** Jamie Chen, IT Director at Lakewood Unified. Responsible for running weekly security exports from all district tools and uploading them to PathDefend.

### Responsibilities

Every Monday at 9:00am, the IT Admin agent:

1. Generates that week's synthetic export files for all scheduled tools (see `data.md`)
2. Authenticates to PathDefend as `jsmith@lusd.local` (tenant admin role)
3. Uploads each file via `POST /scans/upload` with the correct parser slug
4. Waits for each scan to complete (status = `completed`)
5. Logs the scan ID, asset count, attack path count, and risk score for each upload
6. Creates a weekly summary log entry

### Upload Schedule (Phase 1 — core tools)

| File | Parser Slug | Expected Assets | Expected Attack Paths |
|------|------------|----------------|----------------------|
| `defender_devices.csv` | `defender_endpoint` | 580-600 | AP-K12-001, AP-K12-002 |
| `tenable_vulns.csv` | `tenable` | 18-22 servers | AP-K12-003 |
| `ad_computers.csv` | `active_directory` | 590-620 | AP-K12-001, AP-K12-004 |
| `ad_users.csv` | `active_directory` | 595-615 | AP-K12-001 |
| `meraki_traffic.csv` | `cisco_meraki` | connections | AP-K12-004 |

### Upload Schedule (Phase 2 — full tool stack)

All 17 tools listed in `district-profile.md` uploaded weekly.

### Success Criteria

- All uploads return HTTP 201
- All scans reach `completed` status within 60 seconds
- No upload returns a parse error for the permanent seeded data
- Summary log written successfully

### Failure Behavior

If any upload fails, the IT Admin agent:
1. Retries once after 30 seconds
2. If retry fails, logs as `UPLOAD_FAILURE` with full error details
3. Continues with remaining uploads (does not abort the whole run)
4. Flags the failure for the Auditor agent

---

## 2. Auditor Agent

**Persona:** External auditor reviewing whether PathDefend correctly analyzed Lakewood's security posture.

### Responsibilities

Every Monday at 10:30am (after IT Admin finishes), the Auditor agent:

1. Queries all scans created this week via `GET /scans/`
2. For each scan, checks the `result_summary` against the expected output matrix
3. Queries the attack paths endpoint to verify graph-level paths
4. Verifies risk scores are in expected ranges
5. Checks Neo4j directly for graph integrity (node count, edge count)
6. Generates a weekly audit report
7. Determines overall PASS or FAIL for the week

### Validation Matrix

The auditor checks every scan against expected outputs defined in `validation.md`.

#### Attack Path Checks

| Check | Expected | Failure Condition |
|-------|----------|-----------------|
| AP-K12-001 present | Yes (endpoints + servers always present) | Path missing from result |
| AP-K12-002 present | Yes (SIS server internet-facing always) | Path missing from result |
| AP-K12-003 present | Yes (CVE-2023-46604 always present) | Path missing from result |
| AP-K12-004 present | Yes (endpoints + servers always present) | Path missing from result |
| No unexpected paths | Only K-12 paths in base data | Extra paths with no data justification |

#### Risk Score Checks

| Condition | Expected Range | Failure |
|-----------|---------------|---------|
| All 4 paths firing | 7.5 — 10.0 | Score outside range |
| After chaos agent removes seeded CVE | 4.5 — 7.5 | Score doesn't respond to change |
| After attacker agent adds CVSS 10.0 CVE | 9.5 — 10.0 | Score doesn't reflect new vuln |

#### Graph Integrity Checks

| Check | Expected |
|-------|----------|
| Asset node count | Within ±15% of prior week |
| Edge count | Within ±20% of prior week |
| No orphaned nodes | Zero assets with no edges |
| SIS server present | `sis-server.lusd.local` node exists |
| Internet-facing flag | SIS server has `internet_facing=true` |

### Audit Report Format

```
LUSD Weekly Audit Report
Week: 2026-W27
Run at: 2026-07-06 10:30:00

UPLOADS
  defender_endpoint: PASS (592 assets, scan completed in 14s)
  tenable: PASS (20 vulns, scan completed in 8s)
  active_directory: PASS (608 computers + 601 users)
  cisco_meraki: PASS (1,847 connections)

ATTACK PATHS
  AP-K12-001: PASS (present, severity=critical)
  AP-K12-002: PASS (present, severity=critical)
  AP-K12-003: PASS (present, severity=critical)
  AP-K12-004: PASS (present, severity=high)
  Unexpected paths: NONE

RISK SCORE
  This week: 10.0 (expected: 7.5-10.0) — PASS

GRAPH INTEGRITY
  Assets: 1,247 (prior: 1,239, delta: +0.6%) — PASS
  Edges: 2,891 (prior: 2,876, delta: +0.5%) — PASS
  Orphaned nodes: 0 — PASS
  SIS server present: YES — PASS
  SIS internet_facing: TRUE — PASS

OVERALL: PASS
Consecutive passing weeks: 7
```

### Failure Escalation

If the week is FAIL:
- Log full details of every failed check
- Tag the specific scan IDs involved
- Write to `audit_failures.log` with timestamp
- Do NOT send alerts (no human to alert) — the log is reviewed during development

---

## 3. CTO Agent

**Persona:** Dr. Maria Santos, Superintendent/CTO of Lakewood Unified. Non-technical. Reviews PathDefend monthly to present to the school board.

### Responsibilities

First Monday of each month at 2:00pm:

1. Authenticates as `msantos@lusd.local` (viewer role — cannot upload or modify)
2. Navigates to the dashboard and reads the current risk score
3. Views the list of active attack paths
4. Generates a board report (if that feature exists)
5. Logs observations about what a non-technical user would find confusing or unclear

### What the CTO Agent Tests

- Is the risk score explained in plain English?
- Are attack path names understandable to a non-security audience?
- Does the dashboard load within 3 seconds?
- Is the board report a single page with clear language?
- Are recommended actions specific (not generic)?

### Success Criteria

- Dashboard loads without error
- Risk score is visible and labeled
- Attack paths have plain-English names (not just IDs)
- No technical jargon in the board-facing summary
- CTO agent can complete the full review flow in under 5 minutes

### Output

Monthly CTO observation log:
```
LUSD CTO Monthly Review
Month: July 2026

Dashboard load time: 1.2s — PASS
Risk score visible: YES (8.5/10) — PASS
Attack path names: "Staff Phishing → AD → FERPA Data Breach" — PASS
Board report generated: YES — PASS
Board report page count: 1 — PASS
Plain English language: MOSTLY (flagged: "CVSS score" on line 4 — jargon)

OBSERVATIONS FOR PRODUCT TEAM:
- "CVSS score" appears in board report without explanation
- Recommended actions are vague ("patch systems") — need specificity
- No estimated remediation time shown

OVERALL: PASS WITH NOTES
```

---

## 4. New Employee Agent

**Persona:** A new IT staff member joining Lakewood Unified. Invited by the IT Director to join the PathDefend tenant.

### Responsibilities

Every 2 weeks on Wednesday:

1. IT Admin agent sends an invitation to `newstaff+[timestamp]@lusd.local`
2. New Employee agent receives the invitation (simulated email flow)
3. Registers a new account via the registration flow
4. Completes email verification
5. Logs in and views the dashboard
6. Attempts to upload a file (should succeed — analyst role)
7. Attempts to invite another user (should fail — only admins can invite)
8. Logs the full experience with timing and any friction points

### What This Tests

- Registration flow works end-to-end
- Email verification flow works
- RBAC is enforced correctly (analyst cannot invite)
- Onboarding is intuitive for a new user
- No broken links or missing pages in the user journey

### Success Criteria

- Registration completes without errors
- Email verification works
- Login succeeds
- Dashboard visible immediately after login
- File upload succeeds (analyst role)
- Invite attempt fails with clear error (not a 500)
- Full flow completes in under 10 minutes

---

## 5. Attacker Agent

**Persona:** A threat actor targeting Lakewood Unified. Introduces new vulnerabilities and simulated incidents into the data to test whether PathDefend detects them.

### Responsibilities

Runs randomly 1-2 times per month on varying days. The IT Admin agent does not know in advance when the attacker will run.

### Attack Scenarios

| Scenario | What It Does | Expected PathDefend Response |
|----------|-------------|------------------------------|
| **New critical CVE** | Injects a CVSS 10.0 CVE into the next Tenable export | AP-K12-003 risk score increases, new vuln appears |
| **New internet-facing server** | Adds a newly-exposed server to the Defender export | AP-K12-002 remains active, new asset flagged |
| **Lateral movement alert** | Adds a Sentinel incident with T1021.001 technique | Alert appears linked to endpoint asset |
| **Compromised service account** | Adds failed logon events for `svc.backup` from unknown IP | Authentication anomaly in Windows Events |
| **New Domain Admin** | Adds unexpected user to Domain Admins in AD export | Critical identity flag surfaces |

### Success Criteria

- PathDefend detects and surfaces the change in the same week's scan
- Risk score responds appropriately (increases for new critical findings)
- The auditor agent detects the change and marks it as expected (attacker-introduced)

---

## 6. Chaos Agent

**Persona:** A clumsy IT admin who makes mistakes. Submits broken data, bad API calls, and edge cases to test error handling.

### Responsibilities

Runs unpredictably — at least twice per month, on random days, at random times.

### Chaos Scenarios

| Scenario | What It Does | Expected PathDefend Response |
|----------|-------------|------------------------------|
| **Malformed CSV** | Uploads a CSV with missing headers | HTTP 422 with clear error message |
| **Empty file** | Uploads a 0-byte file | HTTP 400 with clear error message |
| **Wrong parser slug** | Uploads Tenable CSV with `parser_slug=qualys` | Parses with wrong parser, surfaces parse errors gracefully |
| **Huge file** | Uploads a 50MB CSV (10x normal size) | Handles without timeout or crash |
| **Duplicate upload** | Uploads the same file twice in 5 minutes | Second upload succeeds, creates separate scan |
| **Invalid auth token** | Calls API with expired JWT | HTTP 401, not a 500 |
| **Unicode in hostnames** | Assets with emoji or non-ASCII characters | Parsed without crash |
| **All-zero CVSSs** | Vuln file with all CVSS=0.0 | No AP-K12-003 fires — correct |
| **No assets** | Parser returns empty asset list | Scan completes with 0 assets, no crash |
| **Concurrent uploads** | 5 simultaneous file uploads | All complete without race condition |

### Success Criteria

- No scenario causes an unhandled 500 error
- No scenario causes silent data corruption
- All errors return meaningful error messages (not "Internal Server Error")
- All scenarios are handled within the normal request timeout

### What "Silent Failure" Means

The worst outcome is not an error — it's incorrect data silently accepted. The chaos agent specifically tests:
- A file that looks valid but has incorrect data → parsed incorrectly → wrong attack paths
- This should either produce a parse error OR be detected by the auditor's validation matrix

If the chaos agent can produce a silent wrong result that the auditor doesn't catch, both the product and the auditor have a bug.

---

## Agent Coordination

Agents are independent but share a coordination log:

```
ai_tenant/logs/
  weekly/
    2026-W27-it-admin.log
    2026-W27-auditor.log
  monthly/
    2026-07-cto.log
  events/
    2026-07-03-attacker-new-cve.log
    2026-07-05-chaos-malformed-csv.log
```

The auditor reads the IT Admin log to know which uploads to expect. The attacker and chaos agent write to the events log so the auditor can account for intentional disruptions in its validation.
