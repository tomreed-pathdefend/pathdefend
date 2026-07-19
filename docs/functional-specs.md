# PathDefend — Functional Specifications

**Product:** PathDefend — K-12 Attack Path Intelligence Platform
**Version:** Phase 1
**Audience:** QA engineers, manual testers, automated QA agents
**Environment:** `https://app.pathdefend.com` (production) / `http://localhost:3000` (local)
**API Base:** `https://api.pathdefend.com/api/v1`
**Last Updated:** 2026-07-12

---

## How to Read This Document

Each section describes one feature area. For each page or behavior:
- **Preconditions** — what must be true before testing
- **Steps** — what to do
- **Expected Result** — what must happen (testable assertion)
- **Role** — minimum role required to access
- **Priority** — P1 (ship blocker) / P2 (important) / P3 (nice to have)

Test users for the Lakewood synthetic district are defined in [Section 1.3](#13-test-users).

---

## Table of Contents

1. [Authentication & Session Management](#1-authentication--session-management)
2. [Dashboard](#2-dashboard)
3. [Attack Paths](#3-attack-paths)
4. [Scans](#4-scans)
5. [Vulnerabilities](#5-vulnerabilities)
6. [Inventory (Assets)](#6-inventory-assets)
7. [Alerts](#7-alerts)
8. [Network](#8-network)
9. [Chatbot](#9-chatbot)
10. [Templates](#10-templates)
11. [Integrations](#11-integrations)
12. [Report](#12-report)
13. [Members (Team Management)](#13-members-team-management)
14. [Settings](#14-settings)
15. [Role-Based Access Control](#15-role-based-access-control)
16. [API Contracts](#16-api-contracts)
17. [Error States & Edge Cases](#17-error-states--edge-cases)
18. [Data Integrity Rules](#18-data-integrity-rules)
19. [PathDefend Collector](#19-pathdefend-collector)

---

## 1. Authentication & Session Management

### 1.1 Login Page

**Route:** `/login`
**Role:** Public (unauthenticated)
**Priority:** P1

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to `https://app.pathdefend.com/login` | Login page renders with email field, password field, and "Sign In" button |
| 2 | Navigate to any protected route (e.g. `/dashboard`) while logged out | Redirected to `/login` |
| 3 | Submit form with empty email | Validation error: "Email is required" (client-side, no API call) |
| 4 | Submit form with invalid email format (e.g. `notanemail`) | Validation error: "Invalid email" (client-side) |
| 5 | Submit form with empty password | Validation error: "Password is required" |
| 6 | Submit form with correct email, wrong password | Error message displayed: "Incorrect username or password" (from Cognito). Form remains, fields not cleared |
| 7 | Submit form with non-existent email | Error message displayed: "Incorrect username or password" (same as wrong password — do not reveal whether account exists) |
| 8 | Submit form with valid credentials (IT Admin) | Redirected to `/attack-paths` or `/dashboard`. Auth token stored (Cognito ID token in memory/localStorage). No console errors. |
| 9 | Submit form with valid credentials (CTO/viewer) | Same redirect as above |
| 10 | After successful login, navigate to `/login` | Redirected away to dashboard (already authenticated) |

**Not in scope (Phase 1):** SSO, MFA, social login.

---

### 1.2 Registration Page

**Route:** `/register`
**Role:** Public
**Priority:** P2

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to `/register` | Form with: Company Name, Full Name, Email, Password, Confirm Password |
| 2 | Submit with all fields valid | Cognito user created. Redirect to `/verify` with instruction to check email |
| 3 | Submit with already-registered email | Error: "An account with this email already exists" |
| 4 | Submit with password < 12 chars | Client-side error: "Password must be at least 12 characters" |
| 5 | Submit with mismatched passwords | Client-side error: "Passwords do not match" |

---

### 1.3 Test Users

The Lakewood Unified School District synthetic tenant has these test accounts:

| User | Email | Password | Role | Use For |
|------|-------|----------|------|---------|
| IT Admin | `jsmith@lusd.local` | `LakewoodIT#2026!` | owner | Upload scans, team management |
| CTO | `msantos@lusd.local` | `LakewoodCTO#2026!` | viewer | Read-only browsing |

> **Note:** The CTO user has `viewer` role and cannot access Attack Paths, Scans upload, or Members pages.

---

### 1.4 Session & Token Behavior

**Role:** Any authenticated user
**Priority:** P1

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Log in, wait 60+ minutes without activity, then navigate | Token auto-refreshed or re-login prompt shown. User never sees a raw 401 JSON error |
| 2 | Open two browser tabs while logged in | Both tabs share the same session (same tenant context) |
| 3 | Log in, open DevTools → Network tab, observe API calls | All requests to `/api/v1/` include `Authorization: Bearer <id-token>` header |
| 4 | Manually clear `localStorage`/cookies, refresh page | Redirected to `/login` |

---

### 1.5 Logout

**Route:** Any page → Sidebar → "Sign Out"
**Priority:** P1

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Click "Sign Out" in sidebar | Session cleared, redirected to `/login` |
| 2 | After logout, press browser Back button to `/dashboard` | Redirected back to `/login` |
| 3 | After logout, manually paste a protected URL | Redirected to `/login` |

---

### 1.6 Email Verification

**Route:** `/verify`
**Priority:** P2

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to `/verify` after registration | Page shows instruction to check email for verification code |
| 2 | Enter correct 6-digit verification code | Account confirmed; redirect to `/login` or dashboard |
| 3 | Enter incorrect code | Error: "Invalid verification code" |
| 4 | Click "Resend Code" | New code sent; success message shown |

---

## 2. Dashboard

**Route:** `/dashboard`
**Role:** analyst+
**Priority:** P1

### 2.1 Summary Widgets

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Log in as IT Admin, navigate to `/dashboard` | Page loads within 3 seconds. Tenant name "Lakewood Unified School District" visible in sidebar |
| 2 | Check attack path count widget | Shows integer ≥ 4 (all K-12 paths present) |
| 3 | Check total assets widget | Shows integer ≥ 550 (Lakewood has 580+ endpoints) |
| 4 | Check vulnerabilities widget | Shows integer ≥ 3 (permanent CVEs always present) |
| 5 | Check risk score widget | Shows a numeric or visual risk score (0–10 scale or color-coded) |
| 6 | Observe page for error toasts or console errors | None. No red error banners, no 500/403 errors in console |

### 2.2 Trend Chart

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Observe the trend/history chart area | Chart element renders (SVG or Canvas). Not blank/empty |
| 2 | Hover over a data point | Tooltip shows date and metric value |
| 3 | After 90+ days of data, chart shows time series | X-axis shows dates spanning the available data range |

---

## 3. Attack Paths

**Route:** `/attack-paths`
**Role:** analyst+
**Priority:** P1 (core product feature)

### 3.1 Page Load & List View

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to `/attack-paths` | Page loads within 5 seconds. No blank screen, no spinner stuck indefinitely |
| 2 | Count paths shown in list | ≥ 4 paths listed (all K-12 patterns must be present) |
| 3 | Check for AP-K12-001 | Path with label/ID `AP-K12-001` or name "Staff Phishing → AD → FERPA Data Breach" visible |
| 4 | Check for AP-K12-002 | Path with label/ID `AP-K12-002` or name containing "Vendor VPN" or "PowerSchool" visible |
| 5 | Check for AP-K12-003 | Path with label/ID `AP-K12-003` or name containing "Unpatched SIS" visible |
| 6 | Check for AP-K12-004 | Path with label/ID `AP-K12-004` or name containing "Student Device" visible |
| 7 | Check severity badges | Each path row has a severity chip. AP-K12-003 and AP-K12-002 should show Critical or High |

### 3.2 Path Detail Panel

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Click any path in the list | Side panel opens with: entry node, target node, technique list, severity badge |
| 2 | Verify MITRE technique IDs in panel | At least one technique ID matching pattern `T\d{4}` (e.g. T1190, T1021) |
| 3 | Verify CVE listed (for AP-K12-003) | `CVE-2023-46604` referenced in AP-K12-003 details |
| 4 | Close the panel | Panel closes; list view returns to normal |

### 3.3 Graph View

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Click "Graph" tab or toggle | Graph visualization renders (nodes and edges visible). No blank canvas |
| 2 | Verify nodes present | At least 4 nodes visible representing assets (endpoints, servers, databases) |
| 3 | Verify server nodes labeled | Node for `sis-server` or `dc01` or similar server visible |
| 4 | Verify edges present | At minimum 2 edges (arrows) connecting nodes |
| 5 | Click a node | Node highlights; sidebar shows node details (name, type, severity, IP if known) |
| 6 | Hover a node | Tooltip or highlight indicates the node is interactive |
| 7 | Change layout to Horizontal | Graph redraws in horizontal tree layout |
| 8 | Change layout to Vertical | Graph redraws in vertical tree layout |
| 9 | Change layout to Force | Graph redraws with force-directed layout (nodes spread organically) |
| 10 | Change layout to Circle | Graph redraws with circular node arrangement |
| 11 | Zoom in/out (scroll or pinch) | Graph scales; nodes remain readable |
| 12 | Pan the graph (drag) | Graph pans without losing nodes off-screen permanently |

### 3.4 Date Navigation

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Observe date picker at top | Shows the most recent snapshot date (latest `sim_date` uploaded) |
| 2 | Click "Daily Snapshot" button | Snapshot data shown (from DailySnapshot table for that date) |
| 3 | Navigate to a date with data (previous day) | Attack paths for that date shown; graph/list updates |
| 4 | Navigate to a date with no data | Empty state message shown ("No data available for this date"). Page does not crash |
| 5 | Navigate to a future date | Empty state shown. No crash |

### 3.5 Viewer Role — Access Denied

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Log in as CTO (viewer role), navigate to `/attack-paths` | Access denied message OR redirect. Attack paths **not** visible to viewer role |

---

## 4. Scans

**Route:** `/scans`
**Role:** analyst+ (upload); viewer (list/view)
**Priority:** P1

### 4.1 Scan List

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to `/scans` logged in as IT Admin | Paginated list of scans. Each row shows: name, parser/tool, status badge, findings summary, date |
| 2 | Verify all scans show status `completed` | No rows with `failed` or `pending` status (after a successful advance cycle) |
| 3 | Check scan count after 90-day advance | ≥ 720 total scans (90 days × 8 scans/day minimum for Lakewood) |
| 4 | Look for defender_endpoint scans | At least one scan named containing "Defender Endpoint" |
| 5 | Look for tenable scans | At least one scan named containing "Tenable" |
| 6 | Look for chrome_management scans | At least one scan named containing "Chrome" |
| 7 | Sort by date descending | Most recent sim_date appears first |
| 8 | Sort by date ascending | Oldest sim_date appears first |
| 9 | Filter by parser slug (e.g. "tenable") | Only tenable scans shown |

### 4.2 Scan Detail

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Click any completed scan row | Detail view opens showing: name, parser, status, scan date, processing time |
| 2 | Check assets_discovered field | Integer > 0 for defender_endpoint scan (580+ assets expected) |
| 3 | Check attack_paths in result_summary | For defender_endpoint: list includes AP-K12-001 through AP-K12-004 |
| 4 | Check vulnerabilities summary | For tenable scan: critical count ≥ 2 (permanent CVEs) |
| 5 | Check parse_errors | Should be 0 for all standard scans |

### 4.3 Upload a New Scan (CSV)

**Precondition:** Logged in as IT Admin (owner or admin role)
**Test file:** Any valid defender_endpoint CSV export (or use the generated file from `ai_tenant/tenants/lakewood/scan-uploads/`)

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Click "Upload Scan" or "New Scan" button | Upload dialog/modal opens |
| 2 | Enter scan name "Test Upload 001" | Name field accepts text |
| 3 | Select parser: "defender_endpoint" from dropdown | Dropdown shows all 41 parser options; "defender_endpoint" selectable |
| 4 | Attach a valid defender_endpoint CSV file | File name shown in UI |
| 5 | Click Submit/Upload | Request sent. Scan appears in list with `pending` or `running` status |
| 6 | Wait for scan to complete (poll or page refresh) | Status changes to `completed`. Findings populated |
| 7 | Verify scan appears in attack paths | After upload, AP-K12-001 through AP-K12-004 present at `/attack-paths` |

### 4.4 Upload — Invalid File Handling

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Upload a `.txt` file with random text | Error shown: "Could not detect parser" or "Invalid file format" |
| 2 | Upload an empty CSV (headers only, no rows) | Upload completes with `completed` status; `assets_discovered=0`; no crash |
| 3 | Upload without selecting a file | Submit button disabled or validation error shown |
| 4 | Upload a JSON file with `defender_alerts` parser selected | Accepted (JSON uploads supported for alert parsers) |

### 4.5 Delete a Scan

**Role:** admin+
**Priority:** P2

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Select a scan, click Delete | Confirmation prompt appears |
| 2 | Confirm deletion | Scan removed from list. 204 response from API |
| 3 | Verify graph not affected | Attack paths still present (Neo4j graph not deleted on scan delete) |

---

## 5. Vulnerabilities

**Route:** `/vulnerabilities`
**Role:** analyst+
**Priority:** P1

### 5.1 Vulnerability List

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to `/vulnerabilities` | Paginated list renders. Summary bar shows: total count, KEV count, critical count, average CVSS |
| 2 | Verify CVE-2023-46604 present | Row with CVE `CVE-2023-46604` visible. Asset column shows `sis-server` or `sis-server.lusd.local` |
| 3 | Verify CVE-2023-46604 severity | Risk badge reads `Critical`. CVSS displayed as `9.8` |
| 4 | Verify CVE-2021-34527 present | Row with `CVE-2021-34527` (PrintNightmare). Asset: `dc01.lusd.local`. CVSS: 8.8 |
| 5 | Verify CVE-2023-23397 present | Row with `CVE-2023-23397` (Outlook NTLM). Asset: `WIN-STAFF-042`. CVSS: 9.8 |
| 6 | Verify CVE-2023-46604 KEV indicator | KEV badge or icon visible on that row (actively exploited) |
| 7 | List sorted by CVSS descending by default | Highest CVSS (9.8) rows appear first |
| 8 | Check CVSS color coding | 9.0+ = red/bold, 7.0–8.9 = orange, 4.0–6.9 = yellow, 0–3.9 = blue/gray |

### 5.2 Filtering

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Filter by severity: Critical | Only Critical rows shown. Count updates in summary bar |
| 2 | Filter by severity: High | Only High rows shown |
| 3 | Filter by KEV: On | Only KEV-flagged vulnerabilities shown |
| 4 | Clear all filters | All vulnerabilities return |
| 5 | Search by CVE number | Type "CVE-2023-46604" in search; matching row(s) shown |

### 5.3 Date Navigation

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Use date picker to navigate to a past date | Vulnerabilities active on that date shown |
| 2 | Navigate to a date before any data exists | Empty state, no crash |
| 3 | Navigate to most recent date | All current vulnerabilities shown |

### 5.4 Vulnerability Detail

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Click on CVE-2023-46604 row | Detail panel or page opens |
| 2 | Verify CVE description shown | Name: "Apache ActiveMQ Remote Code Execution" (or similar) |
| 3 | Verify affected asset shown | `sis-server.lusd.local` |
| 4 | Verify port shown | Port `61616` |
| 5 | Verify CVSS score shown | `9.8` |

---

## 6. Inventory (Assets)

**Route:** `/inventory`
**Role:** analyst+
**Priority:** P1

### 6.1 Asset List

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to `/inventory` | Asset list renders with total count and type breakdown |
| 2 | Check total asset count | ≥ 550 (Lakewood has 580 Windows endpoints + 6 servers) |
| 3 | Verify type breakdown visible | Counter shows breakdown by type (e.g., "Endpoint: 580", "Server: 6", "Chromebook: 1400") |
| 4 | Search for "dc01" | Row(s) matching `dc01.lusd.local` returned |
| 5 | Search for "sis-server" | Row for `sis-server.lusd.local` returned, shows internet-facing indicator |
| 6 | Search for "WIN-STAFF-001" | Row for that endpoint returned |

### 6.2 Filtering

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Filter by Type: Server | Only server rows shown (6 permanent servers for Lakewood) |
| 2 | Filter by internet-facing: Yes | Only internet-facing assets shown. `sis-server` present (public IP: 203.0.113.10) |
| 3 | Filter by severity: Critical | Only assets marked Critical shown |
| 4 | Clear filter | All assets return |

### 6.3 Asset Detail

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Click on `sis-server.lusd.local` row | Detail panel opens |
| 2 | Verify IP address shown | Internal IP: `10.3.0.10`. Public IP: `203.0.113.10` |
| 3 | Verify OS shown | "Windows Server 2019 Standard" |
| 4 | Verify role shown | "SIS" or "Student Information System" |
| 5 | Verify zone shown | "DMZ" |
| 6 | Verify internet-facing indicator | True / icon visible |
| 7 | Click on `dc01.lusd.local` | Detail shows: IP `10.4.0.10`, OS "Windows Server 2022 Datacenter", Role "Domain Controller" |

### 6.4 Date Navigation

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to earliest available date | Assets that existed on that date shown |
| 2 | Navigate to latest date | Full current inventory shown |

---

## 7. Alerts

**Route:** `/alerts`
**Role:** analyst+
**Priority:** P2

### 7.1 Alert List

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to `/alerts` | Alert list renders. Summary bar shows: total, critical count, unique techniques, affected assets |
| 2 | Verify MITRE technique IDs in rows | At least one row showing a technique like `T1566` (Phishing), `T1021` (Remote Services) |
| 3 | Verify severity column present | Each row has a severity badge (Critical / High / Medium / Low) |
| 4 | Verify provider column present | Each row shows which tool generated the alert (e.g., "defender_alerts") |
| 5 | Verify affected asset column | Each row references an asset name or IP |

### 7.2 Filtering

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Filter by severity: Critical | Only Critical alerts shown |
| 2 | Filter by MITRE technique | Dropdown or search narrows results to that technique |
| 3 | Clear filters | All alerts return |

### 7.3 Date Navigation

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Use date picker | Alerts from that specific date shown |
| 2 | Select date with no alerts | Empty state shown; no crash |

---

## 8. Network

**Route:** `/network`
**Role:** analyst+
**Priority:** P2

### 8.1 Network Visualization

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to `/network` | Network visualization renders (graph/topology or connection table) |
| 2 | Verify student → server VLAN connection visible | Flow from `10.2.x.x` (student VLAN) to `10.4.x.x` (server VLAN) present — this is the AP-K12-004 source |
| 3 | Verify vendor → SIS server connection | Connection to `sis-server` internal IP (`10.3.0.10`) visible |
| 4 | Verify protocol labels | Connection protocols labeled: SMB (445), RDP (3389), Kerberos (88), LDAP (389) |
| 5 | Click on a connection | Detail panel shows: source IP, destination IP, port, protocol, first/last seen |

---

## 9. Chatbot

**Route:** `/chatbot`
**Role:** analyst+
**Priority:** P2

### 9.1 Chat Interface

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to `/chatbot` | Chat interface renders with message input field and send button |
| 2 | Verify empty state message | Placeholder text visible in empty chat (e.g., "Ask me about your attack paths...") |

### 9.2 Sending Messages

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Type "What are my critical vulnerabilities?" and send | Response appears within 30 seconds |
| 2 | Verify response is not empty | Response contains at least 50 characters |
| 3 | Verify response references tenant data | Response contains CVE IDs, asset names, or K-12 specific context |
| 4 | Verify no error message | Response does not say "I encountered an error" or "I'm sorry, I can't" |
| 5 | Verify streaming behavior | Text appears progressively (stream), not all at once after delay |
| 6 | Ask "What attack paths do I have?" | Response mentions AP-K12 patterns or describes the attack chains |
| 7 | Ask "Which server is most at risk?" | Response references `sis-server` or similar high-risk asset |

### 9.3 Conversation Management

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Send 3+ messages in sequence | All messages and responses visible in conversation thread |
| 2 | Click "New Chat" or equivalent | Thread cleared; new empty conversation starts |
| 3 | Verify conversation persists across page navigate | Leave `/chatbot`, return — previous conversation visible (if session-persisted) |

---

## 10. Templates

**Route:** `/templates`
**Role:** All authenticated users (view); admin+ (load)
**Priority:** P2

### 10.1 Template List

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to `/templates` | Template cards/list visible |
| 2 | Verify K-12 template present | Card labeled "K-12" or "K-12 School District" or containing "PowerSchool" visible |
| 3 | Verify template metadata shown | Each card shows: name, industry, node count, edge count, attack path count |
| 4 | Verify compliance frameworks shown | K-12 template shows frameworks (e.g., NIST, FERPA, CISA) |

### 10.2 Template Detail

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Click on K-12 template card | Detail view opens with full description |
| 2 | Verify attack path list shown | Lists the 4 K-12 attack paths (AP-K12-001 through AP-K12-004) with descriptions |
| 3 | Verify "Load Template" or "Apply" button visible | Button present for admin+ users |

### 10.3 Load Template (Admin+)

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Click "Load Template" on K-12 template | Confirmation prompt shown |
| 2 | Confirm | Success message. New scan record appears in `/scans` with type `template` and status `completed` |
| 3 | Navigate to `/attack-paths` | K-12 attack paths present from template data |

---

## 11. Integrations

**Route:** `/integrations`
**Role:** admin+
**Priority:** P3 (Phase 2 placeholder)

### 11.1 Integration Catalog

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to `/integrations` | Grid/list of integration connector cards renders |
| 2 | Verify card count | ≥ 35 connector cards visible |
| 3 | Verify "Coming Soon" / "Phase 2" labels | Each card (or a label/banner) indicates Phase 2 status |
| 4 | Verify Microsoft Defender card present | Card for Microsoft Defender visible |
| 5 | Verify Tenable card present | Card for Tenable / Tenable.io visible |
| 6 | Verify CrowdStrike card present | Card for CrowdStrike Falcon visible |
| 7 | Verify Cisco Meraki card present | Card for Cisco Meraki visible |
| 8 | Verify category tabs or filters | Categories: Endpoint, Vulnerability, Network, Identity, SIEM, Cloud |
| 9 | Click a connector card | Integration guide page opens at `/integrations/guide/[slug]` |

### 11.2 Integration Guide Page

**Route:** `/integrations/guide/[slug]`
**Priority:** P3

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to `/integrations/guide/defender_endpoint` | Documentation page renders with setup instructions |
| 2 | Verify auth type shown | Page shows how to export from this tool (CSV export steps, etc.) |
| 3 | Navigate to non-existent slug | 404 page shown. No crash |

---

## 12. Report

**Route:** `/report`
**Role:** analyst+
**Priority:** P2

### 12.1 Report Page

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to `/report` | Report preview renders |
| 2 | Verify tenant name present | "Lakewood Unified School District" visible |
| 3 | Verify risk score shown | Numeric or visual risk score present |
| 4 | Verify attack path section | Section describing attack paths in plain English (not technical jargon) |
| 5 | Verify recommendations section | At least 3 remediation recommendations listed |
| 6 | Verify compliance status | Compliance framework status shown (FERPA, CISA, NIST) |
| 7 | Verify PDF export button | "Export PDF" or "Download" button visible and clickable |
| 8 | Click PDF export | PDF download initiates. File is valid and not empty |
| 9 | Verify report is readable by non-technical audience | Language uses plain English (e.g., "student records database" not "Neo4j target node") |

---

## 13. Members (Team Management)

**Route:** `/members`
**Role:** admin+
**Priority:** P1

### 13.1 Member List

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Log in as IT Admin, navigate to `/members` | Member list visible. At minimum: IT Admin + CTO rows shown |
| 2 | Verify IT Admin row | Email: `jsmith@lusd.local`, Role: `owner`, Status: `active` |
| 3 | Verify CTO row | Email: `msantos@lusd.local`, Status: `active` |
| 4 | Verify role badges colored | Owner badge: purple (or distinct). Admin: blue. Analyst: green. Viewer: gray |
| 5 | Verify "You" label | Row for current logged-in user has "You" label or indicator |
| 6 | Log in as CTO (viewer), navigate to `/members` | Access denied or redirect (viewer cannot see members page) |

### 13.2 Invite a Member

**Precondition:** Logged in as IT Admin (owner)
**Priority:** P1

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Click "Invite Member" or "Add Member" button | Invite form appears with: email field, role dropdown |
| 2 | Verify role options | Dropdown shows: Admin, Analyst, Viewer (NOT Owner) |
| 3 | Enter email `newuser@lusd.local`, select Analyst, submit | New row appears in member list with status `invited`. Cognito invite email sent |
| 4 | Try to invite an email already in the tenant | Error: "This email is already a member or has a pending invite" |
| 5 | Submit invite form with empty email | Validation error: "Email is required" |
| 6 | Submit with invalid email format | Validation error: "Invalid email" |

### 13.3 Change Member Role

**Precondition:** Logged in as IT Admin (owner)
**Priority:** P2

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Click role dropdown on a non-owner member | Dropdown opens with role options |
| 2 | Change CTO's role from Viewer to Analyst | Role updates immediately. Badge changes to Analyst |
| 3 | Attempt to change own role as owner | Own role cannot be changed (control disabled or error shown) |
| 4 | Logged in as admin (not owner), try to change a member's role | Dropdown disabled or error (only owner can change roles) |

### 13.4 Remove a Member

**Precondition:** Logged in as IT Admin (owner)
**Priority:** P2

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Click delete/remove icon on a non-owner member | Confirmation prompt: "Are you sure you want to remove [email]?" |
| 2 | Confirm removal | Member row disappears. 204 response |
| 3 | Attempt to remove owner member | Delete button disabled or hidden for owner rows |
| 4 | Attempt to remove self | Delete button disabled or error shown |

---

## 14. Settings

**Route:** `/settings`
**Role:** admin+
**Priority:** P2

### 14.1 Profile Section

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to `/settings` | Settings page renders with profile section |
| 2 | Verify name field | Shows current user's display name (e.g., "John Smith") |
| 3 | Verify email field | Shows `jsmith@lusd.local`. Read-only (cannot be changed) |
| 4 | Edit name to "John A. Smith", save | Success message. Name updated |
| 5 | Refresh page | Updated name persists |

### 14.2 Change Password

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Enter correct current password, new password "SecureNewPass#99", confirm it | Success: "Password updated successfully" (or similar). No redirect |
| 2 | Enter wrong current password | Error: "Current password is incorrect" |
| 3 | Enter new password < 12 characters | Validation error: "Password must be at least 12 characters" |
| 4 | Enter mismatched new/confirm passwords | Validation error: "Passwords do not match" |

### 14.3 Notification Toggles

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Toggle "Email notifications" off | Toggle updates immediately. Preference saved (localStorage) |
| 2 | Refresh page | Toggle state persists (loaded from localStorage) |
| 3 | Toggle "Critical path alerts" | Toggle updates. Persisted |

### 14.4 Cloud Integrations (Stubs)

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Check AWS, Azure, GCP integration buttons | All present but disabled with "Coming soon" label |
| 2 | Attempt to click a disabled button | No action taken. No crash |

---

## 15. Role-Based Access Control

This section defines which routes and actions are accessible per role. Test with a fresh session for each role.

### 15.1 Route Access Matrix

| Route | owner | admin | analyst | viewer |
|-------|:-----:|:-----:|:-------:|:------:|
| `/dashboard` | ✓ | ✓ | ✓ | ✓ |
| `/attack-paths` | ✓ | ✓ | ✓ | ✗ |
| `/scans` | ✓ | ✓ | ✓ | ✓ (read-only) |
| `/scans/[id]` | ✓ | ✓ | ✓ | ✓ |
| `/inventory` | ✓ | ✓ | ✓ | ✓ |
| `/vulnerabilities` | ✓ | ✓ | ✓ | ✓ |
| `/alerts` | ✓ | ✓ | ✓ | ✓ |
| `/network` | ✓ | ✓ | ✓ | ✓ |
| `/chatbot` | ✓ | ✓ | ✓ | ✗ |
| `/templates` | ✓ | ✓ | ✓ | ✓ (view only) |
| `/integrations` | ✓ | ✓ | ✗ | ✗ |
| `/report` | ✓ | ✓ | ✓ | ✓ |
| `/members` | ✓ | ✓ | ✗ | ✗ |
| `/settings` | ✓ | ✓ | ✗ | ✗ |

### 15.2 Action Access Matrix

| Action | owner | admin | analyst | viewer |
|--------|:-----:|:-----:|:-------:|:------:|
| Upload scan | ✓ | ✓ | ✓ | ✗ |
| Delete scan | ✓ | ✓ | ✗ | ✗ |
| Load template | ✓ | ✓ | ✗ | ✗ |
| Invite member | ✓ | ✓ | ✗ | ✗ |
| Change member role | ✓ | ✗ | ✗ | ✗ |
| Remove member | ✓ | ✗ | ✗ | ✗ |
| Update profile | ✓ | ✓ | ✗ | ✗ |
| Change password | ✓ | ✓ | ✗ | ✗ |
| Wipe tenant graph | ✓ | ✗ | ✗ | ✗ |

### 15.3 RBAC Enforcement Tests

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Log in as CTO (viewer), call `GET /api/v1/attack-paths/` directly | `403 Forbidden` |
| 2 | Log in as CTO, attempt `POST /api/v1/scans/` | `403 Forbidden` |
| 3 | Log in as analyst, call `DELETE /api/v1/members/{id}` | `403 Forbidden` |
| 4 | Log in as admin, call `PATCH /api/v1/members/{id}/role` | `403 Forbidden` (owner-only) |
| 5 | Log in as IT Admin, call `DELETE /api/v1/admin/graph` | `200 OK` with deletion summary |
| 6 | Log in as analyst, call `DELETE /api/v1/admin/graph` | `403 Forbidden` |
| 7 | Use expired/invalid JWT token on any endpoint | `401 Unauthorized` |
| 8 | Use IT Admin token, request data for a different tenant_id | `404` or `403` — tenant isolation enforced |

---

## 16. API Contracts

### 16.1 Scan Upload

**Endpoint:** `POST /api/v1/scans/`
**Content-Type:** `multipart/form-data`

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| name | string | Yes | Max 255 chars |
| file | file | Yes | CSV or JSON |
| parser_slug | string | No | Auto-detected if omitted |
| scan_date | string (YYYY-MM-DD) | No | AI tenant only |

**Success Response (201):**
```json
{
  "id": "uuid",
  "status": "pending",
  "name": "Defender Endpoint Export",
  "parser_slug": "defender_endpoint",
  "created_at": "2025-08-04T09:12:00Z"
}
```

**Error Responses:**
- `400` — No valid parser found for file
- `401` — Missing or invalid token
- `403` — Insufficient role
- `422` — Missing required field

### 16.2 Scan Poll

**Endpoint:** `GET /api/v1/scans/{id}`

**Response shape when completed:**
```json
{
  "id": "uuid",
  "status": "completed",
  "result_summary": {
    "assets_discovered": 592,
    "attack_paths_found": 4,
    "attack_paths": [
      {"name": "AP-K12-001", "severity": "high"},
      {"name": "AP-K12-002", "severity": "critical"},
      {"name": "AP-K12-003", "severity": "critical"},
      {"name": "AP-K12-004", "severity": "high"}
    ],
    "risk_score": 9.2,
    "parse_errors": 0
  }
}
```

**Status lifecycle:** `pending` → `running` → `completed` | `failed`

### 16.3 Attack Paths

**Endpoint:** `GET /api/v1/attack-paths/`

**Response:**
```json
[
  {
    "id": "uuid",
    "pattern_id": "AP-K12-003",
    "slug": "AP-K12-003",
    "severity": "critical",
    "entry": "sis-server.lusd.local",
    "target": "db01.lusd.local",
    "techniques": ["T1190", "T1078"],
    "cves": ["CVE-2023-46604"]
  }
]
```

### 16.4 Vulnerability List

**Endpoint:** `GET /api/v1/vulnerabilities/`

**Query params:** `severity`, `is_kev`, `provider`, `date_from`, `date_to`

**Response:**
```json
{
  "total": 45,
  "kev_count": 2,
  "critical_count": 3,
  "avg_cvss": 7.4,
  "items": [
    {
      "id": "uuid",
      "cve": "CVE-2023-46604",
      "cvss_score": 9.8,
      "severity": "critical",
      "is_kev": true,
      "asset_name": "sis-server.lusd.local",
      "port": 61616,
      "name": "Apache ActiveMQ Remote Code Execution",
      "provider": "tenable"
    }
  ]
}
```

### 16.5 Member Invite

**Endpoint:** `POST /api/v1/members/invite`
**Min Role:** admin

**Body:**
```json
{
  "email": "newuser@lusd.local",
  "role": "analyst"
}
```

**Success (201):**
```json
{
  "id": "uuid",
  "email": "newuser@lusd.local",
  "role": "analyst",
  "status": "invited",
  "created_at": "2026-07-12T09:00:00Z"
}
```

**Errors:**
- `400` — Role = "owner" not allowed via invite
- `409` — Email already a member

---

## 17. Error States & Edge Cases

### 17.1 Backend Unreachable

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Backend is down; navigate to any page | Error banner shown: "Service temporarily unavailable" or similar. Page does not show raw network errors or stack traces |
| 2 | Upload scan when backend is down | Upload fails gracefully with user-friendly error message |

### 17.2 Empty Tenant (No Scans Yet)

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Log in to a brand-new tenant with zero scans | Dashboard shows zero counts but no crash. Empty state UI guidance shown (e.g., "Upload your first scan") |
| 2 | Navigate to `/attack-paths` with no data | Empty state: "No attack paths found. Upload a scan to get started" |
| 3 | Navigate to `/vulnerabilities` with no data | Empty state shown. Table renders with 0 rows |
| 4 | Navigate to `/inventory` with no data | Empty state shown |

### 17.3 Partial Data

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Only one scan uploaded (defender_endpoint only) | Attack paths may be partial; no crash. Results shown for what's available |
| 2 | Scan with 0 assets_discovered | Scan listed as completed with 0 assets. No division-by-zero error in risk score |

### 17.4 Invalid Routes

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to `/attack-paths/nonexistent-uuid` | 404 page shown. Not a blank white screen |
| 2 | Navigate to `/scans/not-a-uuid` | 404 or error page. No raw server error exposed |
| 3 | Navigate to completely unknown route `/foo/bar` | Next.js 404 page rendered with navigation back to home |

### 17.5 Concurrent Sessions

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Log in as IT Admin on Chrome, log in as CTO on Firefox | Both sessions independent. Each sees correct role-based UI |
| 2 | IT Admin uploads scan; CTO refreshes scans page | CTO sees the new scan in the list (same tenant data) |

---

## 18. Data Integrity Rules

These rules define invariants that must hold true at all times for the Lakewood tenant after any complete advance cycle.

### 18.1 Permanent Fixtures — Must Always Be Present

| Data | Rule |
|------|------|
| CVE-2023-46604 | Always in vulnerability list. Severity=Critical. CVSS=9.8. Asset=sis-server.lusd.local. Port=61616. is_kev=true |
| CVE-2021-34527 | Always present. Severity=High. CVSS=8.8. Asset=dc01.lusd.local. Port=445 |
| CVE-2023-23397 | Always present. Severity=Critical. CVSS=9.8. Asset=WIN-STAFF-042. Port=445 |
| sis-server.lusd.local | Always in inventory. Type=Server. Zone=DMZ. is_internet_facing=true. IP=10.3.0.10 |
| dc01.lusd.local | Always in inventory. Type=Server/Domain Controller. IP=10.4.0.10 |
| dc02.lusd.local | Always in inventory. Type=Server/Domain Controller. IP=10.4.0.11 |
| fileserver01.lusd.local | Always in inventory. Type=File Server. IP=10.4.0.20 |
| db01.lusd.local | Always in inventory. Type=Database Server. IP=10.4.0.30 |
| mail.lusd.local | Always in inventory. Type=Mail Server. IP=10.4.0.50 |
| jsmith account | Always in Active Directory export. Groups include "Domain Admins" |
| svc.backup account | Always present. Groups include "Domain Admins" |

### 18.2 Attack Path Invariants

| Rule |
|------|
| All 4 K-12 attack paths (AP-K12-001 through AP-K12-004) must be present after any complete daily upload cycle |
| AP-K12-003 requires CVE-2023-46604 (CVSS 9.8) to be present on sis-server |
| AP-K12-004 requires student VLAN (10.2.x.x) → server VLAN (10.4.x.x) connection |
| Attack path severity must not be lower than the CVSS score of the triggering CVE implies |

### 18.3 Count Floors (After 90-Day Advance)

| Metric | Minimum Value |
|--------|--------------|
| Total scans | ≥ 720 (90 days × 8 parsers) |
| Windows endpoints in inventory | ≥ 570 |
| Chromebooks in inventory | ≥ 1,380 |
| Staff users (AD export) | ≥ 400 |
| Permanent vulnerabilities | ≥ 3 |
| DailySnapshot records | ≥ 90 |

### 18.4 Scan Status Rules

| Rule |
|------|
| No scan should remain in `pending` or `running` status more than 5 minutes after upload |
| `parse_errors` should be 0 for all AI-generated scan files |
| `assets_discovered` for defender_endpoint should be ≥ 500 (Lakewood has 580+ Windows endpoints) |
| `assets_discovered` for chrome_management should be ≥ 1,380 (1,400 Chromebooks) |
| `attack_paths_found` for tenable scan should be ≥ 1 (CVE-2023-46604 triggers AP-K12-003) |

---

---

## 19. PathDefend Collector

**What it is:** A script the IT director installs once on any machine inside the district's network. It pulls exports from each security tool nightly and uploads them to PathDefend automatically.

**Full spec:** [`docs/collector.md`](collector.md)

**Audience:** IT Directors installing the Collector for the first time.

---

### 19.1 Installation

**Precondition:** Python 3.9+ installed on the target machine. Target machine can reach the internet and the district's internal tools (AD, FortiGate, etc.).

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Download `pathdefend-collector.zip` from `pathdefend.com/collector` | ZIP file downloaded (~2MB) |
| 2 | Extract to `C:\pathdefend-collector` (Windows) or `/opt/pathdefend-collector` (Linux) | Directory created with `collect.py`, `config.yaml`, `tools/`, `install/` |
| 3 | Run `pip install -r requirements.txt` | All dependencies installed. No errors |
| 4 | Copy `config.example.yaml` to `config.yaml` | `config.yaml` created |
| 5 | Fill in `pathdefend.api_key` with a key from PathDefend Settings → API Keys | Key format: `pd_live_xxxx` |
| 6 | Enable and configure at least one tool in `config.yaml` | At minimum: `defender_endpoint.enabled: true` with tenant/client credentials |

---

### 19.2 Test Mode (`--test`)

**Precondition:** `config.yaml` filled in with at least one tool enabled.

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Run `python collect.py --test` | Output shows connection status for each enabled tool |
| 2 | All tools connected | Output: `[OK] defender_endpoint — connected, 583 devices found` for each |
| 3 | One tool has bad credentials | Output: `[FAIL] tenable — authentication failed: invalid API key`. Other tools still shown as OK |
| 4 | PathDefend API key invalid | Output: `[FAIL] PathDefend API — 401 Unauthorized`. Clear error message |
| 5 | PathDefend API key valid | Output: `[OK] PathDefend API — api.pathdefend.com reachable, api key valid` |
| 6 | No tools enabled | Output: warning "No tools enabled in config.yaml". Non-zero exit code |

---

### 19.3 Manual Run (`--once`)

**Precondition:** `--test` passed with no failures.

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Run `python collect.py --once` | Collector runs all enabled tools in sequence. Progress logged to stdout |
| 2 | All tools succeed | Final line: `Collector complete. N/N tools collected, N/N uploads succeeded.` |
| 3 | Check PathDefend `/scans` page | New scan records visible for each uploaded tool. Status: `completed` |
| 4 | Check PathDefend `/attack-paths` | Attack paths updated to reflect newly uploaded data |
| 5 | One tool fails to collect | That tool skipped with error logged. Other tools continue. Exit code non-zero but partial upload succeeds |
| 6 | Upload fails (network) | Retries up to 3 times. If all fail, file saved to `failed/YYYY-MM-DD/` |

---

### 19.4 Scheduled Installation

#### Windows Task Scheduler

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Run `powershell -File install/windows_task.ps1` as Administrator | Task `PathDefend Collector` created in Task Scheduler |
| 2 | Open Task Scheduler → Task Scheduler Library | Task visible with trigger: Daily at 2:00 AM |
| 3 | Right-click → Run Now | Task executes immediately. Check `logs/` for output |
| 4 | Wait until 2:00 AM the next day | Task runs automatically. New scans visible in PathDefend |

#### Linux / Mac (cron)

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Run `bash install/cron_install.sh` | Adds entry to crontab: `0 2 * * * cd /opt/pathdefend-collector && python collect.py` |
| 2 | Run `crontab -l` | Entry visible in crontab output |
| 3 | Wait until 2:00 AM | Job runs. Output in `/var/log/pathdefend-collector.log` |

---

### 19.5 Log Output

| # | Step | Expected Result |
|---|------|----------------|
| 1 | After any run, check `logs/collector-YYYY-MM-DD.log` | Log file created for today's date |
| 2 | Inspect log | Each tool shows: collection time, record count, upload scan_id, upload duration |
| 3 | Successful run last line | `Collector complete. N/N tools collected, N/N uploads succeeded. Total time: Xs` |
| 4 | Run with a tool failure | Error entry in log with full exception message. Other tools unaffected |
| 5 | Check log rotation | Logs older than 30 days automatically deleted |

---

### 19.6 Per-Tool Expected Outputs (Lakewood reference)

After a successful Collector run against a Lakewood-equivalent district:

| Tool | Parser Slug | Expected Records |
|------|------------|-----------------|
| Microsoft Defender | `defender_endpoint` | 580+ Windows endpoints |
| AD computers | `active_directory` | 580+ endpoints + 6 servers |
| AD users | `active_directory` | 420+ staff users |
| Tenable | `tenable` | 3+ CVEs (including CVE-2023-46604) |
| Cisco Meraki | `cisco_meraki` | 500+ network flow events |
| Chrome Management | `chrome_management` | 1,400+ Chromebooks |

---

### 19.7 API Key Management

**Route:** PathDefend Settings → API Keys
**Role:** admin+

| # | Step | Expected Result |
|---|------|----------------|
| 1 | Navigate to Settings → API Keys | List of existing collector keys visible (email/name, created date, last used) |
| 2 | Click "Create Collector Key" | New key generated and displayed **once**. Format: `pd_live_xxxx` |
| 3 | Copy key to `config.yaml` | Key accepted by Collector in `--test` mode |
| 4 | Click "Revoke" on an existing key | Key immediately invalidated. Collector using that key receives 401 |
| 5 | After revoke, Collector runs with revoked key | Collector logs: `[FAIL] PathDefend API — 401 Unauthorized: API key revoked` |
| 6 | Create a replacement key, update config.yaml | Collector resumes normal operation |

---

## Appendix A: K-12 Attack Path Descriptions

| Pattern ID | Name | Entry Point | Target | Required Trigger |
|------------|------|-------------|--------|-----------------|
| AP-K12-001 | Staff Phishing → AD → FERPA Breach | Staff endpoint (Phishing) | Domain Controller / Database | High-risk endpoint + unpatched CVE on staff machine |
| AP-K12-002 | Vendor VPN → Ransomware (PowerSchool-style) | Internet-facing SIS server | Internal servers / file shares | Internet-facing server + vendor credential access |
| AP-K12-003 | Unpatched SIS → Direct Database Dump | Internet-facing server with Critical CVE | Database server | CVSS ≥ 9.0 CVE on internet-facing server |
| AP-K12-004 | Student Device → Administrative Network Pivot | Student VLAN endpoint | Server VLAN | Student VLAN → Server VLAN connection allowed (flat network misconfiguration) |

---

## Appendix B: Parser Slugs Reference

All 41 supported parser slugs for scan upload:

**Endpoint & MDM:**
`defender_endpoint`, `crowdstrike`, `sentinelone`, `carbon_black`, `sophos`, `jamf`, `intune`, `chrome_management`, `panw_iot`, `windows_event_logon`

**Vulnerability:**
`qualys`, `tenable`, `rapid7`, `defender_vuln`, `aws_security_hub`

**Alerts & SIEM:**
`defender_alerts`, `crowdstrike_detections`, `sentinel`, `splunk`, `cortex_xdr`, `cortex_xdr_alerts`

**Identity & Access:**
`active_directory`, `azure_ad`, `okta`, `cisco_ise`, `google_workspace`, `okta_syslog`

**Network & Firewall:**
`cisco_meraki`, `fortigate`, `sonicwall`, `ubiquiti_unifi`, `cisco_panorama`, `panorama`

**Cloud Flow Logs:**
`vpc_flow`, `azure_nsg_flow`, `gcp_vpc_flow`, `defender_network`, `crowdstrike_network`, `sentinelone_network`, `carbon_black_network`, `cortex_xdr_network`, `prisma_cloud`

---

## Appendix C: Network Zone Reference (Lakewood)

| Zone Name | IP Prefix | Contains |
|-----------|-----------|---------|
| Staff VLAN | 10.1.x.x | Staff Windows laptops |
| Student VLAN | 10.2.x.x | Student Chromebooks |
| DMZ | 10.3.x.x | Internet-facing servers (SIS) |
| Server VLAN | 10.4.x.x | Domain Controllers, DB, File, Mail servers |
| IoT | 10.5.x.x | IoT/printers/cameras |
| Management | 10.0.x.x | Network infrastructure |
