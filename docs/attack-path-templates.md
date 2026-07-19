# PathDefend — Attack Path Templates

**Last reviewed:** 2026-07-18

This document defines the authoritative K-12 attack path template catalogue, the architectural rule that governs which templates a tenant can see, and the roadmap for new templates.

---

## Core Architectural Rule

> **A template is only shown to a tenant when the parsers that produce its required data have been uploaded.**

Templates are not a static list shown to everyone. They are unlocked by data. A district that has only uploaded Defender endpoints sees a different (smaller) set of paths than one that has also uploaded FortiGate traffic logs, an AD export, and Tenable scans.

This means:
1. **Templates gate on parser output types** — not on parser slugs. Multiple parsers can satisfy the same requirement (e.g. any network traffic parser unlocks AP-K12-008).
2. **More uploads = more templates visible** — the product gets smarter as more data arrives. This is a natural onboarding motion: "upload X to unlock Y".
3. **Template quality is bounded by data quality** — a template that fires on inferred subnet edges (topology_confidence="inferred") is a warning, not a finding. W-001 in `attack-path-algorithm-weaknesses.md` addresses this.

---

## Parser Output Types

Each parser produces one or more output types. Templates declare which output types they require.

| Output type | What it means | Produced by |
|-------------|---------------|-------------|
| `assets:endpoint` | Managed endpoints (Windows/Mac/Linux) | defender_endpoint, crowdstrike, sentinelone, carbon_black, sophos, cortex_xdr, intune |
| `assets:chromebook` | Chromebook / ChromeOS devices | chrome_management, jamf (iOS) |
| `assets:server` | Servers / databases (type=Server or Database) | defender_endpoint (server OS), aws_security_hub, prisma_cloud |
| `assets:iot` | IoT / unmanaged / OT devices | panw_iot; cisco_meraki and ubiquiti_unifi (device category extension needed) |
| `assets:identity` | Users, accounts, credentials | active_directory, azure_ad, okta, cisco_ise, google_workspace |
| `vulns:cve` | CVE findings with CVSS scores | qualys, tenable, rapid7, defender_vuln |
| `vulns:kev` | Known-Exploited Vulnerabilities (after enrichment) | any vuln parser + background enrichment (enrichment.py) |
| `alerts:mitre` | Detections mapped to MITRE techniques | defender_alerts, crowdstrike_detections, sentinel, splunk, cortex_xdr_alerts |
| `network:traffic` | Observed CAN_REACH edges from real traffic | fortigate, cisco_meraki, panorama, sonicwall, ubiquiti_unifi |
| `network:logon` | Authentication events (logon/logoff) | windows_event_logon, okta_syslog, azure_ad (sign-in logs) |
| `network:dns` | DNS resolution logs | (no parser yet) |
| `network:email` | Email delivery and forwarding rules | (no parser yet) |
| `network:cloud-config` | Cloud IAM / posture configuration | aws_security_hub (partial), prisma_cloud (partial) |
| `network:backup` | Backup system inventory and access logs | (no parser yet) |

---

## Current Templates (AP-K12-001 – AP-K12-010)

### AP-K12-001 — Staff Phishing → AD → FERPA Data Breach
**Severity:** Critical | **MITRE:** T1566.001, T1204.002, T1003.001, T1021.001, T1005

**Story:** Attacker sends spear-phishing email to district staff. Credential theft gives access to Active Directory. Domain admin privilege escalates to SIS and student record database.

**Required output types:**
- `assets:endpoint` (staff managed devices)
- `assets:server` (AD/DC and SIS server)

**Detection system:** Parse-time heuristic fires immediately on upload. Graph-time Pattern 1 confirms with CAN_REACH traversal.

**Parser examples that unlock it:** Defender endpoint + any server asset parser

---

### AP-K12-002 — Vendor VPN → Ransomware (PowerSchool-style)
**Severity:** Critical | **MITRE:** T1133, T1078, T1190, T1486

**Story:** Attacker uses compromised vendor credentials (PowerSchool support, SIS vendor maintenance) to authenticate via VPN with no MFA. Reaches SIS and database. Deploys ransomware.

**Required output types:**
- `assets:endpoint` (internet-facing, or inferred from subnet)
- `assets:server`

**Detection system:** Parse-time heuristic. Graph-time Pattern 2 confirms.

**Parser examples that unlock it:** Any asset parser that includes internet_facing=true + any server asset

---

### AP-K12-003 — Unpatched SIS → Direct Database Dump
**Severity:** Critical | **MITRE:** T1190, T1059.004, T1005

**Story:** Public exploit against an unpatched SIS (PowerSchool, Skyward, Infinite Campus). Attacker gains RCE on the application server and directly dumps the student database.

**Required output types:**
- `vulns:cve` (CVSS ≥ 7 on a server/database asset)
- `assets:server`

**Best with:** `vulns:kev` (KEV-confirmed exploitability, from enrichment.py after any vuln upload)

**Detection system:** Parse-time heuristic (CVSS ≥ 7 proxy). Graph-time Pattern 3 (KEV) and Pattern 4 (CVSS ≥ 9.0) confirm with graph traversal.

**Parser examples that unlock it:** Tenable or Qualys with a server asset

---

### AP-K12-004 — Student Device → Administrative Network Pivot
**Severity:** High | **MITRE:** T1566, T1078, T1021, T1083

**Story:** Student Chromebook is compromised. Flat network misconfiguration allows student VLAN to reach server VLAN. Attacker pivots to administrative network and discovers SIS.

**Required output types:**
- `assets:chromebook` (student device type specifically)
- `assets:server`

**Detection system:** Parse-time heuristic (chromebook type + server coexist). Graph-time Pattern 2 confirms non-internet-facing endpoint → critical.

**Parser examples that unlock it:** chrome_management + any server asset parser

---

### AP-K12-005 — Compromised Staff Credential → Domain Controller
**Severity:** Critical | **MITRE:** T1078, T1558, T1003.001, T1550.003

**Story:** Staff AD credential obtained via phishing or credential stuffing. Attacker authenticates via Kerberos to Domain Controller. Domain admin yields total network control.

**Required output types:**
- `assets:identity` (AD user accounts — HAS_ACCESS edges are built from this)
- `assets:server`

**Detection system:** Parse-time heuristic (identity + server). Graph-time Pattern 5 traverses HAS_ACCESS edges from Identity nodes to DomainController nodes.

**Parser examples that unlock it:** active_directory + any server asset

---

### AP-K12-006 — Two-Stage Compromise Chain (Pivot → Secondary Target)
**Severity:** Critical | **MITRE:** T1021, T1078, T1003.001, T1570, T1005

**Story:** Attacker compromises an initial critical node (e.g. domain controller) and uses it as a launch pad to reach a secondary target (e.g. SIS → student database). Multi-hop breach.

**Required output types:**
- `network:traffic` (CAN_REACH edges needed for multi-hop traversal)
- `assets:server`

**Detection system:** Graph-time Pattern 6 only (two-stage paths cannot be inferred from a single scan's asset list — graph traversal is required).

**Parser examples that unlock it:** fortigate or cisco_meraki + server assets

---

### AP-K12-007 — Ghost Account Active on Network
**Severity:** High | **MITRE:** T1078, T1098, T1531

**Story:** Departed employee's AD account was never disabled. Device or credential still active on the network. Attacker discovers and exploits the orphaned account.

**Required output types:**
- `assets:identity` (with disabled/deprovisioned accounts, criticality=info)
- `network:traffic` (observed non-inferred edge from disabled account)

**Detection system:** Parse-time heuristic (disabled asset + any network data). Graph-time Pattern 7 confirms with observed non-inferred edges + 30-day staleness filter (W-008).

**Parser examples that unlock it:** active_directory (shows disabled accounts) + fortigate or cisco_meraki

---

### AP-K12-008 — Student VLAN → Server VLAN (Observed Traffic)
**Severity:** Critical | **MITRE:** T1021.002, T1570, T1005

**Story:** Real observed traffic (not inferred) crosses from student VLAN to server VLAN. Flat network misconfiguration confirmed by firewall or switch logs. Stronger evidence than AP-K12-004.

**Required output types:**
- `network:traffic` (observed, non-inferred CAN_REACH edges)
- `assets:endpoint`
- `assets:server`

**Detection system:** Parse-time heuristic (network data + endpoint + server). Graph-time Pattern 8 uses only non-inferred edges with 30-day recency filter (W-008).

**Parser examples that unlock it:** fortigate or cisco_meraki (traffic logs)

---

### AP-K12-009 — Direct Database Port Access to SIS
**Severity:** Critical | **MITRE:** T1190, T1005, T1213

**Story:** Non-database host communicates directly to a critical server on SQL ports (1433/3306/5432/1521). Bypasses application-layer controls and logging. Direct database access is the most dangerous K-12 misconfiguration.

**Required output types:**
- `network:traffic` (observed SQL-port CAN_REACH edges)
- `assets:server`

**Detection system:** Parse-time heuristic (SQL edge type). Graph-time Pattern 9 confirms SQL-port observed edges with 30-day recency (W-008).

**Parser examples that unlock it:** fortigate or cisco_meraki (traffic logs showing port 1433/3306)

---

### AP-K12-010 — Domain Admin Workstation Internet Exposure
**Severity:** Critical | **MITRE:** T1566, T1078.002, T1003.001, T1021.001

**Story:** A workstation used by a domain admin has internet-facing exposure. Single phishing email away from full domain compromise — no pivot needed.

**Required output types:**
- `assets:identity` (admin group membership, e.g. Domain Admins)
- `assets:endpoint` (internet-facing)

**Detection system:** Parse-time heuristic only (admin identity + internet-facing coexist). No graph-time pattern yet.

**Parser examples that unlock it:** active_directory (admin group export) + any endpoint parser with internet_facing=true

---

## Proposed Templates (AP-K12-011 – AP-K12-017)

These templates require parsers that do not yet exist in PathDefend. Listed here to guide parser development priorities.

---

### AP-K12-011 — Cloud Tenant Takeover (Azure AD / Google Workspace)
**Severity:** Critical | **MITRE:** T1078.004, T1556.006, T1110.003

**Story:** Attacker compromises cloud identity provider (Azure AD or Google Workspace) via MFA bypass, password spray, or stolen refresh token. Cloud tenant access gives control over all managed endpoints and email.

**Required output types (missing):**
- `network:cloud-config` — Azure AD sign-in risk logs, Google Workspace alert center
- `assets:identity` — cloud user accounts with MFA status

**Parsers needed:** Azure AD sign-in logs (SIEM export), Google Workspace Alert Center CSV

---

### AP-K12-012 — Ed-Tech Supply Chain Compromise
**Severity:** Critical | **MITRE:** T1195.002, T1072, T1486

**Story:** Third-party ed-tech vendor software (LMS plugin, district management tool) is trojanized via compromised update mechanism. Deployed to managed endpoints district-wide.

**Required output types (missing):**
- `assets:endpoint` with software inventory (application list)
- `network:cloud-config` — software deployment/MDM activity logs

**Parsers needed:** SCCM/Jamf software inventory CSV, WSUS update log

---

### AP-K12-013 — Email Exfiltration via Inbox Forwarding Rule
**Severity:** High | **MITRE:** T1114.003, T1041

**Story:** Attacker with access to staff O365/Gmail account creates a silent forwarding rule to external address. FERPA-protected communications and documents exfiltrated continuously.

**Required output types (missing):**
- `network:email` — Exchange Online or Gmail inbox rule audit logs

**Parsers needed:** M365 Compliance Center audit log CSV, Google Workspace admin log

---

### AP-K12-014 — Backup System as Ransomware Target
**Severity:** Critical | **MITRE:** T1490, T1485, T1005

**Story:** Ransomware actors target backup system (Veeam, Backup Exec, Commvault) before encrypting production data. Destroying backups maximizes leverage and recovery cost.

**Required output types (missing):**
- `network:backup` — backup system inventory, access logs, job history

**Parsers needed:** Veeam Backup & Replication export, Backup Exec job log

---

### AP-K12-015 — IoT / Printer Device → Server VLAN Pivot
**Severity:** High | **MITRE:** T1584.005, T1021, T1570

**Story:** Unmanaged network printer, smart TV, or IoT device on an unprotected VLAN communicates directly with server VLAN. No authentication required — device firmware never patched.

**Required output types:**
- `assets:iot` — any source that yields asset type = IoT, OT, or Printer
- `network:traffic` — any traffic parser that writes CAN_REACH edges

**Satisfied by (any combination):**

| `assets:iot` source | Notes |
|---------------------|-------|
| `panw_iot` | Explicit IoT/OT/Printer type mapping — highest fidelity |
| `cisco_meraki` | Meraki client list includes device category (IP Camera, Printer, etc.) — extend parser to write type=IoT for non-endpoint categories |
| `ubiquiti_unifi` | UniFi client table includes device fingerprint — same extension pattern as Meraki |
| `jamf` (mobile devices) | iPads/tablets appear as Endpoint today; could be typed as IoT for shared/unmanaged devices |

| `network:traffic` source | Notes |
|--------------------------|-------|
| `fortigate` | ✅ Already writes CAN_REACH edges |
| `cisco_meraki` | ✅ Already writes CAN_REACH edges |
| `panorama` | ✅ Already writes CAN_REACH edges |
| `sonicwall`, `ubiquiti_unifi` | ✅ Already write CAN_REACH edges |

**Status:** Template logic can be built today with existing parsers if the Meraki/UniFi device category is surfaced as `type=IoT` in the asset write. Needs a new Cypher pattern: `(src:Asset {type: 'IoT'}) -[:CAN_REACH]-> (dst:Asset {critical: true})`. No new parsers required — only a parser extension for Meraki/UniFi device categories.

**Most common unlock path in K-12:** cisco_meraki (traffic) + cisco_meraki (client list with printer/camera category)

---

### AP-K12-016 — RDP Brute Force → Remote Desktop Gateway
**Severity:** High | **MITRE:** T1110.001, T1021.001, T1133

**Story:** Attacker brute-forces RDP (port 3389) against district Remote Desktop Gateway or directly internet-exposed workstations. Common because K-12 IT teams use RDP for remote administration.

**Required output types:**
- `alerts:mitre` with technique T1110.x (brute force / password spraying)
- `network:traffic` with port 3389 observed on a CAN_REACH edge (or `assets:endpoint` with internet_facing + RDP port open)

**Satisfied by (any combination):**

| `alerts:mitre` T1110 source | Notes |
|-----------------------------|-------|
| `defender_alerts` | ✅ Emits T1110 for password spray / brute force alerts — most common in K-12 |
| `crowdstrike_detections` | ✅ Emits T1110 |
| `sentinel` | ✅ Emits T1110 |
| `splunk` | ✅ Emits T1110 if MITRE technique is in the event |
| `cortex_xdr_alerts` | ✅ Emits T1110 |
| `panorama` (threat logs) | ✅ Category `brute-force` → T1110 |
| `windows_event_logon` | ✅ Failed logon events (Event 4625) are a direct signal; parser could emit T1110 alert |

| `network:traffic` port 3389 source | Notes |
|------------------------------------|-------|
| `fortigate` | ✅ Traffic logs include port; RDP connection = port 3389 |
| `cisco_meraki` | ✅ Same |
| `panorama` | ✅ Same |
| `sonicwall`, `ubiquiti_unifi` | ✅ Same |

**Status:** Template logic can be built today. Cypher pattern: `(n:Asset)-[:TRIGGERED_ALERT]->(a:Alert {technique: 'T1110'})` where n is internet-facing or `(n)-[:CAN_REACH {port: 3389}]->(target:Asset {critical: true})`. No new parsers needed — Defender Alerts covers most K-12 districts.

**Most common unlock path in K-12:** defender_alerts (T1110 brute force) + cisco_meraki or fortigate (port 3389 traffic)

---

### AP-K12-017 — Over-Permissioned Service Account (Silent DB Access)
**Severity:** High | **MITRE:** T1078.003, T1213, T1005

**Story:** AD service account (e.g. `svc_powerschool`, `svc_backup`) has Domain Admin or direct database permissions. No interactive login needed — compromising the service gives silent database access.

**Required output types:**
- `assets:identity` with service account flag and group memberships — active_directory parser ✅
- `assets:server`

**Status:** Template logic partially buildable today. Needs active_directory parser to export service accounts with `ServicePrincipalNames` populated. Cypher: Identity{service=true, admin_group=true} → Server{critical=true}.

---

## Template Unlock Summary

| Template | Unlocked by | Status |
|----------|-------------|--------|
| AP-K12-001 | Any endpoint + server parser | ✅ Live |
| AP-K12-002 | Any endpoint (internet-facing) + server parser | ✅ Live |
| AP-K12-003 | Any vuln parser + server asset | ✅ Live |
| AP-K12-004 | chrome_management + server asset | ✅ Live |
| AP-K12-005 | active_directory + server asset | ✅ Live |
| AP-K12-006 | fortigate / meraki / panorama + server asset | ✅ Live |
| AP-K12-007 | active_directory (disabled accounts) + traffic parser | ✅ Live |
| AP-K12-008 | fortigate / meraki / panorama (traffic) | ✅ Live |
| AP-K12-009 | fortigate / meraki / panorama (SQL port traffic) | ✅ Live |
| AP-K12-010 | active_directory (admin groups) + any endpoint | ✅ Live |
| AP-K12-011 | Azure AD / Google Workspace sign-in logs | ❌ Needs new parsers |
| AP-K12-012 | SCCM / Jamf software inventory | ❌ Needs new parsers |
| AP-K12-013 | M365 / Gmail audit logs (forwarding rules) | ❌ Needs new parsers |
| AP-K12-014 | Veeam / Backup Exec job logs | ❌ Needs new parsers |
| AP-K12-015 | Any IoT-typed asset (panw_iot, or Meraki/UniFi with device category extension) + any traffic parser | ✅ Parsers exist — needs Meraki device category extension + Cypher pattern |
| AP-K12-016 | Any `alerts:mitre` T1110 parser (Defender, CrowdStrike, Sentinel, Splunk, etc.) + any traffic parser (port 3389) | ✅ Parsers exist — needs Cypher pattern only |
| AP-K12-017 | active_directory (service accounts) + server asset | ⚠️ Partial — needs AD parser service account export |

---

## Implementation Guide: Adding a New Template

1. **Define the template** in this document with required output types and story.
2. **Check parser coverage.** If required output types already exist, proceed. If not, build the parser first (see `docs/parsers.md`).
3. **Add parse-time heuristic** in `backend/app/utils/k12_inference.py` — add a new entry to `_K12_PATHS` with a `condition_fn(ctx)` lambda. Document the authoritative definition and parse-time proxy (see W-007 section in `attack-path-algorithm-weaknesses.md`).
4. **Add graph-time Cypher pattern** in `backend/app/utils/attack_path_runner.py` — add a new pattern block in `run_attack_paths()` and assign the next `cypher_variant` integer. Add the pattern ID to `_K12_NAMES` and `_K12_TECHNIQUES`.
5. **Add the DB migration** — insert the pattern into the `attack_patterns` table (see `alembic/versions/b8c9d0e1f2a3_add_ap_k12_006_chain_pattern.py` as reference).
6. **Update the template unlock table** in this document.
7. **Write tests** — at minimum, one parse-time test in `tests/test_k12_inference.py` and one graph-time test in `tests/test_attack_path_runner.py` (if it exists).

---

## Related Documents

- `docs/attack-path-algorithm-weaknesses.md` — known weaknesses in detection logic, fix history
- `docs/parsers.md` — all 41 parsers, field maps, how to add a new one
- `backend/app/utils/k12_inference.py` — parse-time heuristic conditions (authoritative definitions)
- `backend/app/utils/attack_path_runner.py` — graph-time Cypher patterns
