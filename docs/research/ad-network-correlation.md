# AD + Network Data Correlation — K-12 Attack Path Research

**Status:** Research / Design
**Created:** 2026-07-14
**Purpose:** Document the value of cross-source correlation between Active Directory exports and network firewall logs, and what PathDefend can uniquely surface from this combination.

---

## The Core Insight

Most school districts already own everything PathDefend needs to surface critical attack paths — they just haven't connected the dots.

Two data sources, both already present in nearly every K-12 district:

| Source | What Every District Has |
|--------|------------------------|
| **Active Directory** | Every Windows school runs it. It is the identity and computer inventory layer. |
| **FortiGate or Meraki** | Covers the majority of K-12 networks. The firewall is already deployed — logs just aren't being analyzed. |

No Defender license required. No Tenable contract. No CrowdStrike. Two exports from tools they already paid for.

**Minimum viable collector install: ~25 minutes.**

```
active_directory  — 15 min (PowerShell on any domain-joined machine)
fortigate         — 10 min (generate REST API token in admin UI)
```

---

## What Each Source Provides Alone

### Active Directory

- Every computer in the district: hostname, OS, last logon date, IP address, Organizational Unit
- Every user account: name, email, group memberships, enabled/disabled status
- Group membership → who holds Domain Admin, who is a service account, who is a student vs. staff
- Organizational Unit structure → which devices belong to which school, which VLAN segment

### Network Logs (FortiGate / Meraki)

- Source IP → Destination IP → Port → Protocol → Allow/Deny
- Source interface → Destination interface (VLAN crossing visible here)
- Volume and frequency of connections (beaconing, bulk transfer patterns)
- Service/application identification (SMB, RDP, HTTP, PostgreSQL)
- Timestamp → after-hours traffic detection

### What Neither Can Answer Alone

AD tells you what exists. Network logs tell you what communicated. Neither alone tells you **who (identity + role) did what (traffic pattern) to which critical asset**.

---

## Questions Answerable With Both Sources Combined

| Security Question | How PathDefend Answers It |
|-------------------|--------------------------|
| Is a **student device** reaching the SIS server directly? | Map FortiGate `src_ip` → AD computer by IP → check OU (student vs. staff) → flag if `dst_ip` = SIS server |
| Which **domain admin workstations** are making unexpected outbound connections? | AD `MemberOf` contains "Domain Admins" → match computer IP → check FortiGate traffic from that IP |
| Are **disabled AD accounts** still generating network traffic? | AD `Enabled=False` → extract last known IP → find that IP in FortiGate `src_ip` → ghost account still active |
| Is the **student VLAN reaching the server VLAN** on port 445 (SMB)? | FortiGate `srcintf=student`, `dstintf=servers`, `service=SMB`, `action=allow` → flat network confirmed |
| Which machines are **stale in AD but active on the network**? | AD `LastLogonDate` > 90 days stale + IP still appearing in FortiGate traffic → zombie device |
| Which machines are connecting to the **SIS on database ports**? | FortiGate `dst_ip=SIS` + `dst_port=5432` (Postgres) or `1433` (MSSQL) + `src_ip` not in approved admin list |
| Are student devices reaching the **staff WiFi or staff VLAN**? | FortiGate `srcintf=student-wifi`, `dstintf=staff-vlan` → VLAN isolation failure |
| Is any computer reaching the **domain controller on unexpected ports**? | FortiGate `dst_ip=DC` + port not in {88 Kerberos, 389 LDAP, 445 SMB, 636 LDAPS, 3268 GC} → anomalous DC access |
| Which **service accounts** are making interactive-style connections? | AD accounts in service account OUs + FortiGate traffic with RDP (3389) or interactive shell ports |
| Is there any **lateral movement pattern** (one host reaching many others on SMB)? | FortiGate src_ip → multiple dst_ips on port 445 in short time window → SMB fan-out = lateral movement indicator |

---

## K-12 Attack Path Improvements This Enables

### Current State (heuristic-based)

`k12_inference.py` infers attack paths from:
- Asset types present in the scan (is there a SIS server? a student Chromebook?)
- CVE CVSS scores (is there a CVSS ≥ 7 vulnerability?)

**Problem:** AP-K12-004 (StudentDevice→Pivot) fires whenever a student device exists AND any high-CVSS vuln is present — even if the student VLAN is properly isolated. This produces false positives and weakens the credibility of the finding.

### With AD + Network Correlation

Attack paths fire based on **observed behavior**, not inferred topology:

| Path | Current Trigger | Improved Trigger |
|------|----------------|-----------------|
| AP-K12-003 (UnpatchedSIS) | SIS asset exists + CVSS ≥ 7 CVE present | SIS asset + CVSS ≥ 7 + at least one non-admin IP reaching SIS on DB port |
| AP-K12-004 (StudentDevice→Pivot) | Student device exists + any high-CVSS vuln | FortiGate confirms student VLAN traffic actually reaching server VLAN |
| AP-K12-006 (FlatNetwork) | FortiGate data present | FortiGate `srcintf=student` + `dstintf=server` + `action=allow` confirmed |
| New: GhostAccount | — | AD `Enabled=False` + IP active in FortiGate traffic within 7 days |
| New: AdminWorkstationExposure | — | Domain Admin computer IP visible in FortiGate outbound to internet |
| New: SISDirectAccess | — | Non-approved IP reaching SIS on database port (5432/1433/3306) |

---

## New Attack Paths to Add

### AP-K12-007 — Ghost Account Active on Network

**Trigger:** AD account with `Enabled=False` AND the computer's last known IP appears as `src_ip` in FortiGate/Meraki logs within the past 7 days.

**Risk:** Disabled accounts that are still network-active indicate credential theft, persistence, or a zombie device that bypassed deprovisioning. In K-12, these are often former employees or students with retained access.

**Finding text (board report language):**
> "A user account that was disabled in Active Directory is still actively communicating on your network. This is a common indicator of unauthorized persistent access."

---

### AP-K12-008 — Student VLAN Crossing to Server VLAN (Observed)

**Trigger:** FortiGate `srcintf` maps to student network segment AND `dstintf` maps to server segment AND `action=allow`.

**Risk:** Flat network — students can directly reach the SIS, file servers, or domain controllers. The PowerSchool breach exploited exactly this type of misconfiguration.

**Finding text:**
> "Student devices on your network have a confirmed, allowed path to your server network. An attacker starting from a student Chromebook or a compromised student account can reach your student records database without crossing any firewall."

---

### AP-K12-009 — SIS Direct Database Access from Unexpected Host

**Trigger:** FortiGate `dst_ip` matches SIS server + `dst_port` in {5432, 1433, 3306, 1521} + `src_ip` resolves (via AD) to a non-administrative computer.

**Risk:** The SIS database port should only be reachable from the application server tier, not from workstations. Direct DB access from a workstation is either misconfiguration or active exploitation.

**Finding text:**
> "A workstation is making direct connections to your Student Information System database port. Normal access to PowerSchool goes through the web application — direct database connections bypass all application-layer controls and logging."

---

### AP-K12-010 — Domain Admin Workstation Internet Exposure

**Trigger:** AD computer belonging to a Domain Admin user (`MemberOf` includes Domain Admins group) + FortiGate shows that computer's IP making outbound connections to external IPs.

**Risk:** Domain Admin credentials on a machine with internet access is the highest-risk configuration in any Windows network. Phishing, drive-by downloads, or browser exploits on this machine yield domain compromise.

**Finding text:**
> "A workstation used by a Domain Administrator is actively browsing the internet. Domain Administrator credentials on an internet-connected machine are a single phishing email away from complete district network compromise."

---

## Technical Implementation: Cross-Scan Join

The enrichment requires a cross-scan asset resolution step that doesn't exist today.

### Data Model Needed

```
ScanAsset (from AD):
  scan_id, asset_id, hostname, ip_address, ou_path, os, enabled, last_logon, groups[]

ScanConnection (from FortiGate/Meraki):
  scan_id, src_ip, dst_ip, src_intf, dst_intf, port, protocol, action, timestamp

Resolved:
  connection.src_ip → join to ScanAsset.ip_address → get OU, groups, enabled status
  connection.dst_ip → join to ScanAsset.ip_address → identify if SIS, DC, file server
```

### Resolution Logic

```python
def resolve_ip_to_asset(ip: str, assets: list[ScanAsset]) -> ScanAsset | None:
    """Match a FortiGate src/dst IP to a known AD computer."""
    for asset in assets:
        if asset.ip_address == ip:
            return asset
    return None  # unknown device — itself a finding (unmanaged host on network)

def classify_ou(ou_path: str) -> str:
    """Map AD OU path to a device category."""
    ou_lower = ou_path.lower()
    if any(k in ou_lower for k in ["student", "chromebook", "1:1"]):
        return "student"
    if any(k in ou_lower for k in ["server", "srv"]):
        return "server"
    if any(k in ou_lower for k in ["staff", "admin", "teacher"]):
        return "staff"
    return "unknown"
```

### Where This Lives

Option A — **In the inference engine** (`backend/app/utils/k12_inference.py`):
- Pass all scan results for the tenant into a shared context
- Resolve IPs cross-scan before running path inference
- Requires the inference function to accept multi-scan context, not just a single ParseResult

Option B — **In Neo4j** (current graph engine):
- AD scan writes `Computer` nodes with OU and group properties + IP as a node property
- FortiGate scan writes `CAN_REACH` edges between IPs
- Graph query resolves identity at query time: `MATCH (c:Computer {ip: src_ip})-[:CAN_REACH]->(s:Server)`
- No Python join needed — Cypher does the correlation

**Option B is architecturally cleaner** — it uses the graph the way it was designed. The IP address becomes the join key written to the node at AD parse time and matched by the FortiGate edge at connection parse time.

---

## The Actual Neo4j Writer Gap (Fixed 2026-07-14)

After inspection, `ip_address` was already written correctly as the MERGE key for IP-bearing assets — `MERGE (n:Asset {tenant_id, ip_address})` — and FortiGate/Meraki connections already join by that key.

The real gap was different: **`n.type` was missing from both `ON MATCH SET` blocks.** This meant:

- FortiGate creates a stub node for an IP it sees in traffic: `type='Endpoint'`
- AD uploads later for the same IP: knows the device is a `Server`
- The `ON MATCH SET` matched the existing node but never updated `type`
- Result: SIS server, domain controllers, and file servers first seen via network traffic were permanently typed as `Endpoint`, causing attack path inference to miss them as high-value targets

**Fix applied** (`backend/app/api/v1/endpoints/scans.py`, both MERGE paths):

```cypher
ON MATCH SET
    n.type = CASE
        WHEN $type IN ['Server', 'Database'] THEN $type
        WHEN n.type IN ['Server', 'Database'] THEN n.type
        ELSE $type END,
    n.provider = $provider,
    ...
```

**Upgrade logic:** Server/Database wins over Endpoint; never downgrades a richer type. `n.provider` also now updated on match so the graph reflects which parsers have contributed data to each node.

---

## Sales Positioning: The "25-Minute Demo" Pitch

This research reveals PathDefend's most powerful sales motion:

> "Give us 25 minutes and two exports you already have — your Active Directory and your FortiGate firewall logs. We will show you whether a student device can reach your PowerSchool database right now."

No new tools. No new budget. No agents installed. No cloud credentials shared.

The result is a live attack graph showing:
- Which student devices have a confirmed path to the server network
- Which domain admin accounts have internet-exposed workstations
- Whether anyone is talking directly to the SIS database port who shouldn't be
- Which disabled accounts are still active on the network

**This is the free pilot offer.** Two exports → 25 minutes → you see exactly where you are exposed. Then they pay to keep it running nightly via the Collector.

---

## Open Questions

| Question | Answer Needed |
|----------|--------------|
| How do we handle districts where the FortiGate `srcintf` names don't follow a standard naming convention? | Need a mapping config or inference from IP subnet |
| What's the minimum network log volume to produce meaningful results? | Need threshold — if FortiGate only has 50 rows, cross-scan join is weak |
| Should unresolved IPs (FortiGate src_ip with no matching AD computer) be surfaced as a finding? | Likely yes — unmanaged device is itself a risk |
| Does the Meraki parser produce interface names or just IPs? | Check `cisco_meraki.py` parser — may need VLAN/SSID as the segment identifier instead |
| How does this work for districts with multiple FortiGate units (elementary vs. high school)? | Multiple scans → same tenant → all merge into one graph |

---

## Next Steps

1. ~~**Fix the Neo4j writer** — write `ip` property on Asset nodes (backend, small change)~~ ✅ Done (2026-07-14) — `ip_address` was already the MERGE key; real fix was adding `n.type` upgrade logic and `n.provider` to both `ON MATCH SET` blocks so FortiGate stub nodes get correctly enriched when AD data arrives for the same IP.
2. ~~**Update FortiGate/Meraki edge creation** — join by IP to existing Asset nodes instead of creating orphan edges~~ ✅ Already correct — connection loop already MERGEs by `{tenant_id, ip_address}`, matching AD nodes directly.
3. ~~**Add AP-K12-007 through AP-K12-010** to `k12_inference.py` using the enriched graph~~ ✅ Done (2026-07-14) — implemented in two tiers:
   - **Heuristic tier** (`k12_inference.py`): all 4 paths fire inline during upload from parse result data; `connections` param added so FortiGate scans propagate observed traffic into inference.
   - **Graph-verified tier** (`attack_path_runner.py`): AP-K12-007/008/009 added as Cypher patterns 7/8/9 using real `CAN_REACH` edges; run before patterns 1–6 so confirmed paths win dedup. AP-K12-010 (Domain Admin) deferred to graph tier — needs `technology_stack` stored on Neo4j Identity nodes.
4. ~~**Update the audit validation** in the AI tenant to expect the new paths when FortiGate + AD data is both present~~ ✅ Done (2026-07-14) — AP-K12-004 (heuristic) replaced by AP-K12-008 (observed traffic confirmed) in both `tenants/lakewood/profile.json` and `tenants/westridge/profile.json`. Both tenants now require `[AP-K12-001, AP-K12-002, AP-K12-003, AP-K12-005, AP-K12-006, AP-K12-008]`. AP-K12-007/009/010 deferred from required set — won't reliably fire until generators produce disabled computers, SQL-port flows, and cross-scan admin identity correlation respectively. `validation.md` updated with new Layer 2 table, risk score baseline, negative scenario row, and weekly report template.
5. **Build the "25-minute demo" onboarding flow** — collector setup guide for just AD + FortiGate
6. ~~**Board report language** — translate AP-K12-007 through AP-K12-010 findings into superintendent-readable summaries~~ ✅ Done (2026-07-14) — `frontend/app/(dashboard)/report/page.tsx` rewritten as a full board report with K12_LIBRARY containing plain-English `title`, `what`, `why`, and `action` for AP-K12-001 through AP-K12-010. Primary data source switched from scan results to `GET /api/v1/attack-paths/`. Sidebar label updated to "Board Report".
