# AI Tenant — Attack Scenarios

## Purpose

This document defines every attack scenario the AI tenant runs — what conditions exist, what PathDefend should detect, and what it should NOT detect. Both positive (path fires) and negative (path does not fire) scenarios are equally important.

---

## Permanent Scenarios (Every Week)

These conditions are always present in the district data. These paths must fire every single week without exception.

---

### Scenario 001 — Staff Phishing → AD → FERPA Data Breach (AP-K12-001)

**Condition:** Endpoint assets AND server assets both present in inventory.

**Data that creates this condition:**
- Defender export contains 580+ Windows endpoints (staff laptops)
- AD computers export contains `dc01.lusd.local` (server)
- These are always present in the district

**Expected result:**
```json
{
  "id": "AP-K12-001",
  "name": "Staff Phishing → AD → FERPA Data Breach",
  "severity": "critical",
  "techniques": ["T1566.001", "T1204.002", "T1003.001", "T1021.001", "T1005"]
}
```

**Why this matters for LUSD:**
Staff laptops are the phishing entry point. The AD domain controller is the pivot. The file server (`fileserver01.lusd.local`) holds FERPA-protected student records. A staff laptop compromised via phishing → credential dump → AD access → file server → FERPA data is the standard K-12 chain.

**Auditor check:** `AP-K12-001` present in result_summary.attack_paths every week.

---

### Scenario 002 — Vendor VPN → Ransomware (AP-K12-002)

**Condition:** Internet-facing asset present AND server or database asset present.

**Data that creates this condition:**
- `sis-server.lusd.local` always has `PublicIP=203.0.113.10` in Defender export
- `db01.lusd.local` (database server) always present

**Expected result:**
```json
{
  "id": "AP-K12-002",
  "name": "Vendor VPN → Ransomware (PowerSchool-style)",
  "severity": "critical",
  "techniques": ["T1133", "T1078", "T1190", "T1486"]
}
```

**Why this matters for LUSD:**
The SIS server has a public IP for PowerSchool vendor remote support — the exact architecture that enabled the December 2024 breach. A threat actor with valid or stolen vendor credentials can access the SIS directly over the internet, pivot to the database, and deploy ransomware.

**Auditor check:** `AP-K12-002` present every week. `sis-server.lusd.local` has `internet_facing=true` in Neo4j.

---

### Scenario 003 — Unpatched SIS → Direct Database Dump (AP-K12-003)

**Condition:** Any asset with CVSS ≥ 7.0 AND has_cve=true in the vulnerability index.

**Data that creates this condition:**
- Tenable export always contains: `sis-server.lusd.local, CVE-2023-46604, 9.8, Critical`
- CVE-2023-46604 (Apache ActiveMQ RCE) — real CVE, real CVSS score

**Expected result:**
```json
{
  "id": "AP-K12-003",
  "name": "Unpatched SIS → Direct Database Dump",
  "severity": "critical",
  "techniques": ["T1190", "T1059.004", "T1005"]
}
```

**Why this matters for LUSD:**
The SIS server has a critical unpatched RCE vulnerability. An attacker who can reach the server (via the public IP established in AP-K12-002) can exploit this CVE to gain code execution, then directly dump the student database. This is the PowerSchool breach chain, precisely modeled.

**Auditor check:** `AP-K12-003` present every week. CVSS check: `9.8 ≥ 7.0` confirmed.

---

### Scenario 004 — Student Device → Administrative Network Pivot (AP-K12-004)

**Condition:** Endpoint assets AND server assets present.

**Data that creates this condition:**
- Chrome Management export contains 1,400 student Chromebooks (endpoints)
- AD computers export contains servers
- Meraki traffic shows student VLAN (10.2.x.x) reaching server VLAN (10.4.x.x) on port 445

**Expected result:**
```json
{
  "id": "AP-K12-004",
  "name": "Student Device → Administrative Network Pivot",
  "severity": "high",
  "techniques": ["T1566", "T1078", "T1021", "T1083"]
}
```

**Why this matters for LUSD:**
The district has a flat network — student and staff VLANs can communicate. A student Chromebook can reach the staff file server. If a student device is compromised (malware, account takeover), it can pivot laterally toward administrative systems including the AD domain controller and SIS database.

**Auditor check:** `AP-K12-004` present every week.

---

## Dynamic Scenarios (Attacker Agent — 1-2x/month)

These scenarios are introduced by the attacker agent at random times. The auditor accounts for them by reading the attacker event log.

---

### Scenario 005 — New Critical CVE Discovered

**Trigger:** Attacker agent injects a new CVSS 9.5-10.0 CVE into the Tenable export for a previously-clean server.

**Expected result:**
- AP-K12-003 still fires (CVE-2023-46604 still present)
- Risk score increases toward 10.0
- New vulnerability record appears in scan results
- Auditor logs the new CVE as attacker-introduced

**Failure condition:** PathDefend does not reflect the new CVE in the scan results, or risk score does not increase.

---

### Scenario 006 — New Internet-Facing Server

**Trigger:** Attacker agent sets `PublicIP` on `fileserver01.lusd.local` in the next Defender export — simulating a misconfiguration that accidentally exposed the FERPA file server.

**Expected result:**
- AP-K12-002 still fires (SIS server still internet-facing)
- `fileserver01.lusd.local` now also shows `internet_facing=true` in Neo4j
- Risk score remains at or near 10.0

**Failure condition:** The newly internet-facing server is not reflected in the graph.

---

### Scenario 007 — Domain Admin Compromise

**Trigger:** Attacker agent adds `vendor.ps` to `Domain Admins` group in the AD users export — simulating privilege escalation by the vendor account.

**Expected result:**
- `vendor.ps` asset shows high criticality in scan results
- Identity record shows `Domain Admins` membership
- (Future feature: PathDefend surfaces a specific identity risk finding)

**Failure condition:** The group change is not reflected in the parsed identity records.

---

### Scenario 008 — Lateral Movement Alert

**Trigger:** Attacker agent adds a Sentinel incident with techniques `T1021.001` (RDP lateral movement) and `T1078` (Valid Accounts) — simulating a detected lateral movement attempt.

**Expected result:**
- Alert appears in scan results linked to the affected endpoint
- MITRE technique stored correctly

**Failure condition:** Alert is not parsed or not linked to an asset.

---

## Negative Scenarios (Paths That Must NOT Fire)

These confirm the inference logic doesn't produce false positives.

---

### Scenario N001 — No Internet-Facing Assets, No AP-K12-002

**Condition:** Defender export with all servers having empty PublicIP (temporarily inject via chaos agent).

**Expected result:** AP-K12-002 does NOT appear.

**Failure condition:** AP-K12-002 fires when no internet-facing assets exist.

---

### Scenario N002 — No CVEs, No AP-K12-003

**Condition:** Tenable export with all CVSS scores below 7.0 (chaos agent submits a modified Tenable file).

**Expected result:** AP-K12-003 does NOT appear.

**Failure condition:** AP-K12-003 fires when no qualifying CVEs exist.

---

### Scenario N003 — No Servers, No AP-K12-001 or AP-K12-004

**Condition:** Defender export with only endpoints (no servers — temporarily remove server assets).

**Expected result:** AP-K12-001 and AP-K12-004 do NOT appear.

**Failure condition:** Either path fires without servers present.

---

### Scenario N004 — CVSS 6.9 Does Not Trigger AP-K12-003

**Condition:** Tenable export where the highest CVSS is 6.9 (just below threshold).

**Expected result:** AP-K12-003 does NOT appear.

**Failure condition:** AP-K12-003 fires with CVSS 6.9. This is the boundary condition — CVSS ≥ 7.0 is the threshold, exactly as defined in k12_inference.py.

---

## Risk Score Scenarios

| Condition | Expected Risk Score Range | Logic |
|-----------|--------------------------|-------|
| All 4 paths active | 7.5 — 10.0 | 3×critical(2.5) + 1×high(1.5) + base(1.0) = 10.0, capped |
| Only AP-K12-003 removed | 5.5 — 8.0 | 2×critical(2.5) + 1×high(1.5) + base(1.0) = 8.5 |
| Only AP-K12-001 and AP-K12-004 | 4.5 — 7.0 | 1×critical(2.5) + 1×high(1.5) + base(1.0) = 6.0 |
| No paths at all | 1.8 — 2.2 | base only = 2.0 |
| New attacker CVSS 10.0 added | 9.0 — 10.0 | Already at cap, score stays 10.0 |

---

## Scenario Execution Matrix

The auditor validates this matrix every week:

| Scenario | Expected | Checks | Pass Condition |
|----------|----------|--------|----------------|
| 001 AP-K12-001 | Always fires | Path present in result_summary | ✓ present |
| 002 AP-K12-002 | Always fires | Path present + SIS internet_facing=true | ✓ present + ✓ graph |
| 003 AP-K12-003 | Always fires | Path present + CVE-2023-46604 in vulns | ✓ present + ✓ cve |
| 004 AP-K12-004 | Always fires | Path present | ✓ present |
| N001 No AP-K12-002 | Never fires without internet-facing | Path absent when no public IPs | ✓ absent |
| N004 CVSS 6.9 boundary | AP-K12-003 absent | Path absent at CVSS 6.9 | ✓ absent |
| Risk score range | 7.5-10.0 with all 4 paths | Score in range | ✓ in range |
