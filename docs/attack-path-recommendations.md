# Attack Path Recommendations Framework

This document defines the per-path remediation framework for K-12 attack paths in PathDefend. Each detected path surfaces three actionable recommendations in the UI, organized into three categories.

---

## Three-Layer Remediation Model

Every attack path has three intervention points:

```
[Entry Node] → [Intermediate Hops] → [Target Node]
    ↑                  ↑                   ↑
 Fix Entry        Cut the Path        Harden Target
```

| Layer | Goal | Typical Fix |
|-------|------|-------------|
| **Fix Entry** | Remove the initial foothold | Patch CVE, enable MFA, block exposed port |
| **Cut the Path** | Break lateral movement | Firewall ACL, VLAN segmentation, protocol block |
| **Harden Target** | Reduce blast radius if compromised | Least privilege, MFA on admin access, auditing |

The most cost-effective fixes often address **multiple paths simultaneously**. See the Minimum Fix Analysis below.

---

## Minimum Fix Analysis

Three changes eliminate 4+ critical paths:

| Fix | Eliminates |
|-----|-----------|
| **Meraki ACL: block student VLAN (10.2.x) → server VLAN (10.1.x) on ports 445/SMB** | AP-K12-004, AP-K12-008 |
| **Enforce MFA on all staff AD accounts** | AP-K12-001, AP-K12-005 |
| **Patch or isolate CVE on SIS server (e.g. CVE-2023-46604)** | AP-K12-002, AP-K12-003 |

This is the correct first conversation with a superintendent: "Three changes, six paths gone."

---

## Per-Path Recommendations

### AP-K12-001 — Staff Phishing → AD → FERPA Data Breach

**Scenario:** A staff email account is phished. The attacker uses the credential to authenticate to Active Directory via Kerberos and reach the domain controller or SIS database.

| Layer | Action |
|-------|--------|
| Fix Entry | Enable MFA on all staff Office 365 / email accounts. Deploy quarterly phishing simulation training (KnowBe4, Proofpoint) — ESSER/SLCGP-fundable |
| Cut the Path | Require MFA for all Active Directory authentications from staff workstations. Restrict Kerberos TGS requests via Conditional Access in Entra ID |
| Harden Target | Add all Domain Admin accounts to the Protected Users security group. Enable Windows Defender Credential Guard on domain controllers |

**MITRE context:** T1566.001 (Spearphishing), T1558 (Kerberos), T1003.001 (LSASS Dump)

---

### AP-K12-002 — Vendor VPN → Ransomware (PowerSchool-style)

**Scenario:** A vendor (PowerSchool, Frontline, etc.) uses a shared credential or compromised VPN account to access district systems. No MFA on vendor access allowed lateral movement to a ransomware deployment point.

| Layer | Action |
|-------|--------|
| Fix Entry | Require MFA + certificate-based authentication for ALL vendor VPN connections. Rotate all shared vendor credentials immediately |
| Cut the Path | Terminate vendor VPN sessions in a DMZ VLAN with explicit firewall rules to reach internal servers — no default-allow from VPN network |
| Harden Target | Move the SIS server off direct internet access; put it behind a WAF. Enable application allow-listing (Windows Defender Application Control) on the SIS server |

**MITRE context:** T1133 (External Remote Services), T1078 (Valid Accounts), T1486 (Ransomware)

---

### AP-K12-003 — Unpatched SIS → Direct Database Dump

**Scenario:** The Student Information System server has an unpatched critical CVE (e.g. CVE-2023-46604, Apache ActiveMQ RCE, CVSS 9.8) and can reach the student records database. An attacker exploiting the CVE can dump FERPA-protected data in a single hop.

| Layer | Action |
|-------|--------|
| Fix Entry | **Patch the CVE immediately.** If the service cannot be patched, disable the vulnerable component (e.g. Apache ActiveMQ port 61616 if not needed externally) and apply compensating controls |
| Cut the Path | Block inbound connections to the CVE-affected port from all networks except the required application tier. Add a WAF rule to block known exploit payloads for the specific CVE |
| Harden Target | Require database authentication from a specific application IP only — no AD service accounts with database access. Enable SQL audit logging to detect unusual SELECT volume |

**MITRE context:** T1190 (Exploit Public-Facing Application), T1005 (Data from Local System)

---

### AP-K12-004 — Student Device → Administrative Network Pivot

**Scenario:** A student Chromebook or personal device can reach the server VLAN over SMB (port 445). This is an ACL misconfiguration — the Meraki firewall was never configured to block student → server traffic. A student (or malware on a student device) can reach domain controllers or file servers.

| Layer | Action |
|-------|--------|
| Fix Entry | Deploy Chrome Management policies to block outbound connections from student devices to internal server subnets. Isolate student devices to a separate SSID with internet-only access |
| Cut the Path | **One Meraki ACL rule:** `deny any from 10.2.x.x to 10.1.x.x ports 445,389,88,3389`. This single rule eliminates AP-K12-004 and AP-K12-008 simultaneously |
| Harden Target | Restrict access to the server VLAN to staff VLAN only. Enable Meraki anomaly alerts for traffic volume from student VLAN to server VLAN |

**Grant alignment:** Meraki ACL configuration is a compensating control eligible for SLCGP reimbursement.

**MITRE context:** T1021.002 (SMB/Windows Admin Shares), T1078 (Valid Accounts)

---

### AP-K12-005 — Compromised Staff Credential → High-Value Server

**Scenario:** A staff AD account (compromised via phishing or credential stuffing) can reach a domain controller or file server via Kerberos/LDAP. Unlike AP-K12-001, the entry point here is the identity itself (no endpoint context), suggesting the credential was used from an unmanaged device or directly via API.

| Layer | Action |
|-------|--------|
| Fix Entry | Enforce MFA for all staff AD logins. Enable Microsoft Entra ID Conditional Access to block authentication from unknown devices or locations |
| Cut the Path | Restrict LDAP/Kerberos access to domain controllers from managed devices only. Block port 389/88 from any IP not in the staff or server VLAN |
| Harden Target | Implement tiered administration: DCs should only accept admin connections from a designated jump server. Enable Defender for Identity to alert on unusual Kerberos ticket requests |

**MITRE context:** T1078 (Valid Accounts), T1558 (Steal/Forge Kerberos Tickets)

---

### AP-K12-006 — Two-Stage Compromise Chain (Pivot → Secondary Target)

**Scenario:** An attacker who has already compromised one critical server (e.g., a domain controller reached via AP-K12-001) uses it as a pivot to reach a secondary critical server (e.g., SIS database or backup server). This is a multi-stage attack.

| Layer | Action |
|-------|--------|
| Fix Entry | Fix the path that leads to the pivot server first (AP-K12-001, AP-K12-002, or AP-K12-003). The pivot server itself should not be reachable by unprivileged accounts |
| Cut the Path | Segment the server VLAN internally: domain controllers should NOT have direct SMB or SQL access to SIS/database servers. Use host-based firewall rules on each server |
| Harden Target | Service accounts should have database-only access (not Domain Admin). Enable Windows Firewall on all servers in the server VLAN with explicit allow rules |

**MITRE context:** T1021 (Remote Services), T1570 (Lateral Tool Transfer), T1005 (Data from Local System)

---

### AP-K12-007 — Ghost Account Active on Network

**Scenario:** A disabled Active Directory account (separated employee, former contractor, or service account) is still generating network traffic. This indicates either unauthorized use or a device still authenticating with cached credentials.

| Layer | Action |
|-------|--------|
| Fix Entry | Automate the HR separation workflow: disable AD account within 24h of separation, delete after 90 days. Use Microsoft Identity Governance or a simple PowerShell script tied to HR system |
| Cut the Path | Enable 802.1X port-based authentication on staff network switches. Disabled accounts should be unable to obtain a DHCP lease or Kerberos ticket |
| Harden Target | Enable Defender for Identity alert: "Suspicious activity from disabled account". Review all disabled accounts with network activity in the last 30 days immediately |

**MITRE context:** T1078 (Valid Accounts — Default/Local), T1098 (Account Manipulation)

---

### AP-K12-008 — Student VLAN → Server VLAN (Observed Traffic)

**Scenario:** Meraki/FortiGate firewall logs show actual network traffic from a student device IP to a server VLAN IP on port 445 (SMB). Unlike AP-K12-004 (inferred reachability), this path is confirmed by real traffic logs.

| Layer | Action |
|-------|--------|
| Fix Entry | Block student SSID from reaching any internal IP except the district's content filter / proxy. Student devices should have internet-only access |
| Cut the Path | **Same Meraki ACL fix as AP-K12-004.** One rule eliminates both paths. Check that Meraki L3 firewall rules are applied in the correct order — a blanket `deny` for student→server must appear before any allow rules |
| Harden Target | Enable Meraki intrusion detection (IDS) on the student VLAN. Any SMB connection attempt from a student IP to a server IP should trigger an alert |

**MITRE context:** T1021.002 (SMB/Windows Admin Shares), T1570 (Lateral Tool Transfer)

---

### AP-K12-009 — Direct Database Port Access to SIS

**Scenario:** A device can reach the SIS database server directly on port 1433 (MSSQL), 3306 (MySQL), 5432 (PostgreSQL), or 1521 (Oracle). This bypasses all application-layer controls, authentication logging, and row-level security enforced by the SIS web tier.

| Layer | Action |
|-------|--------|
| Fix Entry | Remove direct database port access from all hosts except the designated application server(s). The SIS application server IP should be the only host allowed to connect to the DB port |
| Cut the Path | Block ports 1433/3306/5432/1521 on the firewall for all source IPs except the explicit application server IP. Apply this at both the Meraki VLAN-level ACL and Windows Firewall on the DB server itself |
| Harden Target | Enable SQL Server audit logging to detect unexpected connections. Rotate the SA password. Disable SQL Server Browser service if not required |

**MITRE context:** T1190 (Exploit Public-Facing App), T1005 (Data from Local System), T1213 (Data from Information Repositories)

---

### AP-K12-016 — RDP Brute Force → Remote Desktop Gateway

**Scenario:** Meraki/FortiGate logs show port-3389 (RDP) connections from an external or internal IP to a domain controller or SIS server. This indicates an active brute-force or credential-stuffing attack surface.

| Layer | Action |
|-------|--------|
| Fix Entry | Block RDP port 3389 at the perimeter firewall immediately — no RDP should be directly internet-accessible. Require VPN authentication before RDP is available |
| Cut the Path | Disable RDP on all servers except the designated Remote Desktop Gateway. The gateway should require MFA via Entra ID / NPS extension. Enable Account Lockout Policy: 5 failures / 15-minute window |
| Harden Target | Enable Network Level Authentication (NLA) on all RDP-enabled servers. Enable Defender for Endpoint alert on RDP brute-force (T1110). Review RDP session logs for successful authentications from unexpected IPs |

**MITRE context:** T1110 (Brute Force), T1021.001 (RDP), T1078 (Valid Accounts)

---

### AP-K12-017 — Over-Permissioned Service Account → Critical Server

**Scenario:** A service account (e.g., `svc.backup`, `svc.powerschool`) is a member of Domain Admins or equivalent group. If this credential is compromised or misused by a vendor, it provides unrestricted access to all domain resources.

| Layer | Action |
|-------|--------|
| Fix Entry | Remove ALL service accounts from Domain Admins immediately. Use Group Managed Service Accounts (gMSA) — passwords are auto-rotated by AD, never known to humans, and cannot be used interactively |
| Cut the Path | Service accounts should only have access to the specific servers and services they need. Audit with `Get-ADGroupMember "Domain Admins"` and remove any account with "svc." prefix |
| Harden Target | Enable Defender for Identity privileged identity alert: any service account authentication to a DC outside normal hours should trigger an alert. Enable AD audit logging for group membership changes |

**Grant alignment:** gMSA implementation is a zero-cost configuration change. SLCGP funds can cover Defender for Identity licensing (Microsoft Entra ID P2).

**MITRE context:** T1078.003 (Valid Accounts — Local), T1098 (Account Manipulation), T1003.001 (LSASS Dump)

---

## Implementation Notes for PathDefend

### UI Display

Each path surfaces three recommendation cards in the right detail pane, after the MITRE ATT&CK section:

```
┌─────────────────────────────────────────┐
│ 🔴 Fix Entry        [priority badge]    │
│ Title: "Patch CVE-2023-46604 (CVSS 9.8)"│
│ Apache ActiveMQ Remote Code Execution...│
└─────────────────────────────────────────┘
┌─────────────────────────────────────────┐
│ 🟡 Cut the Path     [priority badge]    │
│ Title: "Block port 61616 at perimeter"  │
│ One Meraki ACL rule eliminates this...  │
└─────────────────────────────────────────┘
┌─────────────────────────────────────────┐
│ 🟢 Harden Target    [priority badge]    │
│ Title: "Restrict database authentication"│
│ Allow connections from app server only  │
└─────────────────────────────────────────┘
```

### Dynamic CVE Substitution

When the path has detected CVEs, the "Fix Entry" recommendation replaces the generic text with the specific CVE ID and name:
- Generic: "Patch the CVE on this server immediately"
- Dynamic: "Patch CVE-2023-46604 (Apache ActiveMQ RCE, CVSS 9.8)"

### Grant Alignment Tags

Recommendations for AP-K12-004, AP-K12-017, and AP-K12-002 include notes on SLCGP/E-Rate grant eligibility. These are displayed as a small "Grant fundable" chip on the recommendation card.

---

## Reporting Language (Superintendent-Facing)

When generating a board/superintendent report, recommendations should be translated from technical to plain language:

| Technical | Plain language |
|-----------|----------------|
| "Configure Meraki ACL to block SMB 445 from student VLAN" | "A 5-minute firewall rule change prevents student devices from accessing staff servers" |
| "Enable MFA on Domain Admin accounts" | "Require a phone confirmation for all accounts with access to every school computer" |
| "Deploy LAPS / gMSA for service accounts" | "Replace shared passwords on automated systems with auto-rotating keys that no human ever knows" |
| "Patch CVE-2023-46604" | "Install the software update that closes the door used in the PowerSchool breach" |
