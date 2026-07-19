# AI Tenant — District Profile

## Identity

| Field | Value |
|-------|-------|
| **Name** | Lakewood Unified School District |
| **Abbreviation** | LUSD |
| **Tenant ID** | `tenant-ai-lakewood` |
| **State** | Colorado (fictional) |
| **Type** | Unified K-12 public school district |
| **Enrollment** | 8,500 students |
| **Staff** | 600 employees |
| **Schools** | 12 (8 elementary, 3 middle, 1 high school) |
| **Annual IT budget** | ~$2.1M (realistic for this size) |
| **Cybersecurity budget** | ~$168K (8% of IT budget) |

This profile is modeled on a real mid-size US school district. Every number is in the realistic range for a district of this size and geography.

---

## Device Inventory

| Category | Count | Tools Managing Them |
|----------|-------|-------------------|
| Staff Windows laptops | 580 | Defender, Intune |
| Student Chromebooks | 1,400 | Chrome Management |
| Staff Macs (admin offices) | 120 | Jamf |
| Student iPads (elementary) | 240 | Jamf |
| Servers (on-prem) | 18 | Defender, Tenable |
| Network devices (switches, APs) | 42 | Cisco Meraki |
| IoT devices (cameras, HVAC, printers) | 85 | Palo Alto IoT |
| **Total** | **~2,485** | |

---

## Network Architecture

### Intentional Vulnerabilities (permanent, by design)

These are baked into the district profile and never patched. They exist to ensure attack paths fire every week.

| Vulnerability | Details | Attack Path Triggered |
|---------------|---------|----------------------|
| **Flat network** | Student VLAN and staff VLAN can communicate on ports 445, 389 | AP-K12-004 |
| **SIS server internet-facing** | PowerSchool SIS has a public IP for vendor remote support | AP-K12-002 |
| **Unpatched SIS CVE** | CVE-2023-46604 (CVSS 9.8) on SIS server, never patched | AP-K12-003 |
| **Staff endpoints + AD server** | Staff laptops + domain controller always present | AP-K12-001 |

### Network Zones

| Zone | CIDR | Contents |
|------|------|---------|
| Staff-LAN | 10.1.0.0/16 | Staff laptops, admin servers |
| Student-LAN | 10.2.0.0/16 | Chromebooks, iPads |
| DMZ | 10.3.0.0/24 | SIS server (internet-facing), web servers |
| Server-VLAN | 10.4.0.0/24 | AD, file servers, database servers |
| IoT-VLAN | 10.5.0.0/24 | Cameras, HVAC, printers |
| Management | 10.0.0.0/24 | Network devices, firewalls |

### Key Servers

| Hostname | IP | Role | Criticality |
|----------|-----|------|------------|
| `sis-server.lusd.local` | 10.3.0.10 | PowerSchool SIS | Critical — internet-facing, unpatched CVE |
| `dc01.lusd.local` | 10.4.0.10 | Active Directory DC | Critical |
| `dc02.lusd.local` | 10.4.0.11 | AD secondary DC | High |
| `fileserver01.lusd.local` | 10.4.0.20 | Staff file shares (FERPA data) | High |
| `db01.lusd.local` | 10.4.0.30 | SQL Server (SIS database) | Critical |
| `lms.lusd.local` | 10.4.0.40 | Schoology LMS | Medium |
| `mail.lusd.local` | 10.4.0.50 | Exchange (on-prem) | High |

---

## Security Tool Stack

All 41 parsers are represented across the district's tool stack. Each tool covers a subset of the device inventory.

### Endpoint & MDM

| Tool | Slug | Covers | Export File |
|------|------|--------|-------------|
| Microsoft Defender | `defender_endpoint` | Staff Windows laptops + servers | `weekly/defender_devices.csv` |
| Microsoft Intune | `intune` | Staff Windows laptops | `weekly/intune_devices.csv` |
| Jamf Pro | `jamf` | Staff Macs + student iPads | `weekly/jamf_computers.csv` |
| Google Chrome Management | `chrome_management` | Student Chromebooks | `weekly/chrome_devices.csv` |
| Palo Alto IoT Security | `panw_iot` | IoT devices | `weekly/iot_devices.csv` |

### Cloud Security
| Tool | Slug | Covers | Export File |
|------|------|--------|-------------|
| AWS Security Hub | `aws_security_hub` | District AWS account (backup/DR) | `weekly/aws_findings.json` |

### Vulnerability Management

| Tool | Slug | Covers | Export File |
|------|------|--------|-------------|
| Tenable.io | `tenable` | All servers + network devices | `weekly/tenable_vulns.csv` |
| Microsoft Defender Vuln Mgmt | `defender_vuln` | Staff Windows laptops | `weekly/defender_vulns.csv` |

### Detection & Alerts

| Tool | Slug | Covers | Export File |
|------|------|--------|-------------|
| Microsoft Defender Alerts | `defender_alerts` | Staff Windows + servers | `weekly/defender_alerts.json` |
| Microsoft Sentinel | `sentinel` | Centralized SIEM | `weekly/sentinel_incidents.json` |

### Identity & Access

| Tool | Slug | Covers | Export File |
|------|------|--------|-------------|
| Active Directory | `active_directory` | All domain accounts | `weekly/ad_computers.csv`, `weekly/ad_users.csv` |
| Azure AD / Entra ID | `azure_ad` | Cloud identities (M365) | `weekly/azure_ad_users.csv` |
| Google Workspace | `google_workspace` | Student/staff Google accounts | `weekly/google_logins.csv` |
| Windows Event Log | `windows_event_logon` | DC logon events | `weekly/win_events.csv` |

### Network Traffic

| Tool | Slug | Covers | Export File |
|------|------|--------|-------------|
| Cisco Meraki | `cisco_meraki` | WiFi and switch traffic | `weekly/meraki_traffic.csv` |
| FortiGate | `fortigate` | Perimeter firewall | `weekly/fortigate_traffic.csv` |
| AWS VPC Flow | `vpc_flow` | DR/backup AWS VPC | `weekly/vpc_flow.csv` |
| Defender Network | `defender_network` | Endpoint network events | `weekly/defender_network.csv` |

*Note: The remaining parsers (SentinelOne, Carbon Black, CrowdStrike, Sophos, Qualys, Rapid7, Splunk, Cortex XDR, Panorama, SonicWall, Ubiquiti, Azure NSG, GCP VPC, Okta, Cisco ISE, Okta Syslog, Prisma Cloud, Carbon Black Network, SentinelOne Network, CrowdStrike Network, Cortex XDR Network) are covered in Phase 2 with a second synthetic district profile — see `roadmap.md`.*

---

## User Population

### Staff Accounts (600)

| Group | Count | AD Groups | Risk Profile |
|-------|-------|-----------|-------------|
| Teachers | 420 | `Domain Users`, `Staff` | Standard |
| Administrators | 45 | `Domain Users`, `Staff`, `School-Admins` | Medium |
| IT staff | 8 | `Domain Users`, `Staff`, `IT-Staff`, `Domain Admins` | High |
| District leadership | 12 | `Domain Users`, `Staff`, `District-Leadership` | High |
| Finance staff | 15 | `Domain Users`, `Staff`, `Finance` | High (FERPA-adjacent) |
| Contractors/vendors | 10 | `Domain Users`, `Vendors` | High (external access) |
| Service accounts | 25 | varies | Critical (automated, often over-privileged) |
| Disabled/stale accounts | 65 | `Domain Users` (disabled) | Flag — stale accounts |

### Key Permanent Users (seeded, never change)

| Username | Role | Risk Detail |
|----------|------|------------|
| `jsmith` | IT Director | Domain Admin — primary IT admin |
| `mrodriguez` | Network Admin | Domain Admin — firewall access |
| `vendor.ps` | PowerSchool vendor | Contractor with SIS access |
| `svc.backup` | Backup service account | Over-privileged — Domain Admin |
| `svc.sis` | SIS service account | Runs as SYSTEM on SIS server |
| `principal.hs` | High school principal | District-Leadership group |

---

## Seeded Vulnerability Catalog

These vulnerabilities are permanently seeded into the district's data. They never get patched. They exist to ensure attack paths fire reliably.

| CVE | CVSS | Asset | Why It's There |
|-----|------|-------|---------------|
| CVE-2023-46604 | 9.8 | `sis-server.lusd.local` | Apache ActiveMQ RCE — triggers AP-K12-003 |
| CVE-2021-34527 | 8.8 | `dc01.lusd.local` | PrintNightmare — AD server vuln |
| CVE-2023-23397 | 9.8 | Staff laptops (15 of 580) | Outlook NTLM relay — triggers AP-K12-001 |
| CVE-2022-30190 | 7.8 | Staff laptops (8 of 580) | Follina — code execution via Office |

### Dynamic Vulnerabilities (rotate weekly)

In addition to the permanent seeded CVEs, the data generator introduces 2-5 new vulnerabilities per week on random assets. These vary in severity. Some should trigger new paths, some should not. The auditor validates both cases.

---

## Behavioral Patterns

The synthetic data is not static. It reflects realistic weekly variation:

| Pattern | Detail |
|---------|--------|
| **Device churn** | 2-5 devices added or removed per week (new enrollments, retirements) |
| **Login activity** | Staff logins peak Mon-Fri 7am-4pm, near-zero weekends |
| **Threat detections** | 3-8 low/medium Defender alerts per week (normal noise) |
| **Network traffic** | Student traffic peaks during school hours, staff traffic extends to 6pm |
| **Patch activity** | 5-10 vulnerabilities remediated per week (new ones added to maintain baseline) |
| **Account changes** | 1-3 new accounts, 1-2 disabled accounts per week |

This variation ensures the product handles week-over-week delta correctly — not just the first upload.
