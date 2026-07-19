# PathDefend Data Integration Guide

**For registered members only.**

This guide covers all 41 security tool integrations supported by PathDefend's file-upload pipeline. For each tool you will find: what the product is, how to export data from it, what each field means, an example data row, and what PathDefend extracts from it.

---

## How PathDefend Uses Your Data

PathDefend accepts exported files from your existing security tools — no new agents, no API credentials required. You export a file from the tool's web interface, upload it to PathDefend, and the system automatically identifies which tool the file came from (or you pick it from the list), parses the records, builds your asset inventory in the graph database, and maps detected conditions to K-12 attack path patterns.

The pipeline: **file upload → parser → canonical records → Neo4j graph → attack path inference → risk score**

---

## Categories

| # | Category | Parsers | What It Covers |
|---|----------|---------|----------------|
| 1 | [Endpoint & MDM](#1-endpoint--mdm) | 10 | Devices, laptops, servers, mobile, IoT |
| 2 | [Cloud Security](#2-cloud-security) | 2 | AWS and multi-cloud findings |
| 3 | [Vulnerability Management](#3-vulnerability-management) | 4 | CVEs, CVSS scores, patch status |
| 4 | [Detection & Alerts](#4-detection--alerts) | 5 | Active threats, MITRE ATT&CK detections |
| 5 | [Identity & Access](#5-identity--access) | 7 | Users, accounts, authentication events |
| 6 | [Network Traffic](#6-network-traffic) | 13 | Firewall logs, flow data, network telemetry |

---

## 1. Endpoint & MDM

These parsers handle device inventory exports — the list of machines on your network, their operating systems, risk posture, and whether they have known vulnerabilities or detections.

---

### 1.1 Microsoft Defender for Endpoint

**Slug:** `defender_endpoint` | **Format:** CSV

**What it is:** Microsoft's endpoint detection and response (EDR) platform, built into Windows and available for macOS/Linux. Most Windows-centric school districts already have it through their Microsoft 365 license. It continuously monitors devices for threats, vulnerabilities, and misconfigurations.

**Who uses it:** Any organization with Microsoft 365 Business Premium, E3, or E5 — extremely common in K-12 districts.

**How to export:**
1. Sign in to **security.microsoft.com**
2. Navigate to **Assets → Devices**
3. Click the **Export** button (top right of the device list)
4. Select **Export to CSV** — saves as `MachineInformation_[date].csv`

Alternatively via Advanced Hunting:
1. Go to **Hunting → Advanced Hunting**
2. Run: `DeviceInfo | project DeviceId, DeviceName, OSPlatform, OSVersion, RiskScore, ExposureLevel, PublicIP, MachineGroup | export csv`

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| DeviceId | string | Unique machine identifier (GUID) | `dev-001` |
| DeviceName | string | Hostname of the device | `WIN-STAFF-01` |
| OSPlatform | string | Operating system family | `Windows`, `macOS`, `Linux` |
| OSVersion | string | Full OS version string | `10.0.19044.2486` |
| RiskScore | string | Defender-assigned risk level | `High`, `Medium`, `Low`, `None` |
| ExposureLevel | string | Vulnerability exposure rating | `High`, `Medium`, `Low` |
| PublicIP | string | External IP if present (indicates internet-facing) | `203.0.113.5` |
| MachineGroup | string | Device group for policy assignment | `Staff-Laptops` |
| Tags | string | Custom labels, comma-separated | `Finance,Sensitive` |

**Example row:**
```
DeviceId,DeviceName,OSPlatform,OSVersion,RiskScore,ExposureLevel,PublicIP,MachineGroup,Tags
dev-001,WIN-STAFF-01,Windows,10.0.19044.2486,High,High,203.0.113.5,Staff-Laptops,Finance
```

**What PathDefend extracts:**
- Asset type: `Server` if OSPlatform contains "Server", else `Endpoint`
- Internet-facing flag: true if PublicIP is non-empty
- Criticality: mapped from RiskScore or ExposureLevel (High → `High`)
- Tags and MachineGroup stored as technology stack metadata

**K-12 relevance:** Staff laptops with `RiskScore=High` contribute to AP-K12-001 (Staff Phishing → AD → FERPA). Internet-facing Defender machines contribute to AP-K12-002 (Vendor VPN → Ransomware).

---

### 1.2 CrowdStrike Falcon

**Slug:** `crowdstrike` | **Format:** CSV

**What it is:** CrowdStrike Falcon is a cloud-native EDR/XDR platform known for its lightweight sensor and cloud-based threat intelligence. Used in larger K-12 districts and universities that need cross-platform coverage.

**Who uses it:** Mid-to-large districts, higher education, any org wanting agent-based coverage beyond Microsoft's ecosystem.

**How to export:**
1. Sign in to **falcon.crowdstrike.com**
2. Navigate to **Host Setup and Management → Host Management**
3. Click **Export** → select CSV format
4. File downloads as `hosts_[timestamp].csv`

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| device_id | string | CrowdStrike agent ID | `cs-aid-001` |
| hostname | string | Machine hostname | `CS-HOST-01` |
| platform_name | string | OS family | `Windows`, `Linux`, `Mac` |
| os_version | string | Full OS version | `Windows 10 22H2` |
| external_ip | string | Internet-facing IP if known | `203.0.113.10` |
| machine_domain | string | AD domain membership | `district.local` |
| tags | string | Pipe-separated labels | `Accounting\|Critical` |
| groups | string | Host group memberships | `Staff-Devices` |
| status | string | Agent/containment status | `normal`, `contained` |

**Example row:**
```
device_id,hostname,platform_name,os_version,external_ip,machine_domain,tags,groups,status
cs-aid-001,CS-HOST-01,Windows,Windows 10 22H2,203.0.113.10,district.local,Accounting|Critical,Staff-Devices,normal
```

**What PathDefend extracts:**
- Asset type: `Server` if platform_name is Linux/Mac server; else `Endpoint`
- Internet-facing: true if external_ip is non-empty
- Criticality: `Critical` if status is "contained" (means active incident); High if tags contain keywords

---

### 1.3 SentinelOne

**Slug:** `sentinelone` | **Format:** CSV

**What it is:** SentinelOne is an autonomous AI-driven EDR/XDR platform. It uses behavioral AI to detect and autonomously respond to threats without requiring cloud lookups. Popular with organizations that need offline or air-gapped protection.

**Who uses it:** Districts with strict data privacy requirements, organizations with unreliable internet connectivity.

**How to export:**
1. Sign in to your **SentinelOne management console**
2. Navigate to **Endpoints**
3. Select all endpoints (or filter as needed)
4. Click **Actions → Export**
5. Choose **CSV** format

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| ID | string | SentinelOne agent ID | `s1-eid-001` |
| Computer Name | string | Hostname | `S1-HOST-01` |
| OS Name | string | Operating system | `Windows 10 Pro` |
| OS Version | string | OS build | `19044` |
| Agent Version | string | SentinelOne agent build | `21.7.5.1080` |
| Site | string | Logical site grouping | `Elementary-Schools` |
| Group | string | Policy group | `Default` |
| External IP | string | Internet-facing IP | `203.0.113.20` |
| Tags | string | Custom labels | `FERPA-Data` |
| Threat Name | string | Active threat name if detected | `Trojan.Generic` |

**Example row:**
```
ID,Computer Name,OS Name,OS Version,Agent Version,Site,Group,External IP,Tags,Threat Name
s1-eid-001,S1-HOST-01,Windows 10 Pro,19044,21.7.5.1080,Elementary-Schools,Default,203.0.113.20,FERPA-Data,
```

**What PathDefend extracts:**
- Criticality bump if Threat Name is non-empty (active threat)
- Internet-facing if External IP is present
- Site and Group stored as technology stack context

---

### 1.4 Carbon Black (VMware)

**Slug:** `carbon_black` | **Format:** CSV

**What it is:** VMware Carbon Black is an enterprise EDR platform acquired by VMware (now Broadcom). It focuses on behavioral prevention and records every process, file, and network event. Common in larger enterprises and districts with VMware infrastructure.

**How to export:**
1. Sign in to **defense.conferdeploy.net** (CBC) or your on-prem CB server
2. Navigate to **Endpoints**
3. Apply any desired filters
4. Click **Export** → **CSV**

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| id | string | Carbon Black device ID | `cb-dev-001` |
| name | string | Hostname | `CB-HOST-01` |
| os | string | OS family | `WINDOWS`, `LINUX`, `MAC` |
| os_version | string | Version string | `Windows 10 x64` |
| last_internal_ip_addresses | string | Internal IP list | `10.0.1.5` |
| last_external_ip_addresses | string | External IP | `203.0.113.30` |
| groups | string | Policy group | `Default Group` |
| policy_name | string | Active policy | `Standard` |
| quarantined | boolean | Isolated from network | `false` |

**Example row:**
```
id,name,os,os_version,last_internal_ip_addresses,last_external_ip_addresses,groups,policy_name,quarantined
cb-dev-001,CB-HOST-01,WINDOWS,Windows 10 x64,10.0.1.5,203.0.113.30,Default Group,Standard,false
```

**What PathDefend extracts:**
- Internet-facing: true if last_external_ip_addresses is non-empty
- Criticality bump if quarantined = true (active incident)
- OS used to classify Server vs Endpoint

---

### 1.5 Sophos Central

**Slug:** `sophos` | **Format:** CSV

**What it is:** Sophos Central is a cloud-managed endpoint security platform popular in the SMB and K-12 space, known for its ease of use and affordable pricing. Includes antivirus, EDR, and device management.

**Who uses it:** Smaller districts, charter schools, budget-conscious organizations.

**How to export:**
1. Sign in to **central.sophos.com**
2. Navigate to **Devices → Computers** (or **Servers**)
3. Click the **Export** icon → CSV

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| ID | string | Sophos device ID | `sophos-001` |
| Hostname | string | Machine name | `SOPHOS-HOST-01` |
| OS | string | Operating system | `Windows 10` |
| OS Version | string | Build version | `19044.2486` |
| Group | string | Policy group | `Staff` |
| Health | string | Security posture | `good`, `bad`, `suspicious` |
| Last Active | datetime | Last heartbeat | `2024-01-15 08:00:00` |

**Example row:**
```
ID,Hostname,OS,OS Version,Group,Health,Last Active
sophos-001,SOPHOS-HOST-01,Windows 10,19044.2486,Staff,good,2024-01-15 08:00:00
```

**What PathDefend extracts:**
- Criticality: `bad` health → High severity; `suspicious` → Medium
- Asset type from OS (Server OS → `Server`, else `Endpoint`)

---

### 1.6 Jamf Pro

**Slug:** `jamf` | **Format:** CSV

**What it is:** Jamf Pro is the leading MDM (Mobile Device Management) platform for Apple devices — Macs, iPads, and iPhones. K-12 districts that deploy Apple devices (especially 1:1 iPad programs) rely on Jamf to manage and track them.

**Who uses it:** Any district or school with Apple hardware — extremely common in K-12 given Apple's education pricing.

**How to export:**
1. Sign in to your **Jamf Pro server** (yourdistrict.jamfcloud.com)
2. Navigate to **Computers** (or **Mobile Devices** for iPads)
3. Click the **gear icon → Export** → choose CSV
4. Select columns to include (Serial Number, Computer Name, OS Version, etc.)

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| UDID | string | Unique device identifier | `UDID-001` |
| Serial Number | string | Hardware serial | `C02X1234JGH5` |
| Computer Name | string | Assigned hostname | `Jamf-Mac-01` |
| Operating System | string | macOS version | `macOS 13.0` |
| OS Version | string | Build number | `13.0.1` |
| Last Check-in | datetime | When device last contacted Jamf | `2024-01-15 08:00:00` |
| Managed | boolean | Whether MDM profile is active | `true` |
| Department | string | Organizational unit | `Math Department` |
| Building | string | Physical location | `Main Campus` |
| Site | string | Jamf site grouping | `Elementary` |

**Example row:**
```
UDID,Serial Number,Computer Name,Operating System,OS Version,Last Check-in,Managed,Department,Building,Site
UDID-001,C02X1234JGH5,Jamf-Mac-01,macOS 13.0,13.0.1,2024-01-15 08:00:00,true,Math Department,Main Campus,Elementary
```

**What PathDefend extracts:**
- Asset type: `Endpoint` (Macs are endpoints)
- Staleness flag: if Last Check-in > 90 days ago → elevated concern
- Managed=false devices are uncontrolled endpoints (higher risk)
- Department/Building stored as metadata for school-specific context

**K-12 relevance:** Jamf covers student iPads and staff Macs. Unmanaged Apple devices in a school network are a blind spot for most security tools.

---

### 1.7 Microsoft Intune

**Slug:** `intune` | **Format:** CSV

**What it is:** Microsoft Intune is Microsoft's cloud-based MDM/MAM (Mobile Application Management) platform. It manages Windows, macOS, iOS, and Android devices. Often deployed in districts that are already on Microsoft 365 as part of the same licensing bundle.

**Who uses it:** Districts running Microsoft 365, particularly those with mixed Windows/iOS/Android device fleets.

**How to export:**
1. Sign in to **intune.microsoft.com** (or endpoint.microsoft.com)
2. Navigate to **Devices → All devices**
3. Click **Export** → CSV
4. Alternatively: **Reports → Device compliance** for compliance-focused exports

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| Device ID | string | Intune device GUID | `intune-001` |
| Device Name | string | Hostname | `INTUNE-HOST-01` |
| Managed By | string | Management authority | `Intune`, `Co-managed` |
| Ownership | string | Corporate or personal | `Corporate`, `Personal` |
| Compliance | string | Policy compliance status | `Compliant`, `Noncompliant` |
| OS | string | Operating system | `Windows`, `iOS`, `Android` |
| OS Version | string | Version number | `10.0.19044.2486` |
| Last Check-in | datetime | Last sync with Intune | `2024-01-15 08:00:00` |
| Primary User UPN | string | Assigned user email | `jsmith@district.edu` |
| Serial Number | string | Hardware serial | `SN123456` |

**Example row:**
```
Device ID,Device Name,Managed By,Ownership,Compliance,OS,OS Version,Last Check-in,Primary User UPN,Serial Number
intune-001,INTUNE-HOST-01,Intune,Corporate,Compliant,Windows,10.0.19044.2486,2024-01-15 08:00:00,jsmith@district.edu,SN123456
```

**What PathDefend extracts:**
- Noncompliant devices flagged as higher risk
- Personal devices (Ownership=Personal) noted — BYOD scope
- iOS/Android classified as `Endpoint`
- Primary User UPN links device to an identity

---

### 1.8 Google Chrome Management

**Slug:** `chrome_management` | **Format:** CSV

**What it is:** Google's Chrome Enterprise and Education management console for Chromebooks and Chrome OS devices. Allows districts to manage device policies, extensions, and user restrictions. Chromebooks are the dominant device type in many K-12 districts due to their low cost.

**Who uses it:** Extremely common in K-12 — many districts are entirely or predominantly Chromebook-based.

**How to export:**
1. Sign in to **admin.google.com** with an admin account
2. Navigate to **Devices → Chrome → Devices**
3. Click the **Download** icon → CSV
4. Or use the **Reports** section for enrollment and activity data

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| Device ID | string | Google-assigned device ID | `chrome-001` |
| Serial Number | string | Hardware serial | `5CD1234567` |
| Status | string | Enrollment status | `Active`, `Deprovisioned` |
| Last Sync | datetime | Last check-in | `2024-01-15T08:00:00Z` |
| Chrome OS Version | string | OS build | `108.0.5359.128` |
| Annotated User | string | Assigned user | `student1@district.edu` |
| Annotated Asset ID | string | Asset tag | `CB-001` |
| Org Unit Path | string | OU path for policies | `/Students/Grade-9` |
| Annotated Location | string | Physical location | `Room 204` |
| Model | string | Device model | `Acer Chromebook 314` |
| MAC Address | string | Network MAC | `AA:BB:CC:DD:EE:FF` |

**Example row:**
```
Device ID,Serial Number,Status,Last Sync,Chrome OS Version,Annotated User,Annotated Asset ID,Org Unit Path,Annotated Location,Model,MAC Address
chrome-001,5CD1234567,Active,2024-01-15T08:00:00Z,108.0.5359.128,student1@district.edu,CB-001,/Students/Grade-9,Room 204,Acer Chromebook 314,AA:BB:CC:DD:EE:FF
```

**What PathDefend extracts:**
- Asset type: `Endpoint`
- Org Unit Path encodes whether it's a student or staff device
- Deprovisioned devices that still appear active → anomaly flag
- MAC Address used for network correlation if also uploading network data

**K-12 relevance:** Chromebooks are the student endpoint layer in AP-K12-004 (Student Device → Administrative Network Pivot). A compromised student Chromebook can pivot toward the staff network if network segmentation is weak.

---

### 1.9 Palo Alto Cortex XDR (Endpoints)

**Slug:** `cortex_xdr` | **Format:** CSV

**What it is:** Palo Alto Networks' extended detection and response platform. Cortex XDR correlates data across endpoints, networks, and cloud to detect multi-stage attacks. The endpoint agent is deployed similarly to CrowdStrike or Defender.

**Who uses it:** Organizations already using Palo Alto firewalls (Panorama/NGFW) who want a unified security platform.

**How to export:**
1. Sign in to **cortex.paloaltonetworks.com**
2. Navigate to **Endpoints → Endpoint Management**
3. Click **Actions → Export to CSV**

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| endpoint_id | string | Cortex agent ID | `xdr-agt-001` |
| endpoint_name | string | Hostname | `XDR-HOST-01` |
| endpoint_type | string | Machine type | `WORKSTATION`, `SERVER` |
| endpoint_status | string | Agent status | `CONNECTED`, `DISCONNECTED` |
| os_type | string | OS family | `AGENT_OS_WINDOWS` |
| os_sub_type | string | Specific OS | `Windows 10` |
| ip | string | Internal IP | `10.0.1.5` |
| public_ip | string | External IP | `203.0.113.40` |
| domain | string | AD domain | `district.local` |
| isolated | boolean | Network isolation active | `false` |
| group_name | string | Assigned group | `Staff-Endpoints` |
| last_seen | datetime | Last heartbeat | `2024-01-15T08:00:00Z` |

**Example row:**
```
endpoint_id,endpoint_name,endpoint_type,endpoint_status,os_type,os_sub_type,ip,public_ip,domain,isolated,group_name,last_seen
xdr-agt-001,XDR-HOST-01,WORKSTATION,CONNECTED,AGENT_OS_WINDOWS,Windows 10,10.0.1.5,203.0.113.40,district.local,false,Staff-Endpoints,2024-01-15T08:00:00Z
```

**What PathDefend extracts:**
- Asset type: `Server` if endpoint_type=SERVER, else `Endpoint`
- Internet-facing: true if public_ip is non-empty
- isolated=true → Critical (active incident)

---

### 1.10 Palo Alto IoT Security

**Slug:** `panw_iot` | **Format:** CSV

**What it is:** Palo Alto Networks IoT Security (formerly Zingbox) is a purpose-built platform for discovering and profiling IoT/OT devices on a network — things like security cameras, HVAC controllers, printers, and smart displays that don't run traditional OS software. It uses passive network monitoring to detect these devices.

**Who uses it:** Districts with building automation systems, CCTV, or smart devices on the same network as computers.

**How to export:**
1. Sign in to **IoT Security console** (part of Panorama or standalone)
2. Navigate to **Devices → All Devices**
3. Click **Export → CSV**

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| DeviceID | string | Unique device identifier | `iot-001` |
| Hostname | string | Device hostname or name | `Printer-Lab-A` |
| IP Address | string | Current IP | `10.3.1.50` |
| MAC Address | string | Hardware MAC | `AA:BB:CC:DD:EE:01` |
| Category | string | Device category | `Printer`, `IP Camera`, `HVAC` |
| Profile | string | Identified device profile | `HP LaserJet Pro M428` |
| Vendor | string | Manufacturer | `HP` |
| OS | string | OS if known | `Linux`, `Embedded` |
| OS Version | string | Firmware or OS version | `FW-7.2.1` |
| Risk Score | string/float | IoT-specific risk score | `High`, `7.5` |
| Zone | string | Network zone | `Classrooms` |
| Site | string | Physical site | `Main Building` |
| Firmware Version | string | Firmware version | `7.2.1` |

**Example row:**
```
DeviceID,Hostname,IP Address,MAC Address,Category,Profile,Vendor,OS,OS Version,Risk Score,Zone,Site,Firmware Version
iot-001,Printer-Lab-A,10.3.1.50,AA:BB:CC:DD:EE:01,Printer,HP LaserJet Pro M428,HP,Linux,FW-7.2.1,High,Classrooms,Main Building,7.2.1
```

**What PathDefend extracts:**
- Asset type: classified by Category (`IP Camera` → `OT`, `Printer` → `Endpoint`, etc.)
- Criticality from Risk Score
- IoT devices on the same network as servers contribute to lateral movement paths

**K-12 relevance:** School buildings have many IoT devices — cameras, bells, HVAC, door access systems. These are often on the same flat network as administrative computers, creating hidden lateral movement opportunities.

---

## 2. Cloud Security

These parsers handle security findings exported from cloud-native security platforms that monitor your AWS, Azure, or GCP environments.

---

### 2.1 AWS Security Hub

**Slug:** `aws_security_hub` | **Format:** JSON

**What it is:** AWS Security Hub is a central aggregator for security findings across your AWS account. It collects findings from AWS GuardDuty, Inspector, Macie, Config, and third-party tools, normalizes them, and presents them with compliance status.

**Who uses it:** Any organization running workloads in AWS — increasingly common in K-12 as districts move SIS/LMS platforms to AWS-hosted SaaS.

**How to export:**
1. Sign in to **AWS Console → Security Hub**
2. Navigate to **Findings**
3. Apply desired filters (date range, severity, etc.)
4. Click **Actions → Export findings to S3** (or use the AWS CLI: `aws securityhub get-findings --output json`)
5. Download the JSON file from S3

**Schema:**

| Field | Type | Meaning | Example |
|-------|------|---------|---------|
| SchemaVersion | string | ASFF schema version | `2018-10-08` |
| ProductArn | string | Finding source product ARN | `arn:aws:securityhub:us-east-1::product/aws/guardduty` |
| AwsAccountId | string | AWS account number | `123456789012` |
| ProductName | string | Security product name | `GuardDuty`, `Inspector` |
| Severity.Label | string | Finding severity | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` |
| Compliance.Status | string | Compliance check result | `FAILED`, `PASSED` |
| Resources[].Id | string | Affected resource ARN | `arn:aws:ec2:us-east-1:123456789012:instance/i-abc123` |
| Resources[].Type | string | Resource type | `AwsEc2Instance`, `AwsS3Bucket`, `AwsRdsDbInstance` |

**Example record:**
```json
{
  "SchemaVersion": "2018-10-08",
  "ProductArn": "arn:aws:securityhub:::product/aws/guardduty",
  "AwsAccountId": "123456789012",
  "ProductName": "GuardDuty",
  "Severity": {"Label": "HIGH"},
  "Compliance": {"Status": "FAILED"},
  "Resources": [{"Id": "arn:aws:ec2:us-east-1:123456789012:instance/i-abc123", "Type": "AwsEc2Instance"}]
}
```

**What PathDefend extracts:**
- Asset type: mapped from Resource Type (`AwsEc2Instance` → `Server`, `AwsS3Bucket` → `Application`, `AwsRdsDbInstance` → `Database`)
- Criticality: from Severity.Label
- FAILED compliance → additional criticality bump

---

### 2.2 Palo Alto Prisma Cloud

**Slug:** `prisma_cloud` | **Format:** JSON or CSV

**What it is:** Palo Alto Prisma Cloud is a Cloud Native Application Protection Platform (CNAPP). It monitors misconfigurations, vulnerabilities, and threats across AWS, Azure, and GCP. Used in enterprises with multi-cloud environments.

**How to export:**
1. Sign in to **prismacloud.io**
2. Navigate to **Alerts** or **Compliance → Overview**
3. Click **Download** → JSON or CSV
4. For asset inventory: **Investigate → Asset Inventory → Export**

**Schema (JSON):**

| Field | Type | Meaning | Example |
|-------|------|---------|---------|
| id | string | Finding/alert ID | `P-12345` |
| status | string | Alert status | `open`, `resolved` |
| severity | string | Finding severity | `critical`, `high`, `medium` |
| policyName | string | Policy that triggered | `AWS S3 bucket is publicly accessible` |
| cloudType | string | Cloud provider | `aws`, `azure`, `gcp` |
| resource.id | string | Affected resource ID | `arn:aws:s3:::student-records` |
| resource.name | string | Resource name | `student-records` |
| resource.resourceType | string | Resource type | `AWS S3 Bucket` |

**Example record:**
```json
{
  "id": "P-12345",
  "status": "open",
  "severity": "critical",
  "policyName": "AWS S3 bucket is publicly accessible",
  "cloudType": "aws",
  "resource": {"id": "arn:aws:s3:::student-records", "name": "student-records", "resourceType": "AWS S3 Bucket"}
}
```

**What PathDefend extracts:**
- Asset type from resourceType
- Open critical findings increase risk score
- Cloud type stored as provider metadata

---

## 3. Vulnerability Management

These parsers handle vulnerability scan outputs — the detailed CVE findings, CVSS scores, and patch status for your assets. This data directly feeds PathDefend's AP-K12-003 detection (Unpatched SIS → Direct Database Dump).

---

### 3.1 Qualys Vulnerability Management

**Slug:** `qualys` | **Format:** CSV

**What it is:** Qualys is one of the oldest and most widely deployed vulnerability management platforms. It scans hosts for known CVEs and misconfigurations using both authenticated network scans and cloud agents. The output is a detailed list of every vulnerability found on every asset.

**Who uses it:** Organizations with formalized vulnerability management programs, often required by compliance frameworks. Some larger K-12 districts use Qualys for FERPA/NIST compliance.

**How to export:**
1. Sign in to **qualys.com → Vulnerability Management**
2. Navigate to **VM → Reports** or **Scans → Scans**
3. Open a completed scan
4. Click **Download** → select **CSV** format
5. Choose columns: IP, DNS, QID, Title, Severity, CVE ID, CVSS, Category

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| IP | string | Asset IP address | `192.168.1.10` |
| DNS | string | Asset hostname (preferred) | `sis-server.district.local` |
| QID | integer | Qualys vulnerability ID | `38628` |
| Title | string | Vulnerability name | `OpenSSL Security Update` |
| Severity | integer | Qualys severity 1–5 (5=critical) | `5` |
| CVE ID | string | CVE identifier | `CVE-2023-0286` |
| CVSS | float | CVSS base score | `9.8` |
| Category | string | Vulnerability category | `General remote services` |

**Example row:**
```
IP,DNS,QID,Title,Severity,CVE ID,CVSS,Category
192.168.1.10,sis-server.district.local,38628,OpenSSL Security Update,5,CVE-2023-0286,9.8,General remote services
```

**What PathDefend extracts:**
- `raw_asset_id`: DNS hostname (preferred) or IP
- CVE and CVSS stored in vulnerability record
- CVSS ≥ 7.0 + has CVE → triggers **AP-K12-003** (Unpatched SIS → Direct Database Dump)
- Severity 5 = exploitability score 1.0, 4 = 0.75, 3 = 0.5

**K-12 relevance:** The PowerSchool breach in December 2024 involved an unpatched SIS with direct database access. A Qualys scan of your SIS server showing CVSS ≥ 7.0 CVEs will immediately surface AP-K12-003 in PathDefend.

---

### 3.2 Tenable / Nessus

**Slug:** `tenable` | **Format:** CSV

**What it is:** Tenable makes Nessus (the world's most widely deployed vulnerability scanner) and Tenable.io (the cloud-based platform). Tenable's vulnerability data is extremely detailed, including exploit availability and known active exploitation in the wild. The PowerSchool breach involved a Tenable-identified vulnerability class.

**Who uses it:** Security teams who need deep vulnerability detail. Tenable.io is common in mid-size organizations; Nessus Professional is used by individual security practitioners.

**How to export (Tenable.io):**
1. Sign in to **cloud.tenable.com**
2. Navigate to **Scans** → click a completed scan
3. Click **Export → CSV**
4. Select all columns including CVE, CVSS v3, Risk, Plugin Output

**How to export (Nessus Professional):**
1. Open Nessus at **localhost:8834**
2. Click a completed scan → **Report → Export → CSV**

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| Plugin ID | integer | Nessus plugin number | `174714` |
| CVE | string | CVE identifier (can be comma-separated) | `CVE-2023-0464` |
| CVSS v3.0 Base Score | float | CVSS v3 score (preferred) | `7.5` |
| CVSS v2.0 Base Score | float | CVSS v2 fallback | `6.8` |
| Risk | string | Qualitative risk level | `Critical`, `High`, `Medium`, `Low` |
| Host | string | Scanned hostname or IP | `sis-server.district.edu` |
| Port | integer | Vulnerable service port | `443` |
| Name | string | Vulnerability/plugin name | `OpenSSL RCE` |
| Plugin Output | string | Detailed scan output text | `The remote host is running OpenSSL 1.0.2...` |

**Example row:**
```
Plugin ID,CVE,CVSS v3.0 Base Score,CVSS v2.0 Base Score,Risk,Host,Port,Name,Plugin Output
174714,CVE-2023-0464,7.5,6.8,High,sis-server.district.edu,443,OpenSSL RCE,The remote host is running OpenSSL 1.0.2...
```

**What PathDefend extracts:**
- Host → `raw_asset_id`
- CVE (splits comma-separated multi-CVE rows into individual records)
- CVSS v3 preferred; falls back to v2
- Risk → criticality mapping
- Plugin Output scanned for Known Exploited Vulnerability (KEV) keywords

---

### 3.3 Rapid7 InsightVM

**Slug:** `rapid7` | **Format:** CSV

**What it is:** Rapid7 InsightVM (formerly Nexpose) is a vulnerability management platform that combines scanning with risk prioritization and remediation guidance. It's part of the Rapid7 Insight platform alongside InsightIDR (SIEM) and Metasploit.

**Who uses it:** Mid-to-large organizations that want integrated vulnerability management + threat intelligence.

**How to export:**
1. Sign in to **insight.rapid7.com → InsightVM**
2. Navigate to **Reports → Create Report**
3. Choose **Asset Vulnerability Export** template
4. Configure scope (all assets or specific scan)
5. Download as CSV when generated

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| Asset IP Address | string | Asset IP | `10.0.1.50` |
| Asset Hostname | string | Asset hostname (preferred) | `powerschool.district.edu` |
| Vulnerability Title | string | Vuln name | `SQL Injection in web app` |
| CVE IDs | string | CVE(s), comma-separated | `CVE-2021-44228,CVE-2021-45046` |
| CVSS Score | float | CVSS base score | `10.0` |
| Severity | string | Qualitative level | `Critical`, `High`, `Moderate`, `Low` |
| Exploit Count | integer | Number of known public exploits | `3` |

**Example row:**
```
Asset IP Address,Asset Hostname,Vulnerability Title,CVE IDs,CVSS Score,Severity,Exploit Count
10.0.1.50,powerschool.district.edu,SQL Injection in web app,"CVE-2021-44228,CVE-2021-45046",10.0,Critical,3
```

**What PathDefend extracts:**
- Asset Hostname preferred over IP as `raw_asset_id`
- Multi-CVE rows split into individual vulnerability records
- Exploit Count > 0 → exploitability_score bumped to 0.8
- Critical CVSS + CVE → AP-K12-003

---

### 3.4 Microsoft Defender Vulnerability Management

**Slug:** `defender_vuln` | **Format:** CSV

**What it is:** Microsoft Defender Vulnerability Management (MDVM, formerly Threat and Vulnerability Management / TVM) is built directly into Microsoft Defender for Endpoint. It continuously discovers software vulnerabilities on managed Windows devices without requiring separate scans. If you're already using Defender EDR, you get this automatically.

**Who uses it:** Any organization using Microsoft Defender for Endpoint — the vulnerability data is included at no extra cost with the EDR license.

**How to export:**
1. Sign in to **security.microsoft.com**
2. Navigate to **Vulnerability Management → Weaknesses**
3. Click **Export** → CSV
4. Or via Advanced Hunting: `DeviceTvmSoftwareVulnerabilities | export csv`

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| DeviceId | string | Device identifier | `dev-001` |
| DeviceName | string | Hostname | `WIN-HOST-01` |
| CveId | string | CVE identifier | `CVE-2023-21563` |
| CvssScore | float | CVSS score | `8.8` |
| VulnerabilitySeverityLevel | string | Severity level | `Critical`, `High`, `Medium`, `Low` |
| RecommendedSecurityUpdate | string | Recommended patch | `KB5022282` |

**Example row:**
```
DeviceId,DeviceName,CveId,CvssScore,VulnerabilitySeverityLevel,RecommendedSecurityUpdate
dev-001,WIN-HOST-01,CVE-2023-21563,8.8,Critical,KB5022282
```

**What PathDefend extracts:**
- `raw_asset_id`: DeviceId (links to Defender endpoint records)
- CVE and CVSS → vulnerability record
- Critical/High + CVE → AP-K12-003

---

## 4. Detection & Alerts

These parsers handle active threat detections — alerts fired by your security products when suspicious behavior is observed. They map to MITRE ATT&CK techniques, giving PathDefend the behavioral layer of your attack surface.

---

### 4.1 Microsoft Defender Alerts

**Slug:** `defender_alerts` | **Format:** JSON

**What it is:** Alert exports from Microsoft Defender for Endpoint. When Defender detects suspicious behavior — a phishing attempt, credential dumping, lateral movement — it creates an alert. These alerts include MITRE ATT&CK technique mappings, the affected machine, and the detection source.

**How to export:**
1. Sign in to **security.microsoft.com**
2. Navigate to **Incidents & Alerts → Alerts**
3. Apply date/severity filters
4. Click **Export** → JSON
5. Or via API: `GET /api/alerts`

**Schema:**

| Field | Type | Meaning | Example |
|-------|------|---------|---------|
| alertId | string | Alert identifier | `alert-001` |
| title | string | Alert name | `Suspicious PowerShell execution` |
| severity | string | Alert severity | `High`, `Medium`, `Low`, `Informational` |
| machineId | string | Affected device ID | `dev-001` |
| mitreTechniques | array | MITRE ATT&CK technique IDs | `["T1059.001", "T1003"]` |
| category | string | Attack category | `Credential Access`, `Execution` |
| detectionSource | string | Which engine detected it | `WindowsDefenderAv`, `EDR` |

**Example record:**
```json
{
  "alertId": "alert-001",
  "title": "Suspicious PowerShell execution",
  "severity": "High",
  "machineId": "dev-001",
  "mitreTechniques": ["T1059.001", "T1003"],
  "category": "Credential Access",
  "detectionSource": "EDR"
}
```

**What PathDefend extracts:**
- machineId → links alert to asset in the graph
- First mitreTechnique stored on the alert record
- Alert severity stored
- MITRE techniques help PathDefend correlate which attack path stages have been observed

---

### 4.2 CrowdStrike Detections

**Slug:** `crowdstrike_detections` | **Format:** CSV

**What it is:** CrowdStrike Falcon detections — behavioral alerts fired when the Falcon sensor observes suspicious activity. CrowdStrike maps every detection to a MITRE tactic and technique, making their exports highly structured for threat analysis.

**How to export:**
1. Sign in to **falcon.crowdstrike.com**
2. Navigate to **Endpoint Security → Detections**
3. Apply filters (date range, severity)
4. Click **Export → CSV**

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| detection_id | string | Detection identifier | `cs-det-001` |
| device_id | string | Affected device (links to host inventory) | `cs-aid-001` |
| hostname | string | Machine hostname | `CS-HOST-01` |
| tactic | string | MITRE ATT&CK tactic | `Credential Access` |
| technique | string | MITRE technique name | `OS Credential Dumping` |
| technique_id | string | MITRE technique ID | `T1003` |
| severity | integer/string | Severity level | `High`, `4` |

**Example row:**
```
detection_id,device_id,hostname,tactic,technique,technique_id,severity
cs-det-001,cs-aid-001,CS-HOST-01,Credential Access,OS Credential Dumping,T1003,High
```

**What PathDefend extracts:**
- device_id links to CrowdStrike endpoint records
- technique_id stored as `mitre_technique`
- tactic stored as `category`

---

### 4.3 Microsoft Sentinel

**Slug:** `sentinel` | **Format:** JSON

**What it is:** Microsoft Sentinel is a cloud-native SIEM (Security Information and Event Management) and SOAR platform. It ingests logs from hundreds of sources, runs analytics rules, and creates incidents when patterns match known attack sequences. Sentinel incidents aggregate multiple related alerts into a single investigation-ready package.

**Who uses it:** Organizations that need centralized log management across their entire environment. Requires Azure subscription.

**How to export:**
1. Sign in to **Azure Portal → Sentinel → Your workspace**
2. Navigate to **Threat Management → Incidents**
3. Click **Export** → JSON
4. Or via Log Analytics workspace: `SecurityIncident | export csv`

**Schema:**

| Field | Type | Meaning | Example |
|-------|------|---------|---------|
| id | string | Incident identifier | `sentinel-001` |
| displayName | string | Incident title | `Suspected lateral movement` |
| severity | string | Severity | `High`, `Medium`, `Low`, `Informational` |
| status | string | Investigation status | `New`, `Active`, `Closed` |
| tactics | array | MITRE ATT&CK tactics | `["LateralMovement", "CredentialAccess"]` |
| techniques | array | MITRE technique IDs | `["T1021.001", "T1078"]` |
| entities | array | Affected hosts/IPs/users | see below |

**Entity types in the entities array:**
- `Host` → `properties.HostName` = hostname
- `IP` → `properties.Address` = IP address
- `Account` → `properties.Name` = username

**Example record:**
```json
{
  "id": "sentinel-001",
  "displayName": "Suspected lateral movement",
  "severity": "High",
  "status": "Active",
  "tactics": ["LateralMovement"],
  "techniques": ["T1021.001"],
  "entities": [{"kind": "Host", "properties": {"HostName": "WIN-STAFF-01"}}]
}
```

**What PathDefend extracts:**
- Host/IP entities → `raw_asset_id`
- First technique → `mitre_technique`
- First tactic → `category`
- Severity stored

---

### 4.4 Splunk

**Slug:** `splunk` | **Format:** CSV

**What it is:** Splunk is the most widely deployed SIEM platform. Organizations use it to centralize logs from every system and run searches, dashboards, and alert rules over them. Splunk exports are highly variable — the schema depends entirely on what search query produced the export — so PathDefend looks for common field name patterns.

**Who uses it:** Mid-to-large organizations with a security operations team. Some larger K-12 districts use Splunk for log management.

**How to export:**
1. Open **Splunk Web**
2. Run a search query (e.g., `index=security sourcetype=alerts | table src dest signature severity mitre_technique`)
3. Click **Export → CSV** after results load

**Schema (variable — PathDefend looks for these field names):**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| src | string | Source IP or hostname | `10.0.1.5` |
| dest | string | Destination IP or hostname (preferred as asset) | `10.0.2.10` |
| signature or rule | string | Alert/rule name | `Potential phishing email` |
| severity or urgency | string | Alert severity | `High`, `medium` |
| mitre_technique or technique | string | MITRE ID (regex fallback T\d{4}) | `T1566` |

**Example row:**
```
src,dest,signature,severity,urgency,mitre_technique,rule
10.0.1.5,10.0.2.10,Potential phishing email,High,High,T1566,Email Security Rule
```

**What PathDefend extracts:**
- `dest` preferred as `raw_asset_id` (the target of the attack)
- signature/rule → `category`
- MITRE ID extracted by regex if column name varies

---

### 4.5 Palo Alto Cortex XDR Alerts

**Slug:** `cortex_xdr` (alerts file) | **Format:** CSV

**What it is:** Cortex XDR correlates endpoint, network, and cloud telemetry to generate high-fidelity alerts. The alerts CSV export contains behavioral detections with MITRE ATT&CK mappings.

**How to export:**
1. Sign in to **cortex.paloaltonetworks.com**
2. Navigate to **Investigation → Alerts**
3. Apply filters
4. Click **Export to CSV**

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| alert_id | string | Alert identifier | `xdr-alert-001` |
| detection_timestamp | datetime | When detected | `2024-01-15T08:00:00Z` |
| endpoint_id | string | Affected endpoint ID | `xdr-agt-001` |
| endpoint_name | string | Hostname | `XDR-HOST-01` |
| description | string | Alert description | `Credential dumping via LSASS` |
| category | string | Attack category | `Credential Access` |
| severity | string | Severity | `high`, `medium`, `low` |
| action | string | Response action taken | `BLOCKED`, `DETECTED` |
| mitre_technique_id | string | MITRE technique ID | `T1003.001` |
| mitre_technique_name | string | MITRE technique name | `LSASS Memory` |
| mitre_tactic_name | string | MITRE tactic | `Credential Access` |

**Example row:**
```
alert_id,detection_timestamp,endpoint_id,endpoint_name,description,category,severity,action,mitre_technique_id,mitre_technique_name,mitre_tactic_name
xdr-alert-001,2024-01-15T08:00:00Z,xdr-agt-001,XDR-HOST-01,Credential dumping via LSASS,Credential Access,high,DETECTED,T1003.001,LSASS Memory,Credential Access
```

**What PathDefend extracts:**
- endpoint_id → links to endpoint asset records
- mitre_technique_id → `mitre_technique`
- mitre_tactic_name → `category`

---

## 5. Identity & Access

These parsers cover user accounts, authentication events, and identity systems. Identity data is critical for detecting credential-based attack paths — phishing → credential theft → lateral movement chains.

---

### 5.1 Active Directory

**Slug:** `active_directory` | **Format:** CSV (two file types)

**What it is:** Active Directory (AD) is Microsoft's on-premise identity and access management system. It stores all user accounts, computer accounts, group memberships, and authentication policies for a Windows domain. For K-12 districts, AD is typically the authoritative identity source for all staff and IT systems.

**How to export — Computers:**

Run this PowerShell command on a domain controller:
```powershell
Get-ADComputer -Filter * -Properties Name,DNSHostName,OperatingSystem,OperatingSystemVersion,Enabled,LastLogonDate |
  Select-Object Name,DNSHostName,OperatingSystem,OperatingSystemVersion,Enabled,LastLogonDate |
  Export-Csv -Path "C:\ad_computers.csv" -NoTypeInformation
```

**Computer schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| Name | string | Computer account name (NetBIOS) | `WIN-STAFF-01` |
| DNSHostName | string | Fully qualified DNS name (preferred) | `win-staff-01.district.local` |
| OperatingSystem | string | OS name | `Windows Server 2019` |
| OperatingSystemVersion | string | OS build | `10.0 (17763)` |
| Enabled | boolean | Account is active | `True` |
| LastLogonDate | datetime | Last successful logon | `2024-01-14 10:22:11` |

**How to export — Users:**

```powershell
Get-ADUser -Filter * -Properties SamAccountName,DisplayName,EmailAddress,Enabled,MemberOf |
  Select-Object SamAccountName,DisplayName,EmailAddress,Enabled,
    @{Name="MemberOf";Expression={($_.MemberOf -join ";")}} |
  Export-Csv -Path "C:\ad_users.csv" -NoTypeInformation
```

**User schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| SamAccountName | string | Login name (pre-Windows 2000) | `jsmith` |
| DisplayName | string | Full name | `John Smith` |
| EmailAddress | string | Email address | `jsmith@district.edu` |
| Enabled | boolean | Account is active | `True` |
| MemberOf | string | Group memberships, semicolon-separated | `Domain Admins;IT-Staff` |

**What PathDefend extracts:**
- **Computers:** DNSHostName → `raw_id`; OperatingSystem classifies Server vs Endpoint; Enabled=False → `Info` criticality; LastLogonDate > 90 days → staleness flag
- **Users:** SamAccountName → `raw_id`; `asset_type=Identity`; MemberOf stored as technology_stack (group memberships); Domain Admin membership → `Critical`

**K-12 relevance:** AD is the target in AP-K12-001 (Staff Phishing → AD → FERPA Data Breach). Uploading your AD user export shows PathDefend how many users have Domain Admin rights — a key attack path amplifier.

---

### 5.2 Azure AD / Microsoft Entra ID

**Slug:** `azure_ad` | **Format:** CSV

**What it is:** Azure Active Directory (now renamed Microsoft Entra ID) is Microsoft's cloud identity platform. It provides SSO, MFA, and conditional access for cloud and hybrid environments. Districts using Microsoft 365 already have Azure AD as their cloud identity layer.

**How to export:**
1. Sign in to **entra.microsoft.com** (or aad.portal.azure.com)
2. Navigate to **Users → All Users**
3. Click **Download users** → CSV
4. Select columns to include

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| User principal name | string | User's full UPN (cloud login) | `jsmith@district.onmicrosoft.com` |
| Display name | string | Full name | `John Smith` |
| User type | string | Member or guest | `Member`, `Guest` |
| Account enabled | boolean | Account active | `True` |
| Last sign-in | datetime | Most recent sign-in | `2024-01-15 08:00:00` |

**Example row:**
```
User principal name,Display name,User type,Account enabled,Last sign-in
jsmith@district.onmicrosoft.com,John Smith,Member,True,2024-01-15 08:00:00
```

**What PathDefend extracts:**
- UPN → `raw_id`; `asset_type=Identity`
- Guest users flagged (external access to district systems)
- Disabled accounts that recently authenticated → anomaly

---

### 5.3 Okta

**Slug:** `okta` | **Format:** CSV

**What it is:** Okta is an identity platform providing SSO, MFA, and lifecycle management. It acts as an identity broker — users log in to Okta once and access all connected applications (Google Workspace, Salesforce, internal apps) without separate passwords. Used in districts that standardize on Okta for identity.

**How to export:**
1. Sign in to your **Okta admin console** (yourdomain.okta.com/admin)
2. Navigate to **Directory → People**
3. Click **Export Users** button → CSV
4. Or use Reports: **Reports → Users Report**

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| Login | string | Okta login (usually email) | `jsmith@district.edu` |
| First Name | string | First name | `John` |
| Last Name | string | Last name | `Smith` |
| Email | string | Email address | `jsmith@district.edu` |
| Status | string | Account lifecycle status | `ACTIVE`, `SUSPENDED`, `DEPROVISIONED` |
| User type | string | User classification | `staff`, `student` |
| MFA enrolled | boolean | Whether MFA is set up | `true` |

**Example row:**
```
Login,First Name,Last Name,Email,Status,User type,MFA enrolled
jsmith@district.edu,John,Smith,jsmith@district.edu,ACTIVE,staff,true
```

**What PathDefend extracts:**
- Login → `raw_id`; `asset_type=Identity`
- SUSPENDED status → `High` criticality (may indicate compromised account)
- MFA enrolled=false → stored as technology stack tag (no MFA = higher risk)
- User type stored (student vs staff distinction)

---

### 5.4 Cisco ISE

**Slug:** `cisco_ise` | **Format:** CSV

**What it is:** Cisco Identity Services Engine (ISE) is a network access control (NAC) platform. It enforces who is allowed on the network by authenticating devices and users at the network layer — using 802.1X, certificates, or RADIUS. In K-12, it's used to ensure only managed devices can connect to the staff network.

**Who uses it:** Districts with Cisco network infrastructure, particularly those with strict network segmentation requirements.

**How to export:**
1. Sign in to **Cisco ISE admin console**
2. Navigate to **Operations → RADIUS → Live Logs** or **Reports → Authentication Summary**
3. Click **Export → CSV** for the desired time range

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| timestamp | datetime | Authentication event time | `2024-01-15 08:00:00` |
| username | string | Authenticating user | `jsmith` |
| nas_ip_address | string | Network access server IP | `10.0.0.1` |
| framed_ip_address | string | IP assigned to client | `10.0.1.5` |
| calling_station_id | string | MAC address of device | `AA:BB:CC:DD:EE:FF` |
| authentication_policy | string | Which policy matched | `Wired-802.1X` |
| authorization_policy | string | What was authorized | `Full-Access` |
| network_device_name | string | Switch/AP name | `Core-Switch-01` |
| authentication_status | string | Pass or fail | `Pass`, `Fail` |

**Example row:**
```
timestamp,username,nas_ip_address,framed_ip_address,calling_station_id,authentication_policy,authorization_policy,network_device_name,authentication_status
2024-01-15 08:00:00,jsmith,10.0.0.1,10.0.1.5,AA:BB:CC:DD:EE:FF,Wired-802.1X,Full-Access,Core-Switch-01,Pass
```

**What PathDefend extracts:**
- username → `raw_asset_id` (identity being authenticated)
- calling_station_id (MAC) → device identifier
- `authentication_status=Fail` → authentication anomaly flag
- framed_ip_address → connection to network topology

---

### 5.5 Google Workspace Login Audit

**Slug:** `google_workspace` | **Format:** CSV

**What it is:** Google Workspace Admin's Login audit log tracks every sign-in to Google accounts — successful logins, failures, suspicious logins, and unusual location events. For districts on Google Workspace for Education, this is a key source of identity activity data.

**How to export:**
1. Sign in to **admin.google.com**
2. Navigate to **Reporting → Audit and investigation → Login**
3. Apply date range filters
4. Click **Download** → CSV

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| Actor Email | string | User who performed the login | `jsmith@district.edu` |
| Event Name | string | Type of login event | `login_success`, `login_failure`, `login_challenge` |
| IP Address | string | Source IP of login | `203.0.113.1` |
| Login Type | string | Authentication method | `google_password`, `saml` |
| Is Suspicious | boolean | Google flagged as suspicious | `false` |
| Time | datetime | Event timestamp | `2024-01-15T08:00:00.000Z` |

**Example row:**
```
Actor Email,Event Name,IP Address,Login Type,Is Suspicious,Time
jsmith@district.edu,login_success,203.0.113.1,google_password,false,2024-01-15T08:00:00.000Z
```

**What PathDefend extracts:**
- Actor Email → `raw_asset_id` (identity record)
- `Is Suspicious=true` → `High` criticality alert
- `login_failure` events indicate possible credential attacks
- External IP stored for geolocation context

---

### 5.6 Windows Event Log (Logon Events)

**Slug:** `windows_event_logon` | **Format:** CSV

**What it is:** Windows Security Event Log contains a detailed record of every authentication event on a Windows machine — including who logged in, from where, using what method, and what process initiated the logon. Event IDs 4624 (successful logon), 4625 (failed logon), and 4648 (explicit credential use) are the most valuable for attack path analysis.

**How to export:**

Using PowerShell on a Windows server or domain controller:
```powershell
Get-WinEvent -LogName Security -FilterXPath "*[System[(EventID=4624 or EventID=4625 or EventID=4648)]]" |
  Select-Object TimeCreated, Id,
    @{N='SubjectUserName'; E={$_.Properties[1].Value}},
    @{N='TargetUserName'; E={$_.Properties[5].Value}},
    @{N='TargetDomainName'; E={$_.Properties[6].Value}},
    @{N='IpAddress'; E={$_.Properties[18].Value}},
    @{N='WorkstationName'; E={$_.Properties[11].Value}},
    @{N='ComputerName'; E={$_.MachineName}},
    @{N='LogonType'; E={$_.Properties[8].Value}} |
  Export-Csv C:\logon_events.csv -NoTypeInformation
```

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| TimeCreated | datetime | Event timestamp | `2024-01-15T08:00:00` |
| EventId | integer | Windows Event ID | `4624` (success), `4625` (fail) |
| SubjectUserName | string | Account initiating logon | `SYSTEM` |
| TargetUserName | string | Account being logged in as | `jsmith` |
| TargetDomainName | string | Domain of target account | `DISTRICT` |
| IpAddress | string | Source IP address | `10.0.1.5` |
| WorkstationName | string | Source computer name | `STUDENT-PC-01` |
| ComputerName | string | Host where event occurred | `DC01` |
| LogonType | integer | Logon method code | `3` (network), `10` (remote) |
| AuthenticationPackage | string | Auth protocol | `NTLM`, `Kerberos` |

**Logon Type codes:**
- 2 = Interactive (console)
- 3 = Network (file shares, SMB)
- 4 = Batch (scheduled tasks)
- 5 = Service
- 7 = Unlock
- 10 = RemoteInteractive (RDP)
- 11 = CachedInteractive

**Example row:**
```
TimeCreated,EventId,SubjectUserName,TargetUserName,TargetDomainName,IpAddress,WorkstationName,ComputerName,LogonType,AuthenticationPackage
2024-01-15T08:00:00,4624,SYSTEM,jsmith,DISTRICT,10.0.1.5,STUDENT-PC-01,DC01,3,Kerberos
```

**What PathDefend extracts:**
- TargetUserName → `raw_asset_id` (identity being used)
- IpAddress → connection source (network edge)
- LogonType 10 (RDP) and 3 (network) are lateral movement indicators
- EventId 4625 (failed logon) → authentication attack signal
- NTLM auth on modern networks is a downgrade indicator

---

### 5.7 Okta System Log

**Slug:** `okta_syslog` | **Format:** JSON

**What it is:** The Okta System Log is a detailed JSON event stream of all activity in your Okta tenant — every login, MFA challenge, policy change, app access, and admin action. Unlike the simple CSV export, the System Log includes full context including device information, user agent, and outcome reasons.

**How to export:**
1. Sign in to your **Okta admin console**
2. Navigate to **Reports → System Log**
3. Apply filters (date range, event type)
4. Click **Export → JSON**
5. Or use the API: `GET /api/v1/logs?since=2024-01-01`

**Schema:**

| Field | Type | Meaning | Example |
|-------|------|---------|---------|
| eventType | string | Type of event | `user.authentication.sso`, `user.session.start` |
| actor.id | string | User or system performing action | `00u1a2b3c4d5e6` |
| actor.displayName | string | User's display name | `John Smith` |
| actor.type | string | Actor type | `User`, `SystemPrincipal` |
| target[].id | string | Target of the action | app or user ID |
| target[].displayName | string | Target display name | `Google Workspace` |
| target[].type | string | Target type | `AppInstance`, `User` |
| client.ipAddress | string | Source IP | `203.0.113.1` |
| client.userAgent.os | string | Client OS | `Windows 10` |
| outcome.result | string | Success or failure | `SUCCESS`, `FAILURE`, `DENIED` |
| published | datetime | Event timestamp | `2024-01-15T08:00:00.000Z` |

**Example record:**
```json
{
  "eventType": "user.authentication.sso",
  "actor": {"id": "00u1a2b3c4d5e6", "displayName": "John Smith", "type": "User"},
  "target": [{"displayName": "Google Workspace", "type": "AppInstance"}],
  "client": {"ipAddress": "203.0.113.1", "userAgent": {"os": "Windows 10"}},
  "outcome": {"result": "SUCCESS"},
  "published": "2024-01-15T08:00:00.000Z"
}
```

**What PathDefend extracts:**
- actor.id → `raw_asset_id` (identity)
- outcome.result=FAILURE → authentication failure alert
- client.ipAddress stored for network correlation
- eventType used to classify alert category

---

## 6. Network Traffic

Network parsers give PathDefend the actual connection data — which systems talk to which, over what protocols, and whether those connections were allowed or blocked. This is the richest source of attack path edges and lateral movement evidence.

---

### 6.1 Palo Alto Panorama / NGFW

**Slug:** `panorama` | **Format:** CSV

**What it is:** Palo Alto Networks' Next-Generation Firewall (NGFW) logs every network connection passing through it — including application identification, user attribution, and threat prevention decisions. Panorama is the centralized management platform for multiple Palo Alto firewalls. Palo Alto is common in larger K-12 districts and universities.

**How to export:**
1. Sign in to **Panorama** (or directly to the firewall web interface)
2. Navigate to **Monitor → Logs → Traffic**
3. Apply filters (date range, source/destination zones)
4. Click **Export to CSV** (page icon)

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| Receive Time | datetime | Log receipt time | `2024-01-15 08:00:00` |
| Serial # | string | Firewall serial number | `PA-5250-001` |
| Type | string | Log type | `TRAFFIC` |
| Source address | string | Source IP | `10.0.1.5` |
| Destination address | string | Destination IP | `10.0.2.10` |
| Application | string | App-ID identified application | `web-browsing`, `ssh`, `rdp` |
| Source Zone | string | Source security zone | `LAN`, `Trust` |
| Destination Zone | string | Destination zone | `WAN`, `DMZ`, `Untrust` |
| Rule | string | Firewall policy rule matched | `allow-outbound` |
| Action | string | Allow or deny | `allow`, `deny` |
| Bytes Sent | integer | Outbound byte count | `1200` |
| Bytes Received | integer | Inbound byte count | `800` |
| Source Port | integer | Ephemeral source port | `54321` |
| Destination Port | integer | Service port | `22`, `443`, `3389` |
| Protocol | string | Transport protocol | `TCP`, `UDP` |

**Example row:**
```
Receive Time,Serial #,Type,Source address,Destination address,Application,Source Zone,Destination Zone,Rule,Action,Bytes Sent,Bytes Received,Source Port,Destination Port,Protocol
2024-01-15 08:00:00,PA-5250-001,TRAFFIC,10.0.1.5,10.0.2.10,ssh,LAN,DMZ,allow-outbound,allow,1200,800,54321,22,TCP
```

**What PathDefend extracts:**
- Source address → source asset `raw_id`
- Destination address → destination asset `raw_id`
- Creates `CAN_REACH` edge between source and destination
- Protocol stored on the edge
- `deny`/`drop` actions not written as edges (blocked = not reachable)

**K-12 relevance:** Panorama logs show whether student VLANs can actually reach administrative servers. This directly validates or invalidates AP-K12-004 (Student Device → Admin Network Pivot).

---

### 6.2 FortiGate

**Slug:** `fortigate` | **Format:** CSV

**What it is:** Fortinet's FortiGate is a widely deployed NGFW/UTM (Unified Threat Management) firewall. Very common in K-12 districts due to its competitive pricing, especially through education discount programs. FortiGate logs include traffic logs, UTM (threat) logs, and event logs.

**How to export:**
1. Sign in to the **FortiGate web UI** (or FortiAnalyzer/FortiManager)
2. Navigate to **Log & Report → Traffic**
3. Apply date range and traffic direction filters
4. Click the **Download** icon → CSV

**Schema (traffic log):**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| date | date | Log date | `2024-01-15` |
| time | time | Log time | `08:00:01` |
| devname | string | FortiGate device name | `FGT-District-01` |
| srcip | string | Source IP | `10.1.1.10` |
| srcport | integer | Source port | `52100` |
| srcintf | string | Source interface | `LAN-Staff` |
| dstip | string | Destination IP | `10.2.1.20` |
| dstport | integer | Destination port | `22` |
| dstintf | string | Destination interface | `DMZ` |
| proto | integer | IP protocol number | `6` (TCP), `17` (UDP) |
| action | string | Firewall action | `accept`, `deny` |
| service | string | Service name | `SSH`, `HTTPS`, `RDP` |
| app | string | Application | `SSH` |
| sentbyte | integer | Bytes sent | `1200` |
| rcvdbyte | integer | Bytes received | `800` |

**Example row:**
```
date,time,devname,srcip,srcport,srcintf,dstip,dstport,dstintf,proto,action,service,app,sentbyte,rcvdbyte
2024-01-15,08:00:01,FGT-District-01,10.1.1.10,52100,LAN-Staff,10.2.1.20,22,DMZ,6,accept,SSH,SSH,1200,800
```

**What PathDefend extracts:**
- srcip → source asset; dstip → destination asset
- `CAN_REACH` edge created for `accept` actions only
- proto number → protocol name (6=TCP, 17=UDP, 1=ICMP)
- srcintf/dstintf stored as zone metadata

---

### 6.3 Cisco Meraki

**Slug:** `cisco_meraki` | **Format:** CSV

**What it is:** Cisco Meraki is a cloud-managed networking platform — wireless access points, switches, firewalls, and cameras managed from a single dashboard. Extremely popular in K-12 due to E-Rate eligibility, easy management, and the Meraki Go product line for smaller districts.

**How to export:**
1. Sign in to **dashboard.meraki.com**
2. Navigate to **Network-wide → Event log** or **Security & SD-WAN → Event log**
3. Set date range and filter by event type (Traffic, Security events)
4. Click **Download CSV**

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| timestamp | datetime | Event time | `2024-01-15 08:00:01` |
| src_ip | string | Source IP | `10.1.1.10` |
| src_mac | string | Source MAC address | `AA:BB:CC:DD:EE:01` |
| dst_ip | string | Destination IP | `10.2.1.20` |
| dst_port | integer | Destination port | `22` |
| protocol | string | Protocol | `TCP`, `UDP` |
| disposition | string | Allow or block | `allowed`, `blocked` |
| ssid | string | Wireless SSID if applicable | `Staff-WiFi` |

**Example row:**
```
timestamp,src_ip,src_mac,dst_ip,dst_port,protocol,disposition,ssid
2024-01-15 08:00:01,10.1.1.10,AA:BB:CC:DD:EE:01,10.2.1.20,22,TCP,allowed,Staff-WiFi
```

**What PathDefend extracts:**
- src_ip → source; dst_ip → destination
- `CAN_REACH` edge for `allowed` only
- ssid indicates whether traffic is wired or wireless (Staff vs Student SSID)
- src_mac can be correlated with Chrome Management device MACs

---

### 6.4 SonicWall

**Slug:** `sonicwall` | **Format:** CSV

**What it is:** SonicWall produces network firewalls targeted at SMBs and K-12 districts. SonicWall is particularly common in smaller school districts due to its lower cost relative to Palo Alto or Fortinet. Their TZ series is a staple of small district IT infrastructure.

**How to export:**
1. Sign in to the **SonicWall management interface** (or MySonicWall portal)
2. Navigate to **Log → View** or use **Analyzer** if deployed
3. Filter by category (Traffic, Network Access)
4. Click **Export** → CSV

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| Time | datetime | Log timestamp | `2026-06-01 08:00:01` |
| Firewall Name | string | SonicWall device name | `SW-District` |
| Priority | integer | Log priority | `6` |
| Category | string | Log category | `Traffic` |
| fw_action | string | Firewall action | `allowed`, `dropped`, `blocked`, `deny` |
| src_ip | string | Source IP | `10.1.1.10` |
| src_port | integer | Source port | `52100` |
| dst_ip | string | Destination IP | `10.2.1.20` |
| dst_port | integer | Destination port | `22` |
| ip_protocol | string | Protocol | `TCP`, `UDP` |
| src_zone | string | Source zone | `LAN`, `WAN`, `DMZ` |
| dst_zone | string | Destination zone | `DMZ`, `Server` |
| bytes_sent | integer | Bytes sent | `1200` |
| bytes_received | integer | Bytes received | `800` |
| Application | string | Application name | `SSH`, `RDP`, `HTTPS` |
| rule_name | string | Matching access rule | `allow-lan-dmz` |

**Example row:**
```
Time,Firewall Name,Priority,Category,fw_action,src_ip,src_port,dst_ip,dst_port,ip_protocol,src_zone,dst_zone,bytes_sent,bytes_received,Application,rule_name
2026-06-01 08:00:01,SW-District,6,Traffic,allowed,10.1.1.10,52100,10.2.1.20,22,TCP,LAN,DMZ,1200,800,SSH,allow-lan-dmz
```

**What PathDefend extracts:**
- src_ip → source; dst_ip → destination
- `CAN_REACH` edge for `allowed` action only (`dropped`/`blocked`/`deny` = no edge)
- src_zone/dst_zone → network zone metadata

---

### 6.5 Ubiquiti UniFi

**Slug:** `ubiquiti_unifi` | **Format:** CSV

**What it is:** Ubiquiti's UniFi platform provides managed access points, switches, and gateways popular with cost-conscious K-12 districts, makerspaces, and libraries. The UniFi Security Gateway or Dream Machine serves as the router/firewall, and its traffic logs capture east-west and north-south flows.

**How to export:**
1. Sign in to your **UniFi Network Application** (local or cloud.ui.com)
2. Navigate to **Insights → Traffic** or **Security → Firewall Logs**
3. Export via the download icon
4. Or use **UniFi Network Controller API** for programmatic export

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| timestamp | datetime | Event time (ISO 8601) | `2026-06-01T08:00:01` |
| src_ip | string | Source IP | `10.1.1.10` |
| src_port | integer | Source port | `52100` |
| dst_ip | string | Destination IP | `10.2.1.20` |
| dst_port | integer | Destination port | `22` |
| proto | string | Protocol | `TCP`, `UDP` |
| action | string | Firewall decision | `allow`, `drop`, `blocked`, `deny` |
| rule_id | integer | Matching firewall rule ID | `1001` |
| interface | string | Network interface | `eth0`, `eth1` |
| bytes | integer | Total bytes transferred | `1200` |
| network | string | Network segment name | `LAN`, `WAN`, `VLAN-20` |

**Example row:**
```
timestamp,src_ip,src_port,dst_ip,dst_port,proto,action,rule_id,interface,bytes,network
2026-06-01T08:00:01,10.1.1.10,52100,10.2.1.20,22,TCP,allow,1001,eth0,1200,LAN
```

**What PathDefend extracts:**
- src_ip → source; dst_ip → destination
- `CAN_REACH` edge for `allow` only
- network segment stored as zone metadata
- rule_id for audit trail reference

---

### 6.6 AWS VPC Flow Logs

**Slug:** `vpc_flow` | **Format:** CSV (space-delimited with header)

**What it is:** AWS VPC Flow Logs capture metadata about every IP packet accepted or rejected by Elastic Network Interfaces (ENIs) in your VPC. They are essential for understanding what cloud workloads communicate with each other and with the internet. Unlike firewall logs, they are captured at the network interface level, not the application level.

**How to export:**
1. In the **AWS Console → VPC → Flow Logs**, enable flow logs on your VPC (if not already enabled)
2. Flow logs are written to **CloudWatch Logs** or **S3**
3. For S3: navigate to your flow logs bucket → download the log files (`.log.gz` compressed, or `.txt` if uncompressed)
4. Or use CloudWatch Logs Insights to query and export:
   ```
   fields @timestamp, srcAddr, dstAddr, srcPort, dstPort, protocol, action
   | sort @timestamp desc
   | limit 10000
   ```

**Schema (space-delimited, header row):**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| version | integer | Flow log version | `2` |
| account-id | string | AWS account ID | `123456789012` |
| interface-id | string | ENI identifier | `eni-aaa111` |
| srcaddr | string | Source IP address | `10.0.1.10` |
| dstaddr | string | Destination IP address | `10.0.2.20` |
| srcport | integer | Source port | `54321` |
| dstport | integer | Destination port | `22` |
| protocol | integer | IP protocol number | `6` (TCP), `17` (UDP), `1` (ICMP) |
| packets | integer | Packet count in interval | `10` |
| bytes | integer | Byte count in interval | `1200` |
| start | integer | Unix timestamp start | `1640000000` |
| end | integer | Unix timestamp end | `1640000060` |
| action | string | Security group decision | `ACCEPT`, `REJECT` |
| log-status | string | Log capture status | `OK`, `NODATA`, `SKIPDATA` |

**Example row:**
```
2 123456789012 eni-aaa111 10.0.1.10 10.0.2.20 54321 22 6 10 1200 1640000000 1640000060 ACCEPT OK
```

**What PathDefend extracts:**
- srcaddr → source; dstaddr → destination
- `CAN_REACH` edge for `ACCEPT` only
- Protocol number converted: 6→TCP, 17→UDP, 1→ICMP
- REJECT flows indicate security group blocks (no edge, potential reconnaissance)

---

### 6.7 Azure NSG Flow Logs

**Slug:** `azure_nsg_flow` | **Format:** JSON

**What it is:** Azure Network Security Group (NSG) Flow Logs capture network traffic metadata for resources protected by NSGs — the Azure equivalent of AWS Security Groups. They record every allowed and denied flow with source/destination IPs, ports, and protocol.

**How to export:**
1. In **Azure Portal → Monitor → Network Insights → Flow Logs** (or NSG resource → Flow logs)
2. Flow logs are stored in a **Storage Account** you configure
3. Download from the storage account: `insights-logs-networksecuritygroupflowevent/` container
4. Or use **Azure Network Watcher → Flow Log Download** in the portal

**Schema (nested JSON):**

```
records[].properties.flows[].rule           → firewall rule name
records[].properties.flows[].flows[].flowTuples[] → comma-separated tuple string
```

**Flow tuple format:** `timestamp,src_ip,dst_ip,src_port,dst_port,protocol,direction,decision,flow_state,packets_sent,bytes_sent,packets_received,bytes_received`

| Tuple Field | Position | Meaning | Example |
|-------------|----------|---------|---------|
| timestamp | 0 | Unix epoch | `1640000000` |
| src_ip | 1 | Source IP | `10.0.1.10` |
| dst_ip | 2 | Destination IP | `10.0.2.20` |
| src_port | 3 | Source port | `54321` |
| dst_port | 4 | Destination port | `22` |
| protocol | 5 | T=TCP, U=UDP | `T` |
| direction | 6 | I=Inbound, O=Outbound | `I` |
| decision | 7 | A=Allow, D=Deny | `A` |

**Example:**
```json
{"flowTuples": ["1640000000,10.0.1.10,10.0.2.20,54321,22,T,I,A,B,10,1200,8,960"]}
```

**What PathDefend extracts:**
- src_ip → source; dst_ip → destination
- `CAN_REACH` edge for `A` (allow) decisions only
- rule name stored as edge metadata
- direction stored for asymmetric flow analysis

---

### 6.8 GCP VPC Flow Logs

**Slug:** `gcp_vpc_flow` | **Format:** JSON

**What it is:** Google Cloud Platform VPC Flow Logs capture network traffic metadata at the subnet level. They record flows for VM-to-VM, VM-to-internet, and VM-to-Google-service traffic. GCP uses a simpler JSON structure compared to AWS/Azure flow logs.

**How to export:**
1. Enable VPC Flow Logs in **GCP Console → VPC Network → VPC Networks → Edit subnet → Flow Logs: On**
2. Logs are sent to **Cloud Logging**
3. Export via **Log Router → Create Sink** to Cloud Storage or BigQuery
4. Download from Cloud Storage, or export from Cloud Logging:
   ```bash
   gcloud logging read "resource.type=gce_subnetwork AND log_name=projects/PROJECT/logs/compute.googleapis.com%2Fvpc_flows" --format=json > flows.json
   ```

**Schema (JSON array):**

| Field | Path | Meaning | Example |
|-------|------|---------|---------|
| src_ip | jsonPayload.connection.src_ip | Source IP | `10.0.1.10` |
| dest_ip | jsonPayload.connection.dest_ip | Destination IP | `10.0.2.20` |
| src_port | jsonPayload.connection.src_port | Source port | `54321` |
| dest_port | jsonPayload.connection.dest_port | Destination port | `22` |
| protocol | jsonPayload.connection.protocol | IP protocol number | `6` |
| reporter | jsonPayload.reporter | Flow reporter | `SRC`, `DST` |
| disposition | jsonPayload.disposition | Allow/deny | `ALLOWED`, `DENIED` |

**Example record:**
```json
{
  "jsonPayload": {
    "connection": {"src_ip": "10.0.1.10", "dest_ip": "10.0.2.20", "src_port": 54321, "dest_port": 22, "protocol": 6},
    "reporter": "SRC",
    "disposition": "ALLOWED"
  }
}
```

**What PathDefend extracts:**
- src_ip → source; dest_ip → destination
- `CAN_REACH` edge for `ALLOWED` only
- Protocol number converted: 6→TCP, 17→UDP

---

### 6.9 Microsoft Defender Network Events

**Slug:** `defender_network` | **Format:** CSV

**What it is:** Microsoft Defender for Endpoint's Advanced Hunting includes network connection events from the `DeviceNetworkEvents` table. This captures every outbound and accepted inbound connection made by monitored Windows devices — including the process that initiated the connection. It's the endpoint-side view of network activity (as opposed to firewall logs which are the perimeter view).

**How to export:**
1. Sign in to **security.microsoft.com → Hunting → Advanced Hunting**
2. Run the following query:
   ```
   DeviceNetworkEvents
   | where ActionType in ("ConnectionSuccess", "InboundConnectionAccepted")
   | project Timestamp, DeviceId, DeviceName, ActionType, RemoteIP, RemotePort, LocalIP, LocalPort, Protocol, InitiatingProcessFileName
   | limit 100000
   ```
3. Click **Export** → CSV

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| Timestamp | datetime | Event time | `2024-01-15T08:00:00Z` |
| DeviceId | string | Device making connection | `dev-001` |
| DeviceName | string | Hostname | `WIN-HOST-01` |
| ActionType | string | Connection event type | `ConnectionSuccess`, `InboundConnectionAccepted`, `ConnectionFailed` |
| RemoteIP | string | Remote endpoint IP | `10.0.1.20` |
| RemotePort | integer | Remote endpoint port | `22` |
| LocalIP | string | Local device IP | `10.0.1.5` |
| LocalPort | integer | Local ephemeral port | `54321` |
| Protocol | string | Transport protocol | `TCP` |
| InitiatingProcessFileName | string | Process that made the connection | `ssh.exe`, `mstsc.exe`, `lsass.exe` |

**Example row:**
```
Timestamp,DeviceId,DeviceName,ActionType,RemoteIP,RemotePort,LocalIP,LocalPort,Protocol,InitiatingProcessFileName
2024-01-15T08:00:00Z,dev-001,WIN-HOST-01,ConnectionSuccess,10.0.1.20,22,10.0.1.5,54321,TCP,ssh.exe
```

**What PathDefend extracts:**
- DeviceId → source asset (links to Defender endpoint record)
- RemoteIP → destination asset
- `CAN_REACH` edge for `ConnectionSuccess` and `InboundConnectionAccepted`
- InitiatingProcessFileName stored — `lsass.exe` making network connections is a credential-dumping indicator

---

### 6.10 CrowdStrike Network Events

**Slug:** `crowdstrike_network` | **Format:** CSV

**What it is:** CrowdStrike Falcon's Advanced Hunting (Event Search) captures network connection events from the `NetworkConnectIP4` and `NetworkReceiveAcceptIP4` event types. Like Defender Network Events, this is the endpoint-side view of network activity recorded by the Falcon sensor.

**How to export:**
1. Sign in to **falcon.crowdstrike.com → Event Search** (or Investigate)
2. Run a query filtering for `NetworkConnectIP4` events
3. Export results as CSV

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| aid | string | Agent ID (device identifier) | `cs-aid-001` |
| ComputerName | string | Hostname | `CS-HOST-01` |
| event_simpleName | string | Event type | `NetworkConnectIP4`, `NetworkReceiveAcceptIP4`, `DnsRequest` |
| LocalAddressIP4 | string | Local device IP | `10.0.1.5` |
| RemoteAddressIP4 | string | Remote IP | `10.0.1.20` |
| LocalPort | integer | Local port | `54321` |
| RemotePort | integer | Remote service port | `22` |
| Protocol | string | Transport protocol | `TCP`, `UDP` |
| ConnectionDirection | integer | 1=outbound, 2=inbound | `1` |

**Example row:**
```
aid,ComputerName,event_simpleName,LocalAddressIP4,RemoteAddressIP4,LocalPort,RemotePort,Protocol,ConnectionDirection
cs-aid-001,CS-HOST-01,NetworkConnectIP4,10.0.1.5,10.0.1.20,54321,22,TCP,1
```

**What PathDefend extracts:**
- aid → source asset (links to CrowdStrike host record)
- RemoteAddressIP4 → destination asset
- `CAN_REACH` edges created for `NetworkConnectIP4` (outbound) and `NetworkReceiveAcceptIP4` (accepted inbound)
- `DnsRequest` events noted but don't generate edges

---

### 6.11 SentinelOne Network Activity

**Slug:** `sentinelone_network` | **Format:** CSV

**What it is:** SentinelOne's Deep Visibility module records detailed network activity from endpoints — every TCP/UDP connection including the initiating process. Used for threat hunting and understanding lateral movement paths.

**How to export:**
1. Sign in to your **SentinelOne management console**
2. Navigate to **Visibility → Deep Visibility** or **Threats → Network Activity**
3. Filter by time range and event type (Network connections)
4. Export as CSV

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| Endpoint Name | string | Hostname | `S1-HOST-01` |
| Endpoint ID | string | SentinelOne agent ID | `s1-eid-001` |
| Source IP | string | Local device IP | `10.0.1.5` |
| Source Port | integer | Local port | `54321` |
| Destination IP | string | Remote IP | `10.0.1.20` |
| Destination Port | integer | Remote service port | `22` |
| Protocol | string | Transport protocol | `TCP`, `UDP` |
| Direction | string | Connection direction | `outbound`, `inbound` |
| Process Name | string | Initiating process | `ssh`, `chrome`, `mstsc` |
| Event Time | datetime | Event timestamp | `2024-01-15T08:00:00Z` |

**Example row:**
```
Endpoint Name,Endpoint ID,Source IP,Source Port,Destination IP,Destination Port,Protocol,Direction,Process Name,Event Time
S1-HOST-01,s1-eid-001,10.0.1.5,54321,10.0.1.20,22,TCP,outbound,ssh,2024-01-15T08:00:00Z
```

**What PathDefend extracts:**
- Endpoint ID → source asset (links to SentinelOne endpoint record)
- Destination IP → destination asset
- `CAN_REACH` edges for outbound and inbound connections
- Process Name stored as edge metadata

---

### 6.12 Carbon Black Network Connections

**Slug:** `carbon_black_network` | **Format:** CSV

**What it is:** VMware Carbon Black records all network events from its sensor, including every TCP/UDP connection with full process context. Carbon Black's approach of recording everything (not just alerts) makes it particularly valuable for retrospective attack path reconstruction.

**How to export:**
1. Sign in to your **Carbon Black Cloud console** or on-premise CB Response server
2. Navigate to **Investigate → Processes** or use the Live Query feature
3. Query for network events: filter `process_name:*` with network events
4. Export results as CSV

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| device_id | string | Carbon Black device ID | `cb-dev-001` |
| device_name | string | Hostname | `CB-HOST-01` |
| remote_ip | string | Remote IP address | `10.0.1.20` |
| remote_port | integer | Remote service port | `22` |
| local_ip | string | Local device IP | `10.0.1.5` |
| local_port | integer | Local ephemeral port | `54321` |
| proto | string | Transport protocol | `TCP`, `UDP` |
| direction | string | Connection direction | `outbound`, `inbound` |
| process_name | string | Initiating process | `ssh`, `mstsc`, `lsass` |
| timestamp | datetime | Event time | `2024-01-15T08:00:00Z` |

**Example row:**
```
device_id,device_name,remote_ip,remote_port,local_ip,local_port,proto,direction,process_name,timestamp
cb-dev-001,CB-HOST-01,10.0.1.20,22,10.0.1.5,54321,TCP,outbound,ssh,2024-01-15T08:00:00Z
```

**What PathDefend extracts:**
- device_id → source asset (links to Carbon Black endpoint)
- remote_ip → destination asset
- `CAN_REACH` edges created for both inbound and outbound
- `0.0.0.0` remote IPs filtered out (invalid)

---

### 6.13 Palo Alto Cortex XDR Network Events

**Slug:** `cortex_xdr_network` | **Format:** CSV

**What it is:** Cortex XDR's network events capture endpoint-level network activity from the Cortex agent — the same data used by XDR's behavioral analytics engine for lateral movement and C2 detection. The network events complement the Cortex XDR alerts by providing the raw connection telemetry.

**How to export:**
1. Sign in to **cortex.paloaltonetworks.com**
2. Navigate to **Investigation → Query Builder** or **XQL Query Center**
3. Run: `dataset = xdr_data | filter event_type = ENUM.NETWORK | fields agent_id, endpoint_name, local_ip, local_port, remote_ip, remote_port, protocol, action, process_name, event_timestamp`
4. Export as CSV

**Schema:**

| Column | Type | Meaning | Example |
|--------|------|---------|---------|
| agent_id | string | Cortex agent ID | `xdr-agt-001` |
| endpoint_name | string | Hostname | `XDR-HOST-01` |
| local_ip | string | Local device IP | `10.0.1.5` |
| local_port | integer | Local ephemeral port | `54321` |
| remote_ip | string | Remote IP address | `10.0.1.20` |
| remote_port | integer | Remote service port | `22` |
| protocol | string | Transport protocol | `TCP`, `UDP` |
| action | string | Connection outcome | `NETWORK_CONNECTION_ESTABLISHED`, `NETWORK_ACCEPT` |
| process_name | string | Process making connection | `ssh`, `mstsc`, `lsass` |
| event_timestamp | datetime | Event time | `2024-01-15T08:00:00Z` |

**Example row:**
```
agent_id,endpoint_name,local_ip,local_port,remote_ip,remote_port,protocol,action,process_name,event_timestamp
xdr-agt-001,XDR-HOST-01,10.0.1.5,54321,10.0.1.20,22,TCP,NETWORK_CONNECTION_ESTABLISHED,ssh,2024-01-15T08:00:00Z
```

**What PathDefend extracts:**
- agent_id → source asset (links to Cortex endpoint)
- remote_ip → destination asset
- `CAN_REACH` edges for `NETWORK_CONNECTION_ESTABLISHED` and `NETWORK_ACCEPT`
- `loopback (127.0.0.1)` destinations filtered out

---

## Appendix A: K-12 Attack Path Reference

The 4 attack paths PathDefend detects from uploaded data:

| ID | Name | Severity | Triggered By |
|----|------|----------|--------------|
| AP-K12-001 | Staff Phishing → AD → FERPA Data Breach | Critical | Any endpoint + any server in inventory |
| AP-K12-002 | Vendor VPN → Ransomware (PowerSchool-style) | Critical | Internet-facing asset + server or database |
| AP-K12-003 | Unpatched SIS → Direct Database Dump | Critical | Any CVE with CVSS ≥ 7.0 |
| AP-K12-004 | Student Device → Administrative Network Pivot | High | Any endpoint + any server in inventory |

**MITRE ATT&CK techniques per path:**

| ID | Techniques |
|----|-----------|
| AP-K12-001 | T1566.001 (Spearphishing), T1204.002 (Malicious File), T1003.001 (LSASS Memory), T1021.001 (RDP), T1005 (Local Data) |
| AP-K12-002 | T1133 (External Remote Services), T1078 (Valid Accounts), T1190 (Exploit Public-Facing App), T1486 (Ransomware) |
| AP-K12-003 | T1190 (Exploit Public-Facing App), T1059.004 (Unix Shell), T1005 (Local Data) |
| AP-K12-004 | T1566 (Phishing), T1078 (Valid Accounts), T1021 (Remote Services), T1083 (File Discovery) |

---

## Appendix B: Supported Formats by Category

| Category | CSV | JSON |
|----------|-----|------|
| Endpoint/MDM | defender_endpoint, crowdstrike, sentinelone, carbon_black, sophos, jamf, intune, chrome_management, cortex_xdr, panw_iot | — |
| Cloud | — | aws_security_hub, prisma_cloud (also CSV) |
| Vulnerability | qualys, tenable, rapid7, defender_vuln | — |
| Alerts | crowdstrike_detections, splunk, cortex_xdr alerts | defender_alerts, sentinel |
| Identity | active_directory (×2), azure_ad, okta, cisco_ise, google_workspace, windows_event_logon | okta_syslog |
| Network | panorama, fortigate, cisco_meraki, sonicwall, ubiquiti_unifi, vpc_flow, defender_network, crowdstrike_network, sentinelone_network, carbon_black_network, cortex_xdr_network | azure_nsg_flow, gcp_vpc_flow |

---

## Appendix C: Auto-Detection

When you upload a file without specifying a parser, PathDefend scores all 41 parsers against your file and selects the best match (minimum 0.5 confidence required). Detection works by checking for a subset of known column headers or JSON keys.

If auto-detection fails, select the parser manually from the product list in the upload dialog.

**Tips for reliable auto-detection:**
- Keep the original column headers — don't rename them before uploading
- Export directly from the product's built-in export feature
- If exporting via API or custom query, include all the standard columns listed in this guide

---

*This guide covers PathDefend parser version as of June 2026. For integration questions or to request a new parser, contact support@pathdefend.com.*
