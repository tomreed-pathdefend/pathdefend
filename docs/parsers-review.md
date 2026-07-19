# PathDefend — Parser Review
> All 41 parsers: what they do, how data is sourced, and what insight they provide.

---

## How Parsers Work

Every parser inherits from `BaseParser` and returns a `ParseResult` containing four lists:

| Output type | What it is |
|-------------|------------|
| `assets` | Discovered devices, identities, cloud resources |
| `vulns` | CVEs tied to specific assets |
| `alerts` | Threat detections tied to specific assets |
| `connections` | Observed lateral movement between assets (edges in the graph) |

Auto-detection (`detect()`) fingerprints the file's column headers and returns a 0–1 confidence score — PathDefend picks the highest match above 0.5, so customers don't need to label their uploads.

---

## Category 1 — Asset Parsers (12 parsers)

These parsers build the node layer of the attack graph. Each discovered device becomes a node with type, platform, severity, and technology-stack tags.

---

### 1. `defender_endpoint` — Microsoft Defender for Endpoint

**How data is sourced:** Exported from the Microsoft 365 Defender portal under Devices, or via an Advanced Hunting query (`DeviceInfo` table). Output is a CSV with one row per enrolled device.

**What the parser does:** Reads `DeviceId`, `DeviceName`, `OSPlatform`, `RiskScore`, `ExposureLevel`, `InternalIP`, `MachineGroup`, and `Tags`. Devices whose OS contains "server" are typed as Server; all others become Endpoint. Criticality maps from `RiskScore` or `ExposureLevel`. Technology-stack tags are built from `MachineGroup` and pipe-separated `Tags`.

**Insight provided:** Every Windows/macOS/Linux device enrolled in MDE appears in the attack graph with its current exposure level. High-risk or high-exposure nodes are immediately visible as high-severity attack graph nodes — showing the starting points an attacker could exploit.

---

### 2. `crowdstrike` — CrowdStrike Falcon

**How data is sourced:** Host management CSV export from the Falcon console (Hosts → Export).

**What the parser does:** Reads `device_id`, `hostname`, `platform_name`, `os_version`, `external_ip`, `status`, `tags`, `groups`. Contained devices are flagged Critical. Technology-stack tags come from pipe-separated `tags` and comma-separated `groups`.

**Insight provided:** Shows every Falcon-enrolled endpoint including quarantined (contained) hosts — which appear as Critical nodes, immediately highlighting machines Falcon has already isolated due to active threats.

---

### 3. `sentinelone` — SentinelOne

**How data is sourced:** Endpoints CSV from the SentinelOne console (Endpoints → Export).

**What the parser does:** Reads `ID`, `Computer Name`, `OS Name`, `OS Version`, `External IP`, `Threat Name`, `Site`, `Group`, `Tags`. Any device with an active `Threat Name` is bumped to High criticality. Technology-stack tags built from Site, Group, Tags.

**Insight provided:** Highlights endpoints with active or recent SentinelOne detections as elevated-criticality nodes in the attack graph, showing which machines are already under threat.

---

### 4. `carbon_black` — VMware Carbon Black

**How data is sourced:** Endpoints CSV export from the Carbon Black Cloud or CBC console.

**What the parser does:** Reads `id`, `name`, `os`, `os_version`, `last_external_ip_addresses`, `quarantined`, `groups`, `policy_name`. Quarantined devices become Critical. Technology-stack tags from `groups` and `policy_name`.

**Insight provided:** Surfaces quarantined machines as critical graph nodes, and groups devices by Carbon Black policy (a useful proxy for network segment or security posture zone).

---

### 5. `sophos` — Sophos Central

**How data is sourced:** Devices CSV export from the Sophos Central admin console.

**What the parser does:** Reads `ID`, `Hostname`, `OS`, `OS Version`, `Health`, `Group`. Maps health scores: bad/poor → High, fair → Medium, good → Low. Technology-stack tag from Group.

**Insight provided:** Devices with poor health (outdated signatures, tampered agents, policy violations) appear as High-severity nodes, revealing where Sophos considers protection weakest.

---

### 6. `aws_security_hub` — AWS Security Hub

**How data is sourced:** JSON findings export from Security Hub (or EventBridge → S3). Each finding references an AWS resource.

**What the parser does:** Reads each finding's `Resources[].Id`, `Resources[].Type`, `Severity.Label`, `Compliance.Status`, `ProductName`. Maps AWS resource types to graph node types: EC2 → Server, RDS → Database, S3/Lambda → Application, ECS → Container, EKS → Kubernetes, IAM → Identity. FAILED compliance findings are escalated from Medium to High. Deduplicates by resource ID, always keeping the worst severity.

**Insight provided:** Builds the cloud asset inventory with criticality set by Security Hub's aggregated findings. A FAILED-compliance RDS instance appears as a High-severity Database node — the exact kind of target at the end of a cloud attack path.

---

### 7. `cortex_xdr` — Palo Alto Networks Cortex XDR

**How data is sourced:** Endpoint export CSV from Cortex XDR (Endpoints → Export).

**What the parser does:** Reads `endpoint_id`, `endpoint_type`, `os_type`, `os_sub_type`, `public_ip`, `isolated`, `endpoint_status`, `domain`, `group_name`. Status maps to severity: isolated → Critical, lost → High, disconnected/connected → Medium, uninstalled → Low. Endpoint type drives node subtype (Workstation, Laptop, Desktop, Mobile, Server).

**Insight provided:** Finer device-type granularity than most EDR parsers. Isolated/lost endpoints appear as critical graph nodes; "uninstalled" devices (no longer protected) are visible as low-severity but ungoverned nodes.

---

### 8. `prisma_cloud` — Palo Alto Networks Prisma Cloud

**How data is sourced:** JSON or CSV findings export from Prisma Cloud CSPM (Alerts → Download). Can also come from the Prisma Cloud API.

**What the parser does:** Reads `resource.id`, `resource.resourceType`, `severity`, `policyName`, `cloudType`. Maps cloud resource types (EC2, RDS, EKS/AKS/GKE, Container, IAM, S3/Lambda) to graph node types. Detects internet-facing resources by scanning policy names for "publicly accessible". Merges duplicate resource findings, always keeping worst severity.

**Insight provided:** Multi-cloud CSPM visibility — AWS, Azure, and GCP resources all in one graph. Internet-exposed cloud resources are flagged, directly connecting to PathDefend's ability to show the entry point of a cloud attack path.

---

### 9. `panw_iot` — Palo Alto Networks IoT Security (Zingbox)

**How data is sourced:** Device inventory CSV or JSON from the Palo Alto IoT Security portal.

**What the parser does:** Reads `deviceid`, `mac_address`, `ip_address`, `category`, `os`, `risk_score`, `profile`, `vendor`, `zone`, `site`, `subnet`. Maps device categories: OT/ICS/SCADA/Printer/Camera/Medical → OT node type; Router/Switch/Firewall/AP → Server; others → Endpoint. Risk score 0–100 maps to severity (75+→Critical, 50+→High, 25+→Medium). Internet-facing detection excludes RFC-1918 addresses.

**Insight provided:** The only parser that discovers OT/IoT devices — cameras, printers, medical devices, SCADA controllers. These frequently appear in K-12 environments and are high-value lateral movement targets that traditional EDR tools miss entirely.

---

### 10. `jamf` — Jamf Pro

**How data is sourced:** Computer or mobile device inventory export (CSV or JSON) from Jamf Pro (Computers → Export, or API).

**What the parser does:** Reads `udid`, `serial_number`, `os`, `os_version`, `managed`, `department`, `building`, `site`. Unmanaged devices (outside Jamf MDM control) are escalated to High criticality. Platform detected from OS string: Windows, macOS, iOS/iPadOS. Technology-stack tags from Department, Building, Site.

**Insight provided:** Critical for K-12 environments — shows every district-managed Mac and iPad. Unmanaged devices (personal devices or lapsed MDM enrolments) appear as High-severity nodes, revealing MDM coverage gaps that attackers can exploit.

---

### 11. `intune` — Microsoft Intune

**How data is sourced:** "All Devices" CSV export from the Microsoft Endpoint Manager (Intune) admin centre.

**What the parser does:** Reads `device_id`, `device_name`, `os`, `os_version`, `compliance`, `ownership`, `managed_by`. Compliance maps to severity: Not Compliant → High, In Grace Period → Medium, Compliant → Low. Technology-stack tags from Ownership and Managed By.

**Insight provided:** Compliance posture drives node severity — non-compliant Windows endpoints appear as High-severity nodes in the attack graph, directly linking MDM compliance failures to attack path risk.

---

### 12. `chrome_management` — Google Chrome Management

**How data is sourced:** Chromebook device export (CSV or JSON) from the Google Admin Console (Devices → Chrome → Managed Browsers).

**What the parser does:** Reads `device_id`, `serial_number`, `status`, `chrome_os_version`, `org_unit_path`, `annotated_location`. Status maps to severity: active → Low, deprovisioned/disabled → High, pre_provisioned → Medium. Technology-stack tag from org unit path.

**Insight provided:** Puts every district Chromebook on the attack graph. K-12 districts often have 1,000+ Chromebooks — this parser is what populates the student-device layer. Deprovisioned/disabled devices appearing in the graph reveal stale MDM records that could mask rogue devices.

---

## Category 2 — Network / Firewall Parsers (15 parsers)

These parsers build the **edge layer** of the attack graph — the lateral movement paths between nodes. They also produce alerts where the tool detected threats in traffic.

---

### 13. `panorama` — Palo Alto Networks Panorama / NGFW

**How data is sourced:** Traffic or threat logs exported from Panorama or a standalone PA-Series firewall. Usually pulled via CSV from the log viewer or syslog to a SIEM then re-exported.

**What the parser does:** Auto-detects log type from headers. **Traffic logs** (has Session ID, Bytes) → `CanonicalConnection`: allowed flows only, deduplicated by src+dst+edge type. **Threat logs** (has Threat/Content Name) → `CanonicalAlert`: victim is the destination, MITRE technique extracted from threat name or mapped from category.

**Insight provided:** The gold standard for perimeter visibility. Shows exactly which network paths are open between assets (SMB, RDP, Kerberos, SQL, etc.) and surfaces NGFW-detected threats tied to specific destination assets.

---

### 14. `fortigate` — Fortinet FortiGate

**How data is sourced:** Traffic or UTM/IPS logs exported from FortiGate via FortiAnalyzer or syslog. Delivered as CSV.

**What the parser does:** Auto-detects log type. **Traffic logs** (has sentbyte, rcvdbyte, duration) → connections (accept only). **UTM logs** (has attack field) → alerts (victim = dstip, MITRE from attack field). Case-insensitive field lookup tolerates FortiOS header variations.

**Insight provided:** Identical insight to Panorama but for Fortinet-gated environments. FortiGate is extremely common in K-12 districts. The UTM alert path surfaces IPS detections as alert nodes attached to specific destination assets.

---

### 15. `cisco_meraki` — Cisco Meraki

**How data is sourced:** Syslog or event log CSV export from the Meraki dashboard. Meraki is a very common K-12 network device.

**What the parser does:** Reads `src_ip`, `dst_ip`, `dst_port`, `protocol`, `disposition`, `ssid`. Filters block/deny dispositions, loopback destinations, empty fields. Falls back to `src_mac` when `src_ip` is absent. Port-to-EdgeType mapping creates connections.

**Insight provided:** Maps which endpoints can reach which servers across the Meraki-managed network. Critical for K-12 environments where Meraki is dominant — shows student VLAN to server VLAN connectivity, which is the key misconfiguration in most K-12 attack paths.

---

### 16. `sonicwall` — SonicWall

**How data is sourced:** SonicOS 7.x or 6.5.x firewall log CSV (exported from the SonicWall management UI or GMS).

**What the parser does:** Reads `fw_action`, `src_ip`, `dst_ip`, `src_zone`, `dst_zone`, `ip_protocol`. Filters deny actions. Normalizes headers to lowercase. Port-to-EdgeType mapping creates connections.

**Insight provided:** Perimeter visibility for SonicWall-gated networks. Shows open lateral paths between zones, useful for detecting flat networks (all zones can reach each other).

---

### 17. `ubiquiti_unifi` — Ubiquiti UniFi

**How data is sourced:** Firewall or IDS/IPS log CSV export from the UniFi Network application or UniFi Dream Machine.

**What the parser does:** Auto-detects log type. **Firewall logs** → connections (allow only, filters link-local 169.254.\* addresses). **IDS logs** → alerts (MITRE technique T0000 for UniFi, severity from signature level).

**Insight provided:** Ubiquiti UniFi is extremely widespread in small-to-mid K-12 districts. Surfaces open network paths and IDS-detected threats in environments that rarely have dedicated SIEM coverage.

---

### 18. `vpc_flow` — AWS VPC Flow Logs

**How data is sourced:** Space-delimited VPC Flow Log v2 CSV from CloudWatch Logs or S3. Standard AWS telemetry enabled at the VPC or subnet level.

**What the parser does:** Reads `srcaddr`, `dstaddr`, `dstport`, `action`, `log-status`. Filters non-ACCEPT flows, bad log status, and link-local addresses. Port-to-EdgeType mapping creates connections.

**Insight provided:** Shows actual accepted traffic between AWS resources — which EC2 instances are talking to which RDS databases on which ports. Reveals unintended open paths between VPCs or subnets.

---

### 19. `azure_nsg_flow` — Azure NSG Flow Logs

**How data is sourced:** JSON from Azure Network Watcher (Network Security Group → Flow Logs), stored in a Storage Account blob.

**What the parser does:** Parses the deeply nested NSG flow log structure: records → properties.flows → flows[].flowTuples[]. Each FlowTuple is a comma-delimited string: `timestamp,srcIP,dstIP,srcPort,dstPort,protocol,direction,decision`. Filters denied flows. Port-to-EdgeType creates connections.

**Insight provided:** Azure equivalent of VPC Flow Logs. Shows open traffic paths between Azure VMs, subnets, and services. Surfaces where NSG rules are overly permissive.

---

### 20. `gcp_vpc_flow` — GCP VPC Flow Logs

**How data is sourced:** JSON entries from Cloud Logging (Stackdriver), exported to Cloud Storage or BigQuery. Each entry contains a `jsonPayload.connection` object.

**What the parser does:** Reads `jsonPayload.connection`: `src_ip`, `dest_ip`, `dest_port`. Filters `disposition != ALLOWED`. Port-to-EdgeType creates connections.

**Insight provided:** GCP network visibility equivalent. Reveals open data flows between GCP Compute instances, Cloud SQL, and other resources.

---

### 21. `defender_network` — Microsoft Defender — Network Events

**How data is sourced:** `DeviceNetworkEvents` table from MDE Advanced Hunting, exported as CSV. Each row is a network connection observed on an enrolled endpoint.

**What the parser does:** Reads `DeviceId`, `DeviceName`, `RemoteIP`, `RemotePort`, `ActionType`, `InitiatingProcessFileName`. Filters `ActionType` to `ConnectionSuccess` and `InboundConnectionAccepted` only. Skips loopback. Source is `DeviceId`; target is `RemoteIP`. Port-to-EdgeType creates connections.

**Insight provided:** Endpoint-level lateral movement visibility — not just what the firewall allows, but what endpoints actually did. Reveals process-level network activity (e.g., `cmd.exe` making an SMB connection) that firewalls wouldn't log.

---

### 22. `crowdstrike_network` — CrowdStrike — Network Events

**How data is sourced:** Event Search or Data Replicator CSV export from Falcon. Events filtered to `NetworkConnectIP4` and `NetworkReceiveAcceptIP4`.

**What the parser does:** Reads `aid`, `event_simpleName`, `LocalAddressIP4`, `RemoteAddressIP4`, `RemotePort`, `ConnectionDirection`. Inbound connections reverse the edge direction (remote → device). Port-to-EdgeType creates connections.

**Insight provided:** Same as Defender Network but from Falcon telemetry. Cross-validates network paths seen in firewall logs against what endpoints actually observed. Useful for detecting lateral movement that bypasses perimeter controls.

---

### 23. `sentinelone_network` — SentinelOne — Network Activity

**How data is sourced:** Deep Visibility or Network Activity CSV export from the SentinelOne console.

**What the parser does:** Reads `Endpoint Name`, `Endpoint ID`, `Source IP`, `Destination IP`, `Destination Port`, `Direction`, `Process Name`. Skips loopback and empty destinations. Port-to-EdgeType creates connections.

**Insight provided:** Endpoint-sourced network telemetry from SentinelOne. Surfaces process-level outbound connections — useful for spotting C2 traffic or lateral movement initiated by suspicious processes.

---

### 24. `carbon_black_network` — VMware Carbon Black — Network Connections

**How data is sourced:** Network events CSV export from Carbon Black Cloud.

**What the parser does:** Reads `device_id`, `remote_ip`, `remote_port`, `local_ip`, `direction`, `process_name`. Inbound connections reverse edge direction. Port-to-EdgeType creates connections. Always anchors source to `device_id`.

**Insight provided:** Process-attributed network connections from Carbon Black. Reveals which processes on which endpoints are making outbound connections — critical for identifying credential-stealing or lateral-movement malware.

---

### 25. `cortex_xdr_network` — Palo Alto Cortex XDR — Network Events

**How data is sourced:** Network Events CSV from Cortex XDR (Investigation → Network Events export).

**What the parser does:** Reads `agent_id`, `endpoint_name`, `local_ip`, `remote_ip`, `remote_port`, `action`. Filters `action` to established/accepted connections. Skips loopback and empty remote IPs. Port-to-EdgeType creates connections.

**Insight provided:** Cortex XDR's endpoint-sourced network telemetry, combining Palo Alto's NGFW and EDR data. Provides the most complete picture of lateral movement for PA-centric environments.

---

### 26. `windows_event_logon` — Windows Security Event Log — Logon Events

**How data is sourced:** Security Event Log rows (Event IDs 4624 and 4648) exported from a SIEM or Windows Event Forwarding collector as CSV.

**What the parser does:** Reads `TimeCreated`, `EventId`, `IpAddress`, `WorkstationName`, `ComputerName`, `LogonType`, `AuthenticationPackage`. Filters to IDs 4624 and 4648 only. `LogonType 3` → Kerberos edge (network logon); `LogonType 10` → RDP edge (remote interactive). Skips self-logons. Source is `IpAddress` or `WorkstationName`; target is `ComputerName`.

**Insight provided:** Authenticated lateral movement — shows exactly which accounts logged into which machines from where. Kerberos and RDP edges in the attack graph directly reflect real authentication events, making it the clearest signal of pass-the-hash or pass-the-ticket attacks.

---

### 27. `okta_syslog` — Okta System Log — Authentication Events

**How data is sourced:** Okta System Log JSON export (from the Okta admin console or System Log API). Contains authentication, SSO, and MFA events.

**What the parser does:** Reads `eventType`, `actor`, `target`, `client`, `outcome`. Filters `outcome.result == SUCCESS` only. Maps event types to EdgeType: `user.session.start` and SSO → HTTPS, `auth_via_ad` → LDAP, `auth_via_radius` → API. Source is `client.ipAddress` or `actor.id`; target is `target[0].id`.

**Insight provided:** Cloud SSO authentication paths. Shows which source IPs authenticated to which applications via Okta. Reveals compromised Okta accounts by showing unusual source IPs or authentication targets in the graph.

---

## Category 3 — Vulnerability Parsers (4 parsers)

These parsers attach CVEs to asset nodes, driving CVSS-based severity and enabling attack path inference.

---

### 28. `qualys` — Qualys VM

**How data is sourced:** Vulnerability scan CSV export from the Qualys VM portal (Reports → Vulnerability → Export).

**What the parser does:** Reads `IP`, `DNS`, `QID`, `Title`, `Severity`, `CVE ID`, `CVSS`, `Category`. Skips rows without a CVE ID. Prefers DNS hostname over IP as asset identifier. Maps Qualys severity (1–5) to exploitability score. Scans all text fields for KEV indicators ("actively exploited", "ransomware", "in the wild", "kev"). Handles comma-separated CVE IDs in a single cell.

**Insight provided:** Attaches CVEs with CVSS scores to discovered assets. KEV-flagged vulnerabilities drive Critical path inference. Qualys severity + CVE together let PathDefend rank which vulnerabilities represent real exploitability risk (not just theoretical).

---

### 29. `tenable` — Tenable / Nessus

**How data is sourced:** Vulnerability export CSV from Tenable.io, Tenable.sc, or a Nessus scan. Includes plugin output for each finding.

**What the parser does:** Reads `Plugin ID`, `CVE`, `CVSS v3.0 Base Score`, `CVSS v2.0 Base Score`, `Risk`, `Host`, `Port`, `Name`, `IPAddress`, `Plugin Output`. Prefers CVSSv3 over v2. Maps Risk to exploitability: Critical → 1.0, High → 0.8, Medium → 0.5, Low → 0.2. Scans `Plugin Output` for KEV language. Handles comma-separated CVEs.

**Insight provided:** The most detail-rich vulnerability parser — plugin output contains proof-of-concept details, patch status, and active exploitation context. Port number lets PathDefend know which service is vulnerable, enriching edge labels.

---

### 30. `rapid7` — Rapid7 InsightVM

**How data is sourced:** Asset vulnerability export CSV from InsightVM (Reports → Export Asset/Vulnerability data).

**What the parser does:** Reads `Asset IP Address`, `Asset Hostname`, `Vulnerability Title`, `CVE IDs`, `CVSS Score`, `Severity`, `Exploit Count`. Prefers hostname over IP. Exploitability: 0.8 if any `Exploit Count > 0` (Rapid7's Metasploit module count), else 0.25. Comma-separated CVEs handled.

**Insight provided:** Exploit availability is the key unique signal — if Rapid7 knows a Metasploit module exists for a CVE, PathDefend marks it as high exploitability. This is a direct proxy for attacker capability.

---

### 31. `defender_vuln` — Microsoft Defender Vulnerability Management

**How data is sourced:** Vulnerability export CSV from Microsoft 365 Defender (Vulnerability Management → Weaknesses → Export).

**What the parser does:** Reads `DeviceId`, `DeviceName`, `CveId`, `CvssScore`, `VulnerabilitySeverityLevel`. Validates that CVE IDs start with "CVE-". Uses `DeviceId` as asset identifier (matches Defender endpoint parser). Maps severity to exploitability.

**Insight provided:** Tightly integrated with Defender endpoint data — CVEs are attached to the exact device IDs already in the graph from the `defender_endpoint` parser. No cross-referencing by IP/hostname needed; the graph link is direct.

---

## Category 4 — Alert Parsers (5 parsers)

These parsers attach threat detection events to asset nodes. Alerts drive attack path severity and MITRE ATT&CK technique attribution.

---

### 32. `defender_alerts` — Microsoft Defender Alerts

**How data is sourced:** Alerts JSON or CSV export from Microsoft 365 Defender (Incidents & Alerts → Export). Includes the detection, the affected machine, and MITRE technique attribution.

**What the parser does:** Reads `alertId`, `title`, `severity`, `machineId`, `mitreTechniques`, `category`. Takes the first MITRE technique from the array (defaults to T0000). Maps severity via the shared `_severity()` helper. Asset IP optional.

**Insight provided:** Attaches real Microsoft Defender detections to specific device nodes. If a node has an active alert, its severity is immediately elevated. MITRE technique labels appear on nodes, surfacing the attack stage (e.g., T1059 Command Execution, T1003 Credential Dumping).

---

### 33. `crowdstrike_detections` — CrowdStrike Falcon Detections

**How data is sourced:** Detections CSV export from the Falcon console (Detections → Export).

**What the parser does:** Reads `detection_id`, `device_id`, `hostname`, `tactic`, `technique`, `technique_id`, `severity`. MITRE technique from `technique_id` (first T#### pattern). Category from tactic.

**Insight provided:** Falcon detections are some of the highest-confidence threat signals available. A node with a CrowdStrike detection becomes a high-severity graph node with specific MITRE tactic attribution, clearly indicating the attack stage Falcon stopped (or detected).

---

### 34. `sentinel` — Microsoft Sentinel

**How data is sourced:** Incident or alert JSON export from Microsoft Sentinel (`{"value": [...]}`), typically from the Sentinel incidents API or a Logic App export.

**What the parser does:** Reads `displayName`, `severity`, `status`, `tactics`, `techniques`, `entities`. Extracts asset ID from entities: prefers Host (`hostName`), then IP (`address`). Falls back to incident ID if no entity found. MITRE from `techniques` array, or regex-scanned from `displayName`. Category from `tactics[0]` or incident name. Handles deeply nested entities.

**Insight provided:** Sentinel aggregates alerts from dozens of data sources (Defender, Azure, Syslog, CEF). A single Sentinel incident can represent a multi-stage attack. Attaching these incidents to graph nodes shows which assets are at the centre of SIEM-confirmed attack chains.

---

### 35. `splunk` — Splunk

**How data is sourced:** Splunk search result CSV export. Headers vary by search query and data source — this is the most flexible parser.

**What the parser does:** Uses heuristic column matching (`_find_col` helper) that tries multiple candidate column names for each concept: destination asset (`dest`, `src`, `dvc`, `host`), alert name (`signature`, `rule`, `alert_name`, `name`), MITRE technique (dedicated columns or regex scan of the entire row for `T####`). Asset IP optional (`dest_ip`, `src_ip`, `dvc_ip`). Case-insensitive, handles any Splunk schema.

**Insight provided:** Splunk is the dominant SIEM in larger districts. This parser means any Splunk alert query result — ES notable events, correlation search exports, or raw log searches — can be imported without reformatting. Surfaces Splunk-correlated threats as alerts on specific asset nodes.

---

### 36. `cortex_xdr_alerts` — Palo Alto Networks Cortex XDR Alerts

**How data is sourced:** Alerts or Incidents CSV export from Cortex XDR (Alerts tab → Export, or Incidents → Export).

**What the parser does:** Auto-detects format: Alerts (has `alert_id`, `mitre_technique_id`) vs Incidents. **Alerts path**: reads `endpoint_id` or `endpoint_name`, extracts MITRE from `mitre_technique_id` (first T#### pattern). **Incidents path**: reads comma-separated `hosts`, creates one alert per host; falls back to `incident_id` if no hosts listed. Severity from `_SEVERITY_MAP`.

**Insight provided:** Cortex XDR correlates Palo Alto endpoint, network, and cloud signals. Alerts here reflect multi-source XDR detections, providing the highest-fidelity threat attribution in PA-centric environments.

---

## Category 5 — Identity Parsers (5 parsers)

These parsers add identity and authentication infrastructure to the graph — the credential layer that underpins almost every lateral movement technique.

---

### 37. `active_directory` — Active Directory

**How data is sourced:** PowerShell `Get-ADComputer` or `Get-ADUser` export (CSV). Standard domain admin output, no special tooling required.

**What the parser does:** Auto-detects: Computer export (has `DNSHostName`, `OperatingSystem`, `LastLogonDate`) vs User export. **Computers**: types as Server or Endpoint based on OS, sets Criticality Info if disabled, Low if stale (no logon in >90 days), Medium otherwise. **Users**: all become Identity nodes; `MemberOf` group list becomes technology-stack tags.

**Insight provided:** The foundation of lateral movement in Windows environments. Computer objects reveal stale AD records (disabled or dormant machines that still have valid computer accounts — prime targets for Kerberoasting). User group memberships (Domain Admins, Schema Admins, etc.) appear as technology-stack tags and drive attack path criticality. This is the dataset that makes the PowerSchool-style breach path possible to detect.

---

### 38. `azure_ad` — Azure AD / Entra ID

**How data is sourced:** Azure AD user export CSV from the Azure portal (Users → Download users) or Microsoft Graph API.

**What the parser does:** Reads `User principal name`, `Display name`, `User type`, `Account enabled`, `Last sign-in`. Disabled accounts → Info. Active accounts → Medium. Technology-stack tag from User type (Member, Guest).

**Insight provided:** Shows cloud identity surface. Guest accounts appear as separate nodes — a common vector in compromised B2B federation. Disabled accounts still present in Azure AD (orphaned identities) are low-severity but visible overhang.

---

### 39. `okta` — Okta

**How data is sourced:** User export CSV from the Okta admin console (Directory → People → Export).

**What the parser does:** Reads `Login`, `Status`, `User type`, `MFA enrolled`. Status maps to severity: active → Medium, locked_out/suspended → High, deprovisioned → Info, staged/provisioned → Low. Technology-stack tag: MFA enrolled (Yes/No) + User type.

**Insight provided:** Surfaces Okta account health. Locked or suspended accounts appear as High-severity Identity nodes — signals of active compromise or policy violations. MFA enrollment status is directly visible on each identity node, showing which users are protected vs exposed.

---

### 40. `cisco_ise` — Cisco Identity Services Engine

**How data is sourced:** RADIUS authentication log CSV export from Cisco ISE (Live Logs → Export, or SIEM forwarding).

**What the parser does:** Reads `username`, `nas_ip_address`, `framed_ip_address`, `calling_station_id`, `authentication_status`, `authentication_policy`. Filters to `AuthenticationPassed` only. Source: `framed_ip_address` (prefer) or `calling_station_id` (MAC address fallback). Target: `nas_ip_address` (the network device). EdgeType: Kerberos (RADIUS in AD environments is Kerberos-backed).

**Insight provided:** Network Access Control (NAC) authentication paths. Shows which devices authenticated to which network devices via Cisco ISE. Reveals which endpoints gained network access through 802.1X NAC — and, by extension, which bypassed it.

---

### 41. `google_workspace` — Google Workspace

**How data is sourced:** Login audit report CSV or Admin SDK Reports API JSON from Google Admin Console (Reports → Audit → Login). Standard Google Workspace admin export.

**What the parser does:** Reads `Actor Email`, `Event Name`, `IP Address`, `Login Type`. Filters to `login_success` events only. Source: `actor_email`; Target: `ip_address`. EdgeType: always HTTPS. Handles both CSV and JSON formats. Deduplicates by (actor_email, ip_address).

**Insight provided:** The Google-side authentication layer. Shows which user accounts logged in from which source IPs. In K-12 environments where students and staff use Google Workspace for everything, this reveals unusual login origins (foreign IPs, unexpected devices) as anomalous HTTPS edges in the graph — a key early indicator of account compromise preceding a PowerSchool-style breach.

---

## Coverage Summary

| Category | Count | Vendors covered |
|----------|-------|-----------------|
| Asset / EDR | 12 | Microsoft, CrowdStrike, SentinelOne, Carbon Black, Sophos, AWS, Palo Alto (XDR + Prisma + IoT), Jamf, Microsoft Intune, Google |
| Network / Firewall | 15 | Palo Alto Panorama, Fortinet, Cisco Meraki, SonicWall, Ubiquiti, AWS VPC, Azure NSG, GCP VPC, Microsoft MDE, CrowdStrike, SentinelOne, Carbon Black, Cortex XDR, Windows Event Log, Okta |
| Vulnerability | 4 | Qualys, Tenable/Nessus, Rapid7 InsightVM, Microsoft Defender VM |
| Alerts / Detections | 5 | Microsoft Defender, CrowdStrike Falcon, Microsoft Sentinel, Splunk, Cortex XDR |
| Identity / IAM | 5 | Active Directory, Azure AD / Entra ID, Okta, Cisco ISE, Google Workspace |
| **Total** | **41** | **18 vendors** |

---

## What Makes the Parser Set Defensible

1. **Cross-vendor stitching.** A real K-12 attack path crosses Google MDM → Cisco Meraki → Active Directory → Microsoft Defender → Tenable → PowerSchool. No single vendor sees the whole chain. PathDefend sees it because parsers from all five vendors feed the same graph engine.

2. **No agents, no API keys required.** Every parser accepts a file export — the format each tool already produces for its own reports. This means a district IT admin can upload without granting PathDefend API access to anything.

3. **Auto-detection.** The `detect()` fingerprinting means customers don't need to label their files. Drop a Tenable CSV and PathDefend identifies it automatically.

4. **KEV awareness in vuln parsers.** Qualys and Tenable parsers scan free-text fields for CISA KEV language. A KEV vulnerability on an internet-facing asset is the single most reliable predictor of active exploitation — and PathDefend surfaces it immediately.

---

## Top Tool Per Category in K-12 School Districts

The table below identifies the single most widely deployed tool in each parser category across K-12 school districts, based on E-Rate funding patterns, academic licensing bundles, and state-consortium procurement.

| Category | Top Tool | Why |
|----------|----------|-----|
| **Asset / EDR** | **Microsoft Defender for Endpoint** | Bundled into M365 A3/A5 (the standard K-12 Microsoft academic license). Districts already pay for it — adoption is effectively automatic for any district on M365. |
| **Network / Firewall** | **Cisco Meraki** | E-Rate Category 2 funding heavily subsidizes Meraki switches, APs, and MX firewalls. It is the dominant K-12 network stack by a wide margin. |
| **Vulnerability** | **Microsoft Defender Vulnerability Management** | Included in M365 A5 — no additional spend required. Tenable is more capable and is the top choice when a dedicated vuln scanner exists, but **most K-12 districts run no dedicated scanner at all**. Defender VM has higher practical adoption simply because it comes bundled. Tenable adoption skews toward larger, security-mature districts and state-consortium purchases; mid-size and small districts rarely have it. |
| **Alerts / Detections** | **Microsoft Defender Alerts** | Same M365 licensing story as MDE. Sentinel is too expensive for most K-12 budgets; Splunk is enterprise-only. Defender alerts are the default SIEM-lite for most districts. |
| **Identity / IAM** | **Active Directory** | Every district running Windows infrastructure (which is nearly all of them) runs on-prem AD. Google Workspace is ubiquitous for student accounts, but AD remains the backbone for staff, servers, and GPOs. |

> **The K-12 default stack is:** Meraki → Defender → Active Directory — the three parsers that matter most for a first-time district upload. A district providing only these three exports already has enough data for PathDefend to generate meaningful attack paths.
