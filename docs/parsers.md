# PathDefend — Security Tool Parsers

All parsers live in `backend/app/parsers/` and implement the `BaseParser` ABC defined in `base.py`.
Parsers are registered by slug in `registry.py` and are available via the `/scans/upload` endpoint
and the New Scan modal in the frontend.

**44 parsers total** across 5 categories.

---

## How Parsers Work

```
UploadedFile → BaseParser.parse(content, fmt) → ParseResult
                                                  ├── assets:      list[CanonicalAsset]
                                                  ├── vulns:       list[CanonicalVuln]
                                                  ├── alerts:      list[CanonicalAlert]
                                                  ├── connections: list[CanonicalConnection]
                                                  └── errors:      list[str]  (non-fatal)
```

- **Auto-detection:** `auto_detect(content, fmt)` scores all parsers against the file and returns
  the best match above 0.5 confidence. Falls back to requiring explicit `parser_slug` from the user.
- **Formats:** `csv` or `json` — determined from file extension at upload time.
- **Schema:** Output types are defined in `local_stack/shared/schema.py`.

---

## Directory Structure

```
backend/app/parsers/
├── __init__.py
├── base.py                   BaseParser ABC + ParseResult
├── registry.py               PARSER_REGISTRY, get_parser(), auto_detect()
├── assets/                   Device & endpoint inventory (12 parsers)
│   ├── defender_endpoint.py
│   ├── crowdstrike.py
│   ├── sentinelone.py
│   ├── carbon_black.py
│   ├── sophos.py
│   ├── aws_security_hub.py
│   ├── cortex_xdr.py
│   ├── prisma_cloud.py
│   ├── panw_iot.py
│   ├── jamf.py
│   ├── intune.py
│   └── chrome_management.py
├── vulns/                    Vulnerability findings (4 parsers)
│   ├── qualys.py
│   ├── tenable.py
│   ├── rapid7.py
│   └── defender_vuln.py
├── alerts/                   Detections & incidents (5 parsers)
│   ├── defender_alerts.py
│   ├── crowdstrike_detections.py
│   ├── sentinel.py
│   ├── splunk.py
│   └── cortex_xdr_alerts.py
├── identity/                 Users, accounts & auth sessions (5 parsers)
│   ├── active_directory.py
│   ├── azure_ad.py
│   ├── okta.py
│   ├── cisco_ise.py
│   └── google_workspace.py
└── network/                  Traffic logs, sessions & policy configs (18 parsers)
    ├── panorama.py
    ├── fortigate.py
    ├── fortigate_policy.py
    ├── cisco_meraki.py
    ├── cisco_acl.py
    ├── sonicwall.py
    ├── ubiquiti_unifi.py
    ├── palo_alto_policy.py
    ├── vpc_flow.py
    ├── azure_nsg_flow.py
    ├── gcp_vpc_flow.py
    ├── defender_network.py
    ├── crowdstrike_network.py
    ├── sentinelone_network.py
    ├── carbon_black_network.py
    ├── cortex_xdr_network.py
    ├── windows_event_logon.py
    └── okta_syslog.py
```

---

## Assets — `parsers/assets/`

Produce `CanonicalAsset` objects (device inventory).

| Slug | Product | Format | Key Fields |
|------|---------|--------|------------|
| `defender_endpoint` | Microsoft Defender for Endpoint | CSV | `DeviceId`, `OSPlatform`, `RiskScore`, `ExposureLevel` |
| `crowdstrike` | CrowdStrike Falcon | CSV | `device_id`, `platform_name`, `external_ip`, `tags` |
| `sentinelone` | SentinelOne | CSV | `ID`, `OS Name`, `External IP`, `Threat Name` |
| `carbon_black` | Carbon Black | CSV | `id`, `os`, `last_external_ip_addresses`, `quarantined` |
| `sophos` | Sophos Central | CSV | `ID`, `OS`, `Health`, `Group` |
| `aws_security_hub` | AWS Security Hub | JSON | `Resources[].Id`, `Resources[].Type`, `Severity.Label` |
| `cortex_xdr` | Cortex XDR | CSV | `endpoint_id`, `endpoint_type`, `os_type`, `isolated` |
| `prisma_cloud` | Prisma Cloud | JSON | `id`, `resourceType`, `severity`, `complianceMetadata` |
| `panw_iot` | PANW IoT Security | CSV, JSON | `DeviceID`, `Category`, `Risk Score`, `Profile`, `Vendor`, `Zone` |
| `jamf` | Jamf Pro | CSV, JSON | `UDID`, `Serial Number`, `Operating System`, `Managed`, `Department` |
| `intune` | Microsoft Intune | CSV | `Device ID`, `OS`, `Compliance`, `Ownership`, `Managed By` |
| `chrome_management` | Google Chrome Management | CSV, JSON | `Device ID`, `Status`, `Chrome OS Version`, `Org Unit Path` |

### PANW IoT Security notes

- `Category` maps to `NodeType`: PLC/OT/HMI/SCADA/ICS → `OT`; Router/Switch/Firewall → `Server`; all others → `Endpoint`
- `Risk Score` (0–100) maps to criticality: ≥75 Critical, ≥50 High, ≥25 Medium, else Low
- Private (RFC-1918) IPs are never flagged as internet-facing
- JSON format accepts both bare array and `{"devices": [...]}` envelope (IoT Security API)

### Jamf Pro notes

- Source: Computers or Mobile Devices report (Computers → search all → Export)
- `Managed = false/No` → criticality High (unmanaged device = risk); managed → Low
- iOS/iPadOS → `NodeType.endpoint`; macOS → `NodeType.endpoint`; Windows → `NodeType.endpoint`
- JSON format accepts `{"computers": [...]}` or `{"mobile_devices": [...]}` envelope

### Microsoft Intune notes

- Source: Intune portal → Devices → All devices → Export CSV
- `Compliance` maps to criticality: Compliant → Low; Not compliant → High; In grace period → Medium
- `Ownership` (Corporate/Personal) and `Managed By` stored in `technology_stack`

### Google Chrome Management notes

- Source: Admin console → Devices → Chrome → Devices → Download CSV, or Admin SDK API
- `Status` maps to criticality: Active → Low; Disabled/Deprovisioned → High; Pre-provisioned → Medium
- All devices are `NodeType.endpoint` and `Platform.unknown` (ChromeOS not in Platform enum)
- JSON format: Admin SDK `{"chromeosdevices": [...]}` envelope — `chromeosdevices` key triggers unambiguous auto-detection
- `Org Unit Path` stored in `technology_stack` (shows which school/grade the device belongs to)

---

## Vulnerabilities — `parsers/vulns/`

Produce `CanonicalVuln` objects.

| Slug | Product | Format | Key Fields |
|------|---------|--------|------------|
| `qualys` | Qualys VM | CSV | `IP`/`DNS`, `CVE ID`, `CVSS`, `Severity` |
| `tenable` | Tenable / Nessus | CSV | `Host`, `CVE`, `CVSS v3.0 Base Score`, `Risk`, `Plugin Output` |
| `rapid7` | Rapid7 InsightVM | CSV | `Asset IP Address`, `CVE IDs`, `CVSS Score`, `Exploit Count` |
| `defender_vuln` | Defender Vuln. Mgmt | CSV | `DeviceId`, `CveId`, `CvssScore`, `VulnerabilitySeverityLevel` |

### Notes

- Tenable: rows with multiple CVEs are expanded into one `CanonicalVuln` per CVE
- Tenable: KEV keywords in `Plugin Output` bump exploitability score
- Rapid7: `Exploit Count > 0` sets exploitability to 0.8

---

## Alerts — `parsers/alerts/`

Produce `CanonicalAlert` objects.

| Slug | Product | Format | Key Fields |
|------|---------|--------|------------|
| `defender_alerts` | Microsoft Defender Alerts | JSON | `machineId`, `mitreTechniques`, `title`, `severity` |
| `crowdstrike_detections` | CrowdStrike Detections | CSV | `device_id`, `technique_id`, `tactic`, `severity` |
| `sentinel` | Microsoft Sentinel | JSON | `entities[Host/IP]`, `techniques`, `tactics`, `severity` |
| `splunk` | Splunk | CSV | `dest`/`src`, `signature`/`rule`, `mitre_technique`, `severity`/`urgency` |
| `cortex_xdr_alerts` | Cortex XDR Alerts | CSV | `agent_id`, `mitre_technique_id`, `alert_category`, `severity` |

---

## Identity — `parsers/identity/`

Produce `CanonicalAsset` with `asset_type=Identity` (user/account parsers), or `CanonicalConnection`
(auth session parsers).

| Slug | Product | Format | Output | Key Fields |
|------|---------|--------|--------|------------|
| `active_directory` | Active Directory | CSV | Assets | `DNSHostName`/`SamAccountName`, `OperatingSystem`, `Enabled`, `MemberOf` |
| `azure_ad` | Azure AD / Entra ID | CSV | Assets | `User principal name`, `User type`, `Account enabled`, `Last sign-in` |
| `okta` | Okta | CSV | Assets | `Login`, `Status`, `User type`, `MFA enrolled` |
| `cisco_ise` | Cisco ISE | CSV | Connections | `framed_ip_address`, `calling_station_id`, `nas_ip_address`, `authentication_status` |
| `google_workspace` | Google Workspace | CSV, JSON | Connections | `Actor Email`, `IP Address`, `Event Name`, `Login Type` |

### Cisco ISE notes

- Source: ISE Operations Reports → RADIUS Authentications → Export CSV
- Keeps `AuthenticationPassed` rows only; skips `AuthenticationFailed`
- `framed_ip_address` preferred as source; falls back to `calling_station_id` (MAC address)
- `nas_ip_address` = target (the network device/switch the endpoint authenticated to)
- Edge type is always `Kerberos` (RADIUS/802.1x auth)

### Google Workspace notes

- Source: Admin console → Reports → Audit → Login → Export CSV, or Admin SDK Reports API
- Keeps `login_success` events only; skips `login_failure` and `logout`
- `Actor Email` = source (user identity); `IP Address` = target (login origin)
- Edge type is always `HTTPS` (all Workspace auth is HTTPS)
- JSON format: Admin SDK `{"items": [{"actor": {...}, "events": [...]}]}` envelope

---

## Network / Traffic — `parsers/network/`

Produce `CanonicalConnection` objects (who talked to whom). All use port-based `EdgeType` mapping:

| Port(s) | EdgeType |
|---------|----------|
| 22 | SSH |
| 3389 | RDP |
| 445, 139 | SMB |
| 389, 636 | LDAP |
| 88 | Kerberos |
| 443, 8443 | HTTPS |
| 80, 8080 | HTTP |
| 1433, 3306, 5432, 1521 | SQL |
| anything else | API |

| Slug | Product | Format | Source ID | Filters |
|------|---------|--------|-----------|---------|
| `panorama` | Palo Alto Panorama | CSV | `src` | Drops `deny`/`drop` actions |
| `fortigate` | FortiGate | CSV | `srcip` | Drops `deny`/`block` actions |
| `fortigate_policy` | FortiGate Firewall Policy | CSV | `srcaddr` | Policy config (not traffic logs); drops `deny`/disabled rules |
| `cisco_meraki` | Cisco Meraki | CSV | `src_ip` | Drops `block`/`deny` disposition; skips empty/loopback dst_ip |
| `cisco_acl` | Cisco IOS/ASA ACL | CSV, Text | CIDR source | `show access-lists` text or ASDM CSV; wildcard → CIDR conversion; drops deny rules |
| `palo_alto_policy` | Palo Alto NGFW / Panorama Policy | CSV | CIDR source | Rule base export; PERMIT rules only; app-id → EdgeType mapping |
| `sonicwall` | SonicWall | CSV | `src_ip` | Drops `fw_action` in dropped/blocked/deny; skips empty/loopback dst_ip |
| `ubiquiti_unifi` | Ubiquiti UniFi | CSV | `src_ip` | Traffic logs → connections; IDS/IPS logs (has `signature` col) → alerts |
| `vpc_flow` | AWS VPC Flow Logs | CSV | `srcaddr` | Drops REJECT, NODATA, link-local (169.254.x.x) |
| `azure_nsg_flow` | Azure NSG Flow Logs | JSON | tuple field 0 | Drops decision=`D` (Deny) |
| `gcp_vpc_flow` | GCP VPC Flow Logs | JSON | `src_ip` | Drops `disposition != ALLOWED` |
| `defender_network` | Defender Network Events | CSV | `DeviceId` | Keeps `ConnectionSuccess`, `InboundConnectionAccepted` only |
| `crowdstrike_network` | CrowdStrike Network Events | CSV | `aid` | Keeps `NetworkConnectIP4`, `NetworkReceiveAcceptIP4`; direction-aware |
| `sentinelone_network` | SentinelOne Network Activity | CSV | `Endpoint ID` | Skips empty/loopback destination IPs |
| `carbon_black_network` | Carbon Black Network | CSV | `device_id` | Inbound rows swap source/target; skips 0.0.0.0 |
| `cortex_xdr_network` | Cortex XDR Network Events | CSV | `agent_id` | Keeps ESTABLISHED/ACCEPT/CONN_OPEN actions |
| `windows_event_logon` | Windows Event Log (Logon) | CSV | `IpAddress`/`WorkstationName` | EventId 4624/4648 only; LogonType 3→Kerberos, 10→RDP |
| `okta_syslog` | Okta System Log | JSON | `client.ipAddress` | SUCCESS outcomes only; maps eventType to EdgeType |

### Cisco Meraki notes

- Source: Meraki Dashboard → Network-wide → Event log → Export, or syslog CSV
- `src_mac` used as fallback source ID when `src_ip` is empty
- Deduplicates on (src_ip, dst_ip, edge_type)

### SonicWall notes

- Source: SonicOS → Log → Log Monitor → Traffic category → Export to CSV
- Uses `fw_action` field; also falls back to `action` column
- Compatible with SonicOS 6.5.x and 7.x CSV export formats

### Ubiquiti UniFi notes

- Source: UniFi Network Application syslog forwarding or support file export
- Auto-detects log type from headers: presence of `signature` column → IDS/IPS alert mode (produces `CanonicalAlert`); otherwise → traffic mode (produces `CanonicalConnection`)
- IDS/IPS alerts use `signature` as category; MITRE technique set to `T0000` (UniFi IDS doesn't map to MITRE natively)
- **Security note:** The UniFi controller itself (port 8443) should not be internet-facing — commonly misconfigured in K-12 deployments

### Windows Event Log notes

- LogonType 2 (interactive) and 5 (service) are filtered out — no network hop
- Both `IpAddress` and `WorkstationName` empty/`-` → row skipped
- Self-logon guard: source == target rows are dropped

### Okta System Log notes

- `user.session.start` / `user.authentication.sso` → HTTPS
- `user.authentication.auth_via_AD` → LDAP
- `user.authentication.auth_via_radius` → API
- All other `user.authentication.*` → HTTPS

---

## Adding a New Parser

1. Create `backend/app/parsers/<category>/<slug>.py` implementing `BaseParser`
2. Set `PRODUCT_SLUG` to match the registry key exactly
3. Set `DETECT_HEADERS` to a unique subset of expected column/key names
4. Add import + entry to `backend/app/parsers/registry.py`
5. Add fixture file to `backend/tests/parsers/fixtures/<slug>/`
6. Add test file `backend/tests/parsers/test_<slug>.py`
7. Update `ALL_SLUGS`, `SLUG_TO_FIXTURE`, and `test_registry_count` in `test_registry.py`
8. Add to `PARSER_SLUGS` in `frontend/app/(dashboard)/scans/page.tsx`
