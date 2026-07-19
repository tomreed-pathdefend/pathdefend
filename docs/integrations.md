# PathDefend — Integrations (Phase 2)

API-pull connectors that replace manual file uploads. Each connector calls a vendor API
on a scheduled basis, normalizes the response through the existing parser layer, and
updates the tenant's Neo4j attack graph automatically.

**Status:** UI placeholder shipped. Backend connectors planned for Phase 2.

---

## How It Works

```
Phase 1 (now):    Customer exports CSV/JSON → uploads via /scans → parsed once
Phase 2:          Connector polls vendor API on schedule → ParseResult → Neo4j updated daily
```

The connector output feeds the same normalization pipeline as file uploads:

```
BaseConnector.fetch(credentials) → ParseResult
                                     └── same CanonicalAsset / CanonicalVuln /
                                         CanonicalAlert / CanonicalConnection schema
                                         → same Neo4j write path
```

---

## Architecture

### Credential Vault

Per-tenant API credentials stored in AWS Secrets Manager:

```
/pathdefend/{tenant_id}/connectors/{slug}  →  { "client_id": "...", "client_secret": "..." }
```

- Never stored in the PostgreSQL database
- Encrypted at rest (SSM SecureString / Secrets Manager)
- Rotatable without affecting other tenants

### Connector Interface

```python
class BaseConnector(ABC):
    VENDOR_SLUG:  str        # "crowdstrike"
    DISPLAY_NAME: str        # "CrowdStrike Falcon"
    AUTH_FIELDS:  list[str]  # ["client_id", "client_secret", "base_url"]
    SCHEDULE:     str        # cron expression, default "0 3 * * *" (3am daily)

    @abstractmethod
    def fetch(self, credentials: dict) -> ParseResult: ...

    def test_connection(self, credentials: dict) -> bool:
        """Validate credentials without fetching all data. Used at connect time."""
        try:
            self.fetch(credentials)
            return True
        except Exception:
            return False
```

### Scheduler

AWS EventBridge rule triggers a Lambda or ECS task daily per connected tenant:

```
EventBridge (cron) → SQS queue → connector_worker Lambda
                                     ├── fetch credentials from Secrets Manager
                                     ├── call BaseConnector.fetch()
                                     ├── write ParseResult to Neo4j
                                     └── update last_synced_at in DB
```

---

## Connector Catalogue

### Endpoint & MDM (10 connectors)

| Slug | Product | API | Auth |
|------|---------|-----|------|
| `defender_endpoint` | Microsoft Defender for Endpoint | Graph API `/deviceManagement/managedDevices` | OAuth2 — Azure App Registration |
| `crowdstrike` | CrowdStrike Falcon | Falcon API `/devices/queries/devices/v1` | OAuth2 client credentials |
| `sentinelone` | SentinelOne | `/web/api/v2.1/agents` | API token |
| `carbon_black` | Carbon Black | CBC REST API `/appservices/v6/orgs/{org}/devices` | API key + org key |
| `sophos` | Sophos Central | Central API `/endpoint/v1/endpoints` | OAuth2 client credentials |
| `jamf` | Jamf Pro | REST API `/api/v1/computers-inventory` | OAuth2 / Basic auth |
| `intune` | Microsoft Intune | Graph API `/deviceManagement/managedDevices` | OAuth2 — Azure App Registration |
| `chrome_management` | Google Chrome Management | Admin SDK `chromeosdevices.list` | OAuth2 service account |
| `cortex_xdr` | Cortex XDR | XDR API `/public_api/v1/endpoints/get_endpoints` | API key |
| `panw_iot` | PANW IoT Security | IoT Security API `/pub/v4.0/device/list` | API key |

### Vulnerability Management (4 connectors)

| Slug | Product | API | Auth |
|------|---------|-----|------|
| `qualys` | Qualys VM | VMDR API v2 `/api/2.0/fo/asset/host/vm/detection/` | Basic auth |
| `tenable` | Tenable / Nessus | `GET /workbenches/assets/vulnerabilities` | API key pair |
| `rapid7` | Rapid7 InsightVM | REST API `/api/3/assets` | Basic auth |
| `defender_vuln` | Defender Vuln. Mgmt | Graph Security API `/security/vulnerabilities` | OAuth2 — Azure App Registration |

### SIEM & Alerts (5 connectors)

| Slug | Product | API | Auth |
|------|---------|-----|------|
| `defender_alerts` | Microsoft Defender Alerts | Graph Security API `/security/alerts_v2` | OAuth2 — Azure App Registration |
| `crowdstrike_detections` | CrowdStrike Detections | Falcon API `/detects/queries/detects/v1` | OAuth2 client credentials |
| `sentinel` | Microsoft Sentinel | Azure REST API `/incidents` | OAuth2 — Azure App Registration |
| `splunk` | Splunk | REST API `/services/search/jobs` | Token auth |
| `cortex_xdr_alerts` | Cortex XDR Alerts | XDR API `/public_api/v1/alerts/get_alerts` | API key |

### Network & Firewall (7 connectors)

| Slug | Product | API | Auth |
|------|---------|-----|------|
| `cisco_meraki` | Cisco Meraki | Dashboard API `/networks/{id}/traffic` | API key |
| `sonicwall` | SonicWall | SonicOS REST API `/api/sonicos/v1/traffic/statistics` | Basic auth / API token |
| `ubiquiti_unifi` | Ubiquiti UniFi | Network App API `/api/s/{site}/stat/sta` | Local API / Site Manager token |
| `panorama` | Palo Alto Panorama | XML API `type=log&log-type=traffic` | API key |
| `fortigate` | FortiGate | FortiOS REST API `/api/v2/log/fortianalyzer/traffic` | API token |
| `vpc_flow` | AWS VPC Flow Logs | CloudWatch Logs / S3 | IAM role (cross-account) |
| `azure_nsg_flow` | Azure NSG Flow Logs | Storage Account / Event Hub | Service principal |
| `gcp_vpc_flow` | GCP VPC Flow Logs | Cloud Logging API | Service account |

### Identity & Access (7 connectors)

| Slug | Product | API | Auth |
|------|---------|-----|------|
| `active_directory` | Active Directory | LDAP / AD Graph API | Service account |
| `azure_ad` | Azure AD / Entra ID | Graph API `/users`, `/devices`, `/auditLogs/signIns` | OAuth2 — Azure App Registration |
| `okta` | Okta | REST API `/api/v1/users`, `/api/v1/logs` | API token / OAuth2 |
| `cisco_ise` | Cisco ISE | ERS API `/ers/config/authorizationprofile` | Basic auth |
| `google_workspace` | Google Workspace | Admin SDK Reports API `activities.list` | OAuth2 service account |
| `okta_syslog` | Okta System Log | REST API `/api/v1/logs` | API token |
| `windows_event_logon` | Windows Event Log | WEF / SIEM integration | WEF subscription |

### Cloud (2 connectors)

| Slug | Product | API | Auth |
|------|---------|-----|------|
| `aws_security_hub` | AWS Security Hub | `securityhub:GetFindings` | IAM role (cross-account) |
| `prisma_cloud` | Prisma Cloud | CSPM API `/v2/asset/scan` | API key pair |

---

## Frontend

**Page:** `/integrations`

**Sidebar position:** Between Scans and Attack Paths.

The page shows all 35 connectors grouped by category. Each card displays:
- Connector name and description
- Auth method required
- "Connect — Coming Soon" button (disabled, `Phase 2` badge in header)
- Blue notice banner linking back to `/scans` for file upload in the meantime

**When Phase 2 ships**, each card's button will open a credential input modal:
1. User enters required auth fields (e.g. client_id + client_secret)
2. PathDefend calls `test_connection()` — shows success/failure immediately
3. On success, credentials saved to Secrets Manager, connector scheduled
4. Card shows "Connected — Last synced: X hours ago" status

---

## Adding a New Connector (Phase 2)

1. Create `backend/app/connectors/<category>/<slug>.py` implementing `BaseConnector`
2. `fetch()` calls the vendor API and returns a `ParseResult` using the existing parser's normalization logic
3. Add `AUTH_FIELDS` list — these become the input fields in the frontend credential modal
4. Register in `backend/app/connectors/registry.py`
5. Add `CONNECTOR_CATALOGUE` entry in `frontend/app/(dashboard)/integrations/page.tsx`
6. Write integration test with mocked HTTP responses
