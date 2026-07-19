# PathDefend — Tenant Onboarding Workflow

Complete workflow for a new tenant from registration through first attack path results.

---

## Overview

```
Register → Verify Email → Dashboard → Connect Data → Run Scan → View Attack Paths
```

There are two data ingestion paths. Use whichever fits your environment:

| Path | Best for | Credential required |
|------|----------|-------------------|
| **Cloud Scanner** | AWS/Azure/GCP environments | IAM role / service principal |
| **File Upload** | Existing security tool exports | None — just CSV/JSON files |

Both paths feed the same attack graph. Most tenants start with file upload (zero friction) and add cloud scanning later.

---

## Step 1 — Register

### 1.1 Create your account

Go to `/register` and fill in:

| Field | Notes |
|-------|-------|
| Name | Your full name |
| Email | Must be a business domain (personal domains like Gmail/Yahoo are blocked by Cognito pre-signup Lambda) |
| Password | Min 8 chars, mixed case + number required by Cognito policy |
| Organization name | Becomes your tenant name and slug |

Click **Create Account**.

### 1.2 Verify email

Cognito sends a 6-digit verification code to your email. Enter it at `/verify`.

> **What happens behind the scenes:**
> Cognito Post Confirmation Lambda fires → calls `POST /api/v1/auth/provision` → backend creates your `Tenant` record and makes you `owner` in `tenant_members` → sets `custom:tenant_id` in your Cognito profile.

### 1.3 Log in

Go to `/login`. On success the frontend stores your **ID token** (not access token) in localStorage — `custom:tenant_id` is only present in the ID token.

You land on `/dashboard`.

---

## Step 2 — Explore the Dashboard

The dashboard shows empty state on first login. The left nav gives you:

| Page | Purpose |
|------|---------|
| `/dashboard` | Summary tiles — scans, risk score, top attack paths |
| `/scans` | All scans for your tenant |
| `/attack-paths` | Interactive attack graph |
| `/templates` | Industry security templates |
| `/settings` | Tenant settings and API keys |

Nothing is populated yet. Continue to Step 3.

---

## Step 3 — Choose Your Ingestion Path

### Path A — Cloud Scanner (AWS / Azure / GCP)

#### 3A.1 Grant read-only access

**AWS:**
Create an IAM role in your AWS account with the following trust policy and attach `SecurityAudit` (AWS managed read-only policy):

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "AWS": "arn:aws:iam::419869272877:root" },
    "Action": "sts:AssumeRole",
    "Condition": {
      "StringEquals": { "sts:ExternalId": "<your-tenant-id>" }
    }
  }]
}
```

> The `ExternalId` is your PathDefend tenant ID shown in `/settings`. This prevents confused deputy attacks.

**Azure:** Create a Service Principal with `Reader` role on the subscription scope.

**GCP:** Create a Service Account with `Viewer` and `Security Reviewer` roles at the project level.

#### 3A.2 Create a scan

Go to `/scans` → **New Scan**. Fill in:

| Field | Example |
|-------|---------|
| Scan name | `Production AWS — Jan 2024` |
| Provider | `aws` |
| Role ARN (AWS) | `arn:aws:iam::111122223333:role/PathDefendReadOnly` |
| Regions | `us-east-1, us-west-2` |

Click **Start Scan**. This calls `POST /api/v1/scans`.

#### 3A.3 Wait for scan completion

The backend enqueues a message to SQS → Scan Worker Lambda picks it up → simulates (or runs, once real scanner is live) the cloud scan → writes results to Neo4j → updates scan status to `completed`.

Poll status via `GET /api/v1/scans/{scan_id}` or watch the `/scans` page refresh. Typical scan time: 2–5 minutes.

Skip to **Step 4**.

---

### Path B — File Upload (Security Tool Exports)

This path requires no cloud credentials. Export CSV/JSON from your existing tools and upload them. Supported formats:

#### EDR / Endpoint
| Tool | Export location | Format |
|------|----------------|--------|
| Microsoft Defender for Endpoint | Security portal → Devices → Export | CSV |
| CrowdStrike Falcon | Host Management → Export | CSV |
| SentinelOne | Endpoints → Export | CSV |
| Carbon Black | Endpoints → Export | CSV |
| Sophos Central | Devices → Export | CSV |
| Cortex XDR | Endpoints → Actions → Export to CSV | CSV |

#### Vulnerability Scanners
| Tool | Export location | Format |
|------|----------------|--------|
| Qualys VM | VM → Scans → Scan Results → Export | CSV |
| Tenable / Nessus | Scans → Export → CSV | CSV |
| Rapid7 InsightVM | Reports → Asset Vulnerability Report → Export | CSV |
| Defender Vuln. Mgmt | Advanced Hunting → Export | CSV |

#### Alerts / SIEM
| Tool | Export location | Format |
|------|----------------|--------|
| Microsoft Defender Alerts | Incidents & Alerts → Export | JSON |
| CrowdStrike Detections | Detections → Export | CSV |
| Microsoft Sentinel | Incidents → Export | JSON |
| Splunk | Search → Export Results → CSV | CSV |
| Cortex XDR Alerts/Incidents | Investigation → Alerts or Incidents → Export | CSV |

#### Identity
| Tool | Export location | Format |
|------|----------------|--------|
| Active Directory | `Get-ADComputer -Filter * \| Export-Csv` | CSV |
| Azure AD / Entra ID | Users → Download users | CSV |
| Okta | Directory → People → Export | CSV |

#### Firewall / Network
| Tool | Export location | Format |
|------|----------------|--------|
| Palo Alto Panorama | Monitor → Logs → Traffic or Threat → Export | CSV |
| FortiGate / FortiAnalyzer | Log Browse → Traffic or UTM → Export CSV | CSV |

#### Cloud Security Posture
| Tool | Export location | Format |
|------|----------------|--------|
| AWS Security Hub | Findings → Export | JSON |
| Prisma Cloud | Alerts → Export | JSON or CSV |

#### 3B.1 Upload files

Go to `/scans` → **New Scan** → select **File Upload** tab.

For each file:
1. Click **Add File**
2. Select your exported file
3. PathDefend auto-detects the tool and format (confidence shown as a percentage)
4. If auto-detect is wrong or confidence is below 50%, select the tool manually from the dropdown
5. Repeat for all files

You can mix files from multiple tools in one scan — e.g. upload a Defender endpoint CSV, a Qualys vuln CSV, and a Sentinel alerts JSON together. PathDefend correlates them by asset identifier.

Click **Start Scan**.

#### 3B.2 What happens during processing

```
Uploaded files
    ↓
Parser (per tool) → CanonicalAsset / CanonicalVuln / CanonicalAlert / CanonicalConnection
    ↓
Normalizer → deduplicates assets, resolves hostname/IP aliases
    ↓
Neo4j → assets become nodes, connections become edges, vulns/alerts attached to nodes
    ↓
Attack Path Engine → finds traversal paths from internet-facing nodes to critical assets
    ↓
Scan status → completed
```

---

## Step 4 — View Attack Paths

Go to `/attack-paths` (or click the scan result from `/scans`).

### Reading the graph

| Visual element | Meaning |
|---------------|---------|
| Node color | Asset type (blue=server, red=database, amber=storage, green=identity) |
| Colored ring | Severity (red=critical, orange=high, yellow=medium) |
| White dot | Internet-facing asset |
| Larger node | Critical asset (high-value target) |
| Arrow direction | Attack traversal direction |
| Dashed edge | Identity/role relationship |

### Key actions

**Blast radius:** Click any node → sidebar shows all assets reachable from that node and all paths that pass through it.

**Filter by severity:** Top toolbar lets you filter to Critical/High paths only.

**Path detail:** Click a highlighted path → step-by-step breakdown showing entry point, each hop, edge type (RDP/SMB/SSH etc.), CVEs exploited at each step, and MITRE techniques observed.

**Export:** Download the attack graph as JSON or PDF report from the toolbar.

---

## Step 5 — Apply an Industry Template (Optional)

Go to `/templates`. Templates give you a pre-built risk baseline for your industry.

Available templates (select the one closest to your environment):

- K-12 Education
- Healthcare
- Financial Services
- Retail / E-Commerce
- Manufacturing / OT
- SaaS / Technology
- Government / Public Sector

Click a template → **Preview** to see the expected attack patterns and compliance frameworks → **Load Template** to apply it to your tenant.

Loading a template:
- Sets industry-appropriate criticality weights (e.g. student data servers are critical in K-12)
- Adds compliance framework tags (FERPA, HIPAA, PCI-DSS, etc.) to relevant nodes
- Highlights template-defined high-risk attack paths in the graph

---

## Step 6 — Invite Your Team

Go to `/settings` → **Team** tab → **Invite Member**.

| Role | What they can do |
|------|-----------------|
| `owner` | Everything including billing and tenant deletion |
| `admin` | Everything except billing — can invite, load templates, manage scans |
| `analyst` | Create and view scans, view attack paths |
| `viewer` | Read-only — view scans and attack paths |

The invitee receives a Cognito email → sets their password → logs in → is automatically placed in your tenant with the assigned role.

> Invited users bypass the owner registration flow. The Post Confirmation Lambda detects the pre-existing `tenant_members` row and links their `user_sub` without creating a new tenant.

---

## Step 7 — Ongoing Operations

### Rescanning

For cloud scans: create a new scan anytime. Results are versioned — old scans remain browsable.

For file uploads: re-export from your tools and upload a new scan. PathDefend tracks deltas between scans (new paths, resolved paths, changed criticality).

### Scheduling (planned)

Automated scheduled scans are on the roadmap. Until then, manual re-scan is the workflow.

### Interpreting results over time

| Metric | What to watch |
|--------|--------------|
| Critical path count | Should decrease as you remediate |
| Internet-facing nodes | Minimize — each one is a potential entry point |
| KEV CVEs | CISA Known Exploited Vulnerabilities — fix these first |
| Blast radius of top assets | A domain controller reachable from the internet is your top priority |

---

## Troubleshooting

### Registration

| Problem | Fix |
|---------|-----|
| "Domain not allowed" on register | Personal email domains are blocked. Use your organization email. |
| Verification code expired | Codes expire after 24 hours. Re-register or use Resend Code. |
| `/verify` page not found | Known issue — navigate to `/verify` manually if redirect fails. |

### File Upload

| Problem | Fix |
|---------|-----|
| Auto-detect shows < 50% confidence | Select the tool manually from the dropdown |
| "No assets parsed" after upload | Check the file isn't empty and matches the expected export format (see table in Step 3B) |
| Assets not correlating across files | Asset correlation uses hostname/IP. Ensure your EDR and vuln scanner exports include consistent hostnames |

### Cloud Scan

| Problem | Fix |
|---------|-----|
| Scan stuck in `pending` | SQS message may be delayed. Wait 2 minutes and refresh. |
| Scan failed | Check scan detail page for error — most common cause is IAM role misconfiguration |
| No attack paths found | Verify at least one asset is internet-facing and at least one is marked critical |

### Access

| Problem | Fix |
|---------|-----|
| 401 on API calls | ID token expires after 1 hour. Log out and back in. |
| 403 on an action | Your role doesn't permit it. Ask your tenant owner to upgrade your role. |

---

## Reference

| Resource | Location |
|----------|----------|
| API documentation | `GET /docs` (non-production environments) |
| Architecture overview | `docs/architecture.md` |
| Role permissions matrix | `docs/rbac.md` |
| Supported parser formats | `backend/app/parsers/` |
| Security & known issues | `docs/security.md` |
