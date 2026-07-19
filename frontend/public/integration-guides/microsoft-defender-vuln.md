# Connecting Microsoft Defender Vulnerability Management to PathDefend

**Time:** ~10 minutes (5 minutes if you already set up a Defender App Registration)
**What PathDefend pulls:** CVE findings, CVSS scores, affected devices, CISA KEV flags
**Refresh:** Daily at 3 AM (your local time)

---

## What You'll Get

PathDefend imports every vulnerability Defender has detected across your managed devices — including which CVEs are on CISA's Known Exploited Vulnerabilities (KEV) list. This feeds directly into attack path scoring: a KEV on an internet-facing server ranks immediately as a critical path.

Without this integration, you would need to export vulnerability data manually from Defender and re-upload it each week.

---

## Prerequisites

- Microsoft Defender for Endpoint Plan 2 license, or Microsoft 365 A5 for Education
  *(Defender Vulnerability Management requires Plan 2 — it is not included in Plan 1)*
- Azure portal access with **Global Administrator** or **Application Administrator** role

---

## Step 1 — App Registration

**If you already created a PathDefend App Registration** (for Defender for Endpoint or Intune), skip to Step 2.

**If this is your first Microsoft integration:**

1. [portal.azure.com](https://portal.azure.com) → **App registrations** → **+ New registration**
2. Name: `PathDefend Integration` | This org only | No redirect URI → **Register**
3. Copy **Application (client) ID** and **Directory (tenant) ID**
4. **Certificates & secrets** → **+ New client secret** → 24 months → copy the **Value**

---

## Step 2 — Add Vulnerability Management Permission

1. Open your PathDefend App Registration
2. **API permissions** → **+ Add a permission** → **Microsoft Graph** → **Application permissions**
3. Search for and add:
   - `Vulnerability.Read.All`
4. **Add permissions** → **Grant admin consent** → confirm green checkmarks

> **Why this permission?** Read-only access to CVE findings per device. PathDefend cannot modify vulnerability data or patch devices.

---

## Step 3 — Connect in PathDefend

1. **Integrations** in PathDefend → **Microsoft Defender Vulnerability Management** → **Connect**
2. Enter **Tenant ID**, **Client ID**, **Client Secret**
3. **Test Connection** → **Save**

---

## Verify

In **Scans**, look for a **Defender Vulnerability Management** scan. Check:
- **Vulnerabilities discovered** matches what you see in Defender portal → Vulnerability management → Weaknesses
- Any CVSS ≥ 9.0 CVEs should appear as **Critical** in PathDefend's attack paths

---

## What This Unlocks in PathDefend

| Defender data | PathDefend uses it for |
|--------------|----------------------|
| CVE on internet-facing server | AP-K12-003 — Unpatched SIS trigger |
| KEV flag | Elevated attack path severity, appears in triage top 3 |
| CVSS score | Attack path prioritization — CVSS ≥ 9.0 → Critical |
| Affected device name | Pins the CVE to specific assets in the attack graph |

---

## Troubleshooting

| Error | Fix |
|-------|-----|
| `Feature not available` | Your license is Defender Plan 1, not Plan 2 — upgrade required |
| `0 vulnerabilities` | Confirm vulnerability assessment is enabled in Defender → Settings → Endpoints → Advanced features |
| `Forbidden` | Re-grant admin consent in API permissions |
