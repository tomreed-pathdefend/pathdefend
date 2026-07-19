# Connecting Tenable to PathDefend

**Time:** ~10 minutes
**What PathDefend pulls:** CVE findings per asset, CVSS scores, CISA KEV flags, plugin output
**Refresh:** Daily at 3 AM (your local time)

---

## What You'll Get

Tenable is the most widely used vulnerability scanner in K-12 education. PathDefend imports your full vulnerability inventory — every CVE Tenable has detected, which device it's on, and how severe it is. CVEs on internet-facing servers become attack path triggers immediately. CISA Known Exploited Vulnerabilities (KEVs) are flagged at the top of your weekly triage list.

This guide covers both **Tenable.io** (cloud) and **Tenable.sc** (on-premises/Security Center).

---

## Prerequisites

- Tenable.io or Tenable.sc account with scan results
- Permissions to generate API keys (Standard user or higher in Tenable.io; Administrator in Tenable.sc)

---

## Tenable.io (Cloud) Setup

### Step 1 — Generate API Keys

1. Log in to [cloud.tenable.com](https://cloud.tenable.com)
2. Click your username (top-right) → **My Account**
3. Scroll to **API Keys** section → **Generate**
4. Copy both:
   - **Access Key**
   - **Secret Key**

> Both keys are shown once at generation — store them immediately.

### Step 2 — Connect in PathDefend

1. **Integrations** → **Tenable (Tenable.io)** → **Connect**
2. Enter:
   - **Access Key**
   - **Secret Key**
3. **Test Connection** → **Save**

---

## Tenable.sc (Security Center / On-Premises) Setup

### Step 1 — Create a PathDefend User Account

Tenable.sc uses username/password authentication for API access. Create a dedicated read-only account:

1. Log in to your Tenable.sc instance
2. **Users** → **Add**
3. Fill in:
   - **Username:** `pathdefend`
   - **Password:** strong password
   - **Role:** Security Analyst (read-only is sufficient — Security Analyst can view scan results)
   - **Group:** assign to a group with access to the scan repositories you want PathDefend to read
4. Click **Submit**

### Step 2 — Note Your Tenable.sc URL

PathDefend needs your Tenable.sc hostname:
```
https://tenable.yourdomain.local   (on-premises)
https://tenable.yourdomain.edu     (if externally accessible)
```

### Step 3 — Connect in PathDefend

1. **Integrations** → **Tenable (Security Center)** → **Connect**
2. Enter:
   - **Host URL** — your Tenable.sc address
   - **Username** — `pathdefend`
   - **Password**
3. **Test Connection** → **Save**

> PathDefend's connector must be able to reach your Tenable.sc URL. If it is fully on-premises with no external access, you will need the PathDefend Connector Agent installed on a server in your network — contact PathDefend support to enable this.

---

## Verify

In **Scans**, look for a **Tenable** scan entry. Check:
- **Vulnerabilities discovered** matches what you see in Tenable → Vulnerabilities → Summary
- Look for any CVSS ≥ 9.0 CVEs — these should appear as **Critical** in PathDefend attack paths

In the chatbot: *"Is anything on CISA's Known Exploited Vulnerabilities list?"* — PathDefend will name specific CVEs, which devices they're on, and their CVSS scores.

---

## What PathDefend Specifically Uses from Tenable

| Tenable field | PathDefend use |
|--------------|----------------|
| CVE ID + CVSS score | Attack path severity, triage priority |
| Plugin output keywords (`actively exploited`, `ransomware`) | KEV flag elevation |
| Host / asset name | Pins CVE to specific device in the attack graph |
| Port number | Edge type in attack graph (445=SMB, 3389=RDP, etc.) |
| Risk rating (Critical/High/Medium/Low) | Validates CVSS-based classification |

---

## Troubleshooting

| Error | Fix |
|-------|-----|
| `Invalid API keys` (Tenable.io) | Regenerate in My Account → API Keys |
| `Authentication failed` (Tenable.sc) | Verify username/password for the `pathdefend` account |
| `SSL certificate error` (Tenable.sc) | Your Tenable.sc uses a self-signed cert — contact PathDefend support to add a certificate exception |
| `0 vulnerabilities` | Tenable may not have completed a scan recently — run a scan manually and retry |
| `Scan results incomplete` | PathDefend pulls from Tenable's workbench API which returns only completed scan results |
