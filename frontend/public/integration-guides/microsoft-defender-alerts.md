# Connecting Microsoft Defender Alerts to PathDefend

**Time:** ~10 minutes (5 minutes if you already set up a Defender App Registration)
**What PathDefend pulls:** Active security alerts, MITRE ATT&CK technique mappings, severity, affected assets
**Refresh:** Daily at 3 AM (your local time)

---

## What You'll Get

PathDefend imports active alerts from Microsoft Defender — ransomware detections, credential theft, lateral movement, phishing indicators. Each alert is mapped to a MITRE ATT&CK technique and linked to the device it fired on. In the PathDefend chatbot, you can ask "what alerts are firing right now?" and get a specific, data-backed answer.

---

## Prerequisites

- Microsoft Defender for Endpoint Plan 1 or Plan 2 (alerts available in both)
- Azure portal access with **Global Administrator** or **Application Administrator** role

---

## Step 1 — App Registration

**Reuse your existing PathDefend App Registration** if you have already set up Defender for Endpoint, Intune, or Vulnerability Management. Skip to Step 2.

**First Microsoft integration?**

1. [portal.azure.com](https://portal.azure.com) → **App registrations** → **+ New registration**
2. Name: `PathDefend Integration` | This org only | No redirect URI → **Register**
3. Copy **Application (client) ID** and **Directory (tenant) ID**
4. **Certificates & secrets** → **+ New client secret** → 24 months → copy the **Value**

---

## Step 2 — Add Alerts Permission

1. Open your PathDefend App Registration
2. **API permissions** → **+ Add a permission** → **Microsoft Graph** → **Application permissions**
3. Search for and add:
   - `SecurityAlert.Read.All`
4. **Add permissions** → **Grant admin consent** → confirm green checkmarks

> **Why this permission?** Read-only access to security alerts. PathDefend cannot dismiss, update, or create alerts.

---

## Step 3 — Connect in PathDefend

1. **Integrations** → **Microsoft Defender Alerts** → **Connect**
2. Enter **Tenant ID**, **Client ID**, **Client Secret**
3. **Test Connection** → **Save**

---

## Verify

In **Scans**, look for a **Defender Alerts** scan entry. Alert count should match what you see in Defender portal → Incidents & alerts → Alerts (filtered to active).

In the PathDefend chatbot, try: *"What alerts are active right now and what do they mean?"* — you should get a response citing specific MITRE techniques and device names.

---

## What This Unlocks in PathDefend

| Alert type | What PathDefend does with it |
|-----------|------------------------------|
| Credential access (T1003) | Flags affected device in attack graph, escalates priority |
| Lateral movement (T1021) | Adds to active attack path evidence |
| Initial access / phishing (T1566) | Triggers AP-K12-001 (staff endpoint path) |
| Ransomware indicators | Elevates district risk score, CS Agent escalation |

---

## Troubleshooting

| Error | Fix |
|-------|-----|
| `0 alerts` | Normal if no active alerts — verify in Defender portal that alerts exist |
| `Access denied` | Admin consent not granted — repeat Step 2 |
| `Alert schema mismatch` | Contact PathDefend support — may indicate a Defender API version change |
