# Connecting Microsoft Intune to PathDefend

**Time:** ~10 minutes (5 minutes if you already set up a Defender App Registration)
**What PathDefend pulls:** MDM-enrolled device inventory — Windows laptops, tablets, shared devices
**Refresh:** Daily at 3 AM (your local time)

---

## What You'll Get

PathDefend imports your full Intune-managed device list daily. This covers any device enrolled in your MDM — including devices that may not be in Defender. Intune data fills in asset inventory gaps, particularly for shared or kiosk devices managed through Intune policies.

---

## Prerequisites

- Microsoft Intune license (included in M365 A3/A5 for Education)
- Azure portal access with **Global Administrator** or **Application Administrator** role

---

## Step 1 — App Registration

**If you already created a PathDefend App Registration** (e.g., for Defender for Endpoint), skip to Step 2 — you will add the Intune permission to the same app.

**If this is your first Microsoft integration:**

1. Go to [portal.azure.com](https://portal.azure.com)
2. Search for **App registrations** → click **+ New registration**
3. Name: `PathDefend Integration` | Account type: This org only | No redirect URI
4. Click **Register**
5. Copy the **Application (client) ID** and **Directory (tenant) ID** from the Overview page
6. Go to **Certificates & secrets** → **+ New client secret** → 24 months → **Add**
7. Copy the **secret Value** immediately

---

## Step 2 — Add Intune API Permission

1. Open your PathDefend App Registration in the Azure portal
2. Click **API permissions** → **+ Add a permission**
3. Select **Microsoft Graph** → **Application permissions**
4. Search for and add:
   - `DeviceManagementManagedDevices.Read.All`
5. Click **Add permissions**
6. Click **Grant admin consent for [your organization]** — dots turn green

> **Why this permission?** Read-only access to your Intune device list. PathDefend cannot enroll devices, push configurations, or retire devices.

---

## Step 3 — Connect in PathDefend

1. Go to **Integrations** in PathDefend
2. Find **Microsoft Intune** → click **Connect**
3. Enter your **Tenant ID**, **Client ID**, and **Client Secret**
4. Click **Test Connection** → **Save**

---

## Verify

Go to **Scans** — you should see a **Microsoft Intune** scan complete within a few minutes. Asset count should match your Intune device count (visible in Intune portal → Devices → All devices).

---

## Troubleshooting

| Error | Fix |
|-------|-----|
| `0 devices returned` | Confirm devices are enrolled in Intune (not just Azure AD joined) |
| `Forbidden` | Admin consent not granted — re-check Step 2 |
| `Invalid credentials` | Re-check Tenant ID, Client ID, and secret value |
