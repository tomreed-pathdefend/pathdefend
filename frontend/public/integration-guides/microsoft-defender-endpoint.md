# Connecting Microsoft Defender for Endpoint to PathDefend

**Time:** ~20 minutes
**What PathDefend pulls:** Windows device inventory, risk scores, exposure levels, internet-facing status
**Refresh:** Daily at 3 AM (your local time)

---

## What You'll Get

Once connected, PathDefend automatically imports your full Windows device inventory from Defender — every managed laptop, desktop, and server. No more weekly CSV exports. The attack graph updates daily with the latest device risk scores and exposure levels.

---

## Prerequisites

- Microsoft 365 or Microsoft Defender for Endpoint Plan 1 or Plan 2 license
- Azure portal access with **Global Administrator** or **Application Administrator** role
- Your Azure **Tenant ID** (found in Azure Portal → Azure Active Directory → Overview)

---

## Step 1 — Create an Azure App Registration

This gives PathDefend read-only API access to your Defender data. You only need to do this once — if you are also connecting Intune, Defender Vulnerability Management, or Defender Alerts, you can reuse the same App Registration by adding the additional permissions in Step 3.

1. Go to [portal.azure.com](https://portal.azure.com)
2. Search for **App registrations** in the top search bar and click it
3. Click **+ New registration**
4. Fill in:
   - **Name:** `PathDefend Integration` (or any name you will recognize)
   - **Supported account types:** Accounts in this organizational directory only
   - **Redirect URI:** Leave blank
5. Click **Register**
6. On the app overview page, copy and save:
   - **Application (client) ID** — you will enter this in PathDefend
   - **Directory (tenant) ID** — you will enter this in PathDefend

---

## Step 2 — Create a Client Secret

1. In your App Registration, click **Certificates & secrets** in the left menu
2. Click **+ New client secret**
3. Set a description (e.g., `PathDefend`) and expiry of **24 months**
4. Click **Add**
5. **Copy the secret Value immediately** — it is only shown once
   - This is your **Client Secret** — you will enter this in PathDefend

> **Security note:** PathDefend stores this secret in AWS Secrets Manager, encrypted at rest. It is never stored in a database or log file.

---

## Step 3 — Grant API Permissions

1. In your App Registration, click **API permissions** in the left menu
2. Click **+ Add a permission**
3. Select **Microsoft Graph**
4. Select **Application permissions** (not Delegated)
5. Search for and add the following permission:
   - `Machine.Read.All` — under the WindowsDefenderATP section (search "machine")
6. Click **Add permissions**
7. Click **Grant admin consent for [your organization]** — the status dots should turn green

> **Why this permission?** `Machine.Read.All` gives PathDefend read-only access to your device list. It cannot modify devices, push policies, or access user data.

---

## Step 4 — Connect in PathDefend

1. Log in to [app.pathdefend.com](https://app.pathdefend.com)
2. Go to **Integrations** in the left sidebar
3. Find **Microsoft Defender for Endpoint** and click **Connect**
4. Enter:
   - **Tenant ID** — from Step 1
   - **Client ID** (Application ID) — from Step 1
   - **Client Secret** — from Step 2
5. Click **Test Connection** — PathDefend will verify your credentials and permissions
6. Click **Save** once the test passes

---

## Step 5 — Verify

Within a few minutes of connecting, go to **Scans** in PathDefend. You should see a new scan entry labeled **Microsoft Defender for Endpoint** with a status of `completed`.

Click the scan to see:
- **Assets discovered** — should match your Defender device count
- **Attack paths** — PathDefend will have already run K-12 attack path inference on your device inventory

If the scan shows `failed`, check the error message and confirm:
- The client secret has not expired
- Admin consent was granted (green checkmarks in API permissions)
- Your Defender license is active

---

## Troubleshooting

| Error | Cause | Fix |
|-------|-------|-----|
| `Insufficient privileges` | Admin consent not granted | Return to API permissions → Grant admin consent |
| `Invalid client secret` | Secret expired or copied incorrectly | Create a new secret in Step 2 |
| `0 assets discovered` | No Defender-managed devices | Verify devices appear in Defender portal → Assets → Devices |
| `Authentication failed` | Wrong Tenant ID or Client ID | Re-copy from App Registration Overview page |

---

## Next Steps

- **Add more Microsoft integrations** using the same App Registration — see [Microsoft Intune](./microsoft-intune.md), [Defender Vulnerability Management](./microsoft-defender-vuln.md), and [Defender Alerts](./microsoft-defender-alerts.md)
- **Add Azure AD** to bring in your user directory — see [Azure AD / Entra ID](./azure-ad.md)
