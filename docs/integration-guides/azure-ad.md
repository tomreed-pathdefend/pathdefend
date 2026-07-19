# Connecting Azure AD / Entra ID to PathDefend

**Time:** ~15 minutes (5 minutes if you already set up a Defender App Registration)
**What PathDefend pulls:** Staff user accounts, group memberships (Domain Admins, privileged groups), Azure AD-joined devices, sign-in risk flags
**Refresh:** Daily at 3 AM (your local time)

---

## What You'll Get

Azure AD is the identity backbone of your Microsoft 365 environment. PathDefend imports your staff user directory — including which accounts are in Domain Admins or other high-privilege groups. This is essential for attack path analysis: a phishing email that lands on a Domain Admin account is a fundamentally different risk than one landing on a standard staff account.

---

## Prerequisites

- Azure AD (now called Microsoft Entra ID) — included with any M365 subscription
- Azure portal access with **Global Administrator** or **Application Administrator** role

---

## Step 1 — App Registration

**Reuse your existing PathDefend App Registration** if you have set up any other Microsoft integration. Skip to Step 2.

**First Microsoft integration?**

1. [portal.azure.com](https://portal.azure.com) → **App registrations** → **+ New registration**
2. Name: `PathDefend Integration` | This org only | No redirect URI → **Register**
3. Copy **Application (client) ID** and **Directory (tenant) ID**
4. **Certificates & secrets** → **+ New client secret** → 24 months → copy the **Value**

---

## Step 2 — Add Azure AD Permissions

1. Open your PathDefend App Registration
2. **API permissions** → **+ Add a permission** → **Microsoft Graph** → **Application permissions**
3. Search for and add each of the following:
   - `User.Read.All` — read staff user accounts and attributes
   - `GroupMember.Read.All` — read group memberships (identifies Domain Admins, privileged accounts)
   - `Device.Read.All` — read Azure AD-joined device records
4. Click **Add permissions**
5. Click **Grant admin consent for [your organization]** — all three dots turn green

> **Why these permissions?** PathDefend uses `User.Read.All` to build the identity layer of your attack graph. `GroupMember.Read.All` identifies over-privileged accounts — one of the most common K-12 attack paths. `Device.Read.All` supplements your device inventory with Azure AD join status.

---

## Step 3 — Connect in PathDefend

1. **Integrations** → **Azure AD / Entra ID** → **Connect**
2. Enter **Tenant ID**, **Client ID**, **Client Secret**
3. **Test Connection** → **Save**

---

## Verify

In **Scans**, look for an **Azure AD** scan entry. Check:
- **User count** matches your Azure AD users (Azure portal → Users → All users)
- **High-privilege accounts** are flagged — look for Domain Admin or Global Admin accounts in the PathDefend attack graph

In the chatbot, try: *"Which of my user accounts are most dangerous if compromised?"* — PathDefend should name specific accounts with their group memberships.

---

## What This Unlocks in PathDefend

| Azure AD data | PathDefend uses it for |
|--------------|----------------------|
| Domain Admin accounts | Over-privileged identity flag — core to AP-K12-001 |
| Service accounts in admin groups | Permanent finding (e.g., `svc.backup` as Domain Admin) |
| Disabled/stale accounts | Stale identity risk — accounts that should be off |
| Azure AD device join status | Fills device inventory gaps |
| Sign-in risk flags | Suspicious login detection, alert correlation |

---

## On-Premises Active Directory

If your district runs **on-premises Active Directory** (not Azure AD), see the separate [Active Directory guide](./active-directory.md). Many districts run both — Azure AD synced from on-prem AD via Azure AD Connect. In that case, connecting Azure AD gives PathDefend the cloud-synced view; connecting on-prem AD gives the authoritative source. Both is best.

---

## Troubleshooting

| Error | Fix |
|-------|-----|
| `Users not returning group memberships` | Ensure `GroupMember.Read.All` is granted (not just `User.Read.All`) |
| `0 users` | Confirm users exist in Azure portal → Users → All users |
| `Admin consent pending` | A Global Admin must complete the consent grant — Application Admins can create the app but may not be able to grant consent for all permissions |
