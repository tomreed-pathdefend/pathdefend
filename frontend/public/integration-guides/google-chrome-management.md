# Connecting Google Chrome Management to PathDefend

**Time:** ~20 minutes
**What PathDefend pulls:** Chromebook inventory — device IDs, serial numbers, enrollment status, last sync time, assigned user, OS version
**Refresh:** Daily at 3 AM (your local time)

---

## What You'll Get

Most K-12 districts have more Chromebooks than Windows devices. PathDefend imports your full Chrome device inventory from Google Admin Console, giving you visibility into your student device fleet in the attack graph. This is what enables attack path AP-K12-004 — the student device-to-server-VLAN path — to reference real device counts and network segments.

---

## Prerequisites

- Google Workspace for Education (any tier — the free tier includes Chrome Management API)
- Google Admin Console access with **Super Admin** role
- Google Cloud project (or ability to create one — it's free)

---

## Overview of the Setup

Google uses a **service account** for server-to-server API access. Unlike Microsoft's App Registration which uses a client secret, Google uses a JSON key file. The process is:
1. Create a Google Cloud project
2. Enable the Admin SDK API
3. Create a service account and download its key
4. Grant the service account read access via domain-wide delegation in Google Admin Console

---

## Step 1 — Create a Google Cloud Project

1. Go to [console.cloud.google.com](https://console.cloud.google.com)
2. Click the project dropdown at the top → **New Project**
3. Name: `PathDefend Integration` → **Create**
4. Make sure the new project is selected in the dropdown

---

## Step 2 — Enable the Admin SDK API

1. In the Google Cloud Console, go to **APIs & Services** → **Library**
2. Search for **Admin SDK API**
3. Click it → **Enable**

---

## Step 3 — Create a Service Account

1. Go to **APIs & Services** → **Credentials**
2. Click **+ Create Credentials** → **Service account**
3. Name: `pathdefend-integration` → **Create and continue**
4. Skip the optional role and user access steps → **Done**
5. Click on the service account you just created
6. Go to the **Keys** tab → **Add Key** → **Create new key** → **JSON** → **Create**
7. A `.json` file downloads automatically — **keep this file secure**, it is your credential
8. Copy the **client_email** value from the JSON file (looks like `pathdefend-integration@your-project.iam.gserviceaccount.com`)

---

## Step 4 — Grant Domain-Wide Delegation in Google Admin Console

This allows the service account to read Chrome device data on behalf of your organization.

1. Go to [admin.google.com](https://admin.google.com)
2. Navigate to **Security** → **Access and data control** → **API controls**
3. Click **Manage Domain Wide Delegation** → **Add new**
4. Enter:
   - **Client ID:** the `client_id` number from your JSON key file (numeric, e.g., `123456789012345678901`)
   - **OAuth Scopes:** paste this exactly:
     ```
     https://www.googleapis.com/auth/admin.directory.device.chromeos.readonly
     ```
5. Click **Authorize**

> **Why this scope?** Read-only access to your ChromeOS device list. PathDefend cannot manage, wipe, or reconfigure Chromebooks.

---

## Step 5 — Find Your Admin Email

PathDefend's service account needs to "impersonate" a Super Admin to read device data. This is a standard Google Workspace API pattern.

Your **admin email** is the email address of a Super Admin account in your Google Workspace (e.g., `admin@yourdistrict.edu`). You can find Super Admin accounts in Google Admin Console → Account → Admin roles → Super Admin.

---

## Step 6 — Connect in PathDefend

1. **Integrations** → **Google Chrome Management** → **Connect**
2. Enter:
   - **Admin Email** — your Super Admin email from Step 5
   - **Service Account JSON** — paste the entire contents of the JSON key file from Step 3
3. **Test Connection** → **Save**

---

## Verify

In **Scans**, look for a **Google Chrome Management** scan entry. Device count should match what you see in Google Admin Console → Devices → Chrome devices (filter: Provisioned).

---

## Security Notes

- The service account key gives PathDefend read-only access to ChromeOS device inventory. It cannot access student files, email, or any Google Workspace application data.
- Store the JSON key file securely and delete the local copy after entering it in PathDefend.
- PathDefend stores the credential in AWS Secrets Manager, encrypted at rest.
- To revoke PathDefend's access at any time: delete the service account key in Google Cloud Console → Credentials, or remove the domain-wide delegation entry in Google Admin Console.

---

## Troubleshooting

| Error | Fix |
|-------|-----|
| `Access not configured` | Admin SDK API not enabled — return to Step 2 |
| `Client not authorized` | Domain-wide delegation not set up — return to Step 4 |
| `Invalid credentials` | JSON key file is malformed or expired — re-download from Step 3 |
| `0 devices` | Filter in Admin Console — make sure Chromebooks are "Provisioned" not "Disabled" |
| `Subject is not authorized` | Admin email is not a Super Admin — check Admin roles in Google Admin Console |

---

## Next Step

Connect **Google Workspace** to also import your user directory and staff Google accounts — see [Google Workspace](./google-workspace.md). It uses the same service account with one additional scope.
