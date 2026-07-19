# Connecting Google Workspace to PathDefend

**Time:** ~10 minutes (5 minutes if you already set up Chrome Management)
**What PathDefend pulls:** Staff user accounts, group memberships, organizational unit structure, admin privilege flags
**Refresh:** Daily at 3 AM (your local time)

---

## What You'll Get

PathDefend imports your Google Workspace user directory — every staff account, their groups, and whether they have admin privileges. This populates the identity layer of your attack graph. A phishing email that lands on a Workspace Super Admin is a critical-severity path; one landing on a student account is lower priority. PathDefend knows the difference.

---

## Prerequisites

- Google Workspace for Education (any tier)
- Google Admin Console access with **Super Admin** role
- A PathDefend service account already created (see [Google Chrome Management](./google-chrome-management.md) Steps 1–3)

**If you have not set up Chrome Management yet:** complete Steps 1–5 of the Chrome Management guide first, then return here. The service account is shared between both integrations.

---

## Step 1 — Add the Workspace Scope to Domain-Wide Delegation

If you already added the Chrome Management scope, you need to add one more scope to the same delegation entry.

1. Go to [admin.google.com](https://admin.google.com)
2. **Security** → **Access and data control** → **API controls** → **Manage Domain Wide Delegation**
3. Find the PathDefend entry and click **Edit**
4. Add the following scope (comma-separate it from the Chrome Management scope if present):
   ```
   https://www.googleapis.com/auth/admin.directory.user.readonly
   ```
5. Click **Authorize**

Your delegation entry should now contain both scopes:
```
https://www.googleapis.com/auth/admin.directory.device.chromeos.readonly,
https://www.googleapis.com/auth/admin.directory.user.readonly
```

> **Why this scope?** Read-only access to your Workspace user directory. PathDefend cannot create, modify, or delete user accounts, and cannot access email, Drive, or any Workspace application.

---

## Step 2 — Connect in PathDefend

1. **Integrations** → **Google Workspace** → **Connect**
2. Enter:
   - **Admin Email** — same Super Admin email used for Chrome Management
   - **Service Account JSON** — same JSON key file (or re-paste it)
3. **Test Connection** → **Save**

---

## Verify

In **Scans**, look for a **Google Workspace** scan. User count should match your active staff accounts in Google Admin Console → Directory → Users.

In the PathDefend chatbot, try: *"Which of my Google Workspace admin accounts are highest risk?"* — PathDefend should identify Super Admin and delegated admin accounts specifically.

---

## What This Unlocks in PathDefend

| Workspace data | PathDefend uses it for |
|---------------|----------------------|
| Super Admin accounts | Highest-priority identity in attack graph |
| Delegated admin accounts | Elevated privilege — flagged as lateral movement targets |
| Organizational units | Helps map users to school/department risk zones |
| Account status (suspended) | Stale/inactive account identification |
| Groups | Maps staff to teams — helps scope blast radius of a compromised account |

---

## Troubleshooting

| Error | Fix |
|-------|-----|
| `Insufficient permissions` | The new scope may not have saved — repeat Step 1 and verify both scopes appear |
| `0 users` | Confirm users exist in Admin Console → Directory → Users |
| `Domain-wide delegation error` | Admin email must be a current, active Super Admin |
