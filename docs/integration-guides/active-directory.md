# Connecting Active Directory (On-Premises) to PathDefend

**Time:** ~25 minutes
**What PathDefend pulls:** Computer objects (servers and workstations), user accounts, group memberships, stale account detection
**Refresh:** Daily at 3 AM (your local time)

---

## What You'll Get

On-premises Active Directory is the authoritative identity source for most K-12 districts. PathDefend imports your computer and user objects — including service accounts, their group memberships, and any accounts in high-privilege groups like Domain Admins. Service accounts that are Domain Admins (a common misconfiguration) appear immediately as critical findings in your attack graph.

---

## Prerequisites

- An on-premises Active Directory domain (Windows Server 2016 or later recommended)
- Ability to create a domain user account and assign read permissions
- The PathDefend Connector Agent installed on a domain-joined Windows Server (see below)

---

## How On-Premises AD Works

Unlike cloud tools, PathDefend cannot reach your on-premises Active Directory directly over the internet. Instead, a lightweight **Connector Agent** runs on a server inside your network, reads AD via LDAP, and securely sends the normalized data to PathDefend.

```
Your Network:
  AD Domain Controller ← LDAP (port 389/636) ← PathDefend Connector Agent
                                                        ↓ HTTPS (port 443)
                                                  api.pathdefend.com
```

The Connector Agent only makes outbound HTTPS connections — no inbound firewall rules needed.

---

## Step 1 — Create a Read-Only Service Account

This account gives PathDefend read-only LDAP access. It needs no special privileges.

1. Open **Active Directory Users and Computers** on your domain controller
2. Create a new user account:
   - **Username:** `svc.pathdefend` (or any name you prefer)
   - **Password:** strong password, set to never expire
   - **Uncheck:** User must change password at next logon
3. Do **not** add this account to any admin groups — standard domain user is sufficient
4. Note the account's full UPN: `svc.pathdefend@yourdomain.local`

---

## Step 2 — Install the PathDefend Connector Agent

The Connector Agent is a small Windows service that runs on any domain-joined server. It does not need to run on the Domain Controller itself.

**Requirements for the agent host server:**
- Windows Server 2016 or later
- Domain-joined
- Outbound HTTPS access to `api.pathdefend.com` (port 443)
- Network access to your Domain Controller (port 389 or 636 for LDAPS)

**Installation:**

1. Log in to PathDefend → **Integrations** → **Active Directory (On-Premises)** → **Download Agent**
2. Copy the installer to your server and run it as Administrator
3. The installer registers the agent as a Windows Service named **PathDefend Connector**
4. The service starts automatically and generates a unique **Agent Registration Token** displayed in the installer — copy this token

---

## Step 3 — Configure the Agent

During installation, or by editing `C:\Program Files\PathDefend\connector\config.json` after install:

```json
{
  "agent_token": "YOUR_AGENT_REGISTRATION_TOKEN",
  "domain_controller": "dc01.yourdomain.local",
  "ldap_port": 389,
  "service_account_upn": "svc.pathdefend@yourdomain.local",
  "service_account_password": "YOUR_SERVICE_ACCOUNT_PASSWORD",
  "use_ldaps": false
}
```

> **LDAPS (recommended):** Set `"ldap_port": 636` and `"use_ldaps": true` if your domain has an SSL certificate on the Domain Controller. This encrypts the LDAP connection between the agent and DC.

Restart the PathDefend Connector service after editing:
```
net stop "PathDefend Connector"
net start "PathDefend Connector"
```

---

## Step 4 — Register the Agent in PathDefend

1. **Integrations** → **Active Directory (On-Premises)** → **Connect**
2. Enter the **Agent Registration Token** from Step 2
3. Click **Test Connection** — PathDefend will verify the agent can reach your DC and authenticate
4. Click **Save**

---

## Verify

In **Scans**, look for an **Active Directory** scan entry. Check:
- **Computer count** matches your AD computer objects (ADUC → Computers + any OUs)
- **User count** matches your enabled user accounts
- **High-privilege accounts** — PathDefend flags any user in Domain Admins, Enterprise Admins, or Schema Admins

In the chatbot: *"Which service accounts are Domain Admins?"* — should return a specific list.

---

## What PathDefend Specifically Looks For

| AD finding | Attack path implication |
|-----------|------------------------|
| Service account in Domain Admins | Critical — AP-K12-001 trigger |
| Stale computer accounts (90+ days) | Dead endpoints that may still be accessible |
| Accounts with password not set to expire | Long-lived credentials — higher compromise risk |
| Disabled accounts still in admin groups | Ghost privilege — orphaned access |
| External contractor accounts (`.ext`, `vendor.`) | Third-party access — AP-K12-002 vendor path |

---

## Troubleshooting

| Error | Fix |
|-------|-----|
| `Agent not reachable` | Check Windows Firewall — allow outbound HTTPS on the agent server |
| `LDAP authentication failed` | Re-verify service account UPN and password in config.json |
| `Cannot connect to DC` | Confirm DC hostname resolves from the agent server: `nslookup dc01.yourdomain.local` |
| `0 computers` | Check LDAP search base — agent searches from the domain root by default |
| `Agent service not starting` | Run `eventvwr` on the agent server → Windows Logs → Application → filter by PathDefend |

---

## Also Running Azure AD?

If your district syncs on-prem AD to Azure AD via **Azure AD Connect**, connecting both gives PathDefend the most complete picture:
- On-prem AD: authoritative source for computer objects and legacy service accounts
- Azure AD: cloud-synced users, M365 group memberships, sign-in risk signals

See [Azure AD / Entra ID](./azure-ad.md).
