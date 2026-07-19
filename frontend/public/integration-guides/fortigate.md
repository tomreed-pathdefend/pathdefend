# Connecting FortiGate to PathDefend

**Time:** ~20 minutes
**What PathDefend pulls:** Firewall traffic logs — allowed and denied flows between network segments, source/destination IPs and ports
**Refresh:** Daily at 3 AM (your local time)

---

## What You'll Get

FortiGate is one of the most common firewalls in K-12 — E-Rate eligible hardware with a familiar management interface. PathDefend reads your FortiGate traffic logs to map which network segments can actually reach each other. This is the definitive evidence for flat network attack paths: if student VLANs can reach server VLANs through your FortiGate, PathDefend will detect it from the traffic logs.

---

## Prerequisites

- FortiGate firewall running FortiOS 6.4 or later
- FortiGate management access with **Administrator** profile or custom profile with REST API read access
- Traffic logging enabled on your FortiGate policies (see Step 1)

---

## Step 1 — Confirm Traffic Logging Is Enabled

PathDefend needs traffic logs to see network flows. If logging is disabled on your firewall policies, PathDefend will connect successfully but return no data.

1. Log in to your FortiGate web interface
2. **Policy & Objects** → **Firewall Policy**
3. For each policy you want PathDefend to analyze:
   - Click the policy → **Edit**
   - Enable **Log Allowed Traffic** → set to **All Sessions**
   - Enable **Log Violation Traffic** (optional but recommended)
   - **OK**

> **Tip for K-12:** At minimum, enable logging on policies that govern traffic between your student VLAN and server VLAN. These are the policies that PathDefend needs to detect flat-network conditions.

---

## Step 2 — Create a Read-Only API Admin

FortiGate uses API tokens tied to admin accounts. Create a dedicated read-only admin for PathDefend:

1. **System** → **Administrators** → **Create New** → **Administrator**
2. Fill in:
   - **Username:** `pathdefend`
   - **Password:** strong password
   - **Admin Profile:** `prof_admin` (read-only) or create a custom profile — see below
   - **Trusted Hosts:** enter PathDefend's IP range if you want to restrict access by source IP (optional)
3. Click **OK**

**Custom read-only profile (recommended):**
If you want to create a minimal-permission profile:
1. **System** → **Admin Profiles** → **Create New**
2. Name: `PathDefend Read-Only`
3. Set all categories to **Read** — no Write or Execute permissions
4. Use this profile for the PathDefend admin account

---

## Step 3 — Generate an API Token

1. Log in to FortiGate as the `pathdefend` admin you just created
   *(or as a Super Admin to generate a token on behalf of the pathdefend account)*
2. **System** → **Admin** → **Administrators** → click `pathdefend`
3. In the REST API section, click **Generate**
4. Copy the **API token** — it is shown once

> **Alternative: Generate via CLI**
> ```bash
> config system api-user
>   edit pathdefend
>     set accprofile "prof_admin"
>     set vdom "root"
>     config trusthost
>       edit 1
>         set ipv4-trusthost 0.0.0.0 0.0.0.0   # allow all, or restrict to PathDefend IPs
>       next
>     end
>   next
> end
> execute api-user generate-key pathdefend
> ```

---

## Step 4 — Note Your FortiGate Management IP

PathDefend connects to your FortiGate REST API. You need:
- **FortiGate management IP or hostname** (e.g., `192.168.1.1` or `firewall.yourdomain.edu`)
- **Management port** (default: 443 for HTTPS)

PathDefend's connector must be able to reach this address. If your FortiGate management interface is only accessible on your internal network, you will need the PathDefend Connector Agent — contact PathDefend support.

---

## Step 5 — Connect in PathDefend

1. **Integrations** → **FortiGate** → **Connect**
2. Enter:
   - **Host** — FortiGate management IP or hostname
   - **Port** — 443 (or your management port)
   - **API Token** — from Step 3
3. **Test Connection** → **Save**

---

## Verify

In **Scans**, look for a **FortiGate** scan entry. Check:
- **Network connections** — each connection is a traffic flow from FortiGate logs
- **Attack paths** — if student VLANs are reaching server VLANs through allowed policies, AP-K12-004 will fire

In the chatbot: *"What does lateral movement mean specifically in our network?"* — with FortiGate data loaded, PathDefend will cite specific firewall policy names and traffic flows.

---

## FortiAnalyzer Users

If your district uses **FortiAnalyzer** to centralize logs from multiple FortiGate devices, PathDefend can connect to FortiAnalyzer directly instead:

- The API endpoint differs: FortiAnalyzer uses `/sys/login/user` for token auth
- You will need a FortiAnalyzer admin account with **Restricted_User** or higher role
- Contact PathDefend support for FortiAnalyzer-specific setup

---

## What PathDefend Looks For in FortiGate Logs

| Traffic pattern | Attack path |
|----------------|-------------|
| Student VLAN → Server VLAN, action=accept | **AP-K12-004** — flat network |
| External IP → SIS server (internet-facing), action=accept | **AP-K12-002** — internet exposure |
| Staff device → Domain Controller (LDAP/Kerberos), action=accept | **AP-K12-001** — credential path |
| Any → Any with no firewall rule (implicit deny) | Correct segmentation — no attack path fired |

---

## Troubleshooting

| Error | Fix |
|-------|-----|
| `Connection refused` | Verify management HTTPS is enabled: FortiGate → System → Settings → Allow management from interfaces |
| `Invalid API token` | Regenerate the token in Step 3 |
| `0 network connections` | Traffic logging is disabled on your policies — complete Step 1 |
| `SSL certificate error` | FortiGate uses a self-signed cert by default — PathDefend accepts this but will warn; install a trusted cert on FortiGate for best practice |
| `Admin profile insufficient` | Ensure the pathdefend profile has at least Read access to Log & Report |
