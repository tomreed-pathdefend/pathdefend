# Connecting Cisco Meraki to PathDefend

**Time:** ~10 minutes
**What PathDefend pulls:** Network traffic flows between devices — which devices can reach which servers, on which ports
**Refresh:** Daily at 3 AM (your local time)

---

## What You'll Get

Meraki is the source of truth for your network topology. PathDefend uses Meraki traffic flow data to detect whether student devices can reach your server VLAN — the flat network misconfiguration that enables AP-K12-004. Without Meraki data, PathDefend can infer risk from vulnerabilities and device types, but it cannot prove the network path is actually open. Meraki makes it definitive.

---

## Prerequisites

- Cisco Meraki Dashboard access with **Organization Admin** role (or Network Admin for a specific network)
- Meraki MX security appliance, MR access points, or MS switches with traffic analytics enabled

---

## Step 1 — Generate a Meraki Dashboard API Key

1. Log in to [dashboard.meraki.com](https://dashboard.meraki.com)
2. Click your name/avatar in the top-right corner → **My profile**
3. Scroll down to **API access** section
4. Click **Generate new API key**
5. Copy the key — it is only shown once

> **Security note:** This API key has the same access level as your account. PathDefend uses it read-only — it cannot modify network configuration, push firewall rules, or change device settings.

---

## Step 2 — Find Your Organization ID

PathDefend needs your Meraki Organization ID to scope its data pull.

**Option A — From the Dashboard URL:**
When you are in your Meraki Dashboard, the URL contains your Organization ID:
```
https://dashboard.meraki.com/o/XXXXXX/manage/...
                                ^^^^^^
                          This is your Org ID
```

**Option B — Using the API:**
```bash
curl -H "X-Cisco-Meraki-API-Key: YOUR_API_KEY" \
  https://api.meraki.com/api/v1/organizations
```
The response lists your organizations with their IDs.

---

## Step 3 — Enable Traffic Analytics (if not already on)

PathDefend needs traffic flow data, which requires traffic analytics to be enabled on your Meraki networks.

1. In Meraki Dashboard → **Network** (select your main network)
2. **Network-wide** → **General**
3. Under **Traffic analysis**, set to **Detailed traffic analysis**
4. **Save**

> If traffic analysis is already enabled, skip this step. Meraki stores up to 30 days of flow history.

---

## Step 4 — Connect in PathDefend

1. **Integrations** → **Cisco Meraki** → **Connect**
2. Enter:
   - **API Key** — from Step 1
   - **Organization ID** — from Step 2
3. **Test Connection** → **Save**

---

## Verify

In **Scans**, look for a **Cisco Meraki** scan. Check the scan result for:
- **Network connections** — each connection is a traffic flow between two devices
- **Attack paths** — AP-K12-004 ("Student Network Reaches Server VLAN") should appear if student-VLAN devices are sending traffic to server-VLAN IPs

In the chatbot: *"Can a student device reach our student records system?"* — if Meraki data is flowing, PathDefend will answer with specific source IPs, destination IPs, and ports.

---

## What PathDefend Specifically Looks For in Meraki Data

| Traffic pattern | Attack path |
|----------------|-------------|
| `10.2.x.x` (student VLAN) → `10.4.x.x` (server VLAN), port 445 (SMB), disposition: allow | **AP-K12-004** — flat network confirmed |
| Vendor VPN IP → SIS server internal IP, port 3389 (RDP) | **AP-K12-002** — vendor pivot path |
| Staff device → Domain Controller, port 88 (Kerberos) | **AP-K12-001** — credential theft path |

PathDefend automatically identifies your VLANs from the Meraki network topology and maps them to student, staff, server, and DMZ zones.

---

## Troubleshooting

| Error | Fix |
|-------|-----|
| `Invalid API key` | Regenerate the key in Meraki Dashboard → My profile |
| `Organization not found` | Re-check the Org ID — it is numeric (e.g., `123456`) |
| `0 network connections` | Traffic analysis may be off — verify Step 3 |
| `No attack paths from Meraki` | Traffic flows exist but no student→server flows detected — this is good news if your network is properly segmented |
| `Rate limited` | Meraki API rate limit is 5 req/sec — PathDefend respects this limit, but heavy concurrent usage may cause temporary throttling |
