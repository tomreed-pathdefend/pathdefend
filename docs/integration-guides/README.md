# PathDefend Integration Guides

Step-by-step setup guides for connecting your existing security tools to PathDefend.
Each integration replaces a manual CSV export with an automatic daily sync.

---

## K-12 Priority Integrations

These are the tools most commonly found in K-12 school districts. Start with the ones you already have.

### Microsoft (one Azure App Registration covers all four)

| Guide | What it adds | Time |
|-------|-------------|------|
| [Defender for Endpoint](./microsoft-defender-endpoint.md) | Windows device inventory, risk scores | 20 min |
| [Intune](./microsoft-intune.md) | MDM-enrolled device inventory | 10 min |
| [Defender Vulnerability Management](./microsoft-defender-vuln.md) | CVE findings per device, KEV flags | 10 min |
| [Defender Alerts](./microsoft-defender-alerts.md) | Active security alerts, MITRE mappings | 10 min |
| [Azure AD / Entra ID](./azure-ad.md) | Staff user directory, admin group memberships | 15 min |

> **Tip:** Create one Azure App Registration and reuse it across all five Microsoft integrations. Each integration just needs an additional API permission added to the same app.

### Google (one service account covers both)

| Guide | What it adds | Time |
|-------|-------------|------|
| [Chrome Management](./google-chrome-management.md) | Chromebook inventory, enrollment status | 20 min |
| [Google Workspace](./google-workspace.md) | Staff user directory, admin accounts | 10 min |

> **Tip:** Set up Chrome Management first — it creates the service account. Google Workspace just adds one more scope to the same account.

### Network & Vulnerability

| Guide | What it adds | Time |
|-------|-------------|------|
| [Cisco Meraki](./cisco-meraki.md) | Network traffic flows, flat network detection | 10 min |
| [Tenable](./tenable.md) | Vulnerability findings, CVSS scores, KEV flags | 10 min |
| [FortiGate](./fortigate.md) | Firewall traffic logs, segmentation evidence | 20 min |

### On-Premises Identity

| Guide | What it adds | Time |
|-------|-------------|------|
| [Active Directory (On-Premises)](./active-directory.md) | Computer objects, user accounts, service account privilege | 25 min |

---

## Recommended Setup Order

If you are connecting multiple tools at once, this order gives you the fastest path to a complete attack graph:

1. **Cisco Meraki** — establishes your network topology first (everything else pins to it)
2. **Defender for Endpoint or Chrome Management** — brings in device inventory
3. **Active Directory or Azure AD** — adds the identity layer
4. **Tenable or Defender Vulnerability Management** — adds vulnerability data
5. **Defender Alerts** — adds active detection signals
6. **Intune, Google Workspace, FortiGate** — fills in remaining gaps

---

## What Happens After You Connect

1. PathDefend runs an initial sync within minutes of connection
2. A new scan entry appears in **Scans** with the integration name
3. PathDefend re-runs K-12 attack path inference on the fresh data
4. Your attack graph updates — new nodes, edges, and paths may appear
5. The chatbot immediately has access to the new data for Q&A

From that point, PathDefend syncs daily. You never need to export or upload again.

---

## Still Using File Upload?

If you are not ready to connect an integration, file upload still works. Export from your tool and upload at **Scans → New Scan**. The same parsers that process integration data also accept manual uploads — there is no difference in what PathDefend detects.
