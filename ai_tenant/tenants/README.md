# AI Tenant Districts

Each subdirectory is one synthetic school district operating as a real PathDefend tenant.

## Directory Structure

```
tenants/
├── lakewood/                       ← Lakewood Unified School District
│   ├── profile.json                ← District definition (see below)
│   ├── district_state/
│   │   ├── current.json            ← Live district state (devices, vulns, users)
│   │   └── changelog/              ← Daily event logs (YYYY-MM-DD.jsonl)
│   └── logs/
│       ├── consecutive_passes.json ← Weekly audit pass counter
│       ├── audit_log.jsonl         ← Full audit history
│       └── upload_log.jsonl        ← Upload history
│
└── westridge/                      ← (future) Westridge Unified School District
    ├── profile.json
    ├── district_state/
    └── logs/
```

## `profile.json` Schema

Every field is required unless marked optional.

```json
{
  "tenant_id":      "tenant-ai-lakewood",       // Must match DB record
  "tenant_name":    "Lakewood Unified School District",
  "it_admin_email": "jsmith@lusd.local",         // Cognito username for IT Admin
  "cto_email":      "msantos@lusd.local",        // Cognito username for CTO/viewer
  "domain":         "lusd.local",                // Internal FQDN domain
  "student_domain": "lusd.edu",                  // Staff/student email domain

  "network_zones": {
    "staff":   "10.1",   // Staff VLAN prefix (generates 10.1.x.x IPs)
    "student": "10.2",
    "dmz":     "10.3",
    "server":  "10.4",
    "iot":     "10.5",
    "mgmt":    "10.0"
  },

  "initial_counts": {
    "windows_endpoints": 580,   // # of Windows PCs generated on first run
    "chromebooks":       1400,
    "staff_users":       420
  },

  "tool_stack": [               // Which parsers this district runs (order = upload order)
    "defender_endpoint",
    "tenable",
    "active_directory",         // Expands to 2 uploads: computers + users
    "cisco_meraki",
    "defender_vuln",
    "defender_alerts"
  ],

  "expected_attack_paths": [    // Auditor checks all of these must be present after upload
    "AP-K12-001",
    "AP-K12-002",
    "AP-K12-003",
    "AP-K12-004"
  ],

  "permanent_servers":        [ ... ],   // Always in graph — never removed by daily engine
  "permanent_vulnerabilities": [ ... ],  // Always in Tenable output — never patched
  "permanent_users":           [ ... ]   // Always in AD export — never disabled
}
```

## Adding a New Tenant

### 1. Create the directory and profile

```bash
mkdir -p tenants/westridge/{district_state/changelog,logs}
# Write tenants/westridge/profile.json (copy lakewood as template, change values)
```

### 2. Add credentials to `.env`

```bash
AI_TENANT_WESTRIDGE_IT_ADMIN_EMAIL=...
AI_TENANT_WESTRIDGE_IT_ADMIN_PASSWORD=...
AI_TENANT_WESTRIDGE_CTO_EMAIL=...
AI_TENANT_WESTRIDGE_CTO_PASSWORD=...
```

### 3. Seed the tenant

```bash
python setup/seed_tenant.py --tenant westridge
```

This creates the Cognito users and PathDefend tenant record. Update `profile.json` with the returned `tenant_id`.

### 4. Run the first weekly cycle

```bash
python -m src.runner weekly --tenant westridge
```

### 5. Run all tenants together

```bash
python -m src.runner weekly --all
python -m src.runner status --all
```

## Registered Tenants

| Slug | District | Tool Stack | Status |
|------|----------|------------|--------|
| `lakewood` | Lakewood Unified School District | Defender + Tenable + AD + Meraki | Active |
| `westridge` | Westridge Unified School District | CrowdStrike + Qualys + Okta + Jamf + Meraki | Active |

## tool_stack Values

Valid slugs (must match backend `PARSER_REGISTRY` keys):

| Slug | Data Type | Generator |
|------|-----------|-----------|
| `defender_endpoint` | Assets | `defender_generator.py` |
| `tenable` | Vulnerabilities | `tenable_generator.py` |
| `active_directory` | Assets + Identity | `ad_generator.py` (expands to 2 uploads) |
| `cisco_meraki` | Connections | `meraki_generator.py` (tenant-aware: server IPs from state) |
| `defender_vuln` | Vulnerabilities | `defender_vuln_generator.py` |
| `defender_alerts` | Alerts | `defender_alerts_generator.py` |
| `crowdstrike` | Assets | `crowdstrike_generator.py` |
| `qualys` | Vulnerabilities | `qualys_generator.py` |
| `okta` | Identity | `okta_generator.py` |
| `jamf` | Assets (Mac) | `jamf_generator.py` |

To add support for a new tool:
1. Write a generator in `src/generators/parsers/`
2. Register it in `_GENERATOR_MAP` in `weekly_generator.py`
3. Add the slug to the tenant's `tool_stack` in `profile.json`
