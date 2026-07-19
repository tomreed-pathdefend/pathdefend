# AI Tenant — Architecture

## Design Principle

The AI tenant is a real tenant, not a mock. It uses the same production backend, same APIs, same database, same parsers as any real customer. The only difference is that it is operated by code instead of humans.

This is the only acceptable design. A mocked environment would validate the mock, not the product.

---

## System Diagram

```
┌─────────────────────────────────────────────────────────┐
│                   AI TENANT RUNTIME                      │
│                                                          │
│  ┌──────────────┐  ┌──────────────┐  ┌───────────────┐  │
│  │  IT Admin    │  │   Auditor    │  │     CTO       │  │
│  │   Agent      │  │   Agent      │  │    Agent      │  │
│  └──────┬───────┘  └──────┬───────┘  └──────┬────────┘  │
│         │                 │                  │           │
│  ┌──────┴───────┐  ┌──────┴───────┐          │           │
│  │  Data        │  │  Validation  │          │           │
│  │  Generator   │  │  Engine      │          │           │
│  └──────┬───────┘  └──────┬───────┘          │           │
│         │                 │                  │           │
└─────────┼─────────────────┼──────────────────┼───────────┘
          │                 │                  │
          ▼                 ▼                  ▼
┌─────────────────────────────────────────────────────────┐
│              PATHDEFEND BACKEND (unchanged)              │
│                                                          │
│   POST /scans/upload    GET /scans/    GET /attack-paths │
│   POST /auth/login      GET /scans/{id}                  │
│                                                          │
│   FastAPI + PostgreSQL + Neo4j                           │
└─────────────────────────────────────────────────────────┘
```

---

## Repository Layout

```
ai_tenant/
├── CLAUDE.md                   # This sub-project's agent reference
├── overview.md                 # Goals and principles
├── district-profile.md         # Synthetic district definition
├── agents.md                   # Agent behaviors
├── data.md                     # Data generation plan
├── scenarios.md                # Attack scenarios
├── validation.md               # Auditor validation logic
├── architecture.md             # This document
├── schedule.md                 # Operation schedule
├── roadmap.md                  # Build phases
│
├── src/                        # Implementation (not created until planning complete)
│   ├── agents/
│   │   ├── it_admin.py         # IT Admin agent
│   │   ├── auditor.py          # Auditor agent
│   │   ├── cto.py              # CTO agent
│   │   ├── new_employee.py     # New Employee agent
│   │   ├── attacker.py         # Attacker agent
│   │   └── chaos.py            # Chaos agent
│   ├── generators/
│   │   ├── base_generator.py   # Shared utilities
│   │   ├── district_state.py   # Persistent state management
│   │   ├── weekly_generator.py # Orchestrates all generators
│   │   └── parsers/            # One generator per tool
│   │       ├── defender_generator.py
│   │       ├── tenable_generator.py
│   │       ├── ad_generator.py
│   │       └── ...
│   ├── client/
│   │   └── pathdefend_client.py # HTTP client for PathDefend API
│   ├── runner.py               # Main entrypoint — runs scheduled agents
│   └── config.py               # Backend URL, credentials, tenant ID
│
├── fixtures/
│   └── chaos/                  # Pre-built malformed files for chaos agent
│       ├── malformed_csv.csv
│       ├── empty_file.csv
│       ├── unicode_hostnames.csv
│       └── ...
│
└── logs/                       # Written at runtime (gitignored)
    ├── consecutive_passes.json
    ├── trends.json
    ├── weekly/
    └── events/
```

---

## Tenant Setup

The AI tenant requires one-time setup in the production database before any agents can run.

### 1. Create the tenant in PostgreSQL

```sql
INSERT INTO tenants (id, name, plan, created_at)
VALUES ('tenant-ai-lakewood', 'Lakewood Unified School District', 'pro', NOW());
```

### 2. Create the IT Admin user in Cognito

```
Username: jsmith@lusd.local
Password: [stored in SSM /pathdefend/ai-tenant/it-admin-password]
Custom attribute: custom:tenant_id = tenant-ai-lakewood
Role: admin
```

### 3. Create the CTO user in Cognito

```
Username: msantos@lusd.local
Password: [stored in SSM /pathdefend/ai-tenant/cto-password]
Custom attribute: custom:tenant_id = tenant-ai-lakewood
Role: viewer
```

### 4. Seed the tenant in config

```python
# ai_tenant/src/config.py
TENANT_ID = "tenant-ai-lakewood"
IT_ADMIN_EMAIL = "jsmith@lusd.local"
CTO_EMAIL = "msantos@lusd.local"
BACKEND_URL = "https://api.pathdefend.com"
```

**Never use localhost or staging.** The AI tenant runs against production. This is intentional — it validates production, not a separate environment.

---

## Agent Runtime

### Scheduling

Agents run on a fixed schedule using a simple Python scheduler (APScheduler or cron):

```python
# runner.py
scheduler.add_job(it_admin_agent.run, 'cron', day_of_week='mon', hour=9, minute=0)
scheduler.add_job(auditor_agent.run, 'cron', day_of_week='mon', hour=10, minute=30)
scheduler.add_job(cto_agent.run, 'cron', day_of_week='mon', hour=14, minute=0,
                  trigger_args={'day': '1'})  # first Monday of month
scheduler.add_job(new_employee_agent.run, 'interval', weeks=2)
# Attacker and chaos run randomly — triggered manually or via probability check
```

### Where It Runs

The AI tenant runner is a lightweight Python process. It can run:
- **Locally** during development (developer's machine)
- **On a small EC2 instance** for continuous production operation (~$5-10/month on t3.micro)
- **As a Lambda function** triggered by EventBridge rules (cheapest for infrequent schedules)

Recommended: Lambda + EventBridge for Phase 1 (cost-effective, no maintenance). Migrate to EC2 only if execution time exceeds Lambda limits.

---

## PathDefend Client

All agents share a thin HTTP client that wraps the PathDefend API:

```python
# client/pathdefend_client.py

class PathDefendClient:
    def __init__(self, base_url: str, email: str, password: str):
        self.base_url = base_url
        self.token = self._login(email, password)

    def _login(self, email, password) -> str:
        """Authenticate via Cognito, return ID token."""
        ...

    def upload_scan(self, name: str, parser_slug: str, file_content: str,
                    filename: str) -> dict:
        """POST /scans/upload — returns scan record."""
        ...

    def get_scan(self, scan_id: str) -> dict:
        """GET /scans/{id} — returns scan record."""
        ...

    def list_scans(self) -> list[dict]:
        """GET /scans/ — returns all scans for tenant."""
        ...

    def wait_for_completion(self, scan_id: str, timeout: int = 120) -> dict:
        """Poll GET /scans/{id} until status=completed or timeout."""
        ...
```

---

## Data Generator Design

The data generator is deterministic given a week number — same week number always produces the same base data, with variation applied on top:

```python
# generators/weekly_generator.py

class WeeklyGenerator:
    def __init__(self, week: str, state: DistrictState):
        self.week = week          # e.g. "2026-W27"
        self.state = state        # loaded from district_state.json
        self.seed = hash(week)    # deterministic random seed

    def generate_all(self) -> dict[str, str]:
        """Generate all weekly export files. Returns {filename: content}."""
        return {
            "defender_devices.csv": self._gen_defender(),
            "tenable_vulns.csv": self._gen_tenable(),
            "ad_computers.csv": self._gen_ad_computers(),
            "ad_users.csv": self._gen_ad_users(),
            "meraki_traffic.csv": self._gen_meraki(),
            ...
        }
```

**Determinism is important:** If the auditor needs to re-run validation for a past week, the same data can be regenerated from the week number.

---

## Neo4j Direct Access (Auditor Only)

The auditor agent connects directly to Neo4j for graph integrity checks — the API alone is not sufficient to verify internal graph state.

```python
# agents/auditor.py
from neo4j import GraphDatabase

driver = GraphDatabase.driver(NEO4J_URL, auth=(NEO4J_USER, NEO4J_PASS))

def check_sis_server_internet_facing(tenant_id: str) -> bool:
    with driver.session() as session:
        result = session.run(
            "MATCH (n:Asset {name: 'sis-server.lusd.local', tenant_id: $tid}) "
            "RETURN n.internet_facing AS val",
            tid=tenant_id
        )
        record = result.single()
        return record and record["val"] is True
```

Neo4j credentials stored in SSM: `/pathdefend/ai-tenant/neo4j-password`

---

## Logging

All agent activity is written to structured JSON logs:

```json
{
  "timestamp": "2026-07-07T09:14:22Z",
  "agent": "it_admin",
  "week": "2026-W28",
  "action": "upload_scan",
  "parser": "defender_endpoint",
  "scan_id": "abc-123",
  "status": "completed",
  "assets_discovered": 592,
  "attack_paths_found": 4,
  "risk_score": 10.0,
  "duration_seconds": 12.4,
  "result": "PASS"
}
```

Logs are written locally and optionally shipped to CloudWatch Logs for persistence.

---

## Security Considerations

- AI tenant credentials stored in AWS SSM SecureString — never in code or config files
- AI tenant is a real tenant — it consumes real infrastructure resources
- Neo4j data for the AI tenant is isolated by `tenant_id = "tenant-ai-lakewood"`
- The AI tenant should be excluded from any billing/usage analytics shown to the product team (filter by tenant_id)
- The IT Admin agent's Cognito account should have MFA disabled (it's a service account) — document this exception explicitly
