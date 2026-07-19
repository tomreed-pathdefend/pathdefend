# Architecture

## Overview

PathDefend is a **cloud-native attack path intelligence platform** built specifically for K-12 school districts and SMBs. Customers upload security tool exports (CSV/JSON) from the tools they already have — Defender, CrowdStrike, Tenable, FortiGate, Active Directory, and 38 others — and PathDefend stitches them into a single Neo4j attack graph that shows exactly how an attacker can move across their environment.

**No new agents to deploy. No rip-and-replace. Works with what customers already have.**

### Strategic Context

PathDefend is defensible because no single security vendor can do this neutrally. CrowdStrike, Microsoft, and Palo Alto all have attack path features — but only within their own data silo. A real K-12 attack crosses tool boundaries: Google MDM → Microsoft Defender → FortiGate → Active Directory → PowerSchool SIS. PathDefend stitches cross-vendor telemetry because it has no incentive to hide the gaps where a competitor's tool sits.

**Three-phase strategy:**
- **Phase 1 — Own K-12.** K-12-specific templates, reporting for superintendents/school boards, SLCGP/E-Rate grant alignment.
- **Phase 2 — Build the platform.** 100+ parsers, attack-path ontology, AI recommendations, normalization layer.
- **Phase 3 — Expand horizontally.** Healthcare, local government, manufacturing, higher education.

---

## System Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                    PathDefend Cloud (AWS us-west-2)              │
│                                                                 │
│  Internet                                                       │
│     │                                                           │
│     ├─ ALB (HTTPS 443) → Frontend ECS Fargate (port 3000)       │
│     │                    https://app.pathdefend.com             │
│     │                                                           │
│     └─ ALB (HTTPS 443) → Backend ECS Fargate (port 8000)        │
│                          https://api.pathdefend.com             │
│                                  │                              │
│                    ┌─────────────┴──────────────┐               │
│                    ▼                            ▼               │
│             RDS PostgreSQL 16            Neo4j EC2 (t3.medium)  │
│             (t3.micro, isolated)         (private, port 7687)   │
│                                                                 │
│  Cognito User Pool ──── Pre Sign-up Lambda (blocks personal     │
│      │                                         email domains)   │
│      └────────────── Post Confirmation Lambda → /auth/provision │
│                                                                 │
│  SQS Queue (pathdefend-scan-jobs)                               │
│      └──────────────────── Scan Worker Lambda (Docker)          │
│                            (simulator — not a real scanner)     │
└─────────────────────────────────────────────────────────────────┘
```

**AWS Account:** `419869272877`
**Region:** `us-west-2`
**Domains:** `https://app.pathdefend.com` (frontend), `https://api.pathdefend.com` (backend)

---

## Cloud Infrastructure Stacks

Six CDK stacks deployed in dependency order:

| Stack | Key Resources | Depends On |
|-------|--------------|------------|
| `PathDefendNetworking` | VPC, subnets, security groups | — |
| `PathDefendData` | RDS PostgreSQL 16, Neo4j EC2 | Networking |
| `PathDefendAuth` | Cognito User Pool, Lambda triggers | Networking |
| `PathDefendQueue` | SQS queue + DLQ, Scan Worker Lambda | Data, Networking |
| `PathDefendCompute` | ECS Fargate backend + ALB | Queue, Auth |
| `PathDefendFrontend` | ECS Fargate frontend + ALB | Networking, Compute |

Deploy: `cd infrastructure && source .venv/bin/activate && cdk deploy --all`

### PathDefendNetworking

| Resource | Config |
|----------|--------|
| VPC | 2 AZs, 1 NAT gateway |
| Public subnets | `/24` — ALB (internet-facing) |
| Private subnets | `/24` — ECS Fargate, Neo4j EC2, Lambda (NAT egress) |
| Isolated subnets | `/24` — RDS (no internet access at all) |
| ALB SG | Inbound 80, 443 from 0.0.0.0/0 |
| Backend SG | Inbound 8000 from ALB SG only |
| RDS SG | Inbound 5432 from Backend SG only |
| Neo4j SG | Inbound 7687 (Bolt) + 7474 (HTTP) from Backend SG only |

Security group rules use `CfnSecurityGroupIngress` (L1 construct) to avoid cross-stack circular dependency issues.

### PathDefendData

**RDS PostgreSQL 16** — application database

| Setting | Value |
|---------|-------|
| Instance | `t3.micro`, 20GB auto-scaling to 100GB |
| Subnet | Isolated (no internet access) |
| Credentials | Auto-generated in Secrets Manager (`pathdefend_admin`) |
| Backup | 7-day retention |
| Multi-AZ | No |

**Neo4j EC2** — attack graph database

| Setting | Value |
|---------|-------|
| Instance | `t3.medium`, 50GB EBS |
| AMI | Ubuntu 22.04 |
| Subnet | Private with egress |
| Edition | Community Edition |
| Private IP | `10.0.2.14` (internal DNS: `ip-10-0-2-14.us-west-2.compute.internal`) |
| Password | Secrets Manager: `pathdefend/neo4j-password` |

### PathDefendAuth

**Cognito User Pool** (`pathdefend-users`)

| Setting | Value |
|---------|-------|
| Sign-in | Email only |
| Password policy | 12+ chars, upper + lower + digit + symbol |
| MFA | Optional TOTP |
| Custom attributes | `tenant_id` (immutable), `role`, `company_name` |
| App client | `USER_PASSWORD` + `USER_SRP` auth flows |
| Access token validity | 1 hour |
| Refresh token validity | 30 days |
| IDs | Pool: `us-west-2_l5TUKDy6P`, Client: `6i8586pad0o5p8f6vkdrt18m0j` |

**Lambda Triggers:**

| Trigger | Purpose |
|---------|---------|
| Pre Sign-up | Blocks ~20 personal email domains (gmail.com, yahoo.com, etc.) |
| Post Confirmation | Provisions tenant — creates Tenant + TenantMember(owner) in RDS, sets `custom:tenant_id` via Cognito AdminUpdateUserAttributes |

### PathDefendQueue

**SQS Queue** (`pathdefend-scan-jobs`): 360s visibility timeout, DLQ with 3 retries + 14-day retention.

**Scan Worker Lambda** (`pathdefend-scan-worker`): Docker image (Python 3.12), 512MB, 300s timeout, SQS trigger batch=1 max-concurrency=5. Currently a **simulator** — generates randomized synthetic scan results. No real cloud scanning is implemented.

### PathDefendCompute

**ECS Fargate — Backend** (`pathdefend-backend`): 512 CPU / 1024MB, port 8000, health check `GET /health`, deployment circuit breaker with rollback.

Task role grants:
- Read DB secret + Neo4j secret from Secrets Manager
- `cognito-idp:AdminGetUser`, `ListUsers`, `AdminUpdateUserAttributes`, `AdminCreateUser`
- `sqs:SendMessage` on scan jobs queue
- `AmazonSSMReadOnlyAccess` (for SSM parameter reads)
- Read: `/pathdefend/agent-api-key`, `/pathdefend/provision-secret`, `/pathdefend/anthropic-api-key` from SSM

### PathDefendFrontend

**ECS Fargate — Frontend** (`pathdefend-frontend`): 512 CPU / 1024MB, port 3000, health check `GET /`.

`NEXT_PUBLIC_*` env vars are baked into the Docker image at build time via `--build-arg`. Changing them requires a full image rebuild and CDK redeploy.

---

## Data Flow

### File Upload Scan (primary flow)

```
1. User: POST /api/v1/scans/upload
         multipart: name + file (CSV/JSON) + parser_slug (optional)

2. Backend:
   a. Auto-detect parser from file content (or use explicit parser_slug)
   b. parser.parse(content, fmt) → ParseResult
      - assets: list[CanonicalAsset]
      - vulns:  list[CanonicalVuln]
      - alerts: list[CanonicalAlert]
      - connections: list[CanonicalConnection]
      - errors: list[str]
   c. Build vuln_index: raw_asset_id → (max_cvss, has_cve)
   d. Clear stale Neo4j nodes for this scan_id (idempotent on retry)
   e. CREATE (:Asset {...}) in Neo4j for each canonical asset
   f. MERGE (a)-[:CAN_REACH]->(b) for each canonical connection
   g. infer_k12_attack_paths(assets, vuln_index) → attack paths
   h. risk_score_from_paths(paths) → 0.0–10.0
   i. INSERT Scan(status=completed, result_summary={...}) in RDS

3. User: GET /api/v1/attack-paths/{scan_id}
   a. Cypher query: internet_facing nodes → critical nodes, max 6 hops
   b. Traverses: CAN_REACH, HAS_ROLE, EXPOSES, TRIGGERS edges
   c. Returns nodes + edges + scored paths
```

### Template Load Flow

```
User: POST /api/v1/templates/{id}/load
  → stub endpoint — returns 200 but does not yet write to Neo4j
  → (Phase 2: will instantiate template graph into tenant namespace)
```

### Auth Provisioning Flow

```
1. User registers on /register → Cognito sign-up
2. User confirms email → Cognito fires Post Confirmation Lambda
3. Lambda checks tenant_members for invited row (email, status=invited)
   ├── Invited user path:
   │     → set custom:tenant_id from existing invited row
   │     → update tenant_members: user_sub=sub, status=active
   └── New owner path:
         → POST /api/v1/auth/provision (X-Provision-Secret header)
         → Backend creates Tenant + TenantMember(role=owner)
         → Calls Cognito AdminUpdateUserAttributes: custom:tenant_id=tenant.id
4. User's next login: ID token carries custom:tenant_id
```

---

## Auth Architecture

```
Cognito User Pool (us-west-2_l5TUKDy6P)
  ├── Pre Sign-up Lambda       → blocks personal email domains
  ├── Post Confirmation Lambda → provisions tenant after email verify
  └── App Client               → USER_PASSWORD + USER_SRP auth flows
        access_token_validity  = 1 hour
        refresh_token_validity = 30 days

Frontend: stores and sends ID token (not access token)
  → custom:tenant_id only appears in ID token payload
  → stored as localStorage["access_token"] (historical naming)
  → sent as: Authorization: Bearer <id_token>
```

### JWT Validation (backend)

```
1. Fetch JWKS from Cognito (cached in-memory — no TTL)
2. Verify RS256 signature
3. Check token expiry
4. Verify token_use = "id" or "access"
5. Extract sub + custom:tenant_id from payload
6. Query tenant_members WHERE user_sub=sub → get role + status
7. Enforce role requirement per endpoint (raise 403 if insufficient)
```

### Auth Dependency Chain (FastAPI)

```python
get_current_user()        # verifies JWT, returns payload
  └── get_current_member()  # queries tenant_members, returns TenantMember
        └── require_analyst()  # role check factory (analyst | admin | owner)
        └── require_admin()    # role check factory (admin | owner)
        └── require_owner()    # role check factory (owner only)
```

---

## RBAC — Role-Based Access Control

Roles are stored in RDS (`tenant_members.role`), not in Cognito. Role checks always query RDS.

| Role | Who | Permissions |
|------|-----|-------------|
| `owner` | Registrant | Full access including member management, role changes, member removal |
| `admin` | Promoted by owner | Full access except role changes and member removal |
| `analyst` | Invited security member | Run scans, view results and attack paths |
| `viewer` | Read-only stakeholder | View completed scan results only |

### Permission Matrix

| Action | owner | admin | analyst | viewer |
|--------|:-----:|:-----:|:-------:|:------:|
| View scan results | ✓ | ✓ | ✓ | ✓ |
| View attack paths | ✓ | ✓ | ✓ | ✗ |
| Create / run scans | ✓ | ✓ | ✓ | ✗ |
| Delete scans | ✓ | ✓ | ✗ | ✗ |
| Load industry templates | ✓ | ✓ | ✗ | ✗ |
| View / invite members | ✓ | ✓ | ✗ | ✗ |
| Change member roles | ✓ | ✗ | ✗ | ✗ |
| Remove members | ✓ | ✗ | ✗ | ✗ |
| Transfer ownership | ✓ | ✗ | ✗ | ✗ |

See [`docs/rbac.md`](rbac.md) for the full model, invitation flow, and status transitions.

---

## Data Models (PostgreSQL)

All tables live in RDS PostgreSQL 16. Managed by Alembic migrations.

### `tenants`

| Column | Type | Notes |
|--------|------|-------|
| `id` | UUID | Primary key |
| `name` | str | Company/district name |
| `slug` | str | URL-safe unique identifier |
| `owner_sub` | str | Cognito sub of account owner (denormalized fast-path) |
| `plan` | enum | `free \| pro \| enterprise` |
| `created_at` | datetime | |

### `tenant_members`

| Column | Type | Notes |
|--------|------|-------|
| `id` | UUID | Primary key |
| `tenant_id` | UUID | FK → tenants |
| `user_sub` | str | Cognito sub — unique per tenant |
| `email` | str | Used for invitations before Cognito account exists |
| `role` | enum | `owner \| admin \| analyst \| viewer` |
| `invited_by` | str | sub of inviter (null for owner) |
| `status` | enum | `active \| invited \| suspended` |
| `created_at` | datetime | |

### `scans`

| Column | Type | Notes |
|--------|------|-------|
| `id` | UUID | Primary key |
| `tenant_id` | UUID | FK → tenants |
| `name` | str | Display name |
| `provider` | str | `upload` (file-upload scans only in Phase 1) |
| `status` | enum | `pending \| running \| completed \| failed` |
| `config` | JSONB | Parser slug + filename |
| `result_summary` | JSONB | assets_discovered, attack_paths_found, risk_score, parse_errors, attack_paths[] |
| `created_at` | datetime | |
| `started_at` | datetime | |
| `completed_at` | datetime | |

### `industry_templates`

| Column | Type | Notes |
|--------|------|-------|
| `id` | UUID | Primary key |
| `name` | str | Template display name |
| `industry` | str | `k12 \| healthcare \| finance \| manufacturing \| retail \| government` |
| `description` | str | |
| `graph_definition` | JSONB | Nodes + edges |
| `attack_paths` | JSONB | Pre-defined paths with MITRE techniques |
| `compliance_frameworks` | ARRAY | e.g. `["CIPA", "FERPA"]` |
| `node_count` / `edge_count` / `path_count` | int | |
| `is_public` | bool | Visible without auth |

### `chat_conversations`

| Column | Type | Notes |
|--------|------|-------|
| `id` | UUID | Primary key |
| `tenant_id` | UUID | FK → tenants |
| `user_sub` | str | Cognito sub of conversation owner |
| `title` | str | Auto-generated from first message |
| `created_at` / `updated_at` | datetime | |

### `chat_messages`

| Column | Type | Notes |
|--------|------|-------|
| `id` | UUID | Primary key |
| `conversation_id` | UUID | FK → chat_conversations |
| `role` | enum | `user \| assistant` |
| `content` | text | Message content |
| `user_sub` | str | null for assistant messages |
| `user_email` | str | null for assistant messages |
| `created_at` | datetime | |

### `knowledge_packages`

| Column | Type | Notes |
|--------|------|-------|
| `id` | UUID | Primary key |
| `name` | str | Package name |
| `content` | text | Markdown/text knowledge content |
| `package_type` | str | `k12 \| general \| compliance` |
| `is_active` | bool | Whether injected into AI context |
| `created_at` | datetime | |

---

## Neo4j Graph Schema

**All nodes and edges are scoped by `scan_id` + `tenant_id`.**

### Node: `:Asset`

```cypher
(:Asset {
    id,             // "{scan_id}_{raw_asset_id}"
    scan_id,        // UUID of the scan
    tenant_id,      // UUID of the tenant
    type,           // Endpoint | Server | OT | Identity | ...
    name,           // raw asset identifier
    internet_facing,  // bool — entry point for path traversal
    critical,         // bool — target for path traversal
    severity,         // critical | high | medium | low
    cvss_score,       // float 0.0–10.0
    has_cve,          // bool
    provider,         // parser PRODUCT_SLUG (e.g. "defender_endpoint")
    metadata          // JSON string with additional context
})
```

### Edge Types

| Type | Semantics |
|------|-----------|
| `CAN_REACH` | Network-level reachability (from traffic logs / firewall rules) |
| `HAS_ROLE` | Identity relationship (user has role on system) |
| `EXPOSES` | Asset exposes a vulnerability or service |
| `TRIGGERS` | Alert/event links to an asset |

### Attack Path Query Logic

```cypher
MATCH path = (entry:Asset)-[:CAN_REACH|HAS_ROLE|EXPOSES|TRIGGERS*1..6]->(target:Asset)
WHERE entry.internet_facing = true
  AND target.critical = true
  AND entry.scan_id = $scan_id
  AND entry.tenant_id = $tenant_id
RETURN path
```

Entry points: `internet_facing = true`. Targets: `critical = true`. Max hops: 6.

---

## API Endpoints

**Base URL:** `https://api.pathdefend.com/api/v1/`
**Auth:** `Authorization: Bearer <cognito_id_token>` (all except provision + public templates)

### Auth

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/auth/provision` | `X-Provision-Secret` | Called by Post Confirmation Lambda. Creates Tenant + TenantMember(owner) in RDS, sets Cognito custom:tenant_id. |

### Scans

| Method | Path | Min Role | Description |
|--------|------|----------|-------------|
| GET | `/scans/` | analyst | List all scans for the tenant |
| POST | `/scans/upload` | analyst | Upload a file (CSV/JSON), parse, seed Neo4j, return completed Scan |
| GET | `/scans/history` | analyst | Weekly aggregated data for last N weeks (default 13) |
| GET | `/scans/{id}` | analyst | Get a specific scan |
| DELETE | `/scans/{id}` | admin | Delete scan + all Neo4j nodes for that scan |
| POST | `/scans/seed-trends` | analyst | DEV ONLY — insert 13 weeks of synthetic scan data |

### Attack Paths

| Method | Path | Min Role | Description |
|--------|------|----------|-------------|
| GET | `/attack-paths/{scan_id}` | analyst | Full attack graph — nodes, edges, scored paths |
| GET | `/attack-paths/blast-radius/{node_id}` | analyst | All assets reachable from a compromised node |

### Templates

| Method | Path | Min Role | Description |
|--------|------|----------|-------------|
| GET | `/templates/` | public | List all public industry templates |
| GET | `/templates/industries` | public | List available industry names |
| GET | `/templates/{id}` | public | Get a specific template |
| POST | `/templates/{id}/load` | admin | Load template into tenant graph (stub — Phase 2) |

### Members

| Method | Path | Min Role | Description |
|--------|------|----------|-------------|
| GET | `/members/` | admin | List all members of the tenant |
| POST | `/members/invite` | admin | Invite by email + role — creates invited row, sends Cognito invite email |
| PATCH | `/members/{id}/role` | owner | Change a member's role |
| DELETE | `/members/{id}` | owner | Remove a member from the tenant |

### Chat (AI Security Advisor)

| Method | Path | Min Role | Description |
|--------|------|----------|-------------|
| GET | `/chat/` | analyst | List all conversations for the current user |
| POST | `/chat/` | analyst | Create a new conversation |
| GET | `/chat/{id}/messages` | analyst | Get all messages in a conversation |
| POST | `/chat/{id}/messages` | analyst | Send a message — streams Claude response via SSE |
| DELETE | `/chat/{id}` | analyst | Delete a conversation and all its messages |

See [`docs/api.md`](api.md) for request/response shapes.

---

## Parser Pipeline

**41 parsers** across 5 categories. All parsers implement `BaseParser` in `backend/app/parsers/`.

```
UploadedFile → BaseParser.parse(content, fmt) → ParseResult
                                                  ├── assets:      list[CanonicalAsset]
                                                  ├── vulns:       list[CanonicalVuln]
                                                  ├── alerts:      list[CanonicalAlert]
                                                  ├── connections: list[CanonicalConnection]
                                                  └── errors:      list[str]
```

**Auto-detection:** `auto_detect(content, fmt)` scores all parsers against the file headers and returns the best match above 0.5 confidence. If no match, upload endpoint returns 422 — user must specify `parser_slug` manually.

### Parser Categories

| Category | Count | Output Type | Examples |
|----------|-------|-------------|---------|
| Assets | 12 | CanonicalAsset | Defender Endpoint, CrowdStrike, SentinelOne, Jamf, Intune, Chrome Management |
| Vulnerabilities | 4 | CanonicalVuln | Tenable, Qualys, Rapid7, Defender Vuln Mgmt |
| Alerts | 5 | CanonicalAlert | Defender Alerts, CrowdStrike Detections, Sentinel, Splunk, Cortex XDR Alerts |
| Identity | 5 | CanonicalAsset + CanonicalConnection | Active Directory, Azure AD, Okta, Cisco ISE, Google Workspace |
| Network | 15 | CanonicalConnection | Panorama, FortiGate, Meraki, VPC Flow, Defender Network, Windows Event Log, Okta Syslog |

### Vendor Coverage

Microsoft (6), CrowdStrike (3), Palo Alto (4), SentinelOne (2), Carbon Black (2), Tenable (1), Qualys (1), Rapid7 (1), Okta (2), Cisco (2), Google (2), Jamf (1), Fortinet (1), SonicWall (1), Ubiquiti (1), AWS (2), Azure (2), GCP (1)

See [`docs/parsers.md`](parsers.md) for all 41 slugs, field mappings, and how to add a new parser.

---

## Chatbot — AI Security Advisor

**Feature:** Conversational AI assistant that answers security questions in the context of the tenant's scan data.

**Architecture:**
- Frontend: `/chatbot` page — conversation list sidebar + message thread + streaming input
- Backend: `/api/v1/chat/` endpoints — conversation + message CRUD
- AI: Claude (`claude-sonnet-4-6`) via Anthropic API — streaming responses via SSE
- Context injection: Knowledge packages (K-12 attack patterns, MITRE techniques, compliance frameworks) injected as system prompt context

**Message flow:**
```
User message → POST /chat/{id}/messages
  → Load conversation history from RDS
  → Load active knowledge_packages from RDS
  → Build system prompt (security advisor persona + K-12 context + knowledge)
  → Stream Claude response via Anthropic API
  → SSE stream to frontend (text/event-stream)
  → On completion: persist assistant message to chat_messages
```

**Env var:** `ANTHROPIC_API_KEY` — injected from SSM `/pathdefend/anthropic-api-key` as ECS secret.

---

## Industry Templates

Pre-built attack graphs for customers with no existing security tooling.

**Seeded templates (5 public):**
- Healthcare (HIPAA, HITECH)
- Finance (PCI-DSS, SOX)
- Manufacturing (ICS/OT)
- Retail (PCI-DSS)
- Government (NIST 800-53)

K-12 template is the primary Phase 1 template (PowerSchool breach attack path pre-built).

Templates define `graph_definition` (nodes + edges) and `attack_paths` (MITRE technique chains). Template load endpoint (`POST /templates/{id}/load`) is a stub — Phase 2 will instantiate the template graph into the tenant's Neo4j namespace.

---

## Frontend

**Framework:** Next.js (App Router), TypeScript, Tailwind CSS v4
**Hosted:** `https://app.pathdefend.com` (ECS Fargate + ALB)
**API client:** `frontend/lib/api.ts` — typed fetch wrapper, auto-attaches Bearer token

### Pages

| Route | Status | Description |
|-------|--------|-------------|
| `/` | ✓ | Landing page — hero, features, industry chips, pricing |
| `/login` | ✓ | Email + password → Cognito → dashboard |
| `/register` | ✓ | Company + work email + password → /verify |
| `/dashboard` | ✓ | 4 stat cards + recent scans + weekly trend chart + attack paths |
| `/scans` | ✓ | Scan table, "New Scan" modal (file upload + parser select) |
| `/scans/[id]` | ✓ | Risk score, vuln breakdown, asset breakdown, attack paths list |
| `/attack-paths` | ✓ | Scan selector, severity filter, list/graph toggle, path detail |
| `/templates` | ✓ | Industry template cards (live API) |
| `/chatbot` | ✓ | AI security advisor — conversation list + streaming chat |
| `/settings` | ✗ | UI scaffolding only — not wired to API |

Auth guard: `app/(dashboard)/layout.tsx` — checks localStorage for `access_token`, redirects to `/login` if missing.

### Design System

Dark theme with Tailwind CSS v4 custom properties:

```css
--background:  #0a0f1e   /* page background */
--surface:     #111827   /* card / panel */
--surface-2:   #1f2937   /* elevated surface */
--accent:      #3b82f6   /* blue — primary actions */
--danger:      #ef4444
--warning:     #f59e0b
--success:     #10b981
```

### AttackGraph Component

`components/graph/AttackGraph.tsx` — Canvas force-directed graph (`react-force-graph-2d`).
- Node color encodes asset type (EC2=blue, RDS=red, S3=amber, Lambda=purple, IAM=green)
- Node size encodes criticality (critical assets larger)
- Severity ring color around each node
- Internet-facing assets have a white dot indicator
- Selected path highlights in full color; other nodes dim
- `HAS_ROLE` edges render as dashed lines

---

## AI Tenant — Continuous Validation

Before accepting paying customers, PathDefend must demonstrate continuous correct operation via a **synthetic K-12 school district** (Lakewood Unified School District) that acts as a real tenant, operated 100% by AI agents.

**Purpose:** Catch regressions in scan upload, Neo4j graph traversal, or attack path detection before a customer sees them.

**Key facts:**
- Tenant ID: `tenant-ai-lakewood` (reserved, never reassigned)
- 580 Windows endpoints, 6 servers, 1,400 Chromebooks, 420 staff users
- CVE-2023-46604 (CVSS 9.8) permanently on SIS server — guarantees K-12 attack paths fire every week
- Flat network topology (student VLAN → server VLAN port 445 open) — permanent misconfiguration

**Weekly audit loop:**
```
1. Generate 5 CSV scan files from current district state
   (Defender, Tenable, AD computers, AD users, Meraki traffic)
2. Upload each via POST /api/v1/scans/upload
3. Validate:
   Layer 1 — all 5 scans completed, zero parse errors
   Layer 2 — expected asset/vuln counts returned
   Layer 3 — all 4 K-12 attack paths present in GET /api/v1/attack-paths/
4. PASS or FAIL → update consecutive pass counter
```

**Readiness gate:** 13 consecutive PASSes before accepting paid customers.

See [`ai_tenant/README.md`](../ai_tenant/README.md) for full setup and operation details.

---

## Security Posture

See [`docs/security.md`](security.md) for the full checklist.

**Known hardcoded values in CDK (`app.py`)** — must be moved to SSM/Secrets Manager before production hardening:
```
COGNITO_USER_POOL_ID  = "us-west-2_l5TUKDy6P"
COGNITO_CLIENT_ID     = "6i8586pad0o5p8f6vkdrt18m0j"
BACKEND_URL           = "http://PathDe-Backe-QbNYUgsEshAR-..."
PROVISION_SECRET      = "pd-prov-9f3a2b1c8e7d4f6a"
neo4j_uri             = "ip-10-0-2-14.us-west-2.compute.internal"
```

**Secrets properly managed (SSM/Secrets Manager):**
- RDS credentials — auto-generated in Secrets Manager, injected as ECS secrets
- Neo4j password — Secrets Manager `pathdefend/neo4j-password`
- Anthropic API key — SSM `/pathdefend/anthropic-api-key` (SecureString)
- Agent API keys — SSM `/pathdefend/agent-api-key` (SecureString)

**JWKS cache:** Fetched once at startup, cached in-memory with no TTL. Key rotation requires a backend restart.

**Networking:** All traffic is HTTPS. Both ALBs have ACM certificates with HTTP→HTTPS redirect. Backend ECS, Neo4j, and RDS are not internet-accessible — traffic flows Internet → ALB → Backend SG only.
