# Backend

**Location:** `backend/`
**Language:** Python 3.12
**Framework:** FastAPI + SQLAlchemy + Neo4j

---

## Running Locally

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Start Postgres + Neo4j first (see architecture.md)
alembic upgrade head    # apply migrations
python -m app.seed      # seed industry templates + test tenant

uvicorn app.main:app --reload --port 8000
# Swagger UI: http://localhost:8000/docs  (disabled in production)
```

---

## Key Files

| File | Purpose |
|------|---------|
| `app/main.py` | FastAPI app — registers routers, configures CORS |
| `app/core/config.py` | Pydantic settings from env vars |
| `app/core/auth.py` | Cognito JWT validation (RS256, JWKS) |
| `app/core/database.py` | SQLAlchemy engine + `get_db()` dependency |
| `app/core/neo4j.py` | Neo4j driver singleton + `get_neo4j()` dependency |
| `app/core/queue.py` | `enqueue_scan()` — sends job to SQS |
| `app/models/` | SQLAlchemy ORM models |
| `app/schemas/` | Pydantic request/response schemas |
| `app/api/v1/` | User-facing API (Cognito JWT) |
| `app/seed.py` | Seeds industry templates + test tenant |
| `alembic/versions/` | Database migration files |

---

## Environment Variables

| Variable | Description |
|----------|-------------|
| `DATABASE_URL` | Full DSN — OR use the `DB_SECRET_*` parts below |
| `DB_SECRET_HOST` | RDS host (assembled into DSN if set) |
| `DB_SECRET_PORT` | RDS port |
| `DB_SECRET_USERNAME` | RDS username |
| `DB_SECRET_PASSWORD` | RDS password |
| `DB_SECRET_DBNAME` | RDS database name |
| `NEO4J_URI` | e.g. `bolt://localhost:7687` |
| `NEO4J_USER` | Default: `neo4j` |
| `NEO4J_PASSWORD` | Neo4j password |
| `COGNITO_REGION` | e.g. `us-west-2` |
| `COGNITO_USER_POOL_ID` | Cognito pool ID |
| `COGNITO_CLIENT_ID` | Cognito app client ID |
| `PROVISION_SECRET` | Shared secret with Post Confirmation Lambda |
| `SQS_QUEUE_URL` | SQS URL for scan jobs (omit to disable queueing) |
| `SCAN_STORAGE_S3_BUCKET` | S3 bucket for raw scan file storage (e.g. `pathdefend-scan-files-prod`); omit to skip S3 save |
| `ENVIRONMENT` | `development` or `production` |

---

## S3 Scan File Storage

Raw uploaded scan files are stored in S3 under the bucket configured by `SCAN_STORAGE_S3_BUCKET`. If the variable is not set, the upload is skipped (non-fatal).

### Key structure

```
{tenant_slug}_{tenant_id}/{YYYY_MM_DD}/{filename}_{YYYY_MM_DD}.{ext}
```

**Examples:**

```
cedarfalls_ce1f05ce-81cb-44c5-9942-67a2945e6707/2026_07_21/chrome_devices_2026_07_21.csv
cedarfalls_ce1f05ce-81cb-44c5-9942-67a2945e6707/2026_07_21/defender_endpoints_2026_07_21.csv
lakewood_0ccc1f1b-f5df-4287-a2a1-fff4dc7b0b37/2026_07_21/tenable_export_2026_07_21.csv
```

**Path components:**

| Part | Source | Example |
|------|--------|---------|
| `tenant_slug` | `tenants.slug` DB lookup | `cedarfalls` |
| `tenant_id` | JWT `custom:tenant_id` claim | `ce1f05ce-...` |
| `YYYY_MM_DD` | `scan_date` form field, or today if omitted | `2026_07_21` |
| `filename` stem | Original uploaded filename (stem only) | `chrome_devices` |
| `YYYY_MM_DD` (suffix) | Same date as folder | `2026_07_21` |
| extension | Original uploaded file extension | `.csv` |

The S3 key is stored in `scans.config["s3_key"]` so the raw file can be retrieved later via `GET /api/v1/scans/{id}/raw` or re-parsed via `POST /api/v1/snapshots/{date}/recalculate`.

---

## Database Models

### `Tenant` (`tenants`)
| Column | Type | Notes |
|--------|------|-------|
| `id` | UUID | Primary key |
| `name` | str | Company name |
| `slug` | str | URL-safe unique identifier |
| `owner_sub` | str | Cognito `sub` of the account owner (denormalized fast-path) |
| `plan` | enum | `free \| pro \| enterprise` |
| `created_at` | datetime | |

### `TenantMember` (`tenant_members`)
| Column | Type | Notes |
|--------|------|-------|
| `id` | UUID | Primary key |
| `tenant_id` | UUID | FK → tenants |
| `user_sub` | str | Cognito sub — unique per tenant |
| `email` | str | Set on invite; used before Cognito account exists |
| `role` | enum | `owner \| admin \| analyst \| viewer` |
| `invited_by` | str | sub of inviter (null for owner) |
| `status` | enum | `active \| invited \| suspended` |
| `created_at` | datetime | |

See [`docs/rbac.md`](rbac.md) for role definitions, permission matrix, and invitation flow.

### `Scan` (`scans`)
| Column | Type | Notes |
|--------|------|-------|
| `id` | UUID | Primary key |
| `tenant_id` | UUID | Foreign key → tenants |
| `name` | str | Display name |
| `provider` | str | `aws \| azure \| gcp` |
| `status` | enum | `pending \| running \| completed \| failed` |
| `config` | JSONB | Provider-specific scan config |
| `result_summary` | JSONB | Full results (assets, vulns, paths, risk score) |
| `created_at` | datetime | |
| `started_at` | datetime | When Lambda picked it up |
| `completed_at` | datetime | |

### `IndustryTemplate` (`industry_templates`)
| Column | Type | Notes |
|--------|------|-------|
| `id` | UUID | Primary key |
| `name` | str | Template display name |
| `industry` | str | `healthcare \| finance \| manufacturing \| retail \| government` |
| `description` | str | |
| `graph_definition` | JSONB | Nodes + edges for the template graph |
| `attack_paths` | JSONB | Pre-defined attack paths with MITRE techniques |
| `compliance_frameworks` | ARRAY | e.g. `["HIPAA", "HITECH"]` |
| `node_count` / `edge_count` | int | |
| `is_public` | bool | Public templates visible without auth |

---

## Neo4j Graph Schema (Cloud)

Nodes:
```cypher
(:Asset {
    id, scan_id, tenant_id,
    type, name,
    internet_facing, critical,
    severity, cvss_score, has_cve,
    provider,
    metadata  // JSON string with techniques[]
})
```

Edge types: `CAN_REACH`, `HAS_ROLE`, `EXPOSES`, `TRIGGERS`

All nodes and edges are scoped by `scan_id` + `tenant_id`.

---

## Authentication

### User Auth (Cognito JWT)

```
Request: Authorization: Bearer <id_token>

1. Fetch JWKS from Cognito (cached in-memory — no TTL, see security.md)
2. Verify RS256 signature
3. Check token expiry
4. Verify token_use = "id" or "access"
5. Extract sub + custom:tenant_id from payload
6. Query tenant_members to get role + status
7. Enforce role requirement per endpoint
```

Three FastAPI dependencies chain together:
- `get_current_user()` — verifies JWT, returns payload
- `get_current_member()` — queries `tenant_members`, returns `TenantMember`
- `require_role(*roles)` — enforces role check, raises 403 if insufficient

Relevant files: `app/core/auth.py`, `app/models/member.py`

See [`docs/rbac.md`](rbac.md) for the full role model, permission matrix, and invitation flow.

### Provision Auth (Lambda → Backend)

```
Request: X-Provision-Secret: <secret>

Validated against PROVISION_SECRET env var
No JWT — Lambda has no Cognito identity
```

Relevant file: `app/api/v1/endpoints/auth.py`

---

## Migrations

```bash
# Apply all pending migrations
alembic upgrade head

# Create a new migration (auto-detect from models)
alembic revision --autogenerate -m "add_my_column"

# Roll back one step
alembic downgrade -1
```

Migration files live in `backend/alembic/versions/`. Always review autogenerated migrations before applying.

---

## Seeding

```bash
cd backend
python -m app.seed
```

Seeds:
- 5 industry templates (Healthcare, Finance, Manufacturing, Retail, Government)
- 1 test tenant (`tenant-test-00000000-0000-0000-0000-000000000001`)

Idempotent — skips existing records. To reseed templates, truncate `industry_templates` first.

---

## CORS

Allowed origins (configured in `app/main.py`):
- `https://pathdefend.com`
- `https://app.pathdefend.com`
- `http://localhost:3000`
- The backend ELB DNS name

---

## Adding a New Endpoint

1. Add route function in `backend/app/api/v1/endpoints/<module>.py`
2. If new file, register router in `backend/app/api/v1/__init__.py`
3. Add typed method to `frontend/lib/api.ts`
4. Use in page via `useEffect` + `api.<method>()`
