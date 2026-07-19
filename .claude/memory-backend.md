# BACKEND Team Memory

Persistent notes across sessions. Append discoveries here — do not duplicate what's in `docs/backend.md`.

---

## Auth Quirks

- The frontend sends the **ID token**, not the access token. `custom:tenant_id` is only present in the ID token payload. The backend's `get_tenant_id()` in `app/core/auth.py` extracts it from there.
- JWKS is fetched once and cached in-memory with no TTL. Cognito key rotation will cause all token validations to fail until the backend restarts. This is a known issue — see `docs/security.md`.
- The provision endpoint (`/api/v1/auth/provision`) uses `X-Provision-Secret` header auth, not Cognito JWT. It is called by the Post Confirmation Lambda, not by users.

## Tenant Scoping

- Every DB query must filter by `tenant_id`. This is the multi-tenancy boundary.
- The `get_tenant_id()` dependency extracts tenant ID from the JWT and injects it into route handlers.
- Test tenant ID: `tenant-test-00000000-0000-0000-0000-000000000001` (created by `app/seed.py`).

## Database

- Two migration files exist in `alembic/versions/`:
  - `128fe3d6d623_initial_schema.py` — initial tables
  - `a3f2c1b4d5e6_add_knowledge_packages.py` — adds `knowledge_packages` table
- Always run `alembic revision --autogenerate` to create migrations, never write them by hand.
- Never run `alembic upgrade head` automatically — surface the generated file for review first.
- `result_summary` on `scans` is JSONB with no enforced schema. Shape is set by the upload pipeline (parser → Neo4j → inference).

## Neo4j

- All nodes are labeled `(:Asset)` and scoped by `scan_id` + `tenant_id`.
- Edge types in use: `CAN_REACH`, `HAS_ROLE`, `EXPOSES`, `TRIGGERS`.
- The attack path Cypher query (in `attack_paths.py`) traverses up to 6 hops.
- Blast radius query starts from a single node and finds all reachable assets.

## Known Issues

- `POST /templates/{id}/load` is a stub — TODO in `app/api/v1/endpoints/templates.py`. Neo4j loading not implemented.
- JWKS cache has no TTL — tracked in `docs/security.md`.

## Decisions Made

<!-- Append here as decisions are made during implementation -->
