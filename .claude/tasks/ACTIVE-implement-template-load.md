# TASK: Implement POST /templates/{id}/load endpoint
STATUS: ACTIVE
TEAM: BACKEND
CREATED: 2026-06-27
BLOCKED_BY: nothing

## Objective

`POST /api/v1/templates/{id}/load` is currently a stub with a TODO comment. Implement it so that loading an industry template copies the template's graph definition into Neo4j for the requesting tenant, allowing them to explore the pre-built attack paths.

## Context

- Read first: `docs/backend.md`, `docs/api.md#templates`, `backend/app/api/v1/endpoints/templates.py`
- The `IndustryTemplate` model has `graph_definition` (JSONB with nodes + edges) and `attack_paths` (JSONB)
- Neo4j graph schema: `(:Asset)` nodes with `CAN_REACH`, `HAS_ROLE`, `EXPOSES`, `TRIGGERS` edges — scoped by `scan_id` + `tenant_id`
- For templates, use `tenant_id` from JWT + a synthetic `scan_id` (e.g. `"template-{template_id}"`) so template graphs don't collide with real scan graphs
- The `get_neo4j()` dependency is available for Cypher writes

## Scope

- **Change:** `backend/app/api/v1/endpoints/templates.py` (the `load` route handler only)
- **Do NOT touch:** frontend files, infrastructure files, local_stack files, other endpoint files

## Acceptance Criteria

- [ ] Endpoint fetches the template by `template_id` (404 if not found)
- [ ] Clears any existing template graph for this tenant + template (idempotent — safe to call multiple times)
- [ ] Writes template nodes to Neo4j as `(:Asset)` nodes scoped to `tenant_id`
- [ ] Writes template edges to Neo4j using the correct relationship types
- [ ] Returns a success response with node/edge counts written
- [ ] Returns 401 if no valid JWT, 404 if template not found, 500 with detail if Neo4j write fails
- [ ] Confirm and document the exact response shape — FRONTEND's `ACTIVE-wire-templates-page.md` depends on this

## Notes

<!-- Document the final response shape here so FRONTEND can implement against it -->
<!-- e.g. { "template_id": "...", "nodes_written": 48, "edges_written": 62 } -->
