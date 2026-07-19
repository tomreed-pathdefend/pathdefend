# TASK: Implement cross-layer lineage model
STATUS: DEFERRED
TEAM: LOCALSTACK
CREATED: 2026-06-27
DEFERRED: 2026-06-27
DEFER_REASON: Phase 1 pivot — local stack features are not part of Phase 1 (cloud-only SaaS for SMBs and school districts). Revisit when Phase 3 (regulated enterprise) begins.
BLOCKED_BY: DEFERRED-implement-pd-user-tokens.md (add user tokens first — they become part of what lineage tracks)

## Background

The design spec (`docs/PathDefend Local Stack Design.pdf`) defines five pipeline layers. Currently each stage transforms data and discards the cross-layer references. This means there is no way to trace a pattern back to the real customer assets it represents.

Without lineage:
- `resolve_pattern(pattern_id)` cannot be built
- The customer dashboard cannot show real asset names
- Cloud recommendations ("AP-001 is critical") cannot be actionable

Lineage is the foundation that everything else builds on. It must be implemented before the customer dashboard or reverse expansion.

## What Lineage Is

A `lineage` table in local Postgres that each stage writes its ID into, building up the full chain:

```
raw_asset_id → canonical_asset_id → pd_asset_id → ontology_node_id → pattern_ids[]
```

One row per asset. Each stage appends its layer's ID to the existing row. An asset may appear in multiple patterns — `pattern_ids` is an array.

## Scope

- **Design first:** Agree on the `lineage` table schema before writing any code — write it in the Notes section below
- **Change:** New `lineage` table (migration), `local_stack/normalizer/normalizer.py`, `local_stack/normalizer/pseudonymizer.py`, `local_stack/ontology/main.py`, `local_stack/miner/main.py`
- **Do NOT touch:** `local_stack/uploader/main.py` — lineage must never be serialized or transmitted
- **Do NOT touch:** `local_stack/engine/main.py` — engine scores paths, doesn't own asset IDs
- **Do NOT touch:** `backend/`, `frontend/`, `infrastructure/`

## Context

- Read first: `docs/local-stack.md` (Five Layers + Lineage Model sections), `docs/PathDefend Local Stack Design.pdf`
- The existing `mapping_vault` table covers one hop only (`PD_ID ↔ raw_id`) — lineage extends this concept across all five layers
- Lineage rows should be upsertable — pipeline reruns must update, not duplicate

## Acceptance Criteria

- [ ] Schema designed and documented in Notes before any implementation begins
- [ ] `lineage` table created (Postgres migration or added to `docker-compose.yml` init)
- [ ] Normalizer stage writes `raw_asset_id` + `canonical_asset_id` on each asset processed
- [ ] Pseudonymizer stage adds `pd_asset_id` to the matching lineage row
- [ ] Ontology stage adds `ontology_node_id` to the matching lineage row
- [ ] Miner stage appends `pattern_id` to `pattern_ids[]` for each asset in a pattern
- [ ] Pipeline reruns are idempotent — upsert, not insert
- [ ] A `resolve_asset(pd_asset_id)` helper function exists in `shared/` — returns the canonical asset (hostname, IP, type) by walking back through the lineage table and mapping_vault
- [ ] Verified: `lineage` table is NOT referenced anywhere in `uploader/main.py` — SECURITY check
- [ ] `shared/schema.py` changes (if any) reviewed by SECURITY before merging

## Out of Scope for This Task

- `resolve_pattern(pattern_id)` — that builds on top of this, tracked separately
- Customer dashboard — depends on `resolve_pattern()`
- Cloud → Local Stack reverse expansion API — requires its own design doc, much larger scope

## Notes

### Proposed Schema (agree before implementing)

```sql
CREATE TABLE lineage (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    raw_asset_id        TEXT NOT NULL,
    canonical_asset_id  TEXT,
    pd_asset_id         TEXT,
    ontology_node_id    TEXT,
    pattern_ids         TEXT[] DEFAULT '{}',
    created_at          TIMESTAMPTZ DEFAULT now(),
    updated_at          TIMESTAMPTZ DEFAULT now(),
    UNIQUE (raw_asset_id)
);
```

Open questions:
- Should `mapping_vault` be merged into `lineage`, or kept separate? (Separate is safer — vault has its own security classification)
- Should `ontology_node_id` reference the local Neo4j node or a Postgres ID?

PRIVACY_SENSITIVE: yes
SECURITY_REVIEW_REQUIRED: yes
