# LOCALSTACK Team Memory

> Always read `docs/PathDefend Local Stack Design.pdf` before architectural changes — it is the design authority and reveals requirements not yet in the code.


Persistent notes across sessions. Append discoveries here — do not duplicate what's in `docs/local-stack.md`.

---

## Critical Architectural Gap: Lineage

The design spec (`docs/PathDefend Local Stack Design.pdf`) requires that every object carries references to its representation at every layer:

```
raw_asset_id → canonical_asset_id → pd_asset_id → ontology_node_id → pattern_id
```

**This is not implemented.** The current pipeline discards cross-layer references at each stage. Without lineage:
- Reverse expansion (pattern → real asset) is impossible
- The customer-facing attack path visualization cannot be built
- Pattern recommendations from the cloud cannot be mapped back to real hostnames

Implementing lineage is the highest-priority LOCALSTACK architectural task. See `tasks/ACTIVE-implement-lineage-model.md`.

## PD_USER Tokens (Missing)

The design spec defines `PD_USER_34A11F` for user identities, separate from `PD_ASSET_*`. Only `PD_ASSET_*` exists in `pseudonymizer.py`. User identities (AD accounts, service accounts, email addresses) currently fall through to `PD_ASSET_*` which is technically incorrect.

## Five Layers (Design Spec)

The pipeline maps to these five layers:
1. **Raw** — stored in `raw_*` tables, never modified
2. **Canonical** — stored in `canonical_*` tables, still has real names
3. **Pseudonymized** — tokens replace names, topology intact
4. **Ontology** — semantic types replace concrete assets (first lossy layer, Neo4j)
5. **Pattern** — compressed attack patterns (`AP-001`, …), uploaded to cloud

## Privacy Invariant (Never Violate)

The `KnowledgePackage` JSON sent by `uploader/main.py` must **never** contain:
`raw_id`, `hostname`, `ip_address`, `username`, `email`, or any customer-identifying string.

The `mapping_vault` table maps `PD_ASSET_* ↔ raw_id` and must never be serialized or transmitted.

## Pseudonymization

- Algorithm: `"PD_ASSET_" + HMAC-SHA256(TENANT_SECRET, raw_id)[:6].hex().upper()`
- `TENANT_SECRET` must **never change** after first run — changing it invalidates all existing PD IDs and breaks vault lookups. No rotation procedure exists yet.
- `pseudonymizer.py` exposes `pseudonymize(raw_id)` and `resolve(pd_id)` (local reverse lookup only).

## Pipeline Behavior

- Stages run in order: normalizer → ontology → engine → miner → uploader
- **Normalizer** and **Ontology Builder** are critical — pipeline aborts on failure.
- **Engine**, **Miner**, **Uploader** log errors and continue.
- `pipeline.py` calls each stage's `run()` function sequentially.

## Normalizer Registry

- `_ASSET_NORMALIZERS`: keys are source names (e.g. `"crowdstrike"`, `"defender"`), values are normalizer functions.
- `_VULN_NORMALIZERS`: same pattern for vulnerability sources.
- Generic fallback normalizers exist for unrecognized sources.
- To add a new source: write the function, register it in the dict. The rest of the pipeline picks it up automatically.

## Risk Scoring

Formula in `engine/main.py`:
```
score = (CVSS × 0.35) + (KEV_bonus × 0.25) + (alert_count × 0.20)
      + (hop_penalty × 0.10) + (criticality × 0.10)
```
Max score: 10.0. Paths are sorted descending by score before mining.

## Pattern Mining

- Miner groups paths by signature: `(entry_type, target_type, edge_sequence, mitre_techniques)`
- Same structural path = one pattern, regardless of how many instances
- Patterns are sorted by `frequency × avg_risk_score` (most impactful first)
- Output IDs: `AP-001`, `AP-002`, … incrementing

## Shared Schema (`shared/schema.py`)

This file is the privacy contract. Any change requires SECURITY review. Key models:
- `CanonicalAsset` — internal, has `raw_id`, never transmitted
- `OntologyNode` — pseudonymized, has `pd_id` only, stays local
- `AttackPattern` — what gets mined, no PII, transmitted in KnowledgePackage
- `KnowledgePackage` — the upload payload, must be PII-free

## Decisions Made

<!-- Append here as decisions are made during implementation -->
