# PathDefend: Daily Snapshot Architecture

**Status**: Planned — not yet implemented
**Motivation**: Enable historical attack path tracking, time-machine replay, and daily trending dashboards

---

## Table of Contents

1. [Problem Statement](#1-problem-statement)
2. [Architecture Overview](#2-architecture-overview)
3. [Data Model](#3-data-model)
4. [Snapshot Generation Logic](#4-snapshot-generation-logic)
5. [API Endpoints](#5-api-endpoints)
6. [Frontend — Trends Page (Daily)](#6-frontend--trends-page-daily)
7. [Frontend — Time Machine in Attack Paths](#7-frontend--time-machine-in-attack-paths)
8. [Neo4j Temporal Enhancement](#8-neo4j-temporal-enhancement)
9. [Shared Attack Path Runner](#9-shared-attack-path-runner)
10. [Backfill Strategy](#10-backfill-strategy)
11. [Implementation Steps](#11-implementation-steps)
12. [Design Decisions & Trade-offs](#12-design-decisions--trade-offs)
13. [Future: Full Graph Time Machine](#13-future-full-graph-time-machine)

---

## 1. Problem Statement

### Current behavior

PathDefend maintains a **single, cumulative Neo4j graph per tenant**. Every scan upload upserts into this graph using `MERGE` keyed on `(tenant_id, ip_address)`. The attack path endpoint (`GET /api/v1/attack-paths/`) always queries the current live state of this graph.

**Consequence:** uploading 100 scans over 100 days gives you:
- 100 Postgres `scan` rows (each storing per-scan stats in `result_summary`)
- 1 Neo4j graph reflecting today's state only
- 0 historical attack graph snapshots

You **lose the ability to ask**:
- "What did our attack paths look like on March 15th?"
- "Did the Meraki upload on July 6th introduce a new student-to-server path?"
- "Show me the week-by-week trend of how many attack paths we've had"
- "Which new assets appeared today that weren't there yesterday?"

### What `result_summary.attack_paths` currently stores

Each scan record already stores an `attack_paths` array in `result_summary`, but these are **synthetic rule-based inference** from `k12_inference.py` — they fire based on asset type alone (no Neo4j traversal). They are NOT the real graph-traversal attack paths.

| Source | Based on | Quality |
|--------|----------|---------|
| `scan.result_summary.attack_paths` | `k12_inference.py` — pure rules on asset types | Approximate — no edges required |
| `GET /api/v1/attack-paths/` | Live Neo4j `CAN_REACH` traversal | Accurate — requires real network edges |

This document designs a system to record real Neo4j attack paths daily.

---

## 2. Architecture Overview

```
                    ┌─────────────────────────────────┐
                    │   Scan Upload Completes           │
                    │   (POST /api/v1/scans/upload)     │
                    └───────────────┬─────────────────┘
                                    │
                    ┌───────────────▼─────────────────┐
                    │   _upsert_daily_snapshot()        │
                    │   (background thread)             │
                    └───────┬─────────────┬───────────┘
                            │             │
              ┌─────────────▼──┐   ┌──────▼──────────┐
              │  Neo4j         │   │  Postgres        │
              │  Run 4 Cypher  │   │  Aggregate all   │
              │  attack path   │   │  scans for today │
              │  patterns      │   │  (MAX/SUM stats) │
              └─────────────┬──┘   └──────┬──────────┘
                            │             │
                    ┌───────▼─────────────▼───────────┐
                    │   daily_snapshots row            │
                    │   (tenant_id, snapshot_date)     │
                    │                                  │
                    │   attack_paths  [...]  ← real    │
                    │   new_paths     [...]  ← diff    │
                    │   resolved_paths[...]  ← diff    │
                    │   assets_total, risk_score, ...  │
                    └─────────────────────────────────┘
```

**Design principle: Postgres-first history, Neo4j for live state.**

- **Neo4j** remains the live attack graph (current state only). Fast traversal, no bloat.
- **Postgres** stores one `daily_snapshots` row per `(tenant_id, date)`. All historical queries hit Postgres — no Neo4j re-traversal needed for past dates.
- The snapshot captures the Neo4j graph state *at the moment the last scan of that day was processed*.

---

## 3. Data Model

### 3.1 `daily_snapshots` table

```sql
CREATE TABLE daily_snapshots (
    id                    VARCHAR      PRIMARY KEY,
    tenant_id             VARCHAR      NOT NULL,
    snapshot_date         DATE         NOT NULL,

    -- Scans included in this snapshot
    scan_ids              JSON,                    -- ["scan-uuid1", "scan-uuid2", ...]
    scan_count            INTEGER      DEFAULT 0,

    -- Aggregated stats (MAX across all scans that day)
    assets_total          INTEGER      DEFAULT 0,
    vulnerabilities_total INTEGER      DEFAULT 0,
    alerts_total          INTEGER      DEFAULT 0,
    connections_total     INTEGER      DEFAULT 0,
    risk_score            FLOAT        DEFAULT 0.0,
    parse_errors          INTEGER      DEFAULT 0,  -- SUM (not MAX)

    -- Attack paths from Neo4j traversal at snapshot time
    attack_paths          JSON,        -- full list of path objects
    attack_path_count     INTEGER      DEFAULT 0,

    -- Diffs vs the previous day's snapshot
    new_paths             JSON,        -- paths present today but NOT yesterday
    resolved_paths        JSON,        -- paths present yesterday but NOT today
    new_assets            JSON,        -- asset names/IPs first seen today (capped at 50)

    created_at            TIMESTAMP,
    updated_at            TIMESTAMP,

    UNIQUE (tenant_id, snapshot_date)
);

CREATE INDEX ix_daily_snapshots_tenant_date
    ON daily_snapshots (tenant_id, snapshot_date DESC);
```

### 3.2 `attack_paths` JSON schema (per path object)

Each element in `attack_paths`, `new_paths`, and `resolved_paths` arrays:

```json
{
  "id":         "AP-K12-004",
  "pattern_id": "AP-K12-004",
  "name":       "Student Device → Administrative Network Pivot",
  "severity":   "critical",
  "entry":      "10.2.1.27",
  "target":     "db01.lusd.local",
  "techniques": ["T1566", "T1078", "T1021", "T1083"],
  "cves":       ["CVE-2023-46604"]
}
```

### 3.3 SQLAlchemy model

**File**: `backend/app/models/daily_snapshot.py`

```python
import uuid
from datetime import date, datetime
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy import String, Integer, Float, Date, DateTime, JSON
from app.database import Base


class DailySnapshot(Base):
    __tablename__ = "daily_snapshots"

    id: Mapped[str] = mapped_column(
        String, primary_key=True, default=lambda: str(uuid.uuid4())
    )
    tenant_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    snapshot_date: Mapped[date] = mapped_column(Date, nullable=False)

    scan_ids: Mapped[list] = mapped_column(JSON, default=list)
    scan_count: Mapped[int] = mapped_column(Integer, default=0)

    assets_total: Mapped[int] = mapped_column(Integer, default=0)
    vulnerabilities_total: Mapped[int] = mapped_column(Integer, default=0)
    alerts_total: Mapped[int] = mapped_column(Integer, default=0)
    connections_total: Mapped[int] = mapped_column(Integer, default=0)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    parse_errors: Mapped[int] = mapped_column(Integer, default=0)

    attack_paths: Mapped[list] = mapped_column(JSON, default=list)
    attack_path_count: Mapped[int] = mapped_column(Integer, default=0)

    new_paths: Mapped[list] = mapped_column(JSON, default=list)
    resolved_paths: Mapped[list] = mapped_column(JSON, default=list)
    new_assets: Mapped[list] = mapped_column(JSON, default=list)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, onupdate=datetime.utcnow
    )
```

Register in `backend/app/main.py`:
```python
import app.models.daily_snapshot  # noqa: F401
```

---

## 4. Snapshot Generation Logic

### 4.1 Trigger point

`_upsert_daily_snapshot()` is called **at the end of every scan upload** — after all Neo4j writes complete. It runs in a **background thread** so the scan upload HTTP response is not delayed.

```python
# In scans.py upload handler, after all Neo4j writes:
import threading
threading.Thread(
    target=_upsert_daily_snapshot,
    args=(tenant_id, db_session_factory, neo4j),
    daemon=True,
).start()
```

> **Note**: The background thread must open its own DB session (not reuse the request session which may close after the response). Use `db_session_factory` (a `sessionmaker` instance) to create a fresh session inside the thread.

### 4.2 Upsert algorithm

```python
def _upsert_daily_snapshot(tenant_id: str, session_factory, neo4j) -> None:
    from datetime import date, timedelta
    today = date.today()

    with session_factory() as db:
        # 1. Run live Neo4j attack path traversal
        paths = run_attack_paths(tenant_id, neo4j)

        # 2. Aggregate all completed scans uploaded today
        today_scans = db.query(Scan).filter(
            Scan.tenant_id == tenant_id,
            Scan.status == "completed",
            func.date(Scan.created_at) == today,
        ).all()

        scan_ids      = [s.id for s in today_scans]
        assets_total  = max((s.result_summary.get("assets_discovered", 0)
                             for s in today_scans), default=0)
        vuln_total    = max((s.result_summary.get("vulnerabilities_found", 0)
                             for s in today_scans), default=0)
        alerts_total  = max((s.result_summary.get("alerts_found", 0) or 0
                             for s in today_scans), default=0)
        conns_total   = max((s.result_summary.get("connections_found", 0) or 0
                             for s in today_scans), default=0)
        risk_score    = max((s.result_summary.get("risk_score", 0.0)
                             for s in today_scans), default=0.0)
        parse_errors  = sum(s.result_summary.get("parse_errors", 0)
                            for s in today_scans)

        # 3. Load yesterday's snapshot for diff computation
        prev = db.query(DailySnapshot).filter(
            DailySnapshot.tenant_id == tenant_id,
            DailySnapshot.snapshot_date == today - timedelta(days=1),
        ).first()

        prev_ids       = {p["id"] for p in (prev.attack_paths or [])} if prev else set()
        curr_ids       = {p["id"] for p in paths}
        new_paths      = [p for p in paths if p["id"] not in prev_ids]
        resolved_paths = ([p for p in prev.attack_paths if p["id"] not in curr_ids]
                          if prev else [])

        # 4. New assets first seen today
        new_assets = [
            a.display_name or a.ip_address or a.raw_id
            for a in db.query(TenantAsset).filter(
                TenantAsset.tenant_id == tenant_id,
                func.date(TenantAsset.first_seen_at) == today,
            ).limit(50).all()
        ]

        # 5. Upsert (same day = update, new day = insert)
        existing = db.query(DailySnapshot).filter(
            DailySnapshot.tenant_id == tenant_id,
            DailySnapshot.snapshot_date == today,
        ).first()

        fields = dict(
            scan_ids=scan_ids,              scan_count=len(scan_ids),
            assets_total=assets_total,      vulnerabilities_total=vuln_total,
            alerts_total=alerts_total,      connections_total=conns_total,
            risk_score=risk_score,          parse_errors=parse_errors,
            attack_paths=paths,             attack_path_count=len(paths),
            new_paths=new_paths,            resolved_paths=resolved_paths,
            new_assets=new_assets,          updated_at=datetime.utcnow(),
        )
        if existing:
            for k, v in fields.items():
                setattr(existing, k, v)
        else:
            db.add(DailySnapshot(tenant_id=tenant_id, snapshot_date=today, **fields))
        db.commit()
```

### 4.3 Aggregation rules

| Field | Aggregation | Rationale |
|-------|-------------|-----------|
| `assets_total` | MAX across today's scans | Each tool sees a subset; MAX approximates total unique assets |
| `vulnerabilities_total` | MAX | Vuln scanner sees more than endpoint tool |
| `alerts_total` | MAX | Same logic |
| `connections_total` | MAX | Network tool sees all edges; others see 0 |
| `risk_score` | MAX | Worst case for the day |
| `parse_errors` | SUM | Every parse error matters |
| `attack_paths` | Live Neo4j traversal | Ground truth at time of last upload |

### 4.4 Diff semantics

`new_paths` and `resolved_paths` diff on `path["id"]`, which is the K-12 pattern ID (e.g. `"AP-K12-004"`), **not a UUID**. This means:

- A path is "new" if its pattern ID was absent yesterday and present today.
- A path is "resolved" if its pattern ID was present yesterday but absent today.
- Multiple distinct path instances with the same pattern ID (same pattern, different entry/target) count as one pattern for diffing purposes.

> **Future enhancement**: diff on `(entry, target)` tuples for finer-grained tracking of individual path instances.

---

## 5. API Endpoints

### 5.1 `GET /api/v1/snapshots/`

List daily snapshots for the authenticated tenant.

**Query params:**
| Param | Default | Description |
|-------|---------|-------------|
| `days` | 90 | How many days of history to return |

**Response** (`200 OK`):
```json
[
  {
    "snapshot_date": "2026-07-06",
    "risk_score": 10.0,
    "attack_path_count": 7,
    "new_paths_count": 2,
    "resolved_paths_count": 0,
    "assets_total": 596,
    "connections_total": 73,
    "scan_count": 6,
    "parse_errors": 0
  },
  ...
]
```

Ordered by `snapshot_date DESC`.

---

### 5.2 `GET /api/v1/snapshots/{date}`

Full snapshot for a specific date.

**Path param**: `date` in `YYYY-MM-DD` format.

**Response** (`200 OK`):
```json
{
  "snapshot_date": "2026-07-06",
  "risk_score": 10.0,
  "attack_path_count": 7,
  "new_paths_count": 2,
  "resolved_paths_count": 0,
  "assets_total": 596,
  "connections_total": 73,
  "scan_count": 6,
  "parse_errors": 0,
  "attack_paths": [
    {
      "id": "AP-K12-004",
      "pattern_id": "AP-K12-004",
      "name": "Student Device → Administrative Network Pivot",
      "severity": "critical",
      "entry": "10.2.1.27",
      "target": "db01.lusd.local",
      "techniques": ["T1566", "T1078", "T1021", "T1083"],
      "cves": []
    }
  ],
  "new_paths": [...],
  "resolved_paths": [...],
  "new_assets": ["10.1.3.42", "WIN-STAFF-601.lusd.local"]
}
```

**Response** (`404 Not Found`) if no snapshot exists for that date.

---

## 6. Frontend — Trends Page (Daily)

**File**: `frontend/app/(dashboard)/trends/page.tsx`

Replace the existing weekly `getScanHistory()` call with `getDailySnapshots(90)`.

### 6.1 Stat cards (top row)

| Card | Value | Source |
|------|-------|--------|
| Active Attack Paths | Today's `attack_path_count` | Latest snapshot |
| Risk Score | Most recent `risk_score` | Latest snapshot |
| New Paths This Week | Sum of `new_paths_count` — last 7 days | Aggregated |
| Resolved This Week | Sum of `resolved_paths_count` — last 7 days | Aggregated |

### 6.2 Chart 1 — Attack Path Timeline (primary, new)

```
ComposedChart (Recharts):
  Line:      attack_path_count  (blue, primary)
  Bar:       new_paths_count    (green, positive)
  Bar:       resolved_paths_count (red, negative — rendered below zero axis)
  x-axis:    snapshot_date
  Tooltip:   "Jul 6 · 7 paths  ↑2 new  ↓1 resolved"
```

This is the key chart — clients can see at a glance when new attack paths opened up and when remediations closed them.

### 6.3 Chart 2 — Risk Score (upgraded to daily)

Same LineChart as today but using daily granularity. Reference line at `y=7.5`.

### 6.4 Chart 3 — Assets & Connections

```
AreaChart:
  Area:  assets_total      (solid fill, blue)
  Line:  connections_total (dashed, green)
```

### 6.5 Daily Log Table

Replaces the existing weekly table. Columns:

| Date | Scans | Risk | Paths | New | Resolved | Assets | Status |
|------|-------|------|-------|-----|----------|--------|--------|

- **New**: green badge `+2`
- **Resolved**: gray badge `-1`
- **Status**: `PASS` (green) if `parse_errors == 0 AND risk_score < 7.5`, else `FAIL` (red)
- Click a row → navigates to `/attack-paths?date=YYYY-MM-DD` (time machine)

---

## 7. Frontend — Time Machine in Attack Paths

**File**: `frontend/app/(dashboard)/attack-paths/page.tsx`

### 7.1 Dual-mode tab bar

```
┌────────────────────────────────────────────────────┐
│  [Daily Snapshot]   [Scan Detail]                  │
│                                                    │
│  Date: [2026-07-06 ▼]  [← Prev]  [→ Next]         │
└────────────────────────────────────────────────────┘
```

### 7.2 Daily Snapshot mode (new default)

- Date input defaults to today
- Clicking Prev/Next advances one day
- Calls `getDailySnapshot(date)` → renders stored attack paths
- Diff banner beneath the date picker:

```
  ↑ 2 new paths since yesterday   ↓ 1 resolved since yesterday
```

- Path list panel renders `snapshot.attack_paths` — same component as today
- Graph view renders the paths as a chain (no live Neo4j node/edge enrichment in this mode — stored data only)
- "No snapshot for this date" empty state if the tenant had no scans that day

### 7.3 Scan Detail mode (existing, unchanged)

- Scan selector dropdown
- Full interactive graph with nodes + edges from `GET /attack-paths/{scan_id}`
- Node detail panel, edge detail panel, blast radius — all unchanged

### 7.4 URL state

Support `?date=YYYY-MM-DD` query param so the Trends table row click deep-links directly into the time machine:

```
/attack-paths?date=2026-07-06  →  Daily Snapshot mode, date pre-selected
/attack-paths?scan=<scan-id>   →  Scan Detail mode, scan pre-selected
```

---

## 8. Neo4j Temporal Enhancement

To support a future **full graph time machine** (not just stored paths), Asset nodes need temporal metadata.

### 8.1 Changes to MERGE statements in `scans.py`

**Current** (nodes have no date metadata):
```cypher
MERGE (n:Asset {tenant_id: $tenant_id, ip_address: $ip_address})
ON CREATE SET n.id = $id, n.name = $name, n.type = $type, ...
ON MATCH SET  n.severity = $severity, ...
```

**New** (add `first_seen_date`):
```cypher
MERGE (n:Asset {tenant_id: $tenant_id, ip_address: $ip_address})
ON CREATE SET
    n.id = $id, n.name = $name, n.type = $type,
    n.first_seen_date = $today,       -- NEW: set once at creation
    ...
ON MATCH SET
    n.severity = $severity,
    n.last_seen_date = $today,        -- NEW: updated on every scan
    ...
```

Pass `today = date.today().isoformat()` as a query parameter.

### 8.2 `CAN_REACH` edges already have this

Edges already track:
```cypher
ON CREATE SET r.first_seen_at = $session_ts, r.last_seen_at = $session_ts
ON MATCH SET  r.last_seen_at = $session_ts
```

Node-level `first_seen_date` / `last_seen_date` completes the temporal model.

### 8.3 Future: point-in-time graph query

Once all nodes have `first_seen_date`/`last_seen_date`, a full graph time machine becomes possible:

```cypher
-- Graph as it existed on 2026-06-01
MATCH (a:Asset {tenant_id: $tid})
WHERE a.first_seen_date <= '2026-06-01'
  AND (a.last_seen_date >= '2026-06-01' OR a.last_seen_date IS NULL)
MATCH (a)-[r:CAN_REACH]->(b:Asset {tenant_id: $tid})
WHERE r.first_seen_at <= datetime('2026-06-01T23:59:59')
  AND r.last_seen_at >= datetime('2026-06-01T00:00:00')
RETURN a, r, b
```

This is a **Phase 2 feature**. The Postgres snapshot approach in this document is Phase 1 — it records paths without requiring full graph reconstruction.

---

## 9. Shared Attack Path Runner

Currently the 4 Cypher attack path patterns are duplicated between:
- `attack_paths.py` — live endpoint
- (new) `scans.py` — snapshot generation

Extract into a shared utility to prevent divergence.

**New file**: `backend/app/utils/attack_path_runner.py`

```python
"""
Shared utility: run the 4 K-12 attack path Cypher patterns against the live graph.
Used by both the attack_paths endpoint (live query) and the daily snapshot system.
"""

def run_attack_paths(tenant_id: str, neo4j) -> list[dict]:
    """
    Execute all 4 K-12 Cypher patterns for a tenant.
    Returns serialized path list suitable for JSON storage or API response.
    """
    all_paths = []
    seen_sigs = set()

    patterns = [
        _pattern_internet_facing_to_critical,
        _pattern_endpoint_to_critical,
        _pattern_kev_to_critical,
        _pattern_high_cvss_to_critical,
    ]
    for pattern_fn in patterns:
        paths = pattern_fn(tenant_id, neo4j)
        for path in paths:
            sig = (path["entry"], path["target"])
            if sig not in seen_sigs:
                seen_sigs.add(sig)
                all_paths.append(path)

    return all_paths
```

Update `attack_paths.py` to import and call `run_attack_paths()` instead of embedding the Cypher inline.

---

## 10. Backfill Strategy

For tenants that already have historical scan data, generate `daily_snapshots` rows retroactively.

**Script**: `backend/scripts/backfill_snapshots.py`

```
Usage: python backend/scripts/backfill_snapshots.py [--tenant <id>] [--all]

What it does:
  1. Groups all completed Scan records by (tenant_id, date(created_at))
  2. For each (tenant, date) group:
     a. Aggregates stats from result_summary (MAX/SUM)
     b. Runs current Neo4j attack path traversal
        (NOTE: uses today's graph state — not point-in-time)
     c. Computes diffs vs previous date's backfilled snapshot
     d. Inserts DailySnapshot row (skips if already exists)

Limitation:
  Backfilled attack_paths reflect today's Neo4j graph state, not the graph
  as it existed on the historical date. This is an inherent limitation of
  backfilling after the fact. Going forward, each day's paths are captured
  accurately at the time of upload.
```

**Run once after deploying** the migration to seed historical data for existing tenants.

---

## 11. Implementation Steps

| # | Task | File(s) | Notes |
|---|------|---------|-------|
| 1 | Alembic migration | `alembic/versions/c2d3e4f5a6b7_add_daily_snapshots.py` | Revision after `b2c3d4e5f6a1` |
| 2 | SQLAlchemy model | `app/models/daily_snapshot.py` | Follow `scan.py` pattern |
| 3 | Register model | `app/main.py` | Add import |
| 4 | Shared runner | `app/utils/attack_path_runner.py` | Extract from `attack_paths.py` |
| 5 | Update attack_paths.py | `app/api/v1/endpoints/attack_paths.py` | Use shared runner |
| 6 | Add snapshot logic | `app/api/v1/endpoints/scans.py` | `_upsert_daily_snapshot()` in background thread |
| 7 | Add `first_seen_date` to Neo4j | `app/api/v1/endpoints/scans.py` | In MERGE `ON CREATE SET` |
| 8 | Snapshots endpoint | `app/api/v1/endpoints/snapshots.py` | New file |
| 9 | Register router | `app/api/v1/__init__.py` | `/snapshots` prefix |
| 10 | TypeScript types + api.ts | `frontend/lib/api.ts` | `DailySnapshot*` interfaces |
| 11 | Trends page upgrade | `frontend/app/(dashboard)/trends/page.tsx` | Daily charts |
| 12 | Attack paths time machine | `frontend/app/(dashboard)/attack-paths/page.tsx` | Dual-mode + date picker |
| 13 | Backfill script | `backend/scripts/backfill_snapshots.py` | One-time run |
| 14 | Deploy backend | `cdk deploy PathDefendCompute` | Migration runs on startup |
| 15 | Deploy frontend | `cdk deploy PathDefendFrontend` | |
| 16 | Run backfill | SSH or ECS exec | After deploy |

---

## 12. Design Decisions & Trade-offs

### Why Postgres snapshots and not Neo4j historical subgraphs?

**Option considered**: tag every node and edge with a `snapshot_date` array, query subgraphs by date.

**Rejected because**:
- Neo4j graph size explodes: 100 days × 600 nodes × 70 edges = millions of entries
- Cypher queries become complex with date filtering on every hop
- Neo4j Community Edition has no time-series query optimizations

**Chosen approach**: Neo4j stays lean (current state only). Postgres stores pre-computed daily attack paths. Historical queries are simple `SELECT WHERE snapshot_date = X`.

---

### Why background thread and not a post-commit hook?

Snapshot computation involves a Neo4j traversal (~200ms) on top of the scan processing work. Blocking the HTTP response on this would increase P99 latency for every upload. Background threading keeps the upload response fast (~2s) and the snapshot completes within seconds of the response.

**Risk**: if the container crashes between upload completion and snapshot write, that day's snapshot may miss the last scan. Mitigated by: (a) the upsert is idempotent — next scan that day re-runs it; (b) the backfill script can regenerate missing rows.

---

### Why MAX aggregation for counts?

On any given day a tenant might upload: Defender (596 assets), Meraki (0 assets, 73 connections), Tenable (0 assets). Using SUM would produce `596 + 0 + 0 = 596` for assets (correct by coincidence) but `596 + 0 = 596` and `0 + 73 = 73` for connections — still correct. MAX and SUM give the same result when only one tool contributes to each metric.

MAX is safer because it avoids double-counting in edge cases where two tools both report assets.

---

### Why diff on `pattern_id` and not UUID?

Path UUIDs are generated fresh on every Neo4j traversal — they are not stable identifiers. `pattern_id` (e.g. `"AP-K12-004"`) is stable across days and represents a named threat scenario. Using `pattern_id` for diffs answers the business question: "did we gain or lose this type of attack path?"

Fine-grained diffing (same pattern, different entry/target nodes) is a future enhancement.

---

## 13. Future: Full Graph Time Machine

Once `first_seen_date`/`last_seen_date` are present on all Asset nodes and `first_seen_at`/`last_seen_at` are on all edges (edges already have this), a full interactive graph reconstruction becomes possible for any past date:

```cypher
MATCH (a:Asset {tenant_id: $tid})
WHERE a.first_seen_date <= $date
  AND (a.last_seen_date >= $date OR a.last_seen_date IS NULL)
MATCH (a)-[r:CAN_REACH]->(b:Asset {tenant_id: $tid})
WHERE r.first_seen_at <= $ts_end
  AND r.last_seen_at >= $ts_start
RETURN a, r, b
```

This would enable:
- Full interactive attack graph for any past date (nodes + edges)
- Animated time-lapse of how the graph evolved week by week
- Device history: "when did this endpoint first appear? when did it start reaching this server?"
- Remediation verification: "after we patched CVE-2023-46604 on July 6th, show me that the path closed"

This is a **Phase 3 feature** — it requires:
1. Neo4j node temporal fields (Step 8 above, in scope for Phase 1)
2. Frontend graph animation player (out of scope for Phase 1)
3. Potentially Neo4j Enterprise for optimized temporal indexing at scale

---

*Document created: 2026-07-06*
*Owned by: BACKEND + FRONTEND agents*
*Related docs: [`architecture.md`](architecture.md), [`api.md`](api.md), [`frontend.md`](frontend.md)*
