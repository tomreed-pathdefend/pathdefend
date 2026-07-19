# PathDefend: Path-Level Risk Scoring

## Context
Attack paths currently have only a coarse `severity` label (critical/high/medium/low) inherited from the worst node in the path. Two critical paths through different protocols and vulnerabilities look identical in severity. This feature adds a continuous `risk_score` (0–10) to each attack path — computed from edge protocol risk × destination node vulnerability data — so paths are sorted and compared meaningfully. Frontend shows paths sorted by score with top 10 visible by default.

---

## Algorithm

### Edge Score (per hop)
```
edge_score = proto_risk × 0.35 + dst_cvss × 0.45 + critical_bonus
```
- `proto_risk` (0–10): inherent lateral-movement risk of the port used on that hop
- `dst_cvss`: CVSS score already stored on the Neo4j destination Asset node (0–10)
- `critical_bonus`: +2.0 if destination node has `critical: true`, else 0
- capped at 10.0

Port risk table:
| Port | Risk | Protocol |
|------|------|----------|
| 445 | 9.0 | SMB (EternalBlue, ransomware) |
| 3389 | 8.5 | RDP |
| 389/636 | 8.0 | LDAP/LDAPS (AD credential attacks) |
| 5985/5986 | 7.5 | WinRM (lateral movement) |
| 1433 | 7.5 | MSSQL |
| 22 | 7.0 | SSH |
| 3306/5432 | 7.0 | MySQL/PostgreSQL |
| 443/8443 | 4.5/5.0 | HTTPS |
| 80/8080 | 4.0/5.0 | HTTP |
| 0/other | 4.0 | unknown |

### Path Score
```
path_risk_score = mean(edge_scores)   # all hops weighted equally
```
Result: float 0–10, rounded to 2 decimal places.

Rationale for mean: a 1-hop path through a CVSS-9.8 SMB target is correctly rated higher than a 4-hop path of low-risk web hops. A 4-hop path where every hop is high risk also scores high — both are dangerous. The mean gives "average exposure per hop" for fair cross-path comparison.

---

## Data Flow
Neo4j Path objects already carry `p.relationships` with `port` and `protocol` properties (written by `scans.py` MERGE). No new data needs to be stored — pure computation from existing graph data.

No Alembic migration needed. `daily_snapshots.attack_paths` is a JSON column; adding `risk_score` to each path dict is backward-compatible.

---

## Step 1 — `backend/app/utils/attack_path_runner.py`

### 1a — Add port risk table + scoring helpers (above `run_attack_paths`)

```python
_PORT_RISK: dict[int, float] = {
    445: 9.0, 3389: 8.5, 389: 8.0, 636: 8.0,
    5985: 7.5, 5986: 7.5, 1433: 7.5,
    22: 7.0, 3306: 7.0, 5432: 7.0,
    8443: 5.0, 8080: 5.0, 443: 4.5, 80: 4.0,
}
_DEFAULT_PORT_RISK = 4.0


def _edge_score(port: int, dst_node: dict) -> float:
    proto_risk = _PORT_RISK.get(port, _DEFAULT_PORT_RISK)
    dst_cvss = float(dst_node.get("cvss_score") or 0.0)
    critical_bonus = 2.0 if dst_node.get("critical") else 0.0
    return min(proto_risk * 0.35 + dst_cvss * 0.45 + critical_bonus, 10.0)


def _path_risk_score(node_ids: list, path_edges: list, nodes_map: dict) -> float:
    if not path_edges:
        return 0.0
    scores = [
        _edge_score(
            path_edges[i]["port"],
            nodes_map.get(node_ids[i + 1], {}) if i + 1 < len(node_ids) else {},
        )
        for i in range(len(path_edges))
    ]
    return round(sum(scores) / len(scores), 2)
```

### 1b — Modify `_collect()` to capture relationship properties

Inside `_collect(p, cves=...)`, after the node loop and before the dedup check:

```python
raw_edges: list[dict] = []
for rel in p.relationships:
    raw_edges.append({
        "port": int(rel.get("port", 0) or 0),
        "protocol": str(rel.get("protocol", "unknown") or "unknown"),
    })
```

Add `"path_edges": raw_edges` to the `paths_out.append({...})` call.

### 1c — Compute risk score in final result loop + sort

In the `for p in paths_out:` loop (lines 212–224), add to each result dict:
```python
"risk_score": _path_risk_score(p["node_ids"], p.get("path_edges", []), nodes_map),
```

After the loop, before `return result`:
```python
result.sort(key=lambda x: x.get("risk_score", 0.0), reverse=True)
```

---

## Step 2 — `frontend/lib/api.ts`

Add `risk_score` to `AttackPathSummary`:
```typescript
export interface AttackPathSummary {
  // ... existing fields ...
  risk_score?: number   // NEW: 0–10 float
}
```

---

## Step 3 — `frontend/app/(dashboard)/attack-paths/page.tsx`

### 3a — Risk score badge helper
```typescript
const riskBadge = (score: number) => {
  const color =
    score >= 8 ? "bg-red-500/20 text-red-400 border-red-500/30" :
    score >= 6 ? "bg-orange-500/20 text-orange-400 border-orange-500/30" :
    score >= 4 ? "bg-yellow-500/20 text-yellow-400 border-yellow-500/30" :
                 "bg-gray-600/20 text-gray-400 border-gray-600/30";
  return (
    <span className={`text-xs px-1.5 py-0.5 rounded border font-mono ${color}`}>
      {score.toFixed(1)}
    </span>
  );
};
```

### 3b — Add badge to path cards
In each path card in the left-panel list (both Snapshot and Scan modes), alongside the existing severity badge:
```tsx
{path.risk_score !== undefined && riskBadge(path.risk_score)}
```

Paths are already sorted by the backend — no client-side sort needed.

### 3c — Top-10 with expand
```typescript
const [showAllPaths, setShowAllPaths] = useState(false);
// Render:
{(showAllPaths ? paths : paths.slice(0, 10)).map(...)}
{paths.length > 10 && (
  <button onClick={() => setShowAllPaths(v => !v)} className="text-xs text-gray-400 hover:text-gray-200 w-full py-2 border-t border-gray-700">
    {showAllPaths ? "Show top 10 only" : `Show all ${paths.length} paths ↓`}
  </button>
)}
```

---

## Files Modified

| File | Change |
|------|--------|
| `backend/app/utils/attack_path_runner.py` | Port risk table + helpers; capture `p.relationships`; add `risk_score`; sort by score |
| `frontend/lib/api.ts` | `risk_score?: number` on `AttackPathSummary` |
| `frontend/app/(dashboard)/attack-paths/page.tsx` | Risk badge; top-10 slice + expand toggle |

**No changes to**: `attack_paths.py`, `scans.py`, `daily_snapshot.py` model, Alembic.

---

## Verification
1. Upload a scan → `GET /api/v1/attack-paths/` → each path has `risk_score`, sorted descending
2. SMB/RDP hops to critical+high-CVSS targets score ≥ 7.0
3. Frontend: snapshot view shows colored risk score badges, top 10 by default, expand if more
4. AI tenant weekly audit passes (risk_score is additive, not breaking)
