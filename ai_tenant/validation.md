# AI Tenant — Validation

## Purpose

Validation is what separates a running AI tenant from a useful one. The system can be running and still silently producing wrong results. This document defines exactly how the auditor agent determines correctness — every check, every threshold, every failure condition.

---

## Validation Architecture

```
Every Monday 10:30am:

Auditor reads:
  1. IT Admin upload log (what was uploaded this week)
  2. Attacker event log (any injections this week)
  3. PathDefend API (scan results, attack paths, risk scores)
  4. Neo4j directly (graph integrity)

Auditor produces:
  1. Weekly audit report (pass/fail per check)
  2. Consecutive passing weeks counter
  3. Failure log (if any checks failed)
  4. Trend data (scores over time, asset count over time)
```

---

## Validation Layers

### Layer 1 — Upload Validation
*Did the data get in?*

| Check | Method | Pass Condition | Failure |
|-------|--------|---------------|---------|
| All scheduled uploads completed | Read IT Admin log | All tools in schedule have a scan ID this week | Missing scan for any scheduled tool |
| All uploads returned HTTP 201 | IT Admin log | Status code 201 for each upload | Any non-201 for a valid upload |
| All scans reached `completed` | `GET /scans/{id}` | `status = "completed"` within 120s | Status stuck at `pending` or `failed` |
| Parse error count | `result_summary.parse_errors` | ≤ 5% of rows have parse errors | > 5% parse errors on clean data |
| Asset count per scan | `result_summary.assets_discovered` | Within expected range (see below) | Outside expected range |

**Expected asset count ranges:**

| Parser | Expected Min | Expected Max | Note |
|--------|-------------|-------------|------|
| `defender_endpoint` | 570 | 620 | Staff laptops + servers |
| `tenable` | 15 | 25 | Servers only |
| `active_directory` (computers) | 580 | 640 | Computers + servers |
| `active_directory` (users) | 585 | 630 | All user accounts |
| `cisco_meraki` | 0 | 50 | Meraki produces connections not assets |

---

### Layer 2 — Attack Path Validation
*Did the right paths fire?*

| Check | Method | Pass Condition | Failure |
|-------|--------|---------------|---------|
| AP-K12-001 present | `GET /api/v1/attack-paths/` | ID `AP-K12-001` in list | Missing |
| AP-K12-002 present | `GET /api/v1/attack-paths/` | ID `AP-K12-002` in list | Missing |
| AP-K12-003 present | `GET /api/v1/attack-paths/` | ID `AP-K12-003` in list | Missing |
| AP-K12-005 present | `GET /api/v1/attack-paths/` | ID `AP-K12-005` in list | Missing |
| AP-K12-006 present | `GET /api/v1/attack-paths/` | ID `AP-K12-006` in list | Missing |
| AP-K12-008 present | `GET /api/v1/attack-paths/` | ID `AP-K12-008` in list | Missing |
| No unexpected paths | `GET /api/v1/attack-paths/` | Only known K-12 paths | Unknown path ID appears |
| AP-K12-001 severity | Path record | `severity = "critical"` | Wrong severity |
| AP-K12-002 severity | Path record | `severity = "critical"` | Wrong severity |
| AP-K12-003 severity | Path record | `severity = "critical"` | Wrong severity |
| AP-K12-008 severity | Path record | `severity = "critical"` | Wrong severity |

**Why AP-K12-004 was replaced by AP-K12-008 (2026-07-14):**
AP-K12-004 ("Student Device → Administrative Network Pivot") was a heuristic path — it fired whenever student endpoints and servers were both present, even without observed traffic. AP-K12-008 ("Student VLAN → Server VLAN (Observed Traffic)") fires only when real non-inferred Meraki/FortiGate traffic is confirmed crossing the VLAN boundary. Pattern 8 in `attack_path_runner.py` runs before Pattern 2 and claims the same dedup slots with a higher-quality finding. Both tenants always have Meraki data present, so AP-K12-008 is guaranteed while AP-K12-004 is permanently superseded.

**Note on "no unexpected paths":** If the attacker agent injected data that should produce a new finding, the auditor reads the attacker event log first and adjusts expectations accordingly.

**New paths not yet in required set (fire conditionally):**
- AP-K12-007 (Ghost Account): requires disabled computer with observed traffic — no disabled computers in current sim
- AP-K12-009 (Direct DB Access): requires SQL-port flows — no generator produces these yet
- AP-K12-010 (Domain Admin Exposure): requires cross-scan identity+network correlation — deferred to graph tier

---

### Layer 3 — Risk Score Validation
*Is the score numerically correct?*

| Check | Method | Pass Condition | Failure |
|-------|--------|---------------|---------|
| Score is numeric | `result_summary.risk_score` | Float between 0.0 and 10.0 | Non-numeric, null, or out of range |
| Score reflects all 4 paths | `result_summary.risk_score` | ≥ 7.5 when all 4 paths active | < 7.5 with all 4 active |
| Score is capped at 10.0 | `result_summary.risk_score` | ≤ 10.0 always | > 10.0 (math error) |
| Score responds to changes | Compare to prior week | If attacker added critical CVE, score ≥ prior week | Score unchanged after new critical finding |

**Score baseline for LUSD (updated 2026-07-14):**
With permanent seeded data (all 6 required paths always active):
- 5+ critical paths × 2.5 each = 12.5+
- Base = 1.0
- Total = 10.0 (capped — excess above 10.0 is absorbed by cap)
- **Expected: 10.0 every week unless data changes**

Note: AP-K12-008 (critical) replaced AP-K12-004 (high), raising the raw score above cap.
The cap ensures the reported score stays at 10.0 regardless of how many critical paths fire.

---

### Layer 4 — Graph Integrity Validation
*Is Neo4j correct?*

| Check | Cypher Query | Pass Condition | Failure |
|-------|-------------|---------------|---------|
| SIS server exists | `MATCH (n:Asset {name: 'sis-server.lusd.local'}) RETURN n` | Node exists | Node missing |
| SIS is internet-facing | `MATCH (n:Asset {name: 'sis-server.lusd.local'}) RETURN n.internet_facing` | `true` | `false` or null |
| SIS is critical | `MATCH (n:Asset {name: 'sis-server.lusd.local'}) RETURN n.critical` | `true` | `false` |
| DC01 exists | `MATCH (n:Asset {name: 'dc01.lusd.local'}) RETURN n` | Node exists | Node missing |
| Asset count in range | `MATCH (n:Asset {tenant_id: $tenant}) RETURN count(n)` | 1,000 — 3,000 | Outside range |
| No orphaned nodes | `MATCH (n:Asset) WHERE NOT (n)--() RETURN count(n)` | 0 | > 0 |
| Attack path edge exists | `MATCH p=(a {internet_facing:true})-[:CAN_REACH*1..6]->(b {critical:true}) RETURN count(p)` | ≥ 1 | 0 paths in graph |

---

### Layer 5 — Negative Scenario Validation
*Did the right paths NOT fire?*

These are checked during chaos agent weeks, not every week. The auditor reads the chaos event log to know which negative scenarios were submitted.

| Chaos Scenario | Check | Pass Condition |
|---------------|-------|---------------|
| No internet-facing assets submitted | AP-K12-002 absent | Path not in result_summary |
| All CVSS < 7.0 submitted | AP-K12-003 absent | Path not in result_summary |
| Endpoints-only submitted (no servers) | AP-K12-001 and AP-K12-008 absent | Paths not in result_summary |
| CVSS exactly 6.9 | AP-K12-003 absent | Path not in result_summary |
| No network scan uploaded | AP-K12-008 absent | Path not in result_summary (requires observed Meraki/FortiGate edges) |

---

### Layer 6 — API Reliability Validation
*Did the product handle edge cases correctly?*

After chaos agent submissions:

| Chaos Submitted | Expected API Response | Failure |
|----------------|----------------------|---------|
| Malformed CSV | HTTP 422 with error detail | HTTP 500 or silent accept |
| Empty file | HTTP 400 with error detail | HTTP 500 or silent accept |
| Oversized file | HTTP 200 or 413, no crash | Timeout or 500 |
| Invalid auth token | HTTP 401 | HTTP 500 |
| Concurrent uploads | All return 201 | Race condition → missing scans |

---

## Consecutive Passing Weeks Counter

This is the primary readiness metric:

```
Phase 1 complete: 4 consecutive passing weeks
Phase 2 complete: 8 consecutive passing weeks
Ready for first real customer: 13 consecutive passing weeks (90 days)
```

The counter resets to 0 on any FAIL week. A single failure — even a minor one — resets the clock. This enforces that reliability is not a trend, it is a requirement.

**Counter stored in:** `ai_tenant/logs/consecutive_passes.json`

```json
{
  "current_streak": 7,
  "last_failure": "2026-W20",
  "last_failure_reason": "AP-K12-003 missing from tenable scan — parser bug in CVSS float parsing",
  "all_time_best": 7,
  "history": [
    {"week": "2026-W21", "result": "PASS"},
    {"week": "2026-W22", "result": "PASS"},
    ...
  ]
}
```

---

## Failure Classification

Not all failures are equal. The auditor classifies failures by severity:

| Class | Description | Example | Action |
|-------|-------------|---------|--------|
| **P0 — Silent wrong result** | PathDefend accepted data and returned incorrect attack paths | AP-K12-003 doesn't fire despite CVSS 9.8 CVE | Immediate fix required. Resets counter. |
| **P1 — Missing path** | A path that should fire doesn't | AP-K12-002 missing from result | High priority fix. Resets counter. |
| **P2 — Error on valid data** | 500 or 422 on correctly formatted data | Defender CSV returns 422 parse error | Fix required. Resets counter. |
| **P3 — Graph inconsistency** | Neo4j doesn't match API results | API shows 0 attack paths but graph has edges | Fix required. Resets counter. |
| **P4 — Performance issue** | Scan takes > 120 seconds | Large Tenable file times out | Fix before scaling. Resets counter. |
| **P5 — UX issue** | No crash, but confusing for users | "CVSS" jargon in board report | Log for product roadmap. Does NOT reset counter. |

---

## Known Attack Path False-Negative Pattern

If a P1 failure occurs (missing attack path) but the underlying data in Neo4j looks correct (correct `internet_facing`, `type`, edges present), suspect the **Cypher LIMIT exhaustion** issue before assuming a bug in the generators or parsers:

1. Neo4j's `LIMIT N` is applied **before** Python deduplication in `attack_path_runner.py`.
2. As the graph grows, redundant paths (many endpoints → same target, different intermediate nodes) can fill the LIMIT and crowd out less-common but important paths.
3. All 4 patterns use `LIMIT 500` as of 2026-07-10. If this is regressed to a smaller value, paths will silently disappear from audits after enough weekly cycles.

**Quick check:** Run `GET /api/v1/network/` for the tenant and verify the expected entry node has correct `src_facing` and `src_type` properties. If the node properties are correct but the path is still missing, it is a LIMIT issue — not a data issue.

**Fix:** Ensure `backend/app/utils/attack_path_runner.py` patterns all use `LIMIT 500`. See "Known Bugs and Postmortems" in `CLAUDE.md` for full postmortems on AP-K12-003 and AP-K12-004.

---

## Weekly Audit Report Template

```
═══════════════════════════════════════════════════════
LAKEWOOD UNIFIED — PathDefend Weekly Audit
Week: [YYYY-WXX] | Run: [timestamp]
═══════════════════════════════════════════════════════

UPLOADS (Layer 1)
  defender_endpoint ........ PASS (592 assets, 12.4s, 0 errors)
  tenable .................. PASS (22 vulns on 18 hosts, 7.1s)
  active_directory/computers PASS (608 assets, 5.2s)
  active_directory/users ... PASS (601 assets, 4.8s)
  cisco_meraki ............. PASS (1,847 connections, 9.3s)
  defender_alerts .......... PASS (5 alerts, 2.1s)
  sentinel ................. PASS (2 incidents, 1.8s)

ATTACK PATHS (Layer 2)
  AP-K12-001 (critical) .... PASS ✓
  AP-K12-002 (critical) .... PASS ✓
  AP-K12-003 (critical) .... PASS ✓ (CVE-2023-46604, CVSS 9.8)
  AP-K12-005 (critical) .... PASS ✓
  AP-K12-006 (critical) .... PASS ✓
  AP-K12-008 (critical) .... PASS ✓ (observed Meraki student→server traffic)
  Unexpected paths ......... NONE ✓

RISK SCORE (Layer 3)
  Score: 10.0/10.0 ......... PASS (expected: 7.5–10.0)
  Delta from last week: 0.0  PASS (no new findings)

GRAPH INTEGRITY (Layer 4)
  Total assets: 1,247 ....... PASS (±1.2% from last week)
  Orphaned nodes: 0 ......... PASS
  SIS server: present ....... PASS
  SIS internet_facing: true . PASS
  SIS critical: true ........ PASS
  Attack path edges: 14 ..... PASS (≥1 required)

CHAOS/ATTACKER EVENTS THIS WEEK
  None recorded.

═══════════════════════════════════════════════════════
OVERALL: ✅ PASS
Consecutive passing weeks: 8 / 13 needed for first customer
═══════════════════════════════════════════════════════
```

---

## Trend Tracking

The auditor maintains a trend log for the product team to review:

```
ai_tenant/logs/trends.json
{
  "risk_score_by_week": {"2026-W20": 10.0, "2026-W21": 10.0, ...},
  "asset_count_by_week": {"2026-W20": 1231, "2026-W21": 1247, ...},
  "attack_paths_by_week": {"2026-W20": 4, "2026-W21": 4, ...},
  "parse_errors_by_week": {"2026-W20": 0, "2026-W21": 0, ...},
  "scan_duration_p95_by_week": {"2026-W20": 14.2, "2026-W21": 12.4, ...}
}
```

This is the data that becomes the sales asset: *"13 consecutive weeks of perfect operation, zero missed attack paths, risk score stable at 10.0 as designed."*
