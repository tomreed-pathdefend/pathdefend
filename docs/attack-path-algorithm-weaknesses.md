# Attack Path Algorithm Weaknesses

**Last reviewed:** 2026-07-18
**Next review:** 2026-08-18
**Status:** 1 open weakness (W-003 deferred) — 8 fixed 2026-07-18

This document tracks known weaknesses in PathDefend's attack path detection algorithms. It is reviewed monthly and updated as weaknesses are fixed or new ones are discovered.

---

## Background: Two Parallel Systems

PathDefend runs two separate algorithms that must agree but often don't:

1. **Parse-time inference** (`backend/app/utils/k12_inference.py`) — fires immediately on upload from asset types and CVE data alone. No graph required.
2. **Graph traversal** (`backend/app/utils/attack_path_runner.py`) — runs 9 Cypher patterns against the live Neo4j graph. Requires `CAN_REACH` edges to exist.

Several weaknesses stem from these two systems operating on different inputs with different conditions.

---

## Open Weaknesses

### W-001 — Subnet Inference Renders the Graph Meaningless by Default

**Severity:** Critical
**Component:** `backend/app/api/v1/endpoints/scans.py` → `_infer_subnet_edges()`

When no Meraki or FortiGate export has been uploaded, `_infer_subnet_edges()` connects every asset sharing a `/24` subnet to every other asset in that subnet — bidirectionally. For a typical K-12 district with 580 Windows endpoints all on `10.1.1.x`, this creates ~336,000 `CAN_REACH` edges tagged `inferred=true`. All 9 graph traversal patterns then fire because every asset can reach every other asset.

**Effect:** Attack paths are generated but carry no real signal. The graph looks alarming when the network topology is unknown, not necessarily dangerous. A district with no flat network problem and a district with a severe one look identical until Meraki/FortiGate data arrives.

**Fix direction:** Display a prominent "topology unknown" warning in the UI when all `CAN_REACH` edges are inferred. Separate inferred-topology paths from evidence-based paths in the API response. Reduce path count shown to users when only inferred edges exist.

---

### W-002 — `critical=true` Is Overloaded and Too Broad

**Severity:** High
**Component:** `backend/app/api/v1/endpoints/scans.py` lines ~382–386

Every asset of type `server` or `database` is automatically marked `critical=true`, regardless of what that server actually does. A print server, a test VM, and a PowerSchool SIS server all carry `critical=true`. All graph traversal patterns use `critical: true` as the target condition, so every path ending at any server counts.

```python
is_critical = severity in ("critical", "high") or asset_type_val in _server_types
```

**Effect:** Attack path count is inflated. A district with 6 servers generates paths to all 6 with equal urgency, making it impossible to distinguish a student records server from a rarely-used file server.

**Fix direction:** Introduce an asset importance score or `high_value_target` flag. Populate it from asset name matching (e.g. PowerSchool, SIS, AD, DC, database), user tagging, or OS fingerprinting. Reserve `critical=true` for verified high-value targets.

---

### W-003 — Pattern Classification Based on Entry Node, Not Path Evidence

**Severity:** High
**Component:** `backend/app/utils/attack_path_runner.py` → `assign_k12_pattern_id()`

K-12 pattern IDs are assigned entirely from the properties of the **entry node**:
- Has hostname → AP-K12-001 (Staff Phishing → AD)
- Internet-facing, non-Server → AP-K12-002 (Vendor VPN → Ransomware)
- Internet-facing + Server → AP-K12-003 (Unpatched SIS)
- Critical, non-internet-facing → AP-K12-006 (Two-Stage Chain)
- Bare IP → AP-K12-004 (Student Device Pivot)

The path itself — protocols traversed, intermediate hops, CVEs present, alerts fired on intermediate nodes — has no influence on classification.

**Effect:** Pattern names are editorial labels, not evidence-based classifications. "Vendor VPN → Ransomware" fires on any internet-facing non-server endpoint reaching anything critical, even if no VPN exists in the district. A staff laptop using SMB to a DC gets the same label as one using HTTP to a web server.

**Fix direction:** Incorporate path evidence into classification: edge protocols, presence of KEV CVEs on intermediate nodes, TRIGGERED_ALERT nodes along the path. A path is AP-K12-002 only if the entry asset has an observed external connection and the path uses a protocol consistent with remote access (RDP, VPN, SSH).

---

### W-004 — CVE Context Is Lost for Mid-Path Vulnerable Nodes

**Severity:** High
**Component:** `backend/app/utils/attack_path_runner.py` Patterns 3 and 4

Graph patterns that use CVE data (Pattern 3: KEV + internet-facing, Pattern 4: CVSS ≥ 9.0) only check the **entry node** for CVEs. If the CVE is on a mid-path or destination node — e.g. an endpoint reaching a vulnerable SIS server that then reaches the database — the path is found by Pattern 2 (flat network) with no CVE context.

**Effect:** The most dangerous K-12 scenario (endpoint → vulnerable SIS server → student DB) is labeled as a generic flat-network path, not as a CVE exploitation path. The CVE that explains the risk is invisible in the path output.

**Fix direction:** Extend Patterns 3 and 4 to traverse from CVE-carrying nodes regardless of internet-facing status. Add a `cves` array to all path nodes (not just the entry), populated during the batch CVE enrichment query already run in `attack_paths.py`.

---

### W-005 — Deduplication Hides Exposure Breadth

**Severity:** Medium
**Component:** `backend/app/utils/attack_path_runner.py` lines ~460–474

The dedup key is `(entry_type, internet_facing, /24_subnet, target_node_id)`. All endpoints in the same `/24` subnet reaching the same target collapse to one path — the highest-severity representative. 50 staff laptops that can all reach the domain controller appear as a single path.

**Effect:** Paths are deduplicated for readability, but the actual exposure count — "how many endpoints can reach this target?" — is hidden from users. A superintendent asking how many computers can reach the student records server cannot get that answer from the attack paths view.

**Fix direction:** Add `entry_count` to each deduplicated path. Run a supplemental query: `MATCH (n:Asset {type: 'Endpoint', ...}) -[:CAN_REACH*1..4]-> (target) RETURN count(n)`. Expose this in the API response and UI.

---

### W-006 — Blast Radius Computed But Not Used for Prioritization

**Severity:** Medium
**Component:** `backend/app/utils/attack_path_runner.py` lines ~502–526

Blast radius (number of additional critical nodes reachable if the target is compromised) is computed correctly in a batched Neo4j query and attached to each path. However, `result.sort()` sorts by `risk_score`, which is based on port risk and destination CVSS — not blast radius.

**Effect:** A domain controller with blast_radius=8 (compromise it and 8 more critical assets become accessible) may rank below a database with blast_radius=0 if the database has a higher CVSS on a connected vulnerability. The most strategically dangerous paths don't float to the top.

**Fix direction:** Incorporate blast radius into the sort key: `composite_score = risk_score * 0.6 + blast_radius_normalized * 0.4`. Or add a secondary sort: primary by risk_score, secondary by blast_radius descending.

---

### W-007 — Parse-time and Graph-time Conditions Are Inconsistent

**Severity:** Medium
**Component:** `k12_inference.py` vs `attack_path_runner.py`

The two systems use different conditions for the same named patterns:

| Pattern | Parse-time fires when | Graph-time fires when |
|---------|----------------------|-----------------------|
| AP-K12-003 | CVSS ≥ 7 CVE on a server/database asset | Internet-facing asset has KEV CVE and reaches critical node |
| AP-K12-002 | `internet_facing` + server or database | Internet-facing non-server endpoint → critical |
| AP-K12-004 | internet-facing endpoint + server | Non-internet-facing endpoint → critical |

**Effect:** The scan upload summary (parse-time) and the attack paths page (graph-time) can show different patterns. A district sees AP-K12-003 on the scan result card but not in the attack paths list, with no explanation. Trust in both outputs is undermined.

**Fix direction:** Align conditions explicitly. Document the authoritative definition of each pattern in one place and make both systems reference it. Consider making parse-time inference a fast approximation that displays a "verify in attack paths" prompt rather than definitive results.

---

### W-008 — Stale Edges Persist Indefinitely

**Severity:** Medium
**Component:** `backend/app/api/v1/endpoints/scans.py` — `CAN_REACH` edge writes

Asset nodes have a `last_seen_date` that triggers staleness logic (7-day cutoff). `CAN_REACH` edges have `last_seen_at` but no staleness filter is applied in traversal queries. An edge observed once from a decommissioned device or a temporary network connection persists in the graph and generates attack paths indefinitely.

**Effect:** Ghost connections from removed assets, temporary lab setups, or test environments accumulate over time and inflate attack path counts. Pattern 7 (Ghost Accounts) partially catches disabled AD nodes, but not stale connections from active nodes.

**Fix direction:** Add `last_seen_at > (now - 30 days)` filter to traversal queries for non-inferred edges, or run a periodic cleanup job that removes `CAN_REACH` edges not refreshed in the last 30 days.

---

### W-009 — Technique Derivation Falls Back to Static Lists for Most Paths

**Severity:** Low
**Component:** `backend/app/utils/attack_path_runner.py` → `_derive_techniques()`

`_derive_techniques()` derives MITRE ATT&CK techniques from edge `protocol` and `port` fields. Subnet-inferred edges are written with `protocol='inferred'` and `port=0` — neither matches any entry in `_PORT_TECHNIQUES` or `_PROTOCOL_TECHNIQUES`. For the majority of paths (built on inferred edges), the function returns the hardcoded static list for the pattern ID.

**Effect:** Every AP-K12-001 path shows `["T1566.001", "T1204.002", "T1003.001", "T1021.001", "T1005"]` regardless of actual observed behavior. Technique lists are labels, not derived intelligence.

**Fix direction:** When edge protocol is `inferred`, derive techniques from node types alone (destination type `DomainController` → `T1003.001`, `Database` → `T1005`). This produces fewer techniques but they are accurate. Mark inferred techniques with a confidence flag so the UI can distinguish observed from inferred.

---

## Fix Priority Matrix

| ID | Weakness | Effort | Impact | Priority | Status |
|----|----------|--------|--------|----------|--------|
| W-001 | Subnet inference renders graph meaningless | Medium | Critical | **P0** | ✅ Fixed 2026-07-18 |
| W-002 | `critical=true` too broad | Medium | High | **P1** | ✅ Fixed 2026-07-18 |
| W-003 | Classification from entry node only | High | High | **P1** | Deferred |
| W-004 | CVE context lost for mid-path nodes | Medium | High | **P1** | ✅ Fixed 2026-07-18 |
| W-006 | Blast radius not used for sort | Low | Medium | **P2** | ✅ Fixed 2026-07-18 |
| W-005 | Dedup hides exposure breadth | Low | Medium | **P2** | ✅ Fixed 2026-07-18 |
| W-007 | Parse-time vs graph-time inconsistency | Medium | Medium | **P2** | ✅ Fixed 2026-07-18 |
| W-008 | Stale edges persist indefinitely | Low | Medium | **P2** | ✅ Fixed 2026-07-18 |
| W-009 | Technique derivation falls back to static | Low | Low | **P3** | ✅ Fixed 2026-07-18 |

---

## Review Log

| Date | Reviewer | Changes |
|------|----------|---------|
| 2026-07-18 | Initial | Document created. 9 weaknesses identified from code review. |
| 2026-07-18 | Fix sprint | Fixed W-001, W-002, W-004, W-005, W-006, W-007, W-008, W-009. W-003 deferred (evidence-based pattern classification — high effort). |
