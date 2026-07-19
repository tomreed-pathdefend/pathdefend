# PathDefend Attack Path Engine — Upgrade Plan

**Document status:** Living document — update as items are implemented
**Based on:** Analysis of `backend/app/utils/attack_path_runner.py` and `backend/app/api/v1/endpoints/scans.py`
**Purpose:** Prioritized roadmap to evolve the current rule-based K-12 engine into a general-purpose, graph-native attack path platform

---

## Executive Summary

The current engine works correctly for the 4 K-12 patterns it was designed to detect. However, it has 10 structural weaknesses that limit detection coverage, accuracy, and scalability. This document describes each weakness, its practical impact, and a concrete solution. Items are ordered by customer-facing impact.

---

## Current Architecture (Baseline)

```
Upload scan file
    ↓
Parser (one of 44) → assets[], vulns[], connections[]
    ↓
Neo4j MERGE:
    Asset nodes  — keyed by (tenant_id, ip_address) or (tenant_id, id)
    CAN_REACH edges — keyed by (src_ip, tgt_ip, protocol, port)
    HAS_VULNERABILITY edges — from vuln data
    ↓
4 fixed Cypher traversals (LIMIT 500 / 10)
    ↓
Python dedup by (entry.type, entry.internet_facing, entry.subnet, target.id)
    ↓
Classify into AP-K12-001..004 by entry node properties only
    ↓
Assign static MITRE technique list per pattern ID
```

---

## Weakness 1 — No Network Data = No Paths

### Problem

Every attack path requires `CAN_REACH` edges in Neo4j. Those edges only appear when the customer uploads network traffic exports (Meraki, firewall logs, NetFlow). Without them, the graph has nodes but zero edges — so zero paths are detected, even if the network is completely flat.

Most customers upload endpoint scanners (Defender, Tenable, CrowdStrike) and AD exports first. Network exports are harder to obtain. This means the majority of new customers see **zero attack paths on their first upload**, which is a critical onboarding failure.

### Solution

**Phase A — Subnet-based inference (immediate)**

When no `CAN_REACH` edges exist for a tenant, infer reachability from IP subnets. Devices in the same /24 subnet can reach each other by default. Devices in different subnets can reach each other unless a firewall rule explicitly blocks them.

```python
# In scans.py, after writing assets to Neo4j:
# If this tenant has no CAN_REACH edges yet, run subnet inference
edge_count = neo4j.run(
    "MATCH (:Asset {tenant_id: $tid})-[r:CAN_REACH]->(:Asset {tenant_id: $tid}) "
    "RETURN count(r) AS cnt", tid=tenant_id
).single()["cnt"]

if edge_count == 0:
    neo4j.run("""
        MATCH (a:Asset {tenant_id: $tid}), (b:Asset {tenant_id: $tid})
        WHERE a <> b
          AND a.ip_address <> '' AND b.ip_address <> ''
          AND a.ip_address STARTS WITH split(b.ip_address, '.')[0] + '.'
                                     + split(b.ip_address, '.')[1] + '.'
        MERGE (a)-[r:CAN_REACH {protocol: 'inferred', port: 0}]->(b)
        ON CREATE SET r.inferred = true, r.first_seen_at = $now
    """, tid=tenant_id, now=datetime.utcnow().isoformat())
```

Mark inferred edges with `inferred: true` so the UI can show them with a dashed style and a "⚠ Inferred connectivity — upload firewall export to confirm" banner.

**Phase B — Firewall rule import**

Add parsers for firewall rule exports (Palo Alto, FortiGate, Cisco ACL). A rule `permit ip 10.1.0.0/16 10.2.0.0/16` directly creates `CAN_REACH` edges between those subnets without requiring observed traffic.

**Phase C — AD trust inference**

Domain-joined machines have implicit RPC/SMB/Kerberos reachability to domain controllers. After an AD export, automatically add `CAN_REACH` edges from all domain-joined endpoints to all DCs on ports 445, 88, 135.

---

## Weakness 2 — Only 4 Hardcoded Patterns

### Problem

All paths are forced into 4 predefined K-12 templates. Classification uses only the **entry node's properties** — the intermediate hops are ignored. A 6-hop path through a credential store and a domain controller gets the same label as a 1-hop direct connection, as long as the entry node looks the same.

This prevents detection of:
- Cloud IAM privilege escalation paths
- Supply chain / third-party vendor paths
- Cross-segment paths that don't match any of the 4 shapes
- Healthcare, finance, and manufacturing breach patterns (Phase 3 verticals)

### Solution

**Replace hardcoded patterns with a pattern catalogue stored in the database.**

```sql
CREATE TABLE attack_patterns (
    id          VARCHAR PRIMARY KEY,
    slug        VARCHAR NOT NULL,        -- "ap-k12-001", "ap-cloud-001", etc.
    name        VARCHAR NOT NULL,
    industry    VARCHAR,                 -- "k12", "healthcare", "all"
    description TEXT,
    cypher      TEXT NOT NULL,           -- the Cypher MATCH query
    techniques  JSON,                    -- MITRE technique IDs
    severity    VARCHAR DEFAULT 'medium',
    enabled     BOOLEAN DEFAULT TRUE,
    created_at  TIMESTAMP
);
```

Each pattern is a row with its own Cypher query. The runner iterates all enabled patterns for the tenant's industry:

```python
def run_attack_paths(tenant_id: str, neo4j, db) -> list[dict]:
    industry = get_tenant_industry(tenant_id, db)  # "k12", "healthcare", etc.
    patterns = db.query(AttackPattern).filter(
        AttackPattern.enabled == True,
        or_(AttackPattern.industry == industry, AttackPattern.industry == "all")
    ).all()
    results = []
    for pattern in patterns:
        for record in neo4j.run(pattern.cypher, tid=tenant_id):
            results.append(build_path(record, pattern))
    return results
```

New patterns can be added for any industry without code changes. The K-12 patterns become the first 4 rows in the table.

**Additional patterns to add immediately:**

| ID | Name | Cypher shape |
|----|------|-------------|
| AP-CLOUD-001 | Overprivileged Lambda → S3 Data Exfil | `(fn:Lambda)-[:HAS_ROLE]->(r:IAMRole)-[:CAN_ACCESS]->(s:S3)` |
| AP-CLOUD-002 | Public EC2 → Internal RDS | `(ec2 {internet_facing:true})-[:CAN_REACH]->(rds {type:'RDS'})` |
| AP-CRED-001 | Credential Dump → Domain Admin | `(a)-[:HAS_ALERT {technique:'T1003.001'}]->... -[:CAN_REACH]->(dc {type:'DomainController'})` |
| AP-SUPPLY-001 | Third-Party VPN → Internal Pivot | `(vpn {provider:'vendor'})-[:CAN_REACH*1..4]->(target {critical:true})` |

---

## Weakness 3 — Static MITRE Techniques Per Pattern

### Problem

Every path classified as AP-K12-001 receives exactly the same 5 MITRE techniques regardless of what the path actually traversed:

```python
_K12_TECHNIQUES = {
    "AP-K12-001": ["T1566.001", "T1204.002", "T1003.001", "T1021.001", "T1005"],
}
```

A direct phishing → file server path and a phishing → DC → SIS → DB path are both labeled with credential dumping (`T1003.001`) and lateral movement (`T1021.001`), even when the path had no DC and no credential store.

### Solution

**Derive techniques from the actual path traversal.**

Define a mapping from edge type and node type pairs to MITRE techniques:

```python
EDGE_TECHNIQUES = {
    ("CAN_REACH", "protocol:RDP"):          "T1021.001",
    ("CAN_REACH", "protocol:SMB"):          "T1021.002",
    ("CAN_REACH", "protocol:SSH"):          "T1021.004",
    ("CAN_REACH", "protocol:Kerberos"):     "T1558",
    ("HAS_VULNERABILITY", "is_kev:true"):   "T1190",
    ("HAS_ROLE", None):                     "T1078",
}

NODE_TECHNIQUES = {
    "DomainController":  "T1003.001",   # implies credential dumping opportunity
    "CredentialStore":   "T1555",
    "EmailServer":       "T1114",
    "Database":          "T1005",
}
```

When serializing a path, walk the nodes and edges and union the applicable techniques:

```python
def derive_techniques(path_nodes, path_edges, node_types):
    techniques = set()
    for edge in path_edges:
        key = (edge.type, f"protocol:{edge.protocol}")
        if key in EDGE_TECHNIQUES:
            techniques.add(EDGE_TECHNIQUES[key])
    for nid in path_nodes:
        ntype = node_types.get(nid, "")
        if ntype in NODE_TECHNIQUES:
            techniques.add(NODE_TECHNIQUES[ntype])
    return sorted(techniques)
```

This makes each path's technique list a truthful reflection of what it traversed.

---

## Weakness 4 — Subnet-Level Deduplication Discards High-Risk Variants

### Problem

The dedup key collapses all paths from the same subnet to the same target into one:

```python
pattern_key = (entry.type, entry.internet_facing, ip_subnet(entry.ip_address), target.id)
```

A clean endpoint and a CVSS-9.8-compromised endpoint in the same /16 are treated as identical. The high-severity path may be discarded while the low-severity representative is kept (since Neo4j returns paths in traversal order, not severity order).

### Solution

**Sort by severity before dedup, so the worst path in each subnet survives.**

```python
# Before deduplication loop:
raw_paths = sorted(raw_paths, key=lambda p: sev_order.get(p["severity"], 0), reverse=True)
# Now iterate — the first path in each dedup bucket is the highest-severity one
```

Additionally, **promote paths with active alerts or KEV CVEs** out of subnet dedup entirely — they should always appear as distinct paths regardless of subnet overlap:

```python
def should_skip_dedup(path: dict) -> bool:
    return bool(path.get("cves")) or bool(path.get("has_active_alert"))
```

---

## Weakness 5 — No Credential / Identity Paths (Largest Coverage Gap)

### Problem

The graph has `HAS_ROLE` edges from AD exports but none of the 4 Cypher patterns use them. The most common real K-12 breach pattern is:

```
Phishing email → user opens attachment → credential stolen
→ attacker logs into SIS portal with stolen AD credentials
→ exports FERPA student records
```

There is no network traffic in this chain. No `CAN_REACH` edges are created. The current engine **cannot detect this entire attack class**.

This is not a K-12-specific gap — every ransomware incident, every cloud breach, and every insider threat scenario involves credential misuse.

### Solution

**Add a credential path traversal that uses identity relationships.**

**Step 1**: When processing AD exports, create `HAS_ACCESS` edges:

```cypher
// AD user → systems they have admin rights on
MERGE (u:Asset {tenant_id: $tid, id: $user_id})
MERGE (s:Asset {tenant_id: $tid, id: $system_id})
MERGE (u)-[:HAS_ACCESS {role: $role, via: 'AD'}]->(s)
```

**Step 2**: Add a credential path Cypher pattern:

```cypher
-- AP-CRED-001: Identity with access to critical system
MATCH (entry:Asset {tenant_id: $tid, type: 'Identity'})
      -[:HAS_ACCESS*1..3]->
      (target:Asset {tenant_id: $tid, critical: true})
WHERE entry <> target
RETURN path LIMIT 200
```

**Step 3**: Add credential escalation pattern using known techniques:

```cypher
-- AP-CRED-002: Alert on credential dumping technique + path to critical target
MATCH (entry:Asset {tenant_id: $tid})-[:HAS_ALERT]->(a:Alert)
WHERE a.mitre_technique IN ['T1003', 'T1003.001', 'T1555']
MATCH path = (entry)-[:CAN_REACH|HAS_ACCESS*1..4]->(target:Asset {tenant_id: $tid, critical: true})
RETURN path, a.mitre_technique AS technique LIMIT 100
```

---

## Weakness 6 — IP-Based MERGE Causes DHCP Collision

### Problem

All assets with an IP address are merged by `(tenant_id, ip_address)`. In DHCP environments, `10.1.2.50` last week was a Windows laptop; today it is a Chromebook. Both scans merge onto the same Neo4j node, combining properties including `cvss_score`, `critical`, and `internet_facing`. A high-CVE vulnerability from the old device persists on the current device's node, creating phantom attack paths.

### Solution

**Scope nodes by a time window, not just by IP.**

Add a `last_seen_date` property and treat nodes as expired if not seen in N days:

```cypher
MERGE (n:Asset {tenant_id: $tid, ip_address: $ip})
ON CREATE SET n.first_seen_date = $today, n.last_seen_date = $today, ...
ON MATCH SET
    n.last_seen_date = $today,
    -- Reset high-risk properties if the node hasn't been seen in 7 days
    n.cvss_score = CASE
        WHEN date($today) - date(n.last_seen_date) > 7
        THEN $cvss_score          -- new scan overwrites stale data
        ELSE CASE WHEN $cvss_score > n.cvss_score THEN $cvss_score ELSE n.cvss_score END
    END
```

Additionally, prefer MAC address as the merge key when parsers provide it (Jamf, Intune, CrowdStrike all export MAC addresses). MAC is hardware-stable; IP is not.

**Long-term**: Move to `(tenant_id, mac_address)` merge key when MAC is available, fall back to `(tenant_id, ip_address, week_number)` for IP-only sources.

---

## Weakness 7 — KEV and CVSS Patterns Capped at LIMIT 10

### Problem

Patterns 3 (KEV vulnerabilities) and 4 (CVSS ≥ 9.0) use `LIMIT 10`:

```cypher
RETURN path, collect(v.cve) as cves LIMIT 10
```

Patterns 1 and 2 were updated to LIMIT 500 after a production bug (AP-K12-004 was silently missing). Patterns 3 and 4 were not updated at the same time. A tenant with 50+ internet-facing assets carrying KEV CVEs will silently miss up to 40 of them.

### Solution

**Apply the same LIMIT 500 fix to Patterns 3 and 4.**

The same reasoning applies: Neo4j LIMIT is applied before Python deduplication. Python dedup collapses results to O(subnets × targets) regardless of the input size. A larger LIMIT costs negligible Neo4j time on graphs of this scale (<50k nodes) but prevents silent misses.

```cypher
-- Pattern 3 fix:
RETURN path, collect(v.cve) as cves LIMIT 500

-- Pattern 4 fix:
RETURN path, collect(v.cve) as cves LIMIT 500
```

**This is the only item in this document that is a one-line fix with zero design risk.**

---

## Weakness 8 — No Path-Level Risk Scoring

### Problem

Path severity is computed as the maximum severity of any single node on the path:

```python
path_severity = max(nodes_map[nid]["severity"] for nid in path_node_ids)
```

This means:
- A 6-hop path through 6 high-severity nodes scores the same as a 1-hop path through 1 high-severity node
- A path with 3 KEV CVEs in the chain scores the same as one with none
- Active alerts on intermediate nodes are not factored in
- All paths of the same pattern appear equally urgent in the UI

### Solution

**Compute a numeric `risk_score` (0–10) per path using a weighted formula.**

```python
def path_risk_score(path_nodes: list[dict], cves: list[str], alerts: list[dict]) -> float:
    base = max((sev_order.get(n["severity"], 0) for n in path_nodes), default=0) * 2.0

    # Penalize for short exploitable chains (fewer hops = easier to exploit)
    hop_penalty = max(0, (4 - len(path_nodes))) * 0.5

    # Boost for KEV CVEs in the chain
    kev_boost = min(len([c for c in cves if c in KEV_SET]) * 1.0, 3.0)

    # Boost for active alerts on path nodes (T1003, T1566, etc.)
    alert_boost = min(len(alerts) * 0.5, 2.0)

    # Boost for critical-severity CVE on entry node
    entry_cvss_boost = min(path_nodes[0].get("cvss_score", 0) / 5.0, 1.5) if path_nodes else 0

    score = base + hop_penalty + kev_boost + alert_boost + entry_cvss_boost
    return round(min(score, 10.0), 2)
```

Store `risk_score` on each path in `daily_snapshots.attack_paths` and expose it in the API. Use it to sort paths in the UI (currently sorted by severity string, which cannot differentiate within a severity tier).

> **Implementation plan:** See [`docs/Path_Risk_Scoring_Plan.md`](Path_Risk_Scoring_Plan.md) for the refined algorithm (edge-protocol × destination-CVSS weighting, port risk table, mean normalization) and step-by-step implementation guide.

---

## Weakness 9 — No Pivot Chain / Blast Radius Modeling

### Problem

All 4 patterns are single-source → single-target with no modeling of what happens *after* the first target is compromised. Real breaches are multi-stage:

```
Student Chromebook → pivot to DC (compromise DC)
    → DC is now a launch point for the entire network
    → DC → SIS server → student database
    → DC → file server → staff payroll data
    → DC → email server → credential harvest for all staff
```

The current engine detects `Student → DC` as one path and `Student → SIS` as another. It does not model that compromising the DC makes all subsequent targets trivially reachable — i.e. the DC is a **single point of catastrophic failure**.

### Solution

**Phase A — Blast radius scoring**

After running path detection, compute the blast radius of each critical node: how many other critical nodes become reachable if this node is compromised?

```cypher
MATCH (pivot:Asset {tenant_id: $tid, critical: true})
MATCH (pivot)-[:CAN_REACH*1..4]->(downstream:Asset {tenant_id: $tid, critical: true})
WHERE pivot <> downstream
RETURN pivot.name AS pivot, count(DISTINCT downstream) AS blast_radius
ORDER BY blast_radius DESC
```

Expose this as a `blast_radius` field on Asset nodes. Highlight high-blast-radius nodes in the graph UI (e.g. pulsing red border). A DC with `blast_radius: 8` is a higher remediation priority than a SIS server with `blast_radius: 1`.

**Phase B — Multi-stage path chains**

Add a new Cypher pattern that explicitly models compromise propagation:

```cypher
-- AP-CHAIN-001: Two-stage compromise chain
MATCH path1 = (entry:Asset {tenant_id: $tid, internet_facing: true})
              -[:CAN_REACH*1..4]->(pivot:Asset {tenant_id: $tid, critical: true})
MATCH path2 = (pivot)-[:CAN_REACH*1..4]->(final:Asset {tenant_id: $tid, critical: true})
WHERE entry <> pivot AND pivot <> final
RETURN entry, pivot, final, path1, path2 LIMIT 50
```

---

## Weakness 10 — `internet_facing` Depends Entirely on Parser Accuracy

### Problem

Whether Pattern 1 and Pattern 2 fire depends on `internet_facing: true` being set on the entry node. This is set by the parser — and parsers vary in how reliably they export this flag. If a parser omits it (e.g. an AD export that doesn't know which servers are internet-exposed), those nodes are invisible to Pattern 1.

There is no independent validation. A public IP address (non-RFC1918) that is not tagged `internet_facing` by its parser will never trigger an internet-facing path, even though it factually is internet-facing.

### Solution

**Add IP-based internet_facing inference as a post-processing step.**

After all assets are written to Neo4j, run a correction pass:

```python
RFC1918 = [
    re.compile(r"^10\."),
    re.compile(r"^172\.(1[6-9]|2[0-9]|3[01])\."),
    re.compile(r"^192\.168\."),
    re.compile(r"^127\."),
    re.compile(r"^169\.254\."),
    re.compile(r"^::1$"),
]

def _is_external_ip(ip: str) -> bool:
    return bool(ip) and not any(p.match(ip) for p in RFC1918)
```

This function already exists in `scans.py` for Meraki connections — apply it universally:

```cypher
// After asset write loop — correct internet_facing based on actual IP
MATCH (n:Asset {tenant_id: $tid})
WHERE n.ip_address <> '' AND NOT n.ip_address STARTS WITH '10.'
  AND NOT n.ip_address STARTS WITH '192.168.'
  AND NOT n.ip_address STARTS WITH '172.'
SET n.internet_facing = true
```

This guarantees that any asset with a public IP is treated as internet-facing regardless of what the parser reported.

---

## Implementation Priority

| # | Item | Effort | Customer Impact | Recommended Phase |
|---|------|--------|-----------------|-------------------|
| ~~7~~ | ~~Fix LIMIT 10 on Patterns 3 & 4~~ | ~~5 min~~ | ~~High — silent misses fixed~~ | ✅ **Done 2026-07-12** |
| ~~8~~ | ~~Path-level risk scoring~~ | ~~3 days~~ | ~~High — meaningful prioritization~~ | ✅ **Done 2026-07-12** |
| ~~10~~ | ~~IP-based internet_facing correction~~ | ~~1 day~~ | ~~High — more paths detected~~ | ✅ **Done 2026-07-12** |
| ~~4~~ | ~~Sort before dedup~~ | ~~1 day~~ | ~~Medium — highest-risk path survives~~ | ✅ **Done 2026-07-12** |
| ~~1A~~ | ~~Subnet-based edge inference~~ | ~~3 days~~ | ~~Critical — zero paths → real paths~~ | ✅ **Done 2026-07-12** |
| ~~3~~ | ~~Technique derivation from path~~ | ~~4 days~~ | ~~Medium — accurate MITRE mapping~~ | ✅ **Done 2026-07-12** |
| ~~6~~ | ~~DHCP collision / MAC merge~~ | ~~1 week~~ | ~~Medium — prevents phantom paths~~ | ✅ **Done 2026-07-12** |
| ~~5~~ | ~~Credential / identity paths~~ | ~~2 weeks~~ | ~~Critical — new attack class detected~~ | ✅ **Done 2026-07-12** |
| ~~2~~ | ~~Pattern catalogue in database~~ | ~~2 weeks~~ | ~~High — enables Phase 3 verticals~~ | ✅ **Done 2026-07-12** |
| ~~9~~ | ~~Blast radius + multi-stage chains~~ | ~~3 weeks~~ | ~~High — shows true risk depth~~ | ✅ **Done 2026-07-12** |
| ~~1B~~ | ~~Firewall rule parser~~ | ~~4 weeks~~ | ~~High — real topology vs inferred~~ | ✅ **Done 2026-07-12** |

---

## Schema Changes Required

| Change | Migration required? |
|--------|-------------------|
| `attack_patterns` table | Yes — new Alembic migration |
| `risk_score` field on `attack_paths` JSON in `daily_snapshots` | No — JSON column, additive |
| `blast_radius` on Asset nodes in Neo4j | No — additive property |
| `HAS_ACCESS` edge type in Neo4j | No — additive relationship |
| MAC address as merge key | Yes — requires data migration + parser updates |

---

## What This Unlocks for Phase 3 (Horizontal Expansion)

Once Weakness 2 (pattern catalogue) and Weakness 5 (credential paths) are resolved, adding a new industry vertical requires only:

1. Write new Cypher patterns for that industry's breach patterns
2. Insert rows into `attack_patterns` with `industry = 'healthcare'` (or finance, manufacturing, etc.)
3. No Python code changes — the engine is data-driven

This is the architectural prerequisite for PathDefend's Phase 3 expansion described in `CLAUDE.md`.
