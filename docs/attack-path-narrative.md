# Attack Path Narrative — Design & Implementation Plan

AI-generated step-by-step explanation for each attack path, streamed on demand, cached permanently, and archived to S3.

---

## What This Is

When an IT Director selects an attack path, a single button — **✦ Explain This Path** — triggers a Claude-powered narrative that walks through the attack chain step by step. Each step is pinned to a real node in the path (with the actual asset name, CVE, or alert count from that day's data). The result is human-readable, superintendent-ready, and stored permanently for audit and grant purposes.

This is not a generic description. Every narrative is generated from the live graph data: real hostnames, real CVE IDs, real device counts, real protocols. Two instances of AP-K12-004 from different dates — or different entry subnets — produce different narratives.

---

## UI Design

### Button

Placed at the bottom of the path detail right pane, below Recommended Actions:

```
┌─────────────────────────────────────────┐
│ AP-K12-004  critical                    │
│ Student Device → Administrative Pivot   │
│                                         │
│ Attack Chain · 3 steps                  │
│  ① Entry    student-chromebook-subnet   │
│             Alerts: 0  Vulns: 0         │
│  ② Pivot    dc01.lusd.local             │
│             Alerts: 2  Vulns: 0         │
│  ③ Target   sis-server.lusd.local       │
│             Alerts: 0  Vulns: 1         │
│                                         │
│ Recommended Actions                     │
│  [Fix Entry] [Cut the Path] [Harden]    │
│                                         │
│ ┌─────────────────────────────────────┐ │
│ │  ✦ Explain This Path                │ │
│ └─────────────────────────────────────┘ │
└─────────────────────────────────────────┘
```

**Wording:** `✦ Explain This Path`
- `✦` signals AI generation (consistent with PathDefend AI brand)
- Hover tooltip: *"Generate a step-by-step plain-English breakdown of how this attack works and who is at risk."*

**If narrative is already cached:**
Button becomes `✦ Explanation  ↺` — clicking shows the cached narrative instantly; the `↺` icon triggers a forced regeneration.

---

### Narrative View

Replaces the path detail content while streaming. The Attack Chain step headers appear immediately (from existing data). Narrative body text streams in per-step.

```
┌─────────────────────────────────────────┐
│ ✦ AI Explanation      ← Back to Details │
│                                         │
│ ① Entry — 47 Student Chromebooks        │  ← node header (instant, from graph data)
│ ─────────────────────────────────────── │
│   Unmanaged student devices sitting on  │  ← streams in token by token
│   the guest VLAN have no endpoint       │
│   detection installed. These 47         │
│   Chromebooks represent the widest      │
│   attack surface in your district.      │
│   A single phishing link or malicious   │
│   USB delivers full VLAN access.        │
│                                         │
│ ② Pivot — dc01.lusd.local              │  ← appears when step 1 body is done
│ ─────────────────────────────────────── │
│   Port 445 (SMB) is open from the       │  ← streams in
│   student VLAN directly to your Domain  │
│   Controller. This is the exact         │
│   protocol used in the December 2024    │
│   PowerSchool breach. Two active        │
│   alerts (T1021.002, T1570) confirm     │
│   this lateral movement has already     │
│   been attempted on your network.       │
│                                         │
│ ③ Target — sis-server.lusd.local       │
│ ─────────────────────────────────────── │
│   CVE-2023-46604 (CVSS 9.8) has been   │
│   unpatched on this server for 9 months │
│   This is the Apache ActiveMQ RCE       │
│   used in the PowerSchool breach.       │
│   Successful exploitation gives an      │
│   attacker unauthenticated remote code  │
│   execution on the server holding all   │
│   1,400 student FERPA records.          │
│                                         │
│ ┌─────────────────────────────────────┐ │  ← appears after all steps done
│ │ What to tell the Board              │ │
│ │                                     │ │
│ │ Any student device connected to     │ │
│ │ school Wi-Fi could expose all 1,400 │ │
│ │ student records in under an hour.   │ │
│ │ One firewall rule eliminates this   │ │
│ │ risk today at no additional cost.   │ │
│ └─────────────────────────────────────┘ │
│                                         │
│ 💰 SLCGP Grant Eligible                │
│ Remediation maps to Priority 1          │
│ (network segmentation) under SLCGP     │
│ and E-Rate Category 2 controls.         │
└─────────────────────────────────────────┘
```

**Streaming behaviour:**
1. Step headers (`① Entry — 47 Student Chromebooks`) appear immediately from graph data — no waiting
2. Step body streams token-by-token as Claude generates it
3. Next step header appears when the previous step's `[/STEP]` sentinel is received
4. Board Brief and Grant Note appear together after all steps complete
5. A subtle pulsing cursor `▌` tracks the current streaming position

**Loading state:** while waiting for the first token, show a skeleton pulse under step 1 header. No full-page spinner — the step structure is already visible.

---

## Narrative JSON Schema

One record per unique path instance `(tenant_id, pattern_id, entry_subnet, target_node_id)`. Reused across snapshot dates as long as the topology is unchanged.

```json
{
  "schema_version": 1,
  "path_key": "AP-K12-004|10.2.1.0/24|sis-server.lusd.local",
  "pattern_id": "AP-K12-004",
  "entry": "10.2.1.0/24",
  "target": "sis-server.lusd.local",
  "generated_at": "2026-07-23T09:14:22Z",
  "model": "claude-sonnet-4-6",
  "entry_count": 47,
  "steps": [
    {
      "step_index": 0,
      "node_id": "10.2.1.0/24",
      "role": "entry",
      "headline": "47 Student Chromebooks — Uncontrolled Entry Points",
      "body": "Unmanaged student devices on VLAN 10.2.1.x have no endpoint detection installed. These 47 Chromebooks represent the widest attack surface in your district. A single phishing link or malicious USB delivers full VLAN access."
    },
    {
      "step_index": 1,
      "node_id": "dc01.lusd.local",
      "role": "pivot",
      "headline": "Flat Network Allows Direct Domain Controller Access",
      "body": "Port 445 (SMB) is open from the student VLAN directly to dc01.lusd.local, your Domain Controller. This is the exact protocol used in the December 2024 PowerSchool breach. Two active alerts (T1021.002, T1570) confirm this lateral movement has already been attempted on your network."
    },
    {
      "step_index": 2,
      "node_id": "sis-server.lusd.local",
      "role": "target",
      "headline": "FERPA Records Within One Credential Theft",
      "body": "CVE-2023-46604 (CVSS 9.8) has been unpatched on this server for 9 months. This is the Apache ActiveMQ remote code execution vulnerability used in the PowerSchool breach. Successful exploitation gives an attacker unauthenticated shell access to the server holding all 1,400 student FERPA records."
    }
  ],
  "board_brief": "Any student device connected to school Wi-Fi could expose all 1,400 student records in under an hour. One firewall rule eliminates this risk today at no additional cost.",
  "grant_note": "Remediation maps to Priority 1 (network segmentation) under SLCGP and E-Rate Category 2 eligible controls.",
  "techniques_summary": "T1021.002 (SMB lateral movement), T1570 (lateral tool transfer), T1005 (data collection from local system)"
}
```

**Key design decisions:**
- `path_key` is the dedup key — same key used in attack path deduplication. One narrative per bucket, not per snapshot date.
- `entry_count` is captured at generation time so the narrative stays accurate even if device count changes later.
- `model` is recorded so future re-generation can detect stale narratives from older model versions.
- `board_brief` is a first-class field, not buried in `steps` — it maps directly to the board report export.

---

## Prompt Engineering

The prompt is built server-side from live graph data. It uses a sentinel format so the frontend can parse the stream without waiting for the full response.

```
You are a K-12 cybersecurity analyst explaining an attack path to an IT Director.
Write a step-by-step narrative for the following confirmed attack path.

RULES:
- Use plain English. No jargon the IT Director would not already know.
- Name real assets (use the actual hostnames and IPs provided).
- Cite actual CVEs, counts, and alert technique IDs where provided.
- Reference the PowerSchool breach by name if the path is similar (AP-K12-002, AP-K12-003, AP-K12-004).
- Each step body: 2–4 sentences. Specific. No padding.
- Board Brief: 2 sentences. Written for a school board member with zero IT background. Must convey urgency and the fix.
- Grant Note: 1 sentence. Name the grant program and the specific priority or category.

ATTACK PATH: {pattern_id} — {pattern_name}
ENTRY: {entry_count} devices on {entry} (internet-facing: {internet_facing}, EDR: {has_edr})
{intermediate_nodes_block}
TARGET: {target} ({target_type}, CVEs: {cves_block}, alerts: {alerts_block})
TECHNIQUES: {techniques_block}
PROTOCOLS: {protocols_block}
DISTRICT: {district_name} ({student_count} students, {staff_count} staff endpoints)

Output EXACTLY this format. No prose outside the sentinels.

[STEP:0:entry]
HEADLINE: <8 words max>
BODY: <2–4 sentences>
[/STEP]

[STEP:1:pivot]
HEADLINE: <8 words max>
BODY: <2–4 sentences>
[/STEP]

[STEP:2:target]
HEADLINE: <8 words max>
BODY: <2–4 sentences>
[/STEP]

[BOARD_BRIEF]
<2 sentences>
[/BOARD_BRIEF]

[GRANT_NOTE]
<1 sentence>
[/GRANT_NOTE]
```

**Intermediate nodes** are added as `[STEP:N:pivot]` blocks dynamically based on path length. A 4-hop path produces 4 step blocks.

**Prompt builder** (`backend/app/utils/narrative_prompt.py`) assembles the template from:
- `AttackPathSummary` fields (entry, target, intermediate_nodes, techniques)
- Per-node CVE and alert data queried from Neo4j at generation time
- Tenant profile (district name, student/staff counts) from `tenants` table
- Entry asset count from `entry_count` field

---

## Backend API

### Endpoint

```
POST /api/v1/attack-paths/narrative
Authorization: Bearer <cognito-id-token>
Content-Type: application/json

{
  "pattern_id": "AP-K12-004",
  "entry": "10.2.1.0/24",
  "target": "sis-server.lusd.local",
  "entry_count": 47,
  "intermediate_nodes": ["dc01.lusd.local"],
  "techniques": ["T1021.002", "T1570", "T1005"],
  "entry_assets": [
    {"id": "dev-0042", "name": "CHROMEBOOK-042", "ip_address": "10.2.1.42"}
  ],
  "force_regenerate": false
}

Response: text/event-stream (SSE)
```

### SSE Event Types

| Event | Data | When |
|-------|------|------|
| `cached` | `{"narrative": {...full JSON...}}` | Cache hit, no Claude call |
| `step_header` | `{"step_index": 0, "role": "entry", "node_id": "...", "headline": "..."}` | Step sentinel received |
| `step_chunk` | `{"step_index": 0, "chunk": "token text"}` | Body token streaming |
| `step_done` | `{"step_index": 0}` | `/STEP` sentinel received |
| `board_brief_chunk` | `{"chunk": "token text"}` | Board brief streaming |
| `grant_note_chunk` | `{"chunk": "token text"}` | Grant note streaming |
| `done` | `{"narrative_id": "uuid", "cached": false}` | All content received, DB write complete |
| `error` | `{"message": "..."}` | Claude API failure or timeout |

### Cache Check Flow

```
POST /api/v1/attack-paths/narrative
  │
  ├── build path_key = f"{pattern_id}|{entry}|{target}"
  │
  ├── if force_regenerate=false:
  │     query attack_path_narratives WHERE tenant_id=X AND path_key=Y
  │     if found → emit "cached" event with full JSON → done
  │
  ├── build prompt from request data + Neo4j CVE/alert enrichment
  │
  ├── stream Claude API (claude-sonnet-4-6, max_tokens=1500)
  │     for each token:
  │       buffer → detect sentinels → emit typed SSE events
  │
  ├── on [/GRANT_NOTE] received:
  │     parse full response → build narrative JSON
  │     INSERT INTO attack_path_narratives (upsert on path_key)
  │     write headline + board_brief to Neo4j AttackPathInstance node
  │     enqueue S3 archive task
  │
  └── emit "done" event
```

### Error Handling

- Claude timeout (>30s): emit `error` event, do not write to DB
- Malformed sentinel output: attempt partial parse, fall back to raw text stored in `steps[0].body`
- Cache write failure: log warning, do not fail the SSE stream (user already received the narrative)

---

## Storage Design

### PostgreSQL

New migration: `add_attack_path_narratives_table`

```sql
CREATE TABLE attack_path_narratives (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    path_key        TEXT NOT NULL,
    pattern_id      TEXT NOT NULL,
    entry           TEXT NOT NULL,
    target          TEXT NOT NULL,
    narrative       JSONB NOT NULL,
    model           TEXT NOT NULL DEFAULT 'claude-sonnet-4-6',
    generated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, path_key)
);

CREATE INDEX idx_narratives_tenant ON attack_path_narratives (tenant_id);
CREATE INDEX idx_narratives_pattern ON attack_path_narratives (tenant_id, pattern_id);
```

### Neo4j

Attach summary fields to `AttackPathInstance` nodes for graph queries (e.g. "show me all paths with a board-level narrative"):

```cypher
MATCH (ap:AttackPathInstance {path_key: $path_key, tenant_id: $tid})
SET ap.narrative_generated_at = $ts,
    ap.narrative_headline      = $headline,
    ap.board_brief             = $board_brief,
    ap.has_narrative           = true
```

Full narrative JSON is not stored in Neo4j — only the headline, board brief, and a flag. The complete record lives in PostgreSQL (structured queries) and S3 (archive).

### S3 Archive

Path: `s3://pathdefend-data/{tenant_id}/narratives/{pattern_id}/{path_key_slug}.json`

Written by a background task triggered after each generation. Also swept nightly by the snapshot archive Lambda which checks for any narratives written since the last archive run and copies them to the daily snapshot folder:

```
s3://pathdefend-data/{tenant_id}/snapshots/{date}/narratives/
    AP-K12-004_10.2.1.0-24_sis-server.json
    AP-K12-001_staff-subnet_dc01.json
    ...
```

This gives each daily snapshot a complete picture: graph data + attack paths + narratives + recommendations — a full audit trail for grant applications and incident response.

---

## Frontend Implementation

### `frontend/lib/api.ts`

```typescript
export interface NarrativeStep {
  step_index: number;
  node_id: string;
  role: "entry" | "pivot" | "target";
  headline: string;
  body: string;
}

export interface AttackPathNarrative {
  schema_version: number;
  path_key: string;
  pattern_id: string;
  entry: string;
  target: string;
  generated_at: string;
  model: string;
  entry_count: number;
  steps: NarrativeStep[];
  board_brief: string;
  grant_note: string;
  techniques_summary: string;
}

// SSE streaming helper — yields typed events
api.streamNarrative(request, {
  onCached: (narrative) => { ... },
  onStepHeader: (stepIndex, role, nodeId, headline) => { ... },
  onStepChunk: (stepIndex, chunk) => { ... },
  onStepDone: (stepIndex) => { ... },
  onBoardBriefChunk: (chunk) => { ... },
  onGrantNoteChunk: (chunk) => { ... },
  onDone: (narrativeId) => { ... },
  onError: (message) => { ... },
});
```

### `frontend/app/(dashboard)/attack-paths/page.tsx`

New state in `SnapshotView`:

```typescript
type NarrativeState =
  | { status: "idle" }
  | { status: "loading" }
  | { status: "streaming"; steps: Partial<NarrativeStep>[]; boardBrief: string; grantNote: string }
  | { status: "done"; narrative: AttackPathNarrative }
  | { status: "error"; message: string };

const [narrativeState, setNarrativeState] = useState<NarrativeState>({ status: "idle" });
```

The right pane switches between `"path_detail"` and `"narrative"` views via a local `rightPaneMode` state. The `← Back to Details` link resets `rightPaneMode` to `"path_detail"` without clearing `selectedPath`.

---

## Implementation Order

| Phase | Work | Key Files |
|-------|------|-----------|
| **1** | Alembic migration — `attack_path_narratives` table | `backend/alembic/versions/` |
| **2** | Prompt builder — `NarrativePromptBuilder` class, per-node Neo4j enrichment | `backend/app/utils/narrative_prompt.py` |
| **3** | SSE endpoint — cache check, Claude streaming, sentinel parsing, DB write | `backend/app/api/v1/endpoints/attack_paths.py` |
| **4** | Neo4j write — attach headline + `has_narrative` flag to AttackPathInstance | same endpoint |
| **5** | S3 archive task — background write + nightly Lambda sweep | `backend/app/utils/s3_archive.py`, `lambda/` |
| **6** | Frontend API helper — `streamNarrative()` SSE client | `frontend/lib/api.ts` |
| **7** | Frontend UI — button, streaming view, step-by-step render, board brief card | `frontend/app/(dashboard)/attack-paths/page.tsx` |

Phases 1–5 can be built and tested via `curl` before any frontend work. Phase 6 and 7 are UI-only and can be built against a mock SSE fixture for speed.

---

## Open Questions

1. **Regeneration trigger** — should a narrative auto-invalidate when a new CVE is added to the target node, or only on manual `↺` click? Auto-invalidation is more correct but adds complexity.

2. **Multi-language** — board briefs for districts with non-English-speaking board members (Spanish, Vietnamese). Out of scope for Phase 1 but the `narrative` JSON schema should have a `locale` field reserved.

3. **Cost guardrail** — each generation costs ~$0.01–0.03 (claude-sonnet-4-6, ~1,500 tokens). With 10 paths per tenant × 50 tenants = 500 generations max, negligible. But should add a rate limit (max 1 regeneration per path per hour) to prevent abuse.

4. **Grant export** — the `board_brief` and `grant_note` fields should feed directly into the grant report generator (Phase 2 roadmap item). Flag this as a dependency.
