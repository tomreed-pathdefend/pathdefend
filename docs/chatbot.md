# PathDefend AI Chatbot

## Why It Exists

School district IT directors and SOC analysts are not full-time cybersecurity professionals. They manage everything from student Chromebooks to HVAC controls — and when a threat alert fires, they need answers in plain language, not raw CVE numbers.

PathDefend AI is the conversational layer on top of the attack graph. It turns weeks of scan data into a discussion a superintendent can follow, and it gives a part-time district IT admin the same reasoning power as an experienced penetration tester.

**Business development angle:** Every conversation is a recorded engagement session. When a prospect or new customer asks "what is my biggest risk right now?", PathDefend AI answers with *their own data* — not a generic demo. That moment of "it knows my network" is the product's strongest sales tool.

---

## What It Does

| Capability | How It Works |
|------------|-------------|
| **Answers questions about YOUR network** | Every reply is grounded in live tenant data (assets, vulns, attack paths, risk score) injected into the system prompt before Claude sees the question |
| **Explains attack paths in plain language** | "Explain the K-12 ransomware attack path" → walks through the actual path steps found in your graph |
| **Prioritizes remediations** | Combines CVSS score, KEV status, internet-facing exposure, and graph reachability to recommend what to fix first |
| **Persists conversations** | Every thread is stored per-tenant in Postgres — reviewable, shareable, and auditable |
| **Streamed responses** | Tokens stream to the browser in real time via Server-Sent Events — no waiting for full response |

---

## Architecture

```
Browser (chatbot/page.tsx)
  └── POST /api/v1/chat/{conversation_id}/messages
        ├── Authenticates tenant via Cognito JWT
        ├── Creates or loads conversation (Postgres: chat_conversations)
        ├── Persists user message (Postgres: chat_messages)
        ├── Calls build_tenant_context() → pulls latest scan + Neo4j paths
        ├── Calls Claude claude-sonnet-4-6 with streaming enabled
        │     System prompt = SYSTEM_PROMPT + live tenant context
        └── Streams SSE tokens back → persists assistant reply
```

### System Prompt

```
You are PathDefend AI, an expert cybersecurity assistant embedded in the PathDefend
attack path intelligence platform. You help security teams understand their attack
surface, interpret scan results, prioritize vulnerabilities, and plan remediations.
Be concise, technical, and actionable. When referencing tenant data provided below,
cite specific assets, paths, or scores. Format responses with markdown when helpful.

Your tenant's live security data (use this to answer questions specifically about this organization):

ASSET INVENTORY
- Total assets: 580 | By type: Endpoint: 561, Server: 6, Network Device: 13
- Internet-facing: 3 | Critical assets: 5
- Top critical assets: sis-server.lusd.local, dc01.lusd.local, mail.lusd.local

VULNERABILITIES
- Total: 47 | KEV (CISA Known Exploited): 2 | CVSS≥9: 3 | Avg CVSS: 6.8
- Top CVEs: CVE-2023-46604 [KEV] CVSS 9.8 on sis-server.lusd.local; CVE-2021-34527 CVSS 8.8 on dc01.lusd.local

ACTIVE ALERTS (MITRE ATT&CK)
- Total: 12 | Critical: 3 | Unique MITRE techniques: 5
- Top alerts: T1190 (Exploit Public App) on sis-server.lusd.local [critical]; T1078 (Valid Accounts) on staff-pc-14 [high]

RECENT SCANS
- Defender Weekly (defender_atp, 2026-07-04)
- Tenable Vulnerability Scan (tenable_csv, 2026-07-04)
- AD Computers Export (ad_computers_csv, 2026-07-04)

ATTACK PATHS
- Risk score: 8.2/10 | Active attack paths: 3
- Named paths: Staff Phishing → AD → FERPA Data Breach, Unpatched SIS → Direct Database Dump

GRAPH REACHABILITY
- Live paths: student-chromebook-01 → sis-server.lusd.local; staff-laptop-09 → dc01.lusd.local
```

The tenant context is rebuilt on every request from the latest completed scan and a live Neo4j query. It is **not** cached — a new scan uploaded at 9 AM changes the AI's answers at 9:01 AM.

### Live Context Builder (`chat_context.py`)

Pulls six data sections on every request — all strictly scoped to the authenticated tenant:

| Section | Source | What Claude sees |
|---------|--------|-----------------|
| **Asset Inventory** | `tenant_assets` | Total count, breakdown by type, internet-facing count, top 5 critical assets by name |
| **Vulnerabilities** | `tenant_vulnerabilities` | Total, KEV count, CVSS≥9 count, avg CVSS, top 5 CVEs (sorted KEV-first then by CVSS) with asset name |
| **Active Alerts** | `tenant_alerts` | Total, critical count, unique MITRE technique count, top 5 alerts with technique ID + asset |
| **Recent Scans** | `scans` | Last 5 completed scans with name, parser, and date |
| **Attack Paths** | `scans.result_summary` | Risk score, path count, named path titles from latest scan |
| **Graph Reachability** | Neo4j live query | Up to 5 `internet_facing → critical` traversal paths |

Every section wraps its queries in `try/except` — missing data for any section is silently skipped, the others still appear. Tenant isolation is enforced at the query level: every query filters by `tenant_id`.

---

## Data Model

**`chat_conversations`**

| Column | Type | Notes |
|--------|------|-------|
| `id` | UUID PK | |
| `tenant_id` | string | Scoped — tenants never see each other's conversations |
| `title` | string | First 50 chars of opening message |
| `created_at` | timestamp | |
| `updated_at` | timestamp | Updated on every reply |

**`chat_messages`**

| Column | Type | Notes |
|--------|------|-------|
| `id` | UUID PK | |
| `conversation_id` | UUID FK | |
| `tenant_id` | string | Denormalized for fast tenant queries |
| `role` | string | `user` or `assistant` |
| `content` | text | Full message text |
| `user_sub` | string | Cognito sub of the user who sent it (user messages only) |
| `user_email` | string | Email at send time (user messages only) |
| `created_at` | timestamp | |

---

## API Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/v1/chat/` | viewer+ | List all conversations for tenant |
| `GET` | `/api/v1/chat/{id}/messages` | viewer+ | Get messages in a conversation |
| `POST` | `/api/v1/chat/{id}/messages` | viewer+ | Send message; `id = "new"` creates conversation |
| `DELETE` | `/api/v1/chat/{id}` | viewer+ | Delete a conversation and its messages |

All endpoints require a valid Cognito JWT. Conversations are scoped by `tenant_id` — a user cannot read or write to another tenant's conversations.

### SSE Message Format

```
data: {"type": "conversation_id", "id": "<uuid>"}   ← sent first when id="new"
data: {"type": "text", "text": "Here "}
data: {"type": "text", "text": "is "}
data: {"type": "text", "text": "my answer..."}
data: {"type": "done"}
```

---

## Frontend UX

**Location:** `/chatbot` (sidebar: "AI Chat" with MessageSquare icon)

**Layout:**
- Left sidebar: conversation list with delete button on hover; "+" to start new
- Right panel: message thread + streaming input box

**Starter prompts shown on empty state:**
- "Which assets in my network are most at risk?"
- "Explain the K-12 ransomware attack path"
- "How should I prioritize patching?"

**Input:** Textarea — Enter sends, Shift+Enter inserts newline. Send button disabled while streaming. Textarea auto-refocuses after each reply.

---

## Claude Model

Currently using **`claude-sonnet-4-6`** with `max_tokens=1024`. History window is the **last 20 messages** in the conversation — older messages are not sent to Claude (controlled in `chat.py`).

To upgrade the model or expand the history window, edit `chat.py`:
```python
model="claude-sonnet-4-6",   # change model here
max_tokens=1024,              # change reply length here
.limit(20)                    # change history window here
```

---

## Improving Context Quality

The chatbot is only as good as the tenant context injected into the system prompt. The most impactful improvements:

1. **More scan data** — upload Tenable, Defender, and Meraki for the same period. Each adds to assets, vulns, and graph edges that Claude can reason over.
2. **Fresh scans** — the context uses the *latest completed scan*. Stale scans (weeks old) give stale answers.
3. **Graph richness** — attack paths require Neo4j edges. Meraki uploads build `CAN_REACH` edges; without them, the "Graph attack paths" section of the context is empty.
4. **KEV-flagged vulns** — once the tenant_vulnerabilities table has KEV data, `chat_context.py` can be extended to cite specific CVE IDs by name.

---

## Security & Privacy

- Conversations are tenant-scoped — the Cognito JWT enforces the tenant boundary at the API layer. There is no admin endpoint to read another tenant's chat.
- `user_sub` and `user_email` are stored on user messages for audit purposes (who asked what).
- The Anthropic API key is stored in AWS Secrets Manager and injected via ECS task environment — never in source code.
- No conversation content is used to train Claude — Anthropic's API terms for production workloads apply.

---

## Roadmap

| Phase | Planned Addition |
|-------|-----------------|
| Phase 2 | Extend `chat_context.py` with top-10 KEV CVEs by tenant, named vulnerable assets |
| Phase 2 | Suggested follow-up questions after each response |
| Phase 2 | Export conversation as PDF (for board reporting) |
| Phase 3 | Tool use — let Claude call `GET /api/v1/attack-paths/{scan_id}` directly during the response |
| Phase 3 | Conversation sharing (analyst → manager read-only link) |
