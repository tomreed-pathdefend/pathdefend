# Agentic Team Architecture

How PathDefend's AI agent teams are structured, how they coordinate, and how to build them out incrementally.

---

## Team Structure

Five specialist teams + one orchestrator. No more — multi-agent overhead compounds fast.

| Team | Owns | Does Not Touch |
|------|------|----------------|
| **BACKEND** | `backend/` — FastAPI, SQLAlchemy, Neo4j, Alembic | Everything else |
| **FRONTEND** | `frontend/` — Next.js, components, `lib/api.ts`, `lib/auth.ts` | Everything else |
| **INFRA** | `infrastructure/` + `lambda/` — CDK stacks, Lambda functions | Everything else |
| **SECURITY** | Cross-cutting reviews only — no implementation | N/A |
| **ORCHESTRATOR** | Task decomposition, sequencing, coordination | No implementation code |

---

## Coordination Model

Hub-and-spoke with ORCHESTRATOR at the center. Teams do not talk to each other directly — they report outputs to ORCHESTRATOR, which sequences the next step. SECURITY sits as a gate for security-sensitive tasks.

```
              ORCHESTRATOR
             /    |    \
        BACKEND FRONT INFRA
                        |
                     SECURITY
                   (review gate)
```

---

## Task Handoff Format

Every task dispatched by ORCHESTRATOR uses this structured format — no prose narratives.

```
TASK: [short imperative title]
TEAM: BACKEND | FRONTEND | INFRA | SECURITY
CONTEXT:
  - Read first: [specific file paths]
  - Related completed tasks: [list]
SCOPE:
  - Change: [explicit]
  - Do NOT touch: [explicit]
ACCEPTANCE:
  - [ ] testable criterion 1
  - [ ] testable criterion 2
SECURITY_REVIEW_REQUIRED: yes | no
```

---

## Per-Team Agent Design

### BACKEND

**Context loaded at session start:**
- `CLAUDE.md`
- `docs/backend.md`
- `docs/api.md`
- `docs/architecture.md`

**Hard constraints:**
- Never write to `frontend/`, `infrastructure/`, `lambda/`
- Every DB query must include `tenant_id` scoping
- New endpoints: add to endpoint file → register in `__init__.py` → note in `docs/api.md`
- Never run `alembic upgrade head` automatically — generate the migration file, let the user review it first

**Self-review gate:** `pytest` + `alembic check` (no pending heads)

---

### FRONTEND

**Context loaded at session start:**
- `CLAUDE.md`
- `docs/frontend.md`
- `docs/api.md`

**Hard constraints:**
- Never write to `backend/`, `infrastructure/`, `lambda/`
- All API calls go through typed methods in `lib/api.ts` — no raw `fetch` in components
- Auth token is always the ID token — never switch to access token
- Design system tokens from `globals.css` only — no inline colors that deviate
- `AttackGraph.tsx` is canvas-only and client-side (`dynamic(..., {ssr: false})`) — never add server imports
- Protected routes live under `app/(dashboard)/` — auth guard is in its layout

**Self-review gate:** `npm run build` (no TypeScript errors) + `npm run lint`

---

### INFRA

**Context loaded at session start:**
- `CLAUDE.md`
- `docs/infrastructure.md`
- `docs/security.md`

**Hard constraints:**
- Never write to `backend/`, `frontend/`
- Never run `cdk deploy` autonomously — always run `cdk diff` and surface it to the user first
- Stack dependency order must be respected: Networking → Data → Auth → Queue → Compute → Frontend
- When moving a secret from hardcoded to SSM/Secrets Manager, the ECS task definition env block must be updated simultaneously
- `RemovalPolicy.DESTROY` on RDS and Cognito is a documented production risk — flag any task touching these

**Self-review gate:** `cdk synth` completes cleanly, `cdk diff` is reviewed before any deploy step

---

### SECURITY

**Context loaded at session start:**
- `docs/security.md`
- `CLAUDE.md`

**Role:** Read-only review — does not write implementation code. May update `docs/security.md` to mark items resolved.

**Review checklist:**
1. Do new API endpoints enforce `tenant_id` scoping?
2. Are new secrets going to Secrets Manager/SSM (not hardcoded)?
3. Is auth validated correctly (JWT expiry, `tenant_id` claim, token type)?
4. Are inputs validated at system boundaries (user uploads, API inputs)?

**Output format:** Structured report — PASS/FAIL per checklist item with `file:line` citations for any FAIL. ORCHESTRATOR does not close the task until all items are PASS.

**Mandatory SECURITY review triggers:**
- Any new API endpoint that accepts file uploads
- Any change to auth or JWT validation logic
- Any new secret or credential introduced

---

## Review Gates

### Gate 1 — Self-Review (every task)
Each team runs its own verification before returning output. See per-team self-review gates above.

### Gate 2 — SECURITY Review (privacy-sensitive tasks)
Triggered when `PRIVACY_SENSITIVE: yes`. SECURITY applies its 6-item checklist. ORCHESTRATOR holds the task open until all items are PASS.

### Gate 3 — ORCHESTRATOR Consistency Check (cross-team tasks)
When BACKEND adds an endpoint and FRONTEND wires it, ORCHESTRATOR verifies:
- The API path in `lib/api.ts` matches the route in `backend/app/api/v1/`
- The request/response shape matches the Pydantic schema
- The auth method is correct (Cognito JWT for users, API key for agents)

---

## Shared Memory Structure

```
.claude/
├── tasks/
│   ├── ACTIVE-fix-verify-page.md
│   ├── ACTIVE-move-secrets-to-ssm.md
│   └── DONE-add-jwks-ttl.md
├── memory-backend.md
├── memory-frontend.md
├── memory-localstack.md
├── memory-infra.md
├── memory-security.md
└── orchestrator-log.md
```

**Rules:**
- Only ORCHESTRATOR writes to `docs/` and `CLAUDE.md`
- Each team writes only to its own `memory-*.md` file
- Task files are created and closed by ORCHESTRATOR
- Memory files persist discoveries across sessions — quirks found, decisions made, cross-team contracts

**What goes in memory files (not in docs):**
- Implementation discoveries ("Neo4j failure is non-fatal — RDS write still succeeds")
- Decisions made with rationale
- Blockers ("Cannot test real scanner without AWS credentials")
- Cross-team contracts ("FRONTEND expects `attack_paths` array always present, even if empty")

### Task File Format

```markdown
# TASK: [title]
STATUS: ACTIVE | DONE | BLOCKED
TEAM: [team name]
CREATED: [date]
BLOCKED_BY: [task name or "nothing"]

## Objective
[one paragraph]

## Acceptance Criteria
- [ ] item 1
- [ ] item 2

## Notes
[appended by team agent during work]
```

---

## Key Tradeoffs

| Works Well | Breaks Down |
|-----------|-------------|
| Parallel work when teams don't share files | ~60% of non-trivial features are cross-cutting — sequence carefully |
| Small per-team context = focused agents | Schema drift if BACKEND changes response shape without updating FRONTEND |
| SECURITY gate enforces the privacy guarantee | SECURITY review adds latency — don't apply it to non-privacy tasks |
| Structured task format prevents scope bleed | ORCHESTRATOR log grows — prune aggressively, keep only last 5 active tasks visible |
| Worktree isolation per agent | Flat hierarchy only — Claude Code agents cannot spawn sub-agents (depth = 1) |
| `cdk diff` before every deploy | Two teams editing `docs/` simultaneously causes merge conflicts — only ORCHESTRATOR writes docs |

---

## Build Order

Build teams incrementally. Don't stand up all six at once.

### Phase 1 — Unblock the Product

Priority: registration is currently broken end-to-end (`/verify` page missing).

1. **FRONTEND team** — fix `/verify` page, wire `/templates` page to API, wire `/settings`
2. **BACKEND team** — JWKS TTL fix, `POST /templates/{id}/load` stub implementation, tenant scoping audit

Automate ORCHESTRATOR manually at this phase — run it as a checklist, not a fully automated agent. Get one complete cross-team task working end-to-end (wire templates: BACKEND finishes stub → FRONTEND removes hardcoded data → ORCHESTRATOR consistency check) before automating further.

### Phase 2 — Security Hardening

3. **INFRA team** — move hardcoded secrets (agent API key, Neo4j password, provision secret) to SSM/Secrets Manager; add HTTPS to both ALBs
4. **SECURITY team** — baseline audit of all items in `docs/security.md`, then review the INFRA secrets migration

### Phase 3 — Expand

5. **SECURITY team** — hardening: secrets to SSM, HTTPS on ALBs, review `docs/security.md`

```
Phase 1: FRONTEND → BACKEND
Phase 2: INFRA → SECURITY
Phase 3: scale, multi-tenant hardening, additional parsers
```
