# Operational Agent Architecture

How PathDefend's operational AI agent team is structured — separate from the engineering agent
team (`docs/agents.md`). These agents simulate real customer relationships and customer success
operations. When real customers arrive, the simulation infrastructure becomes real infrastructure.

---

## The Core Insight

> "The simulation IS the operational system."

The engineering team builds the product. The operational agent team *uses* the product the way
real customers and real staff would. Nothing gets thrown away when real customers arrive — the
same agents, playbooks, and logs transition into production operations.

```
SIMULATION (now)                        PRODUCTION (when customers arrive)
────────────────────────────────────    ────────────────────────────────────
AI Tenant uploads scans weekly      →   Real district uploads scans weekly
AI Tenant asks chat questions       →   Real IT director asks chat questions
CSAT scorer judges responses        →   Real NPS/CSAT survey from district
CS Agent monitors CSAT              →   CS Agent monitors real NPS
CS Agent does weekly health check   →   CS Agent emails real district
CS Agent escalates drops            →   CS Agent escalates churning district
Consecutive pass streak             →   Real SLA / uptime guarantee
```

---

## Team Structure

| Agent | Simulates | Runs | Built |
|-------|-----------|------|-------|
| **AI Tenant(s)** | Real K-12 district customers | Weekly | ✅ Phase 1 done |
| **Customer Success Agent** | CS Manager relationship | Weekly + Monthly | 🔵 Phase 1.5 |
| **Sales Agent** | Pre-sales motion | On-demand | ⬜ Phase 3+ |
| **Onboarding Agent** | New customer setup | Per new tenant | ⬜ Phase 3+ |

---

## Agent 1: AI Tenant

**What it simulates:** A real K-12 school district IT director who uses PathDefend end-to-end —
uploading security tool exports weekly, reviewing attack path findings, and asking the AI
chatbot questions about remediation, compliance, and board reporting.

**Persona:** Marcus Webb, IT Director, Lakewood Unified School District
- Competent generalist. Not a security specialist.
- 2-person IT team. 1,400 Chromebooks, 580 Windows devices, 11 schools.
- Primary audience for reports: Superintendent + school board.

**Weekly cycle:**

```
Monday 9:00 AM (America/Los_Angeles)
  1. DailyEngine advances district state
  2. ITAdminAgent generates + uploads 5 scan files
  3. AuditorAgent validates all 4 K-12 attack paths → PASS/FAIL
  4. ChatSessionAgent sends 3–5 questions from scenario library
  5. CSATScorer judges each response (Accuracy + Actionability + Clarity)
  6. CSAT record written to logs/csat/YYYY-MM-DD.json
```

**Validation:** Overall weekly result is PASS only if:
- All 4 K-12 attack paths detected (audit)
- session_csat ≥ 4.0 average (chat quality)

**Current tenants:**

| Slug | District | Status | Purpose |
|------|----------|--------|---------|
| `lakewood` | Lakewood Unified SD | ✅ Active | Core validation |
| `westridge` | Westridge Unified (planned) | ⬜ Phase 4 | Different tool stack |
| `riverside` | Riverside Elementary (planned) | ⬜ Phase 4 | Edge case: Chromebook-only |

**Reference docs:**
- `ai_tenant/CLAUDE.md` — implementation reference
- `ai_tenant/roadmap.md` — build phases and exit criteria
- `docs/ai-tenant-chat-scenarios.md` — question library and CSAT schema

---

## Agent 2: Customer Success Agent

**What it simulates:** A Customer Success Manager who owns the district relationship — monitoring
health metrics, doing check-ins, escalating issues, and running quarterly business reviews.

**Persona:** Jordan Kim, Customer Success Manager
- Owns the Lakewood relationship post-onboarding
- Monitors weekly CSAT and consecutive pass streak
- Does not fix bugs — escalates to engineering team
- Runs quarterly business reviews (QBR) with the IT director persona

**Monthly cycle (first Monday of month):**

```
1. Read trailing 4-week CSAT records from logs/csat/
2. Read trailing 4-week audit records from logs/audit/
3. Compute health score:
     - Consecutive passes: weight 40%
     - avg session_csat: weight 40%
     - No FAIL weeks: weight 20%
4. Determine action:
     - health ≥ 85: check-in = "green" → file routine check-in report
     - health 65–84: check-in = "amber" → file check-in + flag to engineering
     - health < 65: check-in = "red" → escalation report + block customer readiness
5. Write logs/cs/YYYY-MM.json
```

**Escalation triggers (immediate, not monthly):**
- session_csat < 3.0 for any single week
- Two consecutive weeks session_csat < 3.5
- Any audit FAIL week
- Zero attack paths detected in any scan

**Output: check-in report format:**

```json
{
  "month": "2026-07",
  "tenant": "lakewood",
  "health_score": 91,
  "status": "green",
  "consecutive_passes": 6,
  "avg_csat_4wk": 4.4,
  "highlights": ["CVE-2023-46604 question answered with 5/5 accuracy all 4 weeks"],
  "concerns": [],
  "action": "No action required — product performing well",
  "escalations": []
}
```

**Transition to real operations:** When real districts onboard, the CS Agent's check-in logic
and escalation rules become the real CS playbook. The `logs/cs/` format becomes the CRM record
format. Human CS staff inherit documented, battle-tested procedures.

---

## Agent 3: Sales Agent (Future — Phase 3+)

**What it simulates:** An outbound sales motion — identifying prospects, running demo sessions,
handling objections, and moving districts through the pipeline.

**Not yet built.** Documented here to establish the architectural intent.

**When built, will simulate:**
- Outreach to "prospect" AI tenants (synthetic districts that haven't signed up)
- Demo walkthrough using the `/demo` page data
- Objection handling (budget, IT lift, board approval)
- Handoff to Onboarding Agent on close

---

## Agent 4: Onboarding Agent (Future — Phase 3+)

**What it simulates:** The first-week customer experience — guiding a new district through their
first scan upload, explaining the first findings, and handing off to the CS Agent.

**Not yet built.** Will exercise:
- First login flow
- First scan upload (guided)
- First attack path explanation
- Handoff to CS Agent

---

## Coordination Model

Agents do not talk to each other directly. All coordination is via the file system (logs) and
the PathDefend API. The CS Agent reads the AI Tenant's logs — it does not call the AI Tenant.

```
PathDefend API
      ↑
  AI Tenant ──writes──→ logs/csat/, logs/audit/
                              ↑
                        CS Agent reads
                              ↓
                        logs/cs/ (check-ins, escalations)
```

Engineering team reads `logs/cs/` escalation reports as bug reports.

---

## Shared Log Structure

```
ai_tenant/tenants/{slug}/logs/
├── upload_log.jsonl          ← one record per weekly upload (existing)
├── audit/
│   └── YYYY-MM-DD.json       ← audit record per week
├── csat/
│   ├── YYYY-MM-DD.json       ← CSAT record per session
│   └── monthly-summary.json  ← rolling 4-week + monthly rollup
└── cs/
    ├── YYYY-MM.json          ← CS Agent monthly check-in
    └── escalations.jsonl     ← append-only escalation log
```

---

## Health Dashboard (Future)

When Phase 1.5 is complete, a simple read-only health dashboard can be built from these logs:

| Metric | Source | Target |
|--------|--------|--------|
| Consecutive passes | `consecutive_passes.json` | ≥13 before first customer |
| Weekly CSAT avg | `csat/monthly-summary.json` | ≥4.0 sustained |
| CS health score | `cs/YYYY-MM.json` | ≥85 |
| Last audit result | `audit/YYYY-MM-DD.json` | PASS |
| Days since last FAIL | Computed | ≥90 = customer-ready |

---

## Goodhart's Law Safeguard

> "When a measure becomes a target, it ceases to be a good measure."

The CSAT scoring prompt must NOT be told to maximize scores. It must be told to evaluate
honestly whether a real IT director would find the response useful. The question library
(`docs/ai-tenant-chat-scenarios.md`) must contain hard, realistic questions — not easy ones
designed to make the chatbot look good.

Specifically:
- Question library is maintained by a human (you), not the AI agents
- CSAT scorer uses a separate Claude call with a strict evaluation rubric
- Questions rotate — the chatbot cannot "memorize" patterns

---

*Last updated: 2026-07-10*
*Owner: Orchestrator*
