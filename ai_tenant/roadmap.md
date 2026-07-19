# AI Tenant — Roadmap

## Build Philosophy

Build the minimum that proves the core loop works before expanding. Phase 1 should run for 4 consecutive passing weeks before Phase 2 begins. Do not expand scope if the core is still failing.

**The core loop:**
```
Generate data → Upload via API → Auditor validates → Log result → Repeat
```

Everything else is built on top of a proven core.

---

## Phase 0 — Planning (current)

**Status:** In progress

**Goal:** Complete all planning documents before writing any implementation code.

| Document | Status |
|----------|--------|
| CLAUDE.md | ✅ Done |
| overview.md | ✅ Done |
| district-profile.md | ✅ Done |
| agents.md | ✅ Done |
| data.md | ✅ Done |
| scenarios.md | ✅ Done |
| validation.md | ✅ Done |
| architecture.md | ✅ Done |
| schedule.md | ✅ Done |
| roadmap.md | ✅ Done (this document) |

**Exit criteria:** All 10 planning documents complete. Planning reviewed and no open questions.

---

## Phase 1 — Core Loop

**Goal:** IT Admin uploads 5 core tool exports. Auditor validates all 4 K-12 attack paths. 4 consecutive passing weeks.

**Scope:**
- IT Admin agent (upload only)
- Auditor agent (full validation)
- 5 parsers: defender_endpoint, tenable, active_directory (×2), cisco_meraki
- All 4 K-12 attack paths
- District state persistence
- Weekly logging

**Build order:**

```
Step 1 — Tenant setup
  Create tenant-ai-lakewood in PostgreSQL
  Create jsmith@lusd.local in Cognito
  Verify login works via API

Step 2 — PathDefend client
  ai_tenant/src/client/pathdefend_client.py
  Test: login, upload_scan, get_scan, wait_for_completion

Step 3 — Data generators (5 core tools)
  ai_tenant/src/generators/base_generator.py
  ai_tenant/src/generators/district_state.py
  ai_tenant/src/generators/parsers/defender_generator.py
  ai_tenant/src/generators/parsers/tenable_generator.py
  ai_tenant/src/generators/parsers/ad_generator.py
  ai_tenant/src/generators/parsers/meraki_generator.py
  Test: generate files, verify format matches existing fixture files

Step 4 — IT Admin agent
  ai_tenant/src/agents/it_admin.py
  Test: generates files, uploads all 5, logs results

Step 5 — Auditor agent (Layer 1 + Layer 2 + Layer 3 only)
  ai_tenant/src/agents/auditor.py
  Test: reads scan results, validates attack paths, writes audit report

Step 6 — Runner
  ai_tenant/src/runner.py
  Test: runs IT Admin at 9am Monday, Auditor at 10:30am Monday

Step 7 — Run for 4 consecutive weeks
  Monitor audit reports
  Fix any failures immediately
  Achieve 4 consecutive PASS weeks
```

**Phase 1 exit criteria:**
- 4 consecutive passing weeks
- All 4 K-12 attack paths detected every week
- Zero P0/P1/P2 failures in the last 4 weeks
- IT Admin and Auditor run without manual intervention

---

## Phase 1.5 — Chat + CSAT

**Goal:** Lakewood's IT director persona uses the PathDefend chat feature weekly, scores every
response, and files a CSAT report. A chat session FAIL blocks the consecutive pass streak.

**Builds on top of Phase 1. Start after Phase 1 is stable (≥4 consecutive passes).**

**Why here (not Phase 2):** The chat feature is already production-ready in the backend and
frontend. Phase 1.5 adds the AI tenant's *usage* of that feature — it is low-risk code that
runs after the existing upload cycle and does not modify any Phase 1 logic.

**New in Phase 1.5:**

```
Step 1 — Chat session runner
  ai_tenant/src/agents/chat_session.py
  Sends 3–5 questions from the scenario library (docs/ai-tenant-chat-scenarios.md)
  Parses SSE stream from POST /api/v1/chat/{id}/messages
  Stores raw responses to logs/csat/YYYY-MM-DD-raw.json

Step 2 — CSAT scorer
  ai_tenant/src/agents/csat_scorer.py
  Sends each (question, response) pair to Claude Haiku
  Scores Accuracy + Actionability + Clarity on 1–5 scale
  Writes logs/csat/YYYY-MM-DD.json
  Appends to logs/csat/monthly-summary.json

Step 3 — Wire into runner
  runner.py: after AuditorAgent.run_audit(), call ChatSessionAgent + CSATScorer
  Weekly audit record includes session_csat field
  CSAT < 3.0 average → weekly result = FAIL

Step 4 — CS Agent (Customer Success)
  ai_tenant/src/agents/cs_agent.py
  Runs monthly (first Monday of month)
  Reads trailing 4-week CSAT summary
  Files check-in report to logs/cs/YYYY-MM.json
  If session_csat < 3.5 for 2+ consecutive weeks → escalation record
```

**Phase 1.5 exit criteria:**
- Chat session runs successfully after every weekly upload
- CSAT scorer produces valid scores for every response
- CS Agent files monthly check-in without errors
- 4 consecutive weekly sessions with session_csat ≥ 4.0

---

## Phase 2 — Full Coverage

**Goal:** All 41 parsers, all 6 agents, all scenarios. 8 consecutive passing weeks.

**Builds on top of Phase 1. Do not start until Phase 1 exit criteria are met.**

**New in Phase 2:**

```
Step 1 — Remaining data generators (12 more tools)
  intune, jamf, chrome_management, panw_iot, aws_security_hub,
  defender_vuln, defender_alerts, sentinel,
  azure_ad, google_workspace, windows_event_logon,
  fortigate, vpc_flow, defender_network

Step 2 — Update IT Admin agent
  Upload all 19 Phase 2 tools on the Monday schedule

Step 3 — Update Auditor agent
  Add Layer 4 (Neo4j graph integrity)
  Add Layer 5 (negative scenario validation)
  Add Layer 6 (API reliability)

Step 4 — CTO agent
  ai_tenant/src/agents/cto.py
  Monthly dashboard review, board report generation

Step 5 — New Employee agent
  ai_tenant/src/agents/new_employee.py
  Bi-weekly onboarding flow test

Step 6 — Run for 8 consecutive weeks
  All 6 agents running
  All 19 tools uploading
  Full validation matrix
```

**Phase 2 exit criteria:**
- 8 consecutive passing weeks
- All 19 tools parsed correctly every week
- CTO agent completes monthly review without errors
- New Employee agent completes onboarding without errors
- Zero P0/P1/P2 failures in last 8 weeks

---

## Phase 3 — Chaos and Stress Testing

**Goal:** Product cannot be broken by bad data or unexpected behavior. 13 consecutive passing weeks.

**Builds on top of Phase 2. Do not start until Phase 2 exit criteria are met.**

**New in Phase 3:**

```
Step 1 — Chaos agent
  ai_tenant/src/agents/chaos.py
  All 10 chaos scenarios from agents.md
  Pre-built chaos fixtures in ai_tenant/fixtures/chaos/

Step 2 — Attacker agent
  ai_tenant/src/agents/attacker.py
  All 5 attack scenarios from scenarios.md
  Attacker event log integration with auditor

Step 3 — Negative scenario validation
  Auditor Layer 5 fully activated
  Chaos agent results validated (no silent failures)

Step 4 — Load test
  Submit 50 concurrent scans to test race conditions
  Verify all complete correctly with no data mixing between tenants

Step 5 — Run for 13 consecutive weeks
  All 6 agents running
  Attacker and chaos firing 1-2x per month
  Full validation matrix including negative scenarios
```

**Phase 3 exit criteria:**
- 13 consecutive passing weeks (90 days)
- Chaos agent cannot produce undetected silent failures
- Attacker agent changes reflected in PathDefend within the same week
- Zero P0/P1/P2/P3 failures in last 13 weeks
- **Product is ready for first real paying customer**

---

## Phase 4 — Multi-District (Future)

**Goal:** Three synthetic districts with different profiles test the full range of K-12 environments.

**Only begin after Phase 3 is complete and first real customer is onboarded.**

**Three district profiles:**

| District | Profile | Purpose |
|----------|---------|---------|
| Lakewood Unified (existing) | Mid-size, Windows-heavy, all 4 paths | Core validation |
| Riverside Elementary | Small district, Chromebook-only, no servers on-prem | Tests edge case: no servers = no AP-K12-001 |
| Metro City USD | Large district (50K students), full tool stack, multi-campus | Tests scale, performance, large data volumes |

Each district runs its own IT Admin + Auditor. The multi-district configuration tests:
- Tenant isolation (Riverside data never appears in Metro City scans)
- Performance at scale (Metro City's 50K-device exports)
- Edge case inference (Riverside: no servers → AP-K12-001 should NOT fire)

---

## Milestones Summary

| Milestone | Condition | Unlocks |
|-----------|-----------|---------|
| Phase 0 complete | All 10 planning docs done | Begin Phase 1 implementation |
| Phase 1 complete | 4 consecutive passing weeks | Begin Phase 2 expansion |
| Phase 2 complete | 8 consecutive passing weeks | Begin Phase 3 chaos testing |
| Phase 3 complete | 13 consecutive passing weeks | Onboard first real customer |
| Phase 4 complete | 3 districts running correctly | Full platform confidence at scale |

---

## What "Ready for First Customer" Means

When Phase 3 is complete, you have:

- **13 weeks** of documented, verified product operation
- **All 4 K-12 attack paths** detected correctly every week without exception
- **All 19 tool parsers** validated against realistic district data
- **Zero silent failures** — every error surfaced and fixed
- **Resilience proven** — chaos agent could not break the product silently
- **Adversarial coverage** — attacker agent changes reflected correctly
- **End-to-end user journeys** validated by CTO and New Employee agents

When a district CTO asks "how do we know this works?" — the answer is 90 days of documented operation history, available for review.

**That is what the first customer deserves.**
