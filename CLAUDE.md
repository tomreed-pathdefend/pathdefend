# PathDefend — CLAUDE.md

AI agent reference for this codebase. Start here, follow links into `docs/` for details.

---

## What Is This?

PathDefend is **the cybersecurity attack path platform built specifically for K-12 school districts.**

Districts upload exports from the tools they already have — Microsoft Defender, Google Workspace, Active Directory, Tenable, FortiGate, and 39 others — and PathDefend stitches them into a single attack graph that shows exactly how an attacker moves from a student Chromebook to the FERPA student records database. Pre-built K-12 templates include the exact attack path from the December 2024 PowerSchool breach. Reporting is designed for superintendents and school boards, not just security teams. Grant funding (SLCGP, E-Rate) is built into the product.

**The three-phase strategy (Amazon model):**

- **Phase 1 — Own K-12.** Be the only attack path platform built for school districts. K-12 is not a stepping stone — it is the market where PathDefend earns product-market fit, reference customers, and a reputation. Everything in Phase 1 is K-12-specific: templates, reporting, compliance mappings, grant alignment, remediation language.

- **Phase 2 — Build the platform.** While serving K-12, the real asset being built is the underlying platform: 100+ parsers, attack-path ontology, graph engine, path prioritization, AI recommendations, normalization layer, ingestion framework. These components are largely industry-agnostic.

- **Phase 3 — Expand horizontally.** Once the platform is mature and proven, create vertical editions for local government, healthcare, manufacturing, higher education, SMBs. The engine stays the same. What changes: connectors, templates, compliance mappings, industry-specific attack patterns.

**What makes the platform defensible:** CrowdStrike, Microsoft, and Palo Alto all have attack path features — but only within their own data silo. A real K-12 attack crosses tool boundaries: Google MDM → Microsoft Defender → FortiGate → Active Directory → PowerSchool SIS. No single vendor sees the full chain. PathDefend stitches cross-vendor telemetry because it has no incentive to hide the gaps where a competitor's tool sits. K-12 is the first market where this matters most — and where no incumbent is focused.

---

## Documentation

| Doc | Contents |
|-----|----------|
| [`docs/architecture.md`](docs/architecture.md) | System diagram, stack overview, data flows, auth architecture |
| [`docs/backend.md`](docs/backend.md) | FastAPI service — setup, models, migrations, auth, env vars |
| [`docs/frontend.md`](docs/frontend.md) | Next.js dashboard — pages, components, design system, graph |
| [`docs/infrastructure.md`](docs/infrastructure.md) | AWS CDK stacks, Lambda functions, hardcoded values |
| [`docs/api.md`](docs/api.md) | All endpoints — user API, agent API, collector API |
| [`docs/rbac.md`](docs/rbac.md) | Role model, permission matrix, invitation flow, auth dependency chain |
| [`docs/security.md`](docs/security.md) | Known issues, secrets inventory, hardening checklist |
| [`docs/roadmap.md`](docs/roadmap.md) | Functional gaps, v2/v3/v4 plans, extension guides |
| [`docs/agents.md`](docs/agents.md) | Agentic team structure, coordination model, build order |
| [`docs/parsers.md`](docs/parsers.md) | All 44 security tool parsers — slugs, formats, field maps, how to add a new one |
| [`docs/integrations.md`](docs/integrations.md) | Phase 2 API connectors — BaseConnector interface, credential vault, scheduler, 35-connector catalogue |
| [`docs/chatbot.md`](docs/chatbot.md) | PathDefend AI chatbot — architecture, data model, API endpoints, SSE format, context builder, roadmap |
| [`docs/sales/gtm-strategy.md`](docs/sales/gtm-strategy.md) | Go-to-market strategy — ICP, sales motion, pricing, distribution channels, competitive positioning, moat |
| [`docs/collector.md`](docs/collector.md) | PathDefend Collector (Phase 1.5) — automated nightly export script, architecture, per-tool collection logic, config, scheduling, auth |
| [`docs/collector-functional-spec.md`](docs/collector-functional-spec.md) | Collector build spec — exact CLI interface, config schema, per-tool API calls, CSV column formats, upload ordering, error handling, test requirements |
| [`docs/collector-user-manual.md`](docs/collector-user-manual.md) | IT director setup guide — step-by-step credential setup for each tool (Azure portal, Meraki dashboard, Google Cloud, etc.), scheduling, troubleshooting |
| [`docs/attack-paths/active-directory-compromise.md`](docs/attack-paths/active-directory-compromise.md) | Complete AD compromise reference — all protocols (SMB, Kerberos, LDAP, NTLM, DCOM, RPC), every attack technique (Kerberoasting, Pass-the-Hash, DCSync, Golden Ticket, etc.), full K-12 attack chain, PathDefend detection mapping |
| [`docs/attack-path-templates.md`](docs/attack-path-templates.md) | **All 17 K-12 attack path templates** — the core architectural rule (parsers unlock templates), current 10 live templates with required parser output types, proposed 011–017 with missing parser dependencies, implementation guide for adding new templates |
| [`docs/attack-path-algorithm-weaknesses.md`](docs/attack-path-algorithm-weaknesses.md) | Known weaknesses in detection algorithms — 8 fixed, 1 deferred (W-003), monthly review log |

---

## Repository Layout

```
pathdefend/
├── backend/           FastAPI + SQLAlchemy + Neo4j (Python)
├── frontend/          Next.js dashboard (TypeScript)
├── infrastructure/    AWS CDK v2 (Python) — 6 stacks
├── lambda/            pre_signup / post_confirmation / scan_worker
├── ai_tenant/         Synthetic K-12 district — AI-operated tenant (see below)
└── docs/              Detailed documentation (above)
```

---

## AI Tenant — Synthetic Product Validator

Before PathDefend accepts its first paying customer, it must prove continuous correct operation. The AI Tenant is a synthetic K-12 school district (**Lakewood Unified School District**) that runs as a real PathDefend tenant, operated 100% by AI agents with zero human involvement.

**Why it exists:** Regressions in scan upload, Neo4j graph traversal, or attack path detection are caught here before a customer ever sees them. A 13-week consecutive PASS streak is the gate to accepting paid customers.

**Key facts:**
- Lakewood tenant ID: `0ccc1f1b-f5df-4287-a2a1-fff4dc7b0b37` — reserved in the DB, never reassigned
- Westridge tenant ID: `e7df02f3-281e-4bcb-95d2-a6abae094a50`
- Lakewood: 580 Windows endpoints, 6 servers, 1,400 Chromebooks, 420 staff users
- Westridge: 800 Windows endpoints, 2,000 Chromebooks, 600 staff users
- Permanent CVE-2023-46604 (CVSS 9.8) on the SIS server — never patched — guarantees K-12 attack paths fire every day
- Flat network (student VLAN → server VLAN port 445 allowed) — permanent misconfiguration
- All 4 K-12 attack paths must be present in every audit to PASS
- Consecutive pass counter in `tenants/{slug}/logs/consecutive_passes.json`

**How it operates — DAILY cadence (not weekly):**

```
Every day (calls PathDefend API):
  1. DailyEngine mutates district_state/current.json
     → device enrollments, CVE discoveries, patches, user changes
     → events logged to district_state/changelog/YYYY-MM-DD.jsonl
  2. Generates CSV/JSON scan files from current state
  3. Uploads each via POST /api/v1/scans/upload (same API real tenants use)
  4. Polls GET /api/v1/scans/{id} until completed

Every Monday in addition to the daily cycle:
  Auditor validates:
    Layer 1 — all scans completed, zero parse errors
    Layer 2 — expected asset/vuln counts returned
    Layer 3 — all 4 K-12 attack paths present in GET /api/v1/attack-paths/
  PASS or FAIL → updates consecutive pass counter
  Chat session + CSAT scoring + PM analysis also run
```

**IMPORTANT — use `advance` not `weekly` for uploads.** The `weekly` command runs the full Monday audit cycle (upload + audit + chat + CSAT + PM). For day-to-day uploads use `advance 1`. Never default to `weekly` unless explicitly running an audit.

**Phase 1 status:** Complete. Multi-tenant active (Lakewood + Westridge). Both seeded and uploading from sim_date 2025-08-04.
**Readiness milestone:** 13 consecutive PASSes.

| Reference | Contents |
|-----------|----------|
| [`ai_tenant/README.md`](ai_tenant/README.md) | Full setup guide, architecture, data flow, troubleshooting |
| [`ai_tenant/CLAUDE.md`](ai_tenant/CLAUDE.md) | Engineer reference — code schemas, API contracts, CSV formats, extension patterns |
| [`ai_tenant/district-profile.md`](ai_tenant/district-profile.md) | Synthetic district definition — devices, servers, users, network |
| [`ai_tenant/validation.md`](ai_tenant/validation.md) | All 6 validation layers, check thresholds, failure classification |
| [`ai_tenant/roadmap.md`](ai_tenant/roadmap.md) | Phase 1–4 build order |

**Multi-tenant architecture**: Each district is defined by `tenants/{slug}/profile.json` — no Python changes needed to add a new district. All state, logs, and changelogs live under `tenants/{slug}/`.

**Quick start:**
```bash
cd ai_tenant
cp .env.example .env                                        # fill in Cognito IDs, passwords, provision secret
python setup/seed_tenant.py --tenant lakewood               # one-time: creates Cognito users + tenant in DB
python setup/seed_tenant.py --tenant westridge              # one-time: same for Westridge
python -m src.runner advance 1 --tenant lakewood            # daily upload (advances state + uploads all scans)
python -m src.runner advance 1 --tenant westridge           # same for Westridge
python -m src.runner status --all                           # check sim_date + consecutive pass streak
python -m src.runner weekly --tenant lakewood               # Monday audit only (upload + audit + CSAT + PM)
python -m src.runner --schedule --all                       # production: daily uploads @09:00, audits Mon @09:05
```

---

## Quick Start

### Backend
```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head && python -m app.seed
uvicorn app.main:app --reload --port 8000
```

### Frontend
```bash
cd frontend
npm install && npm run dev      # http://localhost:3000
```

### Infrastructure (CDK)
```bash
cd infrastructure
source .venv/bin/activate
cdk synth && cdk deploy --all
```

---

## Key Facts

- **Cloud region:** `us-west-2`
- **Auth:** AWS Cognito (users)
- **Frontend sends ID token** (not access token) — `custom:tenant_id` only in ID token
- **No cloud scanner** — PathDefend is file-upload based; customers export from their existing tools (Defender, Tenable, AD, etc.) and upload CSVs/JSON
- **HTTPS** on both ALBs — `https://api.pathdefend.com` and `https://app.pathdefend.com` (ACM certs, HTTP→HTTPS redirect)
- Several secrets are **hardcoded in CDK** — see [`docs/security.md`](docs/security.md)
