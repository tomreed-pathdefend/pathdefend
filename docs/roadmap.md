# Roadmap

## Strategic Direction

### The Positioning

**PathDefend is the cybersecurity attack path platform built specifically for K-12 school districts.**

Not "an attack graph platform." Not "for everyone." School districts.

Everything in Phase 1 reinforces that single message: PowerSchool attack templates, Google Workspace and Microsoft Defender parsers, SIS protection, grant funding support, school-specific reporting, school-specific remediation language. The goal is to become known for solving one problem exceptionally well.

### The Amazon Model

This is the same strategy Amazon used with books: start with a focused market that lets you build a durable platform, prove value there, then use that platform to enter adjacent markets. K-12 is not a stepping stone to abandon — it is the market where PathDefend earns product-market fit, reference customers, and a reputation.

The difference from a pure niche play: while serving K-12, PathDefend is really building a platform. The components being built in Phase 1 are largely industry-agnostic:

```
parsers (41 today, 100+ goal)
attack-path ontology
graph engine + traversal
path prioritization
normalization layer
AI-assisted remediation recommendations
reporting framework
ingestion pipeline
```

Once that platform is mature and proven, vertical expansion requires mostly new connectors, templates, and compliance mappings — not a new engine.

### Why Big Vendors Can't Win This

CrowdStrike, Microsoft, and Palo Alto all have attack path features — but only within their own data silo. A real K-12 attack crosses tool boundaries:

```
Student Chromebook (Google MDM)
  → Staff phishing (Microsoft Defender)
    → VPN lateral movement (FortiGate)
      → Active Directory (Microsoft)
        → Student Information System (Tenable vuln — PowerSchool breach)
```

No single vendor sees the full chain. Three structural reasons they cannot fix this:
1. **Data silo conflict** — ingesting competitor telemetry neutrally contradicts their lock-in model
2. **Trust destruction** — the moment Microsoft acquires a neutral aggregator, CrowdStrike integrations disappear
3. **No K-12 focus** — no large security vendor is building for school districts specifically; it's too small for them, too important for districts to ignore

### Three-Phase Strategy

```
Phase 1 — Own K-12 (current)
    Positioning: The attack path platform built for K-12 school districts
    Product:     K-12 templates (PowerSchool, FERPA), 41+ parsers, grant funding page,
                 school-specific reporting, SLCGP alignment
    Model:       Cloud SaaS, standard DPA, per-device annual contracts
    Goal:        5–10 reference customers, product-market fit, platform foundation

Phase 2 — Build the platform (while serving K-12)
    Positioning: Still K-12-first; platform depth increases behind the scenes
    Product:     API connectors (not just file upload), AI recommendations,
                 SOC2 Type II, multi-scan comparison, remediation tracking
    Model:       Cloud + SOC2 + BAA for HIPAA-adjacent customers
    Goal:        Larger ACV, longer contracts, platform ready for expansion

Phase 3 — Expand horizontally
    Positioning: Proven K-12 platform enters adjacent verticals
    Verticals:   Local government, healthcare, manufacturing, higher education, SMBs
    What changes: Connectors, templates, compliance mappings, attack patterns
    What stays:   Parser engine, ontology, graph traversal, AI layer, reporting framework
    Model:        Vertical-specific editions built on the same core
    Goal:         Each new vertical is a new revenue stream, not a platform rebuild
```

---

## Go-To-Market Strategy (K-12, Year 1)

### Target Adoption
Out of 3,000 largest US school districts, realistic Year 1 target: **15–30 districts (0.5%–1.0%)**.

| Scenario | % | Districts | Est. ARR |
|----------|---|-----------|----------|
| Product-led only, no sales motion | 0.1% | 3 | ~$100K |
| Founder-led sales, 3 reference customers | 0.5% | 15 | ~$500K |
| Active sales + grant alignment + 1 large logo | 1.0% | 30 | ~$1M |
| CoSN partnership + breach PR coverage | 1.5% | 45 | ~$1.5M |

**The multiplier:** K-12 is a tight community. District CTOs talk at CoSN, state IT director networks, and ISTE. One enthusiastic large-district CTO is worth 10 sales reps. Get 5 reference customers and the next 30 follow.

### Tailwinds to Exploit

- **PowerSchool breach (Dec 2024)** — 16,000+ schools, 60M+ student records exposed. Boards are asking CTOs "are we next?" PathDefend's K-12 template includes the exact unpatched SIS → direct database access path that caused it.
- **CISA K-12 Guidance** — federal recommendations create compliance language to quote in sales
- **SLCGP grants** — State and Local Cybersecurity Grant Program (~$200M/yr). Position PathDefend as a grant-eligible spend to remove the budget objection entirely.
- **Works with existing tools** — no new budget line, no new agents. Eliminates the #1 procurement objection.
- **Non-technical board report** — superintendents can present it directly. Removes the internal champion bottleneck.

### Sales Sequence

```
Step 1 — Land a large district (top 50)
  → Target districts with an actual CISO or security-focused CTO
  → Lead with PowerSchool breach: "Here's the exact attack path that hit PowerSchool.
    Upload your Defender + AD exports and we'll show you if you're exposed."
  → Offer a free 30-day pilot — low friction entry

Step 2 — Convert pilot to paid + get public reference
  → Price as annual contract, grant-eligible
  → Reference customer is the unlock for the next 20 districts

Step 3 — Activate the K-12 network
  → Present at CoSN national or state chapter
  → Partner with state-level K-12 IT consortia
  → Get covered in EdTech / District Administration press
  → "Would PathDefend have caught the PowerSchool breach?" — yes, and prove it

Step 4 — Grant pipeline
  → Help districts write SLCGP grant applications with PathDefend as a line item
  → E-Rate eligible services angle (where applicable)
  → ESSER funds (remaining rounds)
  → COPS/BJA grants for districts with public safety systems
```

### Grant Funding Page ✅ Done
`/grants` page live at `https://app.pathdefend.com/grants`. Contains:
- SLCGP, E-Rate, ESSER, COPS/BJA program summaries with eligibility details
- NIST CSF alignment table — 5 functions PathDefend satisfies (required for SLCGP)
- Ready-to-paste grant justification paragraph districts can drop into subgrant applications
- CTA to email `grants@pathdefend.com` for hands-on application help

Highlighted green in the landing page nav. Districts Googling "SLCGP cybersecurity K-12 tools" should find this — free inbound pipeline from grant season.

### Pricing for K-12
Current $299/mo Pro tier is likely too high without grant framing. Recommended structure:
- **Free tier** — up to 500 devices, 1 data source, industry templates only (community building, gets PathDefend into every small district)
- **District tier** — annual contract, per-student or per-device pricing, grant-invoice friendly
- **State contract** — bulk pricing for state IT consortia purchasing on behalf of member districts (high leverage)

### The "Microsoft Objection" Response
*"We already have Microsoft Defender and Secure Score."*

> "Microsoft shows you the attack paths within Microsoft's telemetry. Your FortiGate, your Chromebook MDM, and your PowerSchool SIS are invisible to it. The PowerSchool breach started outside Microsoft's visibility and ended inside your SIS. PathDefend is the only product that stitches all of those together — because we have no incentive to hide the gaps where Microsoft doesn't operate."

---

## Phase 1 — Current Focus

### Must Ship (blocking go-to-market)

**~~K-12 industry template~~** ✅ Done (2026-06-28)
Template `tpl-k12-001` in `backend/app/seed.py`: 11 nodes, 18 edges, 4 attack paths (PowerSchool-style Vendor VPN → Ransomware, Phishing → AD → FERPA, Unpatched SIS, Student Device Pivot). Mapped to FERPA, NIST CSF, CISA K-12. Templates page wired and loads to attack graph.

**~~File upload → attack path pipeline~~** ✅ Done (2026-06-28)
Full pipeline wired: `POST /scans/upload` → parser (41 parsers) → ParseResult → Neo4j assets + edges → K-12 attack path inference → result_summary with attack_paths, risk_score. Inference logic in `backend/app/utils/k12_inference.py` (pure functions, 22 tests). Districts upload Defender/AD/Tenable exports and immediately see which K-12 attack paths apply to their environment — no network connection data required.

**Fix broken registration flow** ✅ Done
Registration, email confirmation (CLI-bypass for SES sandbox), login all working. Direct Cognito API replaces Amplify. Email fields force lowercase.

### Product Polish (before first paid customers)

| Gap | File | Notes |
|-----|------|-------|
| ~~`/verify` page missing~~ | ~~`frontend/app/`~~ | ✅ Done — email code entry, redirects to `/login?verified=1` |
| ~~Templates page not wired~~ | ~~`frontend/app/(dashboard)/templates/page.tsx`~~ | ✅ Done — calls `api.getTemplates()` and `api.loadTemplate()` |
| ~~`POST /templates/{id}/load` stub~~ | ~~`backend/app/api/v1/endpoints/templates.py`~~ | ✅ Done — writes to Neo4j, creates Scan record |
| ~~Settings page not wired~~ | ~~`frontend/app/(dashboard)/settings/page.tsx`~~ | ✅ Done — real Cognito profile, notifications persist to localStorage |
| ~~JWKS cache has no TTL~~ | ~~`backend/app/core/auth.py`~~ | ✅ Done — 1-hour TTL added |

### Security Hardening (before first paid customers)

| Issue | Location | Fix |
|-------|----------|-----|
| ~~Agent API key hardcoded~~ | ~~`infrastructure/compute_stack.py`~~ | ✅ Done — SSM SecureString `/pathdefend/agent-api-key`, injected via ECS secrets |
| Neo4j password hardcoded | `infrastructure/data_stack.py:53` | Generate via Secrets Manager (deferred) |
| ~~Provision secret hardcoded~~ | ~~`infrastructure/app.py`~~ | ✅ Done — SSM String `/pathdefend/provision-secret`, injected via ECS secrets + Lambda CFN ref |
| ~~No HTTPS on ALBs~~ | ~~Both ALB stacks~~ | ✅ Done — ACM certs, HTTPS listeners, HTTP redirect on both ALBs |

Full checklist in `docs/security.md`.

### Phase 1 Additions Needed (still open)

**Onboarding tour — Lakewood Unified exploration** ❌ Not built
Standard SaaS product tour using the AI tenant (Lakewood Unified School District) as the sample workspace. On first login, new users are prompted:

```
"Take a tour with Lakewood Unified School District?" [Take Tour] [Skip]
```

If they take the tour, they land in a read-only view of Lakewood's live attack graph — real attack paths, real CVEs, real board reports — before uploading any of their own data. When they're done exploring, a CTA prompts them to set up their own district. If they skip, they go directly to their empty dashboard as today.

This replaces the templates concept for onboarding. Instead of a blank template, new users see a fully populated K-12 district that mirrors what their own district will look like. They understand the product before they've done any work.

Lakewood Unified is already live and maintained by the AI tenant weekly cycle — no new data required. This is a frontend-only feature.

**Attack path node coverage annotation** ❌ Not built (Phase 2)
A standalone list of "unscanned machines" is noise for a one-person K-12 IT team. The value only exists when an unmonitored machine sits **on a live attack path** — that makes it immediately actionable, board-reportable, and grant-justifiable.

**Correct framing:**
> "DESKTOP-ADMIN02 has no Defender or CrowdStrike coverage and it sits on the path from your student VLAN to PowerSchool."

Not: "14 Windows machines have no endpoint agent."

**Approach (Phase 2):** Run coverage detection *inside* attack path traversal, not as a separate query. When a path node has no endpoint scan provider (`defender_endpoint`, `crowdstrike`, `sentinelone`) and no vuln scanner (`tenable`, `qualys`), annotate that node with `coverage_gap: true`. Surface a `⚠ not covered by any endpoint tool` marker on individual path nodes in the attack-paths UI — not as a separate warning section.

**Why this is better:**
- One specific machine to fix, not a list of 200
- Contextualized risk — the gap matters *because* it's on a critical path
- Uploading Defender/CrowdStrike data makes the annotation disappear (drives data source adoption)
- Concrete SLCGP grant evidence: "unmonitored device in active attack path"

Deferred to Phase 2 when the graph UI is richer and attack path nodes are individually inspectable.

**Non-technical reporting** ❌ Not built
School board and superintendent audiences. A one-page risk summary: overall risk score, top 3 findings in plain English, recommended actions. The attack graph is too technical for the primary decision-maker at a district. The `result_summary.risk_score` and `result_summary.attack_paths` data is already available — this is a frontend page only.

**K-12 pricing model** ❌ Not built
Current Pro tier ($299/mo) is too expensive without grant framing. Recommended:
- Per-device annual pricing ($3–5/device/yr, grant-invoice friendly)
- Free tier for districts under 500 devices (community building)
- State consortium pricing (covers 20+ districts under one contract)
- SLCGP grant alignment language built into checkout/invoicing

---

## Phase 1.5 — PathDefend Collector (next priority)

Manual file upload is the right trial mechanism. It is not a viable retention mechanism — districts forget, data goes stale, renewal is hard to justify.

Full cloud API connectors require 3–6 months of backend work plus SOC 2 before districts will hand over credentials. They also can't reach on-prem tools (Active Directory, FortiGate, local Nessus).

The Collector is the no-brainer middle path: a lightweight open-source script the IT director installs once. It runs nightly via Windows Task Scheduler or cron, pulls CSVs from each tool, and uploads them to PathDefend automatically. Zero backend changes. Zero cloud credential storage. Works with on-prem tools.

**Build time: 2–4 weeks.**

### Deliverables

| Item | Description |
|------|-------------|
| `collector/` repo | Open-source Python package, MIT license, published on GitHub |
| ZIP download | `pathdefend.com/collector` — no git required |
| Tool scripts | One per tool: Defender, AD, Tenable, Meraki, Chrome Management, CrowdStrike, FortiGate, SentinelOne, Qualys |
| `config.yaml` | Single config file, customer fills in once |
| `--test` mode | Verifies each tool connection before first run |
| Windows installer | `install/windows_task.ps1` — registers Task Scheduler job |
| Linux/Mac installer | `install/cron_install.sh` — adds crontab entry |
| Integration guide update | Per-tool setup instructions in `/integrations/guide/[slug]` |

### What It Unlocks

- **Retention** — district has an active nightly integration; canceling means losing it
- **Data freshness** — attack graph always current, not "as of last manual export"
- **Stickiness** — each additional tool in the config increases switching cost
- **SOC 2 bypass** — credentials stay on customer's infrastructure; PathDefend never stores them
- **On-prem support** — AD, FortiGate, local Nessus all work; cloud-only connectors cannot reach them

Full spec: [`docs/collector.md`](collector.md)

---

## Phase 2 — Mid-Market (planned)

- SOC2 Type II certification
- BAA for HIPAA-adjacent customers (healthcare SMBs)
- Multi-scan comparison (track attack surface change over time)
- ~~Role-based access (read-only analyst vs. admin)~~ — ✅ Shipped in Phase 1: `owner / admin / analyst / viewer` roles, invitation flow, `tenant_members` table. See [`docs/rbac.md`](rbac.md).
- Remediation tracking (mark a path as mitigated, verify it closed)
- SSO / SAML for larger IT teams
- API access for SIEM integration

---

## Phase 3 — Regulated Enterprise (planned, not scheduled)

Enterprise-focused features for hospitals, federal agencies, and large banks:
- White-label deployment options
- FedRAMP / HIPAA compliance packaging
- On-premise deployment option (design TBD when there is a specific customer requirement)

---

## Extension Guides

### Adding a New Cloud Provider (Phase 1)

1. Add asset profiles to `_ASSET_PROFILES` in `lambda/scan_worker/handler.py`
2. Add attack path templates to `_ATTACK_PATH_TEMPLATES`
3. Add node type mappings to `_NODE_TYPE_MAP`
4. Implement real API calls
5. Add provider color in `frontend/components/graph/AttackGraph.tsx` `NODE_COLORS`
6. Add provider badge color in `frontend/app/(dashboard)/scans/page.tsx` `providerColors`

### Adding a New Industry Template

1. Add entry to `TEMPLATES` list in `backend/app/seed.py`
2. Run `python -m app.seed` (truncate `industry_templates` first if reseeding)
3. Update frontend `app/(dashboard)/templates/page.tsx` until wired to API

### v2+ Planned Features

- GNN-based pattern embeddings for cross-tenant clustering
- Risk score percentile benchmarking by industry + size
- Remediation learning (pattern → mitigation → outcome)
- PathDefend Copilot — natural language over the global pattern corpus (Claude-powered)
