# PathDefend — Go-To-Market Strategy

## Overview

PathDefend is the cybersecurity attack path platform built specifically for K-12 school districts. The GTM strategy follows a three-phase model: own K-12, build the platform, then expand horizontally into adjacent verticals. This document covers Phase 1 and Phase 2 in detail.

---

## Phase 1 — Own K-12

### The Wedge: Post-Breach Fear

The PowerSchool breach (December 2024) hit 16,000+ districts simultaneously. For the first time, superintendents and school boards are being asked directly:

> *"Are our student records protected?"*

That is the entry moment. PathDefend's pitch is specific, not generic:

> *"We show you exactly how an attacker moves from a student Chromebook to your PowerSchool database — and what to fix first."*

Not "attack graph platform." Not "we help you with cybersecurity." A specific, named breach, a specific attack path, a specific audience. The product name-drops PowerSchool in onboarding because every K-12 IT director already knows that name.

---

### Ideal Customer Profile (ICP)

| Dimension | PathDefend Phase 1 |
|-----------|-------------------|
| **Industry** | K-12 public school districts |
| **Size** | 1,000–25,000 students |
| **Security maturity** | Low — 0–1 dedicated security staff, IT director wears many hats |
| **Total IT budget** | $50K–$200K/year |
| **Technical buyer** | IT Director, sometimes CTO/CIO |
| **Economic buyer** | Superintendent, school board |
| **Existing tools** | M365 + Defender (bundled), Google Workspace, one network vendor (Meraki/FortiGate), sometimes Tenable |
| **Pain point** | "We heard about PowerSchool and need to show the board we're protected" |
| **Grant status** | Actively seeking SLCGP, E-Rate, or state cybersecurity funding |

---

### Sales Motion

**Bottom-up through IT Directors, closed top-down by Superintendents.**

| Stage | Persona | Action |
|-------|---------|--------|
| **Discovery** | IT Director | Hears about PathDefend through MS-ISAC, CoSN, state ed agency, or peer referral |
| **Trial** | IT Director | Uploads existing exports (Defender, Meraki, AD) — no agent, no commitment, results in minutes |
| **Champion** | IT Director | Sees their own attack paths, becomes internal advocate |
| **Close** | Superintendent / School Board | IT Director presents the board report — board approves budget line item |
| **Expansion** | IT Director | Adds more tool integrations as Phase 2 connectors launch |

**Key insight:** The IT Director discovers and champions, but cannot approve budget unilaterally. The Superintendent and school board are the economic buyers. PathDefend must give the IT Director an artifact — the board report — that translates technical attack paths into language that non-technical budget holders can act on.

The board report is currently flagged as a product gap. It is the highest-priority GTM artifact to build.

---

### Pricing Model

The current $299/month pricing is too high and wrong in structure for K-12. The right model:

**Per-device, annual, grant-invoiceable.**

| District Size | Devices | Annual Price (at $4/device) |
|--------------|---------|----------------------------|
| Small | 500 | $2,000/year |
| Medium | 2,000 | $8,000/year |
| Large | 8,000 | $32,000/year |
| Very large | 20,000 | $80,000/year |

**Why this structure:**

- **Per-device** matches how districts already think about IT spend. M365 Education, Google Workspace, and every MDM tool they use is priced per device or per student. This framing is immediately familiar.
- **Annual** fits the school budget cycle. Districts plan budgets in spring for the following fiscal year. Monthly billing doesn't fit procurement processes that require board approval for new vendors.
- **Grant-invoiceable** is the most important dimension. SLCGP (State and Local Cybersecurity Grant Program) and E-Rate both fund cybersecurity tools. If PathDefend can be purchased with grant funds, the IT director's budget objection disappears entirely. This requires specific invoice formatting, documentation support, and in some cases a procurement vehicle (state contract or cooperative purchasing agreement).

---

### Distribution Channels

#### 1. MS-ISAC / CIS (Multi-State Information Sharing and Analysis Center)

The single most trusted free security resource in K-12. Approximately 90% of districts that engage with cybersecurity at all are MS-ISAC members. MS-ISAC provides free threat intelligence, the Albert network sensor, and incident response support.

Being recommended by MS-ISAC or appearing in their publications is worth more than any paid advertising. A joint webinar, case study, or tool review through MS-ISAC creates instant credibility with the entire K-12 security-aware segment.

**Target action:** Apply for MS-ISAC tool review program. Pursue co-marketing with CIS Controls framework alignment.

#### 2. State Education Agencies

Post-PowerSchool, multiple states launched statewide K-12 cybersecurity programs funded by SLCGP grants. A single state contract — a Master Service Agreement or statewide cooperative purchase agreement — can cover hundreds of districts simultaneously.

State education agencies (SEAs) are actively looking for vetted tools they can recommend to districts. PathDefend's file-upload model (no agent deployment, no firewall changes) makes it easy for SEAs to endorse without technical risk.

**Target states:** States with active SLCGP implementation, active K-12 cybersecurity coordinators, and recent high-profile district breaches.

#### 3. CoSN (Consortium for School Networking)

The professional association for K-12 technology leadership. Their annual conference (CoSN Annual) is where IT directors and CTOs evaluate new tools, attend vendor sessions, and make buying decisions. Peer recommendations at CoSN carry significant weight.

**Target action:** CoSN conference sponsorship, session proposal on attack path visibility for K-12, presence in their resource library.

#### 4. Peer Referrals

K-12 IT is a small, high-trust world. IT directors in the same county, region, or state talk constantly — in county tech director groups, state ed tech associations, and informal Slack/Teams channels. One satisfied reference customer in a state creates pipeline across the state through word of mouth.

The first 10 paying districts are the hardest. After that, peer referral becomes the primary channel and CAC drops dramatically.

**Target action:** Identify 3 anchor reference customers in 3 different states. Invest heavily in their success. Enable them to present at regional conferences.

#### 5. Microsoft and Google Partner Channels

Districts already trust the VAR (Value Added Reseller) or MSP who manages their M365 licensing or Google Workspace deployment. These partners have existing relationships, established billing, and procurement vehicles districts are already using.

A referral from the partner who manages a district's M365 licensing carries immediate credibility — and the partner earns a commission without having to maintain the product.

**Target action:** Build a partner program. Priority targets: Microsoft Education partners, Google for Education certified partners, and regional MSPs that specialize in K-12.

#### 6. EdTech Procurement Platforms

Platforms like Sourcewell, OMNIA Partners, and state cooperative purchasing consortiums allow districts to buy from pre-vetted vendors without going through full RFP processes. Getting on a cooperative contract removes the #1 procurement friction point for small districts.

---

### The AI Tenant as a Sales Asset

The 13-consecutive-PASS audit streak being built by the Lakewood and Westridge synthetic districts is directly a sales and trust asset.

> *"PathDefend has been continuously validating its own attack path detection for 90 days across two synthetic school districts without a single failure. Here is the public audit log."*

Most K-12 security vendors can't demonstrate continuous, automated correctness. A published audit log — real test results, not marketing copy — is a differentiated trust signal, particularly for risk-averse IT directors who are accountable to school boards and parents.

**Target action:** Once 13-week streak is achieved, publish a transparency page at pathdefend.com showing the live audit streak, methodology, and what each check validates.

---

### Competitive Positioning

#### Why PathDefend vs. BloodHound

BloodHound maps Active Directory attack paths — and does it well. It does not see:
- Student Chromebooks (never in AD)
- Firewall traffic flows (Meraki, FortiGate)
- Vulnerability scan results (Tenable, Qualys)
- Student VLAN to server VLAN network paths

BloodHound also requires running an agent inside the network, has enterprise pricing, and produces output designed for penetration testers — not superintendents.

PathDefend is not competing with BloodHound. BloodHound is a red team tool. PathDefend is the district's continuous visibility platform.

#### Why PathDefend vs. Microsoft / CrowdStrike / Palo Alto

These vendors all have attack path features — but only within their own data silo. A real K-12 attack crosses tool boundaries: Google MDM → Microsoft Defender → FortiGate → Active Directory → PowerSchool SIS. No single vendor sees the full chain because each only sees their own data and has an incentive to not highlight gaps where a competitor's tool sits.

PathDefend's independence from any single vendor is a structural advantage that Microsoft, Google, and Palo Alto cannot replicate.

**Positioning statement:**
> *"Microsoft shows you what happened in Microsoft. Google shows you what happened in Google. PathDefend shows you how an attacker moves through all of them."*

---

## The Defensible Moat

The GTM strategy only works long-term if the product is difficult to copy quickly.

| Moat | Description | Time to Copy |
|------|-------------|-------------|
| **Parser breadth** | 41 parsers covering tools districts actually have. A competitor starting today needs 12–18 months to match coverage at quality | 12–18 months |
| **Cross-vendor stitching** | No single vendor can show the full path because each only sees their own data. PathDefend has no incentive to hide gaps | Structural — vendors can't fix this |
| **K-12 reference customers** | The first 10 paying districts are the hardest. After that, peer referral becomes the primary channel | Compounding advantage |
| **Grant alignment** | If PathDefend is written into state SLCGP grant guidance, competitors must also get written in — a slow bureaucratic process | 12–24 months per state |
| **AI tenant validation** | Publicly demonstrated continuous correctness over 90 days is a trust signal most security vendors cannot match | Requires building equivalent infrastructure |

---

## Phase 1.5 — PathDefend Collector

### What It Is

PathDefend Collector is a lightweight open-source script IT directors install once on any machine inside their network. It automatically downloads exports from each security tool the district uses and uploads them to PathDefend every night.

> *"Install once, runs every night, takes 30 minutes to set up. No cloud credentials stored. Works with the tools you already have."*

Full technical specification: [`docs/collector.md`](../collector.md)

### Why This Is the Right Phase 1.5 Move

Manual CSV upload is the right trial/onboarding mechanism — zero friction, no commitment, results in 20 minutes. But it fails as a retention mechanism. Nobody does manual exports daily. Data goes stale, the attack graph stops feeling current, and renewal is hard to justify.

Full cloud API connectors (Phase 2) solve this — but require 3–6 months of backend infrastructure, SOC 2 compliance before districts will hand over credentials, and can't reach on-prem tools (AD, FortiGate, local Nessus).

The Collector is the no-brainer middle path:

| Dimension | Manual Upload | Collector (1.5) | Full API Connectors (2.0) |
|-----------|--------------|-----------------|--------------------------|
| IT Director daily effort | 15–18 min | 0 min (automated) | 0 min |
| Setup time | 0 (immediate) | ~30 min (one-time) | ~1 hr per tool |
| Backend changes needed | None | None | Significant |
| Credentials stored by PathDefend | No | No | Yes (SOC 2 required) |
| Works with on-prem tools | Yes (manual) | Yes | No |
| Data freshness | When remembered | Nightly | Nightly |
| Retention risk | High (forgotten) | Low | Low |

### Credential Storage as a Moat

This is the most underappreciated advantage. Full cloud API connectors require PathDefend to store Defender tenant IDs, Tenable API keys, Meraki credentials — a security liability that requires SOC 2 Type II before any serious district will accept it. The Collector keeps all credentials on the customer's own infrastructure. PathDefend never sees them. This sidesteps the SOC 2 requirement entirely for Phase 1.5 and is a genuine trust advantage that resonates with security-aware IT directors.

### GTM Role of the Collector

| Stage | Role |
|-------|------|
| **Trial close** | "Upload manually today to see your attack paths. Then install the Collector so it stays current automatically." — converts a one-time evaluation into a live integration |
| **Renewal** | District has been getting nightly updates for 11 months. Canceling means losing that integration and doing it manually again. Switching cost is real. |
| **Expansion** | Each new tool the Collector supports is a reason to add another parser to the district's config — naturally expanding the attack graph and the value PathDefend delivers |

### Positioning

> *"No agents on endpoints. No credentials stored in the cloud. Just a script on your own server that pulls from the tools you already have — the same way your IT team already exports data, just automated."*

This framing answers the two questions every K-12 IT director asks before deploying any new tool:
1. *"What are you putting on my network?"* — Nothing on endpoints. One script on a server you control.
2. *"Are you storing my credentials?"* — No. They stay in a config file on your server.

---

## Phase 2 — Platform Expansion

### Trigger Conditions

Phase 2 begins when:
- 10+ paying K-12 districts
- 13-week consecutive PASS streak maintained
- SOC 2 Type II audit initiated
- At least 3 public reference customers able to speak at conferences

### API Connectors Replace File Upload

File upload was the right architecture for Phase 1 — zero friction, no agent, works immediately. Phase 2 adds direct API connectors that pull data automatically on a schedule. This increases stickiness (harder to cancel when the integration is live) and reduces the manual effort on the IT director.

Priority connectors: Microsoft Defender (Graph API), Google Workspace Admin SDK, Tenable.io, CrowdStrike Falcon, Meraki Dashboard API.

### Vertical Expansion

Once the platform is proven and the parser/graph/AI infrastructure is mature, the same engine applies to adjacent verticals with similar profiles — underfunded IT teams, real sensitive data, real attack surface, no dedicated security staff:

| Vertical | Why Similar | What Changes |
|----------|------------|--------------|
| **Local government** | Same IT staffing profile, CISA SLCGP eligible, election security pressure | Compliance mapping (CJIS, state regs), different attack path templates |
| **Community colleges** | FERPA still applies, student devices still present, M365/Google same tools | Larger scale, some IT staff |
| **Small healthcare** | HIPAA pressure, similar budget constraints, same vendors | HIPAA compliance mapping, clinical system parsers |
| **Manufacturing SMB** | OT/IT convergence pressure, similar IT maturity | OT protocol parsers (Modbus, DNP3), ICS templates |

The engine — parsers, graph, attack path ontology, AI recommendations — stays the same. What changes per vertical: connectors, compliance mappings, attack path templates, and report language.

---

## Key Metrics to Track

| Metric | Phase 1 Target | Notes |
|--------|---------------|-------|
| Consecutive audit PASSes | 13 | Gate to accepting first paying customer |
| Paying districts | 10 | Gate to Phase 2 |
| Time-to-first-value | < 30 minutes | From upload to first attack path visible |
| Board report adoption | > 80% of customers use it | If IT director isn't showing board, renewal risk is high |
| NPS | > 50 | K-12 IT directors talk — NPS predicts referral velocity |
| Grant-funded purchases | > 40% | Validates grant-invoiceable pricing model |
| CAC by channel | Track per channel | Peer referral should be lowest CAC |
| Churn | < 10% annually | File-upload model has lower switching cost than agent-based — monitor closely |

---

## Summary

PathDefend's GTM is built on three non-obvious insights:

1. **The economic buyer is not the technical buyer.** The IT Director discovers and champions. The Superintendent and school board fund. The board report is not a nice-to-have — it is the close mechanism.

2. **Grant alignment is a distribution moat.** When PathDefend is purchasable with SLCGP funds, the pricing conversation changes from "can we afford this" to "how do we allocate the grant." Competitors that don't invest in grant documentation lose deals they never knew they were in.

3. **Cross-vendor independence is the core value proposition.** The PowerSchool breach crossed four vendor boundaries. No single vendor saw the full chain. PathDefend's value compounds as the district adds more tools — each new parser integration makes the attack graph richer and the paths more accurate.
