# AI Tenant — Overview

## The Problem It Solves

Every software product has a moment of truth: when the first real user encounters a real failure. For PathDefend, that failure would be a district CTO uploading their Defender export, getting an empty or incorrect attack path report, and concluding the product doesn't work — then telling three colleagues.

The AI tenant eliminates that moment by ensuring the product has already been battle-tested for months before any real district sees it.

---

## What It Is

A **synthetic K-12 school district** — Lakewood Unified School District — running as a fully real PathDefend tenant. It is:

- A real tenant in the production database with real authentication
- Operated by AI agents on a fixed weekly schedule
- Populated with realistic but entirely synthetic security data
- Continuously validated by an auditor agent that checks correctness
- Never touched by a human operator after initial setup

It is not a test environment. It is not a staging server. It is a real tenant that happens to be owned and operated by AI instead of humans.

---

## Goals

### Primary Goal
Reach 90 consecutive days of correct, uninterrupted operation before onboarding the first real paying customer.

"Correct" means:
- All 4 K-12 attack paths fire every week when their conditions are met
- No attack paths fire when their conditions are not met
- Risk scores are consistent and explainable
- Board reports generate without errors
- No silent failures — every error surfaces visibly

### Secondary Goals

**Continuous regression suite**
Every code change, parser update, or infrastructure change automatically gets tested against the AI tenant's weekly cycle. A regression is caught before deployment, not after.

**Proof of reliability for prospects**
When a district CTO asks "how do we know this works?" — show them 6 months of the AI tenant's operation history. Attack paths detected, reports generated, zero missed vulnerabilities in the test dataset.

**Product discovery**
AI agents behave like real users. They will find UX failures, confusing error messages, and missing features that no unit test would catch. These become the product roadmap.

**Parser validation at scale**
All 41 parsers run on realistic synthetic data weekly. Any parser that silently fails on edge cases will be caught within one week cycle, not when a real district hits it.

---

## Principles

### 1. No shortcuts
The AI tenant uses the same authentication, same API endpoints, same parsers, same Neo4j graph, same inference logic as a real tenant. Nothing is bypassed or mocked at the tenant level.

### 2. Realistic data, realistic behavior
Synthetic data is modeled on real K-12 district profiles — realistic device counts, realistic vulnerability distributions, realistic user populations. Not random. Not minimal. Representative.

### 3. Adversarial by design
The chaos agent and attacker agent exist to break things. A district that never has problems is not a useful test. The synthetic district has intentional vulnerabilities, receives malformed files, and experiences simulated incidents.

### 4. Zero human intervention after setup
If the AI tenant requires a human to intervene to keep running, it has failed. The operational loop must be fully self-sustaining.

### 5. Failures are features
Every bug the AI tenant finds is a bug that did not reach a real customer. The goal is to find as many failures as possible, as fast as possible, with no consequences.

---

## Success Criteria

| Milestone | Criteria |
|-----------|----------|
| Phase 1 complete | Core loop runs 4 consecutive weeks without auditor failures |
| Phase 2 complete | All 41 parsers process correctly for 8 consecutive weeks |
| Phase 3 complete | Chaos agent cannot produce undetected silent failures |
| Ready for first customer | 90 consecutive days of correct operation across all agents |

---

## What "Correct Operation" Means Week-Over-Week

Every Monday the auditor agent checks:

```
✓ IT Admin uploaded all scheduled exports
✓ All uploads parsed without errors
✓ Neo4j graph contains expected asset count (±10%)
✓ AP-K12-001 fired (endpoint + server present)
✓ AP-K12-002 fired (internet-facing server present)
✓ AP-K12-003 fired (CVSS ≥ 7.0 CVE present on SIS)
✓ AP-K12-004 fired (endpoint + server present)
✓ Risk score is in expected range (7.5–10.0)
✓ No unexpected attack paths fired
✓ Board report generated without errors
✓ All API calls returned 2xx status
```

If any check fails, it is logged as a product bug, not an AI tenant failure. The AI tenant did its job — it found the problem.

---

## Relationship to the Product Roadmap

The AI tenant is not on the product roadmap. It is infrastructure that runs parallel to the product and validates it continuously. It has no customer-facing surface. It never ships. It just runs.

Its output — the history of operation logs and auditor reports — becomes a sales asset once it has 90+ days of history.
