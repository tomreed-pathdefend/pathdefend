# Orchestrator Log

Track active tasks, completed tasks, cross-team decisions, and dependency resolutions.
Keep only the last 5 completed tasks visible — archive older ones below.

---

## Active Tasks

| Task File | Team | Blocked By |
|-----------|------|------------|
| ACTIVE-implement-azure-gcp-scanner.md | BACKEND + INFRA | nothing |
| ACTIVE-add-k12-template.md | BACKEND + FRONTEND | nothing |
| ACTIVE-wire-templates-page.md | FRONTEND | ACTIVE-implement-template-load.md |
| ACTIVE-implement-template-load.md | BACKEND | nothing |
| ACTIVE-move-secrets-to-ssm.md | INFRA | nothing |
| ACTIVE-add-https-to-albs.md | INFRA | ACTIVE-move-secrets-to-ssm (deploy together) |

---

## Deferred Tasks (Phase 3 — Regulated Enterprise)

| Task File | Team | Defer Reason |
|-----------|------|--------------|
| DEFERRED-implement-pd-user-tokens.md | LOCALSTACK | Phase 1 pivot — local stack not in Phase 1 |
| DEFERRED-implement-lineage-model.md | LOCALSTACK | Phase 1 pivot — local stack not in Phase 1 |

---

## Recently Completed Tasks

[2026-06-27] DONE-fix-verify-page.md — `/verify` page created, registration flow unblocked
[2026-06-27] DONE-fix-jwks-ttl.md — Already implemented (1-hour TTL was in code), task closed
[2026-06-27] ACTIVE-implement-real-cloud-scanner.md → AWS scanning done (boto3: EC2, S3, RDS, IAM, Lambda, SGs). Azure/GCP split into ACTIVE-implement-azure-gcp-scanner.md

---

## Cross-Team Decisions

[2026-06-27] Decision: Phase 1 pivot to cloud-only SaaS — Rationale: Local stack solves a data sovereignty problem that SMBs and school districts don't prioritize. — Affects: LOCALSTACK (deferred), BACKEND (real scanner prioritized), INFRA, FRONTEND.

[2026-06-27] Decision: Three-phase go-to-market — Phase 1: Cloud-only SaaS (SMBs + school districts), Phase 2: Mid-market (SOC2/BAA), Phase 3: Regulated enterprise (reintroduce local stack). — Affects: All teams.

[2026-06-27] Decision: Split scanner task — AWS scanner shipped; Azure/GCP broken into separate task so AWS can be tested with real customers while Azure/GCP follows. — Affects: BACKEND + INFRA.

---

## Dependency Notes

- `ACTIVE-wire-templates-page.md` (FRONTEND) depends on `ACTIVE-implement-template-load.md` (BACKEND). Do not start frontend wiring until backend stub is implemented and API response shape is confirmed.
- `ACTIVE-add-https-to-albs.md` should be deployed in the same CDK deploy as `ACTIVE-move-secrets-to-ssm.md` to minimize downtime windows.
- `ACTIVE-add-k12-template.md` frontend card display depends on `ACTIVE-wire-templates-page.md` being completed first.
- Reverse expansion API (cloud→local) is NOT in any task list — requires its own design doc. Do not create a task until design is agreed.

---

## Archived Completed Tasks

<!-- Older completed tasks go here to keep the active section clean -->
