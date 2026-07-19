# TASK: Wire /templates page to API
STATUS: ACTIVE
TEAM: FRONTEND
CREATED: 2026-06-27
BLOCKED_BY: ACTIVE-implement-template-load.md

## Objective

`app/(dashboard)/templates/page.tsx` currently uses a hardcoded static array of 6 templates. Wire it to `GET /api/v1/templates/` and `POST /api/v1/templates/{id}/load` so templates are fetched from the backend and the "Explore Template" button actually loads the template.

## Context

- Read first: `docs/frontend.md`, `docs/api.md#templates`, `frontend/lib/api.ts`
- `api.getTemplates()` and `api.loadTemplate(id)` already exist in `lib/api.ts`
- The backend `GET /api/v1/templates/` returns public templates (no auth required)
- `POST /api/v1/templates/{id}/load` requires Cognito JWT — this endpoint is being implemented in `ACTIVE-implement-template-load.md`
- Do not start this task until `ACTIVE-implement-template-load.md` is DONE and the API response shape is confirmed

## Scope

- **Change:** `frontend/app/(dashboard)/templates/page.tsx` only
- **Do NOT touch:** `lib/api.ts` (unless a field is missing from the `Template` type), any backend file, any other page

## Acceptance Criteria

- [ ] Templates fetched from `GET /api/v1/templates/` on page load
- [ ] Loading state shown while fetching
- [ ] Error state shown if fetch fails
- [ ] Template cards render identically to current hardcoded design (industry badge, name, description, node/edge count, compliance chips, action button)
- [ ] "Explore Template" button calls `api.loadTemplate(id)` and shows a loading/success/error state
- [ ] Pro-locked templates still render the locked state (use `is_public` field or a `plan` field from the API response — confirm shape with BACKEND)
- [ ] `npm run build` passes with no TypeScript errors

## Notes

<!-- Confirm Template API response shape with BACKEND before implementing Pro lock logic -->
