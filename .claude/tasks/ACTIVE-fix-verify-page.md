# TASK: Create /verify email confirmation page
STATUS: ACTIVE
TEAM: FRONTEND
CREATED: 2026-06-27
BLOCKED_BY: nothing

## Objective

The registration flow is currently broken end-to-end. `app/register/page.tsx` calls `router.push('/verify?email=...')` after successful sign-up, but the `/verify` page does not exist. Users who register get a 404 after submitting the form.

Create `app/verify/page.tsx` that reads the `email` query param, accepts the 6-digit Cognito verification code, calls `verifyEmail()` from `lib/auth.ts`, and redirects to `/login` on success.

## Context

- Read first: `docs/frontend.md`, `frontend/lib/auth.ts`
- `verifyEmail(email, code)` is already implemented in `lib/auth.ts` — calls Amplify `confirmSignUp`
- After confirmation, the Cognito Post Confirmation Lambda fires automatically (backend-side, no frontend action needed)
- The email address is passed as a URL query param: `/verify?email=user%40company.com`

## Scope

- **Change:** Create `frontend/app/verify/page.tsx`
- **Do NOT touch:** `lib/auth.ts`, `lib/api.ts`, any other page, any backend file

## Acceptance Criteria

- [ ] Page renders an input for the 6-digit verification code
- [ ] Email is read from the `email` query param and displayed to the user (read-only, not editable)
- [ ] On submit, calls `verifyEmail(email, code)` from `lib/auth.ts`
- [ ] On success, redirects to `/login` with a success message or toast
- [ ] On error, displays the error message inline
- [ ] Loading state while the API call is in flight
- [ ] Link to request a new code (can be placeholder for now)
- [ ] Matches the visual style of `/login` and `/register` (same dark card layout, LogoMark header)
- [ ] `npm run build` passes with no TypeScript errors

## Notes

<!-- Append notes during implementation -->
