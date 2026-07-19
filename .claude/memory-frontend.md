# FRONTEND Team Memory

Persistent notes across sessions. Append discoveries here — do not duplicate what's in `docs/frontend.md`.

---

## Auth

- Token stored in `localStorage` as `"access_token"` — despite the key name, it is the Cognito **ID token**.
- Auth guard in `app/(dashboard)/layout.tsx` checks localStorage on mount and redirects to `/login` if missing.
- `lib/auth.ts` uses AWS Amplify v6 — API is `signIn`, `signOut`, `signUp`, `confirmSignUp`, `fetchAuthSession`.
- After login, `fetchAuthSession()` returns the ID token via `session.tokens?.idToken?.toString()`.

## Known Broken / Unwired Pages

- `/verify` — **does not exist**. Register page redirects here after sign-up (`router.push('/verify?email=...')`). This breaks the entire registration flow.
- `/templates` — uses hardcoded static data. Not wired to `GET /api/v1/templates/`.
- `/settings` — profile form, cloud integrations, and notification toggles are UI only. Not wired to any API.
- Enterprise SSO link on `/login` is `href="#"` — dead anchor.

## Component Notes

- `AttackGraph.tsx` uses `react-force-graph-2d` — canvas-based, client-side only. Imported with `dynamic(..., { ssr: false })`. Never add server-side imports or SSR-incompatible code to this file.
- `LogoMark.tsx` is a pure SVG component — a stylized "P" with a graph drawn inside it. Blue gradient + glow filter.
- `Sidebar.tsx` nav array controls which routes appear in the sidebar. Add new protected routes here.

## API Contract Notes

- All API calls go through typed methods in `lib/api.ts`. Never use raw `fetch` in components.
- `api.getAttackPaths(scanId)` and `api.getAttackPathsByScan(scanId)` are aliases — both call `GET /attack-paths/{scanId}`.
- `result_summary` on a scan may be empty/null while status is `pending` or `running` — always null-check before accessing nested fields.

## Design System Reminders

- Background: `var(--background)` = `#0a0f1e`. Surface: `var(--surface)` = `#111827`.
- Severity colors: critical=`text-red-400 bg-red-600/20`, high=`text-orange-400 bg-orange-600/20`, medium=`text-yellow-400 bg-yellow-600/20`.
- Use Lucide icons — already installed. Do not add a different icon library.

## Cross-Team Contracts

<!-- Append contracts agreed with BACKEND here, e.g. "BACKEND confirmed attack_paths is always [] not null" -->
