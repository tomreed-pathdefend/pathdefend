# TASK: Add TTL to JWKS cache in backend auth
STATUS: DONE
TEAM: BACKEND
CREATED: 2026-06-27
COMPLETED: 2026-06-27 (was already implemented — task was redundant)

## Outcome

Audit revealed the 1-hour TTL was already implemented in `backend/app/core/auth.py` before this task was created:
- `_JWKS_TTL = 3600` (line 19)
- Timestamp-based refresh (`_jwks_fetched_at`) (lines 21-27)
- Fail-open on refetch failure (stale cache used)
- No external dependencies

All acceptance criteria already met. No code changes needed.
