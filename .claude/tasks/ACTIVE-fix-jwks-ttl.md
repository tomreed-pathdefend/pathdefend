# TASK: Add TTL to JWKS cache in backend auth
STATUS: ACTIVE
TEAM: BACKEND
CREATED: 2026-06-27
BLOCKED_BY: nothing

## Objective

`backend/app/core/auth.py` fetches Cognito's JWKS once and caches it in a module-level variable forever. If Cognito rotates its signing keys (which happens periodically), all subsequent JWT validations fail with a signature error until the backend container restarts. Add a TTL-based cache so the JWKS refreshes automatically.

## Context

- Read first: `docs/backend.md#authentication`, `docs/security.md`
- File to modify: `backend/app/core/auth.py`
- The JWKS URL pattern: `https://cognito-idp.{region}.amazonaws.com/{user_pool_id}/.well-known/jwks.json`
- Recommended TTL: 1 hour (Cognito key rotation is infrequent but the cache should still refresh)
- Use a simple timestamp-based approach — no external cache library needed

## Scope

- **Change:** `backend/app/core/auth.py` only
- **Do NOT touch:** any other file

## Acceptance Criteria

- [ ] JWKS is refetched after the TTL expires (recommended: 1 hour)
- [ ] First request after TTL expiry triggers a synchronous refetch (acceptable — not a hot path)
- [ ] If the refetch fails, the stale cached value is used (fail-open, log the error)
- [ ] No external dependencies added — use stdlib `time` module for the timestamp
- [ ] Existing JWT validation behavior is unchanged — only the cache refresh logic changes
- [ ] Update `docs/security.md` — mark the JWKS TTL medium-severity item as resolved

## Notes

<!-- Append implementation notes here -->
