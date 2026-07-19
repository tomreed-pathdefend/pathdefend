# TASK: Add PD_USER_* pseudonymization tokens
STATUS: DEFERRED
TEAM: LOCALSTACK
CREATED: 2026-06-27
DEFERRED: 2026-06-27
DEFER_REASON: Phase 1 pivot — local stack features are not part of Phase 1 (cloud-only SaaS for SMBs and school districts). Revisit when Phase 3 (regulated enterprise) begins.
BLOCKED_BY: nothing

## Objective

The current `pseudonymizer.py` only produces `PD_ASSET_*` tokens. User identities (AD accounts, service accounts, email addresses, usernames) are semantically different from assets and need their own token type: `PD_USER_34A11F`.

This is a small, additive change with no dependencies. Build before the lineage model so user tokens are part of what lineage tracks.

## Context

- Read first: `docs/local-stack.md` (Pseudonymization section)
- File to modify: `local_stack/normalizer/pseudonymizer.py`
- Same HMAC-SHA256 algorithm, same `TENANT_SECRET` — only the prefix changes
- The `mapping_vault` table stores both `PD_ASSET_*` and `PD_USER_*` entries — add a `token_type` column if not present, or use the prefix as the discriminator

## Scope

- **Change:** `local_stack/normalizer/pseudonymizer.py`, `local_stack/normalizer/normalizer.py` (identify user fields and route them through `pseudonymize_user()`)
- **Do NOT touch:** `local_stack/shared/schema.py`, uploader, backend, frontend, infrastructure

## Acceptance Criteria

- [ ] `pseudonymize_user(raw_user_id)` function exists — returns `PD_USER_XXXXXX` format
- [ ] `pseudonymize(raw_asset_id)` unchanged — still returns `PD_ASSET_XXXXXX`
- [ ] Both functions use the same `TENANT_SECRET` and HMAC-SHA256 algorithm
- [ ] `mapping_vault` stores both types — can distinguish asset from user entries
- [ ] `resolve(pd_id)` handles both `PD_ASSET_*` and `PD_USER_*` prefixes
- [ ] Normalizer routes user identity fields (username, email, account_name) through `pseudonymize_user()` instead of `pseudonymize()`
- [ ] Existing `PD_ASSET_*` behavior is unchanged — no regression

## Notes

<!-- Identify which canonical asset fields contain user identities — check normalizer.py -->
