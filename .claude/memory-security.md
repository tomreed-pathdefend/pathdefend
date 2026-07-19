# SECURITY Team Memory

Persistent notes across sessions. Track open issues, completed items, and review history.

---

## Review Checklist (apply to every PRIVACY_SENSITIVE task)

1. Does any outbound data contain `raw_id`, hostname, IP, username, or email?
2. Is `TENANT_SECRET` handled correctly — never transmitted, never changed?
3. Do new API endpoints enforce `tenant_id` scoping?
4. Are new secrets going to Secrets Manager/SSM (not hardcoded)?
5. Is auth validated correctly — JWT expiry, `tenant_id` claim, token type check?
6. Does the `mapping_vault` stay local and never serialized?

**Mandatory review triggers:**
- Any change to `local_stack/shared/schema.py`
- Any change to `local_stack/uploader/main.py`
- Any change to `local_stack/normalizer/pseudonymizer.py`
- Any change to `backend/app/api/agent/`
- Any new field added to `KnowledgePackage` or `AttackPattern`

---

## Open Issues (from baseline audit)

### High Severity

- [ ] Agent API key hardcoded — `infrastructure/compute_stack.py:108`
- [ ] Neo4j password hardcoded (`PathDefend!`) — `infrastructure/data_stack.py:53`
- [ ] Provision secret hardcoded — `infrastructure/app.py:19`
- [ ] No HTTPS on backend ALB — `infrastructure/compute_stack.py` (port 80 only)
- [ ] No HTTPS on frontend ALB — `infrastructure/frontend_stack.py` (port 80 only)

### Medium Severity

- [ ] JWKS cache has no TTL — `backend/app/core/auth.py` — Cognito key rotation requires backend restart
- [ ] `RDS deletion_protection = False` — `infrastructure/data_stack.py:33`
- [ ] `RemovalPolicy.DESTROY` on RDS + Cognito — unsafe for production
- [ ] `NEXT_PUBLIC_*` vars baked into Docker image — config change requires full rebuild

---

## Completed Items

<!-- Move items here when resolved, with date and task reference -->

---

## Review History

<!-- Append SECURITY review results here -->
<!-- Format: [date] TASK: [name] — PASS/FAIL — [notes] -->
